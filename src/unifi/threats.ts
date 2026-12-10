import type { KnownClient, PortForward } from './legacy.js';
import { coverageNote, severityRank } from './read-common.js';
import type { SyslogEntry } from './syslog.js';

export type Direction = 'inbound' | 'outbound' | 'blocked' | 'other';

export interface ThreatPortForward {
  name: string;
  /** WAN port, then `-> LAN port` when the forward changes it. */
  ports: string;
  proto: string;
  /** Allowed source, `any` when open to the internet. */
  source: string;
}

export interface ThreatGroup {
  direction: Direction;
  /**
   * The LAN client (inbound, outbound), the firewall rule and the LAN address
   * it blocked (blocked: `<trigger> -> <client> (<ip>)` on the way in or within
   * the LAN, `<trigger>, outbound from <client> (<ip>)` on the way out), or the
   * log key (other).
   */
  lanSide: string;
  count: number;
  bySeverity: Record<string, number>;
  maxSeverity: string;
  firstSeen: string;
  lastSeen: string;
  distinctRemotes: number;
  topRemotes: Array<{ ip: string; count: number }>;
  /** Enabled forwards to this client's IP: the way in for an inbound threat. */
  portForwards?: ThreatPortForward[];
  keys: string[];
}

export interface ThreatSummary {
  range: { from: string; to: string; complete: boolean; truncatedAt?: string; note?: string };
  totalEvents: number;
  groups: ThreatGroup[];
  /** The groups past `maxGroups`, summarised rather than dropped. */
  tail?: { groups: number; events: number };
  topRemotesOverall: Array<{ ip: string; count: number; lanSides: string[] }>;
}

export interface ThreatOptions {
  maxGroups: number;
  /** Set when the scan stopped at the ceiling; the oldest entry it reached. */
  truncatedAt?: number;
  range: { from: number; to: number };
}

const TOP_REMOTES = 5;
const TOP_REMOTES_OVERALL = 10;

type Param = SyslogEntry['parameters'][string] | undefined;

interface Classified {
  direction: Direction;
  lanSide: string;
  /** Distinguishes two LAN clients that happen to share a display name. */
  lanId: string;
  /** The LAN address an inbound event reached (DST_IP): the forward match when there's no client. */
  lanIp?: string;
  remote?: string;
}

const label = (p: Param): string | undefined => p?.name || p?.id;

/**
 * A LAN-side address: RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT and
 * Tailscale (100.64/10), IPv4 link-local (169.254/16), and IPv6 ULA (fd00::/8)
 * and link-local (fe80::/10).
 */
function isPrivate(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(ip);
  if (m) return isPrivateV4(Number(m[1]), Number(m[2]));
  return /^fd[0-9a-f]{2}:/i.test(ip) || /^fe[89ab][0-9a-f]:/i.test(ip);
}

/** The IPv4 LAN ranges, by first and second octet. */
function isPrivateV4(a: number, b: number): boolean {
  if (a === 10) return true;
  if (a === 172) return b >= 16 && b <= 31;
  if (a === 192) return b === 168;
  if (a === 100) return b >= 64 && b <= 127;
  return a === 169 && b === 254;
}

/** `name (ip)` for a LAN address a known client holds, else the address. */
function lanAddress(ip: string, clients: KnownClient[]): string {
  const name = clients.find((k) => k.ip === ip)?.name;
  return name && name !== ip ? `${name} (${ip})` : ip;
}

function classifyInbound(p: SyslogEntry['parameters']): Classified {
  const lan = p.DST_CLIENT;
  const lanSide = label(lan) ?? label(p.DST_IP) ?? 'unknown client';
  return {
    direction: 'inbound',
    lanSide,
    lanId: lan?.id ?? lanSide,
    lanIp: p.DST_IP?.id,
    remote: label(p.SRC_IP),
  };
}

function classifyOutbound(p: SyslogEntry['parameters']): Classified {
  const lan = p.SRC_CLIENT;
  const lanSide = label(lan) ?? label(p.SRC_IP) ?? 'unknown client';
  return { direction: 'outbound', lanSide, lanId: lan?.id ?? lanSide, remote: label(p.DST_IP) };
}

/** `name (ip)` for a client with an address, the client alone, or the bare address. */
function blockTarget(
  client: string | undefined,
  ip: string | undefined,
  clients: KnownClient[],
): string | undefined {
  if (client && ip) return `${client} (${ip})`;
  return client ?? (ip ? lanAddress(ip, clients) : undefined);
}

function blockLanSide(trigger: string, target: string | undefined, outbound: boolean): string {
  if (!target) return trigger;
  return outbound ? `${trigger}, outbound from ${target}` : `${trigger} -> ${target}`;
}

function classifyBlocked(p: SyslogEntry['parameters'], clients: KnownClient[]): Classified {
  // By rule, then by the LAN address it blocked, so one rule over many hosts
  // reads apart. A private DST is the LAN side (inbound, or LAN to LAN);
  // else a private SRC is, and the block stopped it going out.
  const trigger = p.TRIGGER?.name ?? 'firewall';
  const dst = p.DST_IP?.id;
  const src = p.SRC_IP?.id;
  const outbound = !(dst && isPrivate(dst)) && src !== undefined && isPrivate(src);
  const [ip, client, remote] = outbound
    ? [src, label(p.SRC_CLIENT), label(p.DST_IP)]
    : [dst, label(p.DST_CLIENT), label(p.SRC_IP)];
  return {
    direction: 'blocked',
    lanSide: blockLanSide(trigger, blockTarget(client, ip, clients), outbound),
    lanId: `${p.TRIGGER?.id ?? trigger}\u0000${outbound ? 'out' : 'in'}\u0000${ip ?? ''}`,
    remote,
  };
}

function classify(e: SyslogEntry, clients: KnownClient[]): Classified {
  const p = e.parameters;
  if (e.key.endsWith('_KNOWN_DESTINATION_CLIENT')) return classifyInbound(p);
  if (e.key.endsWith('_KNOWN_SOURCE_CLIENT')) return classifyOutbound(p);
  if (e.key === 'TRAFFIC_BLOCKED') return classifyBlocked(p, clients);
  return {
    direction: 'other',
    lanSide: e.key,
    lanId: e.key,
    remote: label(p.SRC_IP) ?? label(p.DST_IP),
  };
}

interface Acc {
  c: Classified;
  count: number;
  bySeverity: Record<string, number>;
  max: SyslogEntry['severity'];
  first: number;
  last: number;
  remotes: Map<string, number>;
  keys: Set<string>;
}

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const byIp = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true });
/** Most first; equal counts by IP, so the same log always gives the same list. */
const byCountThenIp = <T extends { count: number; ip: string }>(a: T, b: T) =>
  b.count - a.count || byIp(a.ip, b.ip);

function topOf(remotes: Map<string, number>, n: number) {
  return [...remotes]
    .map(([ip, count]) => ({ ip, count }))
    .sort(byCountThenIp)
    .slice(0, n);
}

function describeForward(f: PortForward): ThreatPortForward {
  const ports = f.fwdPort && f.fwdPort !== f.dstPort ? `${f.dstPort} -> ${f.fwdPort}` : f.dstPort;
  return { name: f.name, ports, proto: f.proto, source: f.src };
}

/**
 * Enabled forwards to an inbound client, matched by the client's IP, never by
 * its name; without a known client, by the event's DST_IP (as posture does).
 */
function forwardsFor(acc: Acc, forwards: PortForward[], clients: KnownClient[]) {
  if (acc.c.direction !== 'inbound') return undefined;
  const ip =
    clients.find((k) => k.mac.toLowerCase() === acc.c.lanId.toLowerCase())?.ip ?? acc.c.lanIp;
  if (!ip) return undefined;
  const matched = forwards.filter((f) => f.enabled && f.fwd === ip).map(describeForward);
  return matched.length ? matched : undefined;
}

type RemotesOverall = Map<string, { count: number; lanSides: Set<string> }>;

function newAcc(c: Classified, e: SyslogEntry): Acc {
  return {
    c,
    count: 0,
    bySeverity: {},
    max: e.severity,
    first: e.timestamp,
    last: e.timestamp,
    remotes: new Map(),
    keys: new Set(),
  };
}

function addEntry(acc: Acc, e: SyslogEntry) {
  acc.count++;
  acc.bySeverity[e.severity] = (acc.bySeverity[e.severity] ?? 0) + 1;
  if (severityRank(e.severity) > severityRank(acc.max)) acc.max = e.severity;
  acc.first = Math.min(acc.first, e.timestamp);
  acc.last = Math.max(acc.last, e.timestamp);
  acc.keys.add(e.key);
}

function addRemote(acc: Acc, remotesOverall: RemotesOverall, remote: string, lanSide: string) {
  acc.remotes.set(remote, (acc.remotes.get(remote) ?? 0) + 1);
  const overall = remotesOverall.get(remote) ?? { count: 0, lanSides: new Set<string>() };
  overall.count++;
  overall.lanSides.add(lanSide);
  remotesOverall.set(remote, overall);
}

function rankGroups(groups: Map<string, Acc>): Acc[] {
  return [...groups.values()].sort(
    (a, b) =>
      severityRank(b.max) - severityRank(a.max) ||
      b.count - a.count ||
      byText(a.c.lanSide, b.c.lanSide) ||
      byText(a.c.direction, b.c.direction),
  );
}

function rangeOf(opts: ThreatOptions): ThreatSummary['range'] {
  const range: ThreatSummary['range'] = {
    from: new Date(opts.range.from).toISOString(),
    to: new Date(opts.range.to).toISOString(),
    complete: opts.truncatedAt === undefined,
  };
  if (opts.truncatedAt !== undefined) {
    range.truncatedAt = new Date(opts.truncatedAt).toISOString();
    range.note = coverageNote(opts.truncatedAt);
  }
  return range;
}

function groupOf(acc: Acc, forwards: PortForward[], clients: KnownClient[]): ThreatGroup {
  const portForwards = forwardsFor(acc, forwards, clients);
  return {
    direction: acc.c.direction,
    lanSide: acc.c.lanSide,
    count: acc.count,
    bySeverity: acc.bySeverity,
    maxSeverity: acc.max,
    firstSeen: new Date(acc.first).toISOString(),
    lastSeen: new Date(acc.last).toISOString(),
    distinctRemotes: acc.remotes.size,
    topRemotes: topOf(acc.remotes, TOP_REMOTES),
    ...(portForwards ? { portForwards } : {}),
    keys: [...acc.keys].sort(),
  };
}

/**
 * Groups SECURITY log entries by (direction, LAN side) and ranks the groups
 * by worst severity, then count. Nothing is dropped: groups past `maxGroups`
 * become the `tail`, and a scan cut at the ceiling is marked incomplete.
 */
export function summariseThreats(
  entries: SyslogEntry[],
  forwards: PortForward[],
  clients: KnownClient[],
  opts: ThreatOptions,
): ThreatSummary {
  const groups = new Map<string, Acc>();
  const remotesOverall: RemotesOverall = new Map();
  let total = 0;

  for (const e of entries) {
    if (e.category !== 'SECURITY') continue;
    total++;
    const c = classify(e, clients);
    const id = `${c.direction}\u0000${c.lanId}`;
    let acc = groups.get(id);
    if (!acc) {
      acc = newAcc(c, e);
      groups.set(id, acc);
    }
    addEntry(acc, e);
    if (c.remote) addRemote(acc, remotesOverall, c.remote, c.lanSide);
  }

  const ranked = rankGroups(groups);
  const rest = ranked.slice(opts.maxGroups);

  return {
    range: rangeOf(opts),
    totalEvents: total,
    groups: ranked.slice(0, opts.maxGroups).map((acc) => groupOf(acc, forwards, clients)),
    ...(rest.length
      ? { tail: { groups: rest.length, events: rest.reduce((n, g) => n + g.count, 0) } }
      : {}),
    topRemotesOverall: [...remotesOverall]
      .map(([ip, r]) => ({ ip, count: r.count, lanSides: [...r.lanSides].sort() }))
      .sort(byCountThenIp)
      .slice(0, TOP_REMOTES_OVERALL),
  };
}
