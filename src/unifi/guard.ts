import type { DeviceLink, KnownClient } from './legacy.js';
import type { ReadDeps } from './read-common.js';
import { isGatewayModel, normaliseMac as mac } from './shape.js';
import type { NetworkConf, OfficialDevice, OfficialNetwork, Station } from './schemas.js';
import type { Site, SiteResolver } from './sites.js';

/**
 * What unifi-mcp must not cut itself off from: the protected networks (by
 * their official and legacy ids and their subnets), the gateway, and the
 * devices that carry a protected network's clients. Device sets hold both the
 * official id and the MAC, so a target given either way matches.
 */
export interface ProtectedScope {
  networkIds: Set<string>;
  subnets: Array<{ cidr: string; network: string }>;
  gatewayDeviceIds: Set<string>;
  uplinkDeviceIds: Set<string>;
  /** Official device id → MAC and name, to match a port target to the clients behind it. */
  devices: Map<string, { mac: string; name: string }>;
  /** Protected network id (official and legacy) → name, for the reason text. */
  networkNames: Map<string, string>;
}

export type { DeviceLink };

export type Target =
  | { kind: 'network'; id: string }
  | { kind: 'client'; ipOrMac: string }
  | { kind: 'ip'; ip: string }
  | { kind: 'device'; id: string }
  | { kind: 'port'; deviceId: string; portIdx: number }
  | {
      kind: 'policy';
      sourceNetworkIds: string[];
      destNetworkIds: string[];
      /** IPv4 addresses, CIDRs and `a-b` ranges a side matches by address (an IP filter or list). */
      sourceAddresses?: string[];
      destAddresses?: string[];
      /** Why a side could not be placed: it may then match a protected network. */
      unplaced?: string[];
    };

type Guard = 'easy' | 'confirm';

export interface GuardPreview {
  warning?: string;
  preview: object;
  requires: 'confirm: true';
}

const CUT_OFF_WARNING = 'This can cut unifi-mcp off from the console:';

const GATEWAY_TYPES = new Set(['udm', 'ugw', 'uxg']);

// ---- addresses -------------------------------------------------------------

function ipv4(value: string): number | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(value.trim());
  if (!m) return undefined;
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255)) return undefined;
  return octets.reduce((n, o) => n * 256 + o, 0);
}

const dotted = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

/** `192.168.0.1/24` (the gateway's address, as rest/networkconf stores it) → `192.168.0.0/24`. */
function networkCidr(subnet: string): string | undefined {
  const [addr, bits] = subnet.split('/');
  const ip = addr === undefined ? undefined : ipv4(addr);
  const prefix = Number(bits);
  if (ip === undefined || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return undefined;
  const size = 2 ** (32 - prefix);
  return `${dotted(ip - (ip % size))}/${prefix}`;
}

/** `a.b.c.d`, `a.b.c.d/n` or `a.b.c.d-e.f.g.h` as an inclusive range, or undefined. */
function ipv4Span(value: string): [number, number] | undefined {
  const dash = value.split('-');
  return dash.length === 2 ? rangeSpan(dash[0] ?? '', dash[1] ?? '') : cidrSpan(value);
}

function rangeSpan(from: string, to: string): [number, number] | undefined {
  const lo = ipv4(from);
  const hi = ipv4(to);
  return lo === undefined || hi === undefined || lo > hi ? undefined : [lo, hi];
}

/** `a.b.c.d` alone is one address; `a.b.c.d/n` is the block of 2^(32-n) addresses holding it. */
function cidrSpan(value: string): [number, number] | undefined {
  const [addr, bits, extra] = value.split('/');
  const ip = ipv4(addr ?? '');
  if (ip === undefined || extra !== undefined) return undefined;
  if (bits === undefined) return [ip, ip];
  const prefix = /^\d{1,2}$/.test(bits) ? Number(bits) : NaN;
  if (!(prefix >= 0 && prefix <= 32)) return undefined;
  const size = 2 ** (32 - prefix);
  const base = ip - (ip % size);
  return [base, base + size - 1];
}

function inCidr(ip: number, cidr: string): boolean {
  const [addr, bits] = cidr.split('/');
  const base = ipv4(addr ?? '');
  if (base === undefined) return false;
  const size = 2 ** (32 - Number(bits));
  return ip >= base && ip < base + size;
}

const sameMac = (a: string | undefined, b: string | undefined) =>
  a !== undefined && b !== undefined && mac(a) !== undefined && mac(a) === mac(b);

// ---- scope -----------------------------------------------------------------

/** A site's networks, official and legacy: names for the error, names and ids to match. */
async function networksOn(
  deps: Pick<ReadDeps, 'official' | 'legacy'>,
  site: Site,
): Promise<Array<{ id: string; name: string }>> {
  const [officialNets, legacyNets] = await Promise.all([
    deps.official.listNetworks(site.id),
    deps.legacy.networkConf(site.ref),
  ]);
  return [...officialNets, ...legacyNets.map((n) => ({ id: n._id, name: n.name }))];
}

/**
 * The protected names not on `site` that are on none of the console's other
 * sites either: typos. On a one-site console that is every missing name.
 */
async function unknownElsewhere(
  missing: string[],
  deps: Pick<ReadDeps, 'official' | 'legacy'> & { sites?: Pick<SiteResolver, 'list'> },
  site: Site,
): Promise<{ unknown: string[]; existing: string[] }> {
  const others = deps.sites ? (await deps.sites.list()).filter((s) => s.id !== site.id) : [];
  const nets = (await Promise.all(others.map((s) => networksOn(deps, s)))).flat();
  const known = new Set(nets.flatMap((n) => [n.id, n.name.toLowerCase()]));
  return {
    unknown: missing.filter((m) => !known.has(m) && !known.has(m.toLowerCase())),
    existing: nets.map((n) => n.name),
  };
}

type ReadNetworks = Pick<ReadDeps, 'official' | 'legacy'> & {
  sites?: Pick<SiteResolver, 'list'>;
};

/** A wanted protected network as each API knows it; either side may be absent. */
interface FoundNetwork {
  wanted: string;
  o?: OfficialNetwork;
  l?: NetworkConf;
}

const lower = (s: string) => s.toLowerCase();

function findNetworks(
  names: string[],
  officialNets: OfficialNetwork[],
  legacyNets: NetworkConf[],
): FoundNetwork[] {
  return names.map((wanted) => {
    const o = officialNets.find((n) => n.id === wanted || lower(n.name) === lower(wanted));
    const l = legacyNets.find(
      (n) =>
        n._id === wanted ||
        lower(n.name) === lower(wanted) ||
        (o && lower(n.name) === lower(o.name)),
    );
    return { wanted, o, l };
  });
}

/** Throws for a protected name that is on no site of the console at all (a typo). */
async function assertNoTypos(
  found: FoundNetwork[],
  officialNets: OfficialNetwork[],
  legacyNets: NetworkConf[],
  deps: ReadNetworks,
  site: Site,
): Promise<void> {
  const missing = found.filter((f) => !f.o && !f.l).map((f) => f.wanted);
  if (missing.length === 0) return;
  const { unknown, existing } = await unknownElsewhere(missing, deps, site);
  if (unknown.length === 0) return;
  const all = [
    ...new Set([...officialNets.map((n) => n.name), ...legacyNets.map((n) => n.name), ...existing]),
  ];
  throw new Error(
    `Protected network "${unknown[0]}" (UNIFI_MCP_PROTECTED_NETWORKS) is not on this console; its networks are: ${all.join(', ')}`,
  );
}

/** Why a protected network without a readable subnet is refused. */
function noSubnetMessage(name: string, subnet: string | undefined): string {
  const seen = subnet ? `is "${subnet}"` : 'is missing';
  return `Protected network "${name}" has no IPv4 subnet unifi-mcp can read (rest/networkconf ip_subnet ${seen}), so addresses on it can't be placed; refusing to guard changes blind`;
}

/** Adds one found network's ids, names and subnet; throws when its subnet can't be read. */
function addProtectedNetwork(scope: ProtectedScope, found: FoundNetwork): void {
  const { o, l } = found;
  const name = o?.name ?? l!.name;
  for (const id of [o?.id, l?._id]) {
    if (id === undefined) continue;
    scope.networkIds.add(id);
    scope.networkNames.set(id, name);
  }
  const cidr = l?.ip_subnet === undefined ? undefined : networkCidr(l.ip_subnet);
  // Without its subnet, an address on the network can't be placed and would read as easy.
  if (cidr === undefined) throw new Error(noSubnetMessage(name, l?.ip_subnet));
  if (!scope.subnets.some((s) => s.cidr === cidr)) scope.subnets.push({ cidr, network: name });
}

/** Whether a station is on a protected network, by network id or by IP. */
function onProtectedNetwork(s: Station, scope: ProtectedScope): boolean {
  if (s.network_id !== undefined && scope.networkIds.has(s.network_id)) return true;
  const ip = s.ip === undefined ? undefined : ipv4(s.ip);
  return ip !== undefined && scope.subnets.some((n) => inCidr(ip, n.cidr));
}

/** MACs of the switches and APs that a protected network's stations hang off. */
function carryingMacs(stations: Station[], scope: ProtectedScope): Set<string> {
  const carrying = new Set<string>();
  for (const s of stations) {
    const uplink = mac(s.sw_mac ?? s.ap_mac ?? '');
    if (uplink && onProtectedNetwork(s, scope)) carrying.add(uplink);
  }
  return carrying;
}

/** Records every device, and files the gateway and the carriers of a protected network. */
function addDevices(
  scope: ProtectedScope,
  devices: OfficialDevice[],
  gatewayMacs: Set<string | undefined>,
  carrying: Set<string>,
): void {
  for (const d of devices) {
    const m = mac(d.macAddress) ?? d.macAddress.toLowerCase();
    scope.devices.set(d.id, { mac: m, name: d.name });
    if (isGatewayModel(d.model) || gatewayMacs.has(m)) {
      scope.gatewayDeviceIds.add(d.id).add(m);
    } else if (carrying.has(m)) {
      scope.uplinkDeviceIds.add(d.id).add(m);
    }
  }
}

/**
 * Resolves the configured protected network names or ids (names ignore case)
 * against one site. A name on another site of the console only is skipped
 * there, so a site with none of the protected networks protects only its
 * gateway. A name on no site at all fails here, at first use, and lists the
 * networks that exist, so a typo never leaves the cluster unprotected.
 */
export async function loadProtectedScope(
  names: string[],
  deps: ReadNetworks,
  site: Site,
): Promise<ProtectedScope> {
  const [officialNets, legacyNets, devices, basics, stations] = await Promise.all([
    deps.official.listNetworks(site.id),
    deps.legacy.networkConf(site.ref),
    deps.official.listDevices(site.id),
    deps.legacy.devicesBasic(site.ref),
    deps.legacy.stations(site.ref),
  ]);
  const scope: ProtectedScope = {
    networkIds: new Set(),
    subnets: [],
    gatewayDeviceIds: new Set(),
    uplinkDeviceIds: new Set(),
    devices: new Map(),
    networkNames: new Map(),
  };

  const found = findNetworks(names, officialNets, legacyNets);
  await assertNoTypos(found, officialNets, legacyNets, deps, site);
  // A name on another site only has nothing of it to protect here.
  for (const f of found) if (f.o || f.l) addProtectedNetwork(scope, f);

  const gatewayMacs = new Set(
    basics.filter((b) => GATEWAY_TYPES.has(b.type)).map((b) => mac(b.mac)),
  );
  addDevices(scope, devices, gatewayMacs, carryingMacs(stations, scope));
  return scope;
}

// ---- the check -------------------------------------------------------------

function subnetOf(ip: string, scope: ProtectedScope) {
  const n = ipv4(ip);
  return n === undefined ? undefined : scope.subnets.find((s) => inCidr(n, s.cidr));
}

/** The protected network a client is on, by network id or by IP. */
function clientNetwork(c: KnownClient, scope: ProtectedScope): string | undefined {
  if (c.networkId !== undefined && scope.networkIds.has(c.networkId)) {
    return scope.networkNames.get(c.networkId);
  }
  return c.ip === undefined ? undefined : subnetOf(c.ip, scope)?.network;
}

const cantPlace = (what: string) => `can't place ${what} so it may be on a protected network`;

const clientLabel = (c: KnownClient) => (c.ip ? `${c.name} (${c.ip})` : c.name);

function findDevice(
  id: string,
  scope: ProtectedScope,
): { id?: string; mac?: string; name: string } {
  const byId = scope.devices.get(id);
  if (byId) return { id, mac: byId.mac, name: byId.name };
  const m = mac(id);
  for (const [deviceId, d] of scope.devices) {
    if (m !== undefined && d.mac === m) return { id: deviceId, mac: d.mac, name: d.name };
  }
  return { mac: m, name: id };
}

const isIn = (set: Set<string>, d: { id?: string; mac?: string }) =>
  (d.id !== undefined && set.has(d.id)) || (d.mac !== undefined && set.has(d.mac));

/** Protected clients hanging off a device (by its MAC), optionally on one port. */
function protectedBehind(
  devMac: string | undefined,
  port: number | undefined,
  scope: ProtectedScope,
  clients: KnownClient[],
) {
  return clients.filter(
    (c) =>
      sameMac(c.uplinkMac, devMac) &&
      (port === undefined || c.uplinkPort === port) &&
      clientNetwork(c, scope) !== undefined,
  );
}

/**
 * Protected clients a device (or one of its ports) carries: hanging off it
 * directly, or off any device further down its uplink chain. `via` names the
 * first device down the chain when the clients are not directly on it.
 */
function carriedBy(
  devMac: string | undefined,
  port: number | undefined,
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[],
  seen = new Set<string>(),
): { behind: KnownClient[]; via?: string } {
  const m = devMac === undefined ? undefined : mac(devMac);
  // `seen` stops a loop in the uplink data from recursing forever.
  if (m === undefined || seen.has(m)) return { behind: [] };
  seen.add(m);
  const direct = protectedBehind(m, port, scope, clients);
  if (direct.length) return { behind: direct };
  const children = links.filter(
    (l) => sameMac(l.uplinkMac, m) && (port === undefined || l.uplinkPort === port),
  );
  for (const child of children) {
    const below = carriedBy(child.mac, undefined, scope, clients, links, seen);
    if (below.behind.length) return { behind: below.behind, via: linkName(child, scope) };
  }
  return { behind: [] };
}

/** A device MAC that stat/device lists, or the gateway (which it may not). */
const listed = (m: string, scope: ProtectedScope, links: DeviceLink[]) =>
  links.some((p) => sameMac(p.mac, m)) || scope.gatewayDeviceIds.has(mac(m) ?? m.toLowerCase());

/**
 * A device stat/device listed without a parent it can place (no uplink_mac,
 * now or last, or one naming a device stat/device does not list) that
 * carries a protected client. Every adopted device but the gateway has a
 * parent, so a missing one means the data is incomplete or the field moved:
 * then any port or device could be its way up, and the guard says so.
 */
function unplacedCarrier(
  exceptMac: string | undefined,
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[],
): string | undefined {
  for (const l of links) {
    if (
      (l.uplinkMac !== undefined && listed(l.uplinkMac, scope, links)) ||
      sameMac(l.mac, exceptMac)
    )
      continue;
    if (scope.gatewayDeviceIds.has(mac(l.mac) ?? l.mac.toLowerCase())) continue;
    const { behind } = carriedBy(l.mac, undefined, scope, clients, links);
    if (behind.length) {
      return `${linkName(l, scope)}, which carries ${describeBehind(behind, scope)} and has no uplink unifi-mcp can read`;
    }
  }
  return undefined;
}

/**
 * A protected client that hangs off no device unifi-mcp knows of (no switch
 * or AP MAC, live or remembered, or, when uplinks are known, one naming a
 * device stat/device does not list and that isn't the gateway). It could be
 * behind any device or port.
 */
function unplacedClient(
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[],
): string | undefined {
  const placed = (c: KnownClient) =>
    c.uplinkMac !== undefined && (links.length === 0 || listed(c.uplinkMac, scope, links));
  const lost = clients.filter((c) => !placed(c) && clientNetwork(c, scope) !== undefined);
  return lost.length
    ? `${describeBehind(lost, scope)}, which unifi-mcp can't place on any device`
    : undefined;
}

function linkName(link: DeviceLink, scope: ProtectedScope): string {
  if (link.name) return link.name;
  for (const d of scope.devices.values()) if (sameMac(d.mac, link.mac)) return d.name;
  return link.mac;
}

function describeBehind(behind: KnownClient[], scope: ProtectedScope): string {
  const nets = [...new Set(behind.map((c) => clientNetwork(c, scope)))].join(', ');
  const shown = behind.slice(0, 3).map(clientLabel).join(', ');
  const more = behind.length > 3 ? ` and ${behind.length - 3} more` : '';
  return `${shown}${more} on ${nets}`;
}

function networkReason(
  target: Extract<Target, { kind: 'network' }>,
  scope: ProtectedScope,
): string | undefined {
  const name =
    scope.networkNames.get(target.id) ??
    [...scope.networkNames.values()].find((n) => n.toLowerCase() === target.id.toLowerCase());
  return name === undefined ? undefined : `it changes ${name}, a protected network`;
}

/** The first protected subnet that overlaps the span. */
function overlappingSubnet(span: [number, number], scope: ProtectedScope) {
  return scope.subnets.find((s) => {
    const net = ipv4Span(s.cidr);
    return net !== undefined && span[0] <= net[1] && span[1] >= net[0];
  });
}

/** Why a policy's IP filters or lists may reach a protected subnet: destination first, then source. */
function policyAddressReason(
  target: Extract<Target, { kind: 'policy' }>,
  scope: ProtectedScope,
): string | undefined {
  for (const [side, addresses] of [
    ['destination', target.destAddresses ?? []],
    ['source', target.sourceAddresses ?? []],
  ] as const) {
    for (const address of addresses) {
      const span = ipv4Span(address);
      if (span === undefined) {
        return cantPlace(`the policy's ${side} address ${address}`);
      }
      const subnet = overlappingSubnet(span, scope);
      if (subnet) {
        return `the policy's ${side} matches ${address}, inside ${subnet.network} (${subnet.cidr}), a protected network`;
      }
    }
  }
  return undefined;
}

function policyReason(
  target: Extract<Target, { kind: 'policy' }>,
  scope: ProtectedScope,
): string | undefined {
  const hit = (ids: string[]) => [
    ...new Set(
      ids.filter((id) => scope.networkIds.has(id)).map((id) => scope.networkNames.get(id)),
    ),
  ];
  const src = hit(target.sourceNetworkIds);
  const dst = hit(target.destNetworkIds);
  if (dst.length) return `the policy's destination includes ${dst.join(', ')}, a protected network`;
  if (src.length) return `the policy's source includes ${src.join(', ')}, a protected network`;
  // With nothing protected there is nothing an address could reach.
  if (scope.networkIds.size === 0) return undefined;
  const byAddress = policyAddressReason(target, scope);
  if (byAddress !== undefined) return byAddress;
  const [lost] = target.unplaced ?? [];
  return lost === undefined ? undefined : cantPlace(lost);
}

function ipReason(
  target: Extract<Target, { kind: 'ip' }>,
  scope: ProtectedScope,
  clients: KnownClient[],
): string | undefined {
  const subnet = subnetOf(target.ip, scope);
  if (subnet)
    return `${target.ip} is inside ${subnet.network} (${subnet.cidr}), a protected network`;
  // A CIDR (unifi_block_ip takes one) is placed by overlap with each protected subnet.
  const span = target.ip.includes('/') ? ipv4Span(target.ip) : undefined;
  if (span) {
    const hit = overlappingSubnet(span, scope);
    return hit
      ? `${target.ip} overlaps ${hit.network} (${hit.cidr}), a protected network`
      : undefined;
  }
  if (ipv4(target.ip) === undefined && scope.subnets.length > 0) {
    return `${target.ip} is not an IPv4 address unifi-mcp can place, so it may belong to a protected network`;
  }
  const owner = clients.find((c) => c.ip === target.ip && clientNetwork(c, scope) !== undefined);
  return owner
    ? `${target.ip} belongs to ${clientLabel(owner)} on ${clientNetwork(owner, scope)}`
    : undefined;
}

/** Why a client the console knows is protected, or can't be placed. */
function knownClientReason(c: KnownClient, scope: ProtectedScope): string | undefined {
  const net = clientNetwork(c, scope);
  if (net !== undefined) return `client ${clientLabel(c)} is on ${net}, a protected network`;
  if (c.networkId === undefined && (c.ip === undefined || ipv4(c.ip) === undefined)) {
    return cantPlace(`client ${c.name}, which has neither a network nor an IPv4 address,`);
  }
  return undefined;
}

function clientReason(
  target: Extract<Target, { kind: 'client' }>,
  scope: ProtectedScope,
  clients: KnownClient[],
): string | undefined {
  // With nothing protected there is nothing a client could be on.
  if (scope.networkIds.size === 0) return undefined;
  const asMac = mac(target.ipOrMac);
  const asIp = asMac ? undefined : ipv4(target.ipOrMac);
  if (asMac === undefined && asIp === undefined) return cantPlace(`client "${target.ipOrMac}"`);
  const c = clients.find((k) => (asMac ? sameMac(k.mac, asMac) : k.ip === target.ipOrMac));
  if (c) return knownClientReason(c, scope);
  if (asMac) return cantPlace(`client ${target.ipOrMac}, which the console does not know,`);
  const subnet = subnetOf(target.ipOrMac, scope);
  return subnet
    ? `${target.ipOrMac} is inside ${subnet.network} (${subnet.cidr}), a protected network`
    : undefined;
}

function deviceReason(
  target: Extract<Target, { kind: 'device' }>,
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[],
): string | undefined {
  const d = findDevice(target.id, scope);
  // An unknown device could be the gateway itself.
  if (d.id === undefined) return cantPlace(`device "${target.id}", which unifi-mcp does not know,`);
  if (isIn(scope.gatewayDeviceIds, d))
    return `${d.name} is the gateway, unifi-mcp's way into the console`;
  const { behind, via } = carriedBy(d.mac, undefined, scope, clients, links);
  if (behind.length) {
    const what = describeBehind(behind, scope);
    return via ? `${d.name} feeds ${via}, which carries ${what}` : `${d.name} carries ${what}`;
  }
  if (isIn(scope.uplinkDeviceIds, d)) return `${d.name} carries clients of a protected network`;
  const lost = unplacedCarrier(d.mac, scope, clients, links);
  if (lost) return `${d.name} could be upstream of ${lost}`;
  const floating = unplacedClient(scope, clients, links);
  return floating && `${d.name} could carry ${floating}`;
}

/** Only what is there now: a client remembered on the port may have left it. */
function occupied(
  devMac: string | undefined,
  port: number,
  clients: KnownClient[],
  links: DeviceLink[],
): boolean {
  return (
    clients.some(
      (c) => c.connected !== false && sameMac(c.uplinkMac, devMac) && c.uplinkPort === port,
    ) || links.some((l) => sameMac(l.uplinkMac, devMac) && l.uplinkPort === port)
  );
}

function feedsReason(
  where: string,
  onPort: { behind: KnownClient[]; via?: string },
  scope: ProtectedScope,
): string {
  const what = describeBehind(onPort.behind, scope);
  return onPort.via
    ? `${where} feeds ${onPort.via}, which carries ${what}`
    : `${where} feeds ${what}`;
}

/** Whether a device carries protected clients: marked at load, or found down its uplink chain. */
function carriesProtected(
  d: { id?: string; mac?: string },
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[],
): boolean {
  return (
    isIn(scope.uplinkDeviceIds, d) ||
    carriedBy(d.mac, undefined, scope, clients, links).behind.length > 0
  );
}

function portReason(
  target: Extract<Target, { kind: 'port' }>,
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[],
): string | undefined {
  const d = findDevice(target.deviceId, scope);
  if (d.id === undefined) {
    return cantPlace(
      `port ${target.portIdx} on "${target.deviceId}", a device unifi-mcp does not know,`,
    );
  }
  const where = `port ${target.portIdx} on ${d.name}`;
  if (isIn(scope.gatewayDeviceIds, d))
    return `${where}: a port on the gateway, unifi-mcp's way into the console`;
  const onPort = carriedBy(d.mac, target.portIdx, scope, clients, links);
  if (onPort.behind.length) {
    return feedsReason(where, onPort, scope);
  }
  const carries = carriesProtected(d, scope, clients, links);
  const anyoneOnPort = occupied(d.mac, target.portIdx, clients, links);
  if (carries && !anyoneOnPort) {
    return `${where} has no known client and ${d.name} carries a protected network: it could be its uplink`;
  }
  if (anyoneOnPort) return undefined;
  const lost =
    unplacedCarrier(d.mac, scope, clients, links) ?? unplacedClient(scope, clients, links);
  return lost && `${where} has nothing known on it and could feed ${lost}`;
}

/**
 * Why a change to `target` could cut unifi-mcp off from the console, or
 * undefined when it can't. Pure: everything it knows comes from the scope,
 * the client list (where each client hangs, or last hung when offline) and
 * the device uplinks (`links`, from stat/device), which place a port that
 * feeds another switch or AP further down the chain. When it can't tell (an
 * address it can't place, a switch port with nothing known on it on a switch
 * that carries a protected network), it says so rather than letting the
 * change through as easy.
 */
export function touchesProtected(
  target: Target,
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[] = [],
): string | undefined {
  switch (target.kind) {
    case 'network':
      return networkReason(target, scope);
    case 'policy':
      return policyReason(target, scope);
    case 'ip':
      return ipReason(target, scope, clients);
    case 'client':
      return clientReason(target, scope, clients);
    case 'device':
      return deviceReason(target, scope, clients, links);
    case 'port':
      return portReason(target, scope, clients, links);
  }
}

/**
 * Runs a change only at the level it deserves (`links` as for
 * touchesProtected). `easy` runs at once unless the
 * target touches a protected network or the change has an `exposure`, either of
 * which raises it to `confirm`. At
 * `confirm`, a call without the literal `confirm: true` gets the preview
 * (built by `preview`, which must not write) and `run` is never called. A
 * confirmed change that was raised this way repeats the warning.
 */
export async function guarded<T>(
  args: {
    level: Guard;
    target?: Target;
    /**
     * Why the change may touch a protected network when no target can say so
     * (facts the caller couldn't place); used only if the target finds nothing.
     */
    reason?: string;
    /** What the change opens to the network or unblocks, in full sentences; raises to confirm. */
    exposure?: string;
    confirm?: true;
    preview: () => Promise<object>;
    run: () => Promise<T>;
  },
  scope: ProtectedScope,
  clients: KnownClient[],
  links: DeviceLink[] = [],
): Promise<T | GuardPreview | { result: T; warning: string }> {
  const reason =
    (args.target === undefined
      ? undefined
      : touchesProtected(args.target, scope, clients, links)) ?? args.reason;
  const cutOff = reason === undefined ? undefined : `${CUT_OFF_WARNING} ${reason}`;
  const warning = [cutOff, args.exposure].filter(Boolean).join(' ') || undefined;
  const level: Guard = warning === undefined ? args.level : 'confirm';

  if (level === 'easy') return args.run();
  // Strict: a JS caller passing "true" or 1 gets the preview, not the change.
  if (args.confirm !== true) {
    const preview = await args.preview();
    return { ...(warning === undefined ? {} : { warning }), preview, requires: 'confirm: true' };
  }
  const result = await args.run();
  if (warning === undefined) return result;
  // A result with its own `warning` is wrapped, never overwritten.
  if (
    result !== null &&
    typeof result === 'object' &&
    !Array.isArray(result) &&
    !('warning' in result)
  )
    return { ...result, warning };
  return { result, warning };
}
