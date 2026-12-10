import { z } from 'zod';
import { defineTool, type ToolDefinition } from '../mcp/types.js';
import { loadClients, type ClientRecord } from './clients.js';
import { parseRange, siteInput, sinceInput, untilInput } from './inputs.js';
import type { ReportInterval, ReportScope } from './legacy.js';
import { ambiguous, findClient, findDevice } from './lookup.js';
import type { OfficialDevice } from './official.js';
import { DAY_MS, READ, type ReadDeps } from './read-common.js';
import { MAX_REPORT_POINTS, downsample } from './reports.js';
import type { DpiRow, ReportRow } from './schemas.js';
import { compact, isGatewayModel, iso } from './shape.js';
import { ispMetricsReader } from './wan-tools.js';

const TOP_N = 10;

/** An AP by the official feature list; a device that lists no features is given the benefit of the doubt. */
const isAccessPoint = (d: OfficialDevice) =>
  d.features === undefined || d.features.includes('accessPoint');

const SCOPES = {
  site: {
    legacy: 'site',
    attrs: [
      'time',
      'wan-tx_bytes',
      'wan-rx_bytes',
      'wan2-tx_bytes',
      'wan2-rx_bytes',
      'wlan_bytes',
      'num_sta',
      'lan-num_sta',
      'wlan-num_sta',
    ],
  },
  ap: { legacy: 'ap', attrs: ['time', 'bytes', 'num_sta', 'tx_bytes', 'rx_bytes'] },
  client: { legacy: 'user', attrs: ['time', 'rx_bytes', 'tx_bytes'] },
  gateway: {
    legacy: 'gw',
    attrs: [
      'time',
      'mem',
      'cpu',
      'lan-rx_bytes',
      'lan-tx_bytes',
      'wan-rx_bytes',
      'wan-tx_bytes',
      'latency_avg',
    ],
  },
} as const satisfies Record<string, { legacy: ReportScope; attrs: readonly string[] }>;

type Scope = keyof typeof SCOPES;
type Point = { time: number } & Record<string, number>;

function num(row: ReportRow, key: string): number | undefined {
  const v = row[key];
  return typeof v === 'number' ? v : undefined;
}

function sum(row: ReportRow, keys: string[]): number | undefined {
  const values = keys.map((k) => num(row, k)).filter((v): v is number => v !== undefined);
  return values.length === 0 ? undefined : values.reduce((a, b) => a + b, 0);
}

/** One friendly point per row; bytes are what the bucket moved, WAN-side for the site and gateway. */
function toPoint(scope: Scope, row: ReportRow): Point {
  const wan = ['wan-rx_bytes', 'wan-tx_bytes', 'wan2-rx_bytes', 'wan2-tx_bytes'];
  const fields: Record<string, number | undefined> =
    scope === 'site'
      ? {
          bytes: sum(row, wan),
          wlanBytes: num(row, 'wlan_bytes'),
          clients: num(row, 'num_sta'),
          wiredClients: num(row, 'lan-num_sta'),
          wirelessClients: num(row, 'wlan-num_sta'),
        }
      : scope === 'ap'
        ? {
            bytes: num(row, 'bytes') ?? sum(row, ['rx_bytes', 'tx_bytes']),
            rxBytes: num(row, 'rx_bytes'),
            txBytes: num(row, 'tx_bytes'),
            clients: num(row, 'num_sta'),
          }
        : scope === 'client'
          ? {
              bytes: sum(row, ['rx_bytes', 'tx_bytes']),
              rxBytes: num(row, 'rx_bytes'),
              txBytes: num(row, 'tx_bytes'),
            }
          : {
              bytes: sum(row, wan.slice(0, 2)),
              wanRxBytes: num(row, 'wan-rx_bytes'),
              wanTxBytes: num(row, 'wan-tx_bytes'),
              lanRxBytes: num(row, 'lan-rx_bytes'),
              lanTxBytes: num(row, 'lan-tx_bytes'),
              latencyMs: num(row, 'latency_avg'),
              cpuPct: num(row, 'cpu'),
              memoryPct: num(row, 'mem'),
            };
  return { time: row.time, ...compact(fields) } as Point;
}

/** 5-minute buckets are kept about a day; a week reads best hourly, longer by the day. */
function pickInterval(spanMs: number): ReportInterval {
  return spanMs <= 2 * DAY_MS ? '5minutes' : spanMs <= 31 * DAY_MS ? 'hourly' : 'daily';
}

interface Count {
  rx: number;
  tx: number;
  cat?: number;
}

function addTo(map: Map<number, Count>, id: number, rx: number, tx: number, cat?: number) {
  const have = map.get(id) ?? { rx: 0, tx: 0, cat };
  map.set(id, { rx: have.rx + rx, tx: have.tx + tx, cat: have.cat ?? cat });
}

/** Sums DPI rows by raw application id and by category. */
function tally(rows: DpiRow[]) {
  const apps = new Map<number, Count>();
  const cats = new Map<number, Count>();
  for (const row of rows) {
    for (const a of row.by_app ?? []) addTo(apps, a.app ?? 0, a.rx_bytes, a.tx_bytes, a.cat);
    for (const c of row.by_cat ?? []) addTo(cats, c.cat, c.rx_bytes, c.tx_bytes);
  }
  return { apps, cats };
}

const topByBytes = (map: Map<number, Count>) =>
  [...map.entries()].sort(([, a], [, b]) => b.rx + b.tx - (a.rx + a.tx)).slice(0, TOP_N);

type Site = Awaited<ReturnType<ReadDeps['sites']['resolve']>>;
type AmbiguousReply = ReturnType<typeof ambiguous>;
type Target = { name: string; mac: string };
/** Either the lookup is settled (maybe with a target and a note) or the caller gets the candidates back. */
type Resolution = { target?: Target; note?: string } | { reply: AmbiguousReply };

interface ReportArgs {
  scope: Scope;
  device?: string;
  client?: string;
}

function checkReportArgs({ scope, device, client }: ReportArgs): void {
  if (device !== undefined && scope !== 'ap' && scope !== 'gateway') {
    throw new Error(`device is only for scope ap or gateway, not ${scope}`);
  }
  if (client !== undefined && scope !== 'client') {
    throw new Error(`client is only for scope client, not ${scope}`);
  }
}

const names = (items: Array<{ name: string }>) => items.map((i) => i.name);

/** Refuses a device that is the wrong kind for the scope, naming the ones that fit. */
function checkDeviceKind(
  scope: Scope,
  found: OfficialDevice,
  devices: OfficialDevice[],
  gateways: OfficialDevice[],
): void {
  if (scope === 'gateway' && !gateways.includes(found)) {
    throw new Error(
      `${found.name} is not a gateway; the gateways are: ${names(gateways).join(', ') || 'none'}`,
    );
  }
  if (scope === 'ap' && !isAccessPoint(found)) {
    const aps = names(devices.filter(isAccessPoint));
    throw new Error(
      `${found.name} is not an access point; the access points are: ${aps.join(', ') || 'none'}`,
    );
  }
}

async function resolveDeviceTarget(
  deps: ReadDeps,
  site: Site,
  scope: Scope,
  device: string | undefined,
): Promise<Resolution> {
  if (scope === 'ap' && device === undefined) throw new Error('scope ap needs a device');
  const devices = await deps.official.listDevices(site.id);
  const gateways = devices.filter((d) => isGatewayModel(d.model));
  if (device === undefined) {
    if (scope === 'gateway' && gateways.length > 1) {
      // Several gateways report side by side; mixing their series would be meaningless.
      throw new Error(
        `This site has ${gateways.length} gateways; pick one with device: ${names(gateways).join(', ')}`,
      );
    }
    return {};
  }
  const match = findDevice(devices, device);
  if ('none' in match) throw new Error(`No device matches "${device}"`);
  if ('ambiguous' in match) {
    return {
      reply: ambiguous(device, match.ambiguous, (d) => ({
        id: d.id,
        name: d.name,
        model: d.model,
      })),
    };
  }
  checkDeviceKind(scope, match.found, devices, gateways);
  return { target: { name: match.found.name, mac: match.found.macAddress } };
}

type ClientLookup = { client: ClientRecord; note?: string } | { reply: AmbiguousReply };

/** The one client a query names, or the candidates when it names several. */
async function lookupClient(deps: ReadDeps, site: Site, query: string): Promise<ClientLookup> {
  const loaded = await loadClients(deps, site);
  const match = findClient(loaded.records, query);
  if ('none' in match) throw new Error(`No client matches "${query}"`);
  if ('ambiguous' in match) {
    return {
      reply: ambiguous(query, match.ambiguous, (c) => ({ id: c.id, name: c.name, ip: c.ip })),
    };
  }
  return { client: match.found, note: loaded.note };
}

async function resolveClientTarget(
  deps: ReadDeps,
  site: Site,
  query: string | undefined,
): Promise<Resolution> {
  if (query === undefined) throw new Error('scope client needs a client');
  const looked = await lookupClient(deps, site, query);
  if ('reply' in looked) return looked;
  return { target: { name: looked.client.name, mac: looked.client.mac }, note: looked.note };
}

function resolveTarget(
  deps: ReadDeps,
  site: Site,
  args: ReportArgs,
): Promise<Resolution> | Resolution {
  if (args.scope === 'ap' || args.scope === 'gateway') {
    return resolveDeviceTarget(deps, site, args.scope, args.device);
  }
  if (args.scope === 'client') return resolveClientTarget(deps, site, args.client);
  return {};
}

/** The report rows of the range, for the target's MAC when there is one, oldest first. */
function rowsFor(
  rows: ReportRow[],
  range: { from: number; to: number },
  target: Target | undefined,
): ReportRow[] {
  const mac = target?.mac.toLowerCase();
  return rows
    .filter((r) => r.time >= range.from && r.time <= range.to)
    .filter((r) => mac === undefined || String(r.oid ?? '').toLowerCase() === mac)
    .sort((x, y) => x.time - y.time);
}

async function trafficReport(
  deps: ReadDeps,
  now: () => number,
  a: {
    scope: string;
    device?: string;
    client?: string;
    interval?: string;
    since?: string;
    until?: string;
    site?: string;
  },
) {
  const scope = a.scope as Scope;
  const site = await deps.sites.resolve(a.site);
  const range = parseRange(a.since, a.until, '24h', now());
  checkReportArgs({ scope, device: a.device, client: a.client });
  const resolved = await resolveTarget(deps, site, { scope, device: a.device, client: a.client });
  if ('reply' in resolved) return resolved.reply;

  const chosen = (a.interval as ReportInterval | undefined) ?? pickInterval(range.to - range.from);
  const cfg = SCOPES[scope];
  const rows = await deps.legacy.report(
    site.ref,
    chosen,
    cfg.legacy,
    { start: range.from, end: range.to },
    [...cfg.attrs],
  );
  const mine = rowsFor(rows, range, resolved.target);
  const points = downsample(
    mine.map((r) => toPoint(scope, r)),
    MAX_REPORT_POINTS,
  );
  return compact({
    site: site.name,
    scope,
    target: resolved.target && { name: resolved.target.name },
    interval: chosen,
    range: { from: iso(range.from), to: iso(range.to) },
    downsampled: points.length < mine.length ? { from: mine.length, to: points.length } : undefined,
    points: points.map(({ time, ...rest }) => ({ time: iso(time), ...rest })),
    note: resolved.note,
  });
}

type Catalogue = Map<number, string>;
type Names = { names: Array<{ id: number; name: string }> | undefined };

/** A catalogue that failed to load is `undefined` rather than an error: ids then show raw. */
const settle = (p: Promise<Array<{ id: number; name: string }>>): Promise<Names> =>
  p.then(
    (n) => ({ names: n }),
    () => ({ names: undefined }),
  );

const toCatalogue = (n: Names): Catalogue => new Map((n.names ?? []).map((e) => [e.id, e.name]));

const bytesOf = (c: Count) => c.rx + c.tx;

/** The id may be the catalogue id or carry the category in its high 16 bits; try it raw, then decoded. */
function catalogueIdOf(appName: Catalogue, raw: number): number | undefined {
  if (appName.has(raw)) return raw;
  return appName.has(raw & 0xffff) ? raw & 0xffff : undefined;
}

/** Merges raw DPI app ids that name the same catalogue entry; the biggest ten, biggest first. */
function topApplications(apps: Map<number, Count>, appName: Catalogue) {
  const resolved = new Map<string, Count & { name: string }>();
  for (const [raw, c] of apps) {
    const catalogueId = catalogueIdOf(appName, raw);
    const key = catalogueId === undefined ? `raw:${raw}` : `id:${catalogueId}`;
    const have = resolved.get(key);
    resolved.set(key, {
      name: catalogueId === undefined ? `app ${raw}` : (appName.get(catalogueId) as string),
      rx: (have?.rx ?? 0) + c.rx,
      tx: (have?.tx ?? 0) + c.tx,
      cat: have?.cat ?? c.cat,
    });
  }
  return [...resolved.values()].sort((x, y) => bytesOf(y) - bytesOf(x)).slice(0, TOP_N);
}

function dpiNote(rows: DpiRow[], catalogueRead: boolean, clientNote: string | undefined) {
  const noData = rows.every((r) => !r.by_app?.length && !r.by_cat?.length);
  return (
    [
      noData
        ? 'The console returned no DPI data (DPI may be off, or nothing has been classified yet)'
        : undefined,
      catalogueRead
        ? undefined
        : 'The DPI catalogue could not be read, so unnamed ids show as app <id> or category <id>',
      clientNote,
    ]
      .filter(Boolean)
      .join('; ') || undefined
  );
}

type DpiScope = { rows: DpiRow[]; target?: string; note?: string } | { reply: AmbiguousReply };

/** The DPI rows for the whole site, or for the one client the query names. */
async function loadDpiRows(
  deps: ReadDeps,
  site: Site,
  query: string | undefined,
): Promise<DpiScope> {
  if (query === undefined) return { rows: await deps.legacy.siteDpi(site.ref) };
  const looked = await lookupClient(deps, site, query);
  if ('reply' in looked) return looked;
  const { client } = looked;
  const mac = client.mac.toLowerCase();
  const rows = (await deps.legacy.stationDpi(site.ref, [client.mac])).filter(
    (r) => r.mac?.toLowerCase() === mac,
  );
  return { rows, target: client.name, note: looked.note };
}

async function topApps(deps: ReadDeps, a: { client?: string; site?: string }) {
  const site = await deps.sites.resolve(a.site);
  const dpi = await loadDpiRows(deps, site, a.client);
  if ('reply' in dpi) return dpi.reply;
  const { apps, cats } = tally(dpi.rows);
  const [appNames, catNames] = await Promise.all([
    settle(deps.official.listDpiApps()),
    settle(deps.official.listDpiCategories()),
  ]);
  const catName = toCatalogue(catNames);
  const catalogueRead = appNames.names !== undefined && catNames.names !== undefined;
  return compact({
    site: site.name,
    scope: dpi.target === undefined ? 'site' : 'client',
    client: dpi.target,
    apps: topApplications(apps, toCatalogue(appNames)).map((c) =>
      compact({
        name: c.name,
        category: c.cat === undefined ? undefined : (catName.get(c.cat) ?? `category ${c.cat}`),
        bytes: bytesOf(c),
        rxBytes: c.rx,
        txBytes: c.tx,
      }),
    ),
    categories: topByBytes(cats).map(([id, c]) => ({
      name: catName.get(id) ?? `category ${id}`,
      bytes: bytesOf(c),
      rxBytes: c.rx,
      txBytes: c.tx,
    })),
    note: dpiNote(dpi.rows, catalogueRead, dpi.note),
  });
}

export function createMetricsTools(deps: ReadDeps): ToolDefinition[] {
  const { sitemanager } = deps;
  const now = deps.now ?? Date.now;

  const tools: ToolDefinition[] = [
    defineTool({
      name: 'unifi_traffic_report',
      description:
        "Traffic and client counts over time from the console's own reports, for the whole site, one AP (device), one client, or the gateway (with WAN latency, CPU, memory). Interval 5minutes, hourly or daily (default by range). At most 200 points: longer series are averaged per bucket, first and last kept. Bytes are per bucket of the chosen interval.",
      inputSchema: {
        scope: z
          .enum(['site', 'ap', 'client', 'gateway'])
          .describe('What to report on; ap needs device, client needs client'),
        device: z
          .string()
          .min(1)
          .optional()
          .describe(
            'AP name, MAC, IP or id (scope ap; must be an access point), or the gateway (scope gateway; needed when the site has several)',
          ),
        client: z
          .string()
          .min(1)
          .optional()
          .describe('Client name, MAC, IP or id (scope client only)'),
        interval: z
          .enum(['5minutes', 'hourly', 'daily'])
          .optional()
          .describe('Bucket size; default 5minutes up to 2 days, hourly up to 31 days, else daily'),
        since: sinceInput,
        until: untilInput,
        site: siteInput,
      },
      annotations: READ,
      handler: (a) => trafficReport(deps, now, a),
    }),

    defineTool({
      name: 'unifi_top_apps',
      description:
        'Top 10 applications and categories by traffic (deep packet inspection), for the whole site or one client. Ids are named from the official DPI catalogue; an id it lacks shows as "app <id>". Empty when the console has no DPI data.',
      inputSchema: {
        client: z
          .string()
          .min(1)
          .optional()
          .describe('Client name, MAC, IP or id; omit for the whole site'),
        site: siteInput,
      },
      annotations: READ,
      handler: (a) => topApps(deps, a),
    }),
  ];

  if (sitemanager) {
    const ispMetrics = ispMetricsReader(deps);
    tools.push(
      defineTool({
        name: 'unifi_isp_metrics',
        description:
          'ISP latency, packet loss, uptime and downtime over a range (default 24 h) from Site Manager: 5-minute data up to a day, hourly beyond. Only available with a Site Manager key.',
        inputSchema: { since: sinceInput, until: untilInput },
        annotations: READ,
        handler: async ({ since, until }) => ispMetrics(parseRange(since, until, '24h', now())),
      }),
    );
  }
  return tools;
}
