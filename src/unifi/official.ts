import type { z } from 'zod';
import { UnifiApiError } from '../http/errors.js';
import type { QueryParams, UnifiHttpClient } from '../http/client.js';
import {
  aclRuleSchema,
  anyObjectSchema,
  createdSchema,
  deviceStatsSchema,
  dnsPolicySchema,
  dpiNameSchema,
  firewallPolicySchema,
  firewallZoneSchema,
  fullObjectSchema,
  namedObjectSchema,
  officialClientSchema,
  officialDeviceSchema,
  officialNetworkSchema,
  officialPage,
  officialPageEnvelope,
  policyOrderingSchema,
  trafficListSchema,
  wanSchema,
  wifiBroadcastSchema,
  type AclRule,
  type AnyObject,
  type DeviceStats,
  type DnsPolicy,
  type DpiName,
  type FirewallPolicy,
  type FirewallZone,
  type FullObject,
  type NamedObject,
  type OfficialClient,
  type OfficialDevice,
  type OfficialNetwork,
  type PolicyOrdering,
  type TrafficList,
  type Voucher,
  type Wan,
  type WifiBroadcast,
  voucherCreationSchema,
  voucherDeletionSchema,
  voucherSchema,
} from './schemas.js';

export type {
  AclRule,
  AnyObject,
  DeviceStats,
  DnsPolicy,
  DpiName,
  FirewallPolicy,
  FirewallZone,
  FullObject,
  NamedObject,
  OfficialClient,
  OfficialDevice,
  OfficialNetwork,
  PolicyOrdering,
  TrafficList,
  Voucher,
  Wan,
  WifiBroadcast,
};

/** The firewall objects the official API creates, updates and deletes by id. */
export type FirewallObjectKind = 'policy' | 'zone' | 'acl' | 'dns' | 'traffic-list';

const FIREWALL_PATHS: Record<FirewallObjectKind, string> = {
  policy: '/firewall/policies',
  zone: '/firewall/zones',
  acl: '/acl-rules',
  dns: '/dns/policies',
  'traffic-list': '/traffic-matching-lists',
};

/** A zone pair's user-defined policies, by id, around the system-defined ones. */
export interface PolicyOrder {
  beforeSystemDefined: string[];
  afterSystemDefined: string[];
}

/** A record the schema rejected: only the id and MAC, when they are strings. */
export interface SkippedRecord {
  id?: string;
  macAddress?: string;
}

/** The records that parsed, and what is known of the ones that didn't. */
export interface TolerantList<T> {
  records: T[];
  skipped: SkippedRecord[];
}

export interface OfficialApi {
  listDevices(siteId: string): Promise<OfficialDevice[]>;
  deviceStats(siteId: string, deviceId: string): Promise<DeviceStats>;
  /** Records the schema rejects are skipped, not fatal; see `skipped`. */
  listClients(siteId: string): Promise<TolerantList<OfficialClient>>;
  listNetworks(siteId: string): Promise<OfficialNetwork[]>;
  listWifi(siteId: string): Promise<WifiBroadcast[]>;
  listWans(siteId: string): Promise<Wan[]>;
  listVpnServers(siteId: string): Promise<NamedObject[]>;
  listS2sTunnels(siteId: string): Promise<NamedObject[]>;
  listDpiApps(): Promise<DpiName[]>;
  listDpiCategories(): Promise<DpiName[]>;
  listAcl(siteId: string): Promise<AclRule[]>;
  listDnsPolicies(siteId: string): Promise<DnsPolicy[]>;
  listTrafficLists(siteId: string): Promise<TrafficList[]>;
  /** Rejects with a `zbf-disabled` error while Zone-Based Firewall is off. */
  listFirewallZones(siteId: string): Promise<FirewallZone[]>;
  /** Rejects with a `zbf-disabled` error while Zone-Based Firewall is off. */
  listFirewallPolicies(siteId: string): Promise<FirewallPolicy[]>;
  /** Ordering is per zone pair; the console needs both zone ids. */
  firewallOrdering(
    siteId: string,
    zones: { sourceZoneId: string; destinationZoneId: string },
  ): Promise<PolicyOrdering>;

  // ---- writes: callers go through guard.ts ----
  /** Guest authorize/unauthorize; resolves to the console's answer, unparsed. */
  clientAction(siteId: string, clientId: string, body: ClientActionBody): Promise<unknown>;
  deviceAction(siteId: string, deviceId: string, action: 'RESTART'): Promise<void>;
  portAction(
    siteId: string,
    deviceId: string,
    portIdx: number,
    action: 'POWER_CYCLE',
  ): Promise<void>;
  adoptDevice(siteId: string, macAddress: string): Promise<void>;
  /** The console resets an online device to factory defaults. */
  unadoptDevice(siteId: string, deviceId: string): Promise<void>;

  /** The whole network, every field kept, for a GET-merge-PUT update. */
  getNetwork(siteId: string, networkId: string): Promise<FullObject>;
  /** Resolves to the console's answer (the new network), unparsed. */
  createNetwork(siteId: string, body: object): Promise<unknown>;
  /** The official PUT replaces the network: send the whole object. */
  updateNetwork(siteId: string, networkId: string, body: object): Promise<void>;
  deleteNetwork(siteId: string, networkId: string): Promise<void>;
  /** The whole broadcast, passphrase included: never return it as is. */
  getWifi(siteId: string, wifiId: string): Promise<FullObject>;
  createWifi(siteId: string, body: object): Promise<unknown>;
  /** The official PUT replaces the broadcast: send the whole object. */
  updateWifi(siteId: string, wifiId: string, body: object): Promise<void>;
  deleteWifi(siteId: string, wifiId: string): Promise<void>;
  /** A firewall object whole, every field kept, for a GET-merge-PUT update. */
  getFirewallObject(siteId: string, kind: FirewallObjectKind, id: string): Promise<AnyObject>;
  /** Resolves to the new object's id; an answer without one is endpoint-changed. */
  createFirewallObject(siteId: string, kind: FirewallObjectKind, body: object): Promise<string>;
  /** The official PUT replaces the object: send the whole thing. */
  updateFirewallObject(
    siteId: string,
    kind: FirewallObjectKind,
    id: string,
    body: object,
  ): Promise<void>;
  deleteFirewallObject(siteId: string, kind: FirewallObjectKind, id: string): Promise<void>;
  /** Replaces a zone pair's user-defined order: every user-defined policy, exactly once. */
  reorderFirewallPolicies(
    siteId: string,
    zones: { sourceZoneId: string; destinationZoneId: string },
    order: PolicyOrder,
  ): Promise<void>;
  /** `filter` uses the official filter syntax, e.g. `expired.eq(true)`. */
  listVouchers(siteId: string, filter?: string): Promise<Voucher[]>;
  createVouchers(siteId: string, body: VoucherRequest): Promise<Voucher[]>;
  deleteVoucher(siteId: string, voucherId: string): Promise<number | undefined>;
  /** Deletes every voucher `filter` matches; the console requires a filter. */
  deleteVouchers(siteId: string, filter: string): Promise<number | undefined>;
}

/** `Hotspot voucher creation request` in the Network API spec. */
export interface VoucherRequest {
  name: string;
  timeLimitMinutes: number;
  count?: number;
  authorizedGuestLimit?: number;
  dataUsageLimitMBytes?: number;
  rxRateLimitKbps?: number;
  txRateLimitKbps?: number;
}

/** `Guest access (un)authorization request` in the Network API spec. */
export type ClientActionBody =
  | {
      action: 'AUTHORIZE_GUEST_ACCESS';
      timeLimitMinutes?: number;
      dataUsageLimitMBytes?: number;
      rxRateLimitKbps?: number;
      txRateLimitKbps?: number;
    }
  | { action: 'UNAUTHORIZE_GUEST_ACCESS' };

const PAGE_SIZE = 200;

/** How many skipped ids the stderr line names before it stops. */
const LOGGED_IDS = 10;

function skippedRecord(raw: unknown): SkippedRecord {
  if (typeof raw !== 'object' || raw === null) return {};
  const { id, macAddress } = raw as Record<string, unknown>;
  return {
    ...(typeof id === 'string' ? { id } : {}),
    ...(typeof macAddress === 'string' ? { macAddress } : {}),
  };
}

/** One stderr line: the count and the ids, never any other record content. */
function skippedLog(path: string, noun: string, kept: number, skipped: SkippedRecord[]): string {
  const ids = skipped.flatMap((r) => (r.id === undefined ? [] : [r.id]));
  const named = ids.slice(0, LOGGED_IDS).join(', ');
  const more = ids.length > LOGGED_IDS ? `, and ${ids.length - LOGGED_IDS} more` : '';
  const which = ids.length === 0 ? '' : ` (ids: ${named}${more})`;
  return `unifi-mcp: GET ${path} skipped ${skipped.length} of ${kept + skipped.length} ${noun} records that lack fields unifi-mcp reads${which}`;
}

function changed(path: string, detail: string): UnifiApiError {
  return new UnifiApiError({ kind: 'endpoint-changed', method: 'GET', path, detail });
}

async function getParsed<T>(
  client: UnifiHttpClient,
  path: string,
  schema: z.ZodType<T>,
  query?: QueryParams,
): Promise<T> {
  const raw = await client.request('official', 'GET', path, { query });
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw changed(path, 'the response no longer has the fields unifi-mcp reads');
  return parsed.data;
}

/** Follows offset/limit until `totalCount` is reached; an empty page also ends it. */
async function listAll<T extends z.ZodType>(
  client: UnifiHttpClient,
  path: string,
  item: T,
  filter?: string,
): Promise<z.infer<T>[]> {
  const schema = officialPage(item);
  const all: z.infer<T>[] = [];
  for (;;) {
    const query = { offset: all.length, limit: PAGE_SIZE, ...(filter ? { filter } : {}) };
    const page = await getParsed(client, path, schema, query);
    all.push(...page.data);
    if (page.data.length === 0 || all.length >= page.totalCount) return all;
  }
}

/** Splits one page into the records the schema accepts and the ones it rejects. */
function sortPage<T extends z.ZodType>(
  data: unknown[],
  item: T,
  records: z.infer<T>[],
  skipped: SkippedRecord[],
): void {
  for (const raw of data) {
    const parsed = item.safeParse(raw);
    if (parsed.success) records.push(parsed.data as z.infer<T>);
    else skipped.push(skippedRecord(raw));
  }
}

/**
 * Like `listAll`, but each record is checked on its own: one the schema rejects
 * is skipped instead of failing the whole list, and its id and MAC are kept
 * when they are strings. A page without the paging envelope, or a non-empty
 * list (all pages) none of whose records parse, is still endpoint-changed.
 * Skipped records are logged to stderr once per call, by id only.
 */
async function listSkippingBad<T extends z.ZodType>(
  client: UnifiHttpClient,
  path: string,
  item: T,
  noun: string,
): Promise<TolerantList<z.infer<T>>> {
  const records: z.infer<T>[] = [];
  const skipped: SkippedRecord[] = [];
  let offset = 0;
  for (;;) {
    const page = await getParsed(client, path, officialPageEnvelope, { offset, limit: PAGE_SIZE });
    sortPage(page.data, item, records, skipped);
    offset += page.data.length;
    if (page.data.length === 0 || offset >= page.totalCount) break;
  }
  if (records.length === 0 && skipped.length > 0)
    throw changed(path, 'no record has the fields unifi-mcp reads');
  if (skipped.length > 0) console.error(skippedLog(path, noun, records.length, skipped));
  return { records, skipped };
}

async function sendRaw(
  client: UnifiHttpClient,
  method: 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
  query?: QueryParams,
): Promise<unknown> {
  return client.request('official', method, path, {
    ...(body === undefined ? {} : { body }),
    ...(query === undefined ? {} : { query }),
  });
}

/** A write whose answer unifi-mcp reads: a missing used field is endpoint-changed. */
async function sendParsed<T>(
  client: UnifiHttpClient,
  method: 'POST' | 'PUT' | 'DELETE',
  path: string,
  schema: z.ZodType<T>,
  opts: { body?: unknown; query?: QueryParams } = {},
): Promise<T> {
  const raw = await sendRaw(client, method, path, opts.body, opts.query);
  const parsed = schema.safeParse(raw ?? {});
  if (!parsed.success) {
    throw new UnifiApiError({
      kind: 'endpoint-changed',
      method,
      path,
      detail: 'the response no longer has the fields unifi-mcp reads',
    });
  }
  return parsed.data;
}

const site = (siteId: string, rest: string) => `/v1/sites/${encodeURIComponent(siteId)}${rest}`;
const device = (siteId: string, deviceId: string, rest = '') =>
  site(siteId, `/devices/${encodeURIComponent(deviceId)}${rest}`);

export function createOfficialApi(client: UnifiHttpClient): OfficialApi {
  const get = <T>(path: string, schema: z.ZodType<T>, query?: QueryParams) =>
    getParsed(client, path, schema, query);
  const list = <T extends z.ZodType>(path: string, item: T, filter?: string) =>
    listAll(client, path, item, filter);
  const send = (
    method: 'POST' | 'PUT' | 'DELETE',
    path: string,
    body?: unknown,
    query?: QueryParams,
  ) => sendRaw(client, method, path, body, query);

  const network = (s: string, n: string) => site(s, `/networks/${encodeURIComponent(n)}`);
  const wifi = (s: string, w: string) => site(s, `/wifi/broadcasts/${encodeURIComponent(w)}`);
  const vouchers = (s: string) => site(s, '/hotspot/vouchers');
  const firewallObject = (s: string, kind: FirewallObjectKind, id: string) =>
    site(s, `${FIREWALL_PATHS[kind]}/${encodeURIComponent(id)}`);

  return {
    listDevices: (s) => list(site(s, '/devices'), officialDeviceSchema),
    deviceStats: (s, d) =>
      get(site(s, `/devices/${encodeURIComponent(d)}/statistics/latest`), deviceStatsSchema),
    listClients: (s) =>
      listSkippingBad(client, site(s, '/clients'), officialClientSchema, 'client'),
    listNetworks: (s) => list(site(s, '/networks'), officialNetworkSchema),
    listWifi: (s) => list(site(s, '/wifi/broadcasts'), wifiBroadcastSchema),
    listWans: (s) => list(site(s, '/wans'), wanSchema),
    listVpnServers: (s) => list(site(s, '/vpn/servers'), namedObjectSchema),
    listS2sTunnels: (s) => list(site(s, '/vpn/site-to-site-tunnels'), namedObjectSchema),
    listDpiApps: () => list('/v1/dpi/applications', dpiNameSchema),
    listDpiCategories: () => list('/v1/dpi/categories', dpiNameSchema),
    listAcl: (s) => list(site(s, '/acl-rules'), aclRuleSchema),
    listDnsPolicies: (s) => list(site(s, '/dns/policies'), dnsPolicySchema),
    listTrafficLists: (s) => list(site(s, '/traffic-matching-lists'), trafficListSchema),
    listFirewallZones: (s) => list(site(s, '/firewall/zones'), firewallZoneSchema),
    listFirewallPolicies: (s) => list(site(s, '/firewall/policies'), firewallPolicySchema),
    firewallOrdering: (s, zones) =>
      get(site(s, '/firewall/policies/ordering'), policyOrderingSchema, {
        sourceFirewallZoneId: zones.sourceZoneId,
        destinationFirewallZoneId: zones.destinationZoneId,
      }),

    clientAction: (s, c, body) =>
      send('POST', site(s, `/clients/${encodeURIComponent(c)}/actions`), body),
    async deviceAction(s, d, action) {
      await send('POST', device(s, d, '/actions'), { action });
    },
    async portAction(s, d, portIdx, action) {
      await send('POST', device(s, d, `/interfaces/ports/${portIdx}/actions`), { action });
    },
    async adoptDevice(s, macAddress) {
      await send('POST', site(s, '/devices'), { macAddress, ignoreDeviceLimit: false });
    },
    async unadoptDevice(s, d) {
      await send('DELETE', device(s, d));
    },

    getNetwork: (s, n) => get(network(s, n), fullObjectSchema),
    createNetwork: (s, body) => send('POST', site(s, '/networks'), body),
    async updateNetwork(s, n, body) {
      await send('PUT', network(s, n), body);
    },
    async deleteNetwork(s, n) {
      await send('DELETE', network(s, n));
    },
    getWifi: (s, w) => get(wifi(s, w), fullObjectSchema),
    createWifi: (s, body) => send('POST', site(s, '/wifi/broadcasts'), body),
    async updateWifi(s, w, body) {
      await send('PUT', wifi(s, w), body);
    },
    async deleteWifi(s, w) {
      await send('DELETE', wifi(s, w));
    },
    getFirewallObject: (s, kind, id) => get(firewallObject(s, kind, id), anyObjectSchema),
    async createFirewallObject(s, kind, body) {
      return (
        await sendParsed(client, 'POST', site(s, FIREWALL_PATHS[kind]), createdSchema, { body })
      ).id;
    },
    async updateFirewallObject(s, kind, id, body) {
      await send('PUT', firewallObject(s, kind, id), body);
    },
    async deleteFirewallObject(s, kind, id) {
      await send('DELETE', firewallObject(s, kind, id));
    },
    async reorderFirewallPolicies(s, zones, order) {
      await send(
        'PUT',
        site(s, '/firewall/policies/ordering'),
        { orderedFirewallPolicyIds: order },
        {
          sourceFirewallZoneId: zones.sourceZoneId,
          destinationFirewallZoneId: zones.destinationZoneId,
        },
      );
    },
    listVouchers: (s, filter) => list(vouchers(s), voucherSchema, filter),
    async createVouchers(s, body) {
      return (await sendParsed(client, 'POST', vouchers(s), voucherCreationSchema, { body }))
        .vouchers;
    },
    async deleteVoucher(s, v) {
      const path = `${vouchers(s)}/${encodeURIComponent(v)}`;
      return (await sendParsed(client, 'DELETE', path, voucherDeletionSchema)).vouchersDeleted;
    },
    async deleteVouchers(s, filter) {
      return (
        await sendParsed(client, 'DELETE', vouchers(s), voucherDeletionSchema, {
          query: { filter },
        })
      ).vouchersDeleted;
    },
  };
}
