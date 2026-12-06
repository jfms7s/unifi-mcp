import { UnifiApiError, describeError } from '../http/errors.js';
import type { KnownClient, LegacyApi } from './legacy.js';
import type { OfficialApi, OfficialClient, TolerantList } from './official.js';
import { sameId } from './lookup.js';
import { compact, iso } from './shape.js';
import type { Station } from './schemas.js';

/** A client the console has seen, joined with what it is doing now when it is connected. */
export interface ClientRecord {
  id: string;
  mac: string;
  name: string;
  ip?: string;
  network?: string;
  networkId?: string;
  connected: boolean;
  wired?: boolean;
  blocked: boolean;
  /** The official API's client id, which guest authorization needs. */
  officialId?: string;
  /** Official `access.type`, e.g. DEFAULT or GUEST. */
  access?: string;
  /**
   * The official list had a record with this client's MAC that unifi-mcp
   * couldn't read, so `officialId` and `access` are missing for that reason.
   */
  officialUnreadable?: true;
  firstSeen?: number;
  lastSeen?: number;
  station?: Station;
}

/** How the official client list went, for the refusal of a guest action. */
export interface OfficialClientsStatus {
  /** Set when the official client list failed (see `officialClientsNote`). */
  failed?: string;
  /** Official records the parser skipped that had no MAC, so match no client. */
  skippedWithoutMac: number;
}

export interface LoadedClients {
  records: ClientRecord[];
  /**
   * Set when the official client list failed (the records are legacy-only,
   * with no `officialId`, so guest actions can't run until it answers again)
   * or when some of its records couldn't be read.
   */
  note?: string;
  official: OfficialClientsStatus;
}

/** Why the client tools carry legacy-only records: the official list failed with a UniFi error. */
export const officialClientsNote = (error: unknown) =>
  `the official client list didn't answer (${describeError(error)}); guest actions are unavailable until it does`;

const clientRecords = (n: number) => `${n} client record${n === 1 ? '' : 's'}`;

/** For the client tools: some official records were skipped. */
export const skippedClientsNote = (n: number) =>
  `${clientRecords(n)} from the official API couldn't be read; those clients have no official id or access type, so guest actions on them are unavailable`;

/** For counts taken from the official list: the skipped records are not in them. */
export const skippedCountsNote = (n: number) =>
  `${clientRecords(n)} from the official API couldn't be read and ${n === 1 ? 'is' : 'are'} missing from these counts`;

/**
 * rest/user (everyone ever seen) + stat/sta (who is connected) + network names
 * + official ids. An official list failing with a UniFi error degrades to
 * legacy-only records and a note rather than failing every client tool; any
 * other error (a bug) is thrown. Official records the parser skipped give a
 * note too, and mark the client whose MAC they carry `officialUnreadable`.
 */
export async function loadClients(
  { legacy, official }: { legacy: LegacyApi; official: OfficialApi },
  site: { id: string; ref: string },
): Promise<LoadedClients> {
  const [stations, networks, officialResult] = await Promise.all([
    legacy.stations(site.ref),
    legacy.networkConf(site.ref),
    official.listClients(site.id).then(
      (list): { list: TolerantList<OfficialClient>; failed?: string } => ({ list }),
      (error: unknown) => {
        if (!(error instanceof UnifiApiError)) throw error;
        return { list: { records: [], skipped: [] }, failed: officialClientsNote(error) };
      },
    ),
  ]);
  const { records: officialClients, skipped: skippedRecords } = officialResult.list;
  const skippedMacs = skippedRecords.flatMap((r) =>
    r.macAddress === undefined ? [] : [r.macAddress],
  );
  const known = await legacy.knownClients(site.ref, stations);
  const byMac = new Map(stations.map((s) => [s.mac.toLowerCase(), s]));
  const networkName = new Map(networks.map((n) => [n._id, n.name]));
  const records = known.map((k: KnownClient): ClientRecord => {
    const station = byMac.get(k.mac.toLowerCase());
    const match = officialClients.find((o) => sameId(o.macAddress ?? undefined, k.mac));
    const unreadable = !match && skippedMacs.some((m) => sameId(m, k.mac));
    return {
      id: k.id,
      mac: k.mac,
      name: k.name,
      ip: k.ip,
      networkId: k.networkId,
      network: station?.network ?? (k.networkId ? networkName.get(k.networkId) : undefined),
      connected: station !== undefined,
      wired: k.wired,
      blocked: k.blocked,
      officialId: match?.id,
      access: match?.access?.type,
      ...(unreadable ? { officialUnreadable: true as const } : {}),
      firstSeen: k.firstSeen === undefined ? undefined : k.firstSeen * 1000,
      lastSeen: k.lastSeen === undefined ? undefined : k.lastSeen * 1000,
      station,
    };
  });
  const { failed } = officialResult;
  const skipped = skippedRecords.length;
  const status: OfficialClientsStatus = {
    ...(failed === undefined ? {} : { failed }),
    skippedWithoutMac: skipped - skippedMacs.length,
  };
  const note = failed ?? (skipped > 0 ? skippedClientsNote(skipped) : undefined);
  return { records, ...(note === undefined ? {} : { note }), official: status };
}

/** One compact row: no MAC, no radio detail. */
export function clientRow(c: ClientRecord) {
  const s = c.station;
  return compact({
    id: c.id,
    // A client with no name is named by its MAC; a list row must not carry one.
    name: c.name === c.mac ? '(unnamed)' : c.name,
    ip: c.ip,
    network: c.network,
    connected: c.connected,
    wired: c.wired,
    blocked: c.blocked,
    uplink: s?.last_uplink_name,
    signalDbm: s?.is_wired === false ? s.signal : undefined,
    firstSeen: iso(c.firstSeen),
    lastSeen: iso(c.lastSeen),
  });
}

/** Everything known about one client, MAC included. */
export function clientDetail(c: ClientRecord) {
  const s = c.station;
  const mbps = (kbps: number | undefined) => (kbps === undefined ? undefined : kbps / 1000);
  return compact({
    ...clientRow(c),
    mac: c.mac,
    officialId: c.officialId,
    access: c.access,
    vendor: s?.oui,
    hostname: s?.hostname,
    guest: s?.is_guest,
    essid: s?.essid,
    apMac: s?.ap_mac,
    radio: s?.radio,
    channel: s?.channel,
    rssi: s?.rssi,
    txRateMbps: mbps(s?.tx_rate),
    rxRateMbps: mbps(s?.rx_rate),
    satisfaction: s?.satisfaction,
    switchMac: s?.sw_mac,
    switchPort: s?.sw_port,
    uptimeSec: s?.uptime,
    txBytes: s?.tx_bytes,
    rxBytes: s?.rx_bytes,
  });
}
