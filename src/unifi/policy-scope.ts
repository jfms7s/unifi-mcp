// Where a zone policy reaches, for the guard: the networks and addresses each
// side can match (R14, R19). A side that is a zone alone matches every network
// in the zone; a filter the code can place narrows it; anything else falls back
// to the whole zone (the zone bounds every filter) or, when even the zone is
// unknown, is reported as unplaced so the change leans to confirm.

import { z } from 'zod';
import type { Target } from './guard.js';
import type { FirewallZone, TrafficList } from './official.js';
import { policyFilterSchema } from './schemas.js';
import { itemAddress } from './write-tools/firewall-common.js';

export interface FirewallContext {
  zones: FirewallZone[];
  trafficLists: TrafficList[];
  /** The console's networks; with the zones' networkIds, what a NETWORK filter may name. */
  networks?: Array<{ id: string }>;
}

/** One policy as given (from the console or a caller): its two sides, unchecked. */
export interface PolicySides {
  source?: unknown;
  destination?: unknown;
}

export type PolicyTarget = Extract<Target, { kind: 'policy' }>;

interface Placed {
  networkIds: string[];
  addresses: string[];
  unplaced: string[];
}

const sideSchema = z.object({ zoneId: z.string(), trafficFilter: z.unknown().optional() });

type ListItem = TrafficList['items'][number];
type IpFilter = NonNullable<z.infer<typeof policyFilterSchema>['ipAddressFilter']>;

const wholeZone = (zone: FirewallZone): Placed => ({
  networkIds: [...zone.networkIds],
  addresses: [],
  unplaced: [],
});

const unplacedOnly = (message: string): Placed => ({
  networkIds: [],
  addresses: [],
  unplaced: [message],
});

/** A NETWORK filter's ids: those the console has, the rest unplaced (never a pass). */
function placeNetworks(
  ids: string[],
  zone: FirewallZone,
  label: string,
  ctx: FirewallContext,
): Placed {
  // An empty filter names nothing to narrow by: the zone bounds it.
  if (ids.length === 0) return wholeZone(zone);
  // An id the console doesn't have (a name, a typo) could stand for anything: never a pass.
  const known = new Set([
    ...ctx.zones.flatMap((z) => z.networkIds),
    ...(ctx.networks ?? []).map((n) => n.id),
  ]);
  const placed: Placed = { networkIds: [], addresses: [], unplaced: [] };
  for (const id of ids) {
    if (known.has(id)) placed.networkIds.push(id);
    else
      placed.unplaced.push(`the policy's ${label} network ${id}, which the console does not have,`);
  }
  return placed;
}

/** The items an IP filter names, an unplaced message when its list can't be read, or undefined for the whole zone. */
function filterItems(
  filter: IpFilter,
  label: string,
  ctx: FirewallContext,
): { items: ListItem[] } | { unplaced: string } | undefined {
  if (filter.type === 'IP_ADDRESSES') return filter.items ? { items: filter.items } : undefined;
  if (filter.type !== 'TRAFFIC_MATCHING_LIST') return undefined;
  const id = filter.trafficMatchingListId;
  const list = ctx.trafficLists.find((l) => l.id === id);
  if (list?.type === 'IPV4_ADDRESSES') return { items: list.items };
  return {
    unplaced: list
      ? `the policy's ${label} traffic matching list "${list.name}" (${list.type}),`
      : `the policy's ${label} traffic matching list ${id ?? '(none named)'}, which unifi-mcp can't find,`,
  };
}

function placeAddresses(
  filter: IpFilter,
  zone: FirewallZone,
  label: string,
  ctx: FirewallContext,
): Placed {
  const found = filterItems(filter, label, ctx);
  if (!found) return wholeZone(zone);
  if ('unplaced' in found) return unplacedOnly(found.unplaced);
  const { items } = found;
  // As with an empty NETWORK filter (and an open ACL endpoint): no items, the whole zone.
  if (items.length === 0) return wholeZone(zone);
  const placed: Placed = { networkIds: [], addresses: [], unplaced: [] };
  for (const [i, address] of items.map(itemAddress).entries()) {
    if (address === undefined) {
      placed.unplaced.push(`the policy's ${label} match ${JSON.stringify(items[i])}`);
    } else placed.addresses.push(address);
  }
  return placed;
}

function placeFilter(
  raw: unknown,
  zone: FirewallZone,
  label: string,
  ctx: FirewallContext,
): Placed {
  if (raw == null) return wholeZone(zone);
  const filter = policyFilterSchema.safeParse(raw);
  if (!filter.success) return wholeZone(zone);
  const { type, networkFilter, ipAddressFilter } = filter.data;
  if (type === 'NETWORK' && networkFilter && !networkFilter.matchOpposite) {
    return placeNetworks(networkFilter.networkIds, zone, label, ctx);
  }
  if (type !== 'IP_ADDRESS' || !ipAddressFilter || ipAddressFilter.matchOpposite) {
    // MAC, port, region, VPN, domain, app or an opposite match: somewhere in the zone.
    return wholeZone(zone);
  }
  return placeAddresses(ipAddressFilter, zone, label, ctx);
}

function placeSide(raw: unknown, label: 'source' | 'destination', ctx: FirewallContext): Placed {
  const side = sideSchema.safeParse(raw);
  if (!side.success) return unplacedOnly(`the policy's ${label}, which names no zone,`);
  const zone = ctx.zones.find((z) => z.id === side.data.zoneId);
  if (!zone) {
    return unplacedOnly(
      `the policy's ${label} zone ${side.data.zoneId}, which the console does not have,`,
    );
  }
  return placeFilter(side.data.trafficFilter, zone, label, ctx);
}

/**
 * The guard target for one or more policies (an update's before and after, or
 * every policy a reorder moves): the union of what each side reaches.
 */
export function policyTarget(policies: PolicySides[], ctx: FirewallContext): PolicyTarget {
  const target: Required<PolicyTarget> = {
    kind: 'policy',
    sourceNetworkIds: [],
    destNetworkIds: [],
    sourceAddresses: [],
    destAddresses: [],
    unplaced: [],
  };
  const add = (into: string[], values: string[]) => {
    for (const v of values) if (!into.includes(v)) into.push(v);
  };
  for (const p of policies) {
    const src = placeSide(p.source, 'source', ctx);
    const dst = placeSide(p.destination, 'destination', ctx);
    add(target.sourceNetworkIds, src.networkIds);
    add(target.destNetworkIds, dst.networkIds);
    add(target.sourceAddresses, src.addresses);
    add(target.destAddresses, dst.addresses);
    add(target.unplaced, [...src.unplaced, ...dst.unplaced]);
  }
  return target;
}
