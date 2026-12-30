// What a firewall change opens to the network, or which block it removes, for
// the guard. Unlike the protected networks check (policy-scope.ts), this does
// not depend on what is configured. When it can't tell, it says so.

import { policyRule, policySide } from '../firewall-view.js';
import type { FirewallPolicy, TrafficList } from '../official.js';
import { itemAddress, namesOf, policiesUsing, type FirewallState } from './firewall-common.js';
import { diff, type Plain } from './objects.js';

/** A policy as the console returns it, or as an update or create would leave it. */
export interface PolicyShape {
  id?: unknown;
  name?: unknown;
  enabled?: unknown;
  action?: unknown;
  source?: unknown;
  destination?: unknown;
  ipProtocolScope?: unknown;
  connectionStateFilter?: unknown;
  ipsecFilter?: unknown;
  schedule?: unknown;
}

interface Side {
  zoneId?: string;
  trafficFilter?: {
    ipAddressFilter?: { trafficMatchingListId?: string; matchOpposite?: boolean };
    portFilter?: { trafficMatchingListId?: string; matchOpposite?: boolean };
  } | null;
}

const OPENS = 'This opens the network:';
const UNBLOCKS = 'This removes a block:';

/** Zones only trusted devices send from. Any other source, unknown ones too, is outside. */
const TRUSTED_SOURCES = ['internal', 'gateway'];
/** At most this many removed blocks are named; the rest are counted. Openings are never cut. */
const SHOWN = 4;

const actionType = (p: PolicyShape) => (p.action as { type?: unknown } | undefined)?.type;
const isLive = (p: PolicyShape) => p.enabled !== false;
/** An action unifi-mcp doesn't know counts as both: it may allow, and it may block. */
const mayAllow = (p: PolicyShape) => actionType(p) !== 'BLOCK' && actionType(p) !== 'REJECT';
const mayBlock = (p: PolicyShape) => actionType(p) !== 'ALLOW';

const sideOf = (p: PolicyShape, side: 'source' | 'destination') => (p[side] ?? {}) as Side;

/** The name of the system-defined zone, lower case; undefined for custom and unknown ones. */
function systemZone(id: string | undefined, state: FirewallState): string | undefined {
  const zone = state.zones.find((z) => z.id === id);
  return zone?.metadata.origin === 'SYSTEM_DEFINED' ? zone.name.toLowerCase() : undefined;
}

/** Whether what `p` allows runs from outside the trusted zones to the gateway or a LAN. */
function reachesIn(p: PolicyShape, state: FirewallState): boolean {
  const from = systemZone(sideOf(p, 'source').zoneId, state);
  const to = systemZone(sideOf(p, 'destination').zoneId, state);
  return !TRUSTED_SOURCES.includes(from ?? '') && to !== 'external';
}

function sides(p: PolicyShape, state: FirewallState): [string, string] {
  const names = namesOf(state);
  return [policySide(sideOf(p, 'source'), names), policySide(sideOf(p, 'destination'), names)];
}

function opens(p: PolicyShape, state: FirewallState): string[] {
  if (!isLive(p) || !mayAllow(p) || !reachesIn(p, state)) return [];
  const [from, to] = sides(p, state);
  return [`${OPENS} traffic from ${from} can reach ${to}.`];
}

function unblocks(p: PolicyShape, state: FirewallState): string {
  const [from, to] = sides(p, state);
  const rule = policyRule(p as FirewallPolicy, namesOf(state));
  return `${UNBLOCKS} traffic from ${from} to ${to} may no longer be blocked (${rule}).`;
}

const samePair = (a: PolicyShape, b: PolicyShape) =>
  sideOf(a, 'source').zoneId === sideOf(b, 'source').zoneId &&
  sideOf(a, 'destination').zoneId === sideOf(b, 'destination').zoneId;

/**
 * The user's blocks an ALLOW may win over: those of its zone pair. Which of
 * the two the console evaluates first can't be told before it is written.
 */
function overrides(p: PolicyShape, state: FirewallState): string[] {
  if (!isLive(p) || !mayAllow(p)) return [];
  return (
    state.policies
      .filter((q) => isLive(q) && mayBlock(q) && q.metadata.origin !== 'SYSTEM_DEFINED')
      // Without an id it is an IPS auto-block, not the user's: counted, they would make
      // every ALLOW in their zone pairs need confirm.
      .filter((q) => q.id !== undefined && q.id !== p.id && samePair(p, q))
      .map((q) => unblocks(q, state))
  );
}

/** The sentences as one text, each once, openings first; undefined when there is none. */
function sentences(found: string[]): string | undefined {
  const all = [...new Set(found)];
  if (all.length === 0) return undefined;
  const opened = all.filter((s) => s.startsWith(OPENS));
  const unblocked = all.filter((s) => !s.startsWith(OPENS));
  const more = unblocked.length > SHOWN ? ` And ${unblocked.length - SHOWN} more.` : '';
  return `${[...opened, ...unblocked.slice(0, SHOWN)].join(' ')}${more}`;
}

/** The parts of a policy that decide what it lets through. */
function effect(p: PolicyShape): Plain {
  const action = p.action as { allowReturnTraffic?: unknown } | undefined;
  return {
    enabled: isLive(p),
    allows: mayAllow(p),
    blocks: mayBlock(p),
    allowReturnTraffic: action?.allowReturnTraffic,
    source: p.source,
    destination: p.destination,
    ipProtocolScope: p.ipProtocolScope,
    connectionStateFilter: p.connectionStateFilter,
    ipsecFilter: p.ipsecFilter,
    schedule: p.schedule,
  };
}

/**
 * What creating (no `before`), changing or deleting (no `after`) a policy
 * opens or unblocks. Any change to what a live block matches counts: whether
 * it narrows the block is not worked out.
 */
export function policyExposure(
  before: PolicyShape | undefined,
  after: PolicyShape | undefined,
  state: FirewallState,
): string | undefined {
  if (before && after && Object.keys(diff(effect(before), effect(after))).length === 0) {
    return undefined;
  }
  return sentences([
    ...(after ? [...opens(after, state), ...overrides(after, state)] : []),
    ...(before && isLive(before) && mayBlock(before) ? [unblocks(before, state)] : []),
  ]);
}

/** Stands for the system-defined policies in a zone pair's evaluation order. */
const SYSTEM = 'system';

interface Order {
  beforeSystemDefined: Array<string | null>;
  afterSystemDefined: Array<string | null>;
}

const sequence = (o: Order) => [
  ...o.beforeSystemDefined.map(String),
  SYSTEM,
  ...o.afterSystemDefined.map(String),
];

/** What a reorder of one zone pair opens or unblocks: whatever gains or loses precedence. */
export function reorderExposure(
  current: Order,
  next: Order,
  state: FirewallState,
): string | undefined {
  const was = sequence(current);
  const now = sequence(next);
  const overtakes = (a: string, b: string) =>
    was.indexOf(a) > was.indexOf(b) && now.indexOf(a) < now.indexOf(b);
  const policy = (id: string): PolicyShape => state.policies.find((p) => p.id === id) ?? {};
  const found: string[] = [];
  for (const id of was.filter((i) => i !== SYSTEM)) {
    const p = policy(id);
    if (!isLive(p)) continue;
    if (mayAllow(p)) {
      if (was.some((other) => overtakes(id, other))) found.push(...opens(p, state));
      // Ahead of the system-defined policies, it wins over their blocks too.
      if (overtakes(id, SYSTEM) && !reachesIn(p, state)) {
        const [from, to] = sides(p, state);
        found.push(
          `${UNBLOCKS} traffic from ${from} to ${to} that a system-defined policy blocks may now pass.`,
        );
      }
    }
    const loses = was.some((other) => {
      if (!overtakes(other, id)) return false;
      return other === SYSTEM || (isLive(policy(other)) && mayAllow(policy(other)));
    });
    if (mayBlock(p) && loses) found.push(unblocks(p, state));
  }
  return sentences(found);
}

const itemKey = (i: TrafficList['items'][number]) => itemAddress(i) ?? JSON.stringify(i);

/**
 * What changing a list's items from `before` to `after` opens or unblocks,
 * through the policies that match on it (an opposite match turns it around).
 */
export function listExposure(
  listId: string,
  before: TrafficList['items'],
  after: TrafficList['items'],
  state: FirewallState,
): string | undefined {
  const was = new Set(before.map(itemKey));
  const now = new Set(after.map(itemKey));
  const added = [...now].some((k) => !was.has(k));
  const removed = [...was].some((k) => !now.has(k));
  const found: string[] = [];
  for (const p of policiesUsing(state.policies, listId)) {
    if (!isLive(p)) continue;
    const filters = [p.source, p.destination].flatMap((side) => [
      side.trafficFilter?.ipAddressFilter,
      side.trafficFilter?.portFilter,
    ]);
    const uses = filters.filter((f) => f?.trafficMatchingListId === listId);
    const wider = uses.some((f) => (f?.matchOpposite ? removed : added));
    const narrower = uses.some((f) => (f?.matchOpposite ? added : removed));
    if (wider) found.push(...opens(p, state), ...overrides(p, state));
    if (narrower && mayBlock(p)) found.push(unblocks(p, state));
  }
  return sentences(found);
}

/** What moving networks between firewall zones can open: the server can't tell, so it says so. */
export function zoneMoveExposure(
  ids: string[],
  state: Pick<FirewallState, 'networks'>,
): string | undefined {
  if (ids.length === 0) return undefined;
  const names = ids.map((id) => state.networks.find((n) => n.id === id)?.name ?? id).join(', ');
  return `This may open the network or remove a block: ${names} moves to another firewall zone, so different policies, blocks included, apply to it.`;
}
