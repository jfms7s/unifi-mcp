import { describe, expect, it } from 'vitest';
import { ZONES, ordering, policies, trafficLists, userPolicy, zones } from './firewall-fixtures.js';
import { useWriteConsole, type Out } from './harness.js';

const { setup } = useWriteConsole();

const id = (n: number) => `99999999-0000-4000-8000-${String(n).padStart(12, '0')}`;
const ALLOW = { action: { type: 'ALLOW', allowReturnTraffic: false } };
const OPENS = 'This opens the network:';
const UNBLOCKS = 'This removes a block:';

const address = (value: string) => ({
  type: 'IP_ADDRESS',
  ipAddressFilter: {
    type: 'IP_ADDRESSES',
    matchOpposite: false,
    items: [{ type: 'IP_ADDRESS', value }],
  },
});

const CUSTOM = { id: id(90), name: 'Lab', networkIds: [], metadata: { origin: 'USER_DEFINED' } };

const withPolicies = (...rows: Array<Record<string, unknown>>) => ({
  officialReply: { id: id(99) },
  fixtures: {
    'official-firewall-policies': policies(...rows),
    'official-firewall-zones': zones(CUSTOM),
  },
});

/** Previews, sends nothing and resolves to the warning. */
async function refused(
  opts: Parameters<typeof setup>[0],
  tool: string,
  args: Record<string, unknown>,
): Promise<string> {
  const { call, writes } = setup(opts);
  const out = (await call(tool, args)) as Out;
  expect(writes).toEqual([]);
  expect(out.requires).toBe('confirm: true');
  return String(out.warning);
}

const create = (source: string, destination: string, extra: Record<string, unknown> = {}) => ({
  name: 'p',
  action: 'ALLOW',
  source: { zone: source },
  destination: { zone: destination },
  ...extra,
});

describe('creating a policy that opens the network', () => {
  it('ALLOW External to Gateway sends nothing without confirm and says what is reachable', async () => {
    const warning = await refused(
      withPolicies(),
      'unifi_create_firewall_policy',
      create('External', 'Gateway'),
    );
    expect(warning).toBe(`${OPENS} traffic from External can reach Gateway.`);
  });

  it('ALLOW External to one LAN address names the address', async () => {
    const { call, writes } = setup(withPolicies());
    const args = create('External', 'Internal', {
      destination: { zone: 'Internal', trafficFilter: address('192.0.2.10') },
    });
    const out = (await call('unifi_create_firewall_policy', args)) as Out;
    expect(writes).toEqual([]);
    // The live capture's IPS auto-blocks share the zone pair, so they are named too.
    expect(out.warning).toContain(
      `${OPENS} traffic from External can reach Internal (192.0.2.10).`,
    );
    await call('unifi_create_firewall_policy', { ...args, confirm: true });
    expect(writes).toHaveLength(1);
  });

  it.each([
    ['Vpn', 'Gateway'],
    ['Hotspot', 'Internal'],
    ['Dmz', 'Internal'],
    ['External', 'Dmz'],
    ['External', 'Hotspot'],
    ['Lab', 'Gateway'],
    ['External', 'Lab'],
  ])('ALLOW %s to %s needs confirm', async (source, destination) => {
    const warning = await refused(
      withPolicies(),
      'unifi_create_firewall_policy',
      create(source, destination),
    );
    expect(warning).toContain(`${OPENS} traffic from ${source} can reach ${destination}.`);
  });

  it.each([
    ['Dmz', 'External', {}],
    ['External', 'Gateway', { action: 'BLOCK' }],
    ['External', 'Gateway', { enabled: false }],
  ])('%s to %s %o stays easy', async (source, destination, extra) => {
    const { call, writes } = setup(withPolicies());
    await call('unifi_create_firewall_policy', create(source, destination, extra));
    expect(writes).toHaveLength(1);
  });

  it('an ALLOW in a zone pair with a BLOCK may override it', async () => {
    const block = userPolicy(id(1), 'no-dmz-out', ZONES.dmz, ZONES.external);
    const warning = await refused(
      withPolicies(block),
      'unifi_create_firewall_policy',
      create('Dmz', 'External'),
    );
    expect(warning).toContain(`${UNBLOCKS}`);
    expect(warning).toContain('"no-dmz-out"');
  });
});

describe('removing a block', () => {
  const block = userPolicy(id(1), 'no-dmz-out', ZONES.dmz, ZONES.external);
  const rejected = userPolicy(id(2), 'no-dmz-vpn', ZONES.dmz, ZONES.vpn, {
    action: { type: 'REJECT' },
  });

  it.each(['no-dmz-out', 'no-dmz-vpn'])('disabling %s needs confirm', async (policy) => {
    const opts = withPolicies(block, rejected);
    const args = { policy, enabled: false };
    const warning = await refused(opts, 'unifi_set_firewall_policy_enabled', args);
    expect(warning).toContain(`${UNBLOCKS} traffic from Dmz to`);
    const { call, writes } = setup(opts);
    await call('unifi_set_firewall_policy_enabled', { ...args, confirm: true });
    expect(writes).toHaveLength(1);
  });

  it('enabling a disabled ALLOW from External needs confirm', async () => {
    const off = userPolicy(id(3), 'in', ZONES.external, ZONES.gateway, {
      ...ALLOW,
      enabled: false,
    });
    const warning = await refused(withPolicies(off), 'unifi_set_firewall_policy_enabled', {
      policy: 'in',
      enabled: true,
    });
    expect(warning).toBe(`${OPENS} traffic from External can reach Gateway.`);
  });

  it('delete and update name the block they remove', async () => {
    for (const [tool, args] of [
      ['unifi_delete_firewall_policy', {}],
      ['unifi_update_firewall_policy', { enabled: false }],
      ['unifi_update_firewall_policy', { action: 'ALLOW' }],
      ['unifi_update_firewall_policy', { destination: { zone: 'Vpn' } }],
      ['unifi_update_firewall_policy', { ipVersion: 'IPV4' }],
    ] as const) {
      const warning = await refused(withPolicies(block), tool, { policy: 'no-dmz-out', ...args });
      expect(warning).toContain(`${UNBLOCKS} traffic from Dmz to External`);
    }
  });

  it('an update that widens an ALLOW to External names the exposure', async () => {
    const out = userPolicy(id(4), 'web', ZONES.dmz, ZONES.external, ALLOW);
    const warning = await refused(withPolicies(out), 'unifi_update_firewall_policy', {
      policy: 'web',
      source: { zone: 'External' },
      destination: { zone: 'Gateway' },
    });
    expect(warning).toBe(`${OPENS} traffic from External can reach Gateway.`);
  });

  it('a reorder that puts an ALLOW ahead of a BLOCK names both', async () => {
    const stop = userPolicy(id(5), 'stop', ZONES.external, ZONES.gateway);
    const go = userPolicy(id(6), 'go', ZONES.external, ZONES.gateway, ALLOW);
    const base = withPolicies(stop, go);
    const warning = await refused(
      {
        fixtures: {
          ...base.fixtures,
          'official-firewall-policies-ordering': ordering([id(5), id(6)]),
        },
      },
      'unifi_reorder_firewall_policies',
      { sourceZone: 'External', destinationZone: 'Gateway', beforeSystemDefined: ['go', 'stop'] },
    );
    expect(warning).toContain(`${OPENS} traffic from External can reach Gateway.`);
    expect(warning).toContain(`${UNBLOCKS} traffic from External to Gateway`);
  });
});

describe('traffic lists a policy refers to', () => {
  const list = {
    id: id(20),
    name: 'listed',
    type: 'IPV4_ADDRESSES',
    items: [
      { type: 'IP_ADDRESS', value: '198.51.100.1' },
      { type: 'IP_ADDRESS', value: '198.51.100.2' },
    ],
  };
  const using = (matchOpposite: boolean, extra: Record<string, unknown> = {}) =>
    userPolicy(id(21), 'uses', ZONES.external, ZONES.gateway, {
      source: {
        zoneId: ZONES.external,
        trafficFilter: {
          type: 'IP_ADDRESS',
          ipAddressFilter: {
            type: 'TRAFFIC_MATCHING_LIST',
            matchOpposite,
            trafficMatchingListId: list.id,
          },
        },
      },
      ...extra,
    });
  const opts = (policy: Record<string, unknown>) => ({
    fixtures: {
      'official-traffic-matching-lists': trafficLists(list),
      'official-firewall-policies': policies(policy),
    },
  });
  const [one, two] = list.items;
  const three = { type: 'IP_ADDRESS', value: '198.51.100.3' };

  it.each([
    ['removing from a BLOCK list', using(false), [one], UNBLOCKS],
    ['adding to an opposite BLOCK list', using(true), [one, two, three], UNBLOCKS],
    ['adding to an ALLOW list', using(false, ALLOW), [one, two, three], OPENS],
  ])('%s is named', async (_, policy, items, expected) => {
    const warning = await refused(opts(policy), 'unifi_update_traffic_list', {
      trafficList: 'listed',
      items,
    });
    expect(warning).toContain(expected);
  });

  it('adding to a BLOCK list names no exposure', async () => {
    const warning = await refused(opts(using(false)), 'unifi_update_traffic_list', {
      trafficList: 'listed',
      items: [one, two, three],
    });
    expect(warning).toBe('undefined');
  });
});

describe('the blocklist', () => {
  const list = {
    id: id(30),
    name: 'unifi-mcp blocklist',
    type: 'IPV4_ADDRESSES',
    items: [
      { type: 'IP_ADDRESS', value: '198.51.100.1' },
      { type: 'IP_ADDRESS', value: '198.51.100.2' },
    ],
  };
  const filter = {
    type: 'IP_ADDRESS',
    ipAddressFilter: {
      type: 'TRAFFIC_MATCHING_LIST',
      matchOpposite: false,
      trafficMatchingListId: list.id,
    },
  };
  const opts = {
    fixtures: {
      'official-traffic-matching-lists': trafficLists(list),
      'official-firewall-policies': policies(
        userPolicy(id(31), 'unifi-mcp blocklist inbound', ZONES.external, ZONES.internal, {
          source: { zoneId: ZONES.external, trafficFilter: filter },
        }),
        userPolicy(id(32), 'unifi-mcp blocklist outbound', ZONES.internal, ZONES.external, {
          destination: { zoneId: ZONES.external, trafficFilter: filter },
        }),
      ),
    },
  };

  it('unblocking removes a block, so it needs confirm', async () => {
    const warning = await refused(opts, 'unifi_unblock_ip', { ip: '198.51.100.1' });
    expect(warning).toContain(UNBLOCKS);
    const { call, writes } = setup(opts);
    await call('unifi_unblock_ip', { ip: '198.51.100.1', confirm: true });
    expect(writes).toHaveLength(1);
  });
});

describe('zone membership', () => {
  it('creating a zone that takes a network needs confirm: its old blocks stop applying', async () => {
    const warning = await refused(withPolicies(), 'unifi_create_firewall_zone', {
      name: 'IoT zone',
      networks: ['IoT'],
    });
    expect(warning).toContain('IoT moves to another firewall zone');
  });

  it('an empty new zone stays easy', async () => {
    const { call, writes } = setup(withPolicies());
    await call('unifi_create_firewall_zone', { name: 'empty' });
    expect(writes).toHaveLength(1);
  });
});
