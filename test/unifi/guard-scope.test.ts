import { describe, expect, it } from 'vitest';
import {
  loadProtectedScope,
  touchesProtected,
  type ProtectedScope,
  type Target,
} from '../../src/unifi/guard.js';

/** Characterisation of loadProtectedScope and the IPv4 span rules, with fully synthetic data. */

const SITE = { id: 'site-a', ref: 'default', name: 'Default' };
const OTHER = { id: 'site-b', ref: 'branch', name: 'Branch' };

interface Net {
  id: string;
  name: string;
}
interface Legacy {
  _id: string;
  name: string;
  ip_subnet?: string;
}
interface Dev {
  id: string;
  macAddress: string;
  name: string;
  model: string;
}
interface Basic {
  type: string;
  mac: string;
}
interface Sta {
  ip?: string;
  network_id?: string;
  sw_mac?: string;
  ap_mac?: string;
}

interface Fixture {
  official?: Net[];
  legacy?: Legacy[];
  devices?: Dev[];
  basics?: Basic[];
  stations?: Sta[];
  otherOfficial?: Net[];
  otherLegacy?: Legacy[];
  failing?: string;
}

function build(f: Fixture) {
  const fail = (what: string) => {
    if (f.failing === what) throw new Error(`boom ${what}`);
  };
  const deps = {
    official: {
      listNetworks: async (id: string) => {
        fail('listNetworks');
        return id === OTHER.id ? (f.otherOfficial ?? []) : (f.official ?? []);
      },
      listDevices: async () => {
        fail('listDevices');
        return f.devices ?? [];
      },
    },
    legacy: {
      networkConf: async (ref: string) => {
        fail('networkConf');
        return ref === OTHER.ref ? (f.otherLegacy ?? []) : (f.legacy ?? []);
      },
      devicesBasic: async () => {
        fail('devicesBasic');
        return f.basics ?? [];
      },
      stations: async () => {
        fail('stations');
        return f.stations ?? [];
      },
    },
    sites: {
      list: async () => {
        fail('sites');
        return [SITE, OTHER];
      },
    },
  };
  return deps as unknown as Parameters<typeof loadProtectedScope>[1];
}

const load = (names: string[], f: Fixture) => loadProtectedScope(names, build(f), SITE);

const NET: Net = { id: 'net-1', name: 'Lab' };
const LNET: Legacy = { _id: 'leg-1', name: 'Lab', ip_subnet: '192.0.2.1/24' };
const dev = (n: number, model = 'USW', name = `dev${n}`): Dev => ({
  id: `d${n}`,
  macAddress: `02:00:00:00:00:0${n}`,
  name,
  model,
});
const M = (n: number) => `02:00:00:00:00:0${n}`;

describe('loadProtectedScope: resolving networks', () => {
  it('official id/name and legacy id/name all resolve; both ids and the name are recorded', async () => {
    for (const wanted of ['net-1', 'LAB']) {
      const s = await load([wanted], { official: [NET], legacy: [LNET] });
      expect([...s.networkIds].sort()).toEqual(['leg-1', 'net-1']);
      expect([...s.networkNames.entries()].sort()).toEqual([
        ['leg-1', 'Lab'],
        ['net-1', 'Lab'],
      ]);
      expect(s.subnets).toEqual([{ cidr: '192.0.2.0/24', network: 'Lab' }]);
    }
  });

  it('a legacy id alone resolves only the legacy network (no official row is matched by it)', async () => {
    const s = await load(['leg-1'], { official: [NET], legacy: [LNET] });
    expect([...s.networkIds]).toEqual(['leg-1']);
    expect(s.subnets).toEqual([{ cidr: '192.0.2.0/24', network: 'Lab' }]);
  });

  it('a legacy row is matched through the official name even when the wanted text is the official id', async () => {
    const s = await load(['net-1'], {
      official: [{ id: 'net-1', name: 'Lab' }],
      legacy: [{ _id: 'x', name: 'lAb', ip_subnet: '192.0.2.9/25' }],
    });
    expect([...s.networkIds].sort()).toEqual(['net-1', 'x']);
    expect(s.subnets).toEqual([{ cidr: '192.0.2.0/25', network: 'Lab' }]);
  });

  it('a legacy-only network resolves with its own name and one id', async () => {
    const s = await load(['leg-1'], { legacy: [LNET] });
    expect([...s.networkIds]).toEqual(['leg-1']);
    expect(s.networkNames.get('leg-1')).toBe('Lab');
  });

  it('the official name wins over the legacy one for the display name', async () => {
    const s = await load(['net-1'], {
      official: [{ id: 'net-1', name: 'Official' }],
      legacy: [{ _id: 'l', name: 'official', ip_subnet: '192.0.2.0/24' }],
    });
    expect(s.networkNames.get('l')).toBe('Official');
  });

  it('two names for one subnet record the subnet once; different subnets are kept in order', async () => {
    const legacy = [
      LNET,
      { _id: 'leg-2', name: 'Lab2', ip_subnet: '192.0.2.77/24' },
      { _id: 'leg-3', name: 'Lab3', ip_subnet: '198.51.100.1/24' },
    ];
    const s = await load(['Lab', 'Lab2', 'Lab3'], { official: [NET], legacy });
    expect(s.subnets).toEqual([
      { cidr: '192.0.2.0/24', network: 'Lab' },
      { cidr: '198.51.100.0/24', network: 'Lab3' },
    ]);
  });

  it('no names: empty scope, but the gateway is still found', async () => {
    const s = await load([], { devices: [dev(1, 'UDM-Pro')], official: [NET], legacy: [LNET] });
    expect(s.networkIds.size).toBe(0);
    expect(s.subnets).toEqual([]);
    expect([...s.gatewayDeviceIds].sort()).toEqual(['02:00:00:00:00:01', 'd1']);
  });

  it('a name missing here but on another site is skipped, and the others still resolve', async () => {
    const s = await load(['Lab', 'Cams'], {
      official: [NET],
      legacy: [LNET],
      otherOfficial: [{ id: 'c', name: 'cams' }],
    });
    expect([...s.networkIds].sort()).toEqual(['leg-1', 'net-1']);
  });

  it('with no sites resolver every missing name is a typo', async () => {
    const deps = build({ official: [NET], legacy: [LNET] });
    delete (deps as { sites?: unknown }).sites;
    await expect(loadProtectedScope(['Nope'], deps, SITE)).rejects.toThrow(
      'Protected network "Nope" (UNIFI_MCP_PROTECTED_NETWORKS) is not on this console; its networks are: Lab',
    );
  });

  it('a name matching another site by id or by case-insensitive name is not a typo', async () => {
    const other = { otherOfficial: [{ id: 'Cam-Id', name: 'Cameras' }] };
    await expect(load(['Cam-Id'], { ...other })).resolves.toBeDefined();
    await expect(load(['CAMERAS'], { ...other })).resolves.toBeDefined();
    // ids are matched exactly, only names ignore case
    await expect(load(['cam-id'], { ...other })).rejects.toThrow(/"cam-id"/);
  });

  it('the typo error reports the first unknown, with deduped names from both APIs and other sites', async () => {
    await expect(
      load(['Cams', 'typo1', 'typo2'], {
        official: [NET, { id: 'n2', name: 'Same' }],
        legacy: [LNET, { _id: 'l2', name: 'Same' }],
        otherOfficial: [{ id: 'c', name: 'Cams' }],
        otherLegacy: [
          { _id: 'q', name: 'Far' },
          { _id: 'r', name: 'Lab' },
        ],
      }),
    ).rejects.toThrow(
      'Protected network "typo1" (UNIFI_MCP_PROTECTED_NETWORKS) is not on this console; its networks are: Lab, Same, Cams, Far',
    );
  });

  it('a network without a readable subnet refuses, saying missing vs the bad value', async () => {
    await expect(load(['Lab'], { official: [NET] })).rejects.toThrow(
      'Protected network "Lab" has no IPv4 subnet unifi-mcp can read (rest/networkconf ip_subnet is missing), so addresses on it can\'t be placed; refusing to guard changes blind',
    );
    const bad = (ip_subnet: string, text: string) =>
      expect(load(['Lab'], { legacy: [{ _id: 'l', name: 'Lab', ip_subnet }] })).rejects.toThrow(
        text,
      );
    await bad('', 'ip_subnet is missing');
    await bad('fd00::/64', 'ip_subnet is "fd00::/64"');
    await bad('192.0.2.1/33', 'ip_subnet is "192.0.2.1/33"');
    await bad('192.0.2.1/-1', 'ip_subnet is "192.0.2.1/-1"');
    await bad('192.0.2.1/x', 'ip_subnet is "192.0.2.1/x"');
    await bad('192.0.2.1', 'ip_subnet is "192.0.2.1"');
    await bad('192.0.2.300/24', 'ip_subnet is "192.0.2.300/24"');
  });

  it('one unreadable protected network refuses even when another is fine, and it throws before devices matter', async () => {
    await expect(
      load(['Lab', 'Bad'], {
        legacy: [LNET, { _id: 'b', name: 'Bad', ip_subnet: 'nope' }],
        devices: [dev(1)],
      }),
    ).rejects.toThrow(/"Bad".*"nope"/);
  });

  it('subnet edge prefixes: /0, /32 and host bits are masked', async () => {
    const cidr = async (ip_subnet: string) =>
      (await load(['Lab'], { legacy: [{ _id: 'l', name: 'Lab', ip_subnet }] })).subnets[0]?.cidr;
    expect(await cidr('192.0.2.77/0')).toBe('0.0.0.0/0');
    expect(await cidr('192.0.2.77/32')).toBe('192.0.2.77/32');
    expect(await cidr('203.0.113.200/25')).toBe('203.0.113.128/25');
  });

  it.each(['networkConf', 'listNetworks', 'listDevices', 'devicesBasic', 'stations'])(
    'a failed %s lookup rejects (fail closed)',
    async (failing) => {
      await expect(load(['Lab'], { official: [NET], legacy: [LNET], failing })).rejects.toThrow(
        `boom ${failing}`,
      );
    },
  );

  it('a failed lookup on another site rejects when a name is missing, and is not asked otherwise', async () => {
    await expect(
      load(['Nope'], { official: [NET], legacy: [LNET], failing: 'sites' }),
    ).rejects.toThrow('boom sites');
    await expect(
      load(['Lab'], { official: [NET], legacy: [LNET], failing: 'sites' }),
    ).resolves.toBeDefined();
  });
});

describe('loadProtectedScope: gateway and uplink devices', () => {
  const base = { official: [NET], legacy: [LNET] };
  const sta = (extra: Sta): Sta => extra;

  it('records every device with a normalised MAC, or the lower-cased raw text when unreadable', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [
        { id: 'd1', macAddress: '02-00-00-00-00-01', name: 'a', model: 'USW' },
        { id: 'd2', macAddress: 'ZZ:Raw', name: 'b', model: 'USW' },
      ],
    });
    expect(s.devices.get('d1')).toEqual({ mac: M(1), name: 'a' });
    expect(s.devices.get('d2')).toEqual({ mac: 'zz:raw', name: 'b' });
  });

  it('a gateway is found by model or by stat/device-basic type (any MAC spelling)', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [dev(1, 'UDM-Pro'), dev(2), dev(3), dev(4, 'UXG')],
      basics: [
        { type: 'ugw', mac: '02-00-00-00-00-02' },
        { type: 'usw', mac: M(3) },
      ],
    });
    expect([...s.gatewayDeviceIds].sort()).toEqual(['d1', 'd2', 'd4', M(1), M(2), M(4)].sort());
    expect(s.uplinkDeviceIds.size).toBe(0);
  });

  it('a device carrying a protected client by network id, by IP, via switch or AP, is an uplink', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [dev(1), dev(2), dev(3), dev(4), dev(5)],
      stations: [
        sta({ network_id: 'net-1', sw_mac: M(1) }),
        sta({ network_id: 'leg-1', ap_mac: '02-00-00-00-00-02' }),
        sta({ ip: '192.0.2.50', sw_mac: M(3) }),
        sta({ ip: '198.51.100.5', sw_mac: M(4) }),
        sta({ network_id: 'other', sw_mac: M(4) }),
      ],
    });
    expect([...s.uplinkDeviceIds].sort()).toEqual(['d1', 'd2', 'd3', M(1), M(2), M(3)].sort());
  });

  it('sw_mac wins over ap_mac; an unreadable or empty uplink MAC, a station without an uplink, adds nothing', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [dev(1), dev(2)],
      stations: [
        sta({ network_id: 'net-1', sw_mac: M(1), ap_mac: M(2) }),
        sta({ network_id: 'net-1', sw_mac: '', ap_mac: M(2) }),
        sta({ network_id: 'net-1', sw_mac: 'garbage' }),
        sta({ network_id: 'net-1' }),
      ],
    });
    expect([...s.uplinkDeviceIds].sort()).toEqual(['d1', M(1)].sort());
  });

  it('a malformed station IP does not place it; the network id still can', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [dev(1), dev(2)],
      stations: [
        sta({ ip: 'not-an-ip', sw_mac: M(1) }),
        sta({ ip: 'not-an-ip', network_id: 'net-1', sw_mac: M(2) }),
      ],
    });
    expect([...s.uplinkDeviceIds].sort()).toEqual(['d2', M(2)].sort());
  });

  it('with nothing protected no station makes an uplink', async () => {
    const s = await load([], {
      ...base,
      devices: [dev(1)],
      stations: [sta({ network_id: 'net-1', sw_mac: M(1) })],
    });
    expect(s.uplinkDeviceIds.size).toBe(0);
  });

  it('a gateway carrying clients stays a gateway, never an uplink', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [dev(1, 'UDM')],
      stations: [sta({ network_id: 'net-1', sw_mac: M(1) })],
    });
    expect(s.gatewayDeviceIds.has('d1')).toBe(true);
    expect(s.uplinkDeviceIds.size).toBe(0);
  });

  it('a station on a device that stat/device does not list adds nothing', async () => {
    const s = await load(['Lab'], {
      ...base,
      devices: [dev(1)],
      stations: [sta({ network_id: 'net-1', sw_mac: M(7) })],
    });
    expect(s.uplinkDeviceIds.size).toBe(0);
  });
});

describe('IPv4 span edges, through a policy target', () => {
  const scope: ProtectedScope = {
    networkIds: new Set(['n']),
    subnets: [{ cidr: '192.0.2.0/24', network: 'Lab' }],
    gatewayDeviceIds: new Set(),
    uplinkDeviceIds: new Set(),
    devices: new Map(),
    networkNames: new Map([['n', 'Lab']]),
  };
  const policy = (dest: string[], source: string[] = []): Target => ({
    kind: 'policy',
    sourceNetworkIds: [],
    destNetworkIds: [],
    destAddresses: dest,
    sourceAddresses: source,
  });
  const t = (dest: string[], source?: string[]) =>
    touchesProtected(policy(dest, source), scope, []);
  const inside = /inside Lab \(192\.0\.2\.0\/24\)/;
  const unplaced = /can't place the policy's destination address/;

  it.each([
    ['a single address', '192.0.2.5', inside],
    ['a single address outside', '192.0.3.5', undefined],
    ['a /32 inside', '192.0.2.5/32', inside],
    ['a /32 outside', '203.0.113.5/32', undefined],
    ['/0 covers everything', '203.0.113.5/0', inside],
    ['/8 containing it', '192.1.1.1/8', inside],
    ['/24 adjacent', '192.0.3.0/24', undefined],
    ['/25 inside', '192.0.2.200/25', inside],
    ['leading-zero prefix', '192.0.2.0/08', inside],
    ['a range ending on the first address', '192.0.1.0-192.0.2.0', inside],
    ['a range starting on the last address', '192.0.2.255-192.0.3.9', inside],
    ['a range just below', '192.0.1.0-192.0.1.255', undefined],
    ['a range just above', '192.0.3.0-192.0.3.9', undefined],
    ['a one-address range', '192.0.2.9-192.0.2.9', inside],
    ['a range around the subnet', '192.0.0.1-192.0.9.9', inside],
    ['a reversed range', '192.0.2.9-192.0.2.1', unplaced],
    ['a range with an unreadable end', '192.0.2.9-nope', unplaced],
    ['a range with an unreadable start', 'nope-192.0.2.9', unplaced],
    ['a double-dash range', '192.0.2.1-192.0.2.2-192.0.2.3', unplaced],
    ['a leading dash', '-192.0.2.2', unplaced],
    ['prefix 33', '192.0.2.0/33', unplaced],
    ['prefix 100', '192.0.2.0/100', unplaced],
    ['three-digit prefix', '192.0.2.0/008', unplaced],
    ['negative prefix', '192.0.2.0/-1', unplaced],
    ['empty prefix', '192.0.2.0/', unplaced],
    ['non-numeric prefix', '192.0.2.0/ab', unplaced],
    ['spaced prefix', '192.0.2.0/ 8', unplaced],
    ['decimal prefix', '192.0.2.0/8.5', unplaced],
    ['an extra slash', '192.0.2.0/24/1', unplaced],
    ['octet over 255', '192.0.2.256', unplaced],
    ['too few octets', '192.0.2', unplaced],
    ['an IPv6 address', '2001:db8::1', unplaced],
    ['the empty string', '', unplaced],
    ['a range with a CIDR end', '192.0.2.1-192.0.2.0/24', unplaced],
  ])('%s', (_label, address, expected) => {
    const r = t([address]);
    if (expected === undefined) expect(r).toBeUndefined();
    else expect(r).toMatch(expected);
  });

  it('surrounding whitespace on a bare address is tolerated, on a prefix it is not', () => {
    expect(t([' 192.0.2.5 '])).toMatch(inside);
    expect(t(['192.0.2.5 /24'])).toMatch(inside);
    expect(t(['192.0.2.5/24 '])).toMatch(unplaced);
  });

  it('destination is checked before source, and the first unplaceable address stops the scan', () => {
    expect(t(['203.0.113.1'], ['192.0.2.1'])).toMatch(/source matches 192\.0\.2\.1, inside Lab/);
    expect(t(['bad', '192.0.2.1'])).toMatch(/destination address bad/);
    expect(t(['192.0.2.1'], ['bad'])).toMatch(/destination matches 192\.0\.2\.1/);
    expect(t([], ['bad'])).toMatch(/source address bad/);
  });

  it('a /0 or whole-range ip target overlaps; a /32 ip target is by address', () => {
    const ip = (v: string) => touchesProtected({ kind: 'ip', ip: v }, scope, []);
    expect(ip('0.0.0.0/0')).toMatch(/overlaps Lab/);
    expect(ip('203.0.113.1/32')).toBeUndefined();
    expect(ip('192.0.2.1/32')).toMatch(/overlaps Lab/);
    expect(ip('203.0.113.0/33')).toMatch(/not an IPv4 address unifi-mcp can place/);
    expect(ip('203.0.113.0/24')).toBeUndefined();
  });

  it('a protected subnet that cannot be read as a span never matches', () => {
    const odd: ProtectedScope = { ...scope, subnets: [{ cidr: 'bogus', network: 'X' }] };
    expect(touchesProtected(policy(['192.0.2.1']), odd, [])).toBeUndefined();
  });
});
