import { HttpResponse, http } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { createOfficialApi, type OfficialApi } from '../../src/unifi/official.js';
import { liveFixture } from '../fixtures/live.js';
import { OFFICIAL, SITE_ID, failure, testClient, useServer } from './helpers.js';

const server = useServer();
const official = (): OfficialApi => createOfficialApi(testClient());
const S = `${OFFICIAL}/sites/${SITE_ID}`;

interface Page {
  data: Record<string, unknown>[];
  totalCount: number;
}

const lists: [
  name: string,
  url: string,
  fixture: string,
  call: (a: OfficialApi) => Promise<unknown[]>,
][] = [
  ['listDevices', `${S}/devices`, 'official-devices', (a) => a.listDevices(SITE_ID)],
  [
    'listClients',
    `${S}/clients`,
    'official-clients',
    (a) => a.listClients(SITE_ID).then((r) => r.records),
  ],
  ['listNetworks', `${S}/networks`, 'official-networks', (a) => a.listNetworks(SITE_ID)],
  ['listWifi', `${S}/wifi/broadcasts`, 'official-wifi-broadcasts', (a) => a.listWifi(SITE_ID)],
  ['listWans', `${S}/wans`, 'official-wans', (a) => a.listWans(SITE_ID)],
  ['listVpnServers', `${S}/vpn/servers`, 'official-vpn-servers', (a) => a.listVpnServers(SITE_ID)],
  [
    'listS2sTunnels',
    `${S}/vpn/site-to-site-tunnels`,
    'official-vpn-site-to-site-tunnels',
    (a) => a.listS2sTunnels(SITE_ID),
  ],
  [
    'listDpiCategories',
    `${OFFICIAL}/dpi/categories`,
    'official-dpi-categories',
    (a) => a.listDpiCategories(),
  ],
  ['listAcl', `${S}/acl-rules`, 'official-acl-rules', (a) => a.listAcl(SITE_ID)],
  [
    'listDnsPolicies',
    `${S}/dns/policies`,
    'official-dns-policies',
    (a) => a.listDnsPolicies(SITE_ID),
  ],
  [
    'listTrafficLists',
    `${S}/traffic-matching-lists`,
    'official-traffic-matching-lists',
    (a) => a.listTrafficLists(SITE_ID),
  ],
];

describe('official list calls parse the live fixtures', () => {
  for (const [name, url, fixture, call] of lists) {
    it(name, async () => {
      server.use(http.get(url, () => HttpResponse.json(liveFixture(fixture) as never)));
      const result = await call(official());
      expect(result).toHaveLength((liveFixture(fixture) as Page).data.length);
    });
  }

  it('listDpiApps reads the first page and stops when the next is empty', async () => {
    const offsets: string[] = [];
    server.use(
      http.get(`${OFFICIAL}/dpi/applications`, ({ request }) => {
        const offset = new URL(request.url).searchParams.get('offset')!;
        offsets.push(offset);
        const page = liveFixture('official-dpi-applications') as Page;
        return HttpResponse.json(offset === '0' ? page : { ...page, data: [], offset: 200 });
      }),
    );
    const apps = await official().listDpiApps();
    expect(apps).toHaveLength(200);
    expect(apps[0]).toEqual({ id: 3, name: 'ICQ' });
    expect(offsets).toEqual(['0', '200']);
  });

  it('deviceStats reads the latest statistics', async () => {
    server.use(
      http.get(`${S}/devices/dev-1/statistics/latest`, () =>
        HttpResponse.json(liveFixture('official-devices-statistics-latest') as never),
      ),
    );
    expect(await official().deviceStats(SITE_ID, 'dev-1')).toMatchObject({
      uptimeSec: 132293,
      cpuUtilizationPct: 43.7,
      memoryUtilizationPct: 66.9,
    });
  });

  it('firewallOrdering sends both zone ids', async () => {
    let query = '';
    server.use(
      http.get(`${S}/firewall/policies/ordering`, ({ request }) => {
        query = new URL(request.url).search;
        return HttpResponse.json({
          orderedFirewallPolicyIds: { beforeSystemDefined: ['a'], afterSystemDefined: [] },
        });
      }),
    );
    const ordering = await official().firewallOrdering(SITE_ID, {
      sourceZoneId: 'z1',
      destinationZoneId: 'z2',
    });
    expect(ordering.orderedFirewallPolicyIds.beforeSystemDefined).toEqual(['a']);
    expect(query).toBe('?sourceFirewallZoneId=z1&destinationFirewallZoneId=z2');
  });

  it('firewall calls name the Policy Engine when Zone-Based Firewall is off', async () => {
    const zbf = liveFixture('official-firewall-zbf-disabled') as { status: number; body: unknown };
    server.use(
      http.get(`${S}/firewall/zones`, () =>
        HttpResponse.json(zbf.body as never, { status: zbf.status }),
      ),
      http.get(`${S}/firewall/policies`, () =>
        HttpResponse.json(zbf.body as never, { status: zbf.status }),
      ),
    );
    for (const call of [
      (a: OfficialApi) => a.listFirewallZones(SITE_ID),
      (a: OfficialApi) => a.listFirewallPolicies(SITE_ID),
    ]) {
      const error = await failure(call(official()));
      expect(error.kind).toBe('zbf-disabled');
      expect(error.message).toContain('Settings → Policy Engine');
    }
  });
});

describe('firewall reads with Zone-Based Firewall on (the live capture)', () => {
  const page = (name: string) => liveFixture(name) as Page;
  const serve = (path: string, body: unknown) =>
    server.use(http.get(`${S}${path}`, () => HttpResponse.json(body as never)));

  it('zones: six system zones, Internal holding Default, IoT and pi-cluster', async () => {
    serve('/firewall/zones', page('official-firewall-zones'));
    const zones = await official().listFirewallZones(SITE_ID);
    expect(zones.map((z) => z.name)).toEqual([
      'Dmz',
      'Gateway',
      'External',
      'Hotspot',
      'Vpn',
      'Internal',
    ]);
    expect(zones.every((z) => z.metadata.origin === 'SYSTEM_DEFINED')).toBe(true);
    expect(zones.find((z) => z.name === 'Internal')!.networkIds).toEqual([
      '50edfc66-8b84-4f92-8753-9d69a080a695',
      'f1b4fdb6-c787-4421-92bb-56d55e0ea95a',
      '80ec407d-e455-4a87-8b26-846881ebf07f',
    ]);
  });

  it('policies: all 98, the 32 IPS auto-blocks without an id', async () => {
    serve('/firewall/policies', page('official-firewall-policies'));
    const policies = await official().listFirewallPolicies(SITE_ID);
    expect(policies).toHaveLength(98);
    const user = policies.filter((p) => p.metadata.origin === 'USER_DEFINED');
    expect(user).toHaveLength(32);
    expect(user.every((p) => p.id === undefined && p.name.startsWith('IPS Block Traffic'))).toBe(
      true,
    );
    expect(policies.filter((p) => p.id !== undefined)).toHaveLength(66);
  });

  it('ordering: an id-less policy is a null in the console answer, kept as null', async () => {
    const pairs = (
      liveFixture('official-firewall-policies-ordering') as {
        pairs: Array<{ sourceZoneId: string; destinationZoneId: string; ordering: unknown }>;
      }
    ).pairs;
    const extExt = pairs.find(
      (p) =>
        p.sourceZoneId === p.destinationZoneId &&
        p.sourceZoneId === 'c266752b-f8ea-4d9e-8dc9-3658eb20eb50',
    )!;
    serve('/firewall/policies/ordering', extExt.ordering);
    const ordering = await official().firewallOrdering(SITE_ID, extExt);
    expect(ordering.orderedFirewallPolicyIds.beforeSystemDefined).toEqual(Array(8).fill(null));
  });

  it('a policy missing a used field (metadata, action, a zone) is endpoint-changed', async () => {
    const [first] = page('official-firewall-policies').data;
    for (const drop of ['metadata', 'action', 'source', 'name', 'enabled']) {
      const row = { ...first! };
      delete row[drop];
      serve('/firewall/policies', { offset: 0, limit: 200, count: 1, totalCount: 1, data: [row] });
      const error = await failure(official().listFirewallPolicies(SITE_ID));
      expect(error.kind, drop).toBe('endpoint-changed');
    }
  });

  it('null filters read as absent (M8)', async () => {
    const [first] = page('official-firewall-policies').data;
    const row = { ...first!, source: { ...(first!.source as object), trafficFilter: null } };
    serve('/firewall/policies', { offset: 0, limit: 200, count: 1, totalCount: 1, data: [row] });
    const [p] = await official().listFirewallPolicies(SITE_ID);
    expect(p!.source.trafficFilter ?? undefined).toBeUndefined();
    const nested = {
      ...first!,
      destination: {
        zoneId: 'z',
        trafficFilter: {
          type: 'IP_ADDRESS',
          ipAddressFilter: {
            type: 'IP_ADDRESSES',
            matchOpposite: false,
            items: [{ type: 'IP_ADDRESS', value: '192.168.10.3' }],
          },
          portFilter: null,
        },
      },
    };
    serve('/firewall/policies', { offset: 0, limit: 200, count: 1, totalCount: 1, data: [nested] });
    expect(await official().listFirewallPolicies(SITE_ID)).toHaveLength(1);
    const acl = {
      id: 'a',
      name: 'r',
      type: 'IPV4',
      action: 'BLOCK',
      enabled: true,
      index: 0,
      sourceFilter: { type: 'NETWORKS', networkIds: ['n'], portFilter: null },
      destinationFilter: null,
      metadata: { origin: 'USER_DEFINED' },
    };
    serve('/acl-rules', { offset: 0, limit: 200, count: 1, totalCount: 1, data: [acl] });
    expect(await official().listAcl(SITE_ID)).toHaveLength(1);
  });

  it('a zone without networkIds or metadata is endpoint-changed', async () => {
    const [first] = page('official-firewall-zones').data;
    for (const drop of ['networkIds', 'metadata', 'id']) {
      const row = { ...first! };
      delete row[drop];
      serve('/firewall/zones', { offset: 0, limit: 200, count: 1, totalCount: 1, data: [row] });
      const error = await failure(official().listFirewallZones(SITE_ID));
      expect(error.kind, drop).toBe('endpoint-changed');
    }
  });
});

describe('official paging', () => {
  const clients = (liveFixture('official-clients') as Page).data;
  const all = Array.from({ length: 250 }, (_, i) => ({
    ...clients[i % clients.length]!,
    id: `client-${i}`,
  }));
  // Skipped records are logged to stderr; keep the test output clean.
  beforeEach(() => vi.spyOn(console, 'error').mockImplementation(() => {}));
  afterEach(() => vi.restoreAllMocks());

  it('listClients follows offset and limit across two pages', async () => {
    const seen: { offset: string | null; limit: string | null }[] = [];
    server.use(
      http.get(`${S}/clients`, ({ request }) => {
        const params = new URL(request.url).searchParams;
        seen.push({ offset: params.get('offset'), limit: params.get('limit') });
        const offset = Number(params.get('offset'));
        const data = all.slice(offset, offset + 200);
        return HttpResponse.json({ offset, limit: 200, count: data.length, totalCount: 250, data });
      }),
    );
    const { records: result } = await official().listClients(SITE_ID);
    expect(result).toHaveLength(250);
    expect(result.map((c) => c.id)).toEqual(all.map((c) => c.id));
    expect(seen).toEqual([
      { offset: '0', limit: '200' },
      { offset: '200', limit: '200' },
    ]);
  });

  /** Serves `rows` in pages of 200, as the console does. */
  const paged = (rows: Record<string, unknown>[]) =>
    server.use(
      http.get(`${S}/clients`, ({ request }) => {
        const offset = Number(new URL(request.url).searchParams.get('offset'));
        const data = rows.slice(offset, offset + 200);
        return HttpResponse.json({
          offset,
          limit: 200,
          count: data.length,
          totalCount: rows.length,
          data,
        });
      }),
    );

  it('a later page holding only bad records keeps the earlier pages', async () => {
    const rows = all.slice(0, 201);
    rows[200] = { id: 'client-200' };
    paged(rows);
    const { records, skipped } = await official().listClients(SITE_ID);
    expect(records.map((c) => c.id)).toEqual(all.slice(0, 200).map((c) => c.id));
    expect(skipped).toEqual([{ id: 'client-200' }]);
  });

  it('a first page holding only bad records keeps the later pages', async () => {
    const rows = all.map((r, i) => (i < 200 ? { id: r.id } : r));
    paged(rows);
    const { records, skipped } = await official().listClients(SITE_ID);
    expect(records.map((c) => c.id)).toEqual(all.slice(200).map((c) => c.id));
    expect(skipped).toHaveLength(200);
  });

  it('every record on every page bad is an endpoint change', async () => {
    paged(all.map((r) => ({ id: r.id })));
    expect((await failure(official().listClients(SITE_ID))).kind).toBe('endpoint-changed');
  });
});

describe('official client list records the console can send', () => {
  let stderr: MockInstance<typeof console.error>;
  beforeEach(() => {
    stderr = vi.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => stderr.mockRestore());

  const live = () => structuredClone(liveFixture('official-clients')) as Page;
  const serve = (page: Page) =>
    server.use(http.get(`${S}/clients`, () => HttpResponse.json(page as never)));
  const withRows = (rows: Record<string, unknown>[]): Page => {
    const page = live();
    page.data.push(...rows);
    return { ...page, totalCount: page.data.length, count: page.data.length } as Page;
  };

  /*
   * The live page plus the record shapes the Network API's client overview
   * allows besides a named, connected WIRED/WIRELESS client: an unnamed
   * device (no `name`, or `name: null`), a client with no lease yet
   * (`ipAddress: null`), and VPN/TELEPORT clients, which carry no
   * `macAddress` or `uplinkDeviceId`.
   */
  const realShaped = () =>
    withRows([
      {
        type: 'WIRELESS',
        id: '0b0f6c3e-1a7b-3f55-9d0e-0000000000a1',
        connectedAt: '2026-11-13T08:00:00Z',
        ipAddress: '192.168.11.200',
        macAddress: '02:00:00:00:00:f1',
        uplinkDeviceId: 'e33e2aae-6aed-34d1-91ee-782990063b83',
        access: { type: 'DEFAULT' },
      },
      {
        type: 'WIRELESS',
        id: '0b0f6c3e-1a7b-3f55-9d0e-0000000000a2',
        name: null,
        connectedAt: '2026-11-13T08:00:00Z',
        ipAddress: null,
        macAddress: '02:00:00:00:00:f2',
        uplinkDeviceId: null,
        access: { type: 'DEFAULT' },
      },
      {
        type: 'VPN',
        id: '0b0f6c3e-1a7b-3f55-9d0e-0000000000a3',
        name: 'vpn-client',
        connectedAt: '2026-11-13T08:00:00Z',
        ipAddress: '192.168.2.2',
        access: { type: 'DEFAULT' },
      },
      {
        type: 'TELEPORT',
        id: '0b0f6c3e-1a7b-3f55-9d0e-0000000000a4',
        name: 'teleport-client',
        connectedAt: null,
        access: null,
      },
    ]);

  it('a real-shaped page with unnamed, lease-less, VPN and Teleport clients parses whole', async () => {
    const page = realShaped();
    serve(page);
    const { records: clients, skipped } = await official().listClients(SITE_ID);
    expect(clients.map((c) => c.id)).toEqual(page.data.map((c) => c.id));
    expect(skipped).toEqual([]);
    expect(stderr).not.toHaveBeenCalled();
  });

  it('one malformed record is skipped and the others are returned', async () => {
    const page = live();
    delete page.data[0]!.type;
    page.data[1]!.id = 42;
    serve(page);
    const { records: clients } = await official().listClients(SITE_ID);
    expect(clients.map((c) => c.id)).toEqual(page.data.slice(2).map((c) => c.id));
  });

  it('a skipped record keeps only its id and MAC, when they are strings', async () => {
    const page = live();
    const [first, second] = [page.data[0]!, page.data[1]!];
    delete first.type;
    second.id = 42;
    serve(page);
    const { skipped } = await official().listClients(SITE_ID);
    expect(skipped).toEqual([
      { id: first.id, macAddress: first.macAddress },
      { macAddress: second.macAddress },
    ]);
  });

  it('skipped records are logged once to stderr with the count and ids only', async () => {
    const page = live();
    const first = page.data[0]!;
    delete first.type;
    serve(page);
    await official().listClients(SITE_ID);
    expect(stderr).toHaveBeenCalledOnce();
    const line = String(stderr.mock.calls[0]![0]);
    expect(line).toBe(
      `unifi-mcp: GET /v1/sites/${SITE_ID}/clients skipped 1 of ${page.data.length} client records that lack fields unifi-mcp reads (ids: ${String(first.id)})`,
    );
    for (const value of [first.name, first.macAddress, first.ipAddress].filter(Boolean))
      expect(line).not.toContain(String(value));
  });

  it('the stderr line names at most ten ids', async () => {
    const page = live();
    const bad = Array.from({ length: 12 }, (_, i) => ({ id: `bad-${i}` }));
    page.data.push(...bad);
    serve({ ...page, totalCount: page.data.length });
    await official().listClients(SITE_ID);
    const line = String(stderr.mock.calls[0]![0]);
    expect(line).toContain('bad-9, and 2 more)');
    expect(line).not.toContain('bad-10');
  });

  it('paging still counts skipped records, so it stops at totalCount', async () => {
    const page = live();
    delete page.data[0]!.id;
    let calls = 0;
    server.use(
      http.get(`${S}/clients`, () => {
        calls++;
        return HttpResponse.json(page as never);
      }),
    );
    expect((await official().listClients(SITE_ID)).records).toHaveLength(page.data.length - 1);
    expect(calls).toBe(1);
  });
});

describe('official shape changes', () => {
  it('a client page where no record has the used fields is an endpoint change naming the path', async () => {
    const page = structuredClone(liveFixture('official-clients')) as Page;
    for (const row of page.data) delete row.type;
    server.use(http.get(`${S}/clients`, () => HttpResponse.json(page as never)));
    const error = await failure(official().listClients(SITE_ID));
    expect(error.kind).toBe('endpoint-changed');
    expect(error.message).toContain(`/v1/sites/${SITE_ID}/clients`);
  });

  it('a client page without the paging envelope is an endpoint change', async () => {
    const page = structuredClone(liveFixture('official-clients')) as Record<string, unknown>;
    delete page.totalCount;
    server.use(http.get(`${S}/clients`, () => HttpResponse.json(page as never)));
    expect((await failure(official().listClients(SITE_ID))).kind).toBe('endpoint-changed');
  });
});
