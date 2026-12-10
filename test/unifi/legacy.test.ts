import { HttpResponse, http } from 'msw';
import { describe, expect, it } from 'vitest';
import { createLegacyApi, type LegacyApi } from '../../src/unifi/legacy.js';
import { liveFixture } from '../fixtures/live.js';
import { FLEX_MAC, GW_MAC, LIVE_LINKS, statDevice } from './topology.js';
import {
  LEGACY,
  failure,
  htmlNotFound,
  legacyNotFound,
  sysinfoHandler,
  testClient,
  useServer,
  withoutField,
} from './helpers.js';

const server = useServer();
const legacy = (): LegacyApi => createLegacyApi(testClient());
const REF = 'default';
const RANGE = { start: 1, end: 2 };

interface Case {
  name: string;
  /** Console path under /s/default, and the fixture that answers it. */
  endpoint: string;
  fixture: string;
  method?: 'GET' | 'POST';
  /** A field a tool reads; deleting it must read as a changed endpoint. */
  field: string;
  call(api: LegacyApi): Promise<unknown>;
  /** Extra endpoints the call also reads. */
  also?: { endpoint: string; fixture: string }[];
}

const cases: Case[] = [
  {
    name: 'sysinfo',
    endpoint: 'stat/sysinfo',
    fixture: 'legacy-stat-sysinfo',
    field: 'version',
    call: (a) => a.sysinfo(REF),
  },
  {
    name: 'health',
    endpoint: 'stat/health',
    fixture: 'legacy-stat-health',
    field: 'subsystem',
    call: (a) => a.health(REF),
  },
  {
    name: 'stations',
    endpoint: 'stat/sta',
    fixture: 'legacy-stat-sta',
    field: 'mac',
    call: (a) => a.stations(REF),
  },
  {
    name: 'devicesBasic',
    endpoint: 'stat/device-basic',
    fixture: 'legacy-stat-device-basic',
    field: 'model',
    call: (a) => a.devicesBasic(REF),
  },
  {
    name: 'knownClients',
    endpoint: 'rest/user',
    fixture: 'legacy-rest-user',
    field: 'mac',
    call: (a) => a.knownClients(REF),
    also: [{ endpoint: 'stat/sta', fixture: 'legacy-stat-sta' }],
  },
  {
    name: 'portForwards',
    endpoint: 'rest/portforward',
    fixture: 'legacy-rest-portforward',
    field: 'fwd',
    call: (a) => a.portForwards(REF),
  },
  {
    name: 'wlanConf',
    endpoint: 'rest/wlanconf',
    fixture: 'legacy-rest-wlanconf',
    field: 'security',
    call: (a) => a.wlanConf(REF),
  },
  {
    name: 'networkConf',
    endpoint: 'rest/networkconf',
    fixture: 'legacy-rest-networkconf',
    field: 'purpose',
    call: (a) => a.networkConf(REF),
  },
  {
    name: 'settings',
    endpoint: 'rest/setting',
    fixture: 'legacy-rest-setting',
    field: 'key',
    call: (a) => a.settings(REF),
  },
  {
    name: 'rogueAps',
    endpoint: 'stat/rogueap',
    fixture: 'legacy-stat-rogueap',
    field: 'bssid',
    call: (a) => a.rogueAps(REF),
  },
  {
    name: 'report',
    endpoint: 'stat/report/5minutes.site',
    fixture: 'legacy-stat-report-5minutes-site',
    method: 'POST',
    field: 'time',
    call: (a) => a.report(REF, '5minutes', 'site', RANGE, ['num_sta']),
  },
  {
    name: 'stationDpi',
    endpoint: 'stat/stadpi',
    fixture: 'legacy-stat-stadpi',
    method: 'POST',
    field: 'x',
    call: (a) => a.stationDpi(REF, ['02:00:00:00:00:05']),
  },
  {
    name: 'siteDpi',
    endpoint: 'stat/sitedpi',
    fixture: 'legacy-stat-sitedpi',
    field: 'x',
    call: (a) => a.siteDpi(REF),
  },
];

function serve(c: Case, body: unknown) {
  const handler = c.method === 'POST' ? http.post : http.get;
  server.use(handler(`${LEGACY}/${c.endpoint}`, () => HttpResponse.json(body as never)));
  for (const extra of c.also ?? []) {
    server.use(
      http.get(`${LEGACY}/${extra.endpoint}`, () =>
        HttpResponse.json(liveFixture(extra.fixture) as never),
      ),
    );
  }
}

function serveRaw(c: Case, respond: () => Response) {
  const handler = c.method === 'POST' ? http.post : http.get;
  server.use(handler(`${LEGACY}/${c.endpoint}`, respond));
  for (const extra of c.also ?? []) {
    server.use(
      http.get(`${LEGACY}/${extra.endpoint}`, () =>
        HttpResponse.json(liveFixture(extra.fixture) as never),
      ),
    );
  }
}

describe('legacy API parses the live fixtures', () => {
  for (const c of cases) {
    it(`${c.name} returns the fixture's data`, async () => {
      serve(c, liveFixture(c.fixture));
      const result = await c.call(legacy());
      const rows = (liveFixture(c.fixture) as { data: unknown[] }).data;
      if (c.name === 'sysinfo') expect(result).toMatchObject({ version: '10.6.109' });
      else expect(result).toHaveLength(rows.length);
    });
  }

  it('sysinfo returns the console name and version', async () => {
    server.use(sysinfoHandler());
    const info = await legacy().sysinfo(REF);
    expect(info).toMatchObject({ name: 'Gateway CGU', version: '10.6.109' });
  });
});

describe('legacy API maps rows for tools', () => {
  it('portForwards renames the console fields', async () => {
    server.use(
      http.get(`${LEGACY}/rest/portforward`, () =>
        HttpResponse.json(liveFixture('legacy-rest-portforward') as never),
      ),
    );
    const [first] = await legacy().portForwards(REF);
    expect(first).toEqual({
      id: '69382fa41d4c99459c112d5a',
      name: 'Synology',
      enabled: true,
      fwd: '192.168.10.3',
      dstPort: '61119',
      fwdPort: '6690',
      proto: 'tcp_udp',
      src: 'any',
    });
  });

  it('knownClients joins rest/user with the live address and network from stat/sta', async () => {
    server.use(
      http.get(`${LEGACY}/rest/user`, () =>
        HttpResponse.json({
          meta: { rc: 'ok' },
          data: [
            {
              _id: 'u1',
              mac: 'aa:01',
              hostname: 'laptop',
              first_seen: 10,
              last_seen: 20,
              last_ip: '10.0.0.9',
              last_connection_network_id: 'old',
            },
            { _id: 'u2', mac: 'aa:02', name: 'Printer', hostname: 'hp', blocked: true },
            { _id: 'u3', mac: 'aa:03' },
          ],
        }),
      ),
      http.get(`${LEGACY}/stat/sta`, () =>
        HttpResponse.json({
          meta: { rc: 'ok' },
          data: [
            { mac: 'aa:01', is_wired: false, ip: '10.0.0.5', network_id: 'net-1', last_seen: 30 },
          ],
        }),
      ),
    );
    expect(await legacy().knownClients(REF)).toEqual([
      {
        id: 'u1',
        mac: 'aa:01',
        ip: '10.0.0.5',
        name: 'laptop',
        networkId: 'net-1',
        wired: false,
        blocked: false,
        connected: true,
        firstSeen: 10,
        lastSeen: 30,
      },
      {
        id: 'u2',
        mac: 'aa:02',
        ip: undefined,
        name: 'Printer',
        networkId: undefined,
        wired: undefined,
        blocked: true,
        connected: false,
        firstSeen: undefined,
        lastSeen: undefined,
      },
      {
        id: 'u3',
        mac: 'aa:03',
        ip: undefined,
        name: 'aa:03',
        networkId: undefined,
        wired: undefined,
        blocked: false,
        connected: false,
        firstSeen: undefined,
        lastSeen: undefined,
      },
    ]);
  });

  it('knownClients falls back through each address and name source, skipping empty strings', async () => {
    server.use(
      http.get(`${LEGACY}/rest/user`, () =>
        HttpResponse.json({
          meta: { rc: 'ok' },
          data: [
            { _id: 'a', mac: 'aa:11', name: '', hostname: '', last_ip: '', fixed_ip: '192.0.2.4' },
            { _id: 'b', mac: 'aa:12', hostname: 'host-b', last_ip: '192.0.2.3' },
            { _id: 'c', mac: 'aa:13', last_connection_network_id: 'net-old' },
            { _id: 'd', mac: 'aa:14', is_wired: true },
            { _id: 'e', mac: 'aa:15' },
            { _id: 'f', mac: 'aa:16' },
          ],
        }),
      ),
      http.get(`${LEGACY}/stat/sta`, () =>
        HttpResponse.json({
          meta: { rc: 'ok' },
          data: [
            {
              mac: 'aa:13',
              is_wired: false,
              ip: '',
              last_ip: '192.0.2.2',
              name: 'sta-name',
              network_id: '',
            },
            {
              mac: 'aa:14',
              is_wired: true,
              hostname: 'sta-host',
              sw_mac: '',
              ap_mac: 'aa:ff',
              sw_port: 3,
            },
            { mac: 'aa:15', is_wired: true, hostname: '', sw_mac: 'aa:ee', sw_port: 4 },
            { mac: 'aa:16', is_wired: false, ip: '192.0.2.1' },
          ],
        }),
      ),
    );
    const known = await legacy().knownClients(REF);
    const by = (mac: string) => known.find((c) => c.mac === mac)!;
    expect(by('aa:11')).toMatchObject({ ip: '192.0.2.4', name: 'aa:11', networkId: undefined });
    expect(by('aa:12')).toMatchObject({ ip: '192.0.2.3', name: 'host-b' });
    expect(by('aa:13')).toMatchObject({
      ip: '192.0.2.2',
      name: 'sta-name',
      networkId: 'net-old',
    });
    expect(by('aa:14')).toMatchObject({ name: 'sta-host', uplinkMac: 'aa:ff', uplinkPort: 3 });
    expect(by('aa:15')).toMatchObject({ name: 'aa:15', uplinkMac: 'aa:ee', uplinkPort: 4 });
    expect(by('aa:16')).toMatchObject({ ip: '192.0.2.1' });
  });

  it('knownClients places an offline client where rest/user last saw it (R15)', async () => {
    server.use(
      http.get(`${LEGACY}/rest/user`, () =>
        HttpResponse.json(liveFixture('legacy-rest-user') as never),
      ),
      http.get(`${LEGACY}/stat/sta`, () =>
        HttpResponse.json(liveFixture('legacy-stat-sta') as never),
      ),
    );
    const known = await legacy().knownClients(REF);
    // The second data-archive: offline, last seen wired on device-2 port 7, on pi-cluster.
    const offline = known.find((c) => c.ip === '192.168.0.194')!;
    expect(offline).toMatchObject({
      connected: false,
      networkId: '6ae51197aa840627805aa50a',
      uplinkMac: '02:00:00:00:00:02',
      uplinkPort: 7,
    });
    // A connected client keeps the live station's uplink.
    expect(known.find((c) => c.name === 'client-22')).toMatchObject({
      connected: true,
      uplinkMac: '02:00:00:00:00:02',
      uplinkPort: 7,
    });
    // An offline wireless client gets its AP but no port.
    const wifi = known.find((c) => c.ip === '192.168.11.146')!;
    expect(wifi).toMatchObject({ connected: false, uplinkMac: '02:00:00:00:00:03' });
    expect(wifi.uplinkPort).toBeUndefined();
  });

  it('deviceLinks reads each device uplink from stat/device, last_uplink when offline (R15)', async () => {
    const specs = LIVE_LINKS.map((l) => (l.mac === FLEX_MAC ? { ...l, offline: true } : l));
    server.use(
      http.get(`${LEGACY}/stat/device`, () => HttpResponse.json(statDevice(specs) as never)),
    );
    expect(await legacy().deviceLinks(REF)).toEqual([
      { mac: GW_MAC, name: 'Gateway CGU' },
      { mac: '02:00:00:00:00:02', name: 'device-2', uplinkMac: GW_MAC, uplinkPort: 3 },
      { mac: FLEX_MAC, name: 'device-4', uplinkMac: GW_MAC, uplinkPort: 4 },
      { mac: '02:00:00:00:00:03', name: 'device-3', uplinkMac: FLEX_MAC, uplinkPort: 8 },
    ]);
  });

  it('devices reads uplink, ports and radios from the captured stat/device', async () => {
    server.use(
      http.get(`${LEGACY}/stat/device`, () =>
        HttpResponse.json(liveFixture('legacy-stat-device') as never),
      ),
    );
    const rows = await legacy().devices(REF);
    const gw = rows.find((d) => d.mac === GW_MAC)!;
    expect(gw).toMatchObject({ type: 'udm' });
    expect(gw.uplinkMac).toBeUndefined();
    expect(gw.ports.every((p) => p.poeInUse === undefined)).toBe(true);
    const ap = rows.find((d) => d.mac === '02:00:00:00:00:03')!;
    expect(ap).toMatchObject({ uplinkMac: FLEX_MAC, uplinkPort: 8, ports: [] });
    expect(ap.radios).toEqual([
      { radio: 'ng', channel: 11, clients: 9 },
      { radio: 'na', channel: 44, clients: 4 },
    ]);
  });

  it('devices: an offline device has only where it last hung', async () => {
    const specs = LIVE_LINKS.map((l) => (l.mac === FLEX_MAC ? { ...l, offline: true } : l));
    server.use(
      http.get(`${LEGACY}/stat/device`, () => HttpResponse.json(statDevice(specs) as never)),
    );
    const flex = (await legacy().devices(REF)).find((d) => d.mac === FLEX_MAC)!;
    expect(flex.uplinkMac).toBeUndefined();
    expect(flex).toMatchObject({ lastUplinkMac: GW_MAC, lastUplinkPort: 4 });
  });

  it('devices: a port without its up state is a changed endpoint', async () => {
    const body = structuredClone(liveFixture('legacy-stat-device')) as {
      data: Array<{ port_table: Record<string, unknown>[] }>;
    };
    delete body.data[0]!.port_table[0]!.up;
    server.use(
      http.get(`${LEGACY}/stat/device`, () => HttpResponse.json(body as never)),
      sysinfoHandler(),
    );
    expect((await failure(legacy().devices(REF))).kind).toBe('endpoint-changed');
  });

  it('deviceLinks reads only the uplinks: a port or radio missing a field does not matter', async () => {
    const body = statDevice(LIVE_LINKS) as { data: Record<string, unknown>[] };
    body.data[1]!.port_table = [{ port_idx: 1 }, { up: true }];
    body.data[3]!.radio_table_stats = [{ channel: 11 }];
    server.use(http.get(`${LEGACY}/stat/device`, () => HttpResponse.json(body as never)));
    expect(await legacy().deviceLinks(REF)).toHaveLength(4);
  });

  it('deviceLinks: a row without its mac is a changed endpoint', async () => {
    const body = statDevice(LIVE_LINKS) as { data: Record<string, unknown>[] };
    delete body.data[1]!.mac;
    server.use(
      http.get(`${LEGACY}/stat/device`, () => HttpResponse.json(body as never)),
      sysinfoHandler(),
    );
    expect((await failure(legacy().deviceLinks(REF))).kind).toBe('endpoint-changed');
  });

  it('report posts the attrs and range in ms and keeps the requested attributes', async () => {
    let body: unknown;
    server.use(
      http.post(`${LEGACY}/stat/report/hourly.gw`, async ({ request }) => {
        body = await request.json();
        return HttpResponse.json(liveFixture('legacy-stat-report-hourly-gw') as never);
      }),
    );
    const rows = await legacy().report(REF, 'hourly', 'gw', { start: 5, end: 9 }, ['cpu', 'mem']);
    expect(body).toEqual({ attrs: ['cpu', 'mem'], start: 5, end: 9 });
    expect(rows[0]).toMatchObject({ cpu: expect.any(Number), time: expect.any(Number) });
  });

  it('a wireless setting never carries the passphrase', async () => {
    server.use(
      http.get(`${LEGACY}/rest/wlanconf`, () =>
        HttpResponse.json(liveFixture('legacy-rest-wlanconf') as never),
      ),
    );
    const rows = await legacy().wlanConf(REF);
    expect(JSON.stringify(rows)).not.toContain('x_passphrase');
  });
});

describe('legacy API reports a changed endpoint', () => {
  for (const c of cases) {
    // sysinfo is where the version comes from, so when it is the broken one there is none.
    const version = c.name === 'sysinfo' ? 'unknown' : '10.6.109';
    const expected = `the console's legacy endpoint ${c.endpoint} changed or is gone (Network ${version}); update unifi-mcp`;
    const serveVersion = () => c.name === 'sysinfo' || server.use(sysinfoHandler());

    it(`${c.name}: HTML 404 page`, async () => {
      serveRaw(c, htmlNotFound);
      serveVersion();
      const error = await failure(c.call(legacy()));
      expect(error.kind).toBe('endpoint-changed');
      expect(error.message).toBe(expected);
    });

    it(`${c.name}: api.err.NotFound`, async () => {
      serveRaw(c, legacyNotFound);
      serveVersion();
      const error = await failure(c.call(legacy()));
      expect(error.kind).toBe('endpoint-changed');
      expect(error.message).toBe(expected);
    });

    if (c.field === 'x') continue; // the DPI fixtures have no fields to delete
    it(`${c.name}: a used field (${c.field}) is gone`, async () => {
      serve(c, withoutField(c.fixture, c.field));
      serveVersion();
      const error = await failure(c.call(legacy()));
      expect(error.kind).toBe('endpoint-changed');
      expect(error.message).toBe(expected);
    });
  }

  it('says the version is unknown when sysinfo fails too', async () => {
    server.use(
      http.get(`${LEGACY}/stat/health`, htmlNotFound),
      http.get(`${LEGACY}/stat/sysinfo`, htmlNotFound),
    );
    const error = await failure(legacy().health(REF));
    expect(error.message).toBe(
      "the console's legacy endpoint stat/health changed or is gone (Network unknown); update unifi-mcp",
    );
  });

  it('reads the version once', async () => {
    let reads = 0;
    server.use(
      http.get(`${LEGACY}/stat/health`, htmlNotFound),
      http.get(`${LEGACY}/stat/sta`, htmlNotFound),
      http.get(`${LEGACY}/stat/sysinfo`, () => {
        reads++;
        return HttpResponse.json(liveFixture('legacy-stat-sysinfo') as never);
      }),
    );
    const api = legacy();
    await failure(api.health(REF));
    await failure(api.stations(REF));
    expect(reads).toBe(1);
  });

  it('leaves other failures alone: 401 stays a status error', async () => {
    server.use(http.get(`${LEGACY}/stat/health`, () => HttpResponse.json({}, { status: 401 })));
    const error = await failure(legacy().health(REF));
    expect(error.kind).toBe('status');
    expect(error.status).toBe(401);
  });
});

describe('legacy API classifies console errors by message', () => {
  const body = (msg: string) => ({ meta: { rc: 'error', msg }, data: [] });
  const url = `${LEGACY}/stat/health`;

  it('200 with api.err.InvalidObject is a status error carrying the message', async () => {
    server.use(http.get(url, () => HttpResponse.json(body('api.err.InvalidObject'))));
    const error = await failure(legacy().health(REF));
    expect(error.kind).toBe('status');
    expect(error.message).toContain('api.err.InvalidObject');
  });

  it('400 with api.err.InvalidObject is a status error carrying the message', async () => {
    server.use(
      http.get(url, () => HttpResponse.json(body('api.err.InvalidObject'), { status: 400 })),
    );
    const error = await failure(legacy().health(REF));
    expect(error.kind).toBe('status');
    expect(error.status).toBe(400);
    expect(error.message).toContain('api.err.InvalidObject');
  });

  it('400 with api.err.NotFound is a changed endpoint', async () => {
    server.use(
      http.get(url, () => HttpResponse.json(body('api.err.NotFound'), { status: 400 })),
      sysinfoHandler(),
    );
    const error = await failure(legacy().health(REF));
    expect(error.kind).toBe('endpoint-changed');
    expect(error.message).toBe(
      "the console's legacy endpoint stat/health changed or is gone (Network 10.6.109); update unifi-mcp",
    );
  });

  it('404 with api.err.NotFound is a changed endpoint', async () => {
    server.use(
      http.get(url, () => HttpResponse.json(body('api.err.NotFound'), { status: 404 })),
      sysinfoHandler(),
    );
    expect((await failure(legacy().health(REF))).kind).toBe('endpoint-changed');
  });
});
