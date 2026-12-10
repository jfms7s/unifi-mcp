import { HttpResponse, delay, http } from 'msw';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { UnifiMcpConfig } from '../../src/config.js';
import {
  createUnifiHttpClient,
  type FetchFn,
  type FetchInit,
  type FetchResponse,
} from '../../src/http/client.js';
import { UnifiApiError } from '../../src/http/errors.js';
import { PinnedCertificateMismatch } from '../../src/http/tls.js';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const KEY = 'console-secret-key';
const SM_KEY = 'site-manager-secret-key';
const BASE = 'https://console.test';
const FP = 'AB:'.repeat(31) + 'CD';

// msw intercepts globalThis.fetch, not undici's own fetch. The pinned
// dispatcher is undici 7's and means nothing to Node's bundled fetch, so it is
// dropped here; test/http/tls.test.ts covers it against a real TLS server.
const viaMsw: FetchFn = (url, init) =>
  globalThis.fetch(url, {
    method: init.method,
    headers: init.headers,
    body: init.body,
    signal: init.signal,
    redirect: init.redirect,
  });

function config(overrides: Partial<UnifiMcpConfig> = {}): UnifiMcpConfig {
  return {
    console: { baseUrl: BASE, apiKey: KEY, tls: { fingerprint: FP } },
    siteManagerApiKey: SM_KEY,
    readOnly: false,
    protectedNetworks: [],
    acceptedFindings: [],
    transport: 'stdio',
    port: 3000,
    ...overrides,
  };
}

const client = createUnifiHttpClient(config(), { fetch: viaMsw });

async function failure(promise: Promise<unknown>): Promise<UnifiApiError> {
  const error = await promise.catch((e: unknown) => e);
  expect(error).toBeInstanceOf(UnifiApiError);
  return error as UnifiApiError;
}

describe('createUnifiHttpClient', () => {
  it('sends X-API-KEY and never the key in errors', async () => {
    let sent: string | null = null;
    server.use(
      http.get(`${BASE}/proxy/network/integration/v1/sites`, ({ request }) => {
        sent = request.headers.get('X-API-KEY');
        // A console that echoes the key back must not leak it through the error.
        return HttpResponse.text(`internal error for key ${sent}`, { status: 500 });
      }),
    );
    const error = await failure(client.request('official', 'GET', '/v1/sites'));
    expect(sent).toBe(KEY);
    expect(error.kind).toBe('status');
    expect(error.status).toBe(500);
    expect(String(error)).not.toContain(KEY);
    expect(JSON.stringify(error)).not.toContain(KEY);
  });

  it.each([
    ['official', `${BASE}/proxy/network/integration/v1/sites`],
    ['legacy', `${BASE}/proxy/network/api/v1/sites`],
    ['v2', `${BASE}/proxy/network/v2/api/v1/sites`],
  ] as const)('maps %s to its base path', async (api, url) => {
    server.use(http.get(url, () => HttpResponse.json({ ok: api })));
    await expect(client.request(api, 'GET', '/v1/sites')).resolves.toEqual({ ok: api });
  });

  it('sends the Site Manager key to api.ui.com', async () => {
    let sent: string | null = null;
    server.use(
      http.get('https://api.ui.com/v1/hosts', ({ request }) => {
        sent = request.headers.get('X-API-KEY');
        return HttpResponse.json({ data: [] });
      }),
    );
    await expect(client.request('sitemanager', 'GET', '/v1/hosts')).resolves.toEqual({ data: [] });
    expect(sent).toBe(SM_KEY);
  });

  it('refuses Site Manager calls without a key', async () => {
    const bare = createUnifiHttpClient(config({ siteManagerApiKey: undefined }), { fetch: viaMsw });
    await expect(bare.request('sitemanager', 'GET', '/v1/hosts')).rejects.toThrow(
      'Site Manager is not configured (UNIFI_SITE_MANAGER_API_KEY)',
    );
  });

  it('serialises query parameters and drops undefined and null', async () => {
    let url: URL | undefined;
    server.use(
      http.get(`${BASE}/proxy/network/integration/v1/sites/s1/clients`, ({ request }) => {
        url = new URL(request.url);
        return HttpResponse.json({ data: [] });
      }),
    );
    await client.request('official', 'GET', '/v1/sites/s1/clients', {
      query: { offset: 0, limit: 200, filter: undefined, other: null },
    });
    expect(url?.searchParams.get('offset')).toBe('0');
    expect(url?.searchParams.get('limit')).toBe('200');
    expect(url?.searchParams.has('filter')).toBe(false);
    expect(url?.searchParams.has('other')).toBe(false);
  });

  it('sends a JSON body with its content type', async () => {
    let seen: { body: unknown; type: string | null } | undefined;
    server.use(
      http.post(
        `${BASE}/proxy/network/api/s/default/stat/report/daily.site`,
        async ({ request }) => {
          seen = { body: await request.json(), type: request.headers.get('Content-Type') };
          return HttpResponse.json({ meta: { rc: 'ok' }, data: [] });
        },
      ),
    );
    await client.request('legacy', 'POST', '/s/default/stat/report/daily.site', {
      body: { attrs: ['bytes'] },
    });
    expect(seen).toEqual({ body: { attrs: ['bytes'] }, type: 'application/json' });
  });

  it('returns undefined for 204 and empty bodies', async () => {
    server.use(
      http.delete(
        `${BASE}/proxy/network/integration/v1/x`,
        () => new HttpResponse(null, { status: 204 }),
      ),
      http.put(
        `${BASE}/proxy/network/integration/v1/x`,
        () => new HttpResponse('', { status: 200 }),
      ),
    );
    await expect(client.request('official', 'DELETE', '/v1/x')).resolves.toBeUndefined();
    await expect(client.request('official', 'PUT', '/v1/x', { body: {} })).resolves.toBeUndefined();
  });

  it('401 explains the key', async () => {
    server.use(
      http.get(
        `${BASE}/proxy/network/integration/v1/sites`,
        () => new HttpResponse(null, { status: 401 }),
      ),
    );
    const error = await failure(client.request('official', 'GET', '/v1/sites'));
    expect(error.kind).toBe('status');
    expect(error.status).toBe(401);
    expect(error.detail).toBe('the console rejected UNIFI_API_KEY; check the key still exists');
  });

  it("403 explains the admin's role", async () => {
    server.use(
      http.patch(`${BASE}/proxy/network/integration/v1/x`, () =>
        HttpResponse.json({ message: 'no' }, { status: 403 }),
      ),
    );
    const error = await failure(client.request('official', 'PATCH', '/v1/x', { body: {} }));
    expect(error.detail).toBe(
      "the key's admin lacks the role this needs (writes need a full admin)",
    );
  });

  it('times out with kind timeout', async () => {
    server.use(
      http.get(`${BASE}/proxy/network/integration/v1/sites`, async () => {
        await delay('infinite');
        return HttpResponse.json({});
      }),
    );
    const quick = createUnifiHttpClient(config(), { fetch: viaMsw, timeoutMs: 50 });
    const error = await failure(quick.request('official', 'GET', '/v1/sites'));
    expect(error.kind).toBe('timeout');
    expect(error.detail).toBe('no answer from the console after 0.05 s');
  });

  it('says 15 s by default', async () => {
    let abortedAfterMs = 0;
    const capture: FetchFn = (_url, init) =>
      new Promise((_resolve, reject) => {
        const started = Date.now();
        init.signal.addEventListener('abort', () => {
          abortedAfterMs = Date.now() - started;
          reject(init.signal.reason as Error);
        });
      });
    vi.useFakeTimers();
    try {
      const pending = createUnifiHttpClient(config(), { fetch: capture })
        .request('official', 'GET', '/v1/sites')
        .catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(15_000);
      const error = (await pending) as UnifiApiError;
      expect(error.kind).toBe('timeout');
      expect(error.detail).toBe('no answer from the console after 15 s');
      expect(abortedAfterMs).toBe(15_000);
    } finally {
      vi.useRealTimers();
    }
  });

  it('turns the ZBF-not-configured 400 into zbf-disabled', async () => {
    server.use(
      http.get(`${BASE}/proxy/network/integration/v1/sites/s1/firewall/zones`, () =>
        HttpResponse.json(
          {
            statusCode: 400,
            statusName: 'BAD_REQUEST',
            code: 'api.firewall.zone-based-firewall-not-configured',
            message: 'Zone Based Firewall is not configured',
            timestamp: '2026-11-01T10:00:00Z',
            requestPath: '/integration/v1/sites/s1/firewall/zones',
            requestId: 'r1',
          },
          { status: 400 },
        ),
      ),
    );
    const error = await failure(client.request('official', 'GET', '/v1/sites/s1/firewall/zones'));
    expect(error.kind).toBe('zbf-disabled');
    expect(error.status).toBe(400);
    expect(error.message).toBe(
      'Zone-Based Firewall is not enabled on this console; turn it on in the UniFi UI (Settings → Policy Engine)',
    );
  });

  it('uses the message of an official error body as the detail', async () => {
    server.use(
      http.get(`${BASE}/proxy/network/integration/v1/sites/s1/devices/d1`, () =>
        HttpResponse.json(
          { statusCode: 404, code: 'api.err.DeviceNotFound', message: 'Device d1 not found' },
          { status: 404 },
        ),
      ),
    );
    const error = await failure(client.request('official', 'GET', '/v1/sites/s1/devices/d1'));
    expect(error.detail).toBe('Device d1 not found');
    expect(error.message).toBe(
      'UniFi returned 404 for GET /proxy/network/integration/v1/sites/s1/devices/d1: Device d1 not found',
    );
  });

  it('uses meta.msg of a legacy error body as the detail', async () => {
    server.use(
      http.get(`${BASE}/proxy/network/api/s/default/stat/sta`, () =>
        HttpResponse.json(
          { meta: { rc: 'error', msg: 'api.err.NoSiteContext' }, data: [] },
          { status: 400 },
        ),
      ),
    );
    const error = await failure(client.request('legacy', 'GET', '/s/default/stat/sta'));
    expect(error.detail).toBe('api.err.NoSiteContext');
  });

  it('calls a 200 that is not JSON an endpoint change', async () => {
    server.use(
      http.get(`${BASE}/proxy/network/api/self`, () =>
        HttpResponse.text('<html>', { status: 200 }),
      ),
    );
    const error = await failure(client.request('legacy', 'GET', '/self'));
    expect(error.kind).toBe('endpoint-changed');
    expect(error.detail).toMatch(/not valid JSON/);
  });

  it.each(['official', 'sitemanager'] as const)(
    'refuses to follow a %s redirect and names only its origin',
    async (api) => {
      let followed = false;
      const from =
        api === 'sitemanager'
          ? 'https://api.ui.com/v1/hosts'
          : `${BASE}/proxy/network/integration/v1/hosts`;
      server.use(
        http.get(from, () =>
          HttpResponse.text('', {
            status: 302,
            headers: { Location: 'http://elsewhere.test/steal?token=abc' },
          }),
        ),
        http.get('http://elsewhere.test/steal', () => {
          followed = true;
          return HttpResponse.json({});
        }),
      );
      const error = await failure(client.request(api, 'GET', '/v1/hosts'));
      expect(error.kind).toBe('endpoint-changed');
      expect(error.status).toBe(302);
      expect(error.detail).toBe('unexpected redirect to http://elsewhere.test');
      expect(followed).toBe(false);
    },
  );

  it('reports a network failure as unreachable', async () => {
    server.use(http.get(`${BASE}/proxy/network/integration/v1/sites`, () => HttpResponse.error()));
    const error = await failure(client.request('official', 'GET', '/v1/sites'));
    expect(error.kind).toBe('unreachable');
    expect(error.message).toMatch(/^Cannot reach UniFi at https:\/\/console\.test for GET/);
  });
});

describe('createUnifiHttpClient characterisation', () => {
  function reply(
    status: number,
    body: string,
    headers: Record<string, string> = {},
  ): FetchResponse {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name) => headers[name.toLowerCase()] ?? null },
      text: () => Promise.resolve(body),
    };
  }

  function stub(response: FetchResponse | (() => Promise<FetchResponse>)) {
    const calls: { url: string; init: FetchInit }[] = [];
    const fetch: FetchFn = (url, init) => {
      calls.push({ url, init });
      return typeof response === 'function' ? response() : Promise.resolve(response);
    };
    return { calls, client: createUnifiHttpClient(config(), { fetch }) };
  }

  it('passes manual redirect, a dispatcher for the console, and none for Site Manager', async () => {
    const { calls, client: c } = stub(reply(200, '{}'));
    await c.request('official', 'GET', '/v1/x');
    await c.request('sitemanager', 'GET', '/v1/hosts');
    expect(calls[0]?.init.redirect).toBe('manual');
    expect(calls[0]?.init.dispatcher).toBeDefined();
    expect(calls[1]?.init.redirect).toBe('manual');
    expect(calls[1]?.init.dispatcher).toBeUndefined();
    expect(calls[1]?.url).toBe('https://api.ui.com/v1/hosts');
  });

  it('sends exact headers and body, with Content-Type only when there is a body', async () => {
    const { calls, client: c } = stub(reply(200, '{}'));
    await c.request('legacy', 'POST', '/x', { body: { a: 1 }, query: { q: 'v w' } });
    await c.request('legacy', 'GET', '/x');
    expect(calls[0]?.url).toBe(`${BASE}/proxy/network/api/x?q=v+w`);
    expect(calls[0]?.init.headers).toEqual({
      'X-API-KEY': KEY,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    });
    expect(calls[0]?.init.body).toBe('{"a":1}');
    expect(calls[1]?.init.headers).toEqual({ 'X-API-KEY': KEY, Accept: 'application/json' });
    expect(calls[1]?.init.body).toBeUndefined();
    expect(calls[1]?.url).toBe(`${BASE}/proxy/network/api/x`);
  });

  it('serialises an empty query to nothing', async () => {
    const { calls, client: c } = stub(reply(200, '{}'));
    await c.request('legacy', 'GET', '/x', { query: { a: undefined } });
    expect(calls[0]?.url).toBe(`${BASE}/proxy/network/api/x`);
  });

  it('sends a falsy body (0, false, null) as JSON', async () => {
    const { calls, client: c } = stub(reply(200, '{}'));
    await c.request('legacy', 'POST', '/x', { body: null });
    expect(calls[0]?.init.body).toBe('null');
    expect(calls[0]?.init.headers['Content-Type']).toBe('application/json');
  });

  it('maps a pinned certificate mismatch, even wrapped in causes, to certificate-changed', async () => {
    const mismatch = new PinnedCertificateMismatch('AA', 'BB');
    const wrapped = new TypeError('fetch failed', { cause: new Error('mid', { cause: mismatch }) });
    const { client: c } = stub(() => Promise.reject(wrapped));
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('certificate-changed');
    expect(error.status).toBeUndefined();
    expect(error.detail).toBe('console certificate changed: expected AA, got BB');
  });

  it('reports the root cause message of a wrapped failure as unreachable', async () => {
    const wrapped = new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED') });
    const { client: c } = stub(() => Promise.reject(wrapped));
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('unreachable');
    expect(error.detail).toBe('connect ECONNREFUSED');
  });

  it('stringifies a non-Error rejection as unreachable', async () => {
    const { client: c } = stub(() => Promise.reject('boom' as unknown as Error));
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('unreachable');
    expect(error.detail).toBe('boom');
  });

  it('treats a failure while reading the body like a failed fetch', async () => {
    const response: FetchResponse = {
      ...reply(200, ''),
      text: () => Promise.reject(new Error('body broke')),
    };
    const { client: c } = stub(response);
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('unreachable');
    expect(error.detail).toBe('body broke');
  });

  it('redacts both keys from unreachable and status details', async () => {
    const { client: c } = stub(() => Promise.reject(new Error(`bad ${KEY} and ${SM_KEY}`)));
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.detail).toBe('bad [redacted] and [redacted]');
    const { client: c2 } = stub(reply(500, `echo ${SM_KEY}`));
    const error2 = await failure(c2.request('sitemanager', 'GET', '/v1/x'));
    expect(error2.detail).toBe('echo [redacted]');
  });

  it('does not redact an absent Site Manager key or empty secrets', async () => {
    const bare = createUnifiHttpClient(config({ siteManagerApiKey: undefined }), {
      fetch: () => Promise.reject(new Error('plain')),
    });
    const error = await failure(bare.request('official', 'GET', '/v1/x'));
    expect(error.detail).toBe('plain');
  });

  it('reports a timeout that fires while the body is being read', async () => {
    let signal: AbortSignal | undefined;
    const fetch: FetchFn = (_url, init) => {
      signal = init.signal;
      return Promise.resolve({
        ...reply(200, ''),
        text: () =>
          new Promise<string>((_res, rej) => {
            init.signal.addEventListener('abort', () => rej(new Error('aborted')));
          }),
      });
    };
    const c = createUnifiHttpClient(config(), { fetch, timeoutMs: 20 });
    const error = await failure(c.request('sitemanager', 'GET', '/v1/x'));
    expect(error.kind).toBe('timeout');
    expect(error.detail).toBe('no answer from Site Manager after 0.02 s');
    expect(signal?.aborted).toBe(true);
  });

  it('does not abort after a completed request', async () => {
    const { calls, client: c } = stub(reply(200, '{}'));
    await c.request('official', 'GET', '/v1/x');
    await new Promise((r) => setTimeout(r, 5));
    expect(calls[0]?.init.signal.aborted).toBe(false);
  });

  it.each([
    [299, 'status'],
    [300, 'endpoint-changed'],
    [399, 'endpoint-changed'],
    [400, 'status'],
  ])('classifies HTTP %i as %s', async (code, kind) => {
    const { client: c } = stub(reply(code, '{"message":"m"}', { location: '/next' }));
    if (code === 299) {
      await expect(c.request('official', 'GET', '/v1/x')).resolves.toEqual({ message: 'm' });
      return;
    }
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe(kind);
    expect(error.status).toBe(code);
  });

  it('names only the origin of a relative redirect, resolved against the request', async () => {
    const { client: c } = stub(reply(301, '', { location: '/login?token=abc' }));
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.detail).toBe(`unexpected redirect to ${BASE}`);
  });

  it('gives a bare message for a redirect with no or unparsable location', async () => {
    const none = stub(reply(302, ''));
    expect((await failure(none.client.request('official', 'GET', '/v1/x'))).detail).toBe(
      'unexpected redirect',
    );
    const bad = stub(reply(302, '', { location: 'http://[bad' }));
    expect((await failure(bad.client.request('official', 'GET', '/v1/x'))).detail).toBe(
      'unexpected redirect',
    );
  });

  it('checks the redirect before the body is parsed', async () => {
    const { client: c } = stub(
      reply(307, '{"code":"api.firewall.zone-based-firewall-not-configured"}'),
    );
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('endpoint-changed');
  });

  it('describes 5xx and 4xx with an empty body', async () => {
    const a = stub(reply(503, '  '));
    expect((await failure(a.client.request('official', 'GET', '/v1/x'))).detail).toBe(
      'server error with no response body',
    );
    const b = stub(reply(404, ''));
    expect((await failure(b.client.request('official', 'GET', '/v1/x'))).detail).toBe(
      'no response body',
    );
  });

  it('401 on Site Manager names the Site Manager key', async () => {
    const { client: c } = stub(reply(401, ''));
    const error = await failure(c.request('sitemanager', 'GET', '/v1/x'));
    expect(error.detail).toBe(
      'Site Manager rejected UNIFI_SITE_MANAGER_API_KEY; check the key still exists',
    );
  });

  it('falls back to raw text for a non-JSON error body and truncates it', async () => {
    const long = 'x'.repeat(250);
    const { client: c } = stub(reply(502, `<html>${long}</html>`));
    const error = await failure(c.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('status');
    expect(error.detail).toBe(`${`<html>${long}`.slice(0, 200)}...`);
  });

  it('prefers message, then error, then meta.msg, and ignores empty or non-string ones', async () => {
    const cases: [unknown, string][] = [
      [{ message: 'm', error: 'e' }, 'm'],
      [{ error: 'e' }, 'e'],
      [{ meta: { msg: 'mm' } }, 'mm'],
      [{ message: '' }, '{"message":""}'],
      [{ message: 5 }, '{"message":5}'],
    ];
    for (const [body, expected] of cases) {
      const { client: c } = stub(reply(400, JSON.stringify(body)));
      expect((await failure(c.request('legacy', 'GET', '/x'))).detail).toBe(expected);
    }
  });

  it('only treats a 400 with the ZBF code as zbf-disabled', async () => {
    const code = '{"code":"api.firewall.zone-based-firewall-not-configured"}';
    const other = stub(reply(409, code));
    expect((await failure(other.client.request('official', 'GET', '/v1/x'))).kind).toBe('status');
    const wrong = stub(reply(400, '{"code":"other"}'));
    expect((await failure(wrong.client.request('official', 'GET', '/v1/x'))).kind).toBe('status');
    const arr = stub(reply(400, '[1]'));
    expect((await failure(arr.client.request('official', 'GET', '/v1/x'))).kind).toBe('status');
    const nul = stub(reply(400, 'null'));
    expect((await failure(nul.client.request('official', 'GET', '/v1/x'))).kind).toBe('status');
  });

  it('returns parsed falsy JSON values and rejects a 200 with JSON-unparsable text', async () => {
    const zero = stub(reply(200, '0'));
    await expect(zero.client.request('official', 'GET', '/v1/x')).resolves.toBe(0);
    const nul = stub(reply(200, 'null'));
    await expect(nul.client.request('official', 'GET', '/v1/x')).resolves.toBeNull();
    const bad = stub(reply(200, 'nope'));
    const error = await failure(bad.client.request('official', 'GET', '/v1/x'));
    expect(error.kind).toBe('endpoint-changed');
    expect(error.status).toBe(200);
    expect(error.detail).toBe('response was not valid JSON: nope');
  });

  it('throws a plain Error, not a UnifiApiError, for unconfigured Site Manager before fetching', async () => {
    const calls: string[] = [];
    const c = createUnifiHttpClient(config({ siteManagerApiKey: undefined }), {
      fetch: (url) => {
        calls.push(url);
        return Promise.resolve(reply(200, '{}'));
      },
    });
    const error = await c.request('sitemanager', 'GET', '/v1/x').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(UnifiApiError);
    expect(calls).toEqual([]);
  });
});
