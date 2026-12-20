import { HttpResponse, http } from 'msw';
import { describe, expect, it } from 'vitest';
import { UnifiApiError } from '../../src/http/errors.js';
import { createEndpointGuard } from '../../src/unifi/endpoint-guard.js';
import { legacyEnvelope, healthSchema } from '../../src/unifi/schemas.js';
import {
  BASE,
  LEGACY,
  failure,
  htmlNotFound,
  sysinfoHandler,
  testClient,
  useServer,
} from './helpers.js';

const server = useServer();
const call = () =>
  createEndpointGuard(testClient()).call({
    api: 'legacy',
    ref: 'default',
    method: 'GET',
    endpoint: 'stat/health',
    schema: legacyEnvelope(healthSchema),
  });

describe('endpoint guard', () => {
  it('names the endpoint and Network version when it is gone', async () => {
    server.use(http.get(`${LEGACY}/stat/health`, htmlNotFound), sysinfoHandler());
    expect((await failure(call())).message).toBe(
      "the console's legacy endpoint stat/health changed or is gone (Network 10.6.109); update unifi-mcp",
    );
  });

  it('passes an rc:error that is not NotFound through as a status error', async () => {
    server.use(
      http.get(`${LEGACY}/stat/health`, () =>
        HttpResponse.json({ meta: { rc: 'error', msg: 'api.err.NoSiteContext' }, data: [] }),
      ),
    );
    const error = await failure(call());
    expect(error.kind).toBe('status');
    expect(error.message).toContain('api.err.NoSiteContext');
  });

  it('counts a non-JSON 200 answer (endpoint-changed, not a 404) as gone', async () => {
    server.use(
      http.get(
        `${LEGACY}/stat/health`,
        () => new HttpResponse('<html>login</html>', { headers: { 'Content-Type': 'text/html' } }),
      ),
      sysinfoHandler(),
    );
    const error = await failure(call());
    expect(error.kind).toBe('endpoint-changed');
    expect(error.message).toBe(
      "the console's legacy endpoint stat/health changed or is gone (Network 10.6.109); update unifi-mcp",
    );
  });

  it('counts a redirect (endpoint-changed) as gone', async () => {
    server.use(
      http.get(
        `${LEGACY}/stat/health`,
        () => new HttpResponse(null, { status: 302, headers: { Location: `${BASE}/login` } }),
      ),
      sysinfoHandler(),
    );
    const error = await failure(call());
    expect(error.message).toContain('changed or is gone (Network 10.6.109)');
  });

  it('lets a 500 through unchanged', async () => {
    server.use(http.get(`${LEGACY}/stat/health`, () => new HttpResponse('boom', { status: 500 })));
    const error = await failure(call());
    expect(error.kind).toBe('status');
    expect(error.status).toBe(500);
  });

  const failing = (error: unknown) =>
    createEndpointGuard({
      request: async () => {
        throw error;
      },
    } as never).call({
      api: 'legacy',
      ref: 'default',
      method: 'GET',
      endpoint: 'stat/health',
      schema: legacyEnvelope(healthSchema),
    });

  it('passes an error that is not a UnifiApiError through untouched', async () => {
    const boom = new TypeError('socket hang up');
    await expect(failing(boom)).rejects.toBe(boom);
  });

  it('passes a timeout through even when it carries a 404 status', async () => {
    const timeout = new UnifiApiError({
      kind: 'timeout',
      method: 'GET',
      path: '/s/default/stat/health',
      status: 404,
      detail: 'slow',
    });
    await expect(failing(timeout)).rejects.toBe(timeout);
  });
});
