import { describe, expect, it, vi } from 'vitest';
import type { UnifiMcpConfig } from '../../src/config.js';
import { createUnifiHttpClient, type FetchFn, type FetchInit } from '../../src/http/client.js';
import type * as Tls from '../../src/http/tls.js';

// A stand-in for the pinned dispatcher, so the test can check that the exact
// instance createConsoleDispatcher returned reaches every console request.
const pinned = vi.hoisted(() => ({ pinned: true }));
const createConsoleDispatcher = vi.hoisted(() => vi.fn(() => pinned));
vi.mock('../../src/http/tls.js', async (importOriginal) => ({
  ...(await importOriginal<typeof Tls>()),
  createConsoleDispatcher,
}));

const TLS = { fingerprint: 'AB:'.repeat(31) + 'CD' };

function config(): UnifiMcpConfig {
  return {
    console: { baseUrl: 'https://console.test', apiKey: 'console-key', tls: TLS },
    siteManagerApiKey: 'site-manager-key',
    readOnly: false,
    protectedNetworks: [],
    acceptedFindings: [],
    transport: 'stdio',
    port: 3000,
  };
}

describe('the pinned console dispatcher', () => {
  it('is built once from the console TLS config and used for every console API only', async () => {
    const inits: FetchInit[] = [];
    const fetch: FetchFn = (_url, init) => {
      inits.push(init);
      return Promise.resolve({
        status: 200,
        ok: true,
        headers: new Headers(),
        text: async () => '{}',
      });
    };
    const client = createUnifiHttpClient(config(), { fetch });
    await client.request('official', 'GET', '/a');
    await client.request('legacy', 'GET', '/b');
    await client.request('v2', 'GET', '/c');
    await client.request('sitemanager', 'GET', '/d');

    expect(createConsoleDispatcher).toHaveBeenCalledTimes(1);
    expect(createConsoleDispatcher).toHaveBeenCalledWith(TLS);
    expect(inits.slice(0, 3).map((i) => i.dispatcher)).toEqual([pinned, pinned, pinned]);
    expect(inits[0]?.dispatcher).toBe(pinned);
    expect(inits[3]?.dispatcher).toBeUndefined();
  });

  it('keeps the console origin and key it was created with', async () => {
    const urls: string[] = [];
    const keys: unknown[] = [];
    const fetch: FetchFn = (url, init) => {
      urls.push(url);
      keys.push(init.headers['X-API-KEY']);
      return Promise.resolve({
        status: 200,
        ok: true,
        headers: new Headers(),
        text: async () => '{}',
      });
    };
    const cfg = config();
    const client = createUnifiHttpClient(cfg, { fetch });
    cfg.console.baseUrl = 'https://elsewhere.test';
    cfg.console.apiKey = 'changed-key';
    await client.request('official', 'GET', '/a');
    expect(urls[0]?.startsWith('https://console.test/')).toBe(true);
    expect(keys[0]).toBe('console-key');
  });
});
