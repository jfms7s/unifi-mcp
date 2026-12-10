import { describe, expect, it, vi } from 'vitest';
import { ConfigError, type UnifiMcpConfig } from '../src/config.js';
import { main, runMain, type MainDeps } from '../src/main.js';

const baseConfig = (patch: Partial<UnifiMcpConfig> = {}): UnifiMcpConfig => ({
  console: { baseUrl: 'https://192.0.2.1', apiKey: 'k', tls: { fingerprint: 'AA' } },
  readOnly: false,
  protectedNetworks: ['pi-cluster'],
  acceptedFindings: [],
  transport: 'stdio',
  port: 8080,
  token: 'secret',
  ...patch,
});

function harness(config: UnifiMcpConfig | Error = baseConfig()) {
  const logs: unknown[] = [];
  const handlers = new Map<string, () => void>();
  const timers: Array<{ callback: () => void; ms: number; unref: ReturnType<typeof vi.fn> }> = [];
  const close = vi.fn(() => Promise.resolve());
  const server = { id: 'server' };
  const deps = {
    loadConfig: vi.fn(() => {
      if (config instanceof Error) throw config;
      return config;
    }),
    buildTools: vi.fn(() => [{ name: 'a' }, { name: 'b' }]),
    createServer: vi.fn(() => server),
    startHttp: vi.fn<MainDeps['startHttp']>(() => Promise.resolve({ port: 1, close })),
    startStdio: vi.fn(() => Promise.resolve()),
    log: (m: unknown) => logs.push(m),
    exit: vi.fn(),
    onSignal: (s: string, h: () => void) => handlers.set(s, h),
    setTimer: (callback: () => void, ms: number) => {
      const t = { callback, ms, unref: vi.fn() };
      timers.push(t);
      return t;
    },
  };
  return { deps: deps as unknown as MainDeps, d: deps, logs, handlers, timers, close, server };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

describe('main', () => {
  it('starts stdio only, logging a summary to the log sink', async () => {
    const h = harness();
    await main(h.deps);
    expect(h.d.startStdio).toHaveBeenCalledWith(h.server);
    expect(h.d.startHttp).not.toHaveBeenCalled();
    expect(h.handlers.size).toBe(0);
    expect(h.logs[0]).toBe('unifi-mcp: 2 tools for https://192.0.2.1');
    expect(h.logs[1]).toEqual(expect.stringContaining('pi-cluster'));
    expect(h.logs).toHaveLength(2);
  });

  it('notes read-only mode, accepted findings and disabled TLS verification', async () => {
    const h = harness(
      baseConfig({
        readOnly: true,
        acceptedFindings: [
          { rule: 'wifi-weak', object: 'ssid-1' },
          { rule: 'port-forward-open', object: 'PLEX' },
        ] as UnifiMcpConfig['acceptedFindings'],
        console: { baseUrl: 'https://192.0.2.1', apiKey: 'k', tls: { insecure: true } },
      }),
    );
    await main(h.deps);
    expect(h.logs[0]).toBe('unifi-mcp: 2 tools for https://192.0.2.1 (read-only)');
    expect(h.logs).toContain(
      'unifi-mcp: accepted posture findings: wifi-weak:ssid-1, port-forward-open:PLEX',
    );
    expect(h.logs).toContain(
      'unifi-mcp: WARNING: TLS verification is off (UNIFI_TLS_INSECURE=true)',
    );
  });

  it('starts http only with the port and token, then installs signal handlers', async () => {
    const h = harness(baseConfig({ transport: 'http' }));
    await main(h.deps);
    expect(h.d.startStdio).not.toHaveBeenCalled();
    expect(h.d.startHttp).toHaveBeenCalledWith(expect.any(Function), {
      port: 8080,
      token: 'secret',
    });
    const factory = h.d.startHttp.mock.calls[0]![0];
    expect(factory()).toBe(h.server);
    expect(h.logs).toContain('unifi-mcp: http transport listening on port 8080');
    expect([...h.handlers.keys()]).toEqual(['SIGTERM', 'SIGINT']);
  });

  it('starts both transports', async () => {
    const h = harness(baseConfig({ transport: 'both' }));
    await main(h.deps);
    expect(h.d.startHttp).toHaveBeenCalledOnce();
    expect(h.d.startStdio).toHaveBeenCalledWith(h.server);
  });

  it.each(['SIGTERM', 'SIGINT'])(
    'closes http and exits 0 on %s, with a 5 s forced exit as backstop',
    async (signal) => {
      const h = harness(baseConfig({ transport: 'http' }));
      await main(h.deps);
      h.handlers.get(signal)!();
      expect(h.timers[0]!.ms).toBe(5000);
      expect(h.timers[0]!.unref).toHaveBeenCalled();
      expect(h.close).toHaveBeenCalledOnce();
      await tick();
      expect(h.d.exit).toHaveBeenCalledWith(0);
      h.timers[0]!.callback();
      expect(h.d.exit).toHaveBeenCalledTimes(2);
    },
  );

  it('logs the error and exits 1 when closing fails', async () => {
    const h = harness(baseConfig({ transport: 'http' }));
    const failure = new Error('close failed');
    h.close.mockRejectedValueOnce(failure);
    await main(h.deps);
    h.handlers.get('SIGTERM')!();
    await tick();
    expect(h.logs).toContain(failure);
    expect(h.d.exit).toHaveBeenCalledWith(1);
    expect(h.d.exit).not.toHaveBeenCalledWith(0);
  });
});

describe('runMain', () => {
  it('exits 2 with the message on a configuration error', async () => {
    const h = harness(new ConfigError('UNIFI_BASE_URL is required'));
    await runMain(h.deps);
    expect(h.logs).toEqual(['unifi-mcp: UNIFI_BASE_URL is required']);
    expect(h.d.exit).toHaveBeenCalledExactlyOnceWith(2);
  });

  it('exits 1 and logs the error on any other failure', async () => {
    const failure = new Error('port in use');
    const h = harness(baseConfig({ transport: 'http' }));
    h.d.startHttp.mockRejectedValueOnce(failure);
    await runMain(h.deps);
    expect(h.logs).toContain(failure);
    expect(h.d.exit).toHaveBeenCalledExactlyOnceWith(1);
  });

  it('does not exit when startup succeeds', async () => {
    const h = harness();
    await runMain(h.deps);
    expect(h.d.exit).not.toHaveBeenCalled();
  });
});
