import { ConfigError, loadConfig, protectedNetworksLog, type UnifiMcpConfig } from './config.js';
import { createServer } from './mcp/server.js';
import { startHttp, startStdio, type HttpHandle } from './mcp/transport.js';
import { buildTools } from './tools.js';

/** The outside world main() touches; tests pass fakes, the entry point uses the real ones. */
export interface MainDeps {
  loadConfig: typeof loadConfig;
  buildTools: typeof buildTools;
  createServer: typeof createServer;
  startHttp: typeof startHttp;
  startStdio: typeof startStdio;
  /** stdout carries the MCP protocol on the stdio transport, so logging goes to stderr. */
  log: (message: unknown) => void;
  exit: (code: number) => void;
  onSignal: (signal: 'SIGTERM' | 'SIGINT', handler: () => void) => void;
  setTimer: (callback: () => void, ms: number) => { unref(): unknown };
}

export const realDeps: MainDeps = {
  loadConfig,
  buildTools,
  createServer,
  startHttp,
  startStdio,
  log: (message) => console.error(message),
  exit: (code) => process.exit(code),
  onSignal: (signal, handler) => {
    process.once(signal, handler);
  },
  setTimer: (callback, ms) => setTimeout(callback, ms),
};

function logStartup(config: UnifiMcpConfig, toolCount: number, log: MainDeps['log']): void {
  log(
    `unifi-mcp: ${toolCount} tools for ${config.console.baseUrl}${config.readOnly ? ' (read-only)' : ''}`,
  );
  log(protectedNetworksLog(config.protectedNetworks));
  if (config.acceptedFindings.length > 0) {
    const pairs = config.acceptedFindings.map((a) => `${a.rule}:${a.object}`);
    log(`unifi-mcp: accepted posture findings: ${pairs.join(', ')}`);
  }
  if ('insecure' in config.console.tls) {
    log('unifi-mcp: WARNING: TLS verification is off (UNIFI_TLS_INSECURE=true)');
  }
}

// PID 1 in a container gets no default signal disposition: without these
// handlers SIGTERM is ignored and every rollout waits out the grace period.
function exitOnSignals(http: HttpHandle, deps: MainDeps): void {
  for (const signal of ['SIGTERM', 'SIGINT'] as const) {
    deps.onSignal(signal, () => {
      const forceExit = deps.setTimer(() => deps.exit(0), 5000);
      forceExit.unref();
      void http.close().then(
        () => deps.exit(0),
        (error: unknown) => {
          deps.log(error);
          deps.exit(1);
        },
      );
    });
  }
}

export async function main(deps: MainDeps = realDeps): Promise<void> {
  const config = deps.loadConfig();
  const tools = deps.buildTools(config);
  logStartup(config, tools.length, deps.log);

  if (config.transport === 'http' || config.transport === 'both') {
    const http = await deps.startHttp(() => deps.createServer(tools), {
      port: config.port,
      token: config.token as string,
    });
    deps.log(`unifi-mcp: http transport listening on port ${config.port}`);
    exitOnSignals(http, deps);
  }

  if (config.transport === 'stdio' || config.transport === 'both') {
    await deps.startStdio(deps.createServer(tools));
  }
}

/** Runs main() and turns a failure into an exit code: 2 for a bad configuration, 1 for anything else. */
export async function runMain(deps: MainDeps = realDeps): Promise<void> {
  try {
    await main(deps);
  } catch (error: unknown) {
    if (error instanceof ConfigError) {
      deps.log(`unifi-mcp: ${error.message}`);
      deps.exit(2);
      return;
    }
    deps.log(error);
    deps.exit(1);
  }
}
