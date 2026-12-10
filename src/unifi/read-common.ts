import { parseRange } from './inputs.js';
import type { LegacyApi } from './legacy.js';
import type { OfficialApi } from './official.js';
import type { AcceptedFinding } from './posture.js';
import { SEVERITIES } from './schemas.js';
import type { SiteManagerApi } from './sitemanager.js';
import type { SiteResolver } from './sites.js';
import type { SyslogApi, SyslogEntry } from './syslog.js';

export interface ReadDeps {
  official: OfficialApi;
  legacy: LegacyApi;
  syslog: SyslogApi;
  /** Present only when a Site Manager key is configured. */
  sitemanager?: SiteManagerApi;
  sites: SiteResolver;
  /** Milliseconds since the epoch; injectable so tests can pin "now". */
  now?: () => number;
  /** Posture findings the owner accepted (UNIFI_MCP_ACCEPTED_FINDINGS). */
  acceptedFindings?: readonly AcceptedFinding[];
}

export const READ = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

/** Entries read from the system log before a scan gives up and says how far it got. */
export const EVENT_CEILING = 20_000;

export const DAY_MS = 86_400_000;

export const severityRank = (s: SyslogEntry['severity']): number => SEVERITIES.indexOf(s);

/** What a scan that stopped at the ceiling tells the reader, never a partial range passed off as whole. */
export const coverageNote = (truncatedAt: number): string =>
  `stopped at ${EVENT_CEILING} events, range only covered back to ${new Date(truncatedAt).toISOString()}`;

/** Scans the system log over `range` newest first, up to the shared ceiling, keeping entries `filter` accepts. */
export const scanLog = (
  syslog: SyslogApi,
  ref: string,
  range: { from: number; to: number },
  filter: (e: SyslogEntry) => boolean,
) => syslog.scan(ref, { ...range, ceiling: EVENT_CEILING, filter });

/** The site a log-reading tool names and the time range it asks for, `defaultSpan` back from now when `since` is left out. */
export async function siteAndRange(
  deps: Pick<ReadDeps, 'sites' | 'now'>,
  a: { site?: string; since?: string; until?: string },
  defaultSpan: string,
) {
  const site = await deps.sites.resolve(a.site);
  const range = parseRange(a.since, a.until, defaultSpan, (deps.now ?? Date.now)());
  return { site, range };
}
