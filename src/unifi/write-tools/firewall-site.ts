import type { WriteDeps } from './common.js';
import { loadFirewall } from './firewall-common.js';

/** The site a firewall tool names and its firewall as the console holds it. */
export async function resolveFirewall(deps: WriteDeps, wanted: string | undefined) {
  const site = await deps.sites.resolve(wanted);
  return { site, state: await loadFirewall(deps, site) };
}
