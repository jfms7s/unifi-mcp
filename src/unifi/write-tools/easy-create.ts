import { guarded, type GuardPreview, type Target } from '../guard.js';
import { compact } from '../shape.js';
import type { Site } from '../sites.js';
import type { WriteDeps } from './common.js';

/** What a create says to the guard: what it reaches, what it shows, what it does. */
interface CreateGuard<T> {
  target?: Target;
  reason?: string;
  preview: () => Promise<object>;
  run: () => Promise<T>;
}

/**
 * A create that is easy unless the guard finds it reaches something protected:
 * resolves the site, drops the request's undefined fields into the body, lets
 * `build` say what the guard should know of it, and runs it through `guarded`.
 */
export async function easyCreate<B extends Record<string, unknown>, T>(
  deps: WriteDeps,
  args: { site?: string; confirm?: true },
  request: B,
  build: (site: Site, body: B) => CreateGuard<T> | Promise<CreateGuard<T>>,
): Promise<T | GuardPreview | { result: T; warning: string }> {
  const site = await deps.sites.resolve(args.site);
  const body = compact(request);
  const spec = await build(site, body);
  return guarded({ level: 'easy', confirm: args.confirm, ...spec }, await deps.scope(site), []);
}
