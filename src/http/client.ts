import { fetch as undiciFetch, type Dispatcher } from 'undici';
import type { UnifiMcpConfig } from '../config.js';
import { UnifiApiError } from './errors.js';
import { PinnedCertificateMismatch, createConsoleDispatcher } from './tls.js';

export type Api = 'official' | 'legacy' | 'v2' | 'sitemanager';
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type QueryValue = string | number | boolean | undefined | null;
export type QueryParams = Record<string, QueryValue>;

export interface RequestOptions {
  query?: QueryParams;
  body?: unknown;
}

export interface UnifiHttpClient {
  request<T>(
    api: Api,
    method: HttpMethod,
    path: string,
    opts?: RequestOptions,
  ): Promise<T | undefined>;
}

export interface FetchInit {
  method: HttpMethod;
  headers: Record<string, string>;
  body?: string;
  signal: AbortSignal;
  /** Always 'manual': fetch keeps X-API-KEY across a cross-origin redirect. */
  redirect: 'manual';
  dispatcher?: Dispatcher;
}

export interface FetchResponse {
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}

/** The slice of fetch the client uses; undici's own fetch, so the pinned dispatcher is honoured. */
export type FetchFn = (url: string, init: FetchInit) => Promise<FetchResponse>;

export interface UnifiHttpClientOptions {
  /** Per-request timeout, connection to last body byte. */
  timeoutMs?: number;
  /** Test seam: msw only sees globalThis.fetch. */
  fetch?: FetchFn;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const SITE_MANAGER_URL = 'https://api.ui.com';
const MAX_DETAIL = 200;
const ZBF_NOT_CONFIGURED = 'api.firewall.zone-based-firewall-not-configured';
/** What every firewall call says while Zone-Based Firewall is off. */
export const ZBF_DISABLED =
  'Zone-Based Firewall is not enabled on this console; turn it on in the UniFi UI (Settings → Policy Engine)';

const BASE_PATHS: Record<Exclude<Api, 'sitemanager'>, string> = {
  official: '/proxy/network/integration',
  legacy: '/proxy/network/api',
  v2: '/proxy/network/v2/api',
};

function truncate(text: string): string {
  const clean = text.trim();
  return clean.length > MAX_DETAIL ? `${clean.slice(0, MAX_DETAIL)}...` : clean;
}

function buildQuery(query: QueryParams | undefined): string {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null) continue;
    params.append(key, String(value));
  }
  const serialised = params.toString();
  return serialised ? `?${serialised}` : '';
}

function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

/** The human-readable part of an error body: official `message`, legacy `meta.msg`, or the raw text. */
function bodyMessage(parsed: unknown, raw: string): string {
  if (parsed && typeof parsed === 'object') {
    const record = parsed as Record<string, unknown>;
    const meta = record.meta as Record<string, unknown> | undefined;
    const message = record.message ?? record.error ?? meta?.msg;
    if (typeof message === 'string' && message.length > 0) return truncate(message);
  }
  return truncate(raw);
}

function statusDetail(api: Api, status: number, raw: string, parsed: unknown): string {
  if (status === 401) {
    return api === 'sitemanager'
      ? 'Site Manager rejected UNIFI_SITE_MANAGER_API_KEY; check the key still exists'
      : 'the console rejected UNIFI_API_KEY; check the key still exists';
  }
  if (status === 403) return "the key's admin lacks the role this needs (writes need a full admin)";
  if (!raw.trim()) return status >= 500 ? 'server error with no response body' : 'no response body';
  return bodyMessage(parsed, raw);
}

export function isZbfDisabled(status: number, parsed: unknown): boolean {
  return (
    status === 400 &&
    !!parsed &&
    typeof parsed === 'object' &&
    (parsed as { code?: unknown }).code === ZBF_NOT_CONFIGURED
  );
}

/** Origin only: a redirect target's path or query could carry anything. */
function redirectDetail(location: string | null, requestUrl: string): string {
  if (!location) return 'unexpected redirect';
  try {
    return `unexpected redirect to ${new URL(location, requestUrl).origin}`;
  } catch {
    return 'unexpected redirect';
  }
}

function rootCause(error: unknown): unknown {
  let current = error;
  while (current instanceof Error && current.cause !== undefined) current = current.cause;
  return current;
}

function formatSeconds(ms: number): string {
  return `${ms / 1000} s`;
}

type Fail = (kind: UnifiApiError['kind'], detail: string, status?: number) => UnifiApiError;

interface Target {
  origin: string;
  prefix: string;
  key: string;
  dispatcher?: Dispatcher;
}

/** Belt and braces: a body that echoes a key back must not carry it into an error. */
function redactSecrets(text: string, secrets: readonly string[]): string {
  return secrets.reduce((out, secret) => out.split(secret).join('[redacted]'), text);
}

/** The console's origin, key and pinned dispatcher, fixed when the client is created. */
interface ConsoleTarget {
  origin: string;
  key: string;
  dispatcher: Dispatcher;
}

function resolveTarget(config: UnifiMcpConfig, api: Api, consoleTarget: ConsoleTarget): Target {
  if (api === 'sitemanager') {
    if (!config.siteManagerApiKey) {
      throw new Error('Site Manager is not configured (UNIFI_SITE_MANAGER_API_KEY)');
    }
    return { origin: SITE_MANAGER_URL, prefix: '', key: config.siteManagerApiKey };
  }
  return { ...consoleTarget, prefix: BASE_PATHS[api] };
}

function buildHeaders(key: string, hasBody: boolean): Record<string, string> {
  const headers: Record<string, string> = { 'X-API-KEY': key, Accept: 'application/json' };
  if (hasBody) headers['Content-Type'] = 'application/json';
  return headers;
}

function timeoutDetail(api: Api, timeoutMs: number): string {
  return `no answer from ${api === 'sitemanager' ? 'Site Manager' : 'the console'} after ${formatSeconds(timeoutMs)}`;
}

/** Maps a failed fetch or body read; a pinned-certificate mismatch fails closed as certificate-changed. */
function transportError(cause: unknown, fail: Fail): UnifiApiError {
  const inner = rootCause(cause);
  if (inner instanceof PinnedCertificateMismatch) return fail('certificate-changed', inner.message);
  return fail('unreachable', inner instanceof Error ? inner.message : String(inner));
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}

/** Turns a completed response into the parsed body, or throws the matching UnifiApiError. */
function interpretResponse<T>(
  api: Api,
  url: string,
  response: FetchResponse,
  raw: string,
  fail: Fail,
): T | undefined {
  if (isRedirect(response.status)) {
    const detail = redirectDetail(response.headers.get('location'), url);
    throw fail('endpoint-changed', detail, response.status);
  }
  const parsed = raw.trim() ? parseJson(raw) : undefined;
  if (!response.ok) {
    if (isZbfDisabled(response.status, parsed)) {
      throw fail('zbf-disabled', ZBF_DISABLED, response.status);
    }
    throw fail('status', statusDetail(api, response.status, raw, parsed), response.status);
  }
  if (!raw.trim()) return undefined;
  if (parsed === undefined) {
    throw fail(
      'endpoint-changed',
      `response was not valid JSON: ${truncate(raw)}`,
      response.status,
    );
  }
  return parsed as T;
}

export function createUnifiHttpClient(
  config: UnifiMcpConfig,
  opts: UnifiHttpClientOptions = {},
): UnifiHttpClient {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const doFetch: FetchFn = opts.fetch ?? undiciFetch;
  const { baseUrl, apiKey, tls } = config.console;
  // Only the console is pinned; Site Manager is a public service with a CA-signed certificate.
  const consoleTarget: ConsoleTarget = {
    origin: baseUrl,
    key: apiKey,
    dispatcher: createConsoleDispatcher(tls),
  };
  const secrets = [apiKey, config.siteManagerApiKey].filter((s): s is string => !!s);

  async function request<T>(
    api: Api,
    method: HttpMethod,
    path: string,
    ro: RequestOptions = {},
  ): Promise<T | undefined> {
    const { origin, prefix, key, dispatcher } = resolveTarget(config, api, consoleTarget);
    const fullPath = `${prefix}${path}`;
    const url = `${origin}${fullPath}${buildQuery(ro.query)}`;
    const fail: Fail = (kind, detail, status) =>
      new UnifiApiError({
        kind,
        method,
        path: fullPath,
        status,
        detail: redactSecrets(detail, secrets),
        baseUrl: origin,
      });

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    try {
      let response: FetchResponse;
      let raw: string;
      try {
        response = await doFetch(url, {
          method,
          headers: buildHeaders(key, ro.body !== undefined),
          body: ro.body === undefined ? undefined : JSON.stringify(ro.body),
          signal: controller.signal,
          redirect: 'manual',
          dispatcher,
        });
        raw = await response.text();
      } catch (cause) {
        if (timedOut) throw fail('timeout', timeoutDetail(api, timeoutMs));
        throw transportError(cause, fail);
      }
      return interpretResponse<T>(api, url, response, raw, fail);
    } finally {
      clearTimeout(timer);
    }
  }

  return { request };
}
