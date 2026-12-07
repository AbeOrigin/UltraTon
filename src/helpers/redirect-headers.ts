import type { RedirectHeaders, ResolvedRequestOptions, SecureUltraTonRequestOptions } from '../types/request-options.types.ts';
import { SecureHttpError, UltraTonRedirectError } from '../errors.ts';
import { parseSafeUrl } from './url-parser.ts';

/** Always dropped on a hop to another origin: credentials for the origin that got them, and `host`, which names it. */
const CREDENTIALS = ['authorization', 'cookie', 'proxy-authorization', 'host'];
/** All that follows a request to another origin with `redirectHeaders: 'safe'`: content negotiation and the body's framing. */
const SAFE_ACROSS_ORIGINS = new Set(['accept', 'accept-encoding', 'accept-language', 'user-agent', 'content-type', 'content-length']);

/**
 * On the options of a call: the names (lowercase) of the headers a client `headers` function supplied, outside
 * SAFE_ACROSS_ORIGINS and not set by the request itself. The function was called with the first URL only, so what it
 * returned is meant for that origin: a hop to another origin drops these, as `'safe'` would. A symbol, so validation
 * (which reads string keys) never sees it, while every `{ ...options }` copy (a retry, a queued call, a hop) keeps it.
 */
const kFunctionHeaders = Symbol('ultraton.functionHeaders');

type MarkedOptions = ResolvedRequestOptions & { readonly [kFunctionHeaders]?: readonly string[] };

/**
 * `options` marked with the headers a `headers` function supplied (see kFunctionHeaders), when the client has one.
 * @param fromFunction - The client default headers of this call, the function's result included.
 * @param own - The request's own `headers`: a name it sets (to anything but `undefined`) is its own, not the function's.
 */
export function markFunctionHeaders(options: ResolvedRequestOptions, hasFunction: boolean, fromFunction: Readonly<Record<string, unknown>>, own: unknown): ResolvedRequestOptions {
    if (!hasFunction) return options;
    const ownNames = new Set(ownHeaderNames(own));
    const names = Object.keys(fromFunction).filter(name => !SAFE_ACROSS_ORIGINS.has(name) && !ownNames.has(name));
    if (names.length === 0) return options;
    return { ...options, [kFunctionHeaders]: names } as MarkedOptions;
}

/** The lowercase names a request's `headers` sets to something; none for anything but an object (rejected later). */
function ownHeaderNames(own: unknown): string[] {
    if (typeof own !== 'object' || own === null) return [];
    const headers = own as Record<string, unknown>;
    return Object.keys(headers).filter(name => headers[name] !== undefined).map(name => name.toLowerCase());
}

/** What `'safe'` takes off a hop to another origin: every header outside SAFE_ACROSS_ORIGINS. */
function dropCustomHeaders(headers: Record<string, string | string[] | undefined>): void {
    for (const name of Object.keys(headers).filter((key) => !SAFE_ACROSS_ORIGINS.has(key))) delete headers[name];
}

/**
 * The headers of the next hop of a redirect, from the current ones (keys already lowercased by sanitizeHeaders). On the
 * same origin everything follows. On another origin the credential headers never do, nor what a client `headers`
 * function supplied outside SAFE_ACROSS_ORIGINS (`fromFunction`, see kFunctionHeaders), and with `'safe'` neither does
 * anything outside SAFE_ACROSS_ORIGINS: an `x-api-key` or any other custom header is a credential as far as the caller
 * knows, and a server that redirects could send it anywhere. `'all'` lets the rest follow, as fetch, got and axios do.
 */
function headersForNextHop(
    headers: Readonly<Record<string, string | string[] | undefined>> | undefined,
    crossOrigin: boolean,
    mode: RedirectHeaders,
    fromFunction: readonly string[],
): Record<string, string | string[] | undefined> {
    const next: Record<string, string | string[] | undefined> = { ...headers };
    if (!crossOrigin) return next;
    for (const name of [...CREDENTIALS, ...fromFunction]) delete next[name];
    if (mode === 'safe') dropCustomHeaders(next);
    return next;
}

/** A 303, or a 301/302 on anything but GET or HEAD, becomes a GET without body. */
const becomesGet = (statusCode: number, method: string): boolean =>
    statusCode === 303 || ((statusCode === 301 || statusCode === 302) && method !== 'GET' && method !== 'HEAD');

/** The Location of a followed redirect, parsed and checked: within the hop limit and not a downgrade from https. */
function nextHop(location: string, from: URL, maxRedirects: number, redirectCount: number, allowPlainHttp: boolean): URL {
    if (redirectCount >= maxRedirects) {
        throw new UltraTonRedirectError(`UltraTon: Max redirects (${maxRedirects}) exceeded.`);
    }
    const next = parseSafeUrl(location, from.href, allowPlainHttp);
    if (from.protocol === 'https:' && next.protocol === 'http:') {
        throw new SecureHttpError('UltraTon: Redirect from https to http is not allowed.', { code: 'ERR_ULTRATON_DOWNGRADE' });
    }
    return next;
}

/**
 * The request of the next hop, for a redirect both engines have already decided to follow (redirects on, and not a
 * 307/308 with a streamed body, which cannot be sent twice). The same rules on both: no more than `maxRedirects` hops;
 * the Location is parsed and validated like any URL; a response fetched over TLS never steers the request onto
 * plaintext (the http loopback escape hatch included); credentials, and with `'safe'` every custom header, stay on
 * their origin; a 303, or a 301/302 on anything but GET or HEAD, becomes a GET without body or body framing.
 * @param allowPlainHttp - The client's `allowPlainHttp`: an http Location may leave loopback (never from https).
 * @throws {UltraTonRedirectError} past `maxRedirects`.
 * @throws {SecureHttpError} `ERR_ULTRATON_DOWNGRADE` on https→http, or whatever parseSafeUrl rejects the Location with.
 */
export function followRedirect(
    statusCode: number,
    location: string,
    from: URL,
    options: ResolvedRequestOptions,
    reqOpts: SecureUltraTonRequestOptions,
    redirectCount: number,
    allowPlainHttp = false,
): { url: string; options: ResolvedRequestOptions } {
    const next = nextHop(location, from, reqOpts.maxRedirects, redirectCount, allowPlainHttp);
    const crossOrigin = from.origin !== next.origin;
    const headers = headersForNextHop(reqOpts.headers, crossOrigin, reqOpts.redirectHeaders, (options as MarkedOptions)[kFunctionHeaders] ?? []);
    let method = (reqOpts.method || 'GET').toUpperCase();
    let body = options.body;
    if (becomesGet(statusCode, method)) {
        method = 'GET';
        body = undefined;
        delete headers['content-length'];
        delete headers['content-type'];
        delete headers['transfer-encoding'];
    }
    return { url: next.href, options: { ...options, method, headers, body, auth: crossOrigin ? undefined : options.auth } };
}
