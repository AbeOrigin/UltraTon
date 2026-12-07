import type * as http from 'node:http';
import type * as https from 'node:https';
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import { SecureHttpError, UltraTonHttpError, UltraTonNetworkError, absoluteTimeout, clientClosed, notEventStream, remainingBudget, wsHandshake } from './errors.ts';
import { IDLE_TIMEOUT, VERSION, WS_CLOSE_TIMEOUT_MS } from './constants.ts';
import { Http1Engine } from './engines/http1.ts';
import { Http2Engine } from './engines/http2.ts';
import { Http2SessionManager } from './engines/http2-session-manager.ts';
import { buildSafeRequestOptions, mergeClientDefaults, mergeClientOptions, printable, resolveClientOptions, resolveRequestBody, retryOption, splitEventsOptions, splitPaginateOptions, splitStreamOptions, splitWebSocketOptions, timingsOption, withBodyContentType, withJsonContentType, withMethod, withQuery } from './helpers/request-options.ts';
import { assertProxyResolvedName, judgeAddresses, type ReservedIpPolicy } from './security/dns-pinner.ts';
import { parseSafeUrl } from './helpers/url-parser.ts';
import type { ClientDefaults, ResolvedClientOptions } from './helpers/request-options.ts';
import { kSessionManager, kSharedEngine, kTransport, kWebSocketCloseTimeout } from './internal.ts';
import { fetchWith } from './helpers/fetch.ts';
import { discardBody, StreamedBody } from './helpers/request-body.ts';
import { resolveRetry, withRetry, type Retry } from './helpers/retry.ts';
import { observeRequest, TimingsCollector, type RequestObserver, type UltraTonTimings } from './helpers/diagnostics.ts';
import { OriginLimiter, releasingBody } from './helpers/concurrency.ts';
import { createResponse, createStreamResponse } from './helpers/response.ts';
import { acceptedProtocol, upgradeRequest, WebSocketConnection, WS_RESERVED_HEADERS } from './helpers/websocket.ts';
import { isEventStreamType, withEvents } from './helpers/event-stream.ts';
// For its effect: subscribes the NODE_DEBUG=ultraton lines when that section is on.
import './helpers/debug-log.ts';
import { nextLink } from './helpers/link-header.ts';
import { markFunctionHeaders } from './helpers/redirect-headers.ts';
import type { ResolvedRequestOptions, UltraTonClientOptions, UltraTonEventsOptions, UltraTonPaginateOptions, UltraTonRequestOptions, UltraTonStreamOptions, UltraTonWebSocketOptions } from './types/request-options.types.ts';
import type { UltraTonEventStream, UltraTonExplanation, UltraTonResponse, UltraTonStreamResponse, UltraTonWebSocket } from './types/request-response.ts';

/** The constructor options plus the internal test seams, which are symbols and never part of the public types. */
/** A copy of `value` with its arrays and plain objects copied down to `depth` levels; anything else (a Buffer, a function) as is. */
function snapshot(value: unknown, depth: number): unknown {
    if (isLeaf(value, depth)) return value;
    if (Array.isArray(value)) return value.map(item => snapshot(item, depth - 1));
    if (!hasPlainPrototype(value as object)) return value;
    // No prototype: an own `__proto__` key (a header named so, from JSON) stays a plain key instead of setting one.
    const copy: Record<string, unknown> = Object.create(null);
    for (const key of Object.keys(value as object)) copy[key] = snapshot((value as Record<string, unknown>)[key], depth - 1);
    return copy;
}

/** An engine and the number of clients using it: the last one to close closes the engine. */
interface SharedEngine {
    readonly engine: Http1Engine | Http2Engine;
    /**
     * The HTTP/1.1 engine `websocket()` upgrades on: the engine itself, or for an HTTP/2 client one made on first use
     * with the same `tls`, `proxy` and `allowPlainHttp`, shared and closed like the engine.
     */
    readonly upgrades: () => Http1Engine;
    /** Closes the engine and, if one was made, the upgrade engine. */
    readonly close: () => void;
    refs: number;
}

interface InternalClientOptions extends UltraTonClientOptions {
    readonly [kSharedEngine]?: SharedEngine;
    readonly [kTransport]?: typeof https.request | typeof http.request;
    readonly [kSessionManager]?: Http2SessionManager;
    readonly [kWebSocketCloseTimeout]?: number;
}

/** `ws:` as `http:` and `wss:` as `https:`, the schemes every check and both engines know; anything else is left as is. */
function asHttpUrl(url: URL): string {
    if (url.protocol === 'ws:') url.protocol = 'http:';
    else if (url.protocol === 'wss:') url.protocol = 'https:';
    return url.href;
}

/** An `http(s):` URL as the `ws(s):` one the caller connected to. */
const asWsUrl = (href: string): string => `ws${href.slice('http'.length)}`;

const MUST_BE_RELATIVE = 'UltraTon: With baseUrl set, request paths must be relative.';
const ESCAPES_BASE = 'UltraTon: Request path escapes baseUrl.';
const MALFORMED_ENCODING = 'UltraTon: Request path has malformed percent-encoding.';

/** How many times the part below the base is percent-decoded before a still-changing path is refused. */
const MAX_DECODE_PASSES = 5;
/**
 * Path separators for the servers this check anticipates: '/', '\', DIVISION SLASH and REVERSE SOLIDUS OPERATOR, and
 * what Windows' best-fit conversion to an ANSI code page turns into '/' or '\': FRACTION SLASH, SET MINUS, YEN SIGN
 * (cp932), WON SIGN (cp949) and ACUTE ACCENT (cp1253). Best-fit tables are many and a server may use any, so it fails
 * closed past those: any other non-ASCII character that is not a letter or a digit (a symbol, a mark, a space, a
 * format character) counts as a separator too. That only matters next to dots: 'price\u00A5100' and 'na\u00EFve r\u00E9sum\u00E9.pdf' are
 * ordinary names, while '..\u00A5secret' or '..\u20AC' would be a step out on some code page.
 */
const SEPARATORS = /[/\\\u2215\u29F5\u2044\u2216\u00A5\u20A9\u00B4]|[^\u0000-\u007F\p{L}\p{N}]/u;
/** A segment made only of dots plus spaces and control characters, which lenient servers trim (Windows/IIS). */
const DOTS_AND_JUNK = /^[.\u0000-\u0020\u007F-\u009F]*$/;
// Fatal: a run of bytes that is not UTF-8 throws instead of becoming U+FFFD.
const utf8 = new TextDecoder('utf-8', { fatal: true });

/**
 * Decodes every `%XX` run and leaves anything else as is (a bare '%' not followed by two hex digits stays literal, so
 * '100%' is fine), the way lenient servers decode a second time. A run that is not UTF-8, such as the double-encoded
 * overlong dots of '%25c0%25ae', is something a lenient server may read as anything, so it throws ESCAPES_BASE.
 * IIS's `%uXXXX` (one UTF-16 code unit) is decoded as well, so '%25u002e%25u002e' is the '..' IIS sees.
 */
function lenientDecode(text: string): string {
    // Any case: IIS reads '%U002e' as '%u002e'.
    const units = text.replace(/%u([0-9a-f]{4})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
    return units.replace(/(?:%[0-9A-Fa-f]{2})+/g, run => {
        try {
            return utf8.decode(Buffer.from(run.replace(/%/g, ''), 'hex'));
        } catch {
            throw new TypeError(ESCAPES_BASE);
        }
    });
}

/**
 * Judges the part of a resolved path below the base the way the most lenient servers read it, and throws if any of
 * them could see a step out of the base. That means: percent-decoded (`%uXXXX` included) until it stops changing (at
 * most MAX_DECODE_PASSES, else refused), NFKC-normalized (fullwidth dots and slashes, the two-dot leader), split on every
 * separator in SEPARATORS, each segment cut at ';' (Tomcat/Spring params) and at a decoded '?' or '#'. A segment that
 * is then '.' or '..', or only dots plus trailing spaces/controls ('.. ', '..%00'), escapes. So does a run of 3 or
 * more dots followed by a separator ('.../'); the same run as the last segment is an ordinary file name.
 * An encoded slash inside an ordinary segment (GitLab's 'group%2Fproject') stays allowed.
 */
function assertNoDecodedTraversal(below: string): void {
    let decoded: string;
    try {
        decoded = decodeURIComponent(below).normalize('NFKC');
    } catch {
        throw new TypeError(MALFORMED_ENCODING);
    }
    for (let passes = 1; ; passes++) {
        const next = lenientDecode(decoded).normalize('NFKC');
        if (next === decoded) break;
        if (passes === MAX_DECODE_PASSES) throw new TypeError(ESCAPES_BASE);
        decoded = next;
    }

    const segments = decoded.split(SEPARATORS);
    segments.forEach((segment, index) => {
        const name = segment.split(/[;?#]/, 1)[0];
        if (!name.includes('.') || !DOTS_AND_JUNK.test(name)) return;
        const fileNameOfDots = /^\.{3,}$/.test(name) && index === segments.length - 1;
        if (!fileNameOfDots) throw new TypeError(ESCAPES_BASE);
    });
}

/**
 * Resolves a request path against the client's `baseUrl` so that it can never land outside it.
 * The input is judged as the WHATWG parser will read it (leading/trailing C0 controls and spaces ignored, tabs and
 * newlines removed anywhere), and the final check is on the resolved href, not on the input: percent-encoded dots
 * (`%2e%2e`) and backslashes are dot segments and slashes to the parser, whatever the input looks like.
 * @throws {TypeError} If the path is absolute or protocol-relative, resolves outside the base path, could be read as a
 *   step out of it by a lenient server (see assertNoDecodedTraversal), or has malformed percent-encoding.
 */
function resolveAgainstBase(path: unknown, base: URL): string {
    if (typeof path !== 'string') {
        throw new TypeError(`UltraTon: Expected the request URL to be a string, received ${path === null ? 'null' : typeof path}.`);
    }
    const parsed = stripControls(path);
    // A scheme makes it absolute (https:, javascript:, ...); two leading slashes in any mix with backslashes make it
    // protocol-relative, since special schemes read '\' as '/'.
    if (URL.canParse(parsed) || /^[\\/]{2}/.test(parsed)) throw new TypeError(MUST_BE_RELATIVE);
    // One leading slash means "from the base", not "from the origin root".
    const resolved = new URL(parsed.replace(/^[\\/]/, ''), base);
    // base.href ends with '/', so this also rules out another host, port or scheme and sibling paths ('/v1-admin').
    if (!resolved.href.startsWith(base.href)) throw new TypeError(ESCAPES_BASE);
    // The URL is inside the base, but servers do not all read it the same way: some decode %2F/%5C (even twice) before
    // resolving dot segments, IIS reads '\' as '/' and trims trailing dots and spaces, Tomcat/Spring drop ';params'.
    assertNoDecodedTraversal(resolved.pathname.slice(base.pathname.length));
    return resolved.href;
}

/**
 * The UltraTon client. Configure it once; every request is validated, merged with the client's defaults and sent over
 * HTTP/1.1 or, with `http2: true`, HTTP/2. Each client owns its connection pools: two clients never share a socket or a
 * session, so a permissive `permitReservedIps` or a custom `tls` never reaches another client. The one exception is a
 * variant made with `extend()`, which shares the pools of the client it came from; inside them, sockets are still kept
 * apart per `permitReservedIps` policy, and a variant with its own `tls`, `proxy` or `http2` gets pools of its own.
 * Call `close()` when done.
 */
export class UltraTonClient {
    readonly #engine: Http1Engine | Http2Engine;
    /** The engine and who else uses it (a variant from `extend()`, or the client it came from). */
    readonly #shared: SharedEngine;
    /** The constructor options, string keys only (the seams are never inherited): what `extend()` builds on. */
    readonly #options: UltraTonClientOptions;
    readonly #defaults: ClientDefaults;
    readonly #baseUrl?: URL;
    /** With `proxy.resolve: 'proxy'` (or a `socks5h:` URL) names are resolved by the proxy, so explain() has no addresses to judge. */
    readonly #proxyResolvesNames: boolean;
    /** With `maxConcurrency`: this client's own slots per origin, never shared with a variant from `extend()`. */
    readonly #limiter?: OriginLimiter;
    /** `allowPlainHttp`: plain http to any host. Its engine has the same setting (a variant with another gets its own). */
    readonly #allowPlainHttp: boolean;
    /** This client's open WebSockets: close() ends them, and only them (a variant from `extend()` has its own). */
    readonly #websockets = new Set<WebSocketConnection>();
    readonly #wsCloseTimeoutMs: number;
    #closed = false;

    /**
     * A `fetch()` that goes through this client: same arguments and a standard `Response`, with every UltraTon check
     * (SSRF, redirects up to the client's `maxRedirects`, limits, decoding) and `json()` stripping `__proto__` keys.
     * Bound to the client, so it can be handed to any library that accepts a fetch implementation.
     * Network and policy failures reject as `TypeError('fetch failed')` with the UltraTon error as `cause`; an abort
     * with the signal's reason. A `ReadableStream` or async iterable body is streamed, as `body` is for the other methods.
     */
    public readonly fetch = (input: string | URL | Request, init?: RequestInit): Promise<Response> =>
        fetchWith((url, options) => this.stream(url, options), input, init);

    /**
     * @param options - Defaults for every request plus `baseUrl`, `http2`, `tls` and `userAgent`. Validated now: an
     *   unknown key, a value of the wrong type or a `tls` key other than `ca`/`cert`/`key` throws a `TypeError`.
     */
    constructor(options?: UltraTonClientOptions) {
        const resolved = resolveClientOptions(options, `ultraton/${VERSION}`);
        this.#defaults = resolved.defaults;
        this.#baseUrl = resolved.baseUrl;
        this.#proxyResolvesNames = resolved.proxy?.resolve === 'proxy';
        this.#allowPlainHttp = resolved.allowPlainHttp;
        if (resolved.maxConcurrency !== undefined) this.#limiter = new OriginLimiter(resolved.maxConcurrency);
        const given = options ?? {};
        // Validated as a plain object above. Object.keys leaves the symbol-keyed seams out, and the copy goes two
        // levels down so that a caller mutating their arrays or objects later (the permitReservedIps list, headers,
        // tls material) changes neither this client nor a variant made from it: the policy a variant gets is the one
        // this client was built with.
        this.#options = snapshot(given, 2) as UltraTonClientOptions;

        // The seams are read only once the options validated as an object, and only as own properties.
        const internal = given as InternalClientOptions;
        this.#wsCloseTimeoutMs = seam(internal, kWebSocketCloseTimeout) ?? WS_CLOSE_TIMEOUT_MS;
        const shared = seam(internal, kSharedEngine);
        if (shared) shared.refs++;
        this.#shared = shared || createSharedEngine(resolved, internal);
        this.#engine = this.#shared.engine;
    }

    /**
     * A new client with this client's options and `options` on top: what `options` sets wins, headers merge
     * case-insensitively (`options` wins; when either side is a function, into a function that calls both), `retry`
     * merges field by field when both are objects, and a `userAgent` or `user-agent` header here replaces whichever this
     * client had. The variant shares this client's connection pools unless `options` sets `http2`, `tls`, `proxy` or
     * `allowPlainHttp`; pools are kept apart per `permitReservedIps` policy either way, so a variant never takes a socket
     * judged under another policy. Closing either client leaves the other working; the pools close with the last one.
     * @throws {SecureHttpError} If this client is closed.
     * @throws {TypeError} As the constructor: an unknown or invalid option.
     */
    public extend(options?: UltraTonClientOptions): UltraTonClient {
        if (this.#closed) throw clientClosed();
        const merged = mergeClientOptions(this.#options, options ?? {});
        const extra = options as Record<string, unknown> | undefined;
        const ownEngine = ['http2', 'tls', 'proxy', 'allowPlainHttp'].some(key => extra !== undefined && Object.hasOwn(extra, key) && extra[key] !== undefined);
        return new UltraTonClient(ownEngine ? merged : { ...merged, [kSharedEngine]: this.#shared } as UltraTonClientOptions);
    }

    /**
     * Sends a GET request. Every method works the same way; only the HTTP method differs.
     * @param url - An absolute `https:` URL (plain `http:` only to loopback, unless `allowPlainHttp`), or a relative path
     *   when `baseUrl` is set.
     * @param options - Per-request options; they override the client's defaults. See {@link UltraTonRequestOptions}.
     * @returns The response, for any status code: check `ok` or `statusCode`. Not-followed redirects resolve too.
     * @throws {TypeError} Before connecting, on an unknown or mistyped option, or with `baseUrl` a path that is absolute,
     *   malformed or escapes it. A malformed, non-http(s) or credential-bearing absolute URL is a `SecureHttpError`.
     * @throws {SecureHttpError} On a policy rejection (`code` `ERR_ULTRATON_*`), or a subclass: network failure,
     *   timeout, `maxBodySize` or `maxRedirects` exceeded. An abort rejects with `signal.reason`.
     */
    public async get<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('GET', url, options) as Promise<UltraTonResponse<T>>;
    }

    /** Sends a POST request. Send the payload as `{ json }`, `{ form }` or `{ body }`. See {@link UltraTonClient.get}. */
    public async post<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('POST', url, options) as Promise<UltraTonResponse<T>>;
    }

    /** Sends a PUT request. Send the payload as `{ json }`, `{ form }` or `{ body }`. See {@link UltraTonClient.get}. */
    public async put<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('PUT', url, options) as Promise<UltraTonResponse<T>>;
    }

    /** Sends a PATCH request. Send the payload as `{ json }`, `{ form }` or `{ body }`. See {@link UltraTonClient.get}. */
    public async patch<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('PATCH', url, options) as Promise<UltraTonResponse<T>>;
    }

    /** Sends a DELETE request. See {@link UltraTonClient.get}. */
    public async delete<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('DELETE', url, options) as Promise<UltraTonResponse<T>>;
    }

    /** Sends a HEAD request. Cannot have a body; `data` is empty. See {@link UltraTonClient.get}. */
    public async head<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('HEAD', url, options) as Promise<UltraTonResponse<T>>;
    }

    /** Sends an OPTIONS request. See {@link UltraTonClient.get}. */
    public async options<T = unknown>(url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>('OPTIONS', url, options) as Promise<UltraTonResponse<T>>;
    }

    /**
     * Sends a request with any method: one of the seven above or one of your own (`PROPFIND`, `PURGE`, `REPORT`, ...),
     * with every check and option of the other methods. A body is accepted on any method but GET and HEAD. A method of
     * your own is not retried unless `retry.methods` lists it, and a 301 or 302 turns it into a GET, as for PUT.
     * @param method - An HTTP method token in uppercase. CONNECT is refused: it opens a tunnel, not a request.
     * @throws {TypeError} As the other methods, and for a method that is not an uppercase token, or CONNECT.
     */
    public async request<T = unknown>(method: string, url: string, options?: UltraTonRequestOptions): Promise<UltraTonResponse<T>> {
        return this.#request<T>(method, url, options) as Promise<UltraTonResponse<T>>;
    }

    /**
     * Sends a request and resolves as soon as the response headers arrive, with the body as a `ReadableStream`. Every
     * check of the other methods applies (SSRF, redirects, credentials, `timeoutMs` until the headers), and the body
     * keeps its limits as it is read: `maxBodySize` (here up to Number.MAX_SAFE_INTEGER), content-length, decoding,
     * `socketTimeoutMs` while waiting on the server, abort and `close()`. Read the body to the end or cancel it.
     * @param options - The request options plus `method` (default 'GET'; any uppercase method, as for `request()`).
     * @throws {TypeError} As the other methods, and for a method that is not an uppercase token, or CONNECT.
     */
    public async stream(url: string, options?: UltraTonStreamOptions): Promise<UltraTonStreamResponse> {
        const { method, maxBodySize, rest } = splitStreamOptions(options);
        const res = await this.#request(method, url, rest, { maxBodySize }) as UltraTonStreamResponse;
        // #request validated it: the call's own, else the client's, else the default, for res.events().
        const own = (rest as { socketTimeoutMs?: number } | undefined)?.socketTimeoutMs;
        return withEvents(res, own ?? this.#defaults.socketTimeoutMs ?? IDLE_TIMEOUT);
    }

    /**
     * Opens a Server-Sent Events stream and resolves once the headers arrive; read its events with `for await`. It sends
     * a GET unless `method` says otherwise, with a body (`json`, `form` or `body`) as `stream()` takes one, for a stream
     * that starts from a POST. It goes the way of `stream()`, with every check (SSRF, redirects only with `maxRedirects`, TLS,
     * `maxConcurrency`) and limit: `maxBodySize` bounds the whole stream (raise it for a long one), `maxEventSize` one
     * event, and `socketTimeoutMs` the time without a complete line, so a keep-alive comment keeps a quiet stream open
     * but bytes that never end a line do not. How long the stream may last is yours to bound, with `signal`. It sends
     * `accept: text/event-stream` and `cache-control: no-cache` unless you set them, and never reconnects: when the
     * stream ends or fails, open a new one, with `last-event-id` set from the last event's `id` and a wait of your own
     * choosing (the server's `retry` is on each event, as a hint).
     * @throws {UltraTonHttpError} For a status that is not 2xx (the body is cancelled first).
     * @throws {SecureHttpError} `ERR_ULTRATON_EVENT_STREAM` for anything but a 200 with `content-type: text/event-stream`.
     * @throws {TypeError} As `stream()`, and for a `maxEventSize` that is not an integer from 1.
     */
    public async events(url: string, options?: UltraTonEventsOptions): Promise<UltraTonEventStream> {
        const { maxEventSize, rest } = splitEventsOptions(options);
        const res = (await this.stream(url, rest as UltraTonStreamOptions)).assertOk();
        // res.events() would refuse it too, without waiting: here the connection is let go before the call rejects.
        if (res.statusCode !== 200 || !isEventStreamType(res.headers['content-type'])) {
            await res.body.cancel().catch(() => {});
            throw notEventStream();
        }
        return res.events({ maxEventSize });
    }

    /**
     * Opens a WebSocket (RFC 6455) and resolves once the server accepted the upgrade; read its messages with
     * `for await` and send with `send()`. The upgrade is an HTTP/1.1 request with every check of the other methods
     * (SSRF, pinned DNS, TLS, the proxy, `maxConcurrency`, whose slot it holds until it closes), over HTTP/1.1 even on
     * an `http2` client. It follows no redirect, offers no extension (no compression), and every frame the server sends
     * is bounded before it is buffered: `maxMessageSize` per message, `socketTimeoutMs` without a frame while you wait
     * for one (with `pingIntervalMs`, after a ping), 5 seconds for the close handshake. It never reconnects.
     * @param url - A `ws:` or `wss:` URL (`ws:` only to loopback, as `http:`, unless `allowPlainHttp`), or with
     *   `baseUrl` a relative path, which connects as `wss:` (or `ws:` for an `http:` base).
     * @throws {UltraTonHttpError} For an answer that is not 101 and not 2xx (a redirect included), with its status
     *   and headers; its body is not read.
     * @throws {SecureHttpError} `ERR_ULTRATON_WS_HANDSHAKE` for a 2xx, or a 101 that is not a valid WebSocket
     *   handshake; and as the other methods for a policy rejection.
     * @throws {TypeError} As the other methods, for an absolute URL that is not `ws:` or `wss:`, for a request option
     *   that does not apply to an upgrade, and for a header the handshake sets (`upgrade`, `sec-websocket-*`, ...).
     */
    public async websocket(url: string, options?: UltraTonWebSocketOptions): Promise<UltraTonWebSocket> {
        const { protocols, maxMessageSize, pingIntervalMs, rest } = splitWebSocketOptions(options);
        if (this.#closed) throw clientClosed();
        const resolved = this.#websocketUrl(url);
        // Nothing but the upgrade's own: no body, no redirect, no accept-encoding (no body to decode).
        const requested = Object.assign(withMethod('GET', rest), { maxRedirects: 0, decompress: false });
        const target = withQuery(resolved, requested.query);
        Reflect.deleteProperty(requested, 'query');
        const wsUrl = asWsUrl(parseSafeUrl(target, undefined, this.#allowPlainHttp).href);
        const defaults = this.#websocketDefaults(wsUrl);
        const merged = mergeClientDefaults((await resolveRequestBody(requested)).options, defaults);
        // close() may have run during that await: nothing may be resolved, opened or sent after it.
        if (this.#closed) throw clientClosed();
        assertNoReservedHeaders(merged.headers);
        // Validated now, before the queue: the connection's own timers use the same values the engine does.
        const safe = buildSafeRequestOptions(merged);
        const { key, headers: upgradeHeaders } = upgradeRequest(protocols);
        const engine = this.#shared.upgrades();
        let release: (() => void) | undefined;
        let socketClosed = false;
        const connect = async (attempt: ResolvedRequestOptions): Promise<WebSocketConnection> => {
            const answer = await engine.upgrade(target, attempt, upgradeHeaders);
            const { socket, protocol } = acceptedUpgrade(answer, wsUrl, key, protocols);
            const ws = new WebSocketConnection(socket, answer.head ?? Buffer.alloc(0), {
                url: wsUrl,
                headers: answer.headers,
                protocol,
                maxMessageSize,
                socketTimeoutMs: safe.socketTimeoutMs,
                pingIntervalMs,
                closeTimeoutMs: this.#wsCloseTimeoutMs,
                signal: safe.signal,
                onClosed: () => {
                    socketClosed = true;
                    this.#websockets.delete(ws);
                    release?.();
                },
            });
            this.#websockets.add(ws);
            // close() ran during the handshake.
            if (this.#closed) ws.destroy(clientClosed());
            return ws;
        };
        // With maxConcurrency, the connection holds its origin's slot until its socket closes.
        const hold = (ws: WebSocketConnection, giveBack: () => void) => {
            if (socketClosed) giveBack();
            else release = giveBack;
            return ws;
        };
        const ws = this.#limiter ? await this.#limited(this.#limiter, target, merged, hold, undefined, connect) : await connect(merged);
        if (this.#closed) throw clientClosed();
        return ws;
    }

    /** The URL a websocket() call connects to, as the `http:` form every check knows. */
    #websocketUrl(url: string): string {
        if (this.#baseUrl) return resolveAgainstBase(url, this.#baseUrl);
        // Not a URL: left for the engine to reject as it rejects any malformed URL.
        if (typeof url === 'string' && URL.canParse(url)) return wsToHttp(url);
        return url;
    }

    #websocketDefaults(wsUrl: string): ClientDefaults {
        const headersFn = this.#defaults.headersFn;
        return headersFn ? { ...this.#defaults, headers: headersFn(Object.freeze({ method: 'GET', url: wsUrl })) } : this.#defaults;
    }

    /**
     * Walks a paginated collection with GET requests, yielding each page as a complete response once it arrives: every
     * page is a full `get()`, with all its checks. The next page is the `rel="next"` link of the `Link` header (RFC 8288)
     * (resolved against the page's final `url`) or what `next(page)` returns (an absolute URL, or a path read as `get()`
     * reads one: under `baseUrl`, from the base; otherwise from the page's `url`). The walk stays on the first page's origin
     * and, with `baseUrl`, inside it: a next page outside rejects, and so does a page a redirect served from outside it
     * (that server would otherwise pick the next request, with your credentials, on your origin). A non-2xx page is
     * yielded and ends the walk. `query` applies to the first page only (a next link carries its own); every other
     * option to every page.
     * @param url - As for `get()`.
     * @param options - The `get()` options without a body, plus `next` and `maxPages`. See {@link UltraTonPaginateOptions}.
     * @throws {TypeError} Now, for an invalid `next`, `maxPages` or a body; later, as `get()` does.
     * @throws {SecureHttpError} With `code` `ERR_ULTRATON_PAGE_OUT_OF_SCOPE` for a next page, or a page it would be read
     *   from, on another origin or outside `baseUrl`; `ERR_ULTRATON_MAX_PAGES` when a next page is left after
     *   `maxPages`; and anything `get()` throws.
     */
    public paginate<T = unknown>(url: string, options?: UltraTonPaginateOptions<T>): AsyncGenerator<UltraTonResponse<T>, void, undefined> {
        // Validated here rather than on the first iteration, so a stream body is released even if nothing iterates.
        return this.#paginate<T>(url, splitPaginateOptions(options));
    }

    async *#paginate<T>(url: string, split: ReturnType<typeof splitPaginateOptions>): AsyncGenerator<UltraTonResponse<T>, void, undefined> {
        const next = (split.next ?? ((page: UltraTonResponse<T>) => nextLink(page.headers.link))) as NonNullable<UltraTonPaginateOptions<T>['next']>;
        let page = await this.get<T>(url, split.rest as UltraTonRequestOptions);
        // Taken once the first request succeeded, so a bad URL fails exactly as get() fails it.
        const base = this.#baseUrl;
        const scope: PageScope = { origin: new URL(base ? resolveAgainstBase(url, base) : url).origin, base };
        const later = { ...(split.rest as object), query: undefined };
        for (let count = 1; ; count++) {
            // A redirect may have served this page from elsewhere: then it is never handed on.
            assertInScope(scope, new URL(page.url));
            yield page;
            if (!page.ok) return;
            const ref = nextRef(page, next);
            if (ref === undefined) return;
            page = await this.get<T>(nextRequest(scope, page, ref, count === split.maxPages, split), later);
        }
    }

    /**
     * Says what a request to `url` would do before connecting, without connecting: the URL as it would be sent
     * (`baseUrl` applied, normalized), the addresses its host resolves to and how the policy judges each one, and the
     * verdict with the `code` and message the request would reject with. The same functions decide here and in a
     * request, so the two cannot disagree. It covers the first hop only (not redirects), and with `resolve: 'proxy'`
     * an `https:` name is not resolved here (a loopback name is still judged; plain http never uses the proxy). For the operator configuring `permitReservedIps` or `baseUrl`: the result names resolved
     * addresses, so never return it to whoever supplied the URL.
     * @param url - As for `get()`: an absolute URL, or a path when `baseUrl` is set.
     * @param options - `permitReservedIps` for this call; the client's default otherwise.
     */
    public async explain(url: string, options?: { readonly permitReservedIps?: ReservedIpPolicy }): Promise<UltraTonExplanation> {
        let checked: { target: URL; policy: ReservedIpPolicy };
        try {
            checked = this.#explainTarget(url, options);
        } catch (err) {
            return blockedExplanation(err);
        }
        const { target, policy } = checked;
        // Node never resolves an IP literal, and a hostname in brackets is an IPv6 literal.
        const bareHost = target.hostname.replace(/^\[|\]$/g, '');
        try {
            return this.#proxiedExplanation(target, bareHost, policy) ?? await this.#explainAddresses(target, bareHost, policy);
        } catch (err) {
            return blockedExplanation(err, target.href);
        }
    }

    /**
     * A name the proxy resolves (`resolve: 'proxy'`, `socks5h:`), which only `https:` goes through (plain http never does,
     * and is judged here like without a proxy): nothing to resolve, but a loopback name is judged as a request would
     * judge it (see assertProxyResolvedName). `undefined` when the request would resolve the host here.
     */
    #proxiedExplanation(target: URL, bareHost: string, policy: ReservedIpPolicy): UltraTonExplanation | undefined {
        if (!this.#proxyResolvesNames || target.protocol !== 'https:' || isIP(bareHost) !== 0) return undefined;
        assertProxyResolvedName(bareHost, policy);
        return { href: target.href, verdict: 'allowed', reason: 'The proxy resolves the name; UltraTon judges no address here.', addresses: [] };
    }

    #explainTarget(url: string, options?: { readonly permitReservedIps?: ReservedIpPolicy }): { target: URL; policy: ReservedIpPolicy } {
        const target = parseSafeUrl(this.#baseUrl ? resolveAgainstBase(url, this.#baseUrl) : url, undefined, this.#allowPlainHttp);
        const policy = buildSafeRequestOptions({ permitReservedIps: options?.permitReservedIps ?? this.#defaults.permitReservedIps }).permitReservedIps;
        return { target, policy };
    }

    async #explainAddresses(target: URL, bareHost: string, policy: ReservedIpPolicy): Promise<UltraTonExplanation> {
        const judged = await judgeAddresses(bareHost, policy, target.protocol === 'http:' && !this.#allowPlainHttp);
        const refused = judged.find(a => a.error?.code === 'ERR_ULTRATON_PLAIN_HTTP') ?? judged.find(a => !a.allowed);
        return {
            href: target.href,
            verdict: refused ? 'blocked' : 'allowed',
            ...(refused ? { code: refused.error?.code, reason: refused.error?.message } : {}),
            addresses: judged.map(({ address, family, allowed }) => ({ address, family, allowed })),
        };
    }

    /**
     * Closes this client: any later request rejects with `SecureHttpError('UltraTon: Client is closed.')`, and so does
     * every call still waiting under `maxConcurrency`. Its pooled sockets and sessions are destroyed with it (requests
     * still in flight on them fail), unless a client made with `extend()` still shares them: then they close with the
     * last of those clients. Calling it again does nothing.
     */
    public async close(): Promise<void> {
        if (this.#closed) return;
        this.#closed = true;
        this.#limiter?.close(clientClosed());
        for (const ws of this.#websockets) ws.destroy(clientClosed());
        if (--this.#shared.refs === 0) this.#shared.close();
    }

    /** Closes the client, as `close()` does: lets `await using client = new UltraTonClient()` close it when the block ends. */
    async [Symbol.asyncDispose](): Promise<void> {
        await this.close();
    }

    async #request<T>(method: string, url: string, options: unknown, stream?: { maxBodySize?: number }): Promise<UltraTonResponse<T> | UltraTonStreamResponse> {
        try {
            return await this.#send<T>(method, url, options, stream);
        } catch (err: unknown) {
            // A stream body the request never got to read (bad input, a policy rejection, an abort, a closed client)
            // is released, as one cut short mid-upload is: a file stream must not keep its descriptor open. Only an own
            // property counts, as for every option.
            const own = typeof options === 'object' && options !== null && Object.hasOwn(options, 'body');
            discardBody(own ? (options as { body?: unknown }).body : undefined);
            throw err;
        }
    }

    async #send<T>(method: string, url: string, options: unknown, stream?: { maxBodySize?: number }): Promise<UltraTonResponse<T> | UltraTonStreamResponse> {
        if (this.#closed) throw clientClosed();
        const { requested, target, retryPolicy, measure } = this.#prepare(method, url, options);
        const defaults = this.#defaultsFor(method, target);
        const pending = resolveRequestBody(requested);
        const body = pending instanceof Promise ? await pending : pending;
        // A stream can only be read once: a request with one is sent once, whatever the retry option says.
        const retry = body.options.body instanceof StreamedBody ? undefined : retryPolicy;
        const merged = mergeClientDefaults(body.options, defaults);
        const typed = requested.json === undefined ? withBodyContentType(merged, body.contentType) : withJsonContentType(merged);
        // What a headers function returned is for the first URL's origin: a redirect to another origin drops it.
        const resolvedOptions = markFunctionHeaders(typed, this.#defaults.headersFn !== undefined, defaults.headers, body.options.headers);
        const { own, observer, timings, policy } = observation(method, target, measure, retry);
        const call = this.#makeCall<T>(target, stream, timings, policy);
        const holdBody = streamHold<T>(stream, method);
        // Without maxConcurrency nothing is queued nor measured: the call goes straight to the engine, as it always did.
        const sent = this.#limiter
            ? this.#limited(this.#limiter, target, resolvedOptions, holdBody, timings, call)
            : call(resolvedOptions);
        return settle(sent, own, observer);
    }

    /**
     * The caller's own options are validated (unknown keys, json/form/body, body type) and the body encoded before any
     * client default is merged in. The content-type comes last: a client default one is kept for json, replaced by
     * the one a form, FormData, URLSearchParams or typed Blob implies.
     * `query` is applied here, after baseUrl's path check, `retry` wraps the engine call and `timings` is measured
     * around it: none of them reaches the engines.
     */
    #prepare(method: string, url: string, options: unknown) {
        const resolved = this.#baseUrl ? resolveAgainstBase(url, this.#baseUrl) : url;
        // withMethod returns a null-prototype object: they are deleted from it, never destructured into a plain one.
        const requested = withMethod(method, options);
        const target = withQuery(resolved, requested.query);
        const retryPolicy = resolveRetry(this.#defaults.retry, retryOption(requested.retry), method);
        const measure = timingsOption(requested.timings) ?? this.#defaults.timings;
        Reflect.deleteProperty(requested, 'query');
        Reflect.deleteProperty(requested, 'retry');
        Reflect.deleteProperty(requested, 'timings');
        return { requested, target, retryPolicy, measure };
    }

    /**
     * A `headers` function is called here, once per call: a retry or a same-origin redirect hop reuses its result, and
     * a hop to another origin drops it (see markFunctionHeaders). It is told the URL as the engine will parse it, which
     * also rejects one with credentials before the function could see it.
     */
    #defaultsFor(method: string, target: string): ClientDefaults {
        const headersFn = this.#defaults.headersFn;
        return headersFn ? { ...this.#defaults, headers: headersFn(Object.freeze({ method, url: parseSafeUrl(target, undefined, this.#allowPlainHttp).href })) } : this.#defaults;
    }

    /** One call to the engine, wrapped in the retry policy when there is one. */
    #makeCall<T>(target: string, stream: { maxBodySize?: number } | undefined, timings: TimingsCollector | undefined, policy: Retry | undefined) {
        return (options: ResolvedRequestOptions): Promise<UltraTonResponse<T> | UltraTonStreamResponse> => {
            const send = (timeoutMs?: number): Promise<UltraTonResponse<T> | UltraTonStreamResponse> => {
                const attempt = timeoutMs === undefined ? options : { ...options, timeoutMs };
                return stream ? this.#engine.request(target, attempt, stream, timings) : this.#engine.request<T>(target, attempt, undefined, timings);
            };
            return policy ? withRetry(send, policy, options.timeoutMs, options.signal) : send();
        };
    }

    /**
     * Runs `call` once a slot for the target's origin is free (`maxConcurrency`), and gives the slot back exactly once
     * when the call is over: when it fails, when it settles or, with `hold`, when what `hold` ties the release to is over
     * (a stream's body, a WebSocket's connection). The time queued comes out of `timeoutMs`: the call gets what is left
     * of it, and a timeout still names the configured value, as a retry's does.
     */
    async #limited<R>(
        limiter: OriginLimiter,
        target: string,
        options: ResolvedRequestOptions,
        hold: ((result: R, release: () => void) => R) | undefined,
        timings: TimingsCollector | undefined,
        call: (options: ResolvedRequestOptions) => Promise<R>,
    ): Promise<R> {
        // Checked as the engine checks them, before waiting: a malformed timeoutMs or URL throws now, not after the queue.
        const budget = buildSafeRequestOptions(options).timeoutMs;
        const origin = parseSafeUrl(target, undefined, this.#allowPlainHttp).origin;
        const free = limiter.tryAcquire(origin);
        const { release, attempt } = free ? { release: free, attempt: options } : await this.#waitForSlot(limiter, origin, options, budget, timings);
        const response = await callHeld(call, attempt, options, release, budget);
        if (!hold) {
            release();
            return response;
        }
        return hold(response, release);
    }

    /** Waits for a free slot of the origin; the time queued comes out of what is left of `timeoutMs`. */
    async #waitForSlot(limiter: OriginLimiter, origin: string, options: ResolvedRequestOptions, budget: number, timings: TimingsCollector | undefined) {
        const startedAt = Date.now();
        const queuedAt = performance.now();
        let release: () => void;
        try {
            release = await limiter.acquire(origin, options.signal, budget);
        } finally {
            // Also when the wait ended the call (timeout, abort, close()): the error event shows the time it took.
            timings?.queued(performance.now() - queuedAt);
        }
        try {
            // close() ran on a variant whose engine others still use: the engine itself would not refuse the call.
            if (this.#closed) throw clientClosed();
            return { release, attempt: { ...options, timeoutMs: remainingBudget(budget, startedAt) } };
        } catch (err) {
            release();
            throw err;
        }
    }
}

// ---- helpers of the client's methods ----

type Seam = typeof kTransport | typeof kSessionManager | typeof kSharedEngine | typeof kWebSocketCloseTimeout;
const seam = <K extends Seam>(internal: InternalClientOptions, key: K) => Object.hasOwn(internal, key) ? internal[key] : undefined;

/** The engine a client builds when no other client shares one with it. */
function createSharedEngine(resolved: ResolvedClientOptions, internal: InternalClientOptions): SharedEngine {
    // An injected session manager (test seam) brings its own TLS and proxy settings; `proxy` applies to the default one.
    const engine = resolved.http2
        ? new Http2Engine(seam(internal, kSessionManager) ?? new Http2SessionManager(resolved.tls, undefined, undefined, resolved.proxy, resolved.allowPlainHttp))
        : new Http1Engine(resolved.tls, seam(internal, kTransport), resolved.proxy, resolved.allowPlainHttp);
    let upgrades = engine instanceof Http1Engine ? engine : undefined;
    let engineClosed = false;
    return {
        engine,
        // Never made once closed: an engine made after close() would never be closed.
        upgrades: () => {
            if (engineClosed) throw clientClosed();
            return (upgrades ??= new Http1Engine(resolved.tls, undefined, resolved.proxy, resolved.allowPlainHttp));
        },
        close: () => {
            engineClosed = true;
            engine.close();
            if (upgrades !== engine) upgrades?.close();
        },
        refs: 1,
    };
}

const isLeaf = (value: unknown, depth: number): boolean => depth === 0 || typeof value !== 'object' || value === null;

const hasPlainPrototype = (value: object): boolean => {
    const proto: unknown = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
};

/** `path` without the C0 controls and spaces around it and the tabs and newlines inside it: as the WHATWG parser reads it. */
function stripControls(path: string): string {
    // Index scan, not /[\u0000- ]+$/: that regex retries from every position and goes quadratic on long control runs.
    let start = 0;
    let end = path.length;
    while (start < end && path.charCodeAt(start) <= 0x20) start++;
    while (end > start && path.charCodeAt(end - 1) <= 0x20) end--;
    return path.slice(start, end).replace(/[\t\n\r]/g, '');
}

function blockedExplanation(err: unknown, href?: string): UltraTonExplanation {
    return {
        href,
        verdict: 'blocked',
        code: typeof (err as { code?: unknown })?.code === 'string' ? (err as { code: string }).code : undefined,
        reason: err instanceof Error ? err.message : String(err),
        addresses: [],
    };
}

/** The events, timings and retry policy of one call: `observer` and `own` only when something asks for them. */
function observation(method: string, target: string, measure: boolean | undefined, retry: Retry | undefined) {
    // diagnostics_channel: started once the options are valid, so a TypeError for bad input publishes nothing.
    // Without it, and without `timings`, the engines get no timings to measure.
    const own = measure ? new TimingsCollector() : undefined;
    const observer = observeRequest(method, target, own);
    const timings = observer?.timings ?? own;
    const observed = observer && retry && {
        ...retry,
        // The caller's hook first: when it throws there is no retry, so no retry event either.
        onRetry: (info: Parameters<NonNullable<Retry['onRetry']>>[0]) => { retry.onRetry?.(info); observer.retry(info); },
    };
    const policy: Retry | undefined = observed || retry;
    return { own, observer, timings, policy };
}

/**
 * With maxConcurrency, a stream with a body holds its slot until the body has arrived, fails or is cancelled: a new response
 * around a new body, so that assertOk() cancels that one (and gives the slot back with it).
 */
function streamHold<T>(stream: unknown, method: string) {
    if (stream === undefined || method === 'HEAD') return undefined;
    return (res: UltraTonResponse<T> | UltraTonStreamResponse, release: () => void) => {
        const streamed = res as UltraTonStreamResponse;
        return createStreamResponse(streamed.statusCode, streamed.headers, releasingBody(streamed.body, release), streamed.url, streamed.redirects);
    };
}

function settle<R extends { readonly statusCode: number; readonly timings?: UltraTonTimings }>(sent: Promise<R>, own: TimingsCollector | undefined, observer: RequestObserver | undefined): Promise<R> {
    // Set on the response itself, which assertOk() returns and UltraTonHttpError carries.
    const result = own ? sent.then(res => Object.assign(res, { timings: own.snapshot() })) : sent;
    return observer ? observer.track(result) : result;
}

/** Runs `call` on a slot: it is given back when the call fails, and a timeout names the configured value, as a retry's does. */
async function callHeld<R>(call: (options: ResolvedRequestOptions) => Promise<R>, attempt: ResolvedRequestOptions, options: ResolvedRequestOptions, release: () => void, budget: number): Promise<R> {
    try {
        return await call(attempt);
    } catch (err) {
        release();
        const shortened = attempt !== options && err instanceof UltraTonNetworkError && err.code === 'ERR_ULTRATON_TIMEOUT';
        throw shortened ? absoluteTimeout(budget) : err;
    }
}

type UpgradeAnswer = Awaited<ReturnType<Http1Engine['upgrade']>>;

/** The socket and subprotocol of an accepted upgrade; anything else is an error, and the socket is destroyed first. */
function acceptedUpgrade(answer: UpgradeAnswer, wsUrl: string, key: string, protocols: readonly string[]) {
    const { statusCode, socket } = answer;
    if (!socket || statusCode !== 101) throw rejectedUpgrade(answer, wsUrl);
    try {
        return { socket, protocol: acceptedProtocol(answer.headers, key, protocols) };
    } catch (err) {
        socket.destroy();
        throw err;
    }
}

function rejectedUpgrade(answer: UpgradeAnswer, wsUrl: string): Error {
    answer.socket?.destroy();
    const { statusCode } = answer;
    if (statusCode === 101 || (statusCode >= 200 && statusCode < 300)) return wsHandshake(`the server answered ${statusCode} without upgrading`);
    return new UltraTonHttpError(statusCode, createResponse(statusCode, answer.headers, Buffer.alloc(0), wsUrl));
}

/** `ws:` and `wss:` URLs as the `http:` ones every check and both engines know. @throws {TypeError} For any other scheme. */
function wsToHttp(url: string): string {
    const parsed = new URL(url);
    if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
        throw new TypeError(`UltraTon: Expected a ws: or wss: URL for websocket(), received a ${parsed.protocol} URL.`);
    }
    return asHttpUrl(parsed);
}

const isReservedHeaderSet = (headers: Record<string, unknown>, name: string): boolean =>
    WS_RESERVED_HEADERS.has(name.toLowerCase()) && headers[name] !== undefined && headers[name] !== null;

/** @throws {TypeError} For a header the handshake sets itself (`upgrade`, `sec-websocket-*`, ...). */
function assertNoReservedHeaders(merged: unknown): void {
    const headers = (merged ?? {}) as Record<string, unknown>;
    for (const name of Object.keys(headers)) {
        if (!isReservedHeaderSet(headers, name)) continue;
        const hint = name.toLowerCase() === 'sec-websocket-protocol' ? " Offer subprotocols with 'protocols'." : '';
        throw new TypeError(`UltraTon: The '${printable(name)}' header is set by websocket() for the handshake.${hint}`);
    }
}

/** What the walk of `paginate()` stays inside: the first page's origin and, with `baseUrl`, the base. */
interface PageScope {
    readonly origin: string;
    readonly base: URL | undefined;
}

function assertInScope(scope: PageScope, target: URL): void {
    if (target.origin === scope.origin && (!scope.base || target.href.startsWith(scope.base.href))) return;
    throw new SecureHttpError('UltraTon: The next page is outside the origin or baseUrl of the first one.', { code: 'ERR_ULTRATON_PAGE_OUT_OF_SCOPE' });
}

/** What `next(page)` returned, or `undefined` for the end of the walk. @throws {TypeError} If it is not a string, a URL, null or undefined. */
function nextRef<T>(page: UltraTonResponse<T>, next: (page: UltraTonResponse<T>) => unknown): string | URL | undefined {
    const ref = next(page);
    if (ref === undefined || ref === null) return undefined;
    if (typeof ref !== 'string' && !(ref instanceof URL)) {
        throw new TypeError(`UltraTon: Expected 'next' to return a string, a URL, null or undefined, received ${typeof ref}.`);
    }
    return ref;
}

function nextTarget(ref: string | URL, from: URL, base: URL | undefined, callerNext: boolean): URL {
    if (base && callerNext && typeof ref === 'string' && !URL.canParse(ref)) {
        // A path from the caller's own next() under baseUrl reads as a get() path ('/items' is from the base);
        // a Link header keeps RFC 8288's resolution against the page.
        return new URL(resolveAgainstBase(ref, base));
    }
    if (!URL.canParse(ref, from)) throw new SecureHttpError('UltraTon: Invalid next page URL.');
    return new URL(ref, from);
}

/** The URL or path to request after `page`, checked as the walk requires. */
function nextRequest(scope: PageScope, page: { readonly url: string }, ref: string | URL, atLimit: boolean, split: { readonly next?: unknown; readonly maxPages: number }): string {
    // Already in scope (checked before the page was yielded): a page served from elsewhere never chooses a request here.
    const from = new URL(page.url);
    // ponytail: a link back to the same page loops until maxPages; detect it if a real API does that.
    if (atLimit) {
        throw new SecureHttpError(`UltraTon: More pages than maxPages (${split.maxPages}).`, { code: 'ERR_ULTRATON_MAX_PAGES' });
    }
    const target = nextTarget(ref, from, scope.base, split.next !== undefined);
    assertInScope(scope, target);
    // Under baseUrl the part below it goes through get() as a path, so the traversal checks of a path apply too.
    // './' keeps it relative and resolving to exactly `target` ('//x', 'users:search', '?q' included).
    return scope.base ? `./${target.href.slice(scope.base.href.length)}` : target.href;
}
