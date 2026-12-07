import type { Readable } from "node:stream";
import type { ReservedIpPolicy } from "../security/dns-pinner.ts";
import type { StreamedBody } from "../helpers/request-body.ts";
import type { UltraTonResponse } from "./request-response.ts";

export type { ReservedIpPolicy };

/** A value of the `query` option: sent as its string form. */
export type QueryValue = string | number | boolean;

/** Which of the caller's headers follow a redirect to another origin. See {@link UltraTonRequestOptions.redirectHeaders}. */
export type RedirectHeaders = 'all' | 'safe';

/**
 * The options of one request, the same for every method and both engines. A closed list: anything else throws a
 * `TypeError` (with a hint for the common mistakes), it is never ignored.
 */
export interface UltraTonRequestOptions {
    /**
     * Key-value pairs for HTTP headers, as a plain object (a `Headers` or `Map` instance throws a `TypeError`).
     * Pseudo-headers (keys starting with ':') are rejected, and so is 'host' on both engines (it is derived from the
     * URL). A name must be an RFC 9110 token as written, set once in any case; a value takes tab, visible ASCII and
     * U+0080-U+00FF only (no CR, LF, NUL or other control character).
     */
    readonly headers?: Record<string, string | string[] | undefined>;

    /**
     * Query parameters appended to the URL, after any query it already has (which is kept as is). Values are encoded
     * like URLSearchParams (spaces as '+'), an array repeats its key and `undefined` is skipped. `null`, nested objects
     * and non-finite numbers throw a `TypeError`. They only ever land in the query: they cannot change the path.
     */
    readonly query?: Readonly<Record<string, QueryValue | readonly QueryValue[] | undefined>> | URLSearchParams;

    /**
     * A JSON payload. It is serialized with `JSON.stringify` and sent with `content-type: application/json`
     * unless a `content-type` header is already set, by the request or by the client's default `headers`.
     * Cannot be combined with `form` or `body`.
     */
    readonly json?: unknown;

    /**
     * Form fields, sent urlencoded (`application/x-www-form-urlencoded;charset=UTF-8`) with the same rules as `query`:
     * an array repeats its key, `undefined` is skipped, and `null` or nested objects throw a `TypeError`. The request's
     * own `content-type` header is kept; a client default one is replaced. Cannot be combined with `json` or `body`.
     */
    readonly form?: Readonly<Record<string, QueryValue | readonly QueryValue[] | undefined>> | URLSearchParams;

    /**
     * The payload. Cannot be combined with `json` or `form`.
     *
     * A string, `Buffer`, `Uint8Array`, `Blob` (or `File`), `FormData` or `URLSearchParams` is read into memory and
     * sent with its exact `content-length`. A `URLSearchParams` is sent urlencoded, a `FormData` as
     * `multipart/form-data` with its boundary, and a `Blob` with its `type`, if it has one, as content-type. Those
     * content-types replace a client default one; the request's own `content-type` header is kept, except with a
     * `FormData`, where it throws a `TypeError` (the boundary must match the body).
     *
     * A stream (a `Readable`, a `ReadableStream` or any async iterable of `Uint8Array` or string chunks) is sent as it
     * is read, never buffered: with the request's own `content-length` header if it sets one (the stream must then yield
     * exactly that many bytes, else `ERR_ULTRATON_REQUEST_BODY_LENGTH`), chunked otherwise on HTTP/1.1. A stream can
     * only be read once, so a request with one is never retried, and a 307 or 308 redirect resolves as the 3xx response
     * instead of being followed (301, 302 and 303 are followed as a GET without a body, as usual). If the request ends
     * early (abort, timeout, error), the stream is destroyed or cancelled.
     */
    readonly body?: string | Buffer | Uint8Array | Blob | FormData | URLSearchParams | Readable | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array | string>;

    /**
     * Credentials as `user:password`, sent as a Basic `authorization` header. Dropped when a redirect changes origin.
     */
    readonly auth?: string;

    /**
     * Aborts the request when the signal fires, in any phase (before connecting, while connecting or resolving DNS,
     * waiting for the response, or mid-body). The request rejects with `signal.reason`, which is a DOMException
     * `AbortError` when `abort()` was called without a reason. A signal that is already aborted rejects without connecting.
     * Anything that is not an `AbortSignal` throws a `TypeError`.
     */
    readonly signal?: AbortSignal;

    /**
     * Decode gzip, deflate and br response bodies, and ask for them with an
     * `accept-encoding` header unless the request sets its own. `maxBodySize` then bounds the decoded bytes too, so a
     * decompression bomb stops at the limit. `false` sends no `accept-encoding` and leaves `data` as received. Default true.
     */
    readonly decompress?: boolean;

    /**
     * The maximum size of the response body in bytes: an integer from 0 to 2147483647 (anything else throws a
     * `TypeError`). Default is 2MB.
     */
    readonly maxBodySize?: number;

    /**
     * The maximum size of the request body in bytes: an integer from 0 to Number.MAX_SAFE_INTEGER. A buffered body
     * larger than this throws before connecting; a streamed one is aborted as soon as it goes past it. Both reject with
     * `UltraTonMemoryError`, `code` `ERR_ULTRATON_REQUEST_BODY_TOO_LARGE`. No default: unset means no limit.
     */
    readonly maxRequestBodySize?: number;

    /**
     * The maximum time the connection may stay idle, in milliseconds: no bytes received for that long rejects with
     * `UltraTonNetworkTimeoutError`. On HTTP/1 it is the socket's idle time; on HTTP/2 it is per stream.
     * `0` disables it. An integer from 0 to 2147483647 (anything else throws a `TypeError`). Default is 10000ms.
     */
    readonly socketTimeoutMs?: number;

    /**
     * The maximum time to wait for the request to complete in milliseconds, DNS and every redirect hop included.
     * `0` disables it. An integer from 0 to 2147483647 (anything else throws a `TypeError`). Default is 30000ms.
     */
    readonly timeoutMs?: number;

    /**
     * The maximum number of redirects to follow: an integer from 0 to 20 (anything else throws a `TypeError`).
     * Default is 0 (redirects are returned, not followed).
     */
    readonly maxRedirects?: number;

    /**
     * Which of your headers follow a redirect to another origin. `'all'` (default): everything but `authorization`,
     * `cookie`, `proxy-authorization`, `host` and `auth`, as `fetch`, got and axios do; headers that a `headers` function returned are also dropped on a hop to another origin. `'safe'`: only `accept`,
     * `accept-encoding`, `accept-language`, `user-agent`, `content-type` and `content-length`, so an `x-api-key` or any
     * other custom header stays behind and a server that redirects cannot send it elsewhere. A redirect on the same
     * origin always keeps every header. Anything else throws a `TypeError`.
     */
    readonly redirectHeaders?: RedirectHeaders;

    /**
     * Keep each followed redirect's response headers on its entry of `redirects` (see {@link UltraTonRedirect.headers}):
     * to audit a redirect chain, or to read a hop's `set-cookie` when you keep cookies yourself (UltraTon keeps none).
     * Each hop's headers are bounded as a final response's are. Default false: the entries carry `url` and `statusCode`
     * only, and no hop's headers are kept in memory.
     */
    readonly redirectHopHeaders?: boolean;

    /**
     * Read the body to the end and keep none of it: `data` is empty and `bodySize` says how many bytes came (decoded).
     * For health checks and probes that need only the status and the size, without holding the body in memory.
     * `maxBodySize`, the timeouts and the check of a body cut short still apply. Default false. A request option only:
     * `stream()` and `paginate()` refuse it.
     */
    readonly discardBody?: boolean;

    /**
     * Allows resolution of internal/reserved IPs (like localhost or private network space).
     * `true` allows all of them: set it ONLY if you are building an internal API client.
     * An array allows just what it names: IPs (`'10.0.0.5'`), CIDRs (`'10.0.0.0/8'`) and exact,
     * case-insensitive hostnames (`'api.internal'`, no wildcards). IPv4 and IPv6 entries never cover each other:
     * an IPv6 entry (even `'::/0'`) does not cover a native IPv4 address, and an IPv6 address that embeds an IPv4
     * (IPv4-mapped `::ffff:0:0/96`, IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`) is judged
     * only by that embedded IPv4 against your IPv4 entries (`'10.0.0.0/8'` allows `::ffff:10.0.0.1`). So list IPv4
     * CIDRs for IPv4 targets: an IPv6 entry written in one of those forms (`'::ffff:0:0/96'`) is inert.
     * A hostname entry allows that host to resolve to any reserved IP, so prefer IP/CIDR entries when you know the addresses.
     * `false` and `[]` allow none. Default is false (Strict SSRF mitigation).
     */
    readonly permitReservedIps?: ReservedIpPolicy;

    /**
     * Retries, off by default. A number is the most retries (an integer from 0 to 10) with the default rules; an
     * object sets the rules (see {@link UltraTonRetryOptions}). On a request it merges over the client's `retry` field
     * by field, and `retry: 0` turns retries off for that request. Never used by `client.fetch()`.
     */
    readonly retry?: number | UltraTonRetryOptions;

    /**
     * Measure where the time of the call went and put it on the response as `timings` (DNS, connect, TLS, first byte,
     * total, ...: see {@link UltraTonTimings}). Each response carries its own, so calls in flight at the same time never
     * mix them. Default false: nothing is measured unless asked for here or by a `diagnostics_channel` subscriber.
     */
    readonly timings?: boolean;
}

/**
 * The HTTP methods of the client methods. `client.stream()`, `client.request()` and `retry.methods` also take a method
 * of your own (`PROPFIND`, `PURGE`, `REPORT`): any token in uppercase but CONNECT.
 */
export type UltraTonStreamMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';

/**
 * When and how a request is retried. Each attempt is a full request: DNS is resolved and validated again for a new
 * connection, and every SSRF check runs again. `timeoutMs` is the budget of every attempt and wait together.
 * Retried: `UltraTonNetworkError` with code `ECONNRESET`, `ECONNREFUSED`, `ETIMEDOUT`, `EAI_AGAIN` or `EPIPE`, the idle
 * timeout (`ERR_ULTRATON_SOCKET_TIMEOUT`) and the statuses in `statusCodes`. Never retried: policy errors
 * (`ERR_ULTRATON_RESERVED_IP`, `ERR_ULTRATON_PLAIN_HTTP`, `ERR_ULTRATON_DOWNGRADE`, ...), `TypeError`,
 * `UltraTonMemoryError`, `UltraTonRedirectError`, the absolute timeout (`ERR_ULTRATON_TIMEOUT`) and an abort.
 * On HTTP/2, a stream the server never processed (a REFUSED_STREAM reset, or above the last stream a GOAWAY
 * processed) fails with code `NGHTTP2_REFUSED_STREAM` and is retried; any other reset is not.
 * When the retries run out on a status, the last response is returned.
 */
export interface UltraTonRetryOptions {
    /** The most retries, an integer from 0 to 10. Default 2 once `retry` is an object (inherited from the client's). */
    readonly limit?: number;
    /**
     * The methods that may be retried, in uppercase. Default GET, PUT, DELETE, HEAD and OPTIONS: never POST, PATCH or a
     * method of your own unless listed.
     */
    readonly methods?: readonly (UltraTonStreamMethod | (string & {}))[];
    /** The statuses that are retried, integers from 400 to 599. Replaces the default 408, 429, 502, 503 and 504. */
    readonly statusCodes?: readonly number[];
    /**
     * The longest wait between attempts in ms, an integer from 0 to 2147483647. Default 30000. Backoff is exponential
     * with full jitter (base 300ms) up to it. A `Retry-After` (seconds or an HTTP date) is waited exactly; when it asks
     * for more than this or than what is left of `timeoutMs`, the request is not retried and that response is returned.
     */
    readonly maxDelayMs?: number;
    /**
     * Called before each wait, to log or observe. Throwing from it ends the request with that error. It cannot change
     * the retry; abort through `signal` for that.
     */
    readonly onRetry?: (info: UltraTonRetryInfo) => void;
}

/** What `onRetry` receives: the retry about to happen (1 for the first), the wait before it, and what caused it. */
export interface UltraTonRetryInfo {
    /** The retry about to happen: 1 for the first. */
    readonly attempt: number;
    /** The wait before it, in milliseconds, the jittered backoff or what `Retry-After` asked for. */
    readonly delayMs: number;
    /** The status of the response being retried. */
    readonly statusCode?: number;
    /** The network error being retried (an `UltraTonNetworkError`). */
    readonly error?: unknown;
}

/** The options of `client.stream()`: the request options plus the method, and a `maxBodySize` that may go past 2 GiB. */
export interface UltraTonStreamOptions extends Omit<UltraTonRequestOptions, 'maxBodySize' | 'discardBody'> {
    /** The HTTP method, in uppercase: one of the seven or one of your own (`PROPFIND`), but not CONNECT. Default 'GET'. */
    readonly method?: UltraTonStreamMethod | (string & {});
    /**
     * The maximum size of the body in bytes, counted as it is read (decoded bytes included): an integer from 0 to
     * Number.MAX_SAFE_INTEGER. There is no "unlimited": a large download sets a large, explicit limit. Default as for
     * the other methods (the client's `maxBodySize`, else 2MB).
     */
    readonly maxBodySize?: number;
}

/** Options of `client.events()`: those of `stream()` (a `method` and a body included), plus `maxEventSize`. */
export interface UltraTonEventsOptions extends UltraTonStreamOptions {
    /**
     * The most bytes one line may take, and the most bytes of `data` lines one event may gather before it ends: past
     * it, the loop fails with `UltraTonMemoryError` (`ERR_ULTRATON_EVENT_TOO_LARGE`), whatever `maxBodySize` allows.
     * An integer from 1. Default 65536 (64 KiB).
     */
    readonly maxEventSize?: number;
}

/**
 * Options of `client.websocket()`: of the request options, only those that apply to an upgrade, plus the WebSocket's
 * own. Anything else (a body, `method`, `maxRedirects`, `retry`, `timings`, the body limits) throws a `TypeError`.
 */
export interface UltraTonWebSocketOptions extends Pick<UltraTonRequestOptions, 'headers' | 'query' | 'timeoutMs' | 'socketTimeoutMs' | 'signal' | 'permitReservedIps' | 'auth'> {
    /**
     * The subprotocols to offer (`Sec-WebSocket-Protocol`), in order of preference: tokens (RFC 9110), no duplicates.
     * The server's choice is `protocol`; a choice that is not one of these fails the handshake.
     */
    readonly protocols?: readonly string[];
    /**
     * The most bytes one received message may take, and so one frame: checked from the frame's header, before anything
     * of it is buffered. Past it the connection fails with close code 1009 and `UltraTonMemoryError`
     * (`ERR_ULTRATON_WS_MESSAGE_TOO_LARGE`). An integer from 1 to 2147483647. Default 1048576 (1 MiB).
     */
    readonly maxMessageSize?: number;
    /**
     * Milliseconds without a frame from the server, while you wait for a message, before the client sends a ping;
     * `socketTimeoutMs` then runs until any frame arrives. Keeps a quiet connection alive and proves the server is
     * still there. An integer from 0 to 2147483647. Default 0: the client never pings, and `socketTimeoutMs` alone
     * bounds the time without a frame.
     */
    readonly pingIntervalMs?: number;
}

/** The options of `client.paginate()`: the GET options (no body), plus how to find the next page and when to stop. */
export interface UltraTonPaginateOptions<T = unknown> extends Omit<UltraTonRequestOptions, 'json' | 'form' | 'body' | 'discardBody'> {
    /**
     * Returns the next page's URL, or `undefined` or `null` when this page is the last. An absolute URL is taken as is;
     * a path is read as `get()` reads one: under `baseUrl`, from the base ('/items' and 'items' alike, with its path
     * checks), otherwise relative to the page's `url`. Default: the `rel="next"` link of the `Link` header (RFC 8288),
     * resolved against the page's `url`. Throwing from it ends the iteration with that error. Either way the next page
     * must stay on the first page's origin and inside `baseUrl`.
     */
    readonly next?: (page: UltraTonResponse<T>) => string | URL | null | undefined;
    /**
     * The most pages to fetch, an integer from 1 to Number.MAX_SAFE_INTEGER. Default 100. A next page left after it
     * rejects with `ERR_ULTRATON_MAX_PAGES`: a collection is never cut short in silence.
     */
    readonly maxPages?: number;
}

/** What the client methods hand to the engines: the caller's options plus the HTTP method they set. Not public. */
export interface InternalRequestOptions extends UltraTonRequestOptions {
    readonly method?: string;
}

/** Request options once `json`, `form` or `body` has been encoded: the exact bytes that go on the wire, or a stream of them. */
export type ResolvedRequestOptions = Omit<InternalRequestOptions, 'json' | 'form' | 'body'> & { readonly body?: Buffer | StreamedBody };

/**
 * Internal system type assigned after security fallbacks have been applied.
 * Enforces that critical execution constraints are mathematically guaranteed.
 */
export interface SecureUltraTonRequestOptions extends InternalRequestOptions {
    readonly decompress: boolean;
    readonly maxBodySize: number;
    readonly socketTimeoutMs: number;
    readonly timeoutMs: number;
    readonly maxRedirects: number;
    readonly redirectHeaders: RedirectHeaders;
    readonly redirectHopHeaders: boolean;
    readonly discardBody: boolean;
    readonly permitReservedIps: ReservedIpPolicy;
}

/** A PEM certificate, key or CA: a string or Buffer, or a list of them. */
export type TlsMaterial = string | Buffer | Array<string | Buffer>;

/** The `tls` constructor option once validated: only these keys ever reach `node:https` / `node:http2`. Not public. */
export interface TlsOptions {
    readonly ca?: TlsMaterial;
    readonly cert?: TlsMaterial;
    readonly key?: TlsMaterial;
}

/** What a `headers` function of the client is told about the call it is producing headers for. */
export interface UltraTonHeadersContext {
    /** The HTTP method. */
    readonly method: string;
    /** The absolute URL the call will request (`baseUrl` and `query` applied), before any redirect. URLs with credentials are rejected before this, so it never carries them. */
    readonly url: string;
}

/**
 * The options of `new UltraTonClient(options)`. A closed list, validated like the per-request options: an unknown key or
 * a value of the wrong type throws a `TypeError`. `headers`, `timeoutMs`, `socketTimeoutMs`, `maxBodySize`,
 * `maxRedirects` and `permitReservedIps` are defaults: a request that sets the same option wins, key by key (headers
 * case-insensitively), and an option a request leaves `undefined` takes the client's value.
 */
export interface UltraTonClientOptions {
    /**
     * An `https:` URL (or `http://localhost`) every request path is resolved against. With it set, request URLs must be
     * relative (`'users/7'` or `'/users/7'`, both under the base path): absolute and protocol-relative URLs throw, and so
     * does any path that resolves outside the base (`'../admin'`, `'%2e%2e/admin'`). A query string or fragment is not
     * allowed in the base. Redirects are not bound to it; they follow `maxRedirects` (default 0).
     */
    readonly baseUrl?: string;

    /**
     * Headers sent with every request: a plain object, or a function that returns one, for values that change per
     * request (`headers: () => ({ traceparent: currentTraceparent() })`). The function is called once per call (each
     * page of `paginate()` is a call; a retry or a redirect hop is not), synchronously, with the method and URL of the
     * call; what it returns is validated as static headers are, and a function that throws rejects the call with that
     * error before connecting. It can only set headers. A request header with the same name (any case) replaces one
     * from either form.
     */
    readonly headers?: Record<string, string | string[] | undefined> | ((context: UltraTonHeadersContext) => Record<string, string | string[] | undefined>);

    /** Default `timeoutMs` for every request. See {@link UltraTonRequestOptions.timeoutMs}. */
    readonly timeoutMs?: number;

    /** Default `socketTimeoutMs` for every request. See {@link UltraTonRequestOptions.socketTimeoutMs}. */
    readonly socketTimeoutMs?: number;

    /** Default `decompress` for every request. See {@link UltraTonRequestOptions.decompress}. */
    readonly decompress?: boolean;

    /** Default `maxBodySize` for every request. See {@link UltraTonRequestOptions.maxBodySize}. */
    readonly maxBodySize?: number;

    /** Default `maxRequestBodySize` for every request. See {@link UltraTonRequestOptions.maxRequestBodySize}. */
    readonly maxRequestBodySize?: number;

    /** Default `maxRedirects` for every request. See {@link UltraTonRequestOptions.maxRedirects}. */
    readonly maxRedirects?: number;

    /** Default `redirectHeaders` for every request. See {@link UltraTonRequestOptions.redirectHeaders}. */
    readonly redirectHeaders?: RedirectHeaders;

    /** Default `redirectHopHeaders` for every request. See {@link UltraTonRequestOptions.redirectHopHeaders}. */
    readonly redirectHopHeaders?: boolean;

    /**
     * Default `permitReservedIps` for every request. See {@link UltraTonRequestOptions.permitReservedIps}. A list is
     * copied when the client is built, so changing your array afterwards does not change the client's policy.
     */
    readonly permitReservedIps?: ReservedIpPolicy;

    /**
     * Default `retry` for every request. See {@link UltraTonRequestOptions.retry}. A request's own `retry` merges over
     * it field by field; the lists are copied when the client is built.
     */
    readonly retry?: number | UltraTonRetryOptions;

    /** Default `timings` for every request. See {@link UltraTonRequestOptions.timings}. */
    readonly timings?: boolean;

    /** Use HTTP/2 (TLS with ALPN `h2`, or h2c over plain http to a loopback name). Default false: HTTP/1.1. */
    readonly http2?: boolean;

    /**
     * Allows plain `http:` to any host, for an internal service without TLS (a staging API on the private network).
     * Without it, plain http only reaches loopback names that resolve to loopback addresses. It lifts only that scheme
     * rule: every address is still judged by `permitReservedIps`, a redirect from https to http is still refused
     * (`ERR_ULTRATON_DOWNGRADE`), and nothing sent over plain http is encrypted, credentials included. Cannot be
     * combined with `proxy` (plain http never goes through it). Default false.
     */
    readonly allowPlainHttp?: boolean;

    /**
     * Extra trust and client certificates: `ca` (PEM CAs to trust, e.g. a private CA, in place of the system list),
     * `cert` and `key` (a client certificate for mutual TLS). Nothing else is accepted: certificate verification can not
     * be turned off (`rejectUnauthorized`), and SNI and hostname checks are not configurable.
     */
    readonly tls?: {
        readonly ca?: TlsMaterial;
        readonly cert?: TlsMaterial;
        readonly key?: TlsMaterial;
    };

    /** The `user-agent` header sent by default. Default `ultraton/<version>`. Cannot be combined with a `user-agent` in `headers`. */
    readonly userAgent?: string;

    /**
     * An outbound proxy for `https:` targets, as a URL (`'http://egress.corp:3128'`, `'socks5://bastion:1080'`) or
     * {@link UltraTonProxyOptions}. Each request is tunnelled (HTTP CONNECT or SOCKS5) to the IP UltraTon resolved and
     * validated, so the proxy cannot resolve the name to anything else (unless you opt into `resolve: 'proxy'` or a
     * `socks5h:` URL); TLS then runs to the target through the tunnel and checks its certificate against the target.
     * Plain `http:` targets (loopback only) never use it. Never read from `HTTP_PROXY`/`HTTPS_PROXY`.
     */
    readonly proxy?: string | UltraTonProxyOptions;

    /**
     * At most this many calls in flight at once per origin (scheme, host and port of the URL called, before any
     * redirect); the rest wait in a queue, in order. An integer from 1; unset, no limit. The wait counts against
     * `timeoutMs`: a call still queued when it runs out rejects with `ERR_ULTRATON_TIMEOUT` without connecting (with
     * `timeoutMs: 0` it waits as long as it takes). An abort takes a call out of the queue, and `close()` rejects every
     * queued call. A `stream()` (and so `fetch()`) holds its slot until its body has arrived, fails or is cancelled. Retries
     * and redirects run on the slot of their call. A variant made with `extend()` has a counter of its own.
     */
    readonly maxConcurrency?: number;
}

/** The `proxy` client option in full. */
export interface UltraTonProxyOptions {
    /**
     * The proxy, origin only (no credentials, path, query or fragment): `http:` or `https:` (TLS to the proxy itself)
     * for an HTTP CONNECT proxy, `socks5:` for a SOCKS5 proxy (default port 1080), or `socks5h:` for a SOCKS5 proxy
     * that resolves names itself (the same as `resolve: 'proxy'`).
     */
    readonly url: string;
    /**
     * Credentials as `user:password`, never sent to a target: Basic `proxy-authorization` on the CONNECT, or SOCKS5
     * username/password (RFC 1929, each part 1 to 255 bytes).
     */
    readonly auth?: string;
    /**
     * PEM CAs that an `https:` proxy's certificate is checked against, in place of the system list. Never trusted for
     * targets. Not accepted with a SOCKS5 proxy, which has no TLS of its own.
     */
    readonly ca?: TlsMaterial;
    /**
     * Who resolves the target's name. `'local'` (default): UltraTon resolves and validates it and sends the IP in the
     * CONNECT (or as a SOCKS5 IPv4/IPv6 address). `'proxy'`: the name is sent and the proxy resolves it, for proxies that filter by name (Squid ACLs,
     * Smokescreen); DNS pinning is then up to the proxy, and only IP literals are still judged by UltraTon.
     */
    readonly resolve?: 'local' | 'proxy';
    /**
     * Signs in to an HTTP CONNECT proxy that asks for `NTLM` or `Negotiate` (Kerberos), with tokens your function
     * makes: UltraTon runs the exchange with the proxy, on the CONNECT only, and never signs in unless this is set.
     * Not accepted with a SOCKS5 proxy or together with `auth`. A sign-in the proxy refuses rejects with
     * `ERR_ULTRATON_PROXY_AUTH`. See {@link UltraTonProxyNegotiate}.
     */
    readonly negotiate?: UltraTonProxyNegotiate;
}

/**
 * The `proxy.negotiate` function. Called once per new connection to the proxy, after the proxy answered `407`, with
 * the schemes it offered among the two UltraTon lets you answer. Return the sign-in for one of them, or `undefined`
 * to give up. It never gets the target, the proxy's address or a header.
 */
export type UltraTonProxyNegotiate = (offer: {
    /** The schemes the proxy offered, among `'NTLM'` and `'Negotiate'`, in the proxy's order. */
    readonly schemes: readonly ('NTLM' | 'Negotiate')[];
}) => UltraTonProxySignIn | undefined | Promise<UltraTonProxySignIn | undefined>;

/** One sign-in to the proxy, for one connection: the scheme chosen and the tokens of its exchange. */
export interface UltraTonProxySignIn {
    /** One of the schemes offered. */
    readonly scheme: 'NTLM' | 'Negotiate';
    /**
     * The next token to send, in base64 (at most 65 536 characters). `challenge` is the proxy's token in base64, and
     * `undefined` for the first step. Called at most 3 times per connection.
     */
    step(challenge: string | undefined): string | Promise<string>;
}
