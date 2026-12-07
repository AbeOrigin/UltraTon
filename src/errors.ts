import type { UltraTonResponse, UltraTonStreamResponse } from './types/request-response.ts';

/** Every code UltraTon raises its own errors with. Internal: `UltraTonErrorCode` is built from it, and a test keeps it equal to what `src` raises. */
export const ERROR_CODES = [
    'ERR_ULTRATON_AGENT_KEEP_ALIVE',
    'ERR_ULTRATON_AGENT_PROXY',
    'ERR_ULTRATON_CONTENT_ENCODING',
    'ERR_ULTRATON_DOWNGRADE',
    'ERR_ULTRATON_EVENT_STREAM',
    'ERR_ULTRATON_EVENT_TOO_LARGE',
    'ERR_ULTRATON_HTTP_STATUS',
    'ERR_ULTRATON_MAX_PAGES',
    'ERR_ULTRATON_NON_CANONICAL_IP',
    'ERR_ULTRATON_OPTION_RANGE',
    'ERR_ULTRATON_PAGE_OUT_OF_SCOPE',
    'ERR_ULTRATON_PLAIN_HTTP',
    'ERR_ULTRATON_PROXY',
    'ERR_ULTRATON_PROXY_AUTH',
    'ERR_ULTRATON_REQUEST_BODY_LENGTH',
    'ERR_ULTRATON_REQUEST_BODY_TOO_LARGE',
    'ERR_ULTRATON_RESERVED_IP',
    'ERR_ULTRATON_SOCKET_TIMEOUT',
    'ERR_ULTRATON_TIMEOUT',
    'ERR_ULTRATON_WS_CLOSED',
    'ERR_ULTRATON_WS_HANDSHAKE',
    'ERR_ULTRATON_WS_MESSAGE_TOO_LARGE',
    'ERR_ULTRATON_WS_PROTOCOL',
    'ERR_ULTRATON_WS_SEND_BUFFER',
] as const;

/** A code UltraTon raises its own errors with. `error.code` may also hold a Node, zlib or resolver code (`ECONNRESET`, `ENOTFOUND`). */
export type UltraTonErrorCode = (typeof ERROR_CODES)[number];

/**
 * Base class of every error UltraTon raises (invalid input is a `TypeError`, an abort is your `signal.reason`).
 * Messages never contain the target's IP or hostname; the original Node error (which may contain them) is in `cause`.
 */
export class SecureHttpError extends Error {
    /**
     * A stable code. Policy rejections: `ERR_ULTRATON_RESERVED_IP`, `ERR_ULTRATON_PLAIN_HTTP`, `ERR_ULTRATON_DOWNGRADE`,
     * and from `createSecureAgents()`, `ERR_ULTRATON_NON_CANONICAL_IP` (a host such as `127.1`) and, on a Node.js release
     * without the keep-alive fix, `ERR_ULTRATON_AGENT_KEEP_ALIVE` (`keepAlive`, `maxSockets` or `maxTotalSockets` set on an agent).
     * On `UltraTonNetworkError`, the underlying Node or resolver code (`ECONNREFUSED`, `ENOTFOUND`, ...). On
     * `UltraTonNetworkTimeoutError`, `ERR_ULTRATON_TIMEOUT` when `timeoutMs` ran out and `ERR_ULTRATON_SOCKET_TIMEOUT`
     * when the connection sat idle for `socketTimeoutMs`. A request body: `ERR_ULTRATON_REQUEST_BODY_TOO_LARGE` (on
     * `UltraTonMemoryError`) and `ERR_ULTRATON_REQUEST_BODY_LENGTH` (a stream that did not match its `content-length`).
     */
    readonly code?: UltraTonErrorCode | (string & {});

    constructor(message: string, options?: { cause?: unknown; code?: UltraTonErrorCode | (string & {}) }) {
        super(message, options && 'cause' in options ? { cause: options.cause } : undefined);
        this.name = new.target.name;
        if (options?.code !== undefined) this.code = options.code;
    }
}

/** DNS, connect, TLS or mid-body failure, or a response truncated against its `content-length`. `code` says which. */
export class UltraTonNetworkError extends SecureHttpError {
    /**
     * Only when a proxy refused the tunnel with `407`: the sign-in schemes it asked for, from its `proxy-authenticate`
     * headers (`'Basic'`, `'Digest'`, `'NTLM'` and `'Negotiate'` in that spelling, any other name in lowercase; at
     * most 8). Empty when it named none. Nothing else of those headers is kept.
     */
    declare readonly proxyAuthSchemes?: readonly string[];
}
/**
 * A timeout is a network failure too: `instanceof UltraTonNetworkError` catches it along with resets and refusals.
 * `code` says which: `ERR_ULTRATON_TIMEOUT` (the `timeoutMs` budget is spent) or `ERR_ULTRATON_SOCKET_TIMEOUT` (no
 * bytes for `socketTimeoutMs`: the server or the network stalled).
 */
export class UltraTonNetworkTimeoutError extends UltraTonNetworkError {}

/** `timeoutMs` ran out. Never retried: the budget it measures covers every attempt. */
export const absoluteTimeout = (timeoutMs: number) =>
    new UltraTonNetworkTimeoutError(`UltraTon: Absolute execution time of ${timeoutMs}ms exceeded.`, { code: 'ERR_ULTRATON_TIMEOUT' });
/**
 * What is left of the `timeoutMs` budget shared by every hop and step of a request, or `timeoutMs` itself when it is
 * not positive (0 means no timeout). Throws once the budget is spent: a non-positive value would silently disable the
 * timer it is passed to.
 */
export function remainingBudget(timeoutMs: number, startedAt: number): number {
    if (timeoutMs <= 0) return timeoutMs;
    const remaining = timeoutMs - (Date.now() - startedAt);
    if (remaining <= 0) throw absoluteTimeout(timeoutMs);
    return remaining;
}
/**
 * A number option that is not an integer within its range (`timeoutMs: 3e9`, `maxRedirects: 21`, `retry.limit: 1.5`).
 * A `TypeError`, like every invalid option, thrown before connecting; for a caller to say it in its own words it
 * carries `code` `ERR_ULTRATON_OPTION_RANGE`, the option's name as `option` (`'timeoutMs'`, `'retry.limit'`) and the
 * accepted bounds as `min` and `max`.
 */
export const optionRange = (option: string, received: string, min: number, max: number): TypeError =>
    Object.assign(new TypeError(`UltraTon: Expected '${option}' to be an integer from ${min} to ${max}, received ${received}.`), { code: 'ERR_ULTRATON_OPTION_RANGE', option, min, max });
/** The request (or a step of it) ran into `close()`. */
export const clientClosed = () => new SecureHttpError('UltraTon: Client is closed.');
/**
 * HTTP/2: the server never processed the request, so sending it again is safe (RFC 9113 8.7). Either it reset the
 * stream with REFUSED_STREAM before answering, or a GOAWAY left the stream above its last processed one.
 */
export const refusedStream = (cause?: unknown) =>
    new UltraTonNetworkError('UltraTon: The server did not process the request (REFUSED_STREAM).', { code: 'NGHTTP2_REFUSED_STREAM', cause });
/** No bytes arrived for `socketTimeoutMs`. */
export const idleTimeout = (socketTimeoutMs: number) =>
    new UltraTonNetworkTimeoutError(`UltraTon: Socket completely idle for ${socketTimeoutMs}ms.`, { code: 'ERR_ULTRATON_SOCKET_TIMEOUT' });
/**
 * The response body exceeded `maxBodySize`, and the response was aborted. Or, with `code`
 * `ERR_ULTRATON_REQUEST_BODY_TOO_LARGE`, the request body exceeded `maxRequestBodySize`.
 */
export class UltraTonMemoryError extends SecureHttpError {}
/** `events()`: no complete line (an event or a keep-alive comment) for `idleMs`, however many bytes came. */
export const eventStreamIdle = (idleMs: number) =>
    new UltraTonNetworkTimeoutError(`UltraTon: No complete event-stream line for ${idleMs}ms.`, { code: 'ERR_ULTRATON_SOCKET_TIMEOUT' });
/** `events()`: one line, or the `data` lines of one event, went past `maxEventSize` before the line or the event ended. */
export const eventTooLarge = (maxEventSize: number) =>
    new UltraTonMemoryError(`UltraTon: An event exceeded the maximum allowed size of ${maxEventSize} bytes. Raise maxEventSize.`, { code: 'ERR_ULTRATON_EVENT_TOO_LARGE' });
/** `events()`: the response is not an event stream (200 with `content-type: text/event-stream`). Says nothing of what it was. */
export const notEventStream = () =>
    new SecureHttpError('UltraTon: The response is not an event stream (a 200 with content-type text/event-stream).', { code: 'ERR_ULTRATON_EVENT_STREAM' });
/** `websocket()`: the server's answer to the upgrade is not a valid WebSocket handshake. Says nothing of what it was. */
export const wsHandshake = (reason: string) =>
    new SecureHttpError(`UltraTon: Invalid WebSocket handshake: ${reason}.`, { code: 'ERR_ULTRATON_WS_HANDSHAKE' });
/** `websocket()`: the server broke RFC 6455 (a frame or a message it may not send). The connection is failed. */
export const wsProtocol = (reason: string) =>
    new SecureHttpError(`UltraTon: WebSocket protocol error: ${reason}.`, { code: 'ERR_ULTRATON_WS_PROTOCOL' });
/** `websocket()`: a received message, or one frame of it, went past `maxMessageSize` (checked before it is buffered). */
export const wsMessageTooLarge = (maxMessageSize: number) =>
    new UltraTonMemoryError(`UltraTon: A WebSocket message exceeded the maximum allowed size of ${maxMessageSize} bytes. Raise maxMessageSize.`, { code: 'ERR_ULTRATON_WS_MESSAGE_TOO_LARGE' });
/** `websocket()`: `send()` while more than the send buffer's limit is still waiting for the server to read it. */
export const wsSendBuffer = (limit: number) =>
    new UltraTonMemoryError(`UltraTon: More than ${limit} bytes are waiting to be sent on this WebSocket. Await send().`, { code: 'ERR_ULTRATON_WS_SEND_BUFFER' });
/** `websocket()`: `send()` on a connection that is closing or closed. */
export const wsClosed = () =>
    new SecureHttpError('UltraTon: The WebSocket is closed.', { code: 'ERR_ULTRATON_WS_CLOSED' });
/** The response body went past `maxBodySize` and the response was aborted. One message for `get()` and `stream()`: the body-parity test holds them to it. */
export const bodyTooLarge = (maxBodySize: number) =>
    new UltraTonMemoryError(`UltraTon: Body size exceeded the maximum allowed size of ${maxBodySize} bytes. Raise maxBodySize.`);
/** The response headers (a redirect's too) went past the 16 KiB header list cap on HTTP/2; HTTP/1.1 fails at the parser. */
export const headersTooLarge = (limit: number) =>
    new UltraTonMemoryError(`UltraTon: Response headers exceeded the maximum allowed size of ${limit} bytes.`);
/** The request body went past `maxRequestBodySize`: before connecting for a buffered one, mid-upload for a stream. */
export const requestBodyTooLarge = (limit: number) =>
    new UltraTonMemoryError(`UltraTon: Request body exceeded the maximum allowed size of ${limit} bytes. Raise maxRequestBodySize, or send less.`, { code: 'ERR_ULTRATON_REQUEST_BODY_TOO_LARGE' });
/** A streamed body yielded more or fewer bytes than the `content-length` it was sent with; the request was aborted. */
export const requestBodyLength = (length: number) =>
    new SecureHttpError(`UltraTon: Request body did not match its content-length of ${length} bytes.`, { code: 'ERR_ULTRATON_REQUEST_BODY_LENGTH' });
/** `json()` was called on a body that is not valid JSON; the `SyntaxError` is in `cause`. */
export class UltraTonParseError extends SecureHttpError {}
/** The server redirected more times than `maxRedirects` allows. */
export class UltraTonRedirectError extends SecureHttpError {}
/**
 * A response whose status the caller asked to be 2xx with `assertOk()`. `code` is `ERR_ULTRATON_HTTP_STATUS`; the
 * message carries the status only, never the body.
 */
export class UltraTonHttpError extends SecureHttpError {
    /** The status that was not 2xx. */
    readonly statusCode: number;
    /** The response, non-enumerable: logging the error never dumps its body. A streamed one is already cancelled. */
    declare readonly response: UltraTonResponse | UltraTonStreamResponse;

    constructor(statusCode: number, response: UltraTonResponse | UltraTonStreamResponse) {
        super(`UltraTon: HTTP ${statusCode}.`, { code: 'ERR_ULTRATON_HTTP_STATUS' });
        this.statusCode = statusCode;
        Object.defineProperty(this, 'response', { value: response, enumerable: false });
    }
}

/** The `name` of every error class above: what isUltraTonError recognizes an error by. */
const ERROR_NAMES = new Set(['SecureHttpError', 'UltraTonNetworkError', 'UltraTonNetworkTimeoutError', 'UltraTonMemoryError', 'UltraTonParseError', 'UltraTonRedirectError', 'UltraTonHttpError']);

/** What ultraTonCode answers for anything that is not one of our errors (a code can be any value, even undefined). */
const NOT_OURS = Symbol('not an UltraTon error');

/** The `code` of an error with the name of one of ours; NOT_OURS for anything else, or when a property cannot be read. */
function ultraTonCode(err: unknown): unknown {
    if (typeof err !== 'object' || err === null) return NOT_OURS;
    try {
        const { name, code } = err as { name?: unknown; code?: unknown };
        return typeof name === 'string' && ERROR_NAMES.has(name) ? code : NOT_OURS;
    } catch {
        return NOT_OURS;
    }
}

/**
 * Whether `err` is an error UltraTon raised, optionally one with the given `code`. Judged by shape (`name` and `code`),
 * not by class, so it also recognizes errors from another copy of the package in `node_modules`. Never throws: anything
 * that is not an object, has another `name`, or whose properties cannot be read is not one. `ERR_ULTRATON_OPTION_RANGE`
 * is not accepted as `code`: it is raised on a `TypeError` (see optionRange), never on a `SecureHttpError`, so test
 * `err.code` for it.
 */
export function isUltraTonError(err: unknown, code?: Exclude<UltraTonErrorCode, 'ERR_ULTRATON_OPTION_RANGE'>): err is SecureHttpError {
    const actual = ultraTonCode(err);
    return actual !== NOT_OURS && (code === undefined || actual === code);
}

// Codes Node and OpenSSL use when a TLS handshake or certificate check fails.
const TLS_CODE_PREFIXES = ['ERR_TLS_', 'ERR_SSL_', 'CERT_', 'UNABLE_TO_'];
const TLS_CODES = new Set(['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN']);

// OpenSSL formats its failures as "<hex>:error:<hex>:SSL routines:<function>:<reason>:<file>:<line>".
const OPENSSL_MESSAGE = /error:[0-9A-Fa-f]{8}:|SSL routines/;

function isTlsError(err: { code?: unknown; library?: unknown; message?: unknown }): boolean {
    const { code } = err;
    if (typeof code === 'string' && (TLS_CODES.has(code) || TLS_CODE_PREFIXES.some(p => code.startsWith(p)))) return true;
    // Older OpenSSL bindings expose the library as a property. A `reason` property is deliberately not checked: llhttp (HTTP parse) errors carry one too.
    if (typeof err.library === 'string') return true;
    // Newer ones report a handshake failure (e.g. a plain server answering a ClientHello) as a bare EPROTO whose
    // only TLS marker is the OpenSSL text in the message. The message is only inspected here, never copied out.
    return typeof err.message === 'string' && OPENSSL_MESSAGE.test(err.message);
}

/** Already ours, or a caller's abort: what toNetworkError leaves as it is. */
const passesThrough = (err: unknown): boolean => err instanceof SecureHttpError || (err instanceof Error && err.name === 'AbortError');

/** The error's own non-empty string `code`, or `'UNKNOWN'`. */
const codeOf = (raw: { code?: unknown }): string => (typeof raw.code === 'string' && raw.code !== '' ? raw.code : 'UNKNOWN');

/**
 * Maps a raw socket, connect or TLS error to an UltraTonNetworkError whose message carries only the error code:
 * Node's own messages embed the resolved IP and port (`connect ECONNREFUSED 10.0.0.5:8080`), which would leak internal
 * topology. The original error stays reachable through `cause`.
 * Errors that are already SecureHttpError and caller aborts (AbortError) pass through unchanged.
 */
export function toNetworkError(err: unknown): unknown {
    if (passesThrough(err)) return err;

    const raw = (typeof err === 'object' && err !== null ? err : {}) as { code?: unknown; library?: unknown; message?: unknown };
    const code = codeOf(raw);
    const kind = isTlsError(raw) ? 'TLS handshake failed' : 'Connection failed';
    return new UltraTonNetworkError(`UltraTon: ${kind} (${code}).`, { cause: err, code });
}
