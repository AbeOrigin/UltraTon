import { ACCEPT_ENCODING } from './body-reader.ts';
import { isIP } from "node:net";
import type { InternalRequestOptions, RedirectHeaders, ResolvedRequestOptions, SecureUltraTonRequestOptions, ReservedIpPolicy, TlsMaterial, TlsOptions, UltraTonClientOptions, UltraTonHeadersContext, UltraTonProxyNegotiate, UltraTonRetryInfo } from "../types/request-options.types.ts";
import { DEFAULT_TIMEOUT_MS, INT32_MAX, MAX_REDIRECTS_CEILING, WS_MAX_MESSAGE_SIZE } from "../constants.ts";
import { parseSafeUrl } from "./url-parser.ts";
import { optionRange } from "../errors.ts";
import type { ProxyConfig } from "../proxy/tunnel.ts";
import { discardBody, isStreamBody, StreamedBody } from './request-body.ts';

/**
 * @throws {TypeError} Synchronously throws if the value is defined but breaches the expected type.
 * @returns {boolean} `true` if the value exists and is valid. `false` if `undefined`.
 */
function validateType(propName: string, value: unknown, expectedType: 'string' | 'number' | 'object' | 'boolean'): boolean {
    if (value === undefined) return false;

    const isValid = expectedType === 'object' ? typeof value === 'object' && value !== null && !Array.isArray(value)
        : expectedType === 'number' ? typeof value === 'number' && !Number.isNaN(value)
        : typeof value === expectedType;

    if (!isValid) {
        throw new TypeError(`UltraTon: Expected '${propName}' to be a ${expectedType}, received ${typeof value}`);
    }

    return true;
}

/**
 * An integer from `min` (0 by default) up to `max` (INT32_MAX by default, the most a timer accepts), or `fallback`
 * when `undefined`.
 * @throws {TypeError} For a wrong type, and for a too small, fractional or too large number, naming the allowed range
 *   (with code `ERR_ULTRATON_OPTION_RANGE`, see optionRange): an out-of-range value is a mistake to report, never
 *   something to replace silently with the default or the bound.
 */
function intOption(propName: string, value: unknown, fallback: number, max = INT32_MAX, min = 0): number {
    if (!validateType(propName, value, 'number')) return fallback;
    const n = value as number;
    if (!Number.isInteger(n) || n < min || n > max) throw optionRange(propName, String(n), min, max);
    return n;
}

/** An IP, a CIDR (`ip/prefix`, prefix 0-32 for v4 and 0-128 for v6) or a hostname with no leading or trailing dot. */
function isReservedIpEntry(entry: unknown): entry is string {
    if (typeof entry !== 'string') return false;
    if (isIP(entry) !== 0) return true;

    const slash = entry.indexOf('/');
    if (slash !== -1) {
        const family = isIP(entry.slice(0, slash));
        const prefix = entry.slice(slash + 1);
        return family !== 0 && /^\d{1,3}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128);
    }

    return /^[a-z0-9.-]+$/i.test(entry) && !entry.startsWith('.') && !entry.endsWith('.');
}

// Lists this module validated, copied and froze. The client's allowlist comes back with every request it merges into;
// a frozen list cannot change, so it is returned as is instead of being validated and copied again.
const validatedPolicies = new WeakSet<readonly string[]>();

/**
 * `permitReservedIps` is a boolean or an allowlist of IPs, CIDRs and hostnames. The list is copied and frozen after
 * validation, so the caller cannot widen the policy by mutating their array afterwards.
 * @throws {TypeError} For any other type, or for a list entry that is none of an IP, a CIDR or a hostname.
 */
function reservedIpPolicy(value: unknown): ReservedIpPolicy {
    if (!Array.isArray(value)) {
        return validateType('permitReservedIps', value, 'boolean') && value === true;
    }
    if (validatedPolicies.has(value)) return value;

    for (const entry of value) {
        if (!isReservedIpEntry(entry)) {
            throw new TypeError(`UltraTon: Invalid permitReservedIps entry '${String(entry)}': expected an IP, CIDR or hostname.`);
        }
    }
    const policy = Object.freeze([...value] as string[]);
    validatedPolicies.add(policy);
    return policy;
}

/**
 * Only a plain object is read as headers: a `Headers` or `Map` keeps its entries out of reach of `Object.keys`, so it
 * would otherwise be sent as no headers at all (an `authorization` silently dropped).
 * @throws {TypeError} For any object whose prototype is neither `Object.prototype` nor `null`.
 */
function assertPlainHeaders(headers: unknown): void {
    if (isPlainObject(headers)) return;
    const ctor: unknown = (Object.getPrototypeOf(headers) as { constructor?: unknown } | null)?.constructor;
    const name = typeof ctor === 'function' && ctor.name ? ctor.name : 'non-plain';
    throw new TypeError(`UltraTon: Expected 'headers' to be a plain object, received a ${name} instance; pass a plain object, e.g. Object.fromEntries(headers).`);
}

/**
 * Parses and strictly sanitizes headers.
 * 
 * @param rawHeaders - User input headers.
 * @throws {TypeError} Synchronously throws if CRLF injection or an HTTP/2 pseudo-header key is detected.
 */
function sanitizeHeaders(rawHeaders: Record<string, unknown>): Record<string, string | string[]> {
    const sanitized: Record<string, string | string[]> = {};
    const crlfRegex = /[\r\n\0]/;

    for (const key in rawHeaders) {
        if (!Object.prototype.hasOwnProperty.call(rawHeaders, key)) continue;

        // Prototype pollution prevention, on the lowercased key that is assigned below: '__PROTO__' would otherwise
        // become sanitized['__proto__'] and set the prototype of the headers object.
        const lowerKey = key.toLowerCase();
        if (lowerKey === '__proto__' || lowerKey === 'constructor' || lowerKey === 'prototype') continue;

        if (crlfRegex.test(lowerKey)) {
            throw new TypeError(`UltraTon: Header key '${key}' contains invalid CRLF characters.`);
        }
        // HTTP/2 pseudo-headers (:authority, :path, ...) belong to the client; a caller must not be able to set them.
        if (lowerKey.startsWith(':')) {
            throw new TypeError(`UltraTon: Header key '${key}' is an HTTP/2 pseudo-header and cannot be set.`);
        }

        const value = rawHeaders[key];
        let normalizedValue = value;

        if ((typeof value === 'number' && !Number.isNaN(value)) || typeof value === 'boolean') {
            normalizedValue = String(value);
        }

        if (typeof normalizedValue === 'string') {
            if (crlfRegex.test(normalizedValue)) {
                throw new TypeError(`UltraTon: Header value for '${key}' contains invalid CRLF characters.`);
            }
            sanitized[lowerKey] = normalizedValue;
        } else if (Array.isArray(normalizedValue)) {
            const sanitizedVal: string[] = [];
            for (let item of normalizedValue) {
                if ((typeof item === 'number' && !Number.isNaN(item)) || typeof item === 'boolean') {
                    item = String(item);
                }
                if (typeof item === 'string') {
                    if (crlfRegex.test(item)) {
                        throw new TypeError(`UltraTon: Header array value for '${key}' contains invalid CRLF characters.`);
                    }
                    sanitizedVal.push(item);
                }
            }
            sanitized[lowerKey] = sanitizedVal;
        }
    }

    return sanitized;
}

/** A client's `headers` function, as given: what it returns is only trusted once evaluateHeaders has checked it. */
type HeadersFunction = (context: UltraTonHeadersContext) => unknown;

/**
 * Calls a client's `headers` function and puts what it returns through the checks static headers go through
 * (assertPlainHeaders, then sanitizeHeaders), so a computed value can no more inject a header than a static one.
 * @throws {TypeError} If the result is not an object (a Promise included: the function must be synchronous), and as
 *   static headers throw: not a plain object, CRLF, an HTTP/2 pseudo-header. What the function throws propagates as is.
 */
function evaluateHeaders(fn: HeadersFunction, context: UltraTonHeadersContext): Record<string, string | string[]> {
    const result = fn(context);
    if (typeof result !== 'object' || result === null || Array.isArray(result) || typeof (result as { then?: unknown }).then === 'function') {
        const received = result === null ? 'null' : Array.isArray(result) ? 'an array' : typeof result === 'object' ? 'a Promise; it must be synchronous' : typeof result;
        throw new TypeError(`UltraTon: Expected the 'headers' function to return a plain object, received ${received}.`);
    }
    assertPlainHeaders(result);
    return sanitizeHeaders(result as Record<string, unknown>);
}

const USER_AGENT_TWICE = "UltraTon: Set the user agent with either 'userAgent' or a 'user-agent' header, not both.";

/** The per-request options a caller may pass. `method` is not one of them: the client method being called sets it. */
const REQUEST_OPTION_KEYS = ['headers', 'query', 'timeoutMs', 'socketTimeoutMs', 'maxBodySize', 'maxRequestBodySize', 'decompress', 'maxRedirects', 'redirectHeaders', 'redirectHopHeaders', 'discardBody', 'permitReservedIps', 'signal', 'auth', 'json', 'form', 'body', 'retry', 'timings'];
/** What buildSafeRequestOptions accepts: the options above plus the `method` the client methods set internally. */
const ACCEPTED_KEYS = new Set([...REQUEST_OPTION_KEYS, 'method']);

/** The options of `new UltraTonClient(options)`. */
const CLIENT_OPTION_KEYS = ['baseUrl', 'headers', 'timeoutMs', 'socketTimeoutMs', 'maxBodySize', 'maxRequestBodySize', 'decompress', 'maxRedirects', 'redirectHeaders', 'redirectHopHeaders', 'permitReservedIps', 'retry', 'http2', 'tls', 'userAgent', 'proxy', 'maxConcurrency', 'timings', 'allowPlainHttp'];
const CLIENT_KEYS = new Set(CLIENT_OPTION_KEYS);
const TLS_OPTION_KEYS = ['ca', 'cert', 'key'] as const;

const QUERY_HINT = " Use 'query'.";
const TLS_HINT = " TLS is configured with the 'tls' option of the client constructor.";
const BASE_URL_HINT = " 'baseUrl' is an option of the client constructor, not of a request.";
const TIMEOUT_HINT = " Use 'timeoutMs' (milliseconds).";
const RETRY_OPTION_KEYS = ['limit', 'methods', 'statusCodes', 'maxDelayMs', 'onRetry'];
const RETRY_HINT = ` Use 'retry': a number of retries, or { ${RETRY_OPTION_KEYS.join(', ')} }.`;
const NO_VERIFY_OFF = " Disabling certificate verification is not supported; to trust a private CA use";
// Maps, not objects: an option named 'constructor' or '__proto__' must not find a hint through the prototype chain.
const OPTION_HINTS = new Map<string, string>([
    ['timeout', TIMEOUT_HINT],
    ['retries', RETRY_HINT],
    ['maxRetries', RETRY_HINT],
    ['baseURL', BASE_URL_HINT],
    ['prefixUrl', BASE_URL_HINT],
    ['baseUrl', BASE_URL_HINT],
    ['data', " Use 'json' for a JSON payload, 'form' for urlencoded fields or 'body' for a string, Buffer, Blob, FormData, URLSearchParams or a stream."],
    ['params', QUERY_HINT],
    ['searchParams', QUERY_HINT],
    ['agent', TLS_HINT],
    ['ca', TLS_HINT],
    ['tls', TLS_HINT],
    ['rejectUnauthorized', `${NO_VERIFY_OFF} the 'tls' option of the client constructor.`],
    ['http2', " 'http2' is an option of the client constructor, not of a request."],
    ['userAgent', " Set a 'user-agent' header, or 'userAgent' in the client constructor."],
    ['proxy', " 'proxy' is an option of the client constructor, not of a request."],
    ['allowPlainHttp', " 'allowPlainHttp' is an option of the client constructor, not of a request."],
]);
const perRequestOnly = (key: string) => ` '${key}' is a per-request option, not a client option.`;
const CLIENT_OPTION_HINTS = new Map<string, string>([
    ['timeout', TIMEOUT_HINT],
    ['retries', RETRY_HINT],
    ['maxRetries', RETRY_HINT],
    ['baseURL', " Use 'baseUrl'."],
    ['prefixUrl', " Use 'baseUrl'."],
    ['rejectUnauthorized', `${NO_VERIFY_OFF} tls: { ca }.`],
    ['ca', " Pass it as tls: { ca }."],
    ['cert', " Pass it as tls: { cert }."],
    ['key', " Pass it as tls: { key }."],
    ['agent', " Every client has its own connection pool; TLS is configured with the 'tls' option."],
    ['isolatePool', " Every client has its own connection pool."],
    ['tlsSettings', " Use 'tls' ({ ca, cert, key })."],
    ['signal', perRequestOnly('signal')],
    ['auth', perRequestOnly('auth')],
    ['json', perRequestOnly('json')],
    ['form', perRequestOnly('form')],
    ['body', perRequestOnly('body')],
    ['query', perRequestOnly('query')],
    ['discardBody', perRequestOnly('discardBody')],
]);

/** @throws {TypeError} For any own key outside the allowlist, whatever its value (`undefined` included). */
function assertKnownOptions(options: object): void {
    for (const key of Object.keys(options)) {
        if (ACCEPTED_KEYS.has(key)) continue;
        const hint = OPTION_HINTS.get(key) ?? ` Valid options: ${REQUEST_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown option '${key}'.${hint}`);
    }
}

const isBody = (body: unknown): boolean => typeof body === 'string' || body instanceof Uint8Array
    || body instanceof Blob || body instanceof FormData || body instanceof URLSearchParams || isStreamBody(body)
    // Already resolved: what the engines pass back through buildSafeRequestOptions.
    || body instanceof StreamedBody;

/** @throws {TypeError} If more than one of `json`, `form` and `body` is set, or `body` is of a type it cannot be. */
function assertBodyOptions(options: { json?: unknown; form?: unknown; body?: unknown }): void {
    if ([options.json, options.form, options.body].filter(value => value !== undefined).length > 1) {
        throw new TypeError("UltraTon: Use only one of 'json', 'form' or 'body'.");
    }
    if (options.body !== undefined && !isBody(options.body)) {
        throw new TypeError(`UltraTon: Expected 'body' to be a string, Buffer, Uint8Array, Blob, FormData, URLSearchParams or a stream (Readable, ReadableStream, async iterable), received ${describeValue(options.body)}. Use 'json' to send an object.`);
    }
}

const hasContentType = (headers: unknown): boolean => isPlainObject(headers)
    && Object.keys(headers).some(key => key.toLowerCase() === 'content-type' && headers[key] !== undefined);

/**
 * The caller's own `content-length` for a streamed body, or `undefined` (then it is sent chunked). Only the request's
 * headers count: a client default cannot know the size of a stream.
 * @throws {TypeError} If it is set but not a non-negative integer.
 */
function declaredContentLength(headers: unknown): number | undefined {
    if (!isPlainObject(headers)) return undefined;
    // null is dropped like undefined, as sanitizeHeaders does for every other header.
    const key = Object.keys(headers).find(name => name.toLowerCase() === 'content-length' && headers[name] !== undefined && headers[name] !== null);
    if (key === undefined) return undefined;
    const value = headers[key];
    const length = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : typeof value === 'number' ? value : NaN;
    if (!Number.isSafeInteger(length) || length < 0) {
        throw new TypeError(`UltraTon: Expected 'content-length' to be a non-negative integer to send a streamed body with it, received ${describeValue(value)}.`);
    }
    return length;
}

/** An object whose prototype is `Object.prototype` or `null`: not an array, a class instance, a Map or a Headers. */
function isPlainObject(value: unknown): value is Record<string, unknown> {
    if (typeof value !== 'object' || value === null) return false;
    const proto: unknown = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

/**
 * A copy of the object's own enumerable properties on a null-prototype object. Every options object is read through
 * one: a property inherited from a polluted `Object.prototype` (`baseUrl`, `tls`, `permitReservedIps`, `auth`, ...)
 * must never be taken for an option.
 * @throws {TypeError} If the object is not plain (its prototype is neither `Object.prototype` nor `null`): a class
 *   instance or `Object.create(proto)` keeps options in getters or on its prototype, which would otherwise be dropped
 *   silently (a `get http2() { return true }` giving an HTTP/1 client).
 */
function ownOptions<T extends object>(options: T): T {
    if (!isPlainObject(options)) {
        throw new TypeError('UltraTon: Options must be a plain object.');
    }
    const own = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(options)) own[key] = (options as Record<string, unknown>)[key];
    return own as T;
}

/** An RFC 9110 method token in uppercase: GET, PROPFIND, M-SEARCH. */
const METHOD_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Z]+$/;
const isMethod = (value: unknown): value is string => typeof value === 'string' && METHOD_TOKEN.test(value) && value !== 'CONNECT';

/**
 * An HTTP method as a request sends it: any token in uppercase, the seven of the client methods or one of your own
 * (`PROPFIND`, `PURGE`, `REPORT`). Uppercase only: Node sends every method in uppercase, so a lowercase one would go
 * on the wire as a method other than the one the checks here (HEAD has no body, GET none either) saw.
 * @throws {TypeError} For anything else, and for CONNECT, which opens a tunnel rather than sending a request.
 */
export function methodOption(value: unknown, name = 'method'): string {
    if (value === 'CONNECT') throw new TypeError("UltraTon: CONNECT is not supported: it opens a tunnel, not a request. Tunnels go through the 'proxy' option.");
    if (!isMethod(value)) {
        const received = typeof value === 'string' ? `'${value}'` : describeValue(value);
        throw new TypeError(`UltraTon: Expected '${name}' to be an HTTP method in uppercase (GET, PROPFIND, PURGE, ...), received ${received}.`);
    }
    return value;
}

/**
 * Builds the options of one request from what a client method (`get`, `post`, ...) received: the caller's options object
 * plus the method, validated by methodOption. A caller-supplied `method` throws instead of being silently overridden, and
 * so does an `options` that is not an object (typically the old `post(url, body)` call shape).
 */
export function withMethod(method: string, options: unknown): InternalRequestOptions {
    methodOption(method);
    if (options === undefined) return ownOptions({ method });
    if (typeof options !== 'object' || options === null || Array.isArray(options)) {
        throw new TypeError("UltraTon: 'options' must be an object. Send a request body with { json }, { form } or { body }.");
    }
    if (Object.hasOwn(options, 'method')) {
        throw new TypeError("UltraTon: Unknown option 'method'. The HTTP method is set by the client method you call (get, post, put, patch, delete, head, options, or request(method, url)).");
    }
    // Copied from the caller's object itself, so a non-plain one is refused before a spread could flatten it.
    return Object.assign(ownOptions(options), { method });
}

const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded;charset=UTF-8';

/**
 * A request whose body is resolved to bytes. `contentType` is the one a form, URLSearchParams, FormData or typed Blob
 * implies, set by withBodyContentType; it is left out when the request sets its own (a `json` body has its own rule).
 */
export interface ResolvedBody {
    readonly options: ResolvedRequestOptions;
    readonly contentType?: string;
}

/** The options with `body` set to the resolved bytes and `json`/`form` dropped, on a null-prototype object. */
function withResolvedBody(options: InternalRequestOptions, body: Buffer | StreamedBody): ResolvedRequestOptions {
    const resolved: Record<string, unknown> = Object.assign(Object.create(null) as Record<string, unknown>, options, { body });
    delete resolved.json;
    delete resolved.form;
    return resolved as ResolvedRequestOptions;
}

/**
 * Validates the caller's body options and resolves them into the bytes that go on the wire: `json` is serialized,
 * `form` urlencoded, a string/Uint8Array `body` becomes a Buffer and a Blob, FormData or URLSearchParams is encoded by
 * the platform's Response (a FormData's multipart boundary included), all of it buffered. Run it on withMethod's
 * result (the caller's own options, copied onto a null-prototype object), before any internal enrichment; the
 * content-type is added after the client defaults are merged (see withJsonContentType and withBodyContentType).
 * The options it returns are null-prototype as well. Synchronous except for a body the platform has to read (Blob,
 * FormData, URLSearchParams): a request without a body costs no promise.
 * @throws {TypeError} On an unknown option, more than one of `json`/`form`/`body`, a body on GET or HEAD, a `body` or
 *   `form` of the wrong type, a `json` that cannot be serialized, or a FormData sent with a content-type of its own.
 */
export function resolveRequestBody(options: InternalRequestOptions): ResolvedBody | Promise<ResolvedBody> {
    assertKnownOptions(options);
    assertBodyOptions(options);
    const { json, form, body } = options;
    // withMethod's copy, as it is: json, form and body are undefined, the rest is what the caller set.
    if (json === undefined && form === undefined && body === undefined) return { options: options as ResolvedRequestOptions };
    if (options.method === 'GET' || options.method === 'HEAD') {
        throw new TypeError('UltraTon: GET and HEAD requests cannot have a body.');
    }

    if (form !== undefined) {
        const encoded = Buffer.from(searchParams('form', 'form field', form).toString());
        return { options: withResolvedBody(options, encoded), contentType: hasContentType(options.headers) ? undefined : FORM_CONTENT_TYPE };
    }
    if (typeof body === 'string' || body instanceof Uint8Array) {
        return { options: withResolvedBody(options, Buffer.isBuffer(body) ? body : Buffer.from(body)) };
    }
    if (isStreamBody(body)) {
        return { options: withResolvedBody(options, new StreamedBody(body, declaredContentLength(options.headers))) };
    }
    if (body !== undefined) {
        if (body instanceof FormData && hasContentType(options.headers)) {
            throw new TypeError("UltraTon: A FormData body sets its own content-type (with the multipart boundary); remove the 'content-type' header.");
        }
        // A Blob may be a whole file: an already aborted request must not read it into memory first.
        if (options.signal instanceof AbortSignal) options.signal.throwIfAborted();
        // ponytail: a subclass that overrides iteration or toString shapes its own bytes; it is the caller's body anyway.
        const encoded = new Response(body);
        const contentType = hasContentType(options.headers) ? undefined : encoded.headers.get('content-type') ?? undefined;
        return encoded.arrayBuffer().then(bytes => ({ options: withResolvedBody(options, Buffer.from(bytes)), contentType }));
    }

    let serialized: string | undefined;
    try {
        serialized = JSON.stringify(json);
    } catch (err: unknown) {
        throw new TypeError(`UltraTon: 'json' could not be serialized: ${err instanceof Error ? err.message : 'unknown error'}.`, { cause: err });
    }
    if (serialized === undefined) {
        throw new TypeError("UltraTon: 'json' could not be serialized: functions and symbols have no JSON representation.");
    }

    return { options: withResolvedBody(options, Buffer.from(serialized)) };
}

/**
 * Takes `method` and `maxBodySize` out of the options of `client.stream()`, validated. The rest goes through the usual
 * request firewall; `maxBodySize` stays out of it because a stream may go past the 2 GiB a buffered body is held to.
 * @throws {TypeError} If the method is not an uppercase method token (see methodOption) or maxBodySize is not a safe
 *   integer >= 0. A stream body is released first.
 */
export function splitStreamOptions(options: unknown): { method: string; maxBodySize?: number; rest: unknown } {
    // Not an object: left for withMethod to reject with its usual message.
    if (typeof options !== 'object' || options === null || Array.isArray(options)) return { method: 'GET', rest: options };
    const own = ownOptions(options as Record<string, unknown>);
    const { method = 'GET', maxBodySize, ...rest } = own;
    try {
        if (rest.discardBody !== undefined) {
            throw new TypeError("UltraTon: 'discardBody' is not an option of stream(): its body is yours to read, or to cancel().");
        }
        methodOption(method);
        if (maxBodySize !== undefined) intOption('maxBodySize', maxBodySize, 0, Number.MAX_SAFE_INTEGER);
    } catch (err) {
        discardBody(rest.body);
        throw err;
    }
    return { method: method as string, maxBodySize: maxBodySize as number | undefined, rest };
}

/** The most bytes of one event's line or data that `client.events()` buffers unless `maxEventSize` says otherwise. */
const DEFAULT_MAX_EVENT_SIZE = 64 * 1024;

/**
 * `maxEventSize` as `events()` and `res.events()` take it: the default when `undefined`.
 * @throws {TypeError} If it is not an integer from 1.
 */
export function maxEventSizeOption(value: unknown): number {
    return intOption('maxEventSize', value, DEFAULT_MAX_EVENT_SIZE, INT32_MAX, 1);
}

/**
 * Takes `maxEventSize` out of the options of `client.events()`, validated, and adds `accept: text/event-stream` and
 * `cache-control: no-cache` unless the call sets them (a client default `accept` is replaced: an event stream is what
 * this call asks for). The rest goes to `stream()`, which checks it.
 * @throws {TypeError} If `maxEventSize` is not an integer from 1. A stream body is released first.
 */
export function splitEventsOptions(options: unknown): { maxEventSize: number; rest: unknown } {
    if (options === undefined) options = {};
    // Not an object: left for withMethod to reject with its usual message.
    if (typeof options !== 'object' || options === null || Array.isArray(options)) return { maxEventSize: DEFAULT_MAX_EVENT_SIZE, rest: options };
    const { maxEventSize = DEFAULT_MAX_EVENT_SIZE, ...rest } = ownOptions(options as Record<string, unknown>);
    try {
        maxEventSizeOption(maxEventSize);
    } catch (err) {
        discardBody(rest.body);
        throw err;
    }
    const headers: unknown = rest.headers;
    // Not a plain object: left for stream() to reject with its usual message.
    if (headers === undefined || isPlainObject(headers)) {
        const own = (headers ?? {}) as Record<string, unknown>;
        const sets = (name: string) => Object.keys(own).some(key => key.toLowerCase() === name && own[key] !== undefined);
        rest.headers = {
            ...(sets('accept') ? {} : { accept: 'text/event-stream' }),
            ...(sets('cache-control') ? {} : { 'cache-control': 'no-cache' }),
            ...own,
        };
    }
    return { maxEventSize: maxEventSize as number, rest };
}

/** The request options that apply to a WebSocket upgrade; the rest of REQUEST_OPTION_KEYS is refused by websocket(). */
const WEBSOCKET_REQUEST_KEYS = new Set(['headers', 'query', 'timeoutMs', 'socketTimeoutMs', 'signal', 'permitReservedIps', 'auth']);
/** A token (RFC 9110 5.6.2), any case: what a subprotocol name must be. */
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * Takes the WebSocket's own options (`protocols`, `maxMessageSize`, `pingIntervalMs`) out of the options of
 * `client.websocket()`, validated, and refuses the request options that do not apply to an upgrade. The rest goes
 * through the usual request firewall.
 * @throws {TypeError} For `method`, a body, `maxRedirects`, `retry`, `timings` or a body limit; for `protocols` that
 *   are not an array of distinct tokens; for a `maxMessageSize` or `pingIntervalMs` out of range.
 */
export function splitWebSocketOptions(options: unknown): { protocols: readonly string[]; maxMessageSize: number; pingIntervalMs: number; rest: unknown } {
    if (options === undefined) options = {};
    // Not an object: left for withMethod to reject with its usual message.
    if (typeof options !== 'object' || options === null || Array.isArray(options)) return { protocols: [], maxMessageSize: WS_MAX_MESSAGE_SIZE, pingIntervalMs: 0, rest: options };
    const { protocols = [], maxMessageSize = WS_MAX_MESSAGE_SIZE, pingIntervalMs = 0, ...rest } = ownOptions(options as Record<string, unknown>);
    for (const key of Object.keys(rest)) {
        if (rest[key] === undefined || WEBSOCKET_REQUEST_KEYS.has(key)) continue;
        // Anything else that is not a request option is left for the firewall's "Unknown option" and its hints.
        if (key !== 'method' && !REQUEST_OPTION_KEYS.includes(key)) continue;
        discardBody(rest.body);
        throw new TypeError(`UltraTon: websocket() does not take '${key}': it sends one upgrade request, follows no redirect and has no body. It takes ${[...WEBSOCKET_REQUEST_KEYS, 'protocols', 'maxMessageSize', 'pingIntervalMs'].join(', ')}.`);
    }
    if (!Array.isArray(protocols) || protocols.some(name => typeof name !== 'string' || !TOKEN.test(name)) || new Set(protocols).size !== protocols.length) {
        throw new TypeError("UltraTon: Expected 'protocols' to be an array of distinct subprotocol names (tokens such as 'chat' or 'v2.json').");
    }
    intOption('maxMessageSize', maxMessageSize, WS_MAX_MESSAGE_SIZE, INT32_MAX, 1);
    intOption('pingIntervalMs', pingIntervalMs, 0);
    return { protocols: Object.freeze([...protocols as string[]]), maxMessageSize: maxMessageSize as number, pingIntervalMs: pingIntervalMs as number, rest };
}

/** How many pages `client.paginate()` fetches unless `maxPages` says otherwise. */
const DEFAULT_MAX_PAGES = 100;

/**
 * Takes `next` and `maxPages` out of the options of `client.paginate()`, validated. The rest goes to `get()` for every
 * page, so it is checked there.
 * @throws {TypeError} If `next` is not a function, `maxPages` is not a safe integer >= 1, or a body is set (every page is
 *   a GET, and a stream could only be read once). A stream body is released first.
 */
export function splitPaginateOptions(options: unknown): { next?: (page: never) => unknown; maxPages: number; rest: unknown } {
    // Not an object: left for withMethod to reject with its usual message.
    if (typeof options !== 'object' || options === null || Array.isArray(options)) return { maxPages: DEFAULT_MAX_PAGES, rest: options };
    const { next, maxPages = DEFAULT_MAX_PAGES, ...rest } = ownOptions(options as Record<string, unknown>);
    for (const key of ['json', 'form', 'body']) {
        if (rest[key] === undefined) continue;
        discardBody(rest.body);
        throw new TypeError(`UltraTon: paginate() sends GET requests; '${key}' is not accepted.`);
    }
    if (rest.discardBody !== undefined) throw new TypeError("UltraTon: paginate() reads every page; 'discardBody' is not accepted.");
    if (next !== undefined && typeof next !== 'function') {
        throw new TypeError(`UltraTon: Expected 'next' to be a function, received ${describeValue(next)}.`);
    }
    intOption('maxPages', maxPages, DEFAULT_MAX_PAGES, Number.MAX_SAFE_INTEGER, 1);
    return { next: next as ((page: never) => unknown) | undefined, maxPages: maxPages as number, rest };
}

/** A `retry` option once validated: only what the caller set, lists copied and frozen. Merged and defaulted by retry.ts. */
export interface RetryInput {
    readonly limit?: number;
    readonly methods?: readonly string[];
    readonly statusCodes?: readonly number[];
    readonly maxDelayMs?: number;
    readonly onRetry?: (info: UltraTonRetryInfo) => void;
}

/** The most retries a request can make: bounded, so a server answering 503 forever costs at most 11 requests. */
const MAX_RETRIES = 10;

function listOption<T>(name: string, value: unknown, valid: (entry: unknown) => boolean, expected: string): readonly T[] {
    if (!Array.isArray(value)) throw new TypeError(`UltraTon: Expected '${name}' to be ${expected}, received ${describeValue(value)}.`);
    for (const entry of value) {
        if (!valid(entry)) {
            const received = typeof entry === 'string' ? `'${entry}'` : describeValue(entry);
            throw new TypeError(`UltraTon: Expected '${name}' to be ${expected}, received ${received}.`);
        }
    }
    return Object.freeze([...value] as T[]);
}

/**
 * Validates `retry`, of a client or a request: a number of retries (0 to MAX_RETRIES), or a plain object with only the
 * fields of RETRY_OPTION_KEYS. Lists are copied and frozen, so the caller cannot change them afterwards.
 * @throws {TypeError} On any other type, an unknown field, or a field of the wrong type or range.
 */
export function retryOption(value: unknown): RetryInput | undefined {
    if (value === undefined) return undefined;
    if (typeof value === 'number') return Object.freeze({ limit: intOption('retry', value, 0, MAX_RETRIES) });
    if (!isPlainObject(value)) {
        throw new TypeError(`UltraTon: Expected 'retry' to be a number or a plain object, received ${describeValue(value)}.`);
    }
    const raw = ownOptions(value);
    for (const key of Object.keys(raw)) {
        if (!RETRY_OPTION_KEYS.includes(key)) {
            throw new TypeError(`UltraTon: Unknown retry option '${key}'. Valid retry options: ${RETRY_OPTION_KEYS.join(', ')}.`);
        }
    }
    const retry: { -readonly [K in keyof RetryInput]: RetryInput[K] } = {};
    if (raw.limit !== undefined) retry.limit = intOption('retry.limit', raw.limit, 0, MAX_RETRIES);
    if (raw.maxDelayMs !== undefined) retry.maxDelayMs = intOption('retry.maxDelayMs', raw.maxDelayMs, 0);
    if (raw.methods !== undefined) {
        retry.methods = listOption('retry.methods', raw.methods, isMethod, 'an array of HTTP methods in uppercase');
    }
    if (raw.statusCodes !== undefined) {
        retry.statusCodes = listOption('retry.statusCodes', raw.statusCodes, c => Number.isInteger(c) && (c as number) >= 400 && (c as number) <= 599, 'an array of integers from 400 to 599');
    }
    if (raw.onRetry !== undefined) {
        if (typeof raw.onRetry !== 'function') throw new TypeError(`UltraTon: Expected 'retry.onRetry' to be a function, received ${describeValue(raw.onRetry)}.`);
        retry.onRetry = raw.onRetry as RetryInput['onRetry'];
    }
    return Object.freeze(retry);
}

/**
 * Adds `content-type: application/json` for a `json` body, unless the headers already carry a content-type. Run it on
 * the options merged with the client defaults, so a client default content-type (`application/vnd.api+json`) is kept
 * and a request's own one wins over both. Headers that are not a plain object are left for buildSafeRequestOptions to reject.
 */
export function withJsonContentType(options: ResolvedRequestOptions): ResolvedRequestOptions {
    const headers: unknown = options.headers;
    if (headers === undefined) return { ...options, headers: { 'content-type': 'application/json' } };
    if (!isPlainObject(headers) || hasContentType(headers)) return options;
    return { ...options, headers: { ...headers, 'content-type': 'application/json' } as ResolvedRequestOptions['headers'] };
}

/**
 * Sets the content-type a form, URLSearchParams, FormData or typed Blob implies (see ResolvedBody), over a client default
 * one: unlike `json`, a client-wide content-type cannot fit these bodies (a multipart needs its boundary). Run it on the
 * options merged with the client defaults; the request's own content-type, if any, already left `contentType` unset.
 * Client default keys are lowercase, so 'content-type' replaces one.
 */
export function withBodyContentType(options: ResolvedRequestOptions, contentType: string | undefined): ResolvedRequestOptions {
    const headers: unknown = options.headers;
    if (contentType === undefined || (headers !== undefined && !isPlainObject(headers))) return options;
    return { ...options, headers: { ...headers as object, 'content-type': contentType } as ResolvedRequestOptions['headers'] };
}

const describeValue = (value: unknown): string => {
    if (value === null) return 'null';
    if (Array.isArray(value)) return 'an array';
    if (typeof value === 'number') return String(value);
    if (typeof value === 'object') {
        const name = (Object.getPrototypeOf(value) as { constructor?: { name?: string } } | null)?.constructor?.name || 'null-prototype object';
        return `${/^[aeiou]/i.test(name) ? 'an' : 'a'} ${name}`;
    }
    return typeof value;
};

function pairValue(label: string, key: string, value: unknown): string {
    if (typeof value === 'string') return value;
    if (typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) return String(value);
    throw new TypeError(`UltraTon: Expected ${label} '${key}' to be a string, a finite number or a boolean, received ${describeValue(value)}.`);
}

/**
 * The pairs of a `query` or `form` option. An array repeats its key, an `undefined` value is skipped and symbol keys are
 * ignored, like Object.keys ignores them. A URLSearchParams from another realm (vm, worker) is accepted through its
 * string form, re-parsed so a spoofed toStringTag can only ever yield ordinary encoded pairs.
 * @throws {TypeError} If the option is not a plain object or URLSearchParams, or a value is not a string, a finite
 *   number or a boolean (`null`, nested objects and arrays inside arrays included).
 */
function searchParams(option: 'query' | 'form', label: string, value: unknown): URLSearchParams {
    if (value instanceof URLSearchParams) return value;
    if (Object.prototype.toString.call(value) === '[object URLSearchParams]') return new URLSearchParams(String(value));
    if (!isPlainObject(value)) {
        throw new TypeError(`UltraTon: Expected '${option}' to be a plain object or URLSearchParams, received ${describeValue(value)}.`);
    }
    const params = new URLSearchParams();
    for (const key of Object.keys(value)) {
        const item = value[key];
        if (item === undefined) continue;
        for (const entry of Array.isArray(item) ? item : [item]) params.append(key, pairValue(label, key, entry));
    }
    return params;
}

/**
 * Appends the `query` option to a request URL, encoded with URLSearchParams (spaces as '+'; see searchParams). The URL's
 * own query is kept byte for byte: the new pairs are appended to it, never re-serialized with it. Encoded values can
 * only ever land in the query, so they cannot change the path (baseUrl is checked on the path before this runs) or add
 * a fragment.
 * @throws {TypeError} As searchParams. A malformed URL is left for the engine to reject.
 */
export function withQuery(url: string, query: unknown): string {
    if (query === undefined) return url;
    const extra = searchParams('query', 'query parameter', query).toString();
    if (extra === '' || !URL.canParse(url)) return url;
    const target = new URL(url);
    target.search = target.search.length > 1 ? `${target.search.slice(1)}&${extra}` : extra;
    return target.href;
}

/** `auth` as the value of a Basic `authorization` header, the same encoding `node:http` applies to its own `auth` option. */
export function basicAuthorization(auth: string): string {
    return `Basic ${Buffer.from(auth).toString('base64')}`;
}

/**
 * Acts as an absolute firewall between the user's input and the native Node.js HTTP stack.
 * Extracts ONLY explicitly approved properties and throws on any other key. Drops all potential socket injections
 * and enforces strict runtime primitive types to prevent C++ thread exhaustion or V8 crashes.
 * Throws TypeError synchronously on malformed security primitives to fail loud.
 */
export function buildSafeRequestOptions(options: InternalRequestOptions | ResolvedRequestOptions): SecureUltraTonRequestOptions {
    options = ownOptions(options);
    assertKnownOptions(options);
    assertBodyOptions(options);

    // No prototype either: an option it leaves out (auth, signal, headers) reads as undefined, never as an inherited value.
    const safeOptions: Record<string, unknown> = Object.create(null);

    if (validateType('method', options.method, 'string')) safeOptions.method = options.method;
    if (validateType('auth', options.auth, 'string')) safeOptions.auth = options.auth;
    if (options.signal !== undefined) {
        // Anything else would only fail later, deep in the engine, with an unrelated message (or never abort).
        if (!(options.signal instanceof AbortSignal)) {
            const received = options.signal === null ? 'null' : typeof options.signal;
            throw new TypeError(`UltraTon: Expected 'signal' to be an AbortSignal, received ${received}.`);
        }
        safeOptions.signal = options.signal;
    }
    if (validateType('headers', options.headers, 'object')) {
        assertPlainHeaders(options.headers);
        safeOptions.headers = sanitizeHeaders(options.headers as Record<string, unknown>);
    }

    // Defaults when unset: 2MB body, 10s idle, 30s total, no redirects. 0 disables the two timeouts.
    safeOptions.decompress = validateType('decompress', options.decompress, 'boolean') ? options.decompress : true;
    safeOptions.maxBodySize = intOption('maxBodySize', options.maxBodySize, 2 * 1024 * 1024);
    // No default: unset means no limit, as for a buffered body before this option existed.
    if (options.maxRequestBodySize !== undefined) {
        safeOptions.maxRequestBodySize = intOption('maxRequestBodySize', options.maxRequestBodySize, 0, Number.MAX_SAFE_INTEGER);
    }
    safeOptions.socketTimeoutMs = intOption('socketTimeoutMs', options.socketTimeoutMs, 10_000);
    safeOptions.timeoutMs = intOption('timeoutMs', options.timeoutMs, DEFAULT_TIMEOUT_MS);
    safeOptions.maxRedirects = intOption('maxRedirects', options.maxRedirects, 0, MAX_REDIRECTS_CEILING);
    if (options.redirectHeaders !== undefined && options.redirectHeaders !== 'all' && options.redirectHeaders !== 'safe') {
        const value: unknown = options.redirectHeaders;
        const received = value === null ? 'null' : typeof value === 'string' ? `'${value}'` : typeof value;
        throw new TypeError(`UltraTon: Expected 'redirectHeaders' to be 'all' or 'safe', received ${received}.`);
    }
    safeOptions.redirectHeaders = options.redirectHeaders ?? 'all';
    safeOptions.redirectHopHeaders = validateType('redirectHopHeaders', options.redirectHopHeaders, 'boolean') ? options.redirectHopHeaders : false;
    safeOptions.discardBody = validateType('discardBody', options.discardBody, 'boolean') ? options.discardBody : false;
    // Strict fallback: block SSRF
    safeOptions.permitReservedIps = reservedIpPolicy(options.permitReservedIps);

    return safeOptions as unknown as SecureUltraTonRequestOptions;
}

/** The `timings` option of a request or a client: `undefined` when unset. @throws {TypeError} If it is not a boolean. */
export function timingsOption(value: unknown): boolean | undefined {
    return validateType('timings', value, 'boolean') ? value as boolean : undefined;
}

/** The request options a client supplies when a request leaves them `undefined`. Headers are already sanitized (lowercase keys). */
export interface ClientDefaults {
    /** The static headers; with a `headers` function, only the user agent. */
    readonly headers: Readonly<Record<string, string | string[]>>;
    /**
     * With a `headers` function: the default headers of one call, the function's result validated as static headers are,
     * plus the user agent unless the result sets one. The client calls it once per call, in place of `headers`.
     * @throws {TypeError} As evaluateHeaders, or if the result sets a `user-agent` and so does the `userAgent` option.
     */
    readonly headersFn?: (context: UltraTonHeadersContext) => Readonly<Record<string, string | string[]>>;
    readonly timeoutMs?: number;
    readonly socketTimeoutMs?: number;
    readonly maxBodySize?: number;
    readonly maxRequestBodySize?: number;
    readonly maxRedirects?: number;
    readonly redirectHeaders?: RedirectHeaders;
    readonly redirectHopHeaders?: boolean;
    readonly permitReservedIps?: ReservedIpPolicy;
    readonly decompress?: boolean;
    readonly retry?: RetryInput;
    readonly timings?: boolean;
}

/** `new UltraTonClient(options)` once validated. */
export interface ResolvedClientOptions {
    /** Normalized: no query or fragment, and the path ends with '/'. */
    readonly baseUrl?: URL;
    readonly http2: boolean;
    readonly tls: TlsOptions;
    readonly proxy?: ProxyConfig;
    /** Plain http to any host; the address policy still applies. Never with `proxy`. */
    readonly allowPlainHttp: boolean;
    /** Calls in flight per origin at most; `undefined` for no limit. */
    readonly maxConcurrency?: number;
    readonly defaults: ClientDefaults;
}

function tlsMaterial(propName: string, value: unknown): TlsMaterial | undefined {
    if (value === undefined) return undefined;
    const isPem = (v: unknown) => typeof v === 'string' || Buffer.isBuffer(v);
    if (isPem(value)) return value as string | Buffer;
    if (Array.isArray(value) && value.every(isPem)) return [...value] as Array<string | Buffer>;
    throw new TypeError(`UltraTon: Expected '${propName}' to be a string, Buffer or an array of them, received ${value === null ? 'null' : typeof value}.`);
}

/**
 * Only `ca`, `cert` and `key` can ever reach the TLS layer: anything else (`rejectUnauthorized`, `servername`,
 * `checkServerIdentity`, ...) could weaken certificate verification, so it throws.
 */
function tlsOptions(value: unknown): TlsOptions {
    if (!validateType('tls', value, 'object')) return {};
    const raw = ownOptions(value as Record<string, unknown>);
    for (const key of Object.keys(raw)) {
        if ((TLS_OPTION_KEYS as readonly string[]).includes(key)) continue;
        const hint = key === 'rejectUnauthorized' ? `${NO_VERIFY_OFF} tls: { ca }.` : ` Valid tls options: ${TLS_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown tls option '${key}'.${hint}`);
    }
    const tls: { ca?: TlsMaterial; cert?: TlsMaterial; key?: TlsMaterial } = {};
    for (const key of TLS_OPTION_KEYS) {
        const material = tlsMaterial(`tls.${key}`, raw[key]);
        if (material !== undefined) tls[key] = material;
    }
    return tls;
}

const PROXY_OPTION_KEYS = ['url', 'auth', 'ca', 'resolve', 'negotiate'];

/**
 * `proxy` of the client: a URL string or { url, auth, ca, resolve, negotiate }. The URL is operator configuration, so its host is
 * not held to `permitReservedIps` (a proxy is usually internal), but it must be a bare http(s) origin: credentials go
 * in `auth`, never in a URL that ends up in logs.
 * @throws {TypeError} On any other type, an unknown field, a URL that is not a bare http(s) origin, or a field of the wrong type.
 */
function proxyOption(value: unknown): ProxyConfig | undefined {
    if (value === undefined) return undefined;
    let raw: Record<string, unknown>;
    if (typeof value === 'string') {
        raw = { url: value };
    } else if (isPlainObject(value)) {
        raw = ownOptions(value);
        for (const key of Object.keys(raw)) {
            if (!PROXY_OPTION_KEYS.includes(key)) {
                throw new TypeError(`UltraTon: Unknown proxy option '${key}'. Valid proxy options: ${PROXY_OPTION_KEYS.join(', ')}.`);
            }
        }
        validateType('proxy.url', raw.url ?? null, 'string');
    } else {
        throw new TypeError(`UltraTon: Expected 'proxy' to be a URL string or a plain object, received ${describeValue(value)}.`);
    }

    const url = URL.canParse(raw.url as string) ? new URL(raw.url as string) : undefined;
    if (!url || !PROXY_SCHEMES.includes(url.protocol) || url.hostname === '') {
        throw new TypeError("UltraTon: Expected 'proxy' to be an http:, https:, socks5: or socks5h: URL, such as 'http://egress.corp:3128'.");
    }
    if (url.username !== '' || url.password !== '') {
        throw new TypeError("UltraTon: 'proxy' cannot contain credentials; pass them as proxy: { url, auth }.");
    }
    // A socks5: URL is not a special scheme, so its empty path stays '' where http's is '/'.
    if ((url.pathname !== '/' && url.pathname !== '') || url.search !== '' || url.hash !== '' || (raw.url as string).includes('?') || (raw.url as string).includes('#')) {
        throw new TypeError("UltraTon: 'proxy' must be an origin only (no path, query or fragment).");
    }
    if (raw.resolve !== undefined && raw.resolve !== 'local' && raw.resolve !== 'proxy') {
        const received = typeof raw.resolve === 'string' ? `'${raw.resolve}'` : describeValue(raw.resolve);
        throw new TypeError(`UltraTon: Expected 'proxy.resolve' to be 'local' or 'proxy', received ${received}.`);
    }
    const socks = url.protocol === 'socks5:' || url.protocol === 'socks5h:';
    // socks5h: is curl's spelling of "the proxy resolves the name", the same as resolve: 'proxy'.
    if (url.protocol === 'socks5h:' && raw.resolve === 'local') {
        throw new TypeError("UltraTon: A socks5h: proxy resolves names itself; use socks5: with resolve: 'local', or drop 'resolve'.");
    }
    validateType('proxy.auth', raw.auth, 'string');
    if (socks && raw.auth !== undefined) assertSocksAuth(raw.auth as string);
    if (socks && raw.ca !== undefined) {
        throw new TypeError("UltraTon: 'proxy.ca' only applies to an https: proxy; a SOCKS5 proxy has no TLS of its own.");
    }
    const ca = tlsMaterial('proxy.ca', raw.ca);
    if (raw.negotiate !== undefined && typeof raw.negotiate !== 'function') {
        throw new TypeError(`UltraTon: Expected 'proxy.negotiate' to be a function, received ${describeValue(raw.negotiate)}.`);
    }
    if (raw.negotiate !== undefined && socks) {
        throw new TypeError("UltraTon: 'proxy.negotiate' only applies to an http: or https: proxy.");
    }
    if (raw.negotiate !== undefined && raw.auth !== undefined) {
        throw new TypeError("UltraTon: 'proxy.negotiate' cannot be combined with 'proxy.auth'.");
    }
    return Object.freeze({
        ...(raw.negotiate !== undefined ? { negotiate: raw.negotiate as UltraTonProxyNegotiate } : {}),
        url,
        kind: socks ? 'socks5' : 'connect',
        resolve: (url.protocol === 'socks5h:' ? 'proxy' : raw.resolve ?? 'local') as ProxyConfig['resolve'],
        ...(raw.auth !== undefined ? { auth: raw.auth as string } : {}),
        ...(ca !== undefined ? { ca } : {}),
    });
}

const PROXY_SCHEMES = ['http:', 'https:', 'socks5:', 'socks5h:'];

const SECURE_AGENT_OPTION_KEYS = ['permitReservedIps', 'tls', 'allowPlainHttp'];
const SECURE_AGENT_HINTS = new Map<string, string>([
    ['proxy', " A secure agent does not tunnel through a proxy; use the client's 'proxy' option."],
    ['rejectUnauthorized', `${NO_VERIFY_OFF} tls: { ca }.`],
    ['ca', " Pass it as tls: { ca }."],
]);

/** `createSecureAgents(options)` once validated, with the same rules (and the same frozen allowlist copy) as the client. */
export interface ResolvedSecureAgentOptions {
    readonly permitReservedIps: ReservedIpPolicy;
    readonly tls: TlsOptions;
    readonly allowPlainHttp: boolean;
}

/**
 * Validates the options of `createSecureAgents()`: a closed list, each value checked as the client checks it.
 * @throws {TypeError} On an unknown key (with a hint), a value of the wrong type, or a `tls` key other than ca/cert/key.
 */
export function resolveSecureAgentOptions(options: unknown): ResolvedSecureAgentOptions {
    if (options === undefined) options = {};
    if (!isPlainObject(options)) throw new TypeError('UltraTon: Secure agent options must be a plain object.');
    const raw = ownOptions(options);
    for (const key of Object.keys(raw)) {
        if (SECURE_AGENT_OPTION_KEYS.includes(key)) continue;
        const hint = SECURE_AGENT_HINTS.get(key) ?? ` Valid options: ${SECURE_AGENT_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown option '${key}'.${hint}`);
    }
    return {
        permitReservedIps: reservedIpPolicy(raw.permitReservedIps),
        tls: tlsOptions(raw.tls),
        allowPlainHttp: validateType('allowPlainHttp', raw.allowPlainHttp, 'boolean') && raw.allowPlainHttp === true,
    };
}

/**
 * SOCKS5 username/password authentication (RFC 1929) carries each part as 1 to 255 bytes after a length byte.
 * @throws {TypeError} When `auth` is not `user:password` with both parts in that range.
 */
function assertSocksAuth(auth: string): void {
    const colon = auth.indexOf(':');
    const user = colon === -1 ? auth : auth.slice(0, colon);
    const password = colon === -1 ? '' : auth.slice(colon + 1);
    for (const part of [user, password]) {
        const bytes = Buffer.byteLength(part);
        if (bytes < 1 || bytes > 255) {
            throw new TypeError("UltraTon: A SOCKS5 'proxy.auth' must be 'user:password', each part from 1 to 255 bytes.");
        }
    }
}

/**
 * Validates `new UltraTonClient(options)` with the same rules as a request: unknown keys throw (with hints), and so do
 * values of the wrong type. The defaults go through the request firewall once here, so a bad header or allowlist fails
 * at construction, and an allowlist is copied and frozen so the caller cannot widen it later.
 * Symbol keys (the internal test seams) are not options: `Object.keys` skips them and the client reads them itself.
 * A `headers` function cannot be checked now: it is kept, and what it returns is checked on every call (see headersFn).
 * @param defaultUserAgent - Sent as `user-agent` unless `userAgent` or a `user-agent` header is given.
 * @throws {TypeError} On an unknown key, a value of the wrong type, CRLF in a header, or a `tls` key other than ca/cert/key.
 * @throws {SecureHttpError} When `baseUrl` fails `parseSafeUrl` (protocol, credentials, malformed).
 */
export function resolveClientOptions(options: unknown, defaultUserAgent: string): ResolvedClientOptions {
    if (options === undefined) options = {};
    if (typeof options !== 'object' || options === null || Array.isArray(options)) {
        throw new TypeError('UltraTon: Client options must be an object.');
    }
    const raw = ownOptions(options as Record<string, unknown>);
    for (const key of Object.keys(raw)) {
        if (CLIENT_KEYS.has(key)) continue;
        const hint = CLIENT_OPTION_HINTS.get(key) ?? ` Valid options: ${CLIENT_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown option '${key}'.${hint}`);
    }

    const fn = typeof raw.headers === 'function' ? raw.headers as HeadersFunction : undefined;
    const safe = buildSafeRequestOptions({
        headers: (fn ? undefined : raw.headers) as InternalRequestOptions['headers'],
        timeoutMs: raw.timeoutMs as number | undefined,
        socketTimeoutMs: raw.socketTimeoutMs as number | undefined,
        maxBodySize: raw.maxBodySize as number | undefined,
        maxRequestBodySize: raw.maxRequestBodySize as number | undefined,
        maxRedirects: raw.maxRedirects as number | undefined,
        redirectHeaders: raw.redirectHeaders as RedirectHeaders | undefined,
        redirectHopHeaders: raw.redirectHopHeaders as boolean | undefined,
        permitReservedIps: raw.permitReservedIps as ReservedIpPolicy | undefined,
        decompress: raw.decompress as boolean | undefined,
    });

    // sanitizeHeaders never keeps an undefined value.
    const headers = { ...safe.headers } as Record<string, string | string[]>;
    validateType('userAgent', raw.userAgent, 'string');
    if (Object.hasOwn(headers, 'user-agent')) {
        if (raw.userAgent !== undefined) throw new TypeError(USER_AGENT_TWICE);
    } else {
        Object.assign(headers, sanitizeHeaders({ 'user-agent': raw.userAgent ?? defaultUserAgent }));
    }
    const userAgentSet = raw.userAgent !== undefined;
    const headersFn = fn && ((context: UltraTonHeadersContext) => {
        const own = evaluateHeaders(fn, context);
        if (Object.hasOwn(own, 'user-agent') && userAgentSet) throw new TypeError(USER_AGENT_TWICE);
        return { ...headers, ...own };
    });

    const http2 = validateType('http2', raw.http2, 'boolean') && raw.http2 === true;
    const tls = tlsOptions(raw.tls);
    const proxy = proxyOption(raw.proxy);
    const maxConcurrency = raw.maxConcurrency === undefined ? undefined : intOption('maxConcurrency', raw.maxConcurrency, 0, INT32_MAX, 1);
    const allowPlainHttp = validateType('allowPlainHttp', raw.allowPlainHttp, 'boolean') && raw.allowPlainHttp === true;
    // Plain http never goes through the proxy: allowed to any host, it would be a way around it.
    if (allowPlainHttp && proxy) {
        throw new TypeError("UltraTon: 'allowPlainHttp' cannot be combined with 'proxy': plain http requests do not go through the proxy.");
    }

    let baseUrl: URL | undefined;
    if (validateType('baseUrl', raw.baseUrl, 'string')) {
        baseUrl = parseSafeUrl(raw.baseUrl as string, undefined, allowPlainHttp);
        if (baseUrl.search !== '' || baseUrl.hash !== '') {
            throw new TypeError("UltraTon: 'baseUrl' cannot contain a query string or fragment.");
        }
        // An empty '?' or '#' parses to '' but stays in href: clear both so href is exactly origin + path.
        baseUrl.search = '';
        baseUrl.hash = '';
        // With the trailing slash, href is a prefix only of URLs inside the base path ('/v1/' never matches '/v1-admin').
        if (!baseUrl.pathname.endsWith('/')) baseUrl.pathname += '/';
    }

    return {
        baseUrl,
        http2,
        tls,
        proxy,
        maxConcurrency,
        allowPlainHttp,
        defaults: {
            headers,
            headersFn,
            // Validated above (type and range). Kept as given, so `undefined` still means "use the request's own default".
            timeoutMs: raw.timeoutMs as number | undefined,
            socketTimeoutMs: raw.socketTimeoutMs as number | undefined,
            maxBodySize: raw.maxBodySize as number | undefined,
            maxRequestBodySize: raw.maxRequestBodySize as number | undefined,
            maxRedirects: raw.maxRedirects as number | undefined,
            redirectHeaders: raw.redirectHeaders as RedirectHeaders | undefined,
            redirectHopHeaders: raw.redirectHopHeaders as boolean | undefined,
            permitReservedIps: raw.permitReservedIps === undefined ? undefined : safe.permitReservedIps,
            decompress: raw.decompress as boolean | undefined,
            retry: retryOption(raw.retry),
            timings: timingsOption(raw.timings),
        },
    };
}

/**
 * Fills in what a request left `undefined` from the client defaults, key by key. Only `undefined` falls back: `null`
 * (or any other wrong type) stays and is rejected by the request firewall. Headers merge case-insensitively and the
 * request wins; a request header set to `undefined` keeps the default, like any other option. Run it after
 * `resolveRequestBody`, so the caller's own options are what gets checked for unknown keys and `json`/`form`/`body`.
 * Every option is an own property of the result (`undefined` when unset), so later copies with `{ ...spread }` never
 * fall through to `Object.prototype`.
 */
export function mergeClientDefaults(options: ResolvedRequestOptions, defaults: ClientDefaults): ResolvedRequestOptions {
    // resolveRequestBody's result has no prototype, so nothing can be inherited: read as is. Anything else is copied.
    const own = Object.getPrototypeOf(options) === null ? options : ownOptions(options);
    const or = <V>(value: V | undefined, fallback: V | undefined) => (value === undefined ? fallback : value);
    const decompress = or(own.decompress, defaults.decompress);
    return {
        method: own.method,
        // With the default accept-encoding (every coding the body reader can decode) unless decompress is off.
        headers: mergeHeaders(defaults.headers, own.headers, decompress === false ? undefined : ACCEPT_ENCODING),
        timeoutMs: or(own.timeoutMs, defaults.timeoutMs),
        socketTimeoutMs: or(own.socketTimeoutMs, defaults.socketTimeoutMs),
        maxBodySize: or(own.maxBodySize, defaults.maxBodySize),
        maxRequestBodySize: or(own.maxRequestBodySize, defaults.maxRequestBodySize),
        maxRedirects: or(own.maxRedirects, defaults.maxRedirects),
        redirectHeaders: or(own.redirectHeaders, defaults.redirectHeaders),
        redirectHopHeaders: or(own.redirectHopHeaders, defaults.redirectHopHeaders),
        // A request option only: never a client default.
        discardBody: own.discardBody,
        permitReservedIps: or(own.permitReservedIps, defaults.permitReservedIps),
        decompress,
        signal: own.signal,
        auth: own.auth,
        body: own.body,
    };
}

/** A copy of `headers` with lowercase keys and no prototype, so that an own '__proto__' key stays a plain key. */
function lowercaseKeys(headers: Record<string, unknown>): ClientDefaults['headers'] {
    const lower: Record<string, unknown> = Object.create(null);
    for (const name of Object.keys(headers)) lower[name.toLowerCase()] = headers[name];
    return lower as ClientDefaults['headers'];
}

/**
 * A `headers` function whose plain-object results go through `map`. Any other result is returned as is, for
 * evaluateHeaders to reject with its usual message.
 */
function mapHeaders(fn: HeadersFunction, map: (headers: Record<string, unknown>) => unknown): HeadersFunction {
    return context => {
        const result = fn(context);
        return isPlainObject(result) ? map(result) : result;
    };
}

/**
 * `base` and `extra` headers as one `headers` function, for when either is one: both are evaluated on every call (base
 * first, each once) and merge as static headers do, `extra` winning case-insensitively. An object is copied now, so
 * changing it later does not change the client.
 */
function composeHeaders(base: unknown, extra: unknown): HeadersFunction {
    const asFunction = (headers: unknown): HeadersFunction => {
        if (typeof headers === 'function') return headers as HeadersFunction;
        const copy: unknown = Object.assign(Object.create(null), headers);
        return () => copy;
    };
    const first = asFunction(base);
    const second = asFunction(extra);
    return context => {
        const under = first(context);
        if (!isPlainObject(under)) return under;
        const over = second(context);
        return isPlainObject(over) ? mergeHeaders(lowercaseKeys(under), over) : over;
    };
}

/**
 * The options of a client derived from `base` with `extra` on top: what `extra` sets wins (an `undefined` value sets
 * nothing), headers merge case-insensitively with `extra` winning (when either is a function, into a function that
 * calls both), `retry` merges field by field when both are objects, and a `userAgent` or `user-agent` header in `extra`
 * replaces whichever of the two `base` had. The constructor validates the result as it validates any options.
 * @throws {TypeError} If `extra` is not a plain object.
 */
export function mergeClientOptions(base: UltraTonClientOptions, extra: unknown): UltraTonClientOptions {
    const own = ownOptions(extra as object) as Record<string, unknown>;
    const merged: Record<string, unknown> = { ...base };
    const isHeaders = (value: unknown) => isPlainObject(value) || typeof value === 'function';
    for (const key of Object.keys(own)) {
        const value = own[key];
        if (value === undefined) continue;
        if (key === 'headers' && isPlainObject(value) && isPlainObject(merged.headers)) {
            merged.headers = mergeHeaders(lowercaseKeys(merged.headers), value);
        } else if (key === 'headers' && isHeaders(value) && isHeaders(merged.headers)) {
            merged.headers = composeHeaders(merged.headers, value);
        } else if (key === 'retry' && isPlainObject(value) && isPlainObject(merged.retry)) {
            merged.retry = { ...merged.retry, ...value };
        } else {
            merged[key] = value;
        }
    }
    if (own.userAgent !== undefined && isPlainObject(merged.headers)) {
        // A copy: without an extra `headers` this is still the base's own object, which must stay as it was.
        const headers: Record<string, unknown> = { ...merged.headers };
        for (const name of Object.keys(headers)) if (name.toLowerCase() === 'user-agent') delete headers[name];
        merged.headers = headers;
    }
    if (isPlainObject(own.headers) && Object.keys(own.headers).some(name => name.toLowerCase() === 'user-agent')) delete merged.userAgent;
    // With a `headers` function, whether it sets a user agent is only known per call, so the same rule applies there.
    if (typeof merged.headers === 'function') {
        const fn = merged.headers as HeadersFunction;
        if (own.userAgent !== undefined) {
            // extra's `userAgent` replaces a `user-agent` the function returns.
            merged.headers = mapHeaders(fn, headers => {
                const rest: Record<string, unknown> = Object.create(null);
                for (const name of Object.keys(headers)) if (name.toLowerCase() !== 'user-agent') rest[name] = headers[name];
                return rest;
            });
        } else if (typeof own.headers === 'function' && merged.userAgent !== undefined) {
            // base's `userAgent` becomes the function's lowest default, so a `user-agent` from extra's function replaces it.
            const userAgent = merged.userAgent;
            delete merged.userAgent;
            merged.headers = mapHeaders(fn, headers => mergeHeaders({ 'user-agent': userAgent as string }, headers));
        }
    }
    return merged as UltraTonClientOptions;
}

/**
 * `own` headers over `defaults` (whose keys are lowercase), the request's key winning in any case. With
 * `acceptEncoding`, an `accept-encoding` header is added last unless either side sets one (a request's `null` counts).
 */
function mergeHeaders(defaults: ClientDefaults['headers'], own: unknown, acceptEncoding?: string): ResolvedRequestOptions['headers'] {
    const addEncoding = acceptEncoding !== undefined && defaults['accept-encoding'] === undefined;
    if (own === undefined) return addEncoding ? { ...defaults, 'accept-encoding': acceptEncoding } : { ...defaults };
    // Not a plain object (a Headers or Map included, whose entries Object.keys cannot see): leave it for
    // buildSafeRequestOptions to reject with the usual message instead of merging it as if it were empty.
    if (!isPlainObject(own)) return own as ResolvedRequestOptions['headers'];
    const map = own as Record<string, unknown>;
    // No prototype: a '__proto__' key from the caller stays a plain key (which sanitizeHeaders then drops).
    const merged: Record<string, unknown> = Object.assign(Object.create(null), defaults);
    let ownEncoding = false;
    for (const key of Object.keys(map)) {
        if (map[key] === undefined) continue;
        // Default keys are lowercase; the request's own key keeps its case so error messages name it as written.
        const lower = key.toLowerCase();
        if (lower === 'accept-encoding') ownEncoding = true;
        delete merged[lower];
        merged[key] = map[key];
    }
    if (addEncoding && !ownEncoding) merged['accept-encoding'] = acceptEncoding;
    return merged as ResolvedRequestOptions['headers'];
}
