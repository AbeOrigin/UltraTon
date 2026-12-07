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
const TYPE_CHECKS: Record<'string' | 'number' | 'object' | 'boolean', (value: unknown) => boolean> = {
    object: value => typeof value === 'object' && value !== null && !Array.isArray(value),
    number: value => typeof value === 'number' && !Number.isNaN(value),
    string: value => typeof value === 'string',
    boolean: value => typeof value === 'boolean',
};

function validateType(propName: string, value: unknown, expectedType: 'string' | 'number' | 'object' | 'boolean'): boolean {
    if (value === undefined) return false;
    if (!TYPE_CHECKS[expectedType](value)) {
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
    if (slash !== -1) return isCidr(entry, slash);
    return isHostname(entry);
}

/** `ip/prefix`: the prefix is 0-32 for a v4 address and 0-128 for a v6 one. */
function isCidr(entry: string, slash: number): boolean {
    const family = isIP(entry.slice(0, slash));
    const prefix = entry.slice(slash + 1);
    return family !== 0 && /^\d{1,3}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128);
}

const isHostname = (entry: string): boolean => /^[a-z0-9.-]+$/i.test(entry) && !entry.startsWith('.') && !entry.endsWith('.');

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
            throw new TypeError(`UltraTon: Invalid permitReservedIps entry '${printable(String(entry))}': expected an IP, CIDR or hostname.`);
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
    throw new TypeError(`UltraTon: Expected 'headers' to be a plain object, received a ${printable(name)} instance; pass a plain object, e.g. Object.fromEntries(headers).`);
}

/**
 * Parses and strictly sanitizes headers.
 * 
 * @param rawHeaders - User input headers.
 * @throws {TypeError} Synchronously throws if CRLF injection or an HTTP/2 pseudo-header key is detected.
 */
function sanitizeHeaders(rawHeaders: Record<string, unknown>): Record<string, string | string[]> {
    const sanitized: Record<string, string | string[]> = {};

    for (const key in rawHeaders) {
        if (!Object.prototype.hasOwnProperty.call(rawHeaders, key)) continue;
        putHeader(sanitized, key, rawHeaders[key]);
    }

    return sanitized;
}

/**
 * Checks one header and puts it under its lowercase name; a prototype key, and a value of a type that is dropped, add
 * nothing. The name is checked as written, before lowercasing: KELVIN SIGN (U+212A) lowercases to 'k'.
 * @throws {TypeError} As assertHeaderName and sanitizeHeaderValue; for `host`, which the URL sets on both engines (on
 *   HTTP/1 it would reach another virtual host of an allowed address); and for a name set twice in different cases.
 */
function putHeader(sanitized: Record<string, string | string[]>, key: string, value: unknown): void {
    assertHeaderName(key);
    const lowerKey = key.toLowerCase();
    if (PROTOTYPE_KEYS.has(lowerKey)) return;
    const clean = sanitizeHeaderValue(key, value);
    if (clean === undefined) return;
    if (lowerKey === 'host') throw new TypeError(HOST_HEADER);
    // Own keys only: a name polluted onto Object.prototype must not read as one this loop put.
    if (Object.hasOwn(sanitized, lowerKey)) throw headerTwice(lowerKey);
    sanitized[lowerKey] = clean;
}

// Engine-neutral, and still names HTTP/2 as the message did when only that engine refused it.
const HOST_HEADER = "UltraTon: The 'host' header cannot be set on HTTP/2 requests or on HTTP/1.1 requests; it is derived from the URL.";

const headerTwice = (lowerKey: string): TypeError =>
    new TypeError(`UltraTon: Header '${printable(lowerKey)}' is set more than once, in different cases; header names are case-insensitive.`);

const CRLF = /[\r\n\0]/;

/** What a header value may not contain: anything but tab, visible ASCII and 0x80-0xFF (Node's HTTP/1 rule). */
const INVALID_VALUE = /[^\t\x20-\x7E\x80-\xFF]/;

/** A token (RFC 9110 5.6.2), any case: what a header name and a subprotocol name must be. */
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/** Control characters (C0, DEL, C1) and the two Unicode line separators: what could forge a line in a log. */
const UNPRINTABLE = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/g;

/**
 * Caller input as an error message may quote it: each control character, DEL, C1 character and U+2028/U+2029 as
 * `\xNN` or `\uNNNN`, so that a message written to a log stays one line and cannot forge another. Anything else is
 * left as it is, so a message for ordinary input reads as it always did.
 */
export function printable(text: string): string {
    return text.replace(UNPRINTABLE, char => {
        const code = char.charCodeAt(0);
        return code > 0xff ? `\\u${code.toString(16).toUpperCase()}` : `\\x${code.toString(16).toUpperCase().padStart(2, '0')}`;
    });
}

// Prototype pollution prevention, on the lowercased key that is assigned: '__PROTO__' would otherwise become
// sanitized['__proto__'] and set the prototype of the headers object.
const PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const isScalarHeader = (value: unknown): boolean => (typeof value === 'number' && !Number.isNaN(value)) || typeof value === 'boolean';
/** A number or a boolean as the string it is sent as; anything else as it is. */
const headerText = (value: unknown): unknown => isScalarHeader(value) ? String(value) : value;

/**
 * @throws {TypeError} For a name with CR, LF or NUL, for an HTTP/2 pseudo-header (:authority, :path, ...): those belong
 *   to the client, and for any other name that is not a token as written (a space, a colon, a non-ASCII character).
 */
function assertHeaderName(key: string): void {
    if (TOKEN.test(key)) return;
    if (CRLF.test(key)) {
        throw new TypeError(`UltraTon: Header key '${printable(key)}' contains invalid CRLF characters.`);
    }
    if (key.startsWith(':')) {
        throw new TypeError(`UltraTon: Header key '${printable(key)}' is an HTTP/2 pseudo-header and cannot be set.`);
    }
    throw new TypeError(`UltraTon: Header key '${printable(key)}' is not a valid header name: a name is letters, digits and !#$%&'*+-.^_\`|~ only.`);
}

/** A header value as a string or a list of strings; `undefined` for any other type, which is dropped. */
function sanitizeHeaderValue(key: string, value: unknown): string | string[] | undefined {
    const text = headerText(value);
    if (typeof text === 'string') {
        assertHeaderText(text, 'Header value', key);
        return text;
    }
    if (Array.isArray(text)) return sanitizeHeaderList(key, text);
    return undefined;
}

/** The strings of a header list, numbers and booleans as strings; any other item is dropped. */
function sanitizeHeaderList(key: string, items: unknown[]): string[] {
    const sanitized: string[] = [];
    for (const raw of items) {
        const item = headerText(raw);
        if (typeof item !== 'string') continue;
        assertHeaderText(item, 'Header array value', key);
        sanitized.push(item);
    }
    return sanitized;
}

/**
 * Node's HTTP/1 rule for a value, on both engines: HTTP/2 writes a value as latin1, keeping only the low byte of each
 * UTF-16 unit, so U+560D U+560A would go out as CR LF.
 * @throws {TypeError} For CR, LF or NUL (the message they always had), and for any other unit outside tab, visible
 *   ASCII and 0x80-0xFF.
 */
function assertHeaderText(text: string, label: string, key: string): void {
    if (!INVALID_VALUE.test(text)) return;
    if (CRLF.test(text)) {
        throw new TypeError(`UltraTon: ${label} for '${printable(key)}' contains invalid CRLF characters.`);
    }
    const unit = (INVALID_VALUE.exec(text) as RegExpExecArray)[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, '0');
    throw new TypeError(`UltraTon: ${label} for '${printable(key)}' contains an invalid character (U+${unit}): a value is tab, visible ASCII and U+0080-U+00FF only.`);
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
    if (!isHeadersObject(result)) {
        throw new TypeError(`UltraTon: Expected the 'headers' function to return a plain object, received ${describeHeadersResult(result)}.`);
    }
    assertPlainHeaders(result);
    return sanitizeHeaders(result as Record<string, unknown>);
}

/** An object that is neither an array nor a thenable: a Promise would only be read as no headers at all. */
const isHeadersObject = (result: unknown): boolean => typeof result === 'object' && result !== null && !Array.isArray(result)
    && typeof (result as { then?: unknown }).then !== 'function';

function describeHeadersResult(result: unknown): string {
    if (result === null) return 'null';
    if (Array.isArray(result)) return 'an array';
    if (typeof result === 'object') return 'a Promise; it must be synchronous';
    return typeof result;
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
        throw new TypeError(`UltraTon: Unknown option '${printable(key)}'.${hint}`);
    }
}

/** Besides a string: what a body can be an instance of. StreamedBody is a body already resolved, as the engines pass it back through buildSafeRequestOptions. */
const BODY_CLASSES = [Uint8Array, Blob, FormData, URLSearchParams, StreamedBody];

const isBody = (body: unknown): boolean => typeof body === 'string' || BODY_CLASSES.some(Class => body instanceof Class) || isStreamBody(body);

/** @throws {TypeError} If more than one of `json`, `form` and `body` is set, or `body` is of a type it cannot be. */
function assertBodyOptions(options: { json?: unknown; form?: unknown; body?: unknown }): void {
    if ([options.json, options.form, options.body].filter(value => value !== undefined).length > 1) {
        throw new TypeError("UltraTon: Use only one of 'json', 'form' or 'body'.");
    }
    if (options.body !== undefined && !isBody(options.body)) {
        throw new TypeError(`UltraTon: Expected 'body' to be a string, Buffer, Uint8Array, Blob, FormData, URLSearchParams or a stream (Readable, ReadableStream, async iterable), received ${describeValue(options.body)}. Use 'json' to send an object.`);
    }
}

const setsHeader = (headers: Record<string, unknown>, name: string): boolean =>
    Object.keys(headers).some(key => key.toLowerCase() === name && headers[key] !== undefined);

const hasContentType = (headers: unknown): boolean => isPlainObject(headers) && setsHeader(headers, 'content-type');

/**
 * The caller's own `content-length` for a streamed body, or `undefined` (then it is sent chunked). Only the request's
 * headers count: a client default cannot know the size of a stream.
 * @throws {TypeError} If it is set but not a non-negative integer.
 */
function declaredContentLength(headers: unknown): number | undefined {
    if (!isPlainObject(headers)) return undefined;
    // null is dropped like undefined, as sanitizeHeaders does for every other header.
    const key = Object.keys(headers).find(name => isLengthHeader(headers, name));
    if (key === undefined) return undefined;
    const value = headers[key];
    const length = lengthOf(value);
    if (!Number.isSafeInteger(length) || length < 0) {
        throw new TypeError(`UltraTon: Expected 'content-length' to be a non-negative integer to send a streamed body with it, received ${describeValue(value)}.`);
    }
    return length;
}

const isLengthHeader = (headers: Record<string, unknown>, name: string): boolean =>
    name.toLowerCase() === 'content-length' && headers[name] !== undefined && headers[name] !== null;

/** A content-length value as a number: the digits of a string, or a number as it is; NaN for anything else. */
function lengthOf(value: unknown): number {
    if (typeof value === 'string') return /^\d+$/.test(value) ? Number(value) : NaN;
    return typeof value === 'number' ? value : NaN;
}

/** An object whose prototype is `Object.prototype` or `null`: not an array, a class instance, a Map or a Headers. */
function isPlainObject(value: unknown): value is Record<string, unknown> {
    if (typeof value !== 'object' || value === null) return false;
    const proto: unknown = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

/** An `options` argument: an object that is not null or an array. Anything else is left for withMethod to reject with its usual message. */
const isOptionsBag = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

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
        const received = typeof value === 'string' ? `'${printable(value)}'` : describeValue(value);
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
    assertMethodTakesBody(options.method);
    if (form !== undefined) return resolveForm(options, form);
    if (body !== undefined) return resolveBody(options, body);
    return resolveJson(options, json);
}

function assertMethodTakesBody(method: unknown): void {
    if (method === 'GET' || method === 'HEAD') {
        throw new TypeError('UltraTon: GET and HEAD requests cannot have a body.');
    }
}

function resolveForm(options: InternalRequestOptions, form: unknown): ResolvedBody {
    const encoded = Buffer.from(searchParams('form', 'form field', form).toString());
    return { options: withResolvedBody(options, encoded), contentType: hasContentType(options.headers) ? undefined : FORM_CONTENT_TYPE };
}

/** A `body` that is set: bytes already in memory and a stream are sync; the platform's own bodies are read by resolvePlatformBody. */
function resolveBody(options: InternalRequestOptions, body: unknown): ResolvedBody | Promise<ResolvedBody> {
    if (typeof body === 'string' || body instanceof Uint8Array) {
        return { options: withResolvedBody(options, Buffer.isBuffer(body) ? body : Buffer.from(body)) };
    }
    if (isStreamBody(body)) {
        return { options: withResolvedBody(options, new StreamedBody(body, declaredContentLength(options.headers))) };
    }
    return resolvePlatformBody(options, body);
}

/** A Blob, FormData or URLSearchParams: encoded by the platform's Response, which also says the content-type it implies. */
function resolvePlatformBody(options: InternalRequestOptions, body: unknown): Promise<ResolvedBody> {
    if (body instanceof FormData && hasContentType(options.headers)) {
        throw new TypeError("UltraTon: A FormData body sets its own content-type (with the multipart boundary); remove the 'content-type' header.");
    }
    // A Blob may be a whole file: an already aborted request must not read it into memory first.
    if (options.signal instanceof AbortSignal) options.signal.throwIfAborted();
    // ponytail: a subclass that overrides iteration or toString shapes its own bytes; it is the caller's body anyway.
    const encoded = new Response(body as BodyInit);
    const contentType = implicitContentType(options.headers, encoded);
    return encoded.arrayBuffer().then(bytes => ({ options: withResolvedBody(options, Buffer.from(bytes)), contentType }));
}

/** The request's own content-type wins; otherwise the one the platform's Response implies for the body, if any. */
const implicitContentType = (headers: unknown, encoded: Response): string | undefined =>
    hasContentType(headers) ? undefined : encoded.headers.get('content-type') ?? undefined;

function resolveJson(options: InternalRequestOptions, json: unknown): ResolvedBody {
    let serialized: string | undefined;
    try {
        serialized = JSON.stringify(json);
    } catch (err: unknown) {
        // The message may quote the caller's own text: a toJSON's error, a property name of a circular structure.
        throw new TypeError(`UltraTon: 'json' could not be serialized: ${err instanceof Error ? printable(err.message) : 'unknown error'}.`, { cause: err });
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
    if (!isOptionsBag(options)) return { method: 'GET', rest: options };
    const { method = 'GET', maxBodySize, ...rest } = ownOptions(options);
    try {
        assertStreamOptions(rest, method, maxBodySize);
    } catch (err) {
        discardBody(rest.body);
        throw err;
    }
    return { method: method as string, maxBodySize: maxBodySize as number | undefined, rest };
}

function assertStreamOptions(rest: Record<string, unknown>, method: unknown, maxBodySize: unknown): void {
    if (rest.discardBody !== undefined) {
        throw new TypeError("UltraTon: 'discardBody' is not an option of stream(): its body is yours to read, or to cancel().");
    }
    methodOption(method);
    if (maxBodySize !== undefined) intOption('maxBodySize', maxBodySize, 0, Number.MAX_SAFE_INTEGER);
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
    if (!isOptionsBag(options)) return { maxEventSize: DEFAULT_MAX_EVENT_SIZE, rest: options };
    const { maxEventSize = DEFAULT_MAX_EVENT_SIZE, ...rest } = ownOptions(options);
    try {
        maxEventSizeOption(maxEventSize);
    } catch (err) {
        discardBody(rest.body);
        throw err;
    }
    const headers: unknown = rest.headers;
    // Not a plain object: left for stream() to reject with its usual message.
    if (headers === undefined || isPlainObject(headers)) rest.headers = withEventStreamHeaders(headers);
    return { maxEventSize: maxEventSize as number, rest };
}

/** The headers of an event stream request: `accept` and `cache-control` unless the call sets them. */
function withEventStreamHeaders(headers: Record<string, unknown> | undefined): Record<string, unknown> {
    const own = headers ?? {};
    return {
        ...(setsHeader(own, 'accept') ? {} : { accept: 'text/event-stream' }),
        ...(setsHeader(own, 'cache-control') ? {} : { 'cache-control': 'no-cache' }),
        ...own,
    };
}

/** The request options that apply to a WebSocket upgrade; the rest of REQUEST_OPTION_KEYS is refused by websocket(). */
const WEBSOCKET_REQUEST_KEYS = new Set(['headers', 'query', 'timeoutMs', 'socketTimeoutMs', 'signal', 'permitReservedIps', 'auth']);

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
    if (!isOptionsBag(options)) return { protocols: [], maxMessageSize: WS_MAX_MESSAGE_SIZE, pingIntervalMs: 0, rest: options };
    const { protocols = [], maxMessageSize = WS_MAX_MESSAGE_SIZE, pingIntervalMs = 0, ...rest } = ownOptions(options);
    assertWebSocketRequestOptions(rest);
    if (!isProtocolList(protocols)) {
        throw new TypeError("UltraTon: Expected 'protocols' to be an array of distinct subprotocol names (tokens such as 'chat' or 'v2.json').");
    }
    intOption('maxMessageSize', maxMessageSize, WS_MAX_MESSAGE_SIZE, INT32_MAX, 1);
    intOption('pingIntervalMs', pingIntervalMs, 0);
    return { protocols: Object.freeze([...protocols as string[]]), maxMessageSize: maxMessageSize as number, pingIntervalMs: pingIntervalMs as number, rest };
}

/** Whether a request option of this name and value is one an upgrade request refuses. */
function refusedByWebSocket(key: string, value: unknown): boolean {
    if (value === undefined || WEBSOCKET_REQUEST_KEYS.has(key)) return false;
    // Anything else that is not a request option is left for the firewall's "Unknown option" and its hints.
    return key === 'method' || REQUEST_OPTION_KEYS.includes(key);
}

/** @throws {TypeError} For a request option that does not apply to an upgrade. A stream body is released first. */
function assertWebSocketRequestOptions(rest: Record<string, unknown>): void {
    for (const key of Object.keys(rest)) {
        if (!refusedByWebSocket(key, rest[key])) continue;
        discardBody(rest.body);
        throw new TypeError(`UltraTon: websocket() does not take '${printable(key)}': it sends one upgrade request, follows no redirect and has no body. It takes ${[...WEBSOCKET_REQUEST_KEYS, 'protocols', 'maxMessageSize', 'pingIntervalMs'].join(', ')}.`);
    }
}

const isToken = (name: unknown): boolean => typeof name === 'string' && TOKEN.test(name);

/** An array of distinct subprotocol names. */
const isProtocolList = (protocols: unknown): boolean =>
    Array.isArray(protocols) && protocols.every(isToken) && new Set(protocols).size === protocols.length;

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
    if (!isOptionsBag(options)) return { maxPages: DEFAULT_MAX_PAGES, rest: options };
    const { next, maxPages = DEFAULT_MAX_PAGES, ...rest } = ownOptions(options);
    assertPaginateOptions(rest, next);
    intOption('maxPages', maxPages, DEFAULT_MAX_PAGES, Number.MAX_SAFE_INTEGER, 1);
    return { next: next as ((page: never) => unknown) | undefined, maxPages: maxPages as number, rest };
}

/** @throws {TypeError} For a body, `discardBody` or a `next` that is not a function. A stream body is released first. */
function assertPaginateOptions(rest: Record<string, unknown>, next: unknown): void {
    for (const key of ['json', 'form', 'body']) {
        if (rest[key] === undefined) continue;
        discardBody(rest.body);
        throw new TypeError(`UltraTon: paginate() sends GET requests; '${key}' is not accepted.`);
    }
    if (rest.discardBody !== undefined) throw new TypeError("UltraTon: paginate() reads every page; 'discardBody' is not accepted.");
    if (next !== undefined && typeof next !== 'function') {
        throw new TypeError(`UltraTon: Expected 'next' to be a function, received ${describeValue(next)}.`);
    }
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
            const received = typeof entry === 'string' ? `'${printable(entry)}'` : describeValue(entry);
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
    assertRetryKeys(raw);
    return Object.freeze(retryFields(raw));
}

function assertRetryKeys(raw: Record<string, unknown>): void {
    for (const key of Object.keys(raw)) {
        if (!RETRY_OPTION_KEYS.includes(key)) {
            throw new TypeError(`UltraTon: Unknown retry option '${printable(key)}'. Valid retry options: ${RETRY_OPTION_KEYS.join(', ')}.`);
        }
    }
}

const isStatusCode = (code: unknown): boolean => Number.isInteger(code) && (code as number) >= 400 && (code as number) <= 599;

function onRetryOption(value: unknown): RetryInput['onRetry'] {
    if (typeof value !== 'function') throw new TypeError(`UltraTon: Expected 'retry.onRetry' to be a function, received ${describeValue(value)}.`);
    return value as RetryInput['onRetry'];
}

/** Only the fields the caller set, each validated, in the order retry.ts reads them. */
function retryFields(raw: Record<string, unknown>): { -readonly [K in keyof RetryInput]: RetryInput[K] } {
    const retry: { -readonly [K in keyof RetryInput]: RetryInput[K] } = {};
    if (raw.limit !== undefined) retry.limit = intOption('retry.limit', raw.limit, 0, MAX_RETRIES);
    if (raw.maxDelayMs !== undefined) retry.maxDelayMs = intOption('retry.maxDelayMs', raw.maxDelayMs, 0);
    if (raw.methods !== undefined) {
        retry.methods = listOption('retry.methods', raw.methods, isMethod, 'an array of HTTP methods in uppercase');
    }
    if (raw.statusCodes !== undefined) {
        retry.statusCodes = listOption('retry.statusCodes', raw.statusCodes, isStatusCode, 'an array of integers from 400 to 599');
    }
    if (raw.onRetry !== undefined) retry.onRetry = onRetryOption(raw.onRetry);
    return retry;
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
    if (typeof value === 'object') return describeObject(value);
    return typeof value;
};

/** `a Map`, `an Object`; `a null-prototype object` when the prototype has no constructor name. */
function describeObject(value: object): string {
    const name = (Object.getPrototypeOf(value) as { constructor?: { name?: string } } | null)?.constructor?.name || 'null-prototype object';
    return `${/^[aeiou]/i.test(name) ? 'an' : 'a'} ${printable(name)}`;
}

function pairValue(label: string, key: string, value: unknown): string {
    if (typeof value === 'string') return value;
    if (typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) return String(value);
    throw new TypeError(`UltraTon: Expected ${label} '${printable(key)}' to be a string, a finite number or a boolean, received ${describeValue(value)}.`);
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
    for (const key of Object.keys(value)) appendPairs(params, label, key, value[key]);
    return params;
}

/** Appends the pairs of one key: an array repeats it, `undefined` adds nothing. */
function appendPairs(params: URLSearchParams, label: string, key: string, item: unknown): void {
    if (item === undefined) return;
    for (const entry of Array.isArray(item) ? item : [item]) params.append(key, pairValue(label, key, entry));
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
    copyIdentityOptions(safeOptions, options);
    copyLimitOptions(safeOptions, options);
    copyRedirectOptions(safeOptions, options);

    return safeOptions as unknown as SecureUltraTonRequestOptions;
}

type SafeInput = InternalRequestOptions | ResolvedRequestOptions;

/** `method`, `auth`, `signal` and `headers`, the ones that are left out when unset. */
function copyIdentityOptions(safe: Record<string, unknown>, options: SafeInput): void {
    if (validateType('method', options.method, 'string')) safe.method = options.method;
    if (validateType('auth', options.auth, 'string')) safe.auth = options.auth;
    if (options.signal !== undefined) safe.signal = signalOption(options.signal);
    if (validateType('headers', options.headers, 'object')) safe.headers = headersOption(options.headers);
}

function signalOption(signal: unknown): AbortSignal {
    // Anything else would only fail later, deep in the engine, with an unrelated message (or never abort).
    if (!(signal instanceof AbortSignal)) {
        const received = signal === null ? 'null' : typeof signal;
        throw new TypeError(`UltraTon: Expected 'signal' to be an AbortSignal, received ${received}.`);
    }
    return signal;
}

function headersOption(headers: unknown): Record<string, string | string[]> {
    assertPlainHeaders(headers);
    return sanitizeHeaders(headers as Record<string, unknown>);
}

/** Body size, timeouts and redirects. Defaults when unset: 2MB body, 10s idle, 30s total, no redirects. 0 disables the two timeouts. */
function copyLimitOptions(safe: Record<string, unknown>, options: SafeInput): void {
    safe.decompress = validateType('decompress', options.decompress, 'boolean') ? options.decompress : true;
    safe.maxBodySize = intOption('maxBodySize', options.maxBodySize, 2 * 1024 * 1024);
    // No default: unset means no limit, as for a buffered body before this option existed.
    if (options.maxRequestBodySize !== undefined) {
        safe.maxRequestBodySize = intOption('maxRequestBodySize', options.maxRequestBodySize, 0, Number.MAX_SAFE_INTEGER);
    }
    safe.socketTimeoutMs = intOption('socketTimeoutMs', options.socketTimeoutMs, 10_000);
    safe.timeoutMs = intOption('timeoutMs', options.timeoutMs, DEFAULT_TIMEOUT_MS);
    safe.maxRedirects = intOption('maxRedirects', options.maxRedirects, 0, MAX_REDIRECTS_CEILING);
}

/** What a redirect carries, and the address policy. */
function copyRedirectOptions(safe: Record<string, unknown>, options: SafeInput): void {
    safe.redirectHeaders = redirectHeadersOption(options.redirectHeaders);
    safe.redirectHopHeaders = validateType('redirectHopHeaders', options.redirectHopHeaders, 'boolean') ? options.redirectHopHeaders : false;
    safe.discardBody = validateType('discardBody', options.discardBody, 'boolean') ? options.discardBody : false;
    // Strict fallback: block SSRF
    safe.permitReservedIps = reservedIpPolicy(options.permitReservedIps);
}

function redirectHeadersOption(value: unknown): RedirectHeaders {
    if (value === undefined) return 'all';
    if (value === 'all' || value === 'safe') return value;
    throw new TypeError(`UltraTon: Expected 'redirectHeaders' to be 'all' or 'safe', received ${describeRedirectHeaders(value)}.`);
}

const describeRedirectHeaders = (value: unknown): string => value === null ? 'null' : typeof value === 'string' ? `'${printable(value)}'` : typeof value;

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
    assertTlsKeys(raw);
    const tls: { ca?: TlsMaterial; cert?: TlsMaterial; key?: TlsMaterial } = {};
    for (const key of TLS_OPTION_KEYS) {
        const material = tlsMaterial(`tls.${key}`, raw[key]);
        if (material === undefined) continue;
        tls[key] = material;
    }
    return tls;
}

function assertTlsKeys(raw: Record<string, unknown>): void {
    for (const key of Object.keys(raw)) {
        if ((TLS_OPTION_KEYS as readonly string[]).includes(key)) continue;
        const hint = key === 'rejectUnauthorized' ? `${NO_VERIFY_OFF} tls: { ca }.` : ` Valid tls options: ${TLS_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown tls option '${printable(key)}'.${hint}`);
    }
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
    const raw = proxyFields(value);
    const url = proxyUrl(raw.url as string);
    assertProxyResolve(url, raw.resolve);
    const socks = isSocksUrl(url);
    validateType('proxy.auth', raw.auth, 'string');
    assertProxyAuthAndCa(socks, raw);
    const ca = tlsMaterial('proxy.ca', raw.ca);
    assertProxyNegotiate(socks, raw);
    // No prototype: an absent `auth` or `negotiate` must not be read from a polluted Object.prototype.
    return Object.freeze(Object.assign(Object.create(null) as object, {
        ...present('negotiate', raw.negotiate as UltraTonProxyNegotiate | undefined),
        url,
        kind: socks ? 'socks5' : 'connect',
        resolve: proxyResolve(url, raw.resolve),
        ...present('auth', raw.auth as string | undefined),
        ...present('ca', ca),
    })) as ProxyConfig;
}

/** `{ [key]: value }`, or nothing when the value is `undefined`: for an optional field of an object that is frozen. */
const present = (key: string, value: unknown): Record<string, unknown> => value === undefined ? {} : { [key]: value };

/** The fields of `proxy` as an object: a URL string is `{ url }`. @throws {TypeError} On another type, an unknown field, or a `url` that is not a string. */
function proxyFields(value: unknown): Record<string, unknown> {
    if (typeof value === 'string') return { url: value };
    if (!isPlainObject(value)) {
        throw new TypeError(`UltraTon: Expected 'proxy' to be a URL string or a plain object, received ${describeValue(value)}.`);
    }
    const raw = ownOptions(value);
    for (const key of Object.keys(raw)) {
        if (!PROXY_OPTION_KEYS.includes(key)) {
            throw new TypeError(`UltraTon: Unknown proxy option '${printable(key)}'. Valid proxy options: ${PROXY_OPTION_KEYS.join(', ')}.`);
        }
    }
    validateType('proxy.url', raw.url ?? null, 'string');
    return raw;
}

/** The proxy's URL: an http(s) or SOCKS5 origin, with no credentials, path, query or fragment. */
function proxyUrl(text: string): URL {
    const url = parseProxyUrl(text);
    if (url.username !== '' || url.password !== '') {
        throw new TypeError("UltraTon: 'proxy' cannot contain credentials; pass them as proxy: { url, auth }.");
    }
    if (hasProxyPath(url, text)) {
        throw new TypeError("UltraTon: 'proxy' must be an origin only (no path, query or fragment).");
    }
    return url;
}

function parseProxyUrl(text: string): URL {
    const url = URL.canParse(text) ? new URL(text) : undefined;
    if (!url || !PROXY_SCHEMES.includes(url.protocol) || url.hostname === '') {
        throw new TypeError("UltraTon: Expected 'proxy' to be an http:, https:, socks5: or socks5h: URL, such as 'http://egress.corp:3128'.");
    }
    return url;
}

// A socks5: URL is not a special scheme, so its empty path stays '' where http's is '/'.
const hasProxyPath = (url: URL, text: string): boolean =>
    !['/', ''].includes(url.pathname) || url.search !== '' || url.hash !== '' || text.includes('?') || text.includes('#');

const isSocksUrl = (url: URL): boolean => url.protocol === 'socks5:' || url.protocol === 'socks5h:';

/** @throws {TypeError} For a `resolve` that is not 'local' or 'proxy', and for 'local' on a socks5h: proxy. */
function assertProxyResolve(url: URL, resolve: unknown): void {
    if (resolve !== undefined && resolve !== 'local' && resolve !== 'proxy') {
        throw new TypeError(`UltraTon: Expected 'proxy.resolve' to be 'local' or 'proxy', received ${describeResolve(resolve)}.`);
    }
    // socks5h: is curl's spelling of "the proxy resolves the name", the same as resolve: 'proxy'.
    if (url.protocol === 'socks5h:' && resolve === 'local') {
        throw new TypeError("UltraTon: A socks5h: proxy resolves names itself; use socks5: with resolve: 'local', or drop 'resolve'.");
    }
}

const describeResolve = (resolve: unknown): string => typeof resolve === 'string' ? `'${printable(resolve)}'` : describeValue(resolve);

const proxyResolve = (url: URL, resolve: unknown): ProxyConfig['resolve'] =>
    (url.protocol === 'socks5h:' ? 'proxy' : resolve ?? 'local') as ProxyConfig['resolve'];

/** @throws {TypeError} For SOCKS5 credentials out of range, and for a `ca` on a SOCKS5 proxy, which has no TLS of its own. */
function assertProxyAuthAndCa(socks: boolean, raw: Record<string, unknown>): void {
    if (socks && raw.auth !== undefined) assertSocksAuth(raw.auth as string);
    if (socks && raw.ca !== undefined) {
        throw new TypeError("UltraTon: 'proxy.ca' only applies to an https: proxy; a SOCKS5 proxy has no TLS of its own.");
    }
}

/** @throws {TypeError} For a `negotiate` that is not a function, on a SOCKS5 proxy, or next to `auth`. */
function assertProxyNegotiate(socks: boolean, raw: Record<string, unknown>): void {
    if (raw.negotiate === undefined) return;
    if (typeof raw.negotiate !== 'function') {
        throw new TypeError(`UltraTon: Expected 'proxy.negotiate' to be a function, received ${describeValue(raw.negotiate)}.`);
    }
    if (socks) throw new TypeError("UltraTon: 'proxy.negotiate' only applies to an http: or https: proxy.");
    if (raw.auth !== undefined) throw new TypeError("UltraTon: 'proxy.negotiate' cannot be combined with 'proxy.auth'.");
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
    assertSecureAgentKeys(raw);
    return {
        permitReservedIps: reservedIpPolicy(raw.permitReservedIps),
        tls: tlsOptions(raw.tls),
        allowPlainHttp: flagOption('allowPlainHttp', raw.allowPlainHttp),
    };
}

function assertSecureAgentKeys(raw: Record<string, unknown>): void {
    for (const key of Object.keys(raw)) {
        if (SECURE_AGENT_OPTION_KEYS.includes(key)) continue;
        const hint = SECURE_AGENT_HINTS.get(key) ?? ` Valid options: ${SECURE_AGENT_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown option '${printable(key)}'.${hint}`);
    }
}

/** A boolean option that is off unless it is `true`. @throws {TypeError} If it is set but not a boolean. */
const flagOption = (name: string, value: unknown): boolean => validateType(name, value, 'boolean') && value === true;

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
    if (!isOptionsBag(options)) throw new TypeError('UltraTon: Client options must be an object.');
    const raw = ownOptions(options);
    assertClientKeys(raw);

    const { fn, safe } = safeClientDefaults(raw);
    const { headers, headersFn } = clientHeaders(raw, fn, safe, defaultUserAgent);
    const http2 = flagOption('http2', raw.http2);
    const tls = tlsOptions(raw.tls);
    const proxy = proxyOption(raw.proxy);
    const maxConcurrency = maxConcurrencyOption(raw.maxConcurrency);
    const allowPlainHttp = flagOption('allowPlainHttp', raw.allowPlainHttp);
    // Plain http never goes through the proxy: allowed to any host, it would be a way around it.
    if (allowPlainHttp && proxy) {
        throw new TypeError("UltraTon: 'allowPlainHttp' cannot be combined with 'proxy': plain http requests do not go through the proxy.");
    }

    const baseUrl = baseUrlOption(raw.baseUrl, allowPlainHttp);

    return {
        baseUrl,
        http2,
        tls,
        proxy,
        maxConcurrency,
        allowPlainHttp,
        defaults: clientDefaults(raw, safe, headers, headersFn),
    };
}

function assertClientKeys(raw: Record<string, unknown>): void {
    for (const key of Object.keys(raw)) {
        if (CLIENT_KEYS.has(key)) continue;
        const hint = CLIENT_OPTION_HINTS.get(key) ?? ` Valid options: ${CLIENT_OPTION_KEYS.join(', ')}.`;
        throw new TypeError(`UltraTon: Unknown option '${printable(key)}'.${hint}`);
    }
}

/** The client's request defaults through the request firewall. A `headers` function is not one of them (`fn`): it is checked per call. */
function safeClientDefaults(raw: Record<string, unknown>): { fn: HeadersFunction | undefined; safe: SecureUltraTonRequestOptions } {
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
    return { fn, safe };
}

/** The static default headers, with the user agent, and the function that computes them per call when `headers` is one. */
function clientHeaders(raw: Record<string, unknown>, fn: HeadersFunction | undefined, safe: SecureUltraTonRequestOptions, defaultUserAgent: string) {
    // sanitizeHeaders never keeps an undefined value.
    const headers = { ...safe.headers } as Record<string, string | string[]>;
    addDefaultUserAgent(headers, raw.userAgent, defaultUserAgent);
    return { headers, headersFn: fn && computedHeaders(fn, headers, raw.userAgent !== undefined) };
}

/** Sends `userAgent` (or the library's) as `user-agent` unless a header sets one. @throws {TypeError} If both a header and `userAgent` do. */
function addDefaultUserAgent(headers: Record<string, string | string[]>, userAgent: unknown, defaultUserAgent: string): void {
    validateType('userAgent', userAgent, 'string');
    const headerSet = Object.hasOwn(headers, 'user-agent');
    if (headerSet && userAgent !== undefined) throw new TypeError(USER_AGENT_TWICE);
    if (!headerSet) Object.assign(headers, sanitizeHeaders({ 'user-agent': userAgent ?? defaultUserAgent }));
}

function computedHeaders(fn: HeadersFunction, headers: Record<string, string | string[]>, userAgentSet: boolean) {
    return (context: UltraTonHeadersContext) => {
        const own = evaluateHeaders(fn, context);
        if (Object.hasOwn(own, 'user-agent') && userAgentSet) throw new TypeError(USER_AGENT_TWICE);
        return { ...headers, ...own };
    };
}

const maxConcurrencyOption = (value: unknown): number | undefined =>
    value === undefined ? undefined : intOption('maxConcurrency', value, 0, INT32_MAX, 1);

function baseUrlOption(value: unknown, allowPlainHttp: boolean): URL | undefined {
    if (!validateType('baseUrl', value, 'string')) return undefined;
    const baseUrl = parseSafeUrl(value as string, undefined, allowPlainHttp);
    if (baseUrl.search !== '' || baseUrl.hash !== '') {
        throw new TypeError("UltraTon: 'baseUrl' cannot contain a query string or fragment.");
    }
    // An empty '?' or '#' parses to '' but stays in href: clear both so href is exactly origin + path.
    baseUrl.search = '';
    baseUrl.hash = '';
    // With the trailing slash, href is a prefix only of URLs inside the base path ('/v1/' never matches '/v1-admin').
    if (!baseUrl.pathname.endsWith('/')) baseUrl.pathname += '/';
    return baseUrl;
}

function clientDefaults(raw: Record<string, unknown>, safe: SecureUltraTonRequestOptions, headers: Record<string, string | string[]>, headersFn: ClientDefaults['headersFn']): ClientDefaults {
    return {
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

/**
 * A copy of `headers` with lowercase keys and no prototype, so that an own '__proto__' key stays a plain key. A name
 * that is not a token is kept as written, for sanitizeHeaders to refuse (lowercased, 'Coo' + U+212A KELVIN SIGN + 'ie' would be 'cookie').
 * @throws {TypeError} For a name set twice in different cases, as sanitizeHeaders would.
 */
function lowercaseKeys(headers: Record<string, unknown>): ClientDefaults['headers'] {
    const lower: Record<string, unknown> = Object.create(null);
    for (const name of Object.keys(headers)) foldHeader(lower, name, headers[name]);
    return lower as ClientDefaults['headers'];
}

/** One header of lowercaseKeys. `undefined` and `null` never replace a value, as sanitizeHeaders drops both. */
function foldHeader(lower: Record<string, unknown>, name: string, value: unknown): void {
    const key = TOKEN.test(name) ? name.toLowerCase() : name;
    if (value == null && Object.hasOwn(lower, key)) return;
    if (value != null && lower[key] != null) throw headerTwice(key);
    lower[key] = value;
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
    for (const key of Object.keys(own)) {
        // What `extra` sets wins; an `undefined` value sets nothing.
        const value = own[key];
        if (value === undefined) continue;
        merged[key] = mergedValue(merged, key, value);
    }
    applyUserAgent(merged, own);
    return merged as UltraTonClientOptions;
}

const isHeaders = (value: unknown): boolean => isPlainObject(value) || typeof value === 'function';

/** The value of one option of the merged client: headers and `retry` merge, the rest is replaced. */
function mergedValue(merged: Record<string, unknown>, key: string, value: unknown): unknown {
    if (key === 'headers') return mergedHeaders(merged.headers, value);
    if (key === 'retry' && isPlainObject(value) && isPlainObject(merged.retry)) return { ...merged.retry, ...value };
    return value;
}

function mergedHeaders(current: unknown, value: unknown): unknown {
    if (isPlainObject(value) && isPlainObject(current)) return mergeHeaders(lowercaseKeys(current), value);
    if (isHeaders(value) && isHeaders(current)) return composeHeaders(current, value);
    return value;
}

const isUserAgentName = (name: string): boolean => name.toLowerCase() === 'user-agent';

/** A copy of the headers without a `user-agent`. */
function dropUserAgent(headers: Record<string, unknown>): Record<string, unknown> {
    const rest: Record<string, unknown> = { ...headers };
    for (const name of Object.keys(rest)) {
        if (!isUserAgentName(name)) continue;
        delete rest[name];
    }
    return rest;
}

/** The headers a function returned, on a null-prototype object, without a `user-agent`. */
function withoutUserAgent(headers: Record<string, unknown>): Record<string, unknown> {
    const rest: Record<string, unknown> = Object.create(null);
    for (const name of Object.keys(headers)) {
        if (isUserAgentName(name)) continue;
        rest[name] = headers[name];
    }
    return rest;
}

/** A `userAgent` or `user-agent` header in `extra` replaces whichever of the two `base` had. */
function applyUserAgent(merged: Record<string, unknown>, own: Record<string, unknown>): void {
    // A copy: without an extra `headers` this is still the base's own object, which must stay as it was.
    if (own.userAgent !== undefined && isPlainObject(merged.headers)) merged.headers = dropUserAgent(merged.headers);
    if (isPlainObject(own.headers) && Object.keys(own.headers).some(isUserAgentName)) delete merged.userAgent;
    // With a `headers` function, whether it sets a user agent is only known per call, so the same rule applies there.
    if (typeof merged.headers === 'function') applyUserAgentToFunction(merged, own);
}

function applyUserAgentToFunction(merged: Record<string, unknown>, own: Record<string, unknown>): void {
    const fn = merged.headers as HeadersFunction;
    if (own.userAgent !== undefined) {
        // extra's `userAgent` replaces a `user-agent` the function returns.
        merged.headers = mapHeaders(fn, withoutUserAgent);
    } else if (typeof own.headers === 'function' && merged.userAgent !== undefined) {
        // base's `userAgent` becomes the function's lowest default, so a `user-agent` from extra's function replaces it.
        const userAgent = merged.userAgent;
        delete merged.userAgent;
        merged.headers = mapHeaders(fn, headers => mergeHeaders({ 'user-agent': userAgent as string }, headers));
    }
}

/**
 * `own` headers over `defaults` (whose keys are lowercase), the request's key winning in any case. With
 * `acceptEncoding`, an `accept-encoding` header is added last unless either side sets one (a request's `null` counts).
 */
function mergeHeaders(defaults: ClientDefaults['headers'], own: unknown, acceptEncoding?: string): ResolvedRequestOptions['headers'] {
    const addEncoding = wantsEncoding(defaults, acceptEncoding);
    if (own === undefined) return addEncoding ? { ...defaults, 'accept-encoding': acceptEncoding } : { ...defaults };
    // Not a plain object (a Headers or Map included, whose entries Object.keys cannot see): leave it for
    // buildSafeRequestOptions to reject with the usual message instead of merging it as if it were empty.
    if (!isPlainObject(own)) return own as ResolvedRequestOptions['headers'];
    // No prototype: a '__proto__' key from the caller stays a plain key (which sanitizeHeaders then drops).
    const merged: Record<string, unknown> = Object.assign(Object.create(null), defaults);
    overlayHeaders(merged, own);
    if (addEncoding && !setsHeader(own, 'accept-encoding')) merged['accept-encoding'] = acceptEncoding;
    return merged as ResolvedRequestOptions['headers'];
}

/** Whether `accept-encoding` is to be added: one is given, and the defaults set none. */
const wantsEncoding = (defaults: ClientDefaults['headers'], acceptEncoding: string | undefined): boolean =>
    acceptEncoding !== undefined && defaults['accept-encoding'] === undefined;

const setsOwn = (headers: Record<string, unknown>, name: string): boolean => Object.hasOwn(headers, name) && headers[name] !== undefined;

/** Puts the request's headers over the merged ones; a header set to `undefined` keeps the default. */
function overlayHeaders(merged: Record<string, unknown>, own: Record<string, unknown>): void {
    for (const key of Object.keys(own)) overlayHeader(merged, own, key);
}

function overlayHeader(merged: Record<string, unknown>, own: Record<string, unknown>, key: string): void {
    if (own[key] === undefined) return;
    // Default keys are lowercase; the request's own key keeps its case so error messages name it as written. A
    // lowercase key the request sets itself stays: 'Accept' next to 'accept' is the request's own conflict, which
    // sanitizeHeaders refuses whichever comes first.
    const lower = key.toLowerCase();
    if (!setsOwn(own, lower)) delete merged[lower];
    merged[key] = own[key];
}
