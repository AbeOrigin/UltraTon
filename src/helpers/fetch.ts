import { HTTP_CODES_REDIRECTS } from '../constants.ts';
import { UltraTonRedirectError } from '../errors.ts';
import { secureReviver } from './response.ts';
import { trackedBody } from './body-reader.ts';
import { printable } from './request-options.ts';
import type { UltraTonStreamMethod, UltraTonStreamOptions } from '../types/request-options.types.ts';
import type { UltraTonStreamResponse } from '../types/request-response.ts';

/** The RequestInit fields UltraTon acts on. */
const SUPPORTED = new Set(['method', 'headers', 'body', 'signal', 'redirect']);
/**
 * Fields that only mean something in a browser (or, for duplex, to a streamed upload, which always goes half-duplex):
 * accepted and ignored, so code written for fetch runs unchanged. Anything else (dispatcher, agent, a node-fetch
 * timeout...) throws: ignoring it would let the caller believe it changed the connection.
 */
const IGNORED = new Set(['mode', 'credentials', 'cache', 'referrer', 'referrerPolicy', 'integrity', 'keepalive', 'priority', 'window', 'duplex']);
/** Statuses whose Response must have a null body (Fetch standard; 1xx never reach a Response). */
const NULL_BODY_STATUS = new Set([204, 205, 304]);

/**
 * Abandons the body of a Response once its stream is garbage collected unread: the Response and every stream taken
 * from it (`res.body`, a read in progress, the tee of clone()) are gone. That frees its connection (HTTP/1) or stream
 * (HTTP/2) and its maxConcurrency slot, which a dropped Response would otherwise hold until the server closes; the
 * platform's fetch does the same. The held value never refers to the stream it watches (see trackedBody).
 */
const dropped = new FinalizationRegistry<() => void>(abandon => abandon());

/**
 * `body` as the stream to give the Response, watched by `dropped`. The engine refers to its own body stream while
 * the connection is open, so that one never becomes garbage: the Response then gets a stream of its own around it.
 */
function collectable(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    const tracked = trackedBody(body);
    if (!tracked) return body;
    const own = tracked.engineHeld ? pullThrough(body) : body;
    dropped.register(own, tracked.abandon, own);
    return own;
}

/** A stream of its own reading `body` one chunk per pull, as the engines' bodies are read. */
function pullThrough(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    const reader = body.getReader();
    return new ReadableStream<Uint8Array>({
        async pull(controller) {
            const next = await reader.read();
            if (next.done) controller.close();
            else controller.enqueue(next.value);
        },
        cancel: reason => reader.cancel(reason),
    }, { highWaterMark: 0 });
}

/** Where a clone keeps the Response its stream came from (see clone()). */
const TEE_SOURCE = Symbol('ultraton.teeSource');

/**
 * A Response whose json() strips `__proto__`, `constructor` and `prototype` keys at every depth, like UltraTon's own,
 * with the `url` and `redirected` only the platform's fetch can otherwise set. clone() keeps all three. Its body is
 * abandoned if it is garbage collected unread (see dropped).
 */
class UltraTonFetchResponse extends Response {
    constructor(body: ReadableStream<Uint8Array> | null, init: ResponseInit, url: string, redirected: boolean) {
        const own = body && collectable(body);
        try {
            super(own, init);
        } catch (err: unknown) {
            // A status or header a Response cannot represent: `body` may be locked by now, so it is given up here.
            own?.cancel().catch(() => {});
            throw err;
        }
        // Read-only getters on Response: shadowed on the instance.
        Object.defineProperty(this, 'url', { value: url, enumerable: true });
        Object.defineProperty(this, 'redirected', { value: redirected, enumerable: true });
    }

    override async json(): Promise<any> {
        return JSON.parse(await this.text(), secureReviver);
    }

    override clone(): UltraTonFetchResponse {
        // A tee's branches outlive the stream dropped watches, so a cloned Response is no longer abandoned by GC.
        if (this.body) dropped.unregister(this.body);
        const copy = super.clone();
        const clone = new UltraTonFetchResponse(copy.body, { status: this.status, statusText: this.statusText, headers: this.headers }, this.url, this.redirected);
        // Node 22's undici cancels a Response's stream when that Response is collected: `copy` must live as long as
        // the stream it gave the clone, or the clone's body is cancelled behind its back.
        Object.defineProperty(clone, TEE_SOURCE, { value: copy });
        return clone;
    }
}

/** Gives a body up without letting its own error (the connection may have dropped) replace the one being reported. */
const discard = (body: ReadableStream<Uint8Array>) => body.cancel().catch(() => {});

const failed = (cause: unknown) => new TypeError('fetch failed', { cause });

const isAsyncIterableBody = (body: unknown): boolean =>
    typeof body === 'object' && body !== null && Symbol.asyncIterator in body &&
    !(body instanceof Blob) && !(body instanceof FormData) && !(body instanceof URLSearchParams);

const isStreamingBody = (body: unknown): body is ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> =>
    body instanceof ReadableStream || isAsyncIterableBody(body);

/**
 * fetch() on top of `stream()`: the init is normalized through the platform's own Request (headers, and body types with
 * the content-type they imply), sent with every UltraTon check, and answered with a standard Response streaming the
 * body. Errors follow undici: a failure that is not a TypeError rejects as `TypeError('fetch failed')` with the
 * UltraTon error as `cause`; an abort rejects with the signal's reason.
 */
export async function fetchWith(
    stream: StreamFunction,
    input: string | URL | Request,
    init: RequestInit = {},
): Promise<Response> {
    assertFetchInit(init);
    const call = describeCall(input, init);
    const { headers, body, redirect } = await normalize(call, init);
    const res = await sendFetch(stream, call, headers, body, redirect);
    await refuseRedirect(res, redirect);
    return buildResponse(res, call.method);
}

type StreamFunction = (url: string, options: UltraTonStreamOptions) => Promise<UltraTonStreamResponse>;

/** What `fetchWith` reads from its arguments, once. */
interface FetchCall {
    readonly base: Request | undefined;
    readonly streamed: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | undefined;
    readonly url: string;
    readonly signal: AbortSignal | undefined;
    readonly method: string;
}

function assertFetchInit(init: unknown): void {
    if (typeof init !== 'object' || init === null) throw new TypeError("UltraTon: The fetch init must be an object.");
    for (const key of Object.keys(init)) {
        if (SUPPORTED.has(key) || IGNORED.has(key)) continue;
        throw new TypeError(`UltraTon: Unsupported fetch option '${printable(key)}'. Configure the connection on the UltraTonClient instead.`);
    }
}

function describeCall(input: string | URL | Request, init: RequestInit): FetchCall {
    const base = input instanceof Request ? input : undefined;
    const streamed = streamedBody(init, base);
    const url = urlOf(input, base);
    const signal = signalOf(init, base);
    // Upper-cased like the other client methods (the platform would keep 'patch' as is, and warn about it).
    const method = String(init.method ?? base?.method ?? 'GET').toUpperCase();
    return { base, streamed, url, signal, method };
}

// A ReadableStream or async iterable from init, or a Request's own body (always a ReadableStream): sent as a stream.
const streamedBody = (init: RequestInit, base: Request | undefined) =>
    isStreamingBody(init.body) ? init.body : init.body === undefined && base?.body ? base.body : undefined;

const urlOf = (input: string | URL | Request, base: Request | undefined): string => base ? base.url : input instanceof URL ? input.href : String(input);

// An explicit `signal: null` means no signal, as in fetch: only `undefined` falls back to the Request's.
const signalOf = (init: RequestInit, base: Request | undefined): AbortSignal | undefined => init.signal !== undefined ? init.signal ?? undefined : base?.signal;

/**
 * The platform's Request does the WHATWG work: header normalization, and every body type with its content-type (a
 * FormData's multipart boundary included), and the redirect mode is validated. A GET or HEAD with a body throws here,
 * as fetch does.
 */
async function normalize(call: FetchCall, init: RequestInit) {
    const normalized = new Request('http://ultraton.invalid/', requestInit(call, init));
    const headers: Record<string, string> = {};
    normalized.headers.forEach((value, name) => { headers[name] = value; });
    const body = call.streamed ?? (normalized.body ? Buffer.from(await normalized.arrayBuffer()) : undefined);
    return { headers, body, redirect: normalized.redirect };
}

function requestInit({ base, streamed, method }: FetchCall, init: RequestInit): RequestInit {
    return {
        method,
        redirect: init.redirect ?? base?.redirect,
        headers: init.headers ?? base?.headers,
        // A streamed body goes to the client as is (it is read once, as it is sent): only its headers are normalized here.
        body: streamed === undefined && init.body !== undefined ? init.body : undefined,
    };
}

async function sendFetch(stream: StreamFunction, call: FetchCall, headers: Record<string, string>, body: UltraTonStreamOptions['body'], redirect: RequestRedirect): Promise<UltraTonStreamResponse> {
    try {
        return await stream(call.url, {
            method: call.method as UltraTonStreamMethod,
            headers,
            body,
            signal: call.signal ?? undefined,
            // Never retried: libraries that take a fetch bring their own retries, which would multiply with the client's.
            retry: 0,
            // 'follow' keeps the client's maxRedirects; 'manual' and 'error' see the 3xx itself.
            ...(redirect === 'follow' ? {} : { maxRedirects: 0 }),
        });
    } catch (err: unknown) {
        throw fetchFailure(err, call.signal);
    }
}

/** What a failed call rejects with: a TypeError and an abort as they are, anything else as `TypeError('fetch failed')`. */
function fetchFailure(err: unknown, signal: AbortSignal | undefined): unknown {
    if (err instanceof TypeError || (signal?.aborted && err === signal.reason)) return err;
    return failed(err);
}

/** @throws {TypeError} `fetch failed` for a redirect when `redirect` is 'error'; the body is given up first. */
async function refuseRedirect(res: UltraTonStreamResponse, redirect: RequestRedirect): Promise<void> {
    if (redirect === 'error' && HTTP_CODES_REDIRECTS.has(res.statusCode) && res.headers.location) {
        await discard(res.body);
        throw failed(new UltraTonRedirectError('UltraTon: Redirect not allowed (redirect: "error").'));
    }
}

async function buildResponse(res: UltraTonStreamResponse, method: string): Promise<Response> {
    const nullBody = NULL_BODY_STATUS.has(res.statusCode) || method === 'HEAD';
    try {
        const responseHeaders = toHeaders(res.headers);
        if (nullBody) await discard(res.body);
        return new UltraTonFetchResponse(nullBody ? null : res.body, { status: res.statusCode, headers: responseHeaders }, res.url, res.redirected);
    } catch (err: unknown) {
        // A header value or a status (below 200, above 599) a Response cannot represent.
        await discard(res.body);
        throw failed(err);
    }
}

function toHeaders(source: UltraTonStreamResponse['headers']): Headers {
    const headers = new Headers();
    for (const [name, value] of Object.entries(source)) {
        if (value === undefined) continue;
        appendHeader(headers, name, value);
    }
    return headers;
}

function appendHeader(headers: Headers, name: string, value: string | string[]): void {
    for (const item of Array.isArray(value) ? value : [value]) headers.append(name, item);
}
