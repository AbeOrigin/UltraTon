import { Buffer } from "node:buffer";
import { constants } from "node:http2";
import type {
  ClientHttp2Session,
  ClientHttp2Stream,
  IncomingHttpHeaders,
  OutgoingHttpHeaders,
} from "node:http2";
import type { UltraTonRedirect, UltraTonResponse, UltraTonStreamResponse } from "../types/request-response.ts";
import { heldStreams, holdSession } from "./http2-session-manager.ts";
import type { Http2SessionManager } from "./http2-session-manager.ts";
import type {
  ResolvedRequestOptions,
  SecureUltraTonRequestOptions,
} from "../types/request-options.types.ts";
import {
  UltraTonNetworkTimeoutError,
  absoluteTimeout,
  bodyTooLarge,
  clientClosed,
  headersTooLarge,
  idleTimeout,
  refusedStream,
  remainingBudget,
  toNetworkError,
} from "../errors.ts";
import { HTTP_CODES_REDIRECTS, MAX_HEADER_LIST_SIZE } from "../constants.ts";
import {
  createResponse,
  createStreamResponse,
  declaredBodyLength,
  incompleteResponse,
  NO_REDIRECTS,
  responseHeaders,
} from "../helpers/response.ts";
import {
  basicAuthorization,
  buildSafeRequestOptions,
} from "../helpers/request-options.ts";
import { parseSafeUrl } from "../helpers/url-parser.ts";
import { BodyReader, createBodyStream } from "../helpers/body-reader.ts";
import { byteLengthOf, frameBody, isSinkClosed, limitRequestBody, plainBytes, StreamedBody } from "../helpers/request-body.ts";
import { followRedirect } from "../helpers/redirect-headers.ts";
import type { HopTimings, TimingsCollector } from "../helpers/diagnostics.ts";

/**
 * The size of a header list as SETTINGS_MAX_HEADER_LIST_SIZE counts it (RFC 9113 6.5.2): name, value and 32 per field.
 * Node enforces the cap UltraTon advertises only once the server has acknowledged its SETTINGS: until then (the first
 * streams of every new session) it lets through up to its own 64 KiB ceiling. So every response is measured here.
 */
// ponytail: string lengths, not UTF-8 bytes; node:http2 decodes header values as latin1, where the two agree.
function headerListSize(headers: IncomingHttpHeaders): number {
  let size = 0;
  for (const [name, value] of Object.entries(headers)) size += fieldSize(name, value);
  return size;
}

/** The size of one header field, every value of it counted. */
function fieldSize(name: string, value: string | string[] | undefined): number {
  let size = 0;
  for (const v of Array.isArray(value) ? value : [value]) size += name.length + String(v ?? "").length + 32;
  return size;
}

/** Per session, the requests in flight that a GOAWAY may leave unprocessed (see watchGoaway). */
const goawayWatchers = new WeakMap<ClientHttp2Session, Set<(lastStreamID: number) => void>>();

/**
 * Calls `onGoaway(lastStreamID)` if the session gets a GOAWAY while the request is in flight. One 'goaway' listener per
 * session, whatever the number of streams on it, so a busy session never trips the max-listeners warning.
 * @returns A function that stops watching; call it when the request settles.
 */
function watchGoaway(session: ClientHttp2Session, onGoaway: (lastStreamID: number) => void): () => void {
  let watchers = goawayWatchers.get(session);
  if (!watchers) {
    const set = new Set<(lastStreamID: number) => void>();
    goawayWatchers.set(session, set);
    session.on("goaway", (_code: number, lastStreamID: number) => {
      for (const watch of [...set]) watch(lastStreamID);
    });
    watchers = set;
  }
  watchers.add(onGoaway);
  return () => watchers.delete(onGoaway);
}

/** Request bodies go out in pieces of this size so that the idle timer can tell progress from a stall. */
const BODY_CHUNK_BYTES = 64 * 1024;

/** Connection-specific request headers, meaningless (and refused by node) on HTTP/2. `te` is handled apart. */
const HOP_BY_HOP_HEADERS = ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "http2-settings"];

/** What a StreamRun asks of its engine. */
interface StreamEnv {
  closed(): boolean;
  /** A failure caused by close() reports the closed client, not the reset or cancel it caused. */
  orClosed(err: unknown): unknown;
  /** Takes a session out of the pool: a timeout may mean the connection itself is dead. */
  retire(session: ClientHttp2Session): void;
}

/** What one stream of a hop is made of. */
interface StreamArgs {
  readonly session: ClientHttp2Session;
  readonly pseudoHeaders: OutgoingHttpHeaders;
  readonly body: Buffer | StreamedBody | undefined;
  /** What is left of the shared budget; `reqOpts.timeoutMs` is the configured total, for the message. */
  readonly remainingMs: number;
  readonly reqOpts: SecureUltraTonRequestOptions;
  readonly streaming: { maxBodySize: number; url: string; redirects: readonly UltraTonRedirect[] } | undefined;
  readonly phases: HopTimings | undefined;
}

/** The stream is still open for writing: end it with `code`. */
function stopUpload(stream: ClientHttp2Stream, code: number): void {
  if (!stream.writableEnded && !stream.closed && !stream.destroyed) stream.close(code);
}

const isAlive = (stream: ClientHttp2Stream): boolean => !stream.destroyed && !stream.closed;

/** The stream was reset with anything but NO_ERROR. */
const wasReset = (stream: ClientHttp2Stream): boolean => stream.rstCode !== undefined && stream.rstCode !== constants.NGHTTP2_NO_ERROR;

/** A session that dies (e.g. ECONNREFUSED while connecting) cancels its streams with a generic ERR_HTTP2_STREAM_CANCEL whose cause is the real error: that one. */
function networkCause(err: unknown): unknown {
  const { code, cause } = err as NodeJS.ErrnoException;
  return code === "ERR_HTTP2_STREAM_CANCEL" && cause ? cause : err;
}

const asError = (err: unknown): Error => err instanceof Error ? err : new Error(String(err));

/** A streamed body cannot be sent again: a 307/308 is returned to the caller instead of being followed. */
const isReplayable = (body: Buffer | StreamedBody | undefined, status: number): boolean =>
  !(body instanceof StreamedBody && (status === 307 || status === 308));

/** node ends the stream by itself for GET, HEAD and DELETE: keep it open when there is a body to write. */
const hasBody = (body: Buffer | StreamedBody | undefined): boolean =>
  body instanceof StreamedBody || (body !== undefined && byteLengthOf(body) > 0);

/**
 * One stream of a hop, from its opening to the response (or the failure) that settles the promise. It owns the stream, the
 * timers and the listeners it armed, and lets go of all of them on every path that settles.
 */
class StreamRun<T> {
  readonly #env: StreamEnv;
  readonly #a: StreamArgs;
  readonly #stream: ClientHttp2Stream;
  readonly #resolve: (response: UltraTonResponse<T> | UltraTonStreamResponse) => void;
  readonly #reject: (err: unknown) => void;
  #settled = false;
  // A streamed body was handed to its consumer: the upload keeps going even though this promise has settled.
  #handedOff = false;
  // The streamed body's own failure (its stream, a limit, the length): what a handed-off body fails with too.
  #bodyError: Error | undefined;
  #statusCode: number | undefined;
  #responseHeaders: IncomingHttpHeaders = {};
  // Created with the response headers (content-encoding); collects, decodes and bounds the body.
  #reader: BodyReader | undefined;
  #release: () => void = () => undefined;
  #unwatchGoaway: () => void = () => undefined;
  #streamTimer: NodeJS.Timeout | undefined;
  #idleTimer: NodeJS.Timeout | undefined;

  constructor(
    env: StreamEnv,
    args: StreamArgs,
    stream: ClientHttp2Stream,
    resolve: (response: UltraTonResponse<T> | UltraTonStreamResponse) => void,
    reject: (err: unknown) => void,
  ) {
    this.#env = env;
    this.#a = args;
    this.#stream = stream;
    this.#resolve = resolve;
    this.#reject = reject;
  }

  /** Opens the stream, or rejects (an aborted caller, a session that refuses it) and answers `undefined`. */
  static open<T>(
    env: StreamEnv,
    args: StreamArgs,
    resolve: (response: UltraTonResponse<T> | UltraTonStreamResponse) => void,
    reject: (err: unknown) => void,
  ): StreamRun<T> | undefined {
    // The caller may have aborted while the session was being acquired: do not open a stream for nobody.
    const { signal } = args.reqOpts;
    if (signal?.aborted) {
      reject(signal.reason);
      return undefined;
    }
    try {
      const stream = args.session.request(args.pseudoHeaders, hasBody(args.body) ? { endStream: false } : undefined);
      return new StreamRun<T>(env, args, stream, resolve, reject);
    } catch (err: unknown) {
      reject(env.orClosed(toNetworkError(err)));
      return undefined;
    }
  }

  start(): void {
    const { session, remainingMs, reqOpts, streaming } = this.#a;
    const stream = this.#stream;
    // Holds the session (and so the process) for as long as the stream lives; 'close' always fires, so it always lets go.
    this.#release = holdSession(session);
    stream.once("close", this.#release);
    this.#streamTimer = remainingMs > 0
      ? setTimeout(() => this.#expire(() => absoluteTimeout(reqOpts.timeoutMs)), remainingMs)
      : undefined;
    this.#unwatchGoaway = watchGoaway(session, this.#onGoaway);
    reqOpts.signal?.addEventListener("abort", this.#onAbort, { once: true });
    this.#armIdleTimer();

    stream.on("response", this.#onResponse);
    // Only a buffered response is read here: a streamed one is read by its consumer, and a 'data' listener would put
    // the stream in flowing mode and drop what nobody asked for yet.
    if (!streaming) stream.on("data", this.#onData);
    stream.on("end", this.#onEnd);
    stream.on("error", this.#onError);
    // Closed before a clean end and without an error event (e.g. the socket was destroyed): the response is lost.
    stream.on("close", this.#onClose);
    this.#send();
  }

  /** Gives the stream up (abort or timeout). A stream still waiting for the session to connect cannot close until
   * it does, which could be the OS connect timeout away: release the hold now so the process may exit, and drop
   * the session itself when nothing else uses it (it leaves the pool through its own 'close' handler). */
  #abandon = (): void => {
    const { session } = this.#a;
    this.#reader?.destroy();
    this.#stream.close(constants.NGHTTP2_CANCEL);
    this.#release();
    if (this.#stream.pending && heldStreams(session) === 0 && !session.destroyed) session.destroy();
  };

  /** A timeout may mean the connection itself is dead: the next request gets a new session instead of reusing this
   * one. Streams still on it keep draining. (An abort is the caller's choice and says nothing about the connection.) */
  #abandonOnTimeout(): void {
    this.#abandon();
    this.#env.retire(this.#a.session);
  }

  /** The budget or the idle timer ran out: the stream is given up with the error `make` builds. */
  #expire(make: () => Error): void {
    if (this.#settled) return;
    this.#settled = true;
    this.#cleanup();
    this.#abandonOnTimeout();
    this.#reject(make());
  }

  /** socketTimeoutMs: no bytes received for that long closes the stream (0 disables it). Reset by every chunk. */
  #armIdleTimer = (): void => {
    const { socketTimeoutMs } = this.#a.reqOpts;
    if (socketTimeoutMs <= 0) return;
    clearTimeout(this.#idleTimer);
    this.#idleTimer = setTimeout(() => this.#expire(() => idleTimeout(socketTimeoutMs)), socketTimeoutMs);
  };

  #onAbort = (): void => {
    if (this.#settled) return;
    this.#settled = true;
    this.#cleanup();
    this.#abandon();
    this.#reject(this.#a.reqOpts.signal!.reason);
  };

  // A GOAWAY whose last processed stream is below this one (or this one was not even sent yet): the server never
  // processed it (RFC 9113 6.8), so it is failed as refused, which is safe to retry. Node emits 'goaway' before
  // nghttp2 resets such streams, and on a GOAWAY with an error code it then destroys the session, failing every
  // stream alike with ERR_HTTP2_SESSION_ERROR: hence a watcher, not the stream's own error. A covered stream goes
  // on, and so does one already answered: a server that answers and then disowns the stream is not believed.
  #onGoaway = (lastStreamID: number): void => {
    const { id } = this.#stream;
    if (this.#settled || this.#statusCode !== undefined || (id !== undefined && id <= lastStreamID)) return;
    this.#settled = true;
    this.#cleanup();
    this.#abandon();
    this.#reject(this.#env.orClosed(refusedStream()));
  };

  /** Stops every timer and listener this stream armed; runs on every path that settles the promise. */
  #cleanup = (): void => {
    clearTimeout(this.#streamTimer);
    clearTimeout(this.#idleTimer);
    this.#a.reqOpts.signal?.removeEventListener("abort", this.#onAbort);
    this.#unwatchGoaway();
  };

  /** Settles with a failure that also cancels the stream. */
  #cancelWith(err: unknown): void {
    this.#settled = true;
    this.#cleanup();
    this.#stream.close(constants.NGHTTP2_CANCEL);
    this.#reject(err);
  }

  #onResponse = (headers: IncomingHttpHeaders): void => {
    if (this.#settled) return;
    // Before anything reads them, so a redirect hop's headers are bounded as a final response's are.
    if (headerListSize(headers) > MAX_HEADER_LIST_SIZE) return this.#cancelWith(headersTooLarge(MAX_HEADER_LIST_SIZE));
    this.#a.phases?.mark("response");
    this.#armIdleTimer();
    const status = Number(headers[":status"]);
    this.#statusCode = status;
    this.#responseHeaders = headers;
    if (this.#isFollowedRedirect(headers, status)) return this.#redirected(status);
    if (this.#a.pseudoHeaders[":method"] === "HEAD") return this.#headAnswered(status);
    if (this.#a.streaming) return this.#handOff(headers, status, this.#a.streaming);
    this.#startReader(headers);
  };

  /** A redirect that will be followed: its body is never read (a large one must not hit maxBodySize, nor be buffered for nothing). */
  #isFollowedRedirect(headers: IncomingHttpHeaders, status: number): boolean {
    const location = headers.location;
    return this.#a.reqOpts.maxRedirects > 0 && isReplayable(this.#a.body, status) && HTTP_CODES_REDIRECTS.has(status) && typeof location === "string" && Boolean(location);
  }

  /** End the stream at once, cleanly if the server sent no body, else cancelled. */
  #redirected(status: number): void {
    const stream = this.#stream;
    this.#settled = true;
    this.#cleanup();
    if (!stream.closed && !stream.destroyed) {
      stream.close(stream.endAfterHeaders ? constants.NGHTTP2_NO_ERROR : constants.NGHTTP2_CANCEL);
    }
    this.#resolve(this.#emptyResponse(status));
  }

  #emptyResponse(status: number): UltraTonResponse<T> {
    return createResponse<T>(status, this.#responseHeaders, Buffer.alloc(0), undefined, undefined, this.#a.reqOpts.discardBody ? 0 : undefined);
  }

  /** A HEAD has no body: nothing to read, the stream is closed. */
  #headAnswered(status: number): void {
    const { streaming } = this.#a;
    this.#settled = true;
    this.#cleanup();
    this.#stream.close();

    if (streaming) {
      const empty = new ReadableStream<Uint8Array>({ start: (controller) => controller.close() });
      return this.#resolve(createStreamResponse(status, this.#responseHeaders, empty, streaming.url, streaming.redirects));
    }
    this.#resolve(this.#emptyResponse(status));
  }

  /**
   * A stream hands the body over with the headers: timeoutMs covered the wait for them, and from here the body
   * stream runs its own idle timer, only while the consumer waits for data. The session hold is still released
   * on the stream's 'close', once the body is read, cancelled or failed.
   */
  #handOff(headers: IncomingHttpHeaders, status: number, streaming: NonNullable<StreamArgs["streaming"]>): void {
    this.#settled = true;
    this.#handedOff = true;
    this.#cleanup();
    this.#resolve(createStreamResponse(status, this.#responseHeaders, this.#bodyStream(headers, status, streaming), streaming.url, streaming.redirects));
  }

  #bodyStream(headers: IncomingHttpHeaders, status: number, streaming: NonNullable<StreamArgs["streaming"]>): ReadableStream<Uint8Array> {
    const { reqOpts, pseudoHeaders, session } = this.#a;
    const { socketTimeoutMs } = reqOpts;
    return createBodyStream({
      source: this.#stream,
      contentEncoding: headers["content-encoding"],
      decompress: reqOpts.decompress,
      maxBodySize: streaming.maxBodySize,
      declaredLength: declaredBodyLength(String(pseudoHeaders[":method"]), status, this.#responseHeaders),
      socketTimeoutMs,
      signal: reqOpts.signal,
      tooLarge: () => bodyTooLarge(streaming.maxBodySize),
      idle: () => idleTimeout(socketTimeoutMs),
      mapError: (err) => this.#bodyError ?? this.#env.orClosed(toNetworkError(networkCause(err))),
      // A stream ends normally even when its connection was lost or close() ran: judged as the buffered path does.
      verifyEnd: () => this.#verifyEnd(),
      // The response is complete while the upload may still be open: end the half-open stream now, not when the
      // consumer gets to the end, so a body nobody finishes reading cannot hold the session.
      onSourceEnd: (error) => stopUpload(this.#stream, error ? constants.NGHTTP2_CANCEL : constants.NGHTTP2_NO_ERROR),
      onSettled: (err) => {
        // As for a buffered response: a silent connection may be dead, so the next request gets a new one.
        if (err instanceof UltraTonNetworkTimeoutError) this.#env.retire(session);
      },
    });
  }

  #verifyEnd(): Error | undefined {
    if (this.#bodyError) return this.#bodyError;
    if (this.#env.closed()) return clientClosed();
    return this.#stream.aborted || wasReset(this.#stream) ? incompleteResponse() : undefined;
  }

  #startReader(headers: IncomingHttpHeaders): void {
    const { reqOpts } = this.#a;
    const { maxBodySize } = reqOpts;
    this.#reader = new BodyReader({
      maxBodySize,
      contentEncoding: headers["content-encoding"],
      decompress: reqOpts.decompress,
      discard: reqOpts.discardBody,
      tooLarge: () => bodyTooLarge(maxBodySize),
      // A decoding failure or a decoded overflow, reported after the chunk that caused it was taken.
      onError: (err) => {
        if (this.#settled) return;
        this.#cancelWith(err);
      },
    });
  }

  #onData = (chunk: Buffer): void => {
    if (this.#settled || !this.#reader) return;
    this.#armIdleTimer();
    try {
      this.#reader.write(chunk);
    } catch (err: unknown) {
      this.#cancelWith(err);
    }
  };

  #wireBytes(): number {
    return this.#reader?.wireBytes ?? 0;
  }

  // A response that ended without a status, on a stream that was reset or aborted, or with fewer or more bytes than
  // its content-length, is a lost response (incompleteResponse), not a successful one: resolving it would hand the
  // caller a statusless or truncated body.
  #declared(): number | undefined {
    const status = this.#statusCode;
    if (status === undefined || Number.isNaN(status)) return undefined;
    return declaredBodyLength(String(this.#a.pseudoHeaders[":method"]), status, this.#responseHeaders);
  }

  #onEnd = (): void => {
    if (this.#settled) return;
    this.#settled = true;
    this.#cleanup();
    const failure = this.#endFailure();
    if (failure !== undefined) return this.#failEnded(failure);
    // The server finished its response while the request body is still being written (writeFrom stops once
    // settled): the stream is half-open and would never close, holding the session (and the process) for good.
    // A complete response ends it cleanly; a failed one cancels.
    stopUpload(this.#stream, constants.NGHTTP2_NO_ERROR);
    this.#deliver(this.#statusCode as number);
  };

  /** Why a stream that ended is not a complete response; `undefined` when it is. */
  #endFailure(): unknown {
    // close() ends a stream whose body is still arriving with a clean NO_ERROR: that is not a complete response.
    if (this.#env.closed()) return clientClosed();
    const expected = this.#declared();
    if (expected !== undefined && this.#wireBytes() !== expected) return incompleteResponse();
    return this.#lostResponse() ? this.#env.orClosed(incompleteResponse()) : undefined;
  }

  #lostResponse(): boolean {
    const status = this.#statusCode;
    return this.#stream.aborted || wasReset(this.#stream) || status === undefined || Number.isNaN(status);
  }

  #failEnded(err: unknown): void {
    stopUpload(this.#stream, constants.NGHTTP2_CANCEL);
    this.#reader?.destroy();
    this.#reject(err);
  }

  #deliver(status: number): void {
    const reader = this.#reader;
    (reader ? reader.end() : Promise.resolve(Buffer.alloc(0))).then(
      // close() or an abort while the queued compressed bytes were still decoding wins, as it would mid-body.
      (data) => {
        const { signal, discardBody } = this.#a.reqOpts;
        if (signal?.aborted) return this.#reject(signal.reason);
        if (this.#env.closed()) return this.#reject(clientClosed());
        this.#resolve(createResponse<T>(status, this.#responseHeaders, data, undefined, undefined, discardBody ? (reader?.size ?? 0) : undefined));
      },
      this.#reject,
    );
  }

  #onError = (err: Error): void => {
    if (this.#settled) return;
    this.#settled = true;
    this.#cleanup();
    this.#reader?.destroy();
    this.#reject(this.#errorOutcome(err));
  };

  #errorOutcome(err: Error): unknown {
    // A body cut short of its content-length (nghttp2 resets such a stream itself) is the same incomplete response
    // HTTP/1 reports; the original error stays reachable as `cause`.
    const expected = this.#declared();
    if (expected !== undefined && this.#wireBytes() < expected) return this.#env.orClosed(incompleteResponse(err));
    // Reset with RST_STREAM REFUSED_STREAM before any answer: the server never processed it (RFC 9113 8.7).
    if (this.#statusCode === undefined && this.#stream.rstCode === constants.NGHTTP2_REFUSED_STREAM) return this.#env.orClosed(refusedStream(err));
    // Node's socket/TLS messages embed the resolved IP and port: map them to a code-only error.
    return this.#env.orClosed(toNetworkError(networkCause(err)));
  }

  #onClose = (): void => {
    if (this.#settled) return;
    this.#settled = true;
    this.#cleanup();
    this.#reader?.destroy();
    this.#reject(this.#env.orClosed(incompleteResponse()));
  };

  #send(): void {
    const { body } = this.#a;
    if (body instanceof StreamedBody) return this.#pump(body);
    // A plain view: its length and slices are the bytes', whatever properties the caller's Buffer has.
    this.#writeFrom(body && plainBytes(body), 0);
  }

  // Written one chunk at a time, each acknowledged write counting as activity: a large upload that is slower than
  // socketTimeoutMs but keeps moving is not idle. Node acknowledges a write once the data got through flow control
  // (queued writes are acknowledged all at once at the end, which would hide the progress), so the next chunk waits
  // for it. A stalled upload (the server stopped reading) stops acknowledging and times out.
  /**
   * The same, one chunk of the stream at a time. A failure before the response (the stream errored, went past a
   * limit) fails the request with that error; after it, or once the request is over, the upload just stops.
   */
  #pump(body: StreamedBody): void {
    const stream = this.#stream;
    body.pump(stream, () => {
      if (!this.#handedOff) this.#armIdleTimer();
    }).then(() => {
      this.#a.phases?.mark("sent");
      if (isAlive(stream)) stream.end();
    }, (err: unknown) => this.#bodyFailed(err));
  }

  #bodyFailed(err: unknown): void {
    // The request ending first (answered, aborted, timed out) reports its own outcome.
    if (isSinkClosed(err)) return;
    // The body's own failure ends the exchange with that error, even once the server started answering: the
    // response cannot complete without the body. A buffered response already resolved keeps its result; a
    // handed-off body fails with it (mapError and verifyEnd return it).
    this.#bodyError = asError(err);
    if (!this.#settled) return this.#giveUpOnBody(err);
    if (this.#handedOff && isAlive(this.#stream)) this.#stream.close(constants.NGHTTP2_CANCEL);
  }

  #giveUpOnBody(err: unknown): void {
    this.#settled = true;
    this.#cleanup();
    this.#abandon();
    this.#reject(err);
  }

  #writeFrom(body: Buffer | undefined, offset: number): void {
    const stream = this.#stream;
    if (body === undefined || offset >= body.length) {
      // On a session still connecting, this is queued: the time to the first byte counts from the connect then.
      this.#a.phases?.mark("sent");
      stream.end();
      return;
    }
    stream.write(body.subarray(offset, offset + BODY_CHUNK_BYTES), (err) => {
      if ((this.#settled && !this.#handedOff) || err || stream.destroyed) return;
      if (!this.#handedOff) this.#armIdleTimer();
      this.#writeFrom(body, offset + BODY_CHUNK_BYTES);
    });
  }
}

/** `auth` as the Basic authorization header it stands for (an explicit authorization header wins). */
function authAsHeader(options: ResolvedRequestOptions, reqOpts: SecureUltraTonRequestOptions): ResolvedRequestOptions {
  const headers = { ...reqOpts.headers };
  headers["authorization"] ??= basicAuthorization(reqOpts.auth!);
  return { ...options, headers, auth: undefined };
}

/** The pseudo-headers and the request's own, as they go on the wire. */
function requestHeaders(parsedUrl: URL, reqOpts: SecureUltraTonRequestOptions, body: Buffer | StreamedBody | undefined): OutgoingHttpHeaders {
  // reqOpts.headers is already lowercased and CRLF/pseudo-header checked.
  const safeHeaders: Record<string, string | string[] | undefined> = {
    ...reqOpts.headers,
  };

  // HTTP/2 has no connection-specific headers (RFC 9113 8.2.2) and node refuses to send them, which would fail
  // the request with a misleading network error: drop them, on every request. `te` may only be `trailers`.
  for (const name of HOP_BY_HOP_HEADERS) delete safeHeaders[name];
  if (safeHeaders["te"] !== "trailers") delete safeHeaders["te"];

  // The body dictates the framing (see frameBody); HTTP/2 has no chunked transfer-encoding.
  frameBody(safeHeaders, body, false);

  const method = (reqOpts.method || "GET").toUpperCase();

  return {
    ":method": method,
    ":path": parsedUrl.pathname + parsedUrl.search,
    ":authority": parsedUrl.host,
    ...safeHeaders,
  };
}

const streamingOf = (
  stream: { maxBodySize?: number } | undefined,
  reqOpts: SecureUltraTonRequestOptions,
  url: string,
  redirects: readonly UltraTonRedirect[],
) => stream && { maxBodySize: stream.maxBodySize ?? reqOpts.maxBodySize, url, redirects: redirects.length > 0 ? redirects : NO_REDIRECTS };

const mayFollow = (body: Buffer | StreamedBody | undefined, status: number, reqOpts: SecureUltraTonRequestOptions): boolean =>
  isReplayable(body, status) && reqOpts.maxRedirects > 0;

/** Where a response sends the request next, when that redirect is followed. */
function followedRedirect(response: { statusCode: number; headers: IncomingHttpHeaders }, body: Buffer | StreamedBody | undefined, reqOpts: SecureUltraTonRequestOptions): string | undefined {
  const { statusCode } = response;
  const location = response.headers.location;
  // A streamed body cannot be sent again: a 307/308 is returned to the caller instead of being followed.
  if (!statusCode || !HTTP_CODES_REDIRECTS.has(statusCode)) return undefined;
  if (typeof location !== "string" || !location) return undefined;
  return mayFollow(body, statusCode, reqOpts) ? location : undefined;
}

/** The hop as the response reports it among its redirects. */
const redirectRecord = (parsedUrl: URL, response: { statusCode: number; headers: IncomingHttpHeaders }, reqOpts: SecureUltraTonRequestOptions) =>
  Object.freeze(reqOpts.redirectHopHeaders
    ? { url: parsedUrl.href, statusCode: response.statusCode, headers: responseHeaders(response.headers) }
    : { url: parsedUrl.href, statusCode: response.statusCode });

/**
 * A buffered response is built without its URL in #executeStream; the stream one already carries it.
 * The last hop: nothing is pushed after this, so the list is frozen as it is.
 */
function finalResponse<R extends UltraTonResponse<any> | UltraTonStreamResponse>(response: R, stream: unknown, url: string, redirects: UltraTonRedirect[]): R {
  Object.freeze(redirects);
  return stream ? response : Object.assign(response, { url, redirected: redirects.length > 0, redirects: redirects.length > 0 ? redirects : NO_REDIRECTS });
}

/** The HTTP/2 engine behind `UltraTonClient({ http2: true })`. Not public: the client validates and merges the options. */
export class Http2Engine {
  readonly #sessionManager: Http2SessionManager;
  readonly #env: StreamEnv;
  #closed = false;

  /**
   * @param sessionManager - The client's own session pool (built with its `tls`), or the one injected by tests
   *   through `kSessionManager`. Never shared between clients.
   */
  constructor(sessionManager: Http2SessionManager) {
    this.#sessionManager = sessionManager;
    this.#env = {
      closed: () => this.#closed,
      orClosed: (err) => this.#orClosed(err),
      retire: (session) => sessionManager.retire(session),
    };
  }

  /** Closes every pooled session (in-flight streams on them fail) and refuses any later request. */
  public close(): void {
    this.#closed = true;
    this.#sessionManager.closeAll();
  }

  /** A failure caused by close() reports the closed client, not the reset or cancel it caused. */
  #orClosed(err: unknown): unknown {
    return this.#closed ? clientClosed() : err;
  }

  /**
   * @param options - Already validated, serialized (`json`) and merged with the client defaults by `UltraTonClient`.
   * @param timings - Where each hop records its phases; only while someone listens to the diagnostics events.
   */
  public async request<T = unknown>(targetUrl: string, options: ResolvedRequestOptions, stream?: undefined, timings?: TimingsCollector): Promise<UltraTonResponse<T>>;
  public async request(targetUrl: string, options: ResolvedRequestOptions, stream: { maxBodySize?: number }, timings?: TimingsCollector): Promise<UltraTonStreamResponse>;
  public async request<T = unknown>(
    targetUrl: string,
    options: ResolvedRequestOptions,
    stream?: { maxBodySize?: number },
    timings?: TimingsCollector,
  ): Promise<UltraTonResponse<T> | UltraTonStreamResponse> {
    // One clock for the whole redirect chain: timeoutMs is a budget shared by every hop.
    const startTime = Date.now();
    let currentUrl = targetUrl;
    // Validate before touching the network: invalid input must fail without connecting.
    let currentOptions: ResolvedRequestOptions = options;
    // The hops followed so far, as the response reports them.
    const redirects: UltraTonRedirect[] = [];
    let reqOpts = this.#buildRequestOptions(currentOptions);
    // Before connecting: a buffered body over maxRequestBodySize throws here, a streamed one as it is read.
    limitRequestBody(currentOptions.body, reqOpts.maxRequestBodySize);

    // `auth` has no HTTP/2 equivalent of node:http's option, so it becomes a Basic authorization header like there (an
    // explicit authorization header wins). Moving it into the headers is what lets a cross-origin redirect strip it.
    if (reqOpts.auth) {
      currentOptions = authAsHeader(currentOptions, reqOpts);
      reqOpts = this.#buildRequestOptions(currentOptions);
    }

    while (true) {
      const parsedUrl = this.#hopTarget(currentUrl, reqOpts);
      // DNS and the pool wait run under the same budget as the stream: a nameserver that never answers must not
      // outlive timeoutMs. The budget left here is what bounds session acquisition; it is measured again below.
      const phases = timings?.hop();
      const session = await this.#hopSession(parsedUrl.origin, reqOpts, startTime, phases);

      const pseudoHeaders = requestHeaders(parsedUrl, reqOpts, currentOptions.body);

      // Measured again after getSession, so DNS resolution and pool wait are already charged to the budget.
      // The TCP/TLS connect runs inside the stream and is bounded by the same remaining budget.
      const remainingMs = remainingBudget(reqOpts.timeoutMs, startTime);

      const response = await this.#executeStream<T>(
        session,
        pseudoHeaders,
        currentOptions.body,
        remainingMs,
        reqOpts,
        streamingOf(stream, reqOpts, currentUrl, redirects),
        phases,
      );

      const location = followedRedirect(response, currentOptions.body, reqOpts);
      if (location === undefined) return finalResponse(response, stream, currentUrl, redirects);
      const next = followRedirect(response.statusCode, location, parsedUrl, currentOptions, reqOpts, redirects.length, this.#sessionManager.allowPlainHttp);
      redirects.push(redirectRecord(parsedUrl, response, reqOpts));
      currentUrl = next.url;
      currentOptions = next.options;
      reqOpts = this.#buildRequestOptions(currentOptions);
    }
  }

  /** The checks every hop passes before anything is resolved or opened: a closed engine, an aborted signal (its reason, an AbortError when it had none, is thrown) and the URL. */
  #hopTarget(currentUrl: string, reqOpts: SecureUltraTonRequestOptions): URL {
    if (this.#closed) throw clientClosed();
    reqOpts.signal?.throwIfAborted();
    return parseSafeUrl(currentUrl, undefined, this.#sessionManager.allowPlainHttp);
  }

  async #hopSession(
    origin: string,
    reqOpts: SecureUltraTonRequestOptions,
    startTime: number,
    phases: HopTimings | undefined,
  ): Promise<ClientHttp2Session> {
    let session: ClientHttp2Session;
    try {
      session = await this.#acquireSession(
        origin,
        reqOpts,
        remainingBudget(reqOpts.timeoutMs, startTime),
        phases,
      );
    } catch (err: unknown) {
      throw this.#orClosed(err);
    }
    // close() ran while DNS or the connect was pending: the session just pooled would outlive it.
    if (this.#closed) {
      this.#sessionManager.closeAll();
      throw clientClosed();
    }
    return session;
  }

  /**
   * Gets a session, giving up with the same error as the stream timer once `remainingMs` is spent.
   * The timer lives only as long as this call and is cleared on every path.
   */
  async #acquireSession(
    origin: string,
    reqOpts: SecureUltraTonRequestOptions,
    remainingMs: number,
    phases: HopTimings | undefined,
  ): Promise<ClientHttp2Session> {
    const callerSignal = reqOpts.signal;
    if (remainingMs <= 0) {
      return this.#sessionManager.getSession(
        origin,
        undefined,
        reqOpts.permitReservedIps,
        callerSignal,
        phases,
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort(
        absoluteTimeout(reqOpts.timeoutMs),
      );
    }, remainingMs);
    try {
      return await this.#sessionManager.getSession(
        origin,
        undefined,
        reqOpts.permitReservedIps,
        // Whichever fires first: the budget or the caller. The rejection carries that signal's own reason.
        callerSignal
          ? AbortSignal.any([controller.signal, callerSignal])
          : controller.signal,
        phases,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  /** Runs the request options through the same firewall as the HTTP/1 engine, plus the HTTP/2-only `host` rule. */
  #buildRequestOptions(
    options: ResolvedRequestOptions,
  ): SecureUltraTonRequestOptions {
    const safe = buildSafeRequestOptions(options);
    // RFC 9113 8.3.1: a host header must not differ from :authority, which comes from the URL.
    if (safe.headers && Object.hasOwn(safe.headers, "host")) {
      throw new TypeError(
        "UltraTon: The 'host' header cannot be set on HTTP/2 requests; it is derived from the URL.",
      );
    }
    return safe;
  }

  #executeStream<T = unknown>(
    session: ClientHttp2Session,
    pseudoHeaders: OutgoingHttpHeaders,
    body: Buffer | StreamedBody | undefined,
    remainingMs: number,
    reqOpts: SecureUltraTonRequestOptions,
    streaming?: { maxBodySize: number; url: string; redirects: readonly UltraTonRedirect[] },
    phases?: HopTimings,
  ): Promise<UltraTonResponse<T> | UltraTonStreamResponse> {
    return new Promise((resolve, reject) => {
      StreamRun.open<T>(this.#env, { session, pseudoHeaders, body, remainingMs, reqOpts, streaming, phases }, resolve, reject)?.start();
    });
  }
}
