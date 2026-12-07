import zlib from 'node:zlib';
import { finished, pipeline, Transform, type Readable } from 'node:stream';
import { SecureHttpError, UltraTonNetworkError } from '../errors.ts';
import { incompleteResponse } from './response.ts';
import { atLeastFixed, NODE_OCT_2026_FIXES } from './node-release.ts';

/**
 * Whether this Node's Brotli decoder is safe to feed a server's bytes. Lines after 26 carry the fix; 23 and 25 are
 * end-of-life and never got it; a prerelease (`27.0.0-rc.1`, a nightly) may predate it, so it counts as unsafe. On an unsafe one, br is neither requested nor decoded (see CODINGS): a body a server
 * sends as br anyway comes back raw, as any coding this runtime cannot decode does.
 */
export function hasSafeBrotli(version: string = process.versions.node): boolean {
    return atLeastFixed(NODE_OCT_2026_FIXES, version);
}

const BROTLI = hasSafeBrotli();

/** The content-codings the reader decodes: br only on a Node whose decoder is fixed (see hasSafeBrotli). */
const CODINGS = new Set(BROTLI ? ['gzip', 'x-gzip', 'deflate', 'br'] : ['gzip', 'x-gzip', 'deflate']);

/**
 * A fresh decoder for a coding in CODINGS. A switch rather than a lookup table: no header value ever selects the
 * function that gets called.
 */
function createDecoder(coding: string): Transform {
    switch (coding) {
        case 'gzip':
        case 'x-gzip':
            return zlib.createGunzip();
        // ponytail: zlib-wrapped deflate only (RFC 9110). Raw deflate from very old servers fails as Z_DATA_ERROR; sniff
        // the first byte (inflate vs inflateRaw) if one ever matters.
        case 'deflate':
            return zlib.createInflate();
        // Brotli's ring buffer can take up to 16 MiB per layer whatever maxBodySize is; zlib has no knob to lower it.
        case 'br':
            return zlib.createBrotliDecompress();
        default:
            throw new Error(`UltraTon: No decoder for content-coding '${JSON.stringify(coding).slice(1, -1)}'.`);
    }
}

// ponytail: no zstd yet. Node's decoder resolves a truncated frame without an error (a partial body would pass as
// complete) and its default window lets a few bytes allocate 128 MiB. Add it with ZSTD_d_windowLogMax 23 (RFC 9659)
// once a cut frame can be detected.

/** The accept-encoding sent by default: every coding the reader decodes. */
export const ACCEPT_ENCODING = BROTLI ? 'gzip, deflate, br' : 'gzip, deflate';

/** Each layer is another decompression to bound; two cover every real server (e.g. "gzip, br"). */
const MAX_LAYERS = 2;

/**
 * The codings to undo, in decoding order (the reverse of the header's), or an error. `identity` is skipped. A coding
 * this runtime cannot decode leaves the whole body raw, as fetch does.
 */
function codingsFor(header: string | string[] | undefined): string[] | Error {
    if (header === undefined) return [];
    const codings = (Array.isArray(header) ? header.join(',') : header)
        .split(',')
        .map(coding => coding.trim().toLowerCase())
        .filter(coding => coding !== '' && coding !== 'identity');
    if (codings.some(coding => !CODINGS.has(coding))) return [];
    if (codings.length > MAX_LAYERS) {
        return new SecureHttpError(`UltraTon: Response has more than ${MAX_LAYERS} content-encodings.`, { code: 'ERR_ULTRATON_CONTENT_ENCODING' });
    }
    return codings.reverse();
}

const decodeError = (err: unknown) => {
    const code = (err as NodeJS.ErrnoException | undefined)?.code ?? 'UNKNOWN';
    return new UltraTonNetworkError(`UltraTon: Response body could not be decoded (${code}).`, { code, cause: err });
};

/**
 * Chunks shorter than this are copied into a block rather than kept as views. A kept view costs ~100 bytes of heap (2.5 %
 * at this size) and may hold the read buffer it came from; copying every chunk would copy each body twice (2x the time
 * of a body read in 1-4 KiB chunks), so ordinary chunks of a few KiB and up are kept as they are.
 */
const COPY_BELOW = 4 * 1024;
/** The block small chunks are copied into, at most. */
const BLOCK_SIZE = 64 * 1024;

/**
 * Passes chunks on to `emit`, copying the small ones into blocks first: a server sending a body one byte per chunk
 * (chunked encoding, DATA frames) would otherwise leave one Buffer view per byte, each holding ~100 bytes of heap and
 * the socket's whole read buffer, so `maxBodySize` would bound the bytes but not the memory. One small chunk is held as
 * it is until a second comes, so a small body in one chunk is never copied. The first block is COPY_BELOW bytes and
 * each next one twice the last, up to BLOCK_SIZE: a body that stalls after a few bytes holds a few KiB, not 64.
 */
class Coalescer {
    readonly #blockSize: number;
    readonly #emit: (chunk: Buffer) => void;
    #pending: Buffer | undefined;
    #block: Buffer | undefined;
    #used = 0;
    /** The size of the next block allocated. */
    #nextSize: number;

    constructor(limit: number, emit: (chunk: Buffer) => void) {
        this.#blockSize = Math.max(1, Math.min(BLOCK_SIZE, limit));
        this.#nextSize = Math.min(COPY_BELOW, this.#blockSize);
        this.#emit = emit;
    }

    /** The bytes taken and not passed on yet. */
    get held(): number {
        return (this.#pending?.length ?? 0) + this.#used;
    }

    add(chunk: Buffer): void {
        if (chunk.length >= COPY_BELOW) {
            this.flush();
            return this.#emit(chunk);
        }
        if (this.#pending === undefined && this.#used === 0) {
            this.#pending = chunk;
            return;
        }
        this.#copyPending();
        this.#copy(chunk);
    }

    /** Passes on what is held: the small chunk as it is, or a copy of the block's bytes (the block is reused). */
    flush(): void {
        const pending = this.#pending;
        this.#pending = undefined;
        if (pending) this.#emit(pending);
        if (this.#used === 0) return;
        const bytes = Buffer.from(this.#block!.subarray(0, this.#used));
        this.#used = 0;
        this.#emit(bytes);
    }

    #copyPending(): void {
        const pending = this.#pending;
        this.#pending = undefined;
        if (pending) this.#copy(pending);
    }

    /** Copies `chunk` into the block; a full block is passed on as it is and the rest goes into a new, larger one. */
    #copy(chunk: Buffer): void {
        const block = (this.#block ??= Buffer.allocUnsafeSlow(this.#nextSize));
        const copied = chunk.copy(block, this.#used);
        this.#used += copied;
        if (this.#used < block.length) return;
        this.#block = undefined;
        this.#used = 0;
        this.#nextSize = Math.min(this.#blockSize, this.#nextSize * 2);
        this.#emit(block);
        if (copied < chunk.length) this.#copy(chunk.subarray(copied));
    }
}

interface CoalescingStageOptions {
    /** The error a chunk fails the stage with (a limit), if any. */
    readonly check: (chunk: Buffer) => Error | undefined;
    /** The error the end fails the stage with (a cut body), if any. */
    readonly end?: () => Error | undefined;
    /** Told of the stage's own failure before it is raised. */
    readonly onFail: (err: Error) => void;
}

/**
 * A stage of a streamed body that coalesces small chunks as BodyReader does, so an unread stream holds blocks rather
 * than one Buffer per byte. What it took is passed on once the current burst of chunks is over (one socket read, one
 * batch of frames): a small chunk is never held back for the next one. Backpressure is kept: once the readable side is
 * full, a chunk is passed on at once, so the Transform holds the write; and the writable side queues at most 16 chunks
 * (objectMode), not 16 KiB of 1-byte chunks.
 */
class CoalescingStage extends Transform {
    readonly #o: CoalescingStageOptions;
    readonly #coalescer = new Coalescer(BLOCK_SIZE, chunk => { this.push(chunk); });
    #scheduled = false;

    constructor(o: CoalescingStageOptions) {
        super({ writableObjectMode: true, writableHighWaterMark: 16 });
        this.#o = o;
    }

    override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: (err?: Error | null) => void): void {
        const err = this.#o.check(chunk);
        if (err) return this.#fail(callback, err);
        this.#coalescer.add(chunk);
        if (this.readableLength >= this.readableHighWaterMark) this.#coalescer.flush();
        else this.#schedule();
        callback();
    }

    override _flush(callback: (err?: Error | null) => void): void {
        this.#coalescer.flush();
        const err = this.#o.end?.();
        if (err) return this.#fail(callback, err);
        callback();
    }

    #fail(callback: (err: Error) => void, err: Error): void {
        this.#o.onFail(err);
        callback(err);
    }

    /** Passes on what is held once the current burst is over (setImmediate: HTTP/2 frames each run their own tick). */
    #schedule(): void {
        if (this.#scheduled || this.#coalescer.held === 0) return;
        this.#scheduled = true;
        setImmediate(() => {
            this.#scheduled = false;
            if (!this.destroyed) this.#coalescer.flush();
        });
    }
}

export interface BodyReaderOptions {
    readonly maxBodySize: number;
    readonly contentEncoding: string | string[] | undefined;
    readonly decompress: boolean;
    /** The engine's own "body too large" error. */
    readonly tooLarge: () => Error;
    /** Called once when decoding fails or overflows asynchronously; the engine cancels the response. */
    readonly onError: (err: Error) => void;
    /** Count the decoded bytes and keep none (`discardBody`): end() resolves with an empty Buffer, `size` says how many. */
    readonly discard?: boolean;
}

/**
 * Collects one response body for both engines, decoding its content-encoding on the fly. `maxBodySize` bounds the
 * bytes on the wire and, separately, the decoded bytes, counted chunk by chunk as zlib produces them: a decompression
 * bomb stops at the limit and never reaches memory whole. `wireBytes` is what the content-length check compares.
 */
export class BodyReader {
    wireBytes = 0;
    readonly #options: BodyReaderOptions;
    readonly #codings: string[];
    readonly #chunks: Buffer[] = [];
    /** The decoded bytes on their way to #chunks (unused with `discard`). */
    readonly #kept: Coalescer;
    /** The wire bytes on their way to the first decoder: one write per block, not one per chunk. */
    #input?: Coalescer;
    #size = 0;
    #error?: Error;
    /** Too many content-encodings: reported only if a body actually arrives, so a 204/304/HEAD still resolves. */
    #codingError?: Error;
    #destroyed = false;
    #first?: Transform;
    #done?: Promise<void>;

    constructor(options: BodyReaderOptions) {
        this.#options = options;
        this.#kept = new Coalescer(options.maxBodySize, chunk => this.#chunks.push(chunk));
        const codings = options.decompress ? codingsFor(options.contentEncoding) : [];
        this.#codings = codings instanceof Error ? [] : codings;
        if (codings instanceof Error) this.#codingError = codings;
    }

    /** The decoded bytes taken so far, kept or not. */
    get size(): number {
        return this.#size;
    }

    /** The decoded bytes held in memory now: `size` without `discard`, 0 with it. */
    get keptBytes(): number {
        return this.#chunks.reduce((sum, chunk) => sum + chunk.length, this.#kept.held);
    }

    /** The error the body failed with, if any. */
    get error(): Error | undefined {
        return this.#error;
    }

    /**
     * Takes one chunk off the wire.
     * @throws The reader's error: too many content-encodings, or `maxBodySize` exceeded (wire or undecoded bytes).
     */
    write(chunk: Buffer): void {
        if (this.#codingError) this.#error ??= this.#codingError;
        if (this.#error) throw this.#error;
        this.wireBytes += chunk.length;
        if (this.wireBytes > this.#options.maxBodySize) throw this.#fail(this.#options.tooLarge());
        if (this.#codings.length === 0) {
            if (!this.#collect(chunk)) throw this.#error;
            return;
        }
        (this.#input ??= this.#startInput()).add(chunk);
    }

    /**
     * The whole decoded body, once the wire has ended.
     * @throws The reader's error, including a compressed body that is corrupt or cut short.
     */
    async end(): Promise<Buffer> {
        if (this.#destroyed) throw this.#error ?? new Error('UltraTon: BodyReader used after destroy().');
        // A failed decoder is destroyed: nothing more is written to it.
        if (this.#error) throw this.#error;
        await this.#endDecoding();
        if (this.#error) throw this.#error;
        this.#kept.flush();
        // With `discard` nothing was kept: concat's length would pad an empty list with zeros.
        return this.#options.discard ? Buffer.alloc(0) : Buffer.concat(this.#chunks, this.#size);
    }

    /** Frees the decoders of a response the engine gave up (abort, timeout); reports nothing. */
    destroy(): void {
        this.#destroyed = true;
        this.#first?.destroy();
    }

    #collect(chunk: Buffer): boolean {
        this.#size += chunk.length;
        if (this.#size > this.#options.maxBodySize) {
            this.#fail(this.#options.tooLarge());
            return false;
        }
        if (!this.#options.discard) this.#kept.add(chunk);
        return true;
    }

    /** Writes what is held for the first decoder, ends it and waits for the last decoded bytes; nothing to do for identity. */
    async #endDecoding(): Promise<void> {
        if (!this.#first) return;
        this.#input!.flush();
        this.#first.end();
        await this.#done;
    }

    /** The first decoder, fed through a Coalescer: a 1-byte write would queue ~100 bytes of heap in zlib. */
    #startInput(): Coalescer {
        const first = (this.#first = this.#start());
        return new Coalescer(this.#options.maxBodySize, chunk => first.write(chunk));
    }

    #fail(err: Error): Error {
        this.#error ??= err;
        this.#first?.destroy();
        return this.#error;
    }

    /** The decoding chain createBodyStream uses too: its last stage already holds the decoded bytes to maxBodySize. */
    #start(): Transform {
        const chain = decodingChain(this.#codings, this.#options);
        const { stages } = chain;
        stages[stages.length - 1].on('data', (chunk: Buffer) => {
            if (this.#error || this.#destroyed) return;
            this.#size += chunk.length;
            // Decoded bytes are counted either way; with `discard` none is kept (as in #collect).
            if (!this.#options.discard) this.#kept.add(chunk);
        });
        this.#done = new Promise<void>(resolve => {
            pipeline(stages, (err?: Error | null) => {
                if (err && !this.#error && !this.#destroyed) this.#options.onError(this.#fail(chain.isDecodeError(err) ? decodeError(err) : err));
                resolve();
            });
        });
        return stages[0];
    }
}

/** The decoding stages of a body, shared by both readers. See decodingChain. */
export interface DecodingChain {
    /** The decoders (decoding order), then a stage holding the decoded bytes to maxBodySize: pipe the wire bytes in. */
    readonly stages: Transform[];
    /** Records an error that happened before the chain (the source, the wire stage): it is never a decoding failure. */
    readonly upstreamFailed: (err: unknown) => void;
    /** Whether `err` is a decoder's own failure (map it with decodeError), not an error a decoder only passed on. */
    readonly isDecodeError: (err: unknown) => boolean;
}

/**
 * The decoders for `codings` and a last stage bounding the decoded bytes. When one stage of a pipeline fails, the
 * pipeline destroys every other stage with that same error and a decoder re-emits it: so only the first error seen, if
 * a decoder raised it, is a decoding failure. A body limit or a lost connection keeps its own class and code.
 */
export function decodingChain(
    codings: readonly string[],
    o: { readonly maxBodySize: number; readonly tooLarge: () => Error },
    coalesce = false,
): DecodingChain {
    let first: { err: unknown; fromDecoder: boolean } | undefined;
    const note = (err: unknown, fromDecoder: boolean) => { first ??= { err, fromDecoder }; };
    const decoders = codings.map(coding => {
        const decoder = createDecoder(coding);
        // A premature close is the pipeline's own error for a stage that ended without an error or an end (a source
        // closed mid-body): zlib never raises it.
        decoder.on('error', (err: NodeJS.ErrnoException) => note(err, err.code !== 'ERR_STREAM_PREMATURE_CLOSE'));
        return decoder;
    });
    let size = 0;
    const check = (chunk: Buffer): Error | undefined => {
        size += chunk.length;
        return size <= o.maxBodySize ? undefined : o.tooLarge();
    };
    // A decoder's output is coalesced too when asked (a streamed body): what a decoder emits per write is not bounded by the input's coalescing.
    const bounded = coalesce ? new CoalescingStage({ check, onFail: err => note(err, false) }) : boundedStage(check, err => note(err, false));
    return {
        stages: [...decoders, bounded],
        upstreamFailed: err => note(err, false),
        isDecodeError: err => first !== undefined && first.fromDecoder && first.err === err,
    };
}

/** The last stage of a buffered body's chain: passes chunks on as they are, failing past the limit. */
function boundedStage(check: (chunk: Buffer) => Error | undefined, onFail: (err: Error) => void): Transform {
    return new Transform({
        transform(chunk: Buffer, _encoding, callback) {
            const err = check(chunk);
            if (!err) return callback(null, chunk);
            onFail(err);
            callback(err);
        },
    });
}

export interface BodyStreamOptions {
    /** The response as it comes off the wire: an IncomingMessage (HTTP/1) or a ClientHttp2Stream (HTTP/2). */
    readonly source: Readable;
    readonly contentEncoding: string | string[] | undefined;
    readonly decompress: boolean;
    readonly maxBodySize: number;
    /** The content-length the wire bytes must match, if the response promised one (see declaredBodyLength). */
    readonly declaredLength: number | undefined;
    readonly socketTimeoutMs: number;
    readonly signal: AbortSignal | undefined;
    readonly tooLarge: () => Error;
    readonly idle: () => Error;
    /** Maps an error (socket, stream reset, a limit) to what the caller sees; a closed client wins over all of them. */
    readonly mapError: (err: unknown) => unknown;
    /** Called once when the body ended (no argument) or failed (the error the caller got); not on a cancel. */
    readonly onSettled?: (err?: unknown) => void;
    /**
     * Judged the moment the source ends, before any of it is handed on: an error when that end was not a complete
     * response (an HTTP/2 stream ends normally even when its connection was lost or the client closed). Called once.
     */
    readonly verifyEnd?: () => Error | undefined;
    /** Called once when the source has ended, with verifyEnd's verdict (an HTTP/2 upload still open can be ended then). */
    readonly onSourceEnd?: (error: Error | undefined) => void;
}

/** What is known of a body stream: its wire source (see whenSourceDone), and how to give it up (see trackedBody). */
export interface TrackedBody {
    readonly source: Readable | undefined;
    /** Gives the body up as its cancel() does (the connection closed, the HTTP/2 stream reset), without referring to it. */
    readonly abandon: () => void;
    /**
     * Whether the engine refers to the stream for as long as its connection is open (createBodyStream's own): it is
     * then never garbage collected before the server closes, and a FinalizationRegistry must watch another object.
     */
    readonly engineHeld: boolean;
}

/** Each body createBodyStream returned, or that wraps one (trackWrapper). */
const tracked = new WeakMap<ReadableStream<Uint8Array>, TrackedBody>();

/**
 * Calls `listener` once the wire source of `body` (a stream createBodyStream returned) has ended, failed or closed:
 * its connection (HTTP/1) or stream (HTTP/2) is then free, whatever is still buffered for the consumer. Does nothing
 * for any other stream.
 */
export function whenSourceDone(body: ReadableStream<Uint8Array>, listener: () => void): void {
    const source = tracked.get(body)?.source;
    if (source) finished(source, { writable: false }, () => listener());
}

/**
 * What is known of `body`, for a FinalizationRegistry (which may not hold the stream it watches) to give it up once
 * it is garbage collected unread. `undefined` for a stream that neither createBodyStream nor trackWrapper made.
 */
export function trackedBody(body: ReadableStream<Uint8Array>): TrackedBody | undefined {
    return tracked.get(body);
}

/** Records `wrapper`, a stream built around `inner` that no engine refers to: abandoning it abandons `inner`, then runs `also`. */
export function trackWrapper(wrapper: ReadableStream<Uint8Array>, inner: ReadableStream<Uint8Array>, also: () => void): void {
    const innerAbandon = tracked.get(inner)?.abandon;
    tracked.set(wrapper, {
        source: undefined,
        engineHeld: false,
        abandon: () => {
            innerAbandon?.();
            also();
        },
    });
}

/**
 * The body of a streamed response, with the same limits as a buffered one: wire bytes and decoded bytes bounded by
 * `maxBodySize`, a body cut short of its content-length or a corrupt compressed body failing the stream (never ending it
 * cleanly), the signal's reason on abort. Backpressure reaches the socket (HTTP/1) or the flow-control window (HTTP/2).
 * `socketTimeoutMs` only runs while the consumer is waiting for data (highWaterMark 0 on the web stream; the Node stages
 * in between still read a few tens of KiB ahead), so a slow consumer never times out the server, while a server that
 * goes silent mid-body does. Cancelling it destroys the
 * source: the socket is closed or the HTTP/2 stream reset.
 */
export function createBodyStream(o: BodyStreamOptions): ReadableStream<Uint8Array> {
    const codings = o.decompress ? codingsFor(o.contentEncoding) : [];
    const codingError = codings instanceof Error ? codings : undefined;
    const decoders = codingError ? [] : (codings as string[]);
    // The wire stage coalesces; the decoded output is coalesced again when there is a decoder.
    const chain = decodingChain(decoders, o, decoders.length > 0);
    let wireBytes = 0;
    // Registered before the pipeline's own listeners, so the verdict exists by the time the wire stage flushes, and a
    // source error is known not to be a decoding failure before the pipeline hands it to the decoders.
    let endVerdict: Error | undefined;
    o.source.once('end', () => {
        endVerdict = o.verifyEnd?.();
        o.onSourceEnd?.(endVerdict);
    });
    o.source.on('error', chain.upstreamFailed);
    const wire = new CoalescingStage({
        check: (chunk) => {
            if (codingError) return codingError;
            wireBytes += chunk.length;
            return wireBytes > o.maxBodySize ? o.tooLarge() : undefined;
        },
        end: () => {
            if (endVerdict) return endVerdict;
            return o.declaredLength !== undefined && wireBytes !== o.declaredLength ? incompleteResponse() : undefined;
        },
        onFail: chain.upstreamFailed,
    });
    // Errors reach the consumer through the iterator; the callback only drops the abort listener once every stage is done.
    const out = pipeline([o.source, wire, ...chain.stages], () => stopListening()) as unknown as Transform;
    const iterator = out[Symbol.asyncIterator]() as AsyncIterator<Buffer>;

    let settled = false;
    // A failure this function forced (abort, idle): it wins over whatever error the teardown produces.
    let forced: { error: unknown } | undefined;
    const stopListening = () => o.signal?.removeEventListener('abort', onAbort);
    const settle = (err?: unknown) => {
        if (settled) return;
        settled = true;
        stopListening();
        o.onSettled?.(err);
    };
    const force = (error: unknown) => {
        forced ??= { error };
        out.destroy();
    };
    const onAbort = () => force(o.signal!.reason);
    if (o.signal?.aborted) onAbort();
    else o.signal?.addEventListener('abort', onAbort, { once: true });

    const toCaller = (err: unknown) => {
        if (forced) return forced.error;
        // mapError keeps SecureHttpErrors as they are, unless the client was closed: then that is the reason.
        return o.mapError(chain.isDecodeError(err) ? decodeError(err) : err);
    };
    const whileWaiting = <V>(next: Promise<V>): Promise<V> => {
        if (o.socketTimeoutMs <= 0) return next;
        let timer: NodeJS.Timeout | undefined;
        const idle = new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
                force(o.idle());
                reject(forced!.error);
            }, o.socketTimeoutMs);
        });
        return Promise.race([next, idle]).finally(() => clearTimeout(timer));
    };

    const body = new ReadableStream<Uint8Array>({
        async pull(controller) {
            try {
                const next = await whileWaiting(iterator.next());
                if (next.done) {
                    settle();
                    controller.close();
                } else {
                    controller.enqueue(next.value);
                }
            } catch (err: unknown) {
                const error = toCaller(err);
                settle(error);
                controller.error(error);
            }
        },
        cancel: () => abandon(),
    }, { highWaterMark: 0 });
    // Refers to the pipeline, never to `body`: it can be called once `body` itself is garbage collected.
    const abandon = () => {
        settled = true;
        stopListening();
        forced ??= { error: undefined };
        out.destroy();
    };
    tracked.set(body, { source: o.source, abandon, engineHeld: true });
    return body;
}
