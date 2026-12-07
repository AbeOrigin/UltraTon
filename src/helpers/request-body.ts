import { Readable } from 'node:stream';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';
import { requestBodyLength, requestBodyTooLarge } from '../errors.ts';

const TypedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype) as object;
const typedArrayGetter = (name: string) => Object.getOwnPropertyDescriptor(TypedArrayPrototype, name)!.get!;
const BYTE_LENGTH = typedArrayGetter('byteLength');
const BYTE_OFFSET = typedArrayGetter('byteOffset');
const BUFFER = typedArrayGetter('buffer');

/**
 * The real size of `bytes`, read by the typed array's own getter: a `length` or `byteLength` property the caller set on
 * the object cannot change it (a Buffer claiming 0 bytes would go out with `content-length: 0` and its real bytes after).
 */
export const byteLengthOf = (bytes: Uint8Array): number => Reflect.apply(BYTE_LENGTH, bytes, []) as number;

/** A plain Buffer over the same memory as `bytes`, whose length and slicing no property of the caller's object can change. */
export const plainBytes = (bytes: Uint8Array): Buffer =>
    Buffer.from(Reflect.apply(BUFFER, bytes, []) as ArrayBuffer, Reflect.apply(BYTE_OFFSET, bytes, []) as number, byteLengthOf(bytes));

/** The size a body declares: a buffered body's real bytes, or a streamed body's `content-length` if it has one. */
const declaredSize = (body: Buffer | StreamedBody): number | undefined => body instanceof StreamedBody ? body.length : byteLengthOf(body);

/** Something a body chunk is written to: an `http.ClientRequest` or an HTTP/2 stream. */
interface BodySink {
    readonly destroyed: boolean;
    write(chunk: Uint8Array, callback: (err?: Error | null) => void): unknown;
    once(event: 'close', listener: () => void): unknown;
    off(event: 'close', listener: () => void): unknown;
}

/**
 * The sink went away before the body was sent: the request is over (answered, aborted, timed out, closed) and has its
 * own outcome. The engines ignore it; any other pump failure is the body's own (the stream, a limit, the length).
 */
class SinkClosedError extends Error {}
const ended = (cause?: unknown) => new SinkClosedError('UltraTon: The request ended before its body was sent.', { cause });

/** True for a pump failure that only means the request ended first, which the request already reports. */
export const isSinkClosed = (err: unknown): boolean => err instanceof SinkClosedError;

/** Destroys a `Readable`, cancels a `ReadableStream`, or ends an async iterator: the caller's stream must not stay open. */
function discardSource(source: AsyncIterable<unknown>): void {
    if (source instanceof Readable) source.destroy();
    else if (source instanceof ReadableStream) source.cancel().catch(() => {});
    else releaseIterator(source);
}

function releaseIterator(source: AsyncIterable<unknown>): void {
    try {
        void Promise.resolve(source[Symbol.asyncIterator]().return?.()).catch(() => {});
    } catch {
        // ponytail: a hostile iterator that throws here has nothing left to release.
    }
}

/**
 * A request body that arrives as a stream (`Readable`, `ReadableStream` or any async iterable of bytes). Read once, chunk
 * by chunk, as the engine writes it: never buffered. Each chunk is checked against `maxRequestBodySize` and, when the
 * caller declared one, the `content-length`, so a body can never go out longer or shorter than promised.
 */
export class StreamedBody {
    /** The caller's `content-length`, when they set one: sent as is, and the stream must yield exactly that. */
    readonly length: number | undefined;
    /** `maxRequestBodySize`, set by the engine once the options are validated. */
    limit: number | undefined;
    readonly #source: AsyncIterable<unknown>;
    #used = false;

    constructor(source: AsyncIterable<unknown>, length: number | undefined) {
        this.#source = source;
        this.length = length;
    }

    /** The request failed before the body was ever read (a policy rejection, an abort, a closed client): release it. */
    discard(): void {
        if (this.#used) return;
        this.#used = true;
        discardSource(this.#source);
    }

    /**
     * Reads the source and writes each chunk to `sink`, reading the next one only once the sink took it. When the sink
     * closes first (the request was aborted, timed out or answered), the source is destroyed (a `ReadableStream` is
     * cancelled), even while it is waiting for data, and the pump rejects with a sink-closed error (see isSinkClosed).
     * @param afterWrite - Called after each chunk the sink took (the HTTP/2 engine counts it as activity).
     * @throws {TypeError} If a chunk is neither a Uint8Array nor a string, or the body was already sent.
     * @throws {UltraTonMemoryError} `ERR_ULTRATON_REQUEST_BODY_TOO_LARGE` past `maxRequestBodySize`.
     * @throws {SecureHttpError} `ERR_ULTRATON_REQUEST_BODY_LENGTH` when the stream does not match `content-length`.
     */
    async pump(sink: BodySink, afterWrite?: () => void): Promise<void> {
        // ponytail: a stream is read once; retries skip it and a 307/308 is returned, so a second read is a bug here.
        if (this.#used) throw new TypeError('UltraTon: A streamed body can only be sent once.');
        this.#used = true;
        const source = readableOf(this.#source);
        const gone = { closed: sink.destroyed };
        const stop = () => {
            gone.closed = true;
            source.destroy();
        };
        if (gone.closed) stop();
        sink.once('close', stop);
        try {
            const sent = await this.#write(source, sink, afterWrite);
            this.#verify(sent, gone.closed || sink.destroyed);
        } catch (err: unknown) {
            throw sinkFirst(gone.closed, err);
        } finally {
            leave(sink, stop, source);
        }
    }

    /** Writes each chunk of `source` to `sink`, checking the size as it goes. Resolves with the bytes sent. */
    async #write(source: Readable, sink: BodySink, afterWrite?: () => void): Promise<number> {
        let sent = 0;
        for await (const chunk of source) {
            const bytes = chunkBytes(chunk);
            const size = byteLengthOf(bytes);
            sent += size;
            this.#checkSize(sent);
            if (size === 0) continue;
            // A plain view: Node frames a chunk by its `length` (a chunked header), which the caller's object could fake.
            await writeChunk(sink, plainBytes(bytes));
            afterWrite?.();
        }
        return sent;
    }

    #checkSize(sent: number): void {
        if (this.limit !== undefined && sent > this.limit) throw requestBodyTooLarge(this.limit);
        if (this.length !== undefined && sent > this.length) throw requestBodyLength(this.length);
    }

    /** The body is over: the sink must still be there, and the stream must have yielded what `content-length` promised. */
    #verify(sent: number, sinkGone: boolean): void {
        if (sinkGone) throw ended();
        if (this.length !== undefined && sent !== this.length) throw requestBodyLength(this.length);
    }
}

/** One shape to read and to destroy: fromWeb cancels a ReadableStream even mid-read, which its own iterator cannot. */
function readableOf(source: AsyncIterable<unknown>): Readable {
    if (source instanceof Readable) return source;
    if (source instanceof ReadableStream) return Readable.fromWeb(source as NodeReadableStream);
    return Readable.from(source);
}

/** A chunk as bytes: a string is encoded. @throws {TypeError} For anything else that is not a Uint8Array. */
function chunkBytes(chunk: unknown): Uint8Array {
    const bytes: unknown = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    if (!(bytes instanceof Uint8Array)) {
        throw new TypeError(`UltraTon: A streamed body must yield Uint8Array or string chunks, received ${chunk === null ? 'null' : typeof chunk}.`);
    }
    return bytes;
}

/** Destroying the source to stop it ends its iteration with a premature-close error: when the sink closed first, that is the sink's doing. */
const sinkFirst = (closed: boolean, err: unknown): unknown => closed && !(err instanceof SinkClosedError) ? ended(err) : err;

function leave(sink: BodySink, stop: () => void, source: Readable): void {
    sink.off('close', stop);
    // Left early (a limit, a bad chunk): the caller's stream must not stay open.
    if (!source.readableEnded) source.destroy();
}

/** A streamed body: something to read with `for await` that is not one of the types sent as a whole. */
export const isStreamBody = (body: unknown): body is AsyncIterable<unknown> =>
    typeof body === 'object' && body !== null && typeof (body as Record<symbol, unknown>)[Symbol.asyncIterator] === 'function'
    && !(body instanceof Blob) && !(body instanceof FormData) && !(body instanceof URLSearchParams);

/**
 * Sets `content-length` and `transfer-encoding` as the body dictates, whatever the caller put there: a buffered body
 * goes out with its exact length; a streamed one keeps the length it was given (StreamedBody holds it to it), else goes
 * chunked where the protocol frames that way (HTTP/1.1; HTTP/2 has no transfer-encoding); without a body a
 * content-length would promise bytes that never come. Never both headers at once: a content-length next to chunked is
 * a smuggling vector. Mutates `headers`.
 */
export function frameBody(headers: Record<string, string | string[] | undefined>, body: Buffer | StreamedBody | undefined, chunked: boolean): void {
    delete headers['transfer-encoding'];
    const size = body === undefined ? undefined : declaredSize(body);
    if (size !== undefined) {
        headers['content-length'] = String(size);
        return;
    }
    delete headers['content-length'];
    if (body !== undefined && chunked) headers['transfer-encoding'] = 'chunked';
}

/** Releases a caller's stream body that will never be sent (the request failed before it got to it). */
export function discardBody(body: unknown): void {
    if (body instanceof StreamedBody) body.discard();
    else if (isStreamBody(body)) discardSource(body);
}

/**
 * Applies `maxRequestBodySize` to a request body. A buffered one too large, or a stream whose own `content-length` is
 * already larger, throws now, before connecting; any other stream is checked as it is read.
 * @throws {UltraTonMemoryError} `ERR_ULTRATON_REQUEST_BODY_TOO_LARGE`.
 */
export function limitRequestBody(body: Buffer | StreamedBody | undefined, limit: number | undefined): void {
    if (limit === undefined || body === undefined) return;
    if (body instanceof StreamedBody) body.limit = limit;
    const size = declaredSize(body);
    if (size !== undefined && size > limit) throw requestBodyTooLarge(limit);
}

/**
 * Writes one chunk and resolves once the sink has taken it (handed to the socket, or through HTTP/2 flow control).
 * Rejects with a sink-closed error when the sink is destroyed, closes first, or fails the write: the request is over.
 */
function writeChunk(sink: BodySink, chunk: Uint8Array): Promise<void> {
    return new Promise((resolve, reject) => {
        if (sink.destroyed) return reject(ended());
        const onClose = () => reject(ended());
        sink.once('close', onClose);
        sink.write(chunk, (err) => {
            sink.off('close', onClose);
            if (err) reject(ended(err));
            else resolve();
        });
    });
}
