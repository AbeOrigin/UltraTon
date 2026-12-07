import { Readable } from 'node:stream';
import { eventStreamIdle, eventTooLarge, notEventStream } from '../errors.ts';
import { maxEventSizeOption, printable } from './request-options.ts';
import type { UltraTonEvent, UltraTonEventStream, UltraTonStreamResponse } from '../types/request-response.ts';
import type { UltraTonEventsOptions } from '../types/request-options.types.ts';

const LF = 0x0a;
const CR = 0x0d;
const BOM = [0xef, 0xbb, 0xbf] as const;
const ASCII_DIGITS = /^[0-9]+$/;

/** The bounds of one event stream. Both are checked before anything is buffered past them. */
export interface EventStreamLimits {
    /**
     * The most bytes one line may take, and the most bytes of `data` lines one event may gather before it ends. What is
     * held for them stays within about twice that (see LineBuffer).
     */
    readonly maxEventSize: number;
    /** The most milliseconds without a complete line (an event's or a comment's); 0 for no limit. */
    readonly idleMs: number;
}

/**
 * The incomplete line at the end of what came so far, in one buffer that doubles as it grows: appending is amortized
 * linear however small the pieces, and the memory held stays within about twice the line's bytes (one small object per
 * piece would cost a couple hundred bytes for each byte a server drips). Let go once the line is taken.
 */
export class LineBuffer {
    #buffer: Buffer = Buffer.alloc(0);
    #length = 0;

    /** The bytes of the line so far. */
    get length(): number {
        return this.#length;
    }

    /** The bytes allocated to hold them. */
    get capacity(): number {
        return this.#buffer.length;
    }

    append(bytes: Uint8Array): void {
        const needed = this.#length + bytes.length;
        if (needed > this.#buffer.length) {
            const grown = Buffer.allocUnsafe(Math.max(needed, this.#buffer.length * 2, 64));
            this.#buffer.copy(grown, 0, 0, this.#length);
            this.#buffer = grown;
        }
        this.#buffer.set(bytes, this.#length);
        this.#length = needed;
    }

    /** The whole line, ending with `last` (the bytes before its line end in the current chunk), and an empty buffer. */
    take(last: Uint8Array): Buffer {
        if (this.#length === 0) return Buffer.from(last.buffer, last.byteOffset, last.byteLength);
        const line = Buffer.allocUnsafe(this.#length + last.length);
        this.#buffer.copy(line, 0, 0, this.#length);
        line.set(last, this.#length);
        this.#buffer = Buffer.alloc(0);
        this.#length = 0;
        return line;
    }
}

const isLineEnd = (byte: number): boolean => byte === LF || byte === CR;

/** The name and value of a line that is not blank nor a comment: split at the first colon, one space after it dropped. */
function splitField(text: string): { field: string; value: string } {
    const colon = text.indexOf(':');
    const field = colon === -1 ? text : text.slice(0, colon);
    const value = colon === -1 ? '' : text.slice(colon + 1);
    return { field, value: value.charCodeAt(0) === 0x20 ? value.slice(1) : value };
}

/**
 * The state of the event stream being read: the bytes of a line that is not complete, the event being built and what is
 * kept across events. `feed` takes a chunk and queues the events it completes; `take` hands them out one at a time. A
 * limit that fails further on in the chunk is kept and thrown by `take` once the events before it were taken.
 */
class EventParser {
    readonly #maxEventSize: number;
    // The incomplete line at the end of what came so far.
    readonly #partial = new LineBuffer();
    // The event being built. Its `data` lines' bytes are what an event holds in memory, so they are what is bounded.
    #type = '';
    #data = '';
    #dataBytes = 0;
    // Kept across events, as the standard says.
    #lastEventId = '';
    #retry: number | undefined;
    // The byte before was the CR ending a line: an LF right after it ends no second line.
    #afterCR = false;
    // Bytes of a leading BOM matched so far; 3 or -1 once the start of the stream is behind.
    #bom = 0;
    #lastLineAt = performance.now();
    readonly #queue: UltraTonEvent[] = [];
    #failure: { readonly error: unknown } | undefined;

    constructor(limits: EventStreamLimits) {
        this.#maxEventSize = limits.maxEventSize;
    }

    /** When the last complete line was read: what the idle limit counts from. */
    get lastLineAt(): number {
        return this.#lastLineAt;
    }

    /** The idle clock restarts: the caller took an event. */
    touch(): void {
        this.#lastLineAt = performance.now();
    }

    /** The next event queued, or the failure that came after the last of them; `undefined` when there is neither. */
    take(): UltraTonEvent | undefined {
        const event = this.#queue.shift();
        if (event === undefined && this.#failure) throw this.#failure.error;
        return event;
    }

    feed(bytes: Uint8Array): void {
        try {
            this.#process(bytes);
        } catch (error: unknown) {
            this.#failure = { error };
        }
    }

    #process(bytes: Uint8Array): void {
        const chunk = this.#skipBom(bytes);
        if (chunk === undefined) return;
        let lineStart = 0;
        for (let i = 0; i < chunk.length; i++) {
            const byte = chunk[i];
            if (this.#endsCRLF(byte)) {
                lineStart = i + 1;
                continue;
            }
            if (!isLineEnd(byte)) continue;
            const line = this.#partial.take(chunk.subarray(lineStart, i));
            lineStart = i + 1;
            this.#afterCR = byte === CR;
            this.#lastLineAt = performance.now();
            const event = this.#read(line);
            if (event === undefined) continue;
            this.#queue.push(event);
        }
        this.#keep(chunk, lineStart);
    }

    /** The LF of a CRLF whose CR ended the line before: it ends no second one. */
    #endsCRLF(byte: number): boolean {
        const afterCR = this.#afterCR;
        this.#afterCR = false;
        return afterCR && byte === LF;
    }

    /** What is left of a chunk once a leading BOM is behind; `undefined` when it was all BOM so far. */
    #skipBom(chunk: Uint8Array): Uint8Array | undefined {
        if (this.#bom < 0 || this.#bom >= 3) return chunk;
        const i = this.#matchBom(chunk);
        if (this.#bom === 3) return chunk.subarray(i);
        if (i >= chunk.length) return undefined;
        // Not a BOM after all: the bytes matched so far are the start of the first line.
        if (this.#bom > 0) this.#partial.append(Uint8Array.from(BOM.slice(0, this.#bom)));
        this.#bom = -1;
        return chunk.subarray(i);
    }

    #matchBom(chunk: Uint8Array): number {
        let i = 0;
        while (this.#bom < 3 && i < chunk.length && chunk[i] === BOM[this.#bom]) { this.#bom++; i++; }
        return i;
    }

    /** One complete line: the event it dispatches, if it does. */
    #read(line: Buffer): UltraTonEvent | undefined {
        // A blank line dispatches the event, if it has data.
        if (line.length === 0) return this.#dispatch();
        if (line.length > this.#maxEventSize) throw eventTooLarge(this.#maxEventSize);
        const text = line.toString('utf8');
        // A comment (a keep-alive, usually): nothing to do but what was done, the idle clock reset.
        if (text.charCodeAt(0) === 0x3a) return undefined;
        const { field, value } = splitField(text);
        this.#apply(field, value, line.length);
        return undefined;
    }

    #dispatch(): UltraTonEvent | undefined {
        if (this.#data === '') {
            this.#type = '';
            return undefined;
        }
        const event: UltraTonEvent = Object.freeze(Object.assign(Object.create(null) as object, {
            event: this.#type === '' ? 'message' : this.#type,
            data: this.#data.slice(0, -1),
            id: this.#lastEventId,
            retry: this.#retry,
        }));
        this.#type = '';
        this.#data = '';
        this.#dataBytes = 0;
        return event;
    }

    #apply(field: string, value: string, lineLength: number): void {
        switch (field) {
            case 'event':
                this.#type = value;
                break;
            case 'data':
                this.#addData(value, lineLength);
                break;
            case 'id':
                this.#setId(value);
                break;
            case 'retry':
                this.#setRetry(value);
                break;
            default:
                // Any other field is ignored, as the standard says.
        }
    }

    #addData(value: string, lineLength: number): void {
        this.#dataBytes += lineLength;
        if (this.#dataBytes > this.#maxEventSize) throw eventTooLarge(this.#maxEventSize);
        this.#data += `${value}\n`;
    }

    #setId(value: string): void {
        if (value.includes('\0')) return;
        this.#lastEventId = value;
    }

    #setRetry(value: string): void {
        if (!ASCII_DIGITS.test(value)) return;
        const ms = Number(value);
        if (Number.isSafeInteger(ms)) this.#retry = ms;
    }

    /** The bytes after the last line end are the start of the next line. */
    #keep(chunk: Uint8Array, lineStart: number): void {
        if (lineStart >= chunk.length) return;
        // Checked before it is copied in: a line past the limit is never held whole.
        if (this.#partial.length + (chunk.length - lineStart) > this.#maxEventSize) throw eventTooLarge(this.#maxEventSize);
        this.#partial.append(chunk.subarray(lineStart));
    }
}

/**
 * Reads a Server-Sent Events body (WHATWG HTML, "Parsing an event stream") and yields its events as they are
 * dispatched. It works on bytes: CR and LF never occur inside a multi-byte UTF-8 character, so lines are split before
 * decoding, a line that arrives in many chunks is joined once (linear time, however small the chunks), and a line is
 * decoded only when complete (invalid UTF-8 becomes U+FFFD). A leading BOM is dropped; CR, LF and CRLF end a line,
 * a CRLF split across chunks included. An event the stream ends in the middle of is dropped, as the standard says.
 *
 * The reader is cancelled when the generator ends for any reason: the body ran out, a limit failed, or the caller
 * left the loop.
 * @throws {UltraTonMemoryError} `ERR_ULTRATON_EVENT_TOO_LARGE`: a line, or one event's data, went past `maxEventSize`.
 * @throws {UltraTonNetworkTimeoutError} `ERR_ULTRATON_SOCKET_TIMEOUT`: no complete line for `idleMs`.
 */
export async function* parseEventStream(reader: ReadableStreamDefaultReader<Uint8Array>, limits: EventStreamLimits): AsyncGenerator<UltraTonEvent, void, undefined> {
    const parser = new EventParser(limits);
    let finished = false;
    let failure: unknown;
    try {
        for (;;) {
            const event = parser.take() ?? await nextEvent(reader, limits.idleMs, parser);
            finished = event === undefined;
            if (event === undefined) return;
            yield event;
            // The time the caller spent on the event is not the server's: the idle clock restarts when it
            // asks for the next one. A yield only follows a complete line, so a drip cannot use this.
            parser.touch();
        }
    } catch (err: unknown) {
        failure = err;
        throw err;
    } finally {
        // A limit failed or the caller left the loop: the body is not wanted any more, and its connection is released.
        if (!finished) await reader.cancel(failure).catch(() => {});
    }
}

/** The next event, reading chunks until one completes one; `undefined` once the body is done. */
async function nextEvent(reader: ReadableStreamDefaultReader<Uint8Array>, idleMs: number, parser: EventParser): Promise<UltraTonEvent | undefined> {
    for (;;) {
        const { done, value } = await readWithin(reader, idleMs, parser.lastLineAt);
        if (done) return undefined;
        parser.feed(value);
        const event = parser.take();
        if (event !== undefined) return event;
    }
}

/** The next chunk, or a timeout once `idleMs` has passed since the last complete line. */
function readWithin(reader: ReadableStreamDefaultReader<Uint8Array>, idleMs: number, lastLineAt: number): Promise<ReadableStreamReadResult<Uint8Array>> {
    if (idleMs === 0) return reader.read();
    const left = idleMs - (performance.now() - lastLineAt);
    if (left <= 0) return Promise.reject(eventStreamIdle(idleMs));
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(eventStreamIdle(idleMs)), left);
        reader.read().then(
            result => { clearTimeout(timer); resolve(result); },
            (err: unknown) => { clearTimeout(timer); reject(err); },
        );
    });
}

/** Media type `text/event-stream`, in any case and with any parameters (`; charset=utf-8`). */
export function isEventStreamType(contentType: unknown): boolean {
    return typeof contentType === 'string' && contentType.split(';', 1)[0].trim().toLowerCase() === 'text/event-stream';
}

/**
 * The events of a response already checked to be an event stream. `cancel()` cancels the body first, so a loop
 * waiting on the server ends at once, then closes the generator.
 */
export function createEventStream(res: UltraTonStreamResponse, limits: EventStreamLimits): UltraTonEventStream {
    const reader = res.body.getReader();
    const events = parseEventStream(reader, limits);
    let cancelled: Promise<void> | undefined;
    return Object.freeze({
        statusCode: res.statusCode,
        headers: res.headers,
        url: res.url,
        redirects: res.redirects,
        [Symbol.asyncIterator]: () => events,
        cancel: () => (cancelled ??= (async () => {
            await reader.cancel().catch(() => {});
            await events.return(undefined);
        })()),
    });
}
type EventsOptions = Pick<UltraTonEventsOptions, 'maxEventSize'> | undefined;

function assertOptionsObject(options: EventsOptions): void {
    if (options === undefined) return;
    if (typeof options !== 'object' || options === null || Array.isArray(options)) {
        throw new TypeError('UltraTon: the options of events() must be an object.');
    }
}

/** The other limits are the stream() call's: an option here that is not maxEventSize would be silently ignored. */
function assertOnlyMaxEventSize(options: EventsOptions): void {
    const unknown = options && Object.keys(options).find(key => key !== 'maxEventSize');
    if (unknown) throw new TypeError(`UltraTon: res.events() takes only maxEventSize, not '${printable(unknown)}'; set the other limits on the stream() call.`);
}

const requestedMax = (options: EventsOptions): number | undefined =>
    options && Object.hasOwn(options, 'maxEventSize') ? options.maxEventSize : undefined;

/** A second events() call: the first call's stream, unless it asks for another maxEventSize. */
function reopened(opened: { stream: UltraTonEventStream; maxEventSize: number }, options: EventsOptions, maxEventSize: number): UltraTonEventStream {
    if (options?.maxEventSize !== undefined && maxEventSize !== opened.maxEventSize) {
        throw new TypeError(`UltraTon: these events were opened with maxEventSize ${opened.maxEventSize}; a second events() call cannot change it.`);
    }
    return opened.stream;
}

function assertUnread(res: UltraTonStreamResponse): void {
    // Node's isDisturbed takes a web ReadableStream too; its typings name only Node's own streams. It is marked
    // Experimental there: stream-events' "reads the body once" test pins it.
    if (res.body.locked || Readable.isDisturbed(res.body as never)) {
        throw new TypeError('UltraTon: events() reads a body nobody has read; this one is locked or already read from.');
    }
}

function refuseUnlessEvents(res: UltraTonStreamResponse): void {
    if (res.statusCode === 200 && isEventStreamType(res.headers['content-type'])) return;
    // Nobody will read it: cancelled so the connection is not held (its failure is irrelevant).
    void res.body.cancel().catch(() => {});
    throw notEventStream();
}

/**
 * Gives a stream response its `events()`: the body read as an event stream, `idleMs` allowed between complete lines.
 * Only a 200 `text/event-stream` is read (anything else is cancelled, so its connection is not held), and only once:
 * a body locked or already read from is refused, and a second call returns the first call's stream (asking it for
 * another `maxEventSize` is refused: the first one is the one in force).
 */
export function withEvents<R extends UltraTonStreamResponse>(res: R, idleMs: number): R {
    let opened: { stream: UltraTonEventStream; maxEventSize: number } | undefined;
    const events = (options?: Pick<UltraTonEventsOptions, 'maxEventSize'>): UltraTonEventStream => {
        assertOptionsObject(options);
        assertOnlyMaxEventSize(options);
        const maxEventSize = maxEventSizeOption(requestedMax(options));
        if (opened) return reopened(opened, options, maxEventSize);
        assertUnread(res);
        refuseUnlessEvents(res);
        opened = { stream: createEventStream(res, { maxEventSize, idleMs }), maxEventSize };
        return opened.stream;
    };
    return Object.assign(res, { events });
}
