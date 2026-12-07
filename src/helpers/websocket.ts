import { isUtf8 } from 'node:buffer';
import { createHash, randomBytes, randomFillSync } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import type { Duplex } from 'node:stream';
import { performance } from 'node:perf_hooks';
import { LineBuffer } from './event-stream.ts';
import { printable } from './request-options.ts';
import { incompleteResponse, responseHeaders } from './response.ts';
import { idleTimeout, toNetworkError, wsClosed, wsHandshake, wsMessageTooLarge, wsProtocol, wsSendBuffer } from '../errors.ts';
import { WS_MAX_BUFFERED_BYTES } from '../constants.ts';
import type { UltraTonWebSocket } from '../types/request-response.ts';

/** RFC 6455 opcodes. Every other value is reserved and fails the connection. */
export const Opcode = {
    Continuation: 0x0,
    Text: 0x1,
    Binary: 0x2,
    Close: 0x8,
    Ping: 0x9,
    Pong: 0xa,
} as const;
export type Opcode = (typeof Opcode)[keyof typeof Opcode];

/** A message, or a control frame, the parser has fully read. */
export type Incoming =
    | { readonly kind: 'message'; readonly data: string | Buffer }
    | { readonly kind: 'ping' | 'pong'; readonly payload: Buffer }
    | { readonly kind: 'close'; readonly code: number; readonly reason: string };

/** A violation by the server, with the close code to fail the connection with (1002, 1007 or 1009). The message is fixed text, never server data. */
export class FrameError extends Error {
    readonly closeCode: number;
    /** What the chunk held complete before the violation, in order: handed on before the connection fails. */
    items: readonly Incoming[] = [];

    constructor(closeCode: number, message: string) {
        super(message);
        this.closeCode = closeCode;
    }
}

const protocolError = (message: string) => new FrameError(1002, message);

const inRange = (code: number, low: number, high: number): boolean => code >= low && code <= high;

/** Close codes a peer may send (RFC 6455 7.4, and the IANA registry up to 1014); 1004-1006 and 1015 never go on the wire. */
export function isValidCloseCode(code: number): boolean {
    return (inRange(code, 1000, 1014) && code !== 1004 && code !== 1005 && code !== 1006) || inRange(code, 3000, 4999);
}

/**
 * Reads the frames a server sends, from bytes cut anywhere. Every bound is checked from the frame header, before any
 * payload is copied: a frame, or the fragments of a message so far plus the next one, past `maxMessageSize` fails
 * at once, however large the length it announces (the 64-bit form included). Fragments gather in one buffer that
 * doubles, so what a message holds stays within about twice its bytes however many fragments it comes in (an empty
 * fragment costs no object). Control frames may arrive between fragments, as RFC 6455 allows.
 */
export class FrameParser {
    readonly #maxMessageSize: number;
    readonly #header = Buffer.alloc(10);
    #headerHave = 0;
    /** A frame's header has been read and its payload is being read. */
    #inFrame = false;
    #fin = false;
    #opcode = 0;
    #remaining = 0;
    /** The payload of the control frame being read (at most 125 bytes). */
    #control: Buffer | undefined;
    #controlHave = 0;
    /** The opcode of the message whose fragments are being gathered; 0 when none. */
    #messageOpcode = 0;
    #frames = 0;
    #message = new LineBuffer();
    /** A close frame was read: nothing after it is (RFC 6455 5.5.1), so no byte a server adds can fail a clean close. */
    #closed = false;

    constructor(maxMessageSize: number) {
        this.#maxMessageSize = maxMessageSize;
    }

    /** How many frames were read whole so far, fragments included. */
    get frames(): number {
        return this.#frames;
    }

    /**
     * Feeds bytes; returns what is complete so far, in order, up to and including a close frame (nothing after it is
     * read, in this chunk or a later one). Throws a FrameError on the first violation, with what was complete before
     * it in `items`.
     */
    push(chunk: Uint8Array): Incoming[] {
        const out: Incoming[] = [];
        try {
            this.#readAll(chunk, out);
        } catch (err: unknown) {
            if (!(err instanceof FrameError)) throw err;
            err.items = out;
            throw err;
        }
        return out;
    }

    #readAll(chunk: Uint8Array, out: Incoming[]): void {
        let at = 0;
        while (at >= 0 && !this.#closed) at = this.#step(chunk, at, out);
    }

    /** Reads on from `at`: the offset to go on from, or -1 once `chunk` has no more to give. */
    #step(chunk: Uint8Array, at: number, out: Incoming[]): number {
        if (!this.#inFrame) {
            if (at >= chunk.length) return -1;
            at = this.#readHeader(chunk, at);
            if (!this.#inFrame) return -1;
        }
        at = this.#readPayload(chunk, at);
        if (this.#remaining > 0) return -1;
        this.#inFrame = false;
        this.#frames++;
        const done = this.#finishFrame();
        if (done) out.push(done);
        return at;
    }

    #readPayload(chunk: Uint8Array, at: number): number {
        const take = Math.min(this.#remaining, chunk.length - at);
        if (take <= 0) return at;
        const bytes = chunk.subarray(at, at + take);
        if (this.#control) {
            this.#control.set(bytes, this.#controlHave);
            this.#controlHave += take;
        } else {
            this.#message.append(bytes);
        }
        this.#remaining -= take;
        return at + take;
    }

    #readHeader(chunk: Uint8Array, at: number): number {
        while (at < chunk.length) {
            this.#header[this.#headerHave++] = chunk[at++];
            if (!this.#headerDone()) continue;
            this.#startFrame();
            return at;
        }
        return at;
    }

    /** The byte just read may complete the header, or rule the frame out from its first two bytes. */
    #headerDone(): boolean {
        if (this.#headerHave === 2) this.#checkFirstBytes();
        return this.#headerHave >= 2 && this.#headerHave === headerLength(this.#header[1]);
    }

    /** What the first two bytes alone can rule out. */
    #checkFirstBytes(): void {
        const b0 = this.#header[0];
        const b1 = this.#header[1];
        if (b0 & 0x70) throw protocolError('a reserved bit is set (no extension was negotiated)');
        const opcode = b0 & 0x0f;
        const fin = (b0 & 0x80) !== 0;
        if (b1 & 0x80) throw protocolError('the server masked a frame');
        this.#checkOpcode(opcode, fin, b1);
        this.#fin = fin;
        this.#opcode = opcode;
    }

    #checkOpcode(opcode: number, fin: boolean, b1: number): void {
        if (opcode >= 0x8) return checkControl(opcode, fin, b1);
        if (opcode > Opcode.Binary) throw protocolError('a reserved opcode');
        // A continuation needs a message to continue, and a new message needs none open.
        const continuing = opcode === Opcode.Continuation;
        if (continuing === (this.#messageOpcode !== 0)) return;
        throw protocolError(continuing ? 'a continuation frame with no message to continue' : 'a new message before the previous one ended');
    }

    #startFrame(): void {
        const length = this.#payloadLength();
        this.#headerHave = 0;
        if (this.#opcode >= 0x8) this.#beginControl(length);
        else this.#beginMessage(length);
        this.#remaining = length;
        this.#inFrame = true;
    }

    /** The payload length the header announces, in its 7-bit, 16-bit or 64-bit form. */
    #payloadLength(): number {
        const len7 = this.#header[1] & 0x7f;
        if (len7 === 126) return this.#header.readUInt16BE(2);
        if (len7 !== 127) return len7;
        const high = this.#header.readUInt32BE(2);
        if (high & 0x80000000) throw protocolError('a 64-bit length with the most significant bit set');
        // Inexact only above 2^53, which is past any maxMessageSize: the comparison below still holds.
        return high * 0x1_0000_0000 + this.#header.readUInt32BE(6);
    }

    #beginControl(length: number): void {
        this.#control = Buffer.allocUnsafe(length);
        this.#controlHave = 0;
    }

    #beginMessage(length: number): void {
        if (this.#message.length + length > this.#maxMessageSize) throw new FrameError(1009, 'a message over maxMessageSize');
        this.#control = undefined;
        if (this.#opcode !== Opcode.Continuation) this.#messageOpcode = this.#opcode;
    }

    #finishFrame(): Incoming | undefined {
        const control = this.#control;
        if (control) return this.#finishControl(control);
        if (!this.#fin) return undefined;
        return this.#finishMessage();
    }

    #finishControl(control: Buffer): Incoming {
        this.#control = undefined;
        if (this.#opcode === Opcode.Ping) return { kind: 'ping', payload: control };
        if (this.#opcode === Opcode.Pong) return { kind: 'pong', payload: control };
        const close = readClose(control);
        this.#closed = true;
        return close;
    }

    #finishMessage(): Incoming {
        const opcode = this.#messageOpcode;
        this.#messageOpcode = 0;
        const bytes = this.#message.take(EMPTY);
        if (opcode === Opcode.Binary) return { kind: 'message', data: bytes };
        if (!isUtf8(bytes)) throw new FrameError(1007, 'a text message that is not valid UTF-8');
        return { kind: 'message', data: bytes.toString('utf8') };
    }
}

const EMPTY = new Uint8Array(0);

/** What `send()` puts on the wire, or the TypeError for what it cannot. */
function sendableOf(data: unknown): { opcode: Opcode; payload: Uint8Array } | TypeError {
    if (typeof data === 'string') return { opcode: Opcode.Text, payload: Buffer.from(data, 'utf8') };
    if (data instanceof Uint8Array) return { opcode: Opcode.Binary, payload: data };
    const received = data === null ? 'null' : typeof data;
    return new TypeError(`UltraTon: Expected send() to get a string or a Uint8Array, received ${received}.`);
}

const isAppCloseCode = (code: number): boolean => Number.isInteger(code) && code >= 3000 && code <= 4999;

/** What is wrong with the arguments of `close()`, if anything. */
function closeArgsError(code: number, reason: unknown): TypeError | undefined {
    if (code !== 1000 && !isAppCloseCode(code)) {
        return new TypeError(`UltraTon: Expected the close code to be 1000 or an integer from 3000 to 4999, received ${printable(String(code))}.`);
    }
    if (typeof reason !== 'string' || Buffer.byteLength(reason) > 123) {
        return new TypeError('UltraTon: Expected the close reason to be a string of at most 123 bytes of UTF-8.');
    }
    return undefined;
}

/** A control frame's first two bytes: only a known opcode, whole, and short. */
function checkControl(opcode: number, fin: boolean, b1: number): void {
    if (opcode > Opcode.Pong) throw protocolError('a reserved opcode');
    if (!fin) throw protocolError('a fragmented control frame');
    if ((b1 & 0x7f) > 125) throw protocolError('a control frame longer than 125 bytes');
}
/** Bytes of a server frame's header, from its second byte (a server frame is never masked: checked before this is used). */
function headerLength(b1: number): number {
    const len7 = b1 & 0x7f;
    return len7 === 126 ? 4 : len7 === 127 ? 10 : 2;
}

function readClose(payload: Buffer): Incoming {
    if (payload.length === 0) return { kind: 'close', code: 1005, reason: '' };
    if (payload.length === 1) throw protocolError('a close frame of one byte');
    const code = payload.readUInt16BE(0);
    if (!isValidCloseCode(code)) throw protocolError('an invalid close code');
    const reason = payload.subarray(2);
    if (!isUtf8(reason)) throw new FrameError(1007, 'a close reason that is not valid UTF-8');
    return { kind: 'close', code, reason: reason.toString('utf8') };
}

/** One client frame, FIN set and masked with `mask` (4 bytes): the client never fragments what it sends. */
export function encodeFrame(opcode: Opcode, payload: Uint8Array, mask: Uint8Array): Buffer {
    const length = payload.length;
    const headerLen = length < 126 ? 2 : length < 0x1_0000 ? 4 : 10;
    const frame = Buffer.allocUnsafe(headerLen + 4 + length);
    frame[0] = 0x80 | opcode;
    if (length < 126) {
        frame[1] = 0x80 | length;
    } else if (length < 0x1_0000) {
        frame[1] = 0x80 | 126;
        frame.writeUInt16BE(length, 2);
    } else {
        frame[1] = 0x80 | 127;
        frame.writeUInt32BE(Math.floor(length / 0x1_0000_0000), 2);
        frame.writeUInt32BE(length >>> 0, 6);
    }
    frame.set(mask.subarray(0, 4), headerLen);
    const start = headerLen + 4;
    for (let i = 0; i < length; i++) frame[start + i] = payload[i] ^ mask[i & 3];
    return frame;
}

/** RFC 6455 1.3: what the server appends to the client's key before hashing it into `Sec-WebSocket-Accept`. */
const ACCEPT_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/** Header names the handshake owns: set by the caller, a client default or a `headers` function, they would break it. */
export const WS_RESERVED_HEADERS: ReadonlySet<string> = new Set(['connection', 'upgrade', 'sec-websocket-key', 'sec-websocket-version', 'sec-websocket-extensions', 'sec-websocket-protocol', 'sec-websocket-accept']);

/** The headers of a client upgrade (RFC 6455 4.1), with a fresh key; the server's accept is checked against `key`. No extension is offered. */
export function upgradeRequest(protocols: readonly string[]): { key: string; headers: Record<string, string> } {
    const key = randomBytes(16).toString('base64');
    const headers: Record<string, string> = {
        connection: 'Upgrade',
        upgrade: 'websocket',
        'sec-websocket-key': key,
        'sec-websocket-version': '13',
    };
    if (protocols.length > 0) headers['sec-websocket-protocol'] = protocols.join(', ');
    return { key, headers };
}

/**
 * Checks the server's 101 (RFC 6455 4.2.2, from the client's side) and returns the subprotocol it chose, `''` for none.
 * @throws {SecureHttpError} `ERR_ULTRATON_WS_HANDSHAKE`: no `Upgrade: websocket` or `Connection: upgrade`, a wrong
 *   `Sec-WebSocket-Accept`, any extension (none is offered), or a subprotocol that was not offered.
 */
export function acceptedProtocol(headers: IncomingHttpHeaders, key: string, protocols: readonly string[]): string {
    assertUpgraded(headers);
    const expected = createHash('sha1').update(key + ACCEPT_GUID).digest('base64');
    if (headerText(headers, 'sec-websocket-accept')?.trim() !== expected) throw wsHandshake('a wrong Sec-WebSocket-Accept');
    if (headers['sec-websocket-extensions'] !== undefined) throw wsHandshake('an extension the client did not offer');
    const chosen = headerText(headers, 'sec-websocket-protocol')?.trim() ?? '';
    if (chosen !== '' && !protocols.includes(chosen)) throw wsHandshake('a subprotocol the client did not offer');
    return chosen;
}

function headerText(headers: IncomingHttpHeaders, name: string): string | undefined {
    const raw = headers[name];
    return Array.isArray(raw) ? raw.join(', ') : raw;
}

/** The 101 must say `Upgrade: websocket` and `Connection: upgrade`. */
function assertUpgraded(headers: IncomingHttpHeaders): void {
    if (headerText(headers, 'upgrade')?.trim().toLowerCase() !== 'websocket') throw wsHandshake('no Upgrade: websocket');
    if (!headerText(headers, 'connection')?.split(',').some(token => token.trim().toLowerCase() === 'upgrade')) throw wsHandshake('no Connection: upgrade');
}

// Masks come from the CSPRNG, 4 bytes per frame, drawn from a pool so a busy sender does not make a call per frame.
const maskPool = Buffer.allocUnsafe(4096);
let maskAt = maskPool.length;
function nextMask(): Buffer {
    if (maskAt === maskPool.length) {
        randomFillSync(maskPool);
        maskAt = 0;
    }
    maskAt += 4;
    return maskPool.subarray(maskAt - 4, maskAt);
}

/** The bounds and hooks of one connection, already validated. */
export interface WebSocketSettings {
    readonly url: string;
    /** The 101's headers, as Node parsed them. */
    readonly headers: IncomingHttpHeaders;
    readonly protocol: string;
    readonly maxMessageSize: number;
    /** Time without a frame while a message is awaited (or after a ping), and without progress on a write; 0 for none. */
    readonly socketTimeoutMs: number;
    readonly pingIntervalMs: number;
    readonly closeTimeoutMs: number;
    readonly signal?: AbortSignal;
    /** Called once, when the socket has closed for any reason. */
    readonly onClosed: () => void;
}

/**
 * One WebSocket connection over an upgraded socket. The socket is read only while someone waits on it (a message, or
 * the close handshake), so what the server sends past what is read stays in TCP; the timers run only then too. Once
 * it fails, every read and send rejects with the failure.
 */
export class WebSocketConnection implements UltraTonWebSocket {
    readonly url: string;
    readonly headers: IncomingHttpHeaders;
    readonly protocol: string;
    readonly #socket: Duplex;
    readonly #settings: WebSocketSettings;
    readonly #parser: FrameParser;
    readonly #closed: Promise<void>;
    /** 'open' until a close frame is sent ('closing') or the connection ends ('closed'). */
    #state: 'open' | 'closing' | 'closed' = 'open';
    #socketClosed = false;
    #failure: unknown;
    #closeCode: number | undefined;
    #closeReason: string | undefined;
    /** Messages read but not handed out: at most what one chunk from the socket held. */
    #messages: (string | Buffer)[] = [];
    /** After a protocol violation: how many of the queued messages are still read before the failure is thrown. */
    #deliverable = 0;
    #waiters: (() => void)[] = [];
    /** The idle or ping timer, armed only while someone waits. */
    #timer: NodeJS.Timeout | undefined;
    #writeTimer: NodeJS.Timeout | undefined;
    #closeTimer: NodeJS.Timeout | undefined;
    #lastFrameAt = performance.now();
    #pingSentAt: number | undefined;
    /** The answer to the latest ping, while the socket has writes queued: one at most, however many pings come. */
    #pendingPong: Buffer | undefined;
    /** How to reject each send() whose frame is not written yet. */
    #pendingWrites = new Set<(err: unknown) => void>();
    #closing: Promise<void> | undefined;
    #iterating = false;
    #onAbort: (() => void) | undefined;

    constructor(socket: Duplex, head: Buffer, settings: WebSocketSettings) {
        this.url = settings.url;
        this.headers = responseHeaders(settings.headers);
        this.protocol = settings.protocol;
        this.#socket = socket;
        this.#settings = settings;
        this.#parser = new FrameParser(settings.maxMessageSize);
        const net = socket as Duplex & { setTimeout?: (ms: number) => void; setNoDelay?: (on: boolean) => void };
        // The timeout the agent or the request armed on the socket would still fire: the timers here replace it.
        net.setTimeout?.(0);
        net.setNoDelay?.(true);
        this.#closed = socket.closed ? Promise.resolve() : new Promise(resolve => socket.once('close', resolve));
        this.#listen(socket);
        this.#watchAbort(settings.signal);
        if (head.length > 0) this.#feed(head);
    }

    #listen(socket: Duplex): void {
        socket.on('readable', () => this.#wakeAll());
        socket.on('drain', () => this.#onDrain());
        // A reset during the close handshake is how some servers end it: only an open connection fails.
        socket.on('error', (err: Error) => this.#onSocketError(err));
        socket.once('close', () => this.#onSocketClose());
        if (socket.closed) queueMicrotask(() => this.#onSocketClose());
    }

    #onDrain(): void {
        const pong = this.#pendingPong;
        this.#pendingPong = undefined;
        if (pong && this.#state === 'open') this.#socket.write(encodeFrame(Opcode.Pong, pong, nextMask()));
    }

    #onSocketError(err: Error): void {
        if (this.#state === 'open' && this.#failure === undefined) this.#failure = toNetworkError(err);
        this.#wakeAll();
    }

    #watchAbort(signal: AbortSignal | undefined): void {
        if (!signal) return;
        this.#onAbort = () => this.destroy(signal.reason);
        if (signal.aborted) this.#onAbort();
        else signal.addEventListener('abort', this.#onAbort, { once: true });
    }

    get closeCode(): number | undefined {
        return this.#closeCode;
    }

    get closeReason(): string | undefined {
        return this.#closeReason;
    }

    /** Ends the connection now, without the close handshake: `reason` is what reads and sends reject with. */
    destroy(reason: unknown): void {
        if (this.#failure === undefined && !this.#socketClosed) this.#failure = reason;
        this.#socket.destroy();
        this.#wakeAll();
    }

    send(data: string | Uint8Array): Promise<void> {
        const sendable = sendableOf(data);
        if (sendable instanceof TypeError) return Promise.reject(sendable);
        if (this.#failure !== undefined) return Promise.reject(this.#failure);
        if (this.#state !== 'open') return Promise.reject(wsClosed());
        if (this.#socket.writableLength > WS_MAX_BUFFERED_BYTES) return Promise.reject(wsSendBuffer(WS_MAX_BUFFERED_BYTES));
        return this.#write(encodeFrame(sendable.opcode, sendable.payload, nextMask()));
    }

    close(code = 1000, reason = ''): Promise<void> {
        const invalid = closeArgsError(code, reason);
        if (invalid) return Promise.reject(invalid);
        return (this.#closing ??= this.#close(code, reason));
    }

    [Symbol.asyncIterator](): AsyncIterableIterator<string | Buffer> {
        if (this.#iterating) throw new TypeError('UltraTon: A WebSocket is read by one loop only.');
        this.#iterating = true;
        const iterator: AsyncIterableIterator<string | Buffer> = {
            next: () => this.#next(),
            // Leaving the loop closes the connection, as close() does.
            return: async () => {
                await this.close();
                return { done: true, value: undefined };
            },
            [Symbol.asyncIterator]: () => iterator,
        };
        return iterator;
    }

    async [Symbol.asyncDispose](): Promise<void> {
        await this.close();
    }

    async #next(): Promise<IteratorResult<string | Buffer, undefined>> {
        // The time the caller spent on the last message is not the server's: the idle clock starts again here. Only a
        // complete frame gets a caller here again, so a server dripping bytes cannot use it.
        this.#lastFrameAt = performance.now();
        for (;;) {
            const message = this.#takeMessage();
            if (message !== undefined) return { done: false, value: message };
            if (this.#state !== 'open') return { done: true, value: undefined };
            const chunk = this.#socket.read() as Buffer | null;
            if (chunk !== null) {
                this.#feed(chunk);
                continue;
            }
            await this.#wait();
        }
    }

    /**
     * The next queued message. Once the connection failed, only the messages a protocol violation let through
     * (#deliverable: those complete before it); then the failure is thrown.
     */
    #takeMessage(): string | Buffer | undefined {
        if (this.#failure === undefined) return this.#messages.shift();
        if (this.#deliverable === 0) throw this.#failure;
        this.#deliverable--;
        return this.#messages.shift();
    }

    async #close(code: number, reason: string): Promise<void> {
        const began = this.#beginClose(code, reason);
        // Read until the server's close frame (messages are dropped) or the end of the connection; the close timer
        // bounds both.
        while (began && this.#state === 'closing' && !this.#socketClosed) {
            if (this.#feedNext()) continue;
            await this.#wait();
        }
        // The socket ends on its own now (the server's turn), or is destroyed by the close timer.
        await this.#closed;
    }

    /** Sends the close frame of an open connection; `false` when there is nothing to hand-shake (already closing, failed or gone). */
    #beginClose(code: number, reason: string): boolean {
        if (this.#state !== 'open' || this.#failure !== undefined || this.#socketClosed) return false;
        this.#writeClose(code, reason);
        this.#state = 'closing';
        this.#armCloseTimer();
        // A loop waiting for a message ends.
        this.#wakeAll();
        return true;
    }

    /** Feeds what the socket has now; `false` when it has nothing. */
    #feedNext(): boolean {
        const chunk = this.#socket.read() as Buffer | null;
        if (chunk === null) return false;
        this.#feed(chunk);
        return true;
    }

    #feed(chunk: Buffer): void {
        const framesBefore = this.#parser.frames;
        const { items, violation } = this.#parse(chunk);
        // Any complete frame is the server being there, a fragment of a message not complete yet included.
        if (this.#parser.frames !== framesBefore) {
            this.#lastFrameAt = performance.now();
            this.#pingSentAt = undefined;
        }
        for (const item of items) {
            if (this.#handle(item)) return;
        }
        if (violation) this.#failFrame(violation);
    }

    /** What the parser read of `chunk` and, after a violation by the server, the violation: what came before it still counts. */
    #parse(chunk: Buffer): { items: readonly Incoming[]; violation?: FrameError } {
        try {
            return { items: this.#parser.push(chunk) };
        } catch (err: unknown) {
            if (!(err instanceof FrameError)) throw err;
            return { items: err.items, violation: err };
        }
    }

    /** Fails the connection for a violation; the messages already queued are still read before the failure. */
    #failFrame(err: FrameError): void {
        if (this.#failure === undefined) this.#deliverable = this.#messages.length;
        this.#fail(err.closeCode === 1009 ? wsMessageTooLarge(this.#settings.maxMessageSize) : wsProtocol(err.message), err.closeCode);
    }

    /** `true` once nothing after `item` is to be read: the server closed. */
    #handle(item: Incoming): boolean {
        if (item.kind === 'close') {
            // Nothing after a close frame is read.
            this.#serverClosed(item.code, item.reason);
            return true;
        }
        if (item.kind === 'ping') this.#pong(item.payload);
        else if (item.kind === 'message' && this.#state === 'open') this.#messages.push(item.data);
        return false;
    }

    #serverClosed(code: number, reason: string): void {
        this.#closeCode = code;
        this.#closeReason = reason;
        // Its own code back (an empty close for none: 1005 never goes on the wire), unless the client closed first.
        if (this.#state === 'open') this.#writeClose(code === 1005 ? undefined : code, '');
        this.#state = 'closed';
        this.#socket.end();
        this.#discardRest();
        this.#armCloseTimer();
        this.#wakeAll();
    }

    /**
     * Nothing reads the socket once the connection is closed, and an unread socket never reaches its end, so it would
     * not close until the close timer (unref'd) destroyed it: on Linux the process could exit with `close()` still
     * pending. What still comes is discarded instead, so the server's end closes the socket.
     */
    #discardRest(): void {
        this.#socket.removeAllListeners('readable');
        this.#socket.resume();
    }

    /** Fails the connection: with `closeCode`, the close frame is sent first (RFC 6455 7.1.7), then the socket ends. */
    #fail(error: unknown, closeCode?: number): void {
        if (this.#failure === undefined) this.#failure = error;
        if (closeCode !== undefined && this.#state === 'open' && !this.#socketClosed) {
            this.#writeClose(closeCode, '');
            this.#state = 'closed';
            this.#socket.end();
            this.#discardRest();
            this.#armCloseTimer();
        } else {
            this.#socket.destroy();
        }
        this.#wakeAll();
    }

    #onSocketClose(): void {
        if (this.#socketClosed) return;
        this.#socketClosed = true;
        clearTimeout(this.#timer);
        clearTimeout(this.#writeTimer);
        clearTimeout(this.#closeTimer);
        if (this.#onAbort) this.#settings.signal?.removeEventListener('abort', this.#onAbort);
        // Ended without a close frame: never a clean end.
        if (this.#state === 'open' && this.#failure === undefined) this.#failure = incompleteResponse();
        this.#state = 'closed';
        this.#failPendingWrites();
        this.#wakeAll();
        this.#settings.onClosed();
    }

    #failPendingWrites(): void {
        for (const fail of this.#pendingWrites) fail(this.#failure ?? wsClosed());
        this.#pendingWrites.clear();
    }

    #writeClose(code: number | undefined, reason: string): void {
        const payload = code === undefined ? Buffer.alloc(0) : Buffer.concat([Buffer.from([code >> 8, code & 0xff]), Buffer.from(reason)]);
        this.#socket.write(encodeFrame(Opcode.Close, payload, nextMask()));
    }

    #pong(payload: Buffer): void {
        if (this.#state !== 'open') return;
        if (this.#socket.writableNeedDrain) this.#pendingPong = payload;
        else this.#socket.write(encodeFrame(Opcode.Pong, payload, nextMask()));
    }

    #write(frame: Buffer): Promise<void> {
        return new Promise((resolve, reject) => {
            // Settled by the write's callback or, if the socket closes with the write still pending (a destroyed socket
            // need not call it back), by the close.
            const fail = (err: unknown) => reject(err);
            this.#pendingWrites.add(fail);
            this.#armWriteTimer();
            this.#socket.write(frame, (err?: Error | null) => {
                if (!this.#pendingWrites.delete(fail)) return;
                // Progress: the timer starts again for what is still queued.
                clearTimeout(this.#writeTimer);
                this.#writeTimer = undefined;
                if (this.#pendingWrites.size > 0) this.#armWriteTimer();
                if (err) reject(this.#failure ?? toNetworkError(err));
                else resolve();
            });
        });
    }

    #armWriteTimer(): void {
        const timeout = this.#settings.socketTimeoutMs;
        if (timeout > 0 && this.#writeTimer === undefined) this.#writeTimer = setTimeout(() => this.#fail(idleTimeout(timeout)), timeout);
    }

    #armCloseTimer(): void {
        if (this.#closeTimer !== undefined || this.#socketClosed) return;
        this.#closeTimer = setTimeout(() => this.#socket.destroy(), this.#settings.closeTimeoutMs);
        this.#closeTimer.unref();
    }

    #wait(): Promise<void> {
        return new Promise(resolve => {
            this.#waiters.push(resolve);
            this.#armIdle();
        });
    }

    #wakeAll(): void {
        clearTimeout(this.#timer);
        this.#timer = undefined;
        const waiters = this.#waiters;
        this.#waiters = [];
        for (const wake of waiters) wake();
    }

    /**
     * While a message is awaited: with `pingIntervalMs`, a ping once the server has been quiet that long, then
     * `socketTimeoutMs` for any frame to arrive; without it, `socketTimeoutMs` since the last frame. During the close
     * handshake the close timer bounds the wait instead.
     */
    #armIdle(): void {
        if (this.#state !== 'open' || this.#timer !== undefined) return;
        const now = performance.now();
        const wakeAt = this.#nextWake(now);
        if (wakeAt !== undefined) this.#timer = setTimeout(() => this.#wakeAll(), Math.max(1, Math.ceil(wakeAt - now)));
    }

    /** When to wake up and look again; `undefined` for never (no limit set, or the connection just failed). */
    #nextWake(now: number): number | undefined {
        const { socketTimeoutMs: timeout, pingIntervalMs: interval } = this.#settings;
        if (interval > 0 && this.#pingSentAt === undefined) return this.#pingWake(now, interval, timeout);
        if (timeout > 0) return this.#deadlineWake(now, timeout);
        return undefined;
    }

    /** Quiet for `interval`: the ping goes out now, and `timeout` is what the server has to answer with any frame. */
    #pingWake(now: number, interval: number, timeout: number): number | undefined {
        const pingAt = this.#lastFrameAt + interval;
        if (pingAt > now) return pingAt;
        this.#socket.write(encodeFrame(Opcode.Ping, EMPTY, nextMask()));
        this.#pingSentAt = now;
        return timeout > 0 ? now + timeout : undefined;
    }

    #deadlineWake(now: number, timeout: number): number | undefined {
        const deadline = (this.#pingSentAt ?? this.#lastFrameAt) + timeout;
        if (deadline > now) return deadline;
        this.#fail(idleTimeout(timeout));
        return undefined;
    }
}
