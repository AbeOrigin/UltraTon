/**
 * A hostile server can send a body one byte at a time: 1-byte chunks of chunked encoding (HTTP/1) or 1-byte DATA frames
 * (HTTP/2). BodyReader copies small chunks into blocks instead of keeping one Buffer view per chunk, so `maxBodySize`
 * bounds the memory a body holds, not only its bytes, and the socket's read buffers are never pinned by one-byte views.
 * The same holds before a decoder (gzip). Ordinary bodies come out byte for byte the same.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import net from 'node:net';
import v8 from 'node:v8';
import vm from 'node:vm';
import { randomBytes } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { BodyReader } from '../src/helpers/body-reader.ts';
import { UltraTonClient } from '../src/http-client.ts';

v8.setFlagsFromString('--expose_gc');
const gc = vm.runInNewContext('gc') as () => void;
const KIB = 1024;

const reader = (encoding?: string, discard = false) => new BodyReader({
    maxBodySize: 4096 * KIB,
    contentEncoding: encoding,
    decompress: true,
    discard,
    tooLarge: () => new Error('too large'),
    onError: () => {},
});

/** Writes `bytes` as 1-byte views of one 64 KiB slab, and returns a WeakRef to that slab. */
function writeAsOneByteViews(target: BodyReader, bytes: Buffer): WeakRef<ArrayBuffer> {
    const slab = Buffer.allocUnsafeSlow(64 * KIB);
    bytes.copy(slab);
    for (let at = 0; at < bytes.length; at++) target.write(slab.subarray(at, at + 1));
    return new WeakRef(slab.buffer as ArrayBuffer);
}

const ticks = async (n: number) => { for (let i = 0; i < n; i++) await new Promise(resolve => setImmediate(resolve)); };

describe('BodyReader with 1-byte chunks', () => {
    it('keeps no view of the read buffer (identity)', async () => {
        const body = randomBytes(4 * KIB);
        const target = reader();
        const slab = writeAsOneByteViews(target, body);
        await ticks(1); // a WeakRef keeps its target until the current job ends
        gc();
        assert.equal(slab.deref(), undefined, 'the slab was freed: every byte was copied');
        assert.deepEqual(await target.end(), body);
        assert.equal(target.size, body.length);
    });

    it('feeds the decoder coalesced writes, not one per byte (gzip, with and without discard)', async () => {
        for (const discard of [false, true]) {
            const body = randomBytes(4 * KIB);
            const target = reader('gzip', discard);
            const slab = writeAsOneByteViews(target, gzipSync(body));
            await ticks(1); // a WeakRef keeps its target until the current job ends
            gc();
            assert.equal(slab.deref(), undefined, 'no 1-byte write is queued in the decoder');
            const data = await target.end();
            assert.deepEqual(data, discard ? Buffer.alloc(0) : body);
            assert.equal(target.size, body.length);
        }
    });

    it('counts the bytes not yet passed on in keptBytes', () => {
        const target = reader();
        for (let i = 0; i < 100; i++) target.write(Buffer.from('a'));
        assert.equal(target.keptBytes, 100);
    });
});

describe('BodyReader with ordinary chunks', () => {
    // Sizes around the copy threshold and the block size, in every order: the result is the bytes as sent.
    const sizes = [1, 7, 4 * KIB - 1, 4 * KIB, 4 * KIB + 1, 3, 16 * KIB, 64 * KIB, 64 * KIB - 5, 9, 100 * KIB, 2, 1500, 4 * KIB - 1];
    for (const encoding of [undefined, 'gzip', 'deflate']) {
        it(`returns the body byte for byte (${encoding ?? 'identity'})`, async () => {
            const parts = sizes.map(size => randomBytes(size));
            const body = Buffer.concat(parts);
            const wire = encoding === 'gzip' ? gzipSync(body) : encoding === 'deflate' ? (await import('node:zlib')).deflateSync(body) : body;
            const target = reader(encoding);
            let at = 0;
            for (const size of sizes) {
                target.write(wire.subarray(at, at + size));
                at += size;
            }
            if (at < wire.length) target.write(wire.subarray(at));
            assert.deepEqual(await target.end(), body);
            assert.equal(target.size, body.length);
        });
    }

    it('still fails a body over maxBodySize made of small chunks', () => {
        const target = new BodyReader({
            maxBodySize: 10, contentEncoding: undefined, decompress: true,
            tooLarge: () => new Error('too large'), onError: () => {},
        });
        for (let i = 0; i < 10; i++) target.write(Buffer.from('a'));
        assert.throws(() => target.write(Buffer.from('a')), /too large/);
    });
});

// ---------------------------------------------------------------------------------------------------------------------
// End to end: a hostile server on loopback, 200 000 body bytes sent one per chunk or frame.
// ---------------------------------------------------------------------------------------------------------------------

const BODY = 200_000;

/** The heap growth seen so far (after a GC), against `heap.base`; the servers sample it as they send. */
const heap = { base: 0, peak: 0 };
const sampleHeap = () => {
    gc();
    heap.peak = Math.max(heap.peak, process.memoryUsage().heapUsed - heap.base);
};

/** Samples the heap every 25 ms (and as the servers send) while `run` goes; resolves with its result and the peak growth in MiB. */
async function peakHeap<T>(run: () => Promise<T>): Promise<{ result: T; peakMiB: number }> {
    // What the previous test left (closed clients and servers) is collected first: freed later, it would hide growth.
    for (let i = 0; i < 5; i++) {
        await new Promise(resolve => setTimeout(resolve, 10));
        gc();
    }
    heap.base = process.memoryUsage().heapUsed;
    heap.peak = 0;
    const timer = setInterval(sampleHeap, 25);
    // And when the response's source ends, with the whole body taken and not yet joined: HTTP/2 can take every frame of
    // a read in one go, between two samples.
    const emit = EventEmitter.prototype.emit;
    EventEmitter.prototype.emit = function (this: EventEmitter, event: string | symbol, ...args: unknown[]) {
        if (event === 'end' && ['IncomingMessage', 'ClientHttp2Stream'].includes(this.constructor?.name)) sampleHeap();
        return emit.call(this, event, ...args);
    };
    try {
        const result = await run();
        return { result, peakMiB: heap.peak / (1024 * 1024) };
    } finally {
        clearInterval(timer);
        EventEmitter.prototype.emit = emit;
    }
}

/** Sends `wire` in batches of 2000 bytes, one per chunk or frame (`one`), sampling the heap every 10 batches; then `last`. */
function pumpOneByOne(sock: net.Socket, wire: Buffer, one: (byte: Buffer) => Buffer[], last: () => void): void {
    let at = 0;
    let batches = 0;
    const pump = () => {
        const parts: Buffer[] = [];
        for (let i = 0; i < 2000 && at < wire.length; i++, at++) parts.push(...one(wire.subarray(at, at + 1)));
        if (!sock.destroyed) sock.write(Buffer.concat(parts));
        if (++batches % 10 === 0) sampleHeap();
        if (at < wire.length) setImmediate(pump);
        else last();
    };
    pump();
}

async function listen(t: TestContext, server: net.Server): Promise<number> {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    return (server.address() as net.AddressInfo).port;
}

/** HTTP/1.1: `wire` as 1-byte chunks of chunked encoding. */
function h1Server(wire: Buffer, encoding: string | undefined): net.Server {
    return net.createServer(sock => {
        sock.on('error', () => {});
        sock.once('data', () => {
            sock.write(`HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n${encoding ? `content-encoding: ${encoding}\r\n` : ''}connection: close\r\n\r\n`);
            pumpOneByOne(sock, wire, byte => [Buffer.from('1\r\n'), byte, Buffer.from('\r\n')], () => sock.end('0\r\n\r\n'));
        });
    });
}

const frame = (type: number, flags: number, stream: number, payload = Buffer.alloc(0)) => {
    const head = Buffer.alloc(9);
    head.writeUIntBE(payload.length, 0, 3);
    head[3] = type;
    head[4] = flags;
    head.writeUInt32BE(stream, 5);
    return Buffer.concat([head, payload]);
};

/** HPACK literal without indexing, new name (short strings only). */
const literal = (name: string, value: string) => Buffer.concat([Buffer.from([0, name.length]), Buffer.from(name), Buffer.from([value.length]), Buffer.from(value)]);

/** HTTP/2 over cleartext (prior knowledge): `wire` as 1-byte DATA frames. */
function h2Server(wire: Buffer, encoding: string | undefined): net.Server {
    return net.createServer(sock => {
        sock.on('error', () => {});
        let buffered = Buffer.alloc(0);
        let preface = false;
        const send = (type: number, flags: number, stream: number, payload?: Buffer) => { if (!sock.destroyed) sock.write(frame(type, flags, stream, payload)); };
        const answer = (stream: number) => {
            send(1, 4, stream, Buffer.concat([Buffer.from([0x88]), ...(encoding ? [literal('content-encoding', encoding)] : [])]));
            pumpOneByOne(sock, wire, byte => [frame(0, 0, stream, byte)], () => send(0, 1, stream));
        };
        sock.on('data', data => {
            buffered = Buffer.concat([buffered, data]);
            if (!preface) {
                if (buffered.length < 24) return;
                buffered = buffered.subarray(24);
                preface = true;
                send(4, 0, 0);
            }
            while (buffered.length >= 9) {
                const length = buffered.readUIntBE(0, 3);
                if (buffered.length < 9 + length) break;
                const type = buffered[3];
                const flags = buffered[4];
                const stream = buffered.readUInt32BE(5) & 0x7fffffff;
                buffered = buffered.subarray(9 + length);
                if (type === 4 && !(flags & 1)) send(4, 1, 0);
                if (type === 1) answer(stream);
            }
        });
    });
}

describe('a body sent one byte per chunk or frame', () => {
    for (const http2 of [false, true]) {
        for (const encoding of [undefined, 'gzip']) {
            it(`holds about the body's size in memory (${http2 ? 'HTTP/2 DATA frames' : 'HTTP/1 chunks'}, ${encoding ?? 'identity'})`, async (t) => {
                const body = randomBytes(BODY);
                const wire = encoding ? gzipSync(body) : body;
                const port = await listen(t, (http2 ? h2Server : h1Server)(wire, encoding));
                const client = new UltraTonClient({ http2, permitReservedIps: true, maxBodySize: 4 * 1024 * 1024 });
                t.after(() => client.close());
                const { result, peakMiB } = await peakHeap(() => client.get(`http://127.0.0.1:${port}/`));
                assert.deepEqual(result.data, body);
                // One Buffer per byte held ~110-200 bytes of heap per body byte: 20-40 MiB for these 200 KB.
                assert.ok(peakMiB < 8, `peak heap growth ${peakMiB.toFixed(1)} MiB`);
            });
        }
    }
});
