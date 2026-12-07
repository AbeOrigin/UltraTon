/**
 * Small chunks on their way through a body. A streamed body (`stream()`, `fetch()`, `events()`) sent one byte per
 * chunk is coalesced like a buffered one: an unread stream holds blocks, not one Buffer per byte at every stage, and
 * backpressure still stops the server. A small chunk is still delivered at once (an event is never held back for the
 * next one), and a stalled buffered body that took two bytes holds a small block, not a 64 KiB one.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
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
const MIB = 1024 * KIB;

const settle = async () => {
    for (let i = 0; i < 5; i++) {
        await new Promise(resolve => setTimeout(resolve, 20));
        gc();
    }
};

async function listen(t: TestContext, server: net.Server): Promise<string> {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    return `http://127.0.0.1:${(server.address() as net.AddressInfo).port}/`;
}

/** HTTP/1.1, chunked: `wire` one byte per chunk, as fast as the socket takes it; `sent.bytes` counts the body bytes written. */
function oneByteServer(wire: Buffer, sent: { bytes: number }, encoding?: string): net.Server {
    return net.createServer(sock => {
        sock.on('error', () => {});
        sock.once('data', () => {
            sock.write(`HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n${encoding ? `content-encoding: ${encoding}\r\n` : ''}connection: close\r\n\r\n`);
            const pump = () => {
                while (sent.bytes < wire.length) {
                    const parts: Buffer[] = [];
                    for (let i = 0; i < 512 && sent.bytes < wire.length; i++, sent.bytes++) {
                        parts.push(Buffer.from('1\r\n'), wire.subarray(sent.bytes, sent.bytes + 1), Buffer.from('\r\n'));
                    }
                    if (!sock.write(Buffer.concat(parts))) return void sock.once('drain', pump);
                }
                sock.end('0\r\n\r\n');
            };
            pump();
        });
    });
}

async function readAll(body: ReadableStream<Uint8Array>): Promise<Buffer> {
    const parts: Uint8Array[] = [];
    for await (const part of body) parts.push(part);
    return Buffer.concat(parts);
}

describe('a streamed body sent one byte per chunk', () => {
    it('holds blocks while unread, and backpressure still stops the server (HTTP/1 chunks)', async (t) => {
        const body = randomBytes(8 * MIB); // more than the loopback buffers of a Linux runner take
        const sent = { bytes: 0 };
        const url = await listen(t, oneByteServer(body, sent));
        const client = new UltraTonClient({ permitReservedIps: true, maxBodySize: 64 * MIB });
        t.after(() => client.close());
        await settle();
        const before = process.memoryUsage().heapUsed;
        const res = await client.stream(url);
        // Long enough for the server to fill every buffer on the way; nobody reads.
        await new Promise(resolve => setTimeout(resolve, 1000));
        await settle();
        const heldMiB = (process.memoryUsage().heapUsed - before) / MIB;
        assert.ok(sent.bytes < body.length, `the server was pushed back (sent ${sent.bytes} of ${body.length})`);
        // One Buffer per byte at every stage held ~20 MiB here; Node's own response buffer still keeps its 16 KiB
        // (plus the rest of one socket read) as 1-byte chunks: ~5-6 MiB on Windows, ~16 MiB on the Linux runners.
        // A constant per stream, not per body byte; the bound only has to stay far under what a body-sized pile costs.
        assert.ok(heldMiB < 24,`an unread stream holds ${heldMiB.toFixed(1)} MiB`);
        assert.deepEqual(await readAll(res.body!), body);
    });

    for (const encoding of [undefined, 'gzip']) {
        it(`comes out byte for byte (${encoding ?? 'identity'})`, async (t) => {
            const body = randomBytes(64 * KIB);
            const url = await listen(t, oneByteServer(encoding ? gzipSync(body) : body, { bytes: 0 }, encoding));
            const client = new UltraTonClient({ permitReservedIps: true });
            t.after(() => client.close());
            const res = await client.stream(url);
            assert.deepEqual(await readAll(res.body!), body);
        });
    }

    it('delivers a small chunk at once, without waiting for the next one', async (t) => {
        const url = await listen(t, net.createServer(sock => {
            sock.on('error', () => {});
            sock.once('data', () => {
                sock.write('HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-type: text/event-stream\r\n\r\n');
                sock.write('d\r\ndata: hello\n\n\r\n'); // then stalls
            });
            t.after(() => sock.destroy());
        }));
        const client = new UltraTonClient({ permitReservedIps: true, socketTimeoutMs: 0 });
        t.after(() => client.close());
        const res = await client.stream(url);
        const reader = res.body!.getReader();
        const first = await Promise.race([
            reader.read(),
            new Promise<never>((_resolve, reject) => setTimeout(() => reject(new Error('the chunk was held back')), 2000)),
        ]);
        assert.equal(Buffer.from(first.value!).toString(), 'data: hello\n\n');
        await reader.cancel();
    });
});

describe('a stalled buffered body that took two bytes', () => {
    it('holds a small block, not a 64 KiB one', async () => {
        const readers: BodyReader[] = [];
        await settle();
        const before = process.memoryUsage().arrayBuffers;
        for (let i = 0; i < 200; i++) {
            const reader = new BodyReader({
                maxBodySize: 64 * MIB, contentEncoding: undefined, decompress: true,
                tooLarge: () => new Error('too large'), onError: () => {},
            });
            reader.write(Buffer.from('a'));
            reader.write(Buffer.from('b'));
            readers.push(reader);
        }
        await settle();
        const perReaderKiB = (process.memoryUsage().arrayBuffers - before) / readers.length / KIB;
        assert.ok(perReaderKiB < 16, `${perReaderKiB.toFixed(1)} KiB per stalled body`);
        assert.deepEqual(await readers[0].end(), Buffer.from('ab'));
    });
});
