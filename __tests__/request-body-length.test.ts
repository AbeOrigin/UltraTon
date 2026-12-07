/**
 * A request body's size is taken from the bytes themselves, never from a `length` (or `byteLength`) property the caller
 * put on the object: a Buffer claiming 0 bytes would otherwise go out with `content-length: 0` followed by its real
 * bytes, a second request smuggled onto a keep-alive connection, and slip past `maxRequestBodySize`. Both engines,
 * buffered and streamed bodies.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer as createH2Server } from 'node:http2';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import { UltraTonClient } from '../src/http-client.ts';

const SMUGGLED = 'GET /smuggled HTTP/1.1\r\nhost: x\r\n\r\n';

/** `bytes` with own `length` and `byteLength` properties that say 0. */
function lying<T extends Uint8Array>(bytes: T): T {
    Object.defineProperty(bytes, 'length', { value: 0 });
    Object.defineProperty(bytes, 'byteLength', { value: 0 });
    return bytes;
}

type Seen = { paths: string[]; lengths: (string | undefined)[]; bodies: string[] };

async function h1Server(t: TestContext): Promise<{ url: string; seen: Seen }> {
    const seen: Seen = { paths: [], lengths: [], bodies: [] };
    const srv = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
            seen.paths.push(String(req.url));
            seen.lengths.push(req.headers['content-length']);
            seen.bodies.push(Buffer.concat(chunks).toString('latin1'));
            res.end('ok');
        });
    });
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve));
    t.after(() => srv.close());
    return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, seen };
}

async function h2Server(t: TestContext): Promise<{ url: string; seen: Seen }> {
    const seen: Seen = { paths: [], lengths: [], bodies: [] };
    const srv = createH2Server().on('stream', (stream, headers) => {
        const chunks: Buffer[] = [];
        stream.on('error', () => {});
        stream.on('data', (c: Buffer) => chunks.push(c));
        stream.on('end', () => {
            seen.paths.push(String(headers[':path']));
            seen.lengths.push(headers['content-length'] as string | undefined);
            seen.bodies.push(Buffer.concat(chunks).toString('latin1'));
            stream.respond({ ':status': 200 });
            stream.end('ok');
        });
    });
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve));
    t.after(() => srv.close());
    return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, seen };
}

describe('a request body whose own length property lies', () => {
    for (const http2 of [false, true]) {
        const name = http2 ? 'HTTP/2' : 'HTTP/1.1';
        it(`goes out with its real content-length and nothing smuggled (${name}, Buffer)`, async (t) => {
            const { url, seen } = await (http2 ? h2Server : h1Server)(t);
            const client = new UltraTonClient({ http2, permitReservedIps: true, retry: 0 });
            t.after(() => client.close());
            const res = await client.post(`${url}/upload`, { body: lying(Buffer.from(SMUGGLED)), timeoutMs: 5000 });
            assert.equal(res.statusCode, 200);
            // A second request on the same keep-alive connection would show up as /smuggled.
            await client.get(`${url}/next`, { timeoutMs: 5000 });
            assert.deepEqual(seen.paths, ['/upload', '/next']);
            assert.equal(seen.lengths[0], String(SMUGGLED.length));
            assert.equal(seen.bodies[0], SMUGGLED);
        });

        it(`is held to maxRequestBodySize by its real size (${name}, Buffer and stream)`, async (t) => {
            const { url, seen } = await (http2 ? h2Server : h1Server)(t);
            const client = new UltraTonClient({ http2, permitReservedIps: true, retry: 0, maxRequestBodySize: 4 });
            t.after(() => client.close());
            await assert.rejects(
                client.post(`${url}/buffer`, { body: lying(Buffer.from(SMUGGLED)), timeoutMs: 5000 }),
                { code: 'ERR_ULTRATON_REQUEST_BODY_TOO_LARGE' },
            );
            await assert.rejects(
                client.post(`${url}/stream`, { body: Readable.from([lying(new Uint8Array(Buffer.from(SMUGGLED)))]), timeoutMs: 5000 }),
                { code: 'ERR_ULTRATON_REQUEST_BODY_TOO_LARGE' },
            );
            assert.ok(!seen.paths.includes('/buffer') && !seen.paths.includes('/smuggled'));
        });
    }

    it('counts a streamed chunk by its real size against content-length', async (t) => {
        const { url } = await h1Server(t);
        const client = new UltraTonClient({ permitReservedIps: true, retry: 0 });
        t.after(() => client.close());
        await assert.rejects(
            client.post(`${url}/declared`, {
                body: Readable.from([lying(new Uint8Array(Buffer.from(SMUGGLED)))]),
                headers: { 'content-length': '0' },
                timeoutMs: 5000,
            }),
            { code: 'ERR_ULTRATON_REQUEST_BODY_LENGTH' },
        );
    });

    it('frames a streamed chunk by its real size on a chunked upload (HTTP/1.1)', async (t) => {
        // Framed by a fake length of 0, these bytes would go out raw: the terminating chunk, then a second request.
        const payload = `0\r\n\r\n${SMUGGLED}`;
        const { url, seen } = await h1Server(t);
        const client = new UltraTonClient({ permitReservedIps: true, retry: 0 });
        t.after(() => client.close());
        const res = await client.post(`${url}/upload`, { body: Readable.from([lying(new Uint8Array(Buffer.from(payload)))]), timeoutMs: 5000 });
        assert.equal(res.statusCode, 200);
        await client.get(`${url}/next`, { timeoutMs: 5000 });
        assert.deepEqual(seen.paths, ['/upload', '/next']);
        assert.equal(seen.bodies[0], payload);
    });
});
