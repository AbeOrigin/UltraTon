/**
 * A Response from client.fetch() whose body the caller drops (never read, never cancelled) must not hold its
 * connection (HTTP/1) or stream (HTTP/2) for as long as the server keeps it open: once the Response is garbage
 * collected, its body is cancelled. With maxConcurrency, a body the server finished sending gives its slot back
 * when it has arrived, read or not.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer as createH2Server, type ServerHttp2Stream } from 'node:http2';
import type { AddressInfo, Socket } from 'node:net';
import v8 from 'node:v8';
import vm from 'node:vm';
import { UltraTonClient } from '../src/http-client.ts';

v8.setFlagsFromString('--expose_gc');
const gc = vm.runInNewContext('gc') as () => void;
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** Collects garbage until `done` holds, for up to `ms`. */
async function collectUntil(done: () => boolean, ms = 3000): Promise<boolean> {
    for (const until = Date.now() + ms; Date.now() < until;) {
        gc();
        await sleep(20);
        if (done()) return true;
    }
    return done();
}

/** A server whose responses start a body and never end it; `open()` counts its live connections (HTTP/1) or streams (HTTP/2). */
async function endlessServer(t: TestContext, http2: boolean) {
    const sockets = new Set<Socket>();
    let streams = 0;
    const srv = http2
        ? createH2Server().on('stream', (stream: ServerHttp2Stream) => {
            streams++;
            stream.on('close', () => streams--);
            stream.on('error', () => {});
            stream.respond({ ':status': 500 });
            stream.write('error: ');
        })
        : http.createServer((_req, res) => {
            res.writeHead(500);
            res.write('error: ');
        });
    srv.on('connection', (s: Socket) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
    t.after(async () => {
        for (const s of sockets) s.destroy();
        await new Promise<void>(r => srv.close(() => r()));
    });
    return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`, open: () => http2 ? streams : sockets.size };
}

/** Fetches `url` and keeps nothing of the Response but its status. */
async function statusOnly(client: UltraTonClient, url: string): Promise<number> {
    return (await client.fetch(url)).status;
}

describe('client.fetch(): a dropped Response', () => {
    for (const http2 of [false, true]) {
        for (const maxConcurrency of [undefined, 2]) {
            it(`frees its ${http2 ? 'stream' : 'connection'} once collected (${http2 ? 'HTTP/2' : 'HTTP/1'}${maxConcurrency ? ', maxConcurrency' : ''})`, async (t) => {
                const server = await endlessServer(t, http2);
                const client = new UltraTonClient({ http2, permitReservedIps: true, socketTimeoutMs: 0, timeoutMs: 5000, ...(maxConcurrency ? { maxConcurrency } : {}) });
                t.after(() => client.close());
                for (let i = 0; i < (maxConcurrency ?? 3); i++) assert.equal(await statusOnly(client, server.url), 500);
                assert.ok(server.open() > 0);
                assert.ok(await collectUntil(() => server.open() === 0), `still open: ${server.open()}`);
                // The slots came back with them.
                if (maxConcurrency) assert.equal(await statusOnly(client, server.url), 500);
            });
        }
    }

    it('leaves a body taken out of the Response readable', async (t) => {
        const srv = http.createServer((_req, res) => {
            res.write('one ');
            setTimeout(() => res.end('two'), 200);
        });
        await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
        t.after(() => srv.close());
        const client = new UltraTonClient({ permitReservedIps: true });
        t.after(() => client.close());
        const body = (await client.fetch(`http://127.0.0.1:${(srv.address() as AddressInfo).port}/`)).body!;
        await collectUntil(() => false, 300);
        assert.equal(await new Response(body).text(), 'one two');
    });

    it('leaves a clone readable once the original is collected', async (t) => {
        const srv = http.createServer((_req, res) => {
            res.write('one ');
            setTimeout(() => res.end('two'), 200);
        });
        await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
        t.after(() => srv.close());
        const client = new UltraTonClient({ permitReservedIps: true });
        t.after(() => client.close());
        const copy = (await client.fetch(`http://127.0.0.1:${(srv.address() as AddressInfo).port}/`)).clone();
        await collectUntil(() => false, 300);
        assert.equal(await copy.text(), 'one two');
    });
});

describe('maxConcurrency: a complete body nobody reads', () => {
    async function closingServer(t: TestContext) {
        const srv = http.createServer((_req, res) => {
            res.writeHead(404, { 'content-type': 'text/plain', connection: 'close' });
            res.end('not found');
        });
        await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
        t.after(() => srv.close());
        return `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;
    }

    // No GC here: the slot comes back because the body arrived whole, not because the Response was collected.
    it('gives the slot back once the body has arrived (fetch)', async (t) => {
        const url = await closingServer(t);
        const client = new UltraTonClient({ permitReservedIps: true, maxConcurrency: 1, timeoutMs: 1000 });
        t.after(() => client.close());
        const first = await client.fetch(url);
        assert.equal(first.status, 404);
        await sleep(100);
        const second = await client.fetch(url);
        assert.equal(second.status, 404);
        assert.equal(await second.text(), 'not found');
        assert.equal(await first.text(), 'not found', 'the first body is still there to read');
    });

    it('gives the slot back once the body has arrived (stream)', async (t) => {
        const url = await closingServer(t);
        const client = new UltraTonClient({ permitReservedIps: true, maxConcurrency: 1, timeoutMs: 1000 });
        t.after(() => client.close());
        const first = await client.stream(url);
        await sleep(100);
        const second = await client.stream(url);
        assert.equal(second.statusCode, 404);
        assert.equal(await new Response(second.body).text(), 'not found');
        assert.equal(await new Response(first.body).text(), 'not found');
    });
});
