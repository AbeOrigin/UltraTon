/**
 * Behaviour of the client, fetch, retry and request-body paths that no other test reaches: written before these
 * functions were split into steps, so that the split is held to what they did.
 */
import { describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net, { type AddressInfo, type Socket } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';
import { UltraTonNetworkError } from '../src/errors.ts';

describe('paths the other tests do not reach', () => {
    it('a request path that is not a string is a TypeError naming what it is', async (t) => {
        const client = new UltraTonClient({ baseUrl: 'https://api.example.test/v1', permitReservedIps: true });
        t.after(() => client.close());
        await assert.rejects(client.get(123 as unknown as string), { name: 'TypeError', message: 'UltraTon: Expected the request URL to be a string, received number.' });
        await assert.rejects(client.get(null as unknown as string), { name: 'TypeError', message: 'UltraTon: Expected the request URL to be a string, received null.' });
    });

    it('websocket() leaves a string that is not a URL for the engine to reject', async (t) => {
        const client = new UltraTonClient({ permitReservedIps: true });
        t.after(() => client.close());
        await assert.rejects(client.websocket('not a url'), { message: 'UltraTon: Invalid URL provided.' });
        await assert.rejects(client.websocket('https://example.test/'), { name: 'TypeError', message: 'UltraTon: Expected a ws: or wss: URL for websocket(), received a https: URL.' });
    });

    it('a stream body whose iterator throws when released does not hide the error that refused the request', async (t) => {
        const client = new UltraTonClient({ permitReservedIps: true });
        t.after(() => client.close());
        const hostile = { [Symbol.asyncIterator]() { throw new Error('hostile iterator'); } };
        await assert.rejects(client.get('http://127.0.0.1:1/', { body: hostile as unknown as AsyncIterable<Uint8Array> }), { name: 'TypeError', message: 'UltraTon: GET and HEAD requests cannot have a body.' });
    });

    it('gives the error of a failed attempt when the wait before the next one would not fit in the budget', async (t) => {
        mock.method(Math, 'random', () => 0.99);
        t.after(() => mock.restoreAll());
        const sockets = new Set<Socket>();
        let requests = 0;
        const server = http.createServer(req => { requests++; req.socket.destroy(); });
        server.on('connection', s => sockets.add(s));
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
        const client = new UltraTonClient({ permitReservedIps: true });
        t.after(() => client.close());
        const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
        await assert.rejects(client.get(url, { retry: 3, timeoutMs: 200 }), (err: unknown) => err instanceof UltraTonNetworkError);
        assert.equal(requests, 1);
    });

    it('fetch() rejects with fetch failed when the status is one a Response cannot represent', async (t) => {
        const sockets = new Set<Socket>();
        const server = net.createServer(socket => {
            sockets.add(socket);
            socket.on('error', () => {});
            socket.once('data', () => socket.end('HTTP/1.1 600 Odd\r\ncontent-length: 0\r\nconnection: close\r\n\r\n'));
        });
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
        const client = new UltraTonClient({ permitReservedIps: true });
        t.after(() => client.close());
        await assert.rejects(client.fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`), (err: unknown) => {
            assert.ok(err instanceof TypeError);
            assert.equal(err.message, 'fetch failed');
            assert.ok(err.cause instanceof RangeError);
            return true;
        });
    });
});
