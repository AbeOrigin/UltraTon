/**
 * A `headers` function is called once per call, with the URL of the first hop, so what it returns is scoped to that
 * origin: on a redirect to another origin its headers are dropped as `redirectHeaders: 'safe'` drops custom headers
 * (content negotiation and the user agent still follow), and they stay dropped if a later hop comes back. A header the
 * request sets itself follows the usual rules. Same-origin hops keep everything. Loopback only, both engines.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer as createH2Server, type ServerHttp2Session } from 'node:http2';
import type { AddressInfo, Socket } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';

type Seen = Record<string, string | undefined>;

/** '/to?u=<url>' redirects (302) to that URL; anything else answers with the request headers as JSON. */
async function serve(t: TestContext, http2: boolean) {
    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => {
        const url = new URL(String(req.url), 'http://x');
        if (url.pathname === '/to') {
            res.writeHead(302, { location: String(url.searchParams.get('u')) });
            res.end();
            return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(req.headers));
    };
    const server = http2 ? createH2Server(handler as never) : http.createServer(handler);
    const sessions = new Set<ServerHttp2Session>();
    const sockets = new Set<Socket>();
    server.on('session', (s: ServerHttp2Session) => { sessions.add(s); s.on('close', () => sessions.delete(s)); });
    server.on('connection', (s: Socket) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
    t.after(async () => {
        for (const s of sessions) s.destroy();
        for (const s of sockets) s.destroy();
        await new Promise<void>(r => server.close(() => r()));
    });
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const via = (from: string, to: string) => `${from}/to?u=${encodeURIComponent(to)}`;

for (const http2 of [false, true]) {
    describe(`headers function across a redirect (${http2 ? 'h2c' : 'HTTP/1.1'})`, () => {
        async function setup(t: TestContext) {
            const a = await serve(t, http2);
            const b = await serve(t, http2);
            const client = new UltraTonClient({
                http2, permitReservedIps: true, maxRedirects: 5,
                headers: () => ({ 'X-Fn-Token': 'token-for-a', 'Accept-Language': 'es', 'X-Shared': 'from-fn' }),
            });
            t.after(() => client.close());
            return { a, b, client };
        }

        it('drops what the function returned on a hop to another origin, keeping the safe headers and the request\'s own', async (t) => {
            const { a, b, client } = await setup(t);
            const seen = (await client.get(via(a, `${b}/echo`), { headers: { 'x-own': '1', 'X-Shared': 'from-request' } })).json<Seen>();
            assert.equal(seen['x-fn-token'], undefined);
            assert.equal(seen['accept-language'], 'es');
            assert.equal(seen['x-own'], '1');
            assert.equal(seen['x-shared'], 'from-request');
            assert.ok(seen['user-agent']);
        });

        it('keeps them on a hop within the origin', async (t) => {
            const { a, client } = await setup(t);
            const seen = (await client.get(via(a, `${a}/echo`))).json<Seen>();
            assert.equal(seen['x-fn-token'], 'token-for-a');
            assert.equal(seen['x-shared'], 'from-fn');
        });

        it('once dropped, they stay dropped on a hop back to the first origin', async (t) => {
            const { a, b, client } = await setup(t);
            const seen = (await client.get(via(a, via(b, `${a}/echo`)))).json<Seen>();
            assert.equal(seen['x-fn-token'], undefined);
            assert.equal(seen['x-shared'], undefined);
            assert.equal(seen['accept-language'], 'es');
        });

        it('stays dropped through maxConcurrency, retry and fetch()', async (t) => {
            const a = await serve(t, http2);
            const b = await serve(t, http2);
            const client = new UltraTonClient({
                http2, permitReservedIps: true, maxRedirects: 5, maxConcurrency: 1, retry: 1,
                headers: () => ({ 'X-Fn-Token': 'token-for-a' }),
            });
            t.after(() => client.close());
            assert.equal((await client.get(via(a, `${b}/echo`))).json<Seen>()['x-fn-token'], undefined);
            const fetched = await (await client.fetch(via(a, `${b}/echo`))).json() as Seen;
            assert.equal(fetched['x-fn-token'], undefined);
        });

        it('without a redirect, everything the function returned is sent', async (t) => {
            const { a, client } = await setup(t);
            const seen = (await client.post(`${a}/echo`, { json: { x: 1 } })).json<Seen>();
            assert.equal(seen['x-fn-token'], 'token-for-a');
        });
    });
}
