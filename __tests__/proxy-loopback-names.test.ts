/**
 * With the proxy resolving names (`resolve: 'proxy'`, `socks5h:`), a loopback name (`localhost`, `*.localhost`, RFC
 * 6761, trailing dots included) would reach the proxy's own loopback, while 127.0.0.1 and [::1] are refused. Such a
 * name is judged as loopback before anything is sent to the proxy, by both engines, the WebSocket and explain().
 * Fake proxies on loopback that record what reaches them and answer nothing useful.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';
import { mockDns, v4 } from './fixtures/net-fixtures.ts';

/** A proxy that counts the connections it accepts and closes each at once. */
async function fakeProxy(t: TestContext): Promise<{ port: number; connections: () => number }> {
    let accepted = 0;
    const server = net.createServer(socket => { accepted++; socket.on('error', () => undefined); socket.destroy(); });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
    t.after(() => new Promise<void>(r => server.close(() => r())));
    return { port: (server.address() as AddressInfo).port, connections: () => accepted };
}

const LOOPBACK_NAMES = ['localhost', 'localhost.', 'metadata.localhost', 'a.b.localhost.'];
const RESERVED = { code: 'ERR_ULTRATON_RESERVED_IP' };

for (const http2 of [false, true]) {
    for (const scheme of ['http', 'socks5h'] as const) {
        describe(`loopback names through a proxy that resolves them (${http2 ? 'HTTP/2' : 'HTTP/1'}, ${scheme})`, () => {
            const proxyFor = (port: number) => scheme === 'http'
                ? { url: `http://127.0.0.1:${port}`, resolve: 'proxy' as const }
                : `socks5h://127.0.0.1:${port}`;

            it('are refused like 127.0.0.1 before the proxy is contacted', async (t) => {
                mockDns(t, {});
                const proxy = await fakeProxy(t);
                const client = new UltraTonClient({ http2, proxy: proxyFor(proxy.port), timeoutMs: 3000 } as any);
                t.after(() => client.close());
                for (const name of LOOPBACK_NAMES) {
                    await assert.rejects(client.get(`https://${name}:6379/`), RESERVED, name);
                }
                await assert.rejects(client.get('https://127.0.0.1:6379/'), RESERVED);
                await assert.rejects(client.websocket('wss://localhost:6379/'), RESERVED);
                assert.equal(proxy.connections(), 0);
            });

            it('reach the proxy when the policy allows loopback or names the host', async (t) => {
                mockDns(t, {});
                const proxy = await fakeProxy(t);
                for (const permitReservedIps of [true, ['127.0.0.0/8'], ['::1'], ['localhost']]) {
                    const client = new UltraTonClient({ http2, proxy: proxyFor(proxy.port), permitReservedIps, timeoutMs: 3000, retry: 0 } as any);
                    t.after(() => client.close());
                    const err = await client.get('https://localhost:6379/').catch((e: unknown) => e) as { code?: string };
                    assert.notEqual(err.code, 'ERR_ULTRATON_RESERVED_IP', JSON.stringify(permitReservedIps));
                }
                assert.ok(proxy.connections() >= 4);
            });

            it('a public name still goes to the proxy', async (t) => {
                mockDns(t, {});
                const proxy = await fakeProxy(t);
                const client = new UltraTonClient({ http2, proxy: proxyFor(proxy.port), timeoutMs: 3000, retry: 0 } as any);
                t.after(() => client.close());
                const err = await client.get('https://public.example/').catch((e: unknown) => e) as { code?: string };
                assert.notEqual(err.code, 'ERR_ULTRATON_RESERVED_IP');
                assert.equal(proxy.connections(), 1);
            });
        });
    }
}

describe("explain() with resolve: 'proxy'", () => {
    it('blocks a loopback name over https as the request would, and allows a public one', async (t) => {
        mockDns(t, {});
        const client = new UltraTonClient({ proxy: { url: 'http://proxy.internal:3128', resolve: 'proxy' } });
        t.after(() => client.close());
        for (const name of LOOPBACK_NAMES) {
            const result = await client.explain(`https://${name}/`);
            assert.equal(result.verdict, 'blocked', name);
            assert.equal(result.code, 'ERR_ULTRATON_RESERVED_IP');
        }
        assert.equal((await client.explain('https://public.example/')).verdict, 'allowed');
        const allowed = new UltraTonClient({ proxy: { url: 'http://proxy.internal:3128', resolve: 'proxy' }, permitReservedIps: ['127.0.0.0/8'] });
        t.after(() => allowed.close());
        assert.equal((await allowed.explain('https://localhost/')).verdict, 'allowed');
    });

    it('judges plain http locally, since plain http never goes through the proxy', async (t) => {
        mockDns(t, { localhost: [v4('127.0.0.1')] });
        const client = new UltraTonClient({ proxy: { url: 'http://proxy.internal:3128', resolve: 'proxy' } });
        t.after(() => client.close());
        const result = await client.explain('http://localhost:1/');
        assert.equal(result.verdict, 'blocked');
        assert.equal(result.code, 'ERR_ULTRATON_RESERVED_IP');
        assert.deepEqual(result.addresses, [{ address: '127.0.0.1', family: 4, allowed: false }]);
        await assert.rejects(client.get('http://localhost:1/'), RESERVED);
    });
});
