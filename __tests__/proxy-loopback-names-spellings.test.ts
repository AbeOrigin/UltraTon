/**
 * With the proxy resolving names (`resolve: 'proxy'`, `socks5h:`), every spelling of a loopback name is judged as
 * loopback before anything is sent to the proxy: `localhost` as the last label whatever comes before it (empty labels
 * included) and the loopback names of common hosts files. And the check stays linear on a hostile name: a long run of
 * dots costs a few milliseconds, not a blocked event loop. Fake proxies on loopback that count connections.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';
import { assertProxyResolvedName } from '../src/security/dns-pinner.ts';
import { mockDns } from './fixtures/net-fixtures.ts';

async function fakeProxy(t: TestContext): Promise<{ port: number; connections: () => number }> {
    let accepted = 0;
    const server = net.createServer(socket => { accepted++; socket.on('error', () => undefined); socket.destroy(); });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
    t.after(() => new Promise<void>(r => server.close(() => r())));
    return { port: (server.address() as AddressInfo).port, connections: () => accepted };
}

const SPELLINGS = ['a..localhost', '.localhost', 'LOCALHOST.LOCALDOMAIN', 'localhost.localdomain.', 'localhost4',
    'localhost4.localdomain4', 'localhost6', 'localhost6.localdomain6', 'ip6-localhost', 'ip6-loopback'];
const RESERVED = { code: 'ERR_ULTRATON_RESERVED_IP' };

describe('loopback name spellings through a proxy that resolves them', () => {
    for (const http2 of [false, true]) {
        it(`are refused before the proxy is contacted (${http2 ? 'HTTP/2' : 'HTTP/1'})`, async (t) => {
            mockDns(t, {});
            const proxy = await fakeProxy(t);
            const client = new UltraTonClient({ http2, proxy: { url: `http://127.0.0.1:${proxy.port}`, resolve: 'proxy' }, timeoutMs: 3000, retry: 0 });
            t.after(() => client.close());
            for (const name of SPELLINGS) await assert.rejects(client.get(`https://${name}:6379/`), RESERVED, name);
            assert.equal(proxy.connections(), 0);
        });
    }

    it('explain() blocks them too', async (t) => {
        mockDns(t, {});
        const client = new UltraTonClient({ proxy: 'socks5h://proxy.internal:1080' });
        t.after(() => client.close());
        for (const name of SPELLINGS) assert.equal((await client.explain(`https://${name}/`)).code, RESERVED.code, name);
    });

    it('names that only look alike still pass, and the policy can still allow loopback', () => {
        for (const name of ['localhost.example.com', 'notlocalhost', 'localhostx', 'mylocalhost6', 'ip6-localhost.example']) {
            assert.doesNotThrow(() => assertProxyResolvedName(name, false), name);
        }
        for (const name of SPELLINGS) assert.doesNotThrow(() => assertProxyResolvedName(name, true), name);
    });
});

describe('a hostile run of dots in a name the proxy resolves', () => {
    const dotted = 'a' + '.'.repeat(64_000) + 'b';

    it('is judged in linear time', () => {
        const start = performance.now();
        assertProxyResolvedName(dotted, false);
        assertProxyResolvedName(`${dotted}localhost`, true);
        assert.ok(performance.now() - start < 200, `took ${performance.now() - start} ms`);
    });

    for (const http2 of [false, true]) {
        it(`does not block the event loop of a request or explain() (${http2 ? 'HTTP/2' : 'HTTP/1'}, socks5h)`, async (t) => {
            mockDns(t, {});
            const client = new UltraTonClient({ http2, proxy: 'socks5h://127.0.0.1:9', timeoutMs: 3000, retry: 0 });
            t.after(() => client.close());
            const start = performance.now();
            // Over the 255 bytes a SOCKS5 name holds: refused before any other check.
            await assert.rejects(client.get(`https://${dotted}/`), TypeError);
            await client.explain(`https://${dotted}/`);
            assert.ok(performance.now() - start < 500, `took ${performance.now() - start} ms`);
        });
    }
});
