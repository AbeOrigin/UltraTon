/**
 * HTTP/1.1: a 101 without the upgrade headers to an ordinary request. Node does not take it for an upgrade and hands
 * it over as a final response; it is a network error all the same (HPE_INVALID_STATUS, as for a 101 with them), and
 * its socket is destroyed, never pooled: what the server wrote after it must not become the next request's response.
 * Loopback only, a few bytes each.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';
import { UltraTonNetworkError } from '../src/errors.ts';

/** /first gets a bare 101 followed by a smuggled response; any other path gets 'real'. */
async function server(t: TestContext): Promise<string> {
    const sockets = new Set<net.Socket>();
    const srv = net.createServer(socket => {
        sockets.add(socket);
        socket.on('error', () => undefined);
        let buffered = '';
        socket.on('data', d => {
            buffered += d.toString('latin1');
            while (buffered.includes('\r\n\r\n')) {
                const head = buffered.slice(0, buffered.indexOf('\r\n\r\n'));
                buffered = buffered.slice(head.length + 4);
                socket.write(head.includes(' /first ')
                    ? 'HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nSMUGGLED'
                    : 'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nreal');
            }
        });
    });
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
    t.after(() => {
        for (const socket of sockets) socket.destroy();
        return new Promise<void>(r => srv.close(() => r()));
    });
    return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
}

const invalidStatus = (err: unknown) => err instanceof UltraTonNetworkError && err.code === 'HPE_INVALID_STATUS';

describe('HTTP/1.1: a bare 101 to an ordinary request', () => {
    it('get() fails with HPE_INVALID_STATUS and the next request gets its own response', async (t) => {
        const base = await server(t);
        const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 3000, retry: 0 });
        t.after(() => client.close());
        await assert.rejects(client.get(`${base}/first`), invalidStatus);
        assert.equal((await client.get(`${base}/second`)).text(), 'real');
    });

    it('stream() fails the same way', async (t) => {
        const base = await server(t);
        const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 3000, retry: 0 });
        t.after(() => client.close());
        await assert.rejects(client.stream(`${base}/first`), invalidStatus);
        const res = await client.stream(`${base}/second`);
        assert.equal(await new Response(res.body).text(), 'real');
    });

    it('fetch() rejects the same way', async (t) => {
        const base = await server(t);
        const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 3000, retry: 0 });
        t.after(() => client.close());
        await assert.rejects(client.fetch(`${base}/first`), (err: Error) => err instanceof TypeError || invalidStatus(err));
        assert.equal(await (await client.fetch(`${base}/second`)).text(), 'real');
    });
});
