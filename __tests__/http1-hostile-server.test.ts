/**
 * HTTP/1.1 answers a hostile server can give that Node's own request machinery does not settle or does not refuse:
 * a 101 to a request that asked for no upgrade, and a smuggling-shaped response under a process-wide
 * --insecure-http-parser. Loopback only, a few bytes each.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { UltraTonClient } from '../src/http-client.ts';
import { UltraTonNetworkError } from '../src/errors.ts';

/** A raw server that writes `answer` once the request arrives, and keeps the socket open. */
async function rawServer(t: TestContext, answer: string): Promise<string> {
    const sockets = new Set<net.Socket>();
    const server = net.createServer(socket => {
        sockets.add(socket);
        socket.on('error', () => undefined);
        socket.once('data', () => socket.write(answer));
    });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
    t.after(() => {
        for (const socket of sockets) socket.destroy();
        return new Promise<void>(r => server.close(() => r()));
    });
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
}

/** `promise` settled, or 'pending' after `ms`: a regression fails the test instead of hanging it. */
const settled = (promise: Promise<unknown>, ms = 2000) => {
    let timer: NodeJS.Timeout | undefined;
    const pending = new Promise(resolve => { timer = setTimeout(() => resolve('pending'), ms); });
    return Promise.race([promise.then(() => 'resolved', (err: unknown) => err), pending]).finally(() => clearTimeout(timer));
};

const UPGRADE_101 = 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n';

describe('HTTP/1.1: a 101 to a request that asked for no upgrade', () => {
    for (const kind of ['get', 'stream'] as const) {
        it(`${kind}() fails with a network error, even with timeoutMs: 0`, async (t) => {
            const url = await rawServer(t, UPGRADE_101);
            const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 0 });
            t.after(() => client.close());
            const err = await settled(client[kind](url));
            assert.ok(err instanceof UltraTonNetworkError, `expected a network error, got ${String(err)}`);
            assert.equal(err.code, 'HPE_INVALID_STATUS');
            assert.doesNotMatch(err.message, /127\.0\.0\.1/);
        });
    }

    it('is not retried', async (t) => {
        let requests = 0;
        const server = net.createServer(socket => socket.once('data', () => { requests++; socket.write(UPGRADE_101); }));
        await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
        t.after(() => new Promise<void>(r => server.close(() => r())));
        const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 0, retry: 2 });
        t.after(() => client.close());
        const err = await settled(client.get(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`));
        assert.ok(err instanceof UltraTonNetworkError);
        assert.equal(requests, 1);
    });

    it('a caller abort settles the hop with no timer armed', async (t) => {
        // No answer at all and no timer: only the signal can end it.
        const url = await rawServer(t, '');
        const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 0 });
        t.after(() => client.close());
        const controller = new AbortController();
        const reason = new Error('gave up');
        setTimeout(() => controller.abort(reason), 50);
        assert.equal(await settled(client.get(url, { signal: controller.signal })), reason);
    });
});

describe('HTTP/1.1: the strict parser whatever the process flags', () => {
    it('refuses Transfer-Encoding with Content-Length under NODE_OPTIONS=--insecure-http-parser, request and WebSocket', { timeout: 20_000 }, async () => {
        const child = fileURLToPath(new URL('./fixtures/strict-parser-child.ts', import.meta.url));
        const guard = new URL('./fixtures/loopback-only.ts', import.meta.url).href;
        const { NODE_DEBUG: _off, ...base } = process.env;
        const { stdout } = await promisify(execFile)(process.execPath, ['--experimental-strip-types', '--import', guard, child],
            { env: { ...base, NODE_OPTIONS: '--insecure-http-parser' }, timeout: 15_000 });
        const { get, ws } = JSON.parse(stdout) as { get: string; ws: string };
        assert.match(get, /^UltraTonNetworkError HPE_/);
        assert.match(ws, /^UltraTonNetworkError HPE_/);
    });
});
