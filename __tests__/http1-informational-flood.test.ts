/**
 * HTTP/1.1 with `timeoutMs: 0`: a server that keeps sending 1xx heads (103 Early Hints) and never a final response is
 * stopped by `socketTimeoutMs`, as on HTTP/2. Node's own socket timer is reset by every byte, a 1xx head included, so
 * UltraTon runs its own from the first 1xx: a later 1xx never resets it, upload progress does. Loopback only, a few
 * bytes each.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable } from 'node:stream';
import type { AddressInfo } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';

const EARLY_HINTS = { link: '</a.css>; rel=preload' };

async function serve(t: TestContext, handler: http.RequestListener): Promise<string> {
    const srv = http.createServer(handler);
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
    t.after(() => { srv.closeAllConnections(); return new Promise<void>(r => srv.close(() => r())); });
    return `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;
}

const clientOf = (t: TestContext) => {
    const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 0, socketTimeoutMs: 400, retry: 0 });
    t.after(() => client.close());
    return client;
};

describe('HTTP/1.1: socketTimeoutMs against a flood of 1xx heads', () => {
    for (const kind of ['get', 'stream'] as const) {
        it(`${kind}() fails with the idle timeout within twice socketTimeoutMs of the first 1xx`, { timeout: 5000 }, async (t) => {
            const timers = new Set<NodeJS.Timeout>();
            t.after(() => { for (const timer of timers) clearInterval(timer); });
            const url = await serve(t, (_req, res) => {
                timers.add(setInterval(() => { if (!res.destroyed) res.writeEarlyHints(EARLY_HINTS); }, 100));
            });
            const start = performance.now();
            await assert.rejects(clientOf(t)[kind](url), { code: 'ERR_ULTRATON_SOCKET_TIMEOUT' });
            const took = performance.now() - start;
            assert.ok(took < 1500, `took ${took} ms`);
        });
    }

    it('a 1xx followed by the final response in time is a response', async (t) => {
        const url = await serve(t, (_req, res) => {
            res.writeEarlyHints(EARLY_HINTS);
            setTimeout(() => res.end('ok'), 250);
        });
        assert.equal((await clientOf(t).get(url)).text(), 'ok');
    });

    it('an upload still in progress after a 1xx keeps the request alive', async (t) => {
        const url = await serve(t, (req, res) => {
            res.writeEarlyHints(EARLY_HINTS);
            let size = 0;
            req.on('data', (d: Buffer) => { size += d.length; });
            req.on('end', () => res.end(String(size)));
        });
        async function* slow() {
            for (let i = 0; i < 8; i++) {
                await new Promise(r => setTimeout(r, 150));
                yield Buffer.alloc(16, 1);
            }
        }
        assert.equal((await clientOf(t).post(url, { body: Readable.from(slow()) })).text(), '128');
    });
});
