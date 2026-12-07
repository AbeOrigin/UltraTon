/**
 * `proxy.negotiate`: the sign-in to an HTTP CONNECT proxy that asks for NTLM or Negotiate, with tokens made by the
 * caller's function. The proxy here is scripted on node:net (what it answers to the n-th CONNECT of each connection),
 * and the function is a fake: UltraTon runs the exchange, it never makes a token. See proxy.test.ts for both engines.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import net, { type AddressInfo } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { tunnelTo, type ProxyConfig } from '../src/proxy/tunnel.ts';
import type { UltraTonProxyNegotiate } from '../src/types/request-options.types.ts';

/** One answer of the script: the bytes, sent in one write or in `chunks`, the connection ended after them with `close`. */
type Reply = string | { send?: string; chunks?: string[]; close?: boolean };

/**
 * A proxy on loopback: connection `i` answers its n-th CONNECT with `script[i][n]` (nothing when there is none), and
 * every CONNECT's request text is kept per connection.
 */
async function scriptedProxy(t: TestContext, script: Reply[][]) {
    const requests: string[][] = [];
    const sockets = new Set<net.Socket>();
    let closed = 0;
    const server = net.createServer(socket => {
        const replies = script[requests.length] ?? [];
        const seen: string[] = [];
        requests.push(seen);
        sockets.add(socket);
        socket.on('close', () => { sockets.delete(socket); closed++; });
        socket.on('error', () => undefined);
        let buffered = '';
        socket.on('data', async chunk => {
            buffered += chunk.toString('latin1');
            for (let end = buffered.indexOf('\r\n\r\n'); end !== -1; end = buffered.indexOf('\r\n\r\n')) {
                seen.push(buffered.slice(0, end + 4));
                buffered = buffered.slice(end + 4);
                const reply = replies[seen.length - 1];
                if (reply === undefined) continue;
                const { send, chunks, close } = typeof reply === 'string' ? { send: reply, chunks: undefined, close: false } : reply;
                for (const part of chunks ?? [send ?? '']) {
                    if (socket.destroyed) return;
                    socket.write(part, 'latin1');
                    if (chunks) await sleep(5);
                }
                if (close) socket.end();
            }
        });
    });
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
    t.after(async () => { for (const s of sockets) s.destroy(); await new Promise<void>(r => server.close(() => r())); });
    const url = new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    return {
        requests,
        closed: () => closed,
        config: (negotiate?: UltraTonProxyNegotiate): ProxyConfig => ({ url, kind: 'connect', resolve: 'local', ...(negotiate ? { negotiate } : {}) }),
    };
}

const r407 = (...headers: string[]) => `HTTP/1.1 407 Proxy Authentication Required\r\n${headers.map(h => `${h}\r\n`).join('')}content-length: 0\r\n\r\n`;
const OK = 'HTTP/1.1 200 Connection established\r\n\r\n';
const CHALLENGE = 'Q0hBTA==';

const open = (config: ProxyConfig, signal: AbortSignal = AbortSignal.timeout(1000)) => tunnelTo(config, ['127.0.0.1'], 443, signal);

/** A sign-in function whose tokens are 'dDE=', 'dDI=', ... and which keeps the offers and the challenges it got. */
function fakeHook(scheme: 'NTLM' | 'Negotiate', token: (n: number) => unknown = n => Buffer.from(`t${n}`).toString('base64')) {
    const offers: unknown[] = [];
    const challenges: (string | undefined)[] = [];
    const negotiate: UltraTonProxyNegotiate = offer => {
        offers.push(offer);
        return { scheme, step: challenge => { challenges.push(challenge); return token(challenges.length) as string; } };
    };
    return { negotiate, offers, challenges };
}

/** Rejects with `code` and `message`, and nothing of the error names a token, the challenge or the proxy's address. */
async function failsWith(promise: Promise<unknown>, code: string, message: string, check?: (err: any) => void) {
    await assert.rejects(promise, (err: any) => {
        assert.equal(err.name, 'UltraTonNetworkError');
        assert.equal(err.code, code);
        assert.equal(err.message, message);
        const text = JSON.stringify({ ...err, message: err.message, stack: err.stack });
        for (const secret of ['dDE=', 'dDI=', CHALLENGE, '127.0.0.1']) assert.ok(!text.includes(secret), `the error carries ${secret}`);
        check?.(err);
        return true;
    });
}
const signInFailure = (reason: string) => `UltraTon: The proxy sign-in failed (${reason}).`;

describe('proxy.negotiate: the exchange', () => {
    it('NTLM: three CONNECTs on one connection, the challenge handed to the function', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: Negotiate', 'Proxy-Authenticate: NTLM', 'Proxy-Authenticate: Basic realm="x"'), r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`), OK]]);
        const h = fakeHook('NTLM');
        (await open(p.config(h.negotiate))).destroy();
        assert.equal(p.requests.length, 1);
        assert.equal(p.requests[0].length, 3);
        assert.doesNotMatch(p.requests[0][0], /proxy-authorization/i);
        assert.match(p.requests[0][0], /\r\nproxy-connection: keep-alive\r\n/);
        assert.match(p.requests[0][1], /\r\nproxy-authorization: NTLM dDE=\r\n/);
        assert.match(p.requests[0][2], /\r\nproxy-authorization: NTLM dDI=\r\n/);
        for (const request of p.requests[0]) assert.match(request, /^CONNECT 127\.0\.0\.1:443 HTTP\/1\.1\r\nhost: 127\.0\.0\.1:443\r\n/);
        // Only the two schemes the function may answer, in the proxy's order, and nothing about the target.
        assert.deepEqual(h.offers, [{ schemes: ['Negotiate', 'NTLM'] }]);
        assert.deepEqual(h.challenges, [undefined, CHALLENGE]);
    });

    it('Negotiate: two CONNECTs, the scheme and the header matched in any case', async (t) => {
        const p = await scriptedProxy(t, [[r407('proxy-authenticate: NEGOTIATE'), OK]]);
        const h = fakeHook('Negotiate');
        (await open(p.config(h.negotiate))).destroy();
        assert.equal(p.requests[0].length, 2);
        assert.match(p.requests[0][1], /\r\nproxy-authorization: Negotiate dDE=\r\n/);
        assert.deepEqual(h.offers, [{ schemes: ['Negotiate'] }]);
        assert.deepEqual(h.challenges, [undefined]);
    });

    it('a challenge in another case is still the challenge', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), r407(`PROXY-AUTHENTICATE: ntlm ${CHALLENGE}`), OK]]);
        const h = fakeHook('NTLM');
        (await open(p.config(h.negotiate))).destroy();
        assert.deepEqual(h.challenges, [undefined, CHALLENGE]);
    });

    it("a 407's body is dropped, however it arrives, and the exchange goes on", async (t) => {
        const body = 'x'.repeat(300);
        const head = `HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 300\r\n\r\n`;
        const p = await scriptedProxy(t, [[{ chunks: [head.slice(0, 30), head.slice(30) + body.slice(0, 100), body.slice(100)] }, OK]]);
        (await open(p.config(fakeHook('NTLM').negotiate))).destroy();
        assert.equal(p.requests[0].length, 2);
    });

    it('an asynchronous function and step work the same', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`), OK]]);
        const challenges: unknown[] = [];
        const negotiate: UltraTonProxyNegotiate = async () => {
            await sleep(5);
            return { scheme: 'NTLM', step: async challenge => { await sleep(5); challenges.push(challenge); return 'dDE='; } };
        };
        (await open(p.config(negotiate))).destroy();
        assert.deepEqual(challenges, [undefined, CHALLENGE]);
    });
});

describe('proxy.negotiate: opt-in and refusals', () => {
    it('a client that did not ask never answers a challenge', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM')]]);
        await failsWith(open(p.config()), 'ERR_ULTRATON_PROXY', 'UltraTon: The proxy refused the tunnel (407).', err => assert.deepEqual(err.proxyAuthSchemes, ['NTLM']));
        assert.equal(p.requests.length, 1);
        assert.equal(p.requests[0].length, 1);
        assert.doesNotMatch(p.requests[0][0], /proxy-connection|proxy-authorization/i);
    });

    it('a proxy that offers neither scheme gets the plain refusal, and the function is never called', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: Basic realm="x"', 'Proxy-Authenticate: Digest realm="x"')]]);
        const h = fakeHook('NTLM');
        await failsWith(open(p.config(h.negotiate)), 'ERR_ULTRATON_PROXY', 'UltraTon: The proxy refused the tunnel (407).', err => assert.deepEqual(err.proxyAuthSchemes, ['Basic', 'Digest']));
        assert.equal(h.offers.length, 0);
    });

    it('a token answered by a 407 with no challenge is a refused sign-in, with the schemes', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), r407('Proxy-Authenticate: NTLM', 'Proxy-Authenticate: Basic realm="x"')]]);
        await failsWith(open(p.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('refused'), err => assert.deepEqual(err.proxyAuthSchemes, ['NTLM', 'Basic']));
        assert.equal(p.requests[0].length, 2);
    });

    it('a challenge that is not base64 is no challenge', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), r407('Proxy-Authenticate: NTLM not base64!')]]);
        await failsWith(open(p.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('refused'));
    });

    it('a proxy that keeps challenging is refused after 3 steps', async (t) => {
        const again = r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`);
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), again, again, again, again, again]]);
        const h = fakeHook('NTLM');
        await failsWith(open(p.config(h.negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('refused'));
        assert.equal(h.challenges.length, 3);
        assert.equal(p.requests[0].length, 4);
    });

    it('a function that gives no sign-in, or one for a scheme not offered, fails without a second CONNECT', async (t) => {
        const bad: UltraTonProxyNegotiate[] = [
            () => undefined,
            () => ({ scheme: 'Negotiate', step: () => 'dDE=' }),
            () => ({ scheme: 'Basic', step: () => 'dDE=' }) as any,
            () => ({ scheme: 'NTLM' }) as any,
            () => 'NTLM' as any,
        ];
        for (const negotiate of bad) {
            const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), OK]]);
            await failsWith(open(p.config(negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('no sign-in'));
            assert.equal(p.requests[0].length, 1);
        }
    });

    it('a token that is not base64 never reaches the wire', async (t) => {
        for (const token of ['bad\r\nx-evil: 1', '', 'a=b', '====', 'dDE= ', 42, 'A'.repeat(65_537)]) {
            const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), OK]]);
            await failsWith(open(p.config(fakeHook('NTLM', () => token).negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('invalid token'));
            assert.equal(p.requests[0].length, 1);
        }
    });

    it("what the function or a step throws is the cause, never the message", async (t) => {
        const hooks: UltraTonProxyNegotiate[] = [
            () => { throw new Error('kdc down'); },
            async () => { throw new Error('kdc down'); },
            () => ({ scheme: 'NTLM', step: () => { throw new Error('kdc down'); } }),
            () => ({ scheme: 'NTLM', step: async () => { throw new Error('kdc down'); } }),
        ];
        for (const negotiate of hooks) {
            const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), OK]]);
            await failsWith(open(p.config(negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('hook failed'), err => assert.equal(err.cause.message, 'kdc down'));
            assert.equal(p.requests[0].length, 1);
        }
    });

    it('a connection that ends after a token was sent is a failed sign-in', async (t) => {
        // After the proxy answered a token, the exchange belongs to its connection: no new one is opened.
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`), { send: '', close: true }], [OK]]);
        await failsWith(open(p.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('connection closed'));
        assert.equal(p.requests.length, 1);
        // A first token nobody answered goes to one new connection; when that one ends too, it is over.
        const q = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), { send: '', close: true }], [{ send: '', close: true }], [OK]]);
        await failsWith(open(q.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('connection closed'));
        assert.equal(q.requests.length, 2);
    });

    it('a later 407 the connection cannot go on from is a failed sign-in', async (t) => {
        const head = `HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM ${CHALLENGE}\r\n`;
        for (const framing of ['\r\n', 'transfer-encoding: chunked\r\n\r\n0\r\n\r\n', 'content-length: 0\r\nconnection: close\r\n\r\n', 'content-length: 70000\r\n\r\n', 'content-length: 1\r\ncontent-length: 1\r\n\r\nx']) {
            const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), head + framing]]);
            await failsWith(open(p.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('connection closed'));
            assert.equal(p.requests.length, 1);
        }
    });

    it('another refusal after a token keeps its own code', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), 'HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n']]);
        await failsWith(open(p.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY', 'UltraTon: The proxy refused the tunnel (403).');
    });

    it('an abort while the function is pending destroys the socket, and nothing is written later', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), OK]]);
        let release!: (token: string) => void;
        const negotiate: UltraTonProxyNegotiate = () => ({ scheme: 'NTLM', step: () => new Promise<string>(r => { release = r; }) });
        const abort = new AbortController();
        const attempt = open(p.config(negotiate), abort.signal);
        for (const started = Date.now(); release === undefined; await sleep(5)) assert.ok(Date.now() - started < 1000);
        abort.abort(new Error('caller gave up'));
        await assert.rejects(attempt, /caller gave up/);
        for (const started = Date.now(); p.closed() === 0; await sleep(5)) assert.ok(Date.now() - started < 1000);
        release('dDE=');
        await sleep(20);
        assert.equal(p.requests[0].length, 1);
    });

    it('bytes that come before the next CONNECT was sent never open a tunnel', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM') + OK]]);
        const h = fakeHook('NTLM');
        await failsWith(open(p.config(h.negotiate)), 'ERR_ULTRATON_PROXY', 'UltraTon: The proxy sent a malformed response.');
        assert.equal(h.challenges.length, 0);
    });

    it('bytes that come while the function runs never open a tunnel either', async (t) => {
        const p = await scriptedProxy(t, [[{ chunks: [r407('Proxy-Authenticate: NTLM'), OK] }]]);
        const negotiate: UltraTonProxyNegotiate = () => ({ scheme: 'NTLM', step: async () => { await sleep(60); return 'dDE='; } });
        await failsWith(open(p.config(negotiate)), 'ERR_ULTRATON_PROXY', 'UltraTon: The proxy sent a malformed response.');
        assert.equal(p.requests[0].length, 1);
    });
    it('a connection that ends while the function runs is a failed sign-in once the function answers', async (t) => {
        const p = await scriptedProxy(t, [[{ send: r407('Proxy-Authenticate: NTLM'), close: true }], [{ send: '', close: true }]]);
        const negotiate: UltraTonProxyNegotiate = () => ({ scheme: 'NTLM', step: async () => { await sleep(60); return 'dDE='; } });
        await failsWith(open(p.config(negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('connection closed'));
        assert.equal(p.requests.length, 2);
    });
});

describe('proxy.negotiate: what the function returns is read once and checked', () => {
    it('a scheme that changes after the check never reaches the wire', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`), OK]]);
        let reads = 0;
        const negotiate: UltraTonProxyNegotiate = () => ({
            get scheme() { return reads++ === 0 ? 'NTLM' : 'NTLM x\r\nx-evil: 1\r\nx-pad:'; },
            step: () => 'dDE=',
        }) as any;
        (await open(p.config(negotiate))).destroy();
        for (const request of p.requests[0]) assert.doesNotMatch(request, /x-evil/);
        assert.match(p.requests[0][2], /\r\nproxy-authorization: NTLM dDE=\r\n/);
    });

    it('a scheme the function added to the offer is not an offered scheme', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), OK]]);
        const negotiate: UltraTonProxyNegotiate = offer => {
            const evil = 'Basic\r\nx-evil: 1';
            try { (offer.schemes as string[]).push(evil); } catch { /* frozen */ }
            return { scheme: evil, step: () => 'dDE=' } as any;
        };
        await failsWith(open(p.config(negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('no sign-in'));
        assert.equal(p.requests[0].length, 1);
    });

    it('a sign-in whose properties throw is a failed hook, with the cause', async (t) => {
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM'), OK]]);
        const negotiate: UltraTonProxyNegotiate = () => ({ get scheme(): 'NTLM' { throw new Error('kdc down'); }, step: () => 'dDE=' });
        await failsWith(open(p.config(negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('hook failed'), err => assert.equal(err.cause.message, 'kdc down'));
    });
});

describe('proxy.negotiate: once a sign-in started, a failure is final', () => {
    const hosts = ['127.0.0.1', '127.0.0.2', '127.0.0.3'];
    const openAll = (config: ProxyConfig) => tunnelTo(config, hosts, 443, AbortSignal.timeout(2000));

    it('a 502 or a malformed answer to a token does not start the sign-in again for the next address', async (t) => {
        for (const answer of ['HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n', 'garbage\r\n\r\n']) {
            const leg: Reply[] = [r407('Proxy-Authenticate: NTLM'), answer];
            const p = await scriptedProxy(t, [leg, leg, leg]);
            const h = fakeHook('NTLM');
            await assert.rejects(openAll(p.config(h.negotiate)), (err: any) => err.code === 'ERR_ULTRATON_PROXY');
            assert.equal(p.requests.length, 1);
            assert.equal(h.offers.length, 1);
        }
    });

    it('a function that never answers is a sign-in that timed out, final and not ETIMEDOUT', async (t) => {
        t.mock.timers.enable({ apis: ['setTimeout'] });
        const p = await scriptedProxy(t, [[r407('Proxy-Authenticate: NTLM')]]);
        let asked = false;
        const attempt = tunnelTo(p.config(() => { asked = true; return new Promise(() => undefined); }), hosts, 443);
        const failed = failsWith(attempt, 'ERR_ULTRATON_PROXY_AUTH', signInFailure('timed out'));
        while (!asked) await new Promise(r => setImmediate(r));
        t.mock.timers.tick(10_000);
        await failed;
        assert.equal(p.requests.length, 1);
    });

    it('a 502 before any sign-in still moves on to the next address', async (t) => {
        const p = await scriptedProxy(t, [['HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n'], [r407('Proxy-Authenticate: Negotiate'), OK]]);
        (await openAll(p.config(fakeHook('Negotiate').negotiate))).destroy();
        assert.equal(p.requests.length, 2);
    });
});

describe('proxy.negotiate: a proxy that ends the connection after its first 407', () => {
    it('without saying so: the same first token goes on one new connection', async (t) => {
        const silent = [
            'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\ncontent-length: 0\r\n\r\n',
            'HTTP/1.0 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\ncontent-length: 0\r\n\r\n',
        ];
        for (const first of silent) {
            const p = await scriptedProxy(t, [[{ send: first, close: true }], [r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`), OK]]);
            const h = fakeHook('NTLM');
            (await open(p.config(h.negotiate))).destroy();
            assert.equal(p.requests.length, 2);
            assert.match(p.requests[1][0], /\r\nproxy-authorization: NTLM dDE=\r\n/);
            assert.match(p.requests[1][1], /\r\nproxy-authorization: NTLM dDI=\r\n/);
            assert.equal(h.offers.length, 1);
            assert.deepEqual(h.challenges, [undefined, CHALLENGE]);
        }
    });

    it('an HTTP/1.0 proxy that asks to keep the connection keeps it', async (t) => {
        const p = await scriptedProxy(t, [['HTTP/1.0 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nProxy-Connection: keep-alive\r\ncontent-length: 0\r\n\r\n', OK]]);
        (await open(p.config(fakeHook('Negotiate').negotiate))).destroy();
        assert.equal(p.requests.length, 1);
        assert.equal(p.requests[0].length, 2);
    });

    const closing = (...extra: string[]) => `HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\n${extra.join('')}\r\n`;

    it('gets the first token on a new connection, once', async (t) => {
        const firsts: Reply[] = [
            { send: closing('content-length: 0\r\n', 'Connection: close\r\n'), close: true },
            { send: closing('content-length: 0\r\n', 'Proxy-Connection: Keep-Alive, Close\r\n'), close: true },
            { send: closing(), close: true },
            { send: `${closing('transfer-encoding: chunked\r\n')}5\r\nhello\r\n0\r\n\r\n` },
            { send: closing('content-length: 70000\r\n') },
        ];
        for (const first of firsts) {
            const p = await scriptedProxy(t, [[first], [r407(`Proxy-Authenticate: NTLM ${CHALLENGE}`), OK]]);
            const h = fakeHook('NTLM');
            (await open(p.config(h.negotiate))).destroy();
            assert.equal(p.requests.length, 2);
            assert.equal(p.requests[0].length, 1);
            assert.match(p.requests[1][0], /\r\nproxy-authorization: NTLM dDE=\r\n/);
            assert.match(p.requests[1][1], /\r\nproxy-authorization: NTLM dDI=\r\n/);
            assert.equal(h.offers.length, 1);
            assert.deepEqual(h.challenges, [undefined, CHALLENGE]);
        }
    });

    it('never reconnects a second time', async (t) => {
        const p = await scriptedProxy(t, [[{ send: closing('connection: close\r\n'), close: true }], [{ send: closing('connection: close\r\n'), close: true }], [OK]]);
        await failsWith(open(p.config(fakeHook('NTLM').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('refused'));
        assert.equal(p.requests.length, 2);
    });

    it('a first step that fails on the way to the new connection is a failed sign-in', async (t) => {
        const script = (): Reply[][] => [[{ send: closing('connection: close\r\n'), close: true }], [OK]];
        const p = await scriptedProxy(t, script());
        await failsWith(open(p.config(fakeHook('NTLM', () => 'not base64!').negotiate)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('invalid token'));
        assert.equal(p.requests.length, 1);
        const q = await scriptedProxy(t, script());
        const throwing: UltraTonProxyNegotiate = () => ({ scheme: 'NTLM', step: () => { throw new Error('kdc down'); } });
        await failsWith(open(q.config(throwing)), 'ERR_ULTRATON_PROXY_AUTH', signInFailure('hook failed'), err => assert.equal(err.cause.message, 'kdc down'));
        assert.equal(q.requests.length, 1);
    });
});
