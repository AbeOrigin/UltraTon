/**
 * baseUrl containment against servers that convert the decoded path to an ANSI code page with Windows' best-fit
 * mapping (FRACTION SLASH, SET MINUS, YEN, WON and ACUTE ACCENT become '/' or '\'), and against IIS's '%uXXXX'.
 * Each escape is refused before connecting, by every method that takes a path under baseUrl; ordinary non-ASCII names
 * still go out. Loopback only, small payloads.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo, Socket } from 'node:net';
import { UltraTonClient } from '../src/http-client.ts';

const ESCAPES = 'UltraTon: Request path escapes baseUrl.';

const ESCAPING = {
    'U+2044 fraction slash': '..⁄..⁄secret',
    'U+2216 set minus': '..∖..∖secret',
    'U+00A5 yen (cp932)': '..¥..¥secret',
    'U+20A9 won (cp949)': '..₩..₩secret',
    'U+00B4 acute accent (cp1253)': '..´..´secret',
    'a dot run before another symbol': 'a/..€',
    'a combining mark after the dots': '..́/secret',
    'U+2044 percent-encoded': '..%E2%81%84secret',
    'U+2044 double-encoded': '..%25E2%2581%2584..%25E2%2581%2584secret',
    'IIS %u double-encoded': '%25u002e%25u002e%25u002fsecret',
    'IIS %u triple-encoded': '%2525u002e%2525u002e%2525u002fsecret',
    // IIS reads %U as %u: the decoding here must too.
    'IIS %U uppercase, double-encoded': '%25U002E%25U002E%25U002Fsecret',
    'IIS %u/%U mixed case, double-encoded': '%25U002e%25u002E%25U002fsecret',
    'IIS %U uppercase, triple-encoded': '%2525U002e%2525U002e%2525U002fsecret',
};

const LEGIT = ['naïve résumé.pdf', '日本語/ファイル.txt', 'price¥100', 'v1.2⁄draft', 'emoji\u{1F600}.png', 'wait…', 'a..b/ñ.c', 'हिंदी.txt'];

async function server(t: TestContext) {
    const paths: string[] = [];
    const sockets = new Set<Socket>();
    const srv = http.createServer((req, res) => { paths.push(String(req.url)); res.end('ok'); });
    srv.on('connection', (s: Socket) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
    t.after(async () => { for (const s of sockets) s.destroy(); await new Promise<void>(r => srv.close(() => r())); });
    return { base: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/files/public/`, paths };
}

describe('baseUrl: best-fit separators and %u', () => {
    for (const [label, path] of Object.entries(ESCAPING)) {
        it(`refuses ${label} in every method`, async (t) => {
            const { base, paths } = await server(t);
            const client = new UltraTonClient({ baseUrl: base, permitReservedIps: true });
            t.after(() => client.close());
            const calls: [string, () => Promise<unknown>][] = [
                ['get', () => client.get(path)],
                ['post', () => client.post(path, { body: 'x' })],
                ['request', () => client.request('PUT', path)],
                ['stream', () => client.stream(path)],
                ['events', () => client.events(path)],
                ['websocket', () => client.websocket(path)],
                ['paginate', async () => { for await (const _ of client.paginate(path)) { /* never reached */ } }],
            ];
            for (const [name, call] of calls) {
                await assert.rejects(call(), (err: Error) => {
                    assert.ok(err instanceof TypeError, `${name}: ${err.message}`);
                    assert.equal(err.message, ESCAPES, name);
                    return true;
                });
            }
            assert.deepEqual(paths, []);
        });
    }

    it('still sends ordinary non-ASCII names', async (t) => {
        const { base, paths } = await server(t);
        const client = new UltraTonClient({ baseUrl: base, permitReservedIps: true });
        t.after(() => client.close());
        for (const path of LEGIT) assert.equal((await client.get(path)).statusCode, 200, path);
        assert.equal(paths.length, LEGIT.length);
        for (const path of paths) assert.ok(path.startsWith('/files/public/'), path);
    });
});
