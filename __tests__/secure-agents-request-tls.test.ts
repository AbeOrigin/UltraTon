/**
 * The secure https agent's trust and protocol floor are its own: a library's request-level `ca`, `secureContext`,
 * `pfx` or `secureProtocol` never replaces the agent's `tls.ca` (or the system roots), and never lowers the TLS 1.2
 * floor, whatever CAs or floor such a context carries.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
import tls from 'node:tls';
import type { AddressInfo, Socket } from 'node:net';
import { createSecureAgents } from '../src/agents.ts';
import { mockDns, v4 } from './fixtures/net-fixtures.ts';

const fixture = (name: string) => fs.readFileSync(new URL(`./fixtures/${name}`, import.meta.url));
const CERT = fixture('localhost-cert.pem');
const KEY = fixture('localhost-key.pem');

async function server(t: TestContext, options: tls.TlsOptions = {}): Promise<number> {
    const srv = https.createServer({ cert: CERT, key: KEY, ...options }, (req, res) => res.end((req.socket as tls.TLSSocket).getProtocol() ?? ''));
    const sockets = new Set<Socket>();
    srv.on('secureConnection', (s: Socket) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r));
    t.after(async () => { for (const s of sockets) s.destroy(); await new Promise<void>(r => srv.close(() => r())); });
    return (srv.address() as AddressInfo).port;
}

function get(port: number, agent: https.Agent, extra: Record<string, unknown>): Promise<string> {
    return new Promise((resolve, reject) => {
        const req = https.get({ host: 'localhost', port, path: '/', agent, ...extra }, res => {
            let body = '';
            res.on('data', (d: Buffer) => { body += d; });
            res.on('end', () => resolve(body));
        });
        req.on('error', reject);
    });
}

function agentsOf(t: TestContext, options: Parameters<typeof createSecureAgents>[0]) {
    const agents = createSecureAgents(options);
    t.after(() => agents[Symbol.dispose]());
    return agents;
}

describe("createSecureAgents: the request's TLS trust and floor are ignored", () => {
    it("a request-level ca or secureContext does not make an untrusted certificate trusted", async (t) => {
        mockDns(t, { localhost: [v4('127.0.0.1')] });
        const port = await server(t);
        const agents = agentsOf(t, { permitReservedIps: ['127.0.0.1'] });
        const untrusted = { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' };
        await assert.rejects(get(port, agents.https, { ca: CERT }), untrusted);
        await assert.rejects(get(port, agents.https, { secureContext: tls.createSecureContext({ ca: CERT }) }), untrusted);
        await assert.rejects(get(port, agents.https, { pfx: undefined, secureProtocol: 'TLS_method', ca: CERT }), untrusted);
    });

    it("the agent's own tls.ca still applies", async (t) => {
        mockDns(t, { localhost: [v4('127.0.0.1')] });
        const port = await server(t);
        const agents = agentsOf(t, { permitReservedIps: ['127.0.0.1'], tls: { ca: CERT } });
        assert.equal(await get(port, agents.https, { secureContext: tls.createSecureContext() }), 'TLSv1.3');
    });

    it('a secureContext with a lower floor does not reach a TLS 1.1 server', async (t) => {
        mockDns(t, { localhost: [v4('127.0.0.1')] });
        const port = await server(t, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
        const agents = agentsOf(t, { permitReservedIps: ['127.0.0.1'], tls: { ca: CERT } });
        const lowered = tls.createSecureContext({ ca: CERT, minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' });
        await assert.rejects(get(port, agents.https, { secureContext: lowered }));
        await assert.rejects(get(port, agents.https, { minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' }));
    });
});
