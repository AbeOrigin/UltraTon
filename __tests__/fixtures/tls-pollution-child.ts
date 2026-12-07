/**
 * Child process of tls-pollution.test.ts: what reaches Node's own option reads must not be what the process turned
 * on after the client was built. argv[2] names the attack:
 * - `env`: NODE_TLS_REJECT_UNAUTHORIZED=0 set at runtime;
 * - any other: a key polluted on Object.prototype (ca, secureContext, rejectUnauthorized, checkServerIdentity, path,
 *   socketPath), set right before each request and deleted right after it.
 * Every case runs against loopback servers only. Prints `{ case: outcome }` as JSON, plus the hits on a named pipe /
 * Unix socket that a polluted `path` or `socketPath` would redirect a connection to.
 */
import fs from 'node:fs';
import http2 from 'node:http2';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import type { AddressInfo } from 'node:net';
import { UltraTonClient } from '../../src/http-client.ts';
import { createSecureAgents } from '../../src/agents.ts';

const attack = process.argv[2];
const F = new URL('./', import.meta.url);
const key = fs.readFileSync(new URL('localhost-key.pem', F), 'utf8');
const cert = fs.readFileSync(new URL('localhost-cert.pem', F), 'utf8');
const PIPE = process.platform === 'win32'
    ? `\\\\.\\pipe\\ultraton-pollution-${process.pid}`
    : path.join(os.tmpdir(), `ultraton-pollution-${process.pid}.sock`);

const listen = (server: net.Server, where?: string): Promise<number> => new Promise(r => {
    const done = () => r(where ? 0 : (server.address() as AddressInfo).port);
    if (where) server.listen(where, done);
    else server.listen(0, '127.0.0.1', done);
});

let pipeHits = 0;
const pipe = net.createServer(s => { pipeHits++; s.destroy(); });
await listen(pipe, PIPE);

// One TLS server for both protocols, with a certificate only a client given `tls: { ca: cert }` trusts.
const target = http2.createSecureServer({ key, cert, allowHTTP1: true }, (_q, r) => r.end('target'));
const targetPort = await listen(target);

// Plain http (loopback), for the h1 and h2c socket options.
const plain = http2.createServer((_q, r) => r.end('target'));
const plainPort = await listen(plain);
const plain1 = http.createServer((_q, r) => r.end('target'));
const plain1Port = await listen(plain1);

/** An HTTP CONNECT proxy, plain or over TLS (with the same certificate), that pipes to loopback. */
function connectProxy(server: net.Server): net.Server {
    server.on('connection', () => undefined);
    return server;
}
const onConnect = (socket: net.Socket) => socket.once('data', d => {
    const [, hostPort] = d.toString('latin1').split(' ');
    const port = Number(hostPort.slice(hostPort.lastIndexOf(':') + 1));
    // `path` own: the fake proxy runs in the polluted process too.
    const upstream = net.connect({ host: '127.0.0.1', port, path: undefined }, () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        upstream.pipe(socket).pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
});
const plainProxy = connectProxy(net.createServer(onConnect));
const plainProxyPort = await listen(plainProxy);
const tlsProxy = connectProxy(tls.createServer({ key, cert }, onConnect));
const tlsProxyPort = await listen(tlsProxy);

const POLLUTION: Record<string, unknown> = {
    ca: cert,
    secureContext: tls.createSecureContext({ ca: cert }),
    rejectUnauthorized: false,
    checkServerIdentity: () => undefined,
    path: PIPE,
    socketPath: PIPE,
};

const proto = Object.prototype as Record<string, unknown>;
async function polluted<T>(fn: () => Promise<T>): Promise<T> {
    if (attack !== 'env') proto[attack] = POLLUTION[attack];
    try {
        return await fn();
    } finally {
        delete proto[attack];
    }
}

const outcome = (p: Promise<string>): Promise<string> => p.then(body => `ok:${body}`, (e: { code?: string; message?: string }) => e.code ?? String(e.message));

const url = `https://localhost:${targetPort}/`;
const clients: Record<string, UltraTonClient> = {};
const make = (name: string, options: Record<string, unknown>) => {
    clients[name] = new UltraTonClient({ permitReservedIps: true, timeoutMs: 4000, retry: 0, ...options } as any);
};
// Untrusted target: every one of these must refuse the certificate.
make('h1', {});
make('h2', { http2: true });
make('h1 CONNECT', { proxy: `http://127.0.0.1:${plainProxyPort}` });
make('h2 CONNECT', { http2: true, proxy: `http://127.0.0.1:${plainProxyPort}` });
make('h1 https proxy, target untrusted', { proxy: { url: `https://localhost:${tlsProxyPort}`, ca: cert } });
make('h2 https proxy, target untrusted', { http2: true, proxy: { url: `https://localhost:${tlsProxyPort}`, ca: cert } });
// Trusted target, untrusted proxy: the proxy's certificate must be refused.
make('h1 https proxy untrusted', { tls: { ca: cert }, proxy: `https://localhost:${tlsProxyPort}` });
// Trusted everything: must succeed and never reach the pipe.
make('h1 trusted', { tls: { ca: cert } });
make('h2 trusted', { http2: true, tls: { ca: cert } });
make('h1 CONNECT trusted', { tls: { ca: cert }, proxy: `http://127.0.0.1:${plainProxyPort}` });
make('h2 CONNECT trusted', { http2: true, tls: { ca: cert }, proxy: `http://127.0.0.1:${plainProxyPort}` });
make('h1 https proxy trusted', { tls: { ca: cert }, proxy: { url: `https://localhost:${tlsProxyPort}`, ca: cert } });
make('h2 IP literal trusted', { http2: true, tls: { ca: cert } });
make('h1 plain http trusted', {});
make('h2c plain http trusted', { http2: true });
const agents = createSecureAgents({ permitReservedIps: true });
const trustedAgents = createSecureAgents({ permitReservedIps: true, tls: { ca: cert } });

const viaAgent = (agent: https.Agent): Promise<string> => new Promise((resolve, reject) => {
    const req = https.get({ host: 'localhost', port: targetPort, path: '/', agent }, res => {
        let body = '';
        res.on('data', (d: Buffer) => { body += d; });
        res.on('end', () => resolve(body));
    });
    req.on('error', reject);
});

if (attack === 'env') process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const results: Record<string, string> = {};
for (const [name, client] of Object.entries(clients)) {
    const href = name === 'h2 IP literal trusted' ? `https://127.0.0.1:${targetPort}/`
        : name === 'h1 plain http trusted' ? `http://127.0.0.1:${plain1Port}/`
        : name === 'h2c plain http trusted' ? `http://127.0.0.1:${plainPort}/` : url;
    const before = pipeHits;
    results[name] = await outcome(polluted(() => client.get(href).then(r => r.text())));
    if (pipeHits !== before) results[name] += ' (reached the pipe)';
}
results['secure agent'] = await outcome(polluted(() => viaAgent(agents.https)));
results['secure agent trusted'] = await outcome(polluted(() => viaAgent(trustedAgents.https)));
delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;

for (const client of Object.values(clients)) await client.close();
agents[Symbol.dispose]();
trustedAgents[Symbol.dispose]();
process.stdout.write(JSON.stringify({ results, pipeHits }));
target.close();
plain.close();
plain1.close();
plainProxy.close();
tlsProxy.close();
pipe.close();
