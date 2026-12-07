/**
 * Child process of http1-hostile-server.test.ts, run with NODE_OPTIONS=--insecure-http-parser: a raw loopback server
 * answers with both Transfer-Encoding and Content-Length (a request smuggling shape), to a request and to a WebSocket
 * upgrade. Prints what each came to as JSON on stdout: the strict parser must refuse both, whatever the process flag.
 */
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { UltraTonClient } from '../../src/http-client.ts';

const server = net.createServer(socket => socket.once('data', () =>
    socket.end('HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n')));
await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
const { port } = server.address() as AddressInfo;
const client = new UltraTonClient({ permitReservedIps: true, timeoutMs: 5000 });
const outcome = (p: Promise<unknown>) => p.then(() => 'resolved', (err: { name?: string; code?: string }) => `${err.name} ${err.code}`);
try {
    const get = await outcome(client.get(`http://127.0.0.1:${port}/`).then(r => r.text()));
    const ws = await outcome(client.websocket(`ws://127.0.0.1:${port}/`));
    process.stdout.write(JSON.stringify({ get, ws }));
} finally {
    await client.close();
    server.close();
}
