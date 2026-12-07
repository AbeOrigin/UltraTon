import channels from 'node:diagnostics_channel';
import { createHash } from 'node:crypto';

// What `npm run perf:compare` measures: one entry per exported function that a refactor of its file can slow down, with a
// realistic input. `run(module)` builds the work once and returns the thunk to time (sync or async). An internal function
// (`proxyOption`, `sanitizeHeaders`, `#send`) is measured through the exported function that calls it. Add an entry when you
// refactor a file that has none (`run(module, load)`: `load(file)` is another file of the same tree); `node scripts/perf-compare.mjs --check` runs each one once, so a wrong input shows up.
const LINK = '<https://api.example.com/items?page=2>; rel="next", <https://api.example.com/items?page=9>; rel="last"';
const MESSAGE = { request: { method: 'GET', origin: 'https://api.example.com', path: '/items' }, statusCode: 200, durationMs: 12.3 };

const events = (count) => 'id: 1\nevent: tick\ndata: {"n":1,"ok":true}\n\n'.repeat(count) + ': comment\n\n';

// A loopback server for the engine cases, started by the first call (run() is synchronous) and unref'd so it never keeps the run alive.
function localEngine(m, path, extra = {}) {
  let ready;
  const start = async () => {
    const { default: http } = await import('node:http');
    const { resolveClientOptions } = await import(new URL('../../src/helpers/request-options.ts', import.meta.url).href);
    const server = http.createServer((req, res) => {
      if (req.url === '/go') { res.writeHead(302, { location: '/x' }); return res.end(); }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"a":1}');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    server.unref();
    const { headersFn, ...defaults } = resolveClientOptions({ permitReservedIps: true, allowPlainHttp: true }, 'perf').defaults;
    return { url: `http://127.0.0.1:${server.address().port}${path}`, options: { ...defaults, ...extra }, engine: new m.Http1Engine({}, undefined, undefined, true) };
  };
  return async () => { const { engine, url, options } = await (ready ??= start()); return engine.request(url, options); };
}

// The same over h2c: one loopback server and one pooled session per case, started by the first call.
function localH2(m, load, path, extra = {}) {
  let ready;
  const start = async () => {
    const { createServer } = await import('node:http2');
    const { Http2SessionManager } = await load('src/engines/http2-session-manager.ts');
    const { resolveClientOptions } = await import(new URL('../../src/helpers/request-options.ts', import.meta.url).href);
    const server = createServer();
    server.on('stream', (stream, headers) => {
      if (headers[':path'] === '/go') stream.respond({ ':status': 302, location: '/x' });
      else stream.respond({ ':status': 200, 'content-type': 'application/json' });
      stream.end(headers[':path'] === '/go' ? '' : '{"a":1}');
    });
    server.on('session', (session) => session.unref());
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    server.unref();
    const { headersFn, ...defaults } = resolveClientOptions({ permitReservedIps: true, allowPlainHttp: true }, 'perf').defaults;
    return { url: `http://127.0.0.1:${server.address().port}${path}`, options: { ...defaults, ...extra }, engine: new m.Http2Engine(new Http2SessionManager({}, undefined, {}, undefined, true)) };
  };
  return async () => { const { engine, url, options } = await (ready ??= start()); return engine.request(url, options); };
}

const acceptFor = (key) => createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');

export const CASES = [
  { name: 'nextLink, two links', file: 'src/helpers/link-header.ts', run: (m) => () => m.nextLink(LINK) },
  { name: 'parseSafeUrl', file: 'src/helpers/url-parser.ts', run: (m) => () => m.parseSafeUrl('https://api.example.com/v1/items?x=1') },
  { name: 'assertAllowedIp, IPv4', file: 'src/security/dns-pinner.ts', run: (m) => () => m.assertAllowedIp('93.184.216.34', false, 'example.com') },
  { name: 'assertAllowedIp, IPv6', file: 'src/security/dns-pinner.ts', run: (m) => () => m.assertAllowedIp('2001:4860:4860::8888', false, 'example.com') },
  { name: 'assertAllowedIp, reserved IPv4 on a frozen allowlist', file: 'src/security/dns-pinner.ts',
    run: (m) => { const policy = Object.freeze(['10.0.0.0/8', 'fc00::/7', 'internal.corp']); return () => m.assertAllowedIp('10.1.2.3', policy, 'internal.corp'); } },
  { name: 'assertAllowedIp, reserved IPv6 on a frozen allowlist', file: 'src/security/dns-pinner.ts',
    run: (m) => { const policy = Object.freeze(['10.0.0.0/8', 'fc00::/7']); return () => m.assertAllowedIp('fd12:3456::1', policy); } },
  { name: 'Http1Engine.request, local GET', file: 'src/engines/http1.ts', run: (m) => localEngine(m, '/x') },
  { name: 'Http1Engine.request, one redirect', file: 'src/engines/http1.ts', run: (m) => localEngine(m, '/go', { maxRedirects: 5 }) },
  { name: 'Http2Engine.request, local GET', file: 'src/engines/http2.ts', run: (m, load) => localH2(m, load, '/x') },
  { name: 'Http2Engine.request, one redirect', file: 'src/engines/http2.ts', run: (m, load) => localH2(m, load, '/go', { maxRedirects: 5 }) },
  { name: 'FrameParser.push, text and ping frames', file: 'src/helpers/websocket.ts',
    run: (m) => { const text = Buffer.concat([Buffer.from([0x81, 0x0b]), Buffer.from('hello world')]); const ping = Buffer.from([0x89, 0x02, 1, 2]); const bytes = Buffer.concat([text, ping, text, text]); return () => new m.FrameParser(1 << 20).push(bytes); } },
  { name: 'encodeFrame, 1 KiB text', file: 'src/helpers/websocket.ts', run: (m) => { const payload = Buffer.alloc(1024, 97); const mask = Buffer.from([1, 2, 3, 4]); return () => m.encodeFrame(m.Opcode.Text, payload, mask); } },
  { name: 'acceptedProtocol', file: 'src/helpers/websocket.ts',
    run: (m) => { const { key, headers } = m.upgradeRequest(['chat']); const accept = acceptFor(key); return () => m.acceptedProtocol({ upgrade: 'websocket', connection: 'Upgrade', 'sec-websocket-accept': accept, 'sec-websocket-protocol': 'chat' }, key, ['chat']); } },
  { name: 'authSchemes, three challenges', file: 'src/proxy/tunnel.ts',
    run: (m) => { const headers = ['Proxy-Authenticate: NTLM', 'Proxy-Authenticate: Negotiate', 'Proxy-Authenticate: Basic realm="corp, intranet", Digest nonce="abc"', 'Content-Length: 0'].join('\r\n'); return () => m.authSchemes(headers); } },
  { name: 'ipv6Bytes, compressed', file: 'src/proxy/tunnel.ts', run: (m) => () => m.ipv6Bytes('2001:db8::8a2e:370:7334') },
  { name: 'policyKey, frozen list', file: 'src/security/dns-pinner.ts', run: (m) => { const policy = Object.freeze(['10.0.0.0/8', 'fc00::/7']); return () => m.policyKey(policy); } },
  { name: 'ipv6Groups, dotted tail', file: 'src/security/dns-pinner.ts', run: (m) => () => m.ipv6Groups('64:ff9b::192.0.2.33') },
  { name: 'judgeAddresses, IP literal', file: 'src/security/dns-pinner.ts', run: (m) => () => m.judgeAddresses('93.184.216.34', false, false) },
  { name: 'isReservedIp, mapped IPv4', file: 'src/security/dns-pinner.ts', run: (m) => () => m.isReservedIp('::ffff:10.0.0.1') },
  { name: 'resolveClientOptions, with proxy', file: 'src/helpers/request-options.ts',
    run: (m) => () => m.resolveClientOptions({ timeoutMs: 5000, maxBodySize: 1024, proxy: 'http://egress.corp:3128' }, 'UltraTon/perf') },
  { name: 'buildSafeRequestOptions, headers and auth', file: 'src/helpers/request-options.ts',
    run: (m) => () => m.buildSafeRequestOptions({ method: 'GET', auth: 'user:pass', headers: { accept: 'application/json', 'x-request-id': 'abc123', 'user-agent': 'perf' } }) },
  { name: 'resolveRequestBody, json', file: 'src/helpers/request-options.ts', run: (m) => () => m.resolveRequestBody({ method: 'POST', json: { a: 1, b: [1, 2, 3] } }) },
  { name: 'mergeClientOptions', file: 'src/helpers/request-options.ts',
    run: (m) => () => m.mergeClientOptions({ timeoutMs: 5000, headers: { accept: 'application/json' } }, { maxBodySize: 2048, headers: { 'x-a': '1' } }) },
  { name: 'followRedirect, same origin', file: 'src/helpers/redirect-headers.ts',
    run: (m) => () => m.followRedirect(302, '/next', new URL('https://api.example.com/items'), { method: 'GET' },
      { method: 'GET', maxRedirects: 5, headers: { accept: 'application/json', authorization: 'Bearer x' } }, 0) },
  { name: 'toNetworkError, refused', file: 'src/errors.ts', run: (m) => { const err = { code: 'ECONNREFUSED', message: 'connect ECONNREFUSED 10.0.0.5:8080' }; return () => m.toNetworkError(err); } },
  { name: 'isUltraTonError, with code', file: 'src/errors.ts', run: (m) => { const err = { name: 'UltraTonHttpError', code: 'ERR_ULTRATON_HTTP' }; return () => m.isUltraTonError(err, 'ERR_ULTRATON_HTTP'); } },
  { name: 'responseHeaders, six headers', file: 'src/helpers/response.ts',
    run: (m) => { const raw = { ':status': '200', 'content-type': 'application/json', 'content-length': '123', 'x-a': '1', 'x-b': '2', 'cache-control': 'no-store' }; return () => m.responseHeaders(raw); } },
  { name: 'declaredBodyLength', file: 'src/helpers/response.ts', run: (m) => { const headers = { 'content-length': '123' }; return () => m.declaredBodyLength('GET', 200, headers); } },
  { name: 'formatDebugLine, response', file: 'src/helpers/debug-log.ts', run: (m) => () => m.formatDebugLine('response', MESSAGE, true) },
  { name: 'parseEventStream, 200 events', file: 'src/helpers/event-stream.ts',
    run: (m) => {
      const bytes = new TextEncoder().encode(events(200));
      return async () => {
        const reader = new ReadableStream({ start(c) { for (let at = 0; at < bytes.length; at += 512) c.enqueue(bytes.subarray(at, at + 512)); c.close(); } }).getReader();
        for await (const event of m.parseEventStream(reader, { maxEventSize: 1 << 20, idleMs: 0 })) void event;
      };
    } },
  { name: 'resolveRetry', file: 'src/helpers/retry.ts', run: (m) => () => m.resolveRetry({ limit: 3 }, { statusCodes: [503] }, 'GET') },
  { name: 'withRetry, answered at once', file: 'src/helpers/retry.ts',
    run: (m) => { const retry = { limit: 2, statusCodes: [503], maxDelayMs: 1000 }; return () => m.withRetry(async () => ({ statusCode: 200, headers: {} }), retry, 5000, undefined); } },
  { name: 'withRetry, one retry', file: 'src/helpers/retry.ts',
    run: (m) => {
      const retry = { limit: 2, statusCodes: [503], maxDelayMs: 1000 };
      return () => { let n = 0; return m.withRetry(async () => ({ statusCode: n++ === 0 ? 503 : 200, headers: { 'retry-after': '0' } }), retry, 5000, undefined); };
    } },
  { name: 'frameBody, buffer and stream', file: 'src/helpers/request-body.ts',
    run: (m) => { const stream = new m.StreamedBody((async function* () {})(), undefined); const buffer = Buffer.alloc(16); return () => { m.frameBody({ 'content-length': '9' }, buffer, true); m.frameBody({}, stream, true); }; } },
  { name: 'StreamedBody.pump, two chunks', file: 'src/helpers/request-body.ts',
    run: (m) => {
      const sink = { destroyed: false, write: (_chunk, done) => { done(); return true; }, once() {}, off() {} };
      return async () => { await new m.StreamedBody((async function* () { yield Buffer.alloc(1024); yield Buffer.alloc(1024); })(), undefined).pump(sink); };
    } },
  { name: 'TimingsCollector.snapshot', file: 'src/helpers/diagnostics.ts',
    run: (m) => { const collector = new m.TimingsCollector(); const hop = collector.hop(); for (const phase of ['start', 'lookup', 'connect', 'secure', 'sent', 'response']) hop.mark(phase); collector.queued(1.5); return () => collector.snapshot(); } },
  { name: 'observeRequest, with a subscriber', file: 'src/helpers/diagnostics.ts',
    run: (m) => {
      channels.subscribe('ultraton:request:start', () => {});
      return () => m.observeRequest('GET', 'https://api.example.com/items;jsessionid=x?q=1')?.track(Promise.resolve({ statusCode: 200 }));
    } },
  { name: 'fetchWith, GET', file: 'src/helpers/fetch.ts',
    run: (m) => {
      const stream = async (url) => ({ statusCode: 200, headers: { 'content-type': 'text/plain', 'x-a': ['1', '2'] }, body: new ReadableStream({ start(c) { c.close(); } }), url, redirected: false });
      return () => m.fetchWith(stream, 'https://api.example.com/items', { method: 'GET', headers: { accept: 'application/json' } });
    } },
  { name: 'UltraTonClient, constructor', file: 'src/http-client.ts',
    run: (m) => () => new m.UltraTonClient({ baseUrl: 'https://93.184.216.34/v1', headers: { accept: 'application/json' }, retry: 2, timeoutMs: 5000 }) },
  { name: 'UltraTonClient, explain a path under baseUrl', file: 'src/http-client.ts',
    run: (m) => { const client = new m.UltraTonClient({ baseUrl: 'https://93.184.216.34/v1' }); return () => client.explain('items/42?x=1'); } },
];
