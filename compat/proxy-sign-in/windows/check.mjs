// Windows only. A CONNECT proxy on loopback that checks every token with Windows itself (SSPI, server side), and
// UltraTon signing in to it as the logged-in user. PASS only if Windows says the user who signed in is this one.
import fs from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import os from 'node:os';
import expose from 'node-expose-sspi';
import kerberos from 'kerberos';
import { UltraTonClient } from '../../../src/index.ts';
const { sspi } = expose;
const fixture = name => fs.readFileSync(new URL(`../../../__tests__/fixtures/${name}`, import.meta.url));
const CERT = fixture('localhost-cert.pem');
const me = os.userInfo().username.toLowerCase();

const target = http2.createSecureServer({ allowHTTP1: true, cert: CERT, key: fixture('localhost-key.pem') }, (req, res) => res.end(JSON.stringify({ sawProxyAuth: 'proxy-authorization' in req.headers })));
await new Promise(r => target.listen(0, r));

/** A proxy that asks for `scheme` and lets Windows judge the tokens. `seen`: per connection, the legs and who signed in. */
async function ssoProxy(scheme) {
  const seen = [];
  const { credential } = sspi.AcquireCredentialsHandle({ packageName: scheme });
  const server = net.createServer(socket => {
    const conn = { legs: 0, user: undefined };
    seen.push(conn);
    let buffered = Buffer.alloc(0);
    let context;
    socket.on('error', () => undefined);
    const onData = chunk => {
      buffered = Buffer.concat([buffered, chunk]);
      const end = buffered.indexOf('\r\n\r\n');
      if (end === -1) return;
      const [line, ...headers] = buffered.subarray(0, end).toString('latin1').split('\r\n');
      buffered = buffered.subarray(end + 4);
      conn.legs++;
      const refuse = challenge => socket.write(`HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: ${scheme}${challenge ? ` ${challenge}` : ''}\r\nContent-Length: 0\r\n\r\n`);
      const token = headers.find(h => h.toLowerCase().startsWith(`proxy-authorization: ${scheme.toLowerCase()} `))?.split(' ')[2];
      if (!token) return refuse();
      let result;
      try {
        result = sspi.AcceptSecurityContext({ credential, SecBufferDesc: { ulVersion: 0, buffers: [new Uint8Array(Buffer.from(token, 'base64')).buffer] }, ...(context ? { contextHandle: context } : {}) });
      } catch (err) { conn.error = err.message.trim(); return refuse(); }
      context = result.contextHandle;
      if (result.SECURITY_STATUS === 'SEC_I_CONTINUE_NEEDED') return refuse(Buffer.from(result.SecBufferDesc.buffers[0]).toString('base64'));
      if (result.SECURITY_STATUS !== 'SEC_E_OK') { conn.error = result.SECURITY_STATUS; return refuse(); }
      conn.user = sspi.QueryContextAttributes(context, 'SECPKG_ATTR_NAMES').sUserName;
      socket.off('data', onData);
      const authority = line.split(' ')[1]; const cut = authority.lastIndexOf(':'); const host = authority.slice(0, cut).replace('[', '').replace(']', ''); const port = authority.slice(cut + 1);
      const upstream = net.connect(Number(port), host, () => { socket.write('HTTP/1.1 200 Connection established\r\n\r\n'); socket.pipe(upstream); upstream.pipe(socket); });
      upstream.on('error', () => socket.destroy());
      socket.on('close', () => upstream.destroy());
    };
    socket.on('data', onData);
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  return { port: server.address().port, seen, close: () => server.close() };
}

/** NTLM through Windows' own NTLM provider. */
const ntlmHook = ({ schemes }) => {
  if (!schemes.includes('NTLM')) return undefined;
  const pkg = sspi.QuerySecurityPackageInfo('NTLM');
  const { credential } = sspi.AcquireCredentialsHandle({ packageName: 'NTLM', credentialUse: 'SECPKG_CRED_OUTBOUND' });
  let context;
  return { scheme: 'NTLM', step(challenge) {
    context = sspi.InitializeSecurityContext({ credential, targetName: 'HTTP/localhost', cbMaxToken: pkg.cbMaxToken, targetDataRep: 'SECURITY_NATIVE_DREP',
      ...(challenge === undefined ? { isFirstCall: true } : { isFirstCall: false, contextHandle: context.contextHandle, SecBufferDesc: { ulVersion: 0, buffers: [new Uint8Array(Buffer.from(challenge, 'base64')).buffer] } }) });
    return Buffer.from(context.SecBufferDesc.buffers[0]).toString('base64');
  } };
};
/** The README's hook, as printed. */
const readmeHook = async ({ schemes }) => {
  if (!schemes.includes('Negotiate')) return undefined;
  const session = await kerberos.initializeClient('HTTP/localhost', { mechOID: kerberos.GSS_MECH_OID_SPNEGO });
  return { scheme: 'Negotiate', step: challenge => session.step(challenge ?? '') };
};

let failed = 0;
for (const [scheme, hook, label] of [['NTLM', ntlmHook, 'node-expose-sspi, NTLM provider'], ['Negotiate', readmeHook, 'README hook, kerberos package']]) {
  for (const http2 of [false, true]) {
    const proxy = await ssoProxy(scheme);
    const client = new UltraTonClient({ http2, tls: { ca: CERT }, permitReservedIps: true, proxy: { url: `http://127.0.0.1:${proxy.port}`, negotiate: hook } });
    const name = `${scheme} (${label}), ${http2 ? 'HTTP/2' : 'HTTP/1.1'}`;
    try {
      const res = await client.get(`https://localhost:${target.address().port}/`);
      const again = await client.get(`https://localhost:${target.address().port}/`);
      const conn = proxy.seen[0];
      const who = (conn.user ?? '').split(String.fromCharCode(92)).pop().toLowerCase();
      const ok = res.statusCode === 200 && again.statusCode === 200 && who === me && res.json().sawProxyAuth === false && proxy.seen.length === 1;
      if (!ok) failed++;
      console.log(`${ok ? 'PASS' : 'FAIL'} ${name}: status ${res.statusCode}, ${conn.legs} CONNECTs on ${proxy.seen.length} connection, Windows says the signed-in user is the logged-in user: ${who === me}${conn.user?.includes(String.fromCharCode(92)) ? ' (DOMAIN+user form)' : ''}`);
    } catch (err) { failed++; console.log(`FAIL ${name}: ${err.code} ${err.message} | cause: ${err.cause?.message?.trim()} | proxy: ${JSON.stringify(proxy.seen.map(c => ({ legs: c.legs, error: c.error })))}`); }
    await client.close(); proxy.close();
  }
}
target.close();
process.exit(failed ? 1 : 0);
