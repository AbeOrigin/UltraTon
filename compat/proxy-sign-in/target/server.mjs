// The target behind the proxies: HTTPS on 8443, HTTP/1.1 and HTTP/2 (ALPN), a few bytes of JSON per request.
// It also says whether a proxy-authorization header reached it (it never should: the sign-in is on the CONNECT only).
import http2 from 'node:http2';
import fs from 'node:fs';

const server = http2.createSecureServer({
    key: fs.readFileSync('/target/tls/key.pem'),
    cert: fs.readFileSync('/target/tls/cert.pem'),
    allowHTTP1: true,
}, (req, res) => {
    const body = JSON.stringify({
        ok: true,
        httpVersion: req.httpVersion,
        sawProxyAuthorization: req.headers['proxy-authorization'] !== undefined,
    });
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
});

server.listen(8443, () => {
    fs.writeFileSync('/shared/target-ready', '');
    console.log('target: listening on 8443');
});
