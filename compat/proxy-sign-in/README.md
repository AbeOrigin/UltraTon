# compat/proxy-sign-in: proxy.negotiate against a real Squid and a real Kerberos

**This folder is not part of `ultraton`** and is not run in CI. It proves, with real tokens and real proxies in Docker on
your own machine, that `proxy.negotiate` (README: "Signing in as the logged-in user (NTLM, Negotiate)") gets a request
through a Squid that asks for `Negotiate` (Kerberos) and through one that asks for `NTLM`, on HTTP/1.1 and HTTP/2, and
that each failure gives the documented error.

## Run it

One command, from the repository root (Docker Desktop or any Docker engine with Linux containers and Compose v2):

```bash
compat/proxy-sign-in/run.sh        # or, in PowerShell: compat/proxy-sign-in/run.ps1
```

It builds the images, starts everything from nothing, prints one `PASS`/`FAIL` line per check (with the Squid log lines
that show it) and exits with the client's code: `0` only if every check passed. Containers and volumes are removed at
the end; the images stay. On the machine it was written on, the first run (pulls and builds) took under a minute and
every later run about 25 s, of which the checks take about 15 s.

The client runs the **checked-out `src/`** (mounted read-only, run by Node's type stripping), not a published package:
switch branches and run again to test another version.

## What runs

| Container | Image | What it is |
|---|---|---|
| `kdc` | `debian:trixie-slim` + `krb5-kdc` | MIT Kerberos KDC for the made-up realm `ULTRATON.TEST`: user `alice` (password `alice-password`), service principals `HTTP/proxy.ultraton.test` and `HTTP/closing-proxy.ultraton.test`, whose keytab it writes to a shared volume for Squid. Fresh keys every run. |
| `proxy` | `debian:trixie-slim` + `squid` (6.13) | `proxy.ultraton.test:3128`: `Negotiate` only (`negotiate_kerberos_auth`), `keep_alive on`. |
| `ntlm-proxy` | same image | `ntlm-proxy.ultraton.test:3128`: `NTLM` only (`ntlm_fake_auth`), `keep_alive on`. |
| `closing-proxy` | same image | `closing-proxy.ultraton.test:3128`: `Negotiate` and `NTLM`, `keep_alive off` on both, so Squid closes the connection after its first 407. |
| `target` | `node:24-trixie-slim` + `openssl` | `target.ultraton.test:8443`: HTTPS, HTTP/1.1 and HTTP/2, a few bytes of JSON that also say whether a `proxy-authorization` header reached it. Its CA is made at start and shared with the client. |
| `client` | `node:24-trixie-slim` + `krb5-user` | `kinit alice`, then [`client/checks.mjs`](client/checks.mjs). `kerberos` 7.1.0 is compiled from source in a build stage (`npm ci --ignore-scripts`, then `node-gyp` against the image's own Node headers: no prebuilt binary is downloaded); `httpntlm` 1.8.15 makes the NTLM messages. |

All on one private network, `10.213.47.0/24`, with every name in the made-up domain `ultraton.test`. Nothing leaves it
except the image builds (Docker Hub, Debian's package mirrors, the npm registry).

Choices worth knowing:

- **Squid filters by port and by address, not by name.** UltraTon keeps its default `resolve: 'local'` and sends the
  validated IP in the CONNECT; Squid allows `CONNECT` to port 8443 inside `10.213.47.0/24` and nothing else. The client
  sets `permitReservedIps: ['10.213.47.0/24']` (the target and the proxies are private addresses) and
  `tls: { ca }` for the target's throwaway CA.
- **The proof of "signed in as that person" is Squid's own access log**, written to a shared volume with a log format
  that holds the client's source port (`%>p`) and the user (`%un`). The client reads it after each run. Squid writes a
  CONNECT's line when its tunnel ends, so each run closes its client before reading.
- **Kerberos names:** `rdns = false`, `dns_canonicalize_hostname = false`, `dns_lookup_kdc = false` (see
  [`krb5.conf`](krb5.conf)); Squid's helper runs with `-s GSS_C_NO_NAME` and accepts any principal of its keytab.

## The checks

Every check that makes a request runs on HTTP/1.1 and on HTTP/2 (the target's answer says which one arrived).

| # | Check | What it proves | Result |
|---|---|---|---|
| 1 | No `negotiate`, each of the three proxies | A 407 is `ERR_ULTRATON_PROXY` and `proxyAuthSchemes` is exactly what that Squid offers: `["Negotiate"]`, `["NTLM"]`, `["Negotiate","NTLM"]` | PASS (6/6) |
| 2 | `kinit alice`, the README's hook (see check 8) | A real Kerberos sign-in through a real Squid: 200 from the target, and Squid logs the CONNECT as `alice@ULTRATON.TEST` | PASS (2/2) |
| 3 | `kdestroy`, same hook | `ERR_ULTRATON_PROXY_AUTH (hook failed)` in a few ms, nothing sent after the 407, and no token, ticket cache, user, proxy name or address in `message` or the enumerable properties | PASS (2/2) |
| 4 | A hook that returns `undefined` | `ERR_ULTRATON_PROXY_AUTH (no sign-in)`, the hook called once | PASS (2/2) |
| 5 | NTLM through `ntlm_fake_auth`, tokens from `httpntlm` | The full type 1 / type 2 / type 3 exchange through a real Squid: 200, and Squid logs the user the client sent (`ULTRATON\alice`) | PASS (2/2) |
| 6 | Two requests per client, for checks 2 and 5 | One sign-in per connection: the hook called once (1 step for Negotiate, 2 for NTLM), and Squid logs one 407 + one 200 (Negotiate) or two 407s + one 200 (NTLM), all from one client port; the second request reuses the tunnel (HTTP/1.1 keep-alive) or the session (HTTP/2) and signs in no more | PASS (4/4) |
| 7 | `closing-proxy` (`keep_alive off`), Negotiate and NTLM | Squid closes after the first 407 (the INFO probe shows it says `Connection: close` first); UltraTon signs in on exactly one new connection (the 407 on one client port, every later leg on another), hook called once | PASS (4/4) |
| 8 | The README recipe | Check 2's hook is the README's, word for word except the service string. The README's own `HTTP/${proxyHost}` is also run and recorded (below) | PASS |

Results are from runs on Windows 11 with Docker Desktop (Docker 29.0.1), Squid 6.13, MIT krb5 from Debian trixie,
Node 24.23.0. Every full run printed `23 passed, 0 failed` and exited 0 (four in a row through `run.sh`, one through
`run.ps1`).

### What differs on Linux from the README's recipe (check 8)

- **The service string.** On Linux (MIT GSSAPI, which is what the `kerberos` package calls there) a host-based
  service is written `HTTP@proxy.corp`. The README's `HTTP/${proxyHost}` is taken as a service named
  `HTTP/proxy.ultraton.test` on the local host, and fails inside the hook with
  `Server HTTP\/proxy.ultraton.test/client@ULTRATON.TEST not found in Kerberos database`, which UltraTon reports as
  `ERR_ULTRATON_PROXY_AUTH (hook failed)` with that GSS error as `cause`. With `HTTP@${proxyHost}` it signs in. The
  `HTTP/host` form is the Windows (SSPI) spelling: see "On Windows" below.
- **Nothing else.** `initializeClient(..., { mechOID: GSS_MECH_OID_SPNEGO })` and `step(challenge ?? '')` work as
  written: `step('')` resolves to a base64 string (an SPNEGO token, `YII...`, about 1 KB), and Squid 6.13 answers it with
  `200 Connection established` with no `Proxy-Authenticate` header (no mutual-authentication token), so `step()` is called
  once.
- **No `NTLM` through `kerberos` on Linux.** The package exposes only `GSS_C_NO_OID`, `GSS_MECH_OID_KRB5` and
  `GSS_MECH_OID_SPNEGO` (read from its `lib/index.js`), so there is no way to ask it for the raw NTLM mechanism; through
  SPNEGO, `gss-ntlmssp` could only give SPNEGO-wrapped tokens, not the raw NTLM messages an `NTLM`-only proxy expects
  (reasoned from that, not tried). Check 5 therefore uses `httpntlm`'s `ntlm.js` (a pure-JS NTLM implementation, a dev
  dependency of this harness only).

### Observed, not asserted

The client prints `INFO` lines with raw CONNECTs sent outside UltraTon, to show what Squid itself answers:

- Every 407 carries `Content-Length` (about 3 KB of HTML error page), `Proxy-Authenticate: <scheme>` with no token, and
  `Connection: keep-alive`, or `Connection: close` with `keep_alive off`. The NTLM type 2 comes back in a second 407
  of the same shape. No 407 was chunked.
- `closing-proxy` *says* it closes (`Connection: close`) and then closes. The other path UltraTon handles, a proxy that
  closes after its first 407 **without** saying so, is not what this Squid does, so it is not exercised here (the
  repository's own tests cover it with a scripted proxy).
- The first request through a signing-in proxy completes in about 10 ms on this Docker
  network, sign-in included (5 to 13 ms in the runs above).

## On Windows: real SSPI tokens, checked by Windows itself

The containers are Linux, so their tokens come from GSSAPI. [`windows/check.mjs`](windows/check.mjs) covers the other
side, without Docker: on a Windows machine it starts a CONNECT proxy on loopback that hands every token it gets to
Windows (SSPI, server side, through `node-expose-sspi`), and signs in to it through UltraTon as the logged-in user.
A check passes only if the request gets its 200 **and Windows reports that the user who signed in is the user running
the script**.

```powershell
cd compat\proxy-sign-in\windows; npm install; node check.mjs
```

| Check | Tokens made by | Result (Windows 11, outside any domain, Node 24) |
|---|---|---|
| `NTLM`, HTTP/1.1 and HTTP/2 | Windows' NTLM provider, by name, through `node-expose-sspi` 0.1.60 | PASS: 3 CONNECTs on one connection, signed in as the logged-in user |
| `Negotiate`, HTTP/1.1 and HTTP/2 | the README's hook as printed (`kerberos` 7.1.0, `HTTP/<host>`, SPNEGO) | PASS: 3 CONNECTs on one connection (a Negotiate exchange of two steps), signed in as the logged-in user |

Two things it showed:

- **An `NTLM`-only proxy needs the NTLM provider by name.** The `kerberos` package asks Windows for `Negotiate`, and
  the token Windows gives may be an SPNEGO one (`YI...`) that such a proxy cannot answer; the NTLM hook of
  `windows/check.mjs` (`AcquireCredentialsHandle({ packageName: 'NTLM' })`) is the one to copy.
- **Squid's `ntlm_fake_auth` cannot be used from Windows.** Windows rejects its type 2 challenge ("the token supplied
  to the function is invalid"), with or without UltraTon in between: the helper's challenge is not a well-formed one.
  That is why the Windows check brings its own proxy instead of using the `ntlm-proxy` container.

Outside a domain Windows falls back to NTLM inside `Negotiate`, so this is not a Kerberos ticket from a domain
controller: that needs a machine joined to a domain.

## What this does not prove

- **Kerberos from a Windows machine in a domain.** The Linux checks use real Kerberos; the Windows check runs outside a
  domain, where `Negotiate` carries NTLM.
- **Real NTLM password checking in Squid.** `ntlm_fake_auth` accepts any user and any response: check 5 proves the protocol
  through a real Squid (three legs on one connection), not that a wrong password is refused. That would need a Samba AD
  domain controller and `ntlm_auth`, which this harness does not have.
- **Any proxy other than Squid** (Blue Coat / Symantec, Zscaler, Forcepoint, McAfee Web Gateway, Microsoft's TMG...).
  Their 407s may differ (chunked bodies, a challenge without `Content-Length`, a mutual-auth token on the 200).
- **An `https:` proxy.** Every proxy here is `http:`; the tokens cross the private network in cleartext.
- **The silent close after a first 407** and a 407 with a chunked body. These are covered by the repository's own
  tests with a scripted proxy only.
- **Expired tickets and clock skew**, and a KDC that is slow or unreachable (the 10 s deadline).

## Files

```
docker-compose.yml   the six containers, one network, two volumes (shared: keytab and CA; logs: Squid's logs)
krb5.conf            shared by the KDC, the proxies and the client
kdc/                 KDC config and entrypoint (realm, principals, keytab)
proxy/               Squid image; negotiate.conf, ntlm.conf, closing.conf and the common.inc they include
target/              the HTTPS target and its CA
client/              checks.mjs, its package.json and lockfile (kerberos, httpntlm), the image
run.sh, run.ps1      build, run, clean up; exit code = the client's
windows/             check.mjs and its package.json and lockfile (kerberos, node-expose-sspi): Windows only, no Docker
```

Everything in this folder is checked out with LF line endings (`.gitattributes`); the Dockerfiles also strip CRs, so a
CRLF checkout still works.
