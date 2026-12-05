import net, { isIP } from 'node:net';
import tls from 'node:tls';
import type { Duplex } from 'node:stream';
import { UltraTonNetworkError, toNetworkError } from '../errors.ts';
import type { TlsMaterial, UltraTonProxyNegotiate } from '../types/request-options.types.ts';
import { ipv6Groups } from '../security/dns-pinner.ts';
import { TLS_MIN_VERSION } from '../constants.ts';
import { incompleteResponse } from '../helpers/response.ts';

/** `proxy` once validated (see proxyOption). */
export interface ProxyConfig {
    /** `http:`, `https:`, `socks5:` or `socks5h:`, origin only. */
    readonly url: URL;
    /** `'connect'`: an HTTP CONNECT proxy (`http:`/`https:`). `'socks5'`: a SOCKS5 proxy (RFC 1928). */
    readonly kind: 'connect' | 'socks5';
    /** `user:password`: Basic `proxy-authorization` on the CONNECT, or SOCKS5 username/password (RFC 1929). */
    readonly auth?: string;
    /** CAs trusted for an `https:` proxy's own certificate, apart from the `tls.ca` trusted for targets. */
    readonly ca?: TlsMaterial;
    /** `'local'`: tunnel to the IP UltraTon resolved and validated. `'proxy'`: send the name; the proxy resolves it. */
    readonly resolve: 'local' | 'proxy';
    /** Makes the tokens of an NTLM or Negotiate sign-in on the CONNECT (never with `auth`, never with SOCKS5). */
    readonly negotiate?: UltraTonProxyNegotiate;
}

/** The most a proxy may send before its handshake answer is complete. */
const MAX_PROXY_RESPONSE_BYTES = 16 * 1024;
// ponytail: one fixed deadline for the whole handshake, however the proxy drips its bytes. The request's own
// timeoutMs and signal end it sooner (kTunnelSignal on HTTP/1, the attempt's waiters on HTTP/2). Make it configurable
// if a proxy ever needs more.
const PROXY_HANDSHAKE_TIMEOUT_MS = 10_000;
/** Statuses that say the proxy itself refuses (credentials, policy): the same for every address, so none is tried next. */
const FINAL_PROXY_STATUSES = new Set([401, 403, 407]);

/**
 * Set by the HTTP/1 engine on each request's options to the signal of that hop (aborted by the caller's signal, its
 * timeouts and close()), so a tunnel still being set up for a request nobody waits for is torn down at once.
 */
export const kTunnelSignal = Symbol('ultraton.tunnelSignal');

/** Proxy refusals that no other address can fix (see FINAL_PROXY_STATUSES and the SOCKS5 replies). */
const finalRefusals = new WeakSet<Error>();

const refusal = (message: string, final: boolean) => {
    const err = new UltraTonNetworkError(message, { code: 'ERR_ULTRATON_PROXY' });
    if (final) finalRefusals.add(err);
    return err;
};

/** A refused CONNECT. `headers` (the proxy's header block) is read only for a 407, and only for its scheme names. */
const proxyError = (status: number, headers = '') => {
    const err = refusal(`UltraTon: The proxy refused the tunnel (${status}).`, FINAL_PROXY_STATUSES.has(status));
    return status === 407 ? Object.assign(err, { proxyAuthSchemes: authSchemes(headers) }) : err;
};

/** The proxy's answer did not follow its protocol, was too large, or carried bytes past the handshake. */
const malformedResponse = () => refusal('UltraTon: The proxy sent a malformed response.', false);

/**
 * One proxy protocol's side of the handshake: what to send first, then a judge of what the proxy sent so far.
 * `read` gets every byte not consumed yet and answers `undefined` to wait for more, an Error to fail, or the bytes it
 * consumed plus one of: more to send (`write`, at once or once a promise settles, an Error then failing the handshake),
 * `done` once the tunnel is up, or `more` to be asked again. `closed` says what a connection that ended early means,
 * when it is not just an incomplete response.
 */
interface Handshake {
    readonly greeting: string | Buffer;
    read(received: Buffer): undefined | Error | { consumed: number; write?: Buffer | Promise<Buffer | Error>; done?: true; more?: true };
    closed?(): Error | undefined;
    /** Whether a sign-in was started: from then on no failure may start another one, for this address or the next. */
    signingIn?(): boolean;
}

/** The status of an `HTTP/1.0` or `HTTP/1.1` status line: three digits, then a space or the end. No regex: proxy input. */
function statusOf(line: string): number | undefined {
    if (!(line.startsWith('HTTP/1.1 ') || line.startsWith('HTTP/1.0 '))) return undefined;
    const digits = line.slice(9, 12);
    if (digits.length !== 3 || ![...digits].every(c => c >= '0' && c <= '9')) return undefined;
    return line.length === 12 || line.charAt(12) === ' ' ? Number(digits) : undefined;
}

/** The values of every `name` header (given in lowercase) of a header block, trimmed. */
function headerValues(headers: string, name: string): string[] {
    const values: string[] = [];
    for (const line of headers.split('\r\n')) {
        const colon = line.indexOf(':');
        if (colon > 0 && line.slice(0, colon).toLowerCase() === name) values.push(line.slice(colon + 1).trim());
    }
    return values;
}

const TOKEN_PUNCTUATION = "!#$%&'*+-.^_`|~";
/** An HTTP token (RFC 9110 `tchar`s) of 1 to `max` characters. */
const isToken = (text: string, max: number) => text.length >= 1 && text.length <= max
    && [...text].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || TOKEN_PUNCTUATION.includes(c));

/** The first word of `text`: up to its first space or tab. */
function firstWord(text: string): string {
    const end = [...text].findIndex(c => c === ' ' || c === '\t');
    return end === -1 ? text : text.slice(0, end);
}

// A Map, not an object: a proxy may name a scheme 'constructor'.
const KNOWN_SCHEMES: ReadonlyMap<string, string> = new Map([['basic', 'Basic'], ['digest', 'Digest'], ['ntlm', 'NTLM'], ['negotiate', 'Negotiate']]);
const MAX_SCHEMES = 8;
const MAX_SCHEME_LENGTH = 32;

/**
 * The sign-in schemes a proxy asked for: the scheme name of every challenge in the `proxy-authenticate` headers of
 * `headers` (a header block, without the status line), and nothing else of them. Challenges are split on commas outside
 * quoted strings; a piece whose first word has an `=`, or is followed by one, is a parameter of the challenge before it. A name must be a token
 * of at most 32 characters; at most 8 are kept, without repeats. No regex: proxy input.
 */
export function authSchemes(headers: string): string[] {
    const found = new Map<string, string>();
    for (const value of headerValues(headers, 'proxy-authenticate')) {
        let piece = '';
        let quoted = false;
        let escaped = false;
        for (const c of `${value},`) {
            if (quoted && !escaped && c === '\\') { escaped = true; continue; }
            if (c === '"' && !escaped) quoted = !quoted;
            escaped = false;
            if (c !== ',' || quoted) { piece += c; continue; }
            const challenge = piece.trim();
            const word = firstWord(challenge);
            piece = '';
            // `nonce = "x"`: a parameter written with spaces around its `=` (RFC 9110 allows them), not a scheme.
            if (!isToken(word, MAX_SCHEME_LENGTH) || challenge.slice(word.length).trimStart().startsWith('=')) continue;
            const key = word.toLowerCase();
            if (!found.has(key) && found.size < MAX_SCHEMES) found.set(key, KNOWN_SCHEMES.get(key) ?? key);
        }
    }
    return [...found.values()];
}

/** `host:port` for a CONNECT request target and its Host header, brackets around an IPv6 literal. */
const authority = (host: string, port: number) => `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;

/** The schemes `proxy.negotiate` may answer. */
const SIGN_IN_SCHEMES = ['NTLM', 'Negotiate'] as const;
type SignInScheme = (typeof SIGN_IN_SCHEMES)[number];
/** The most `step()` calls of one sign-in: NTLM takes 2, Negotiate 1 or 2. */
const MAX_SIGN_IN_STEPS = 3;
/** The largest body of a 407 that is read and dropped to go on with the sign-in on the same connection. */
const MAX_DISCARDED_BODY_BYTES = 64 * 1024;
/** The longest token (base64 characters) taken from `step()`: Windows caps a Kerberos token at 48 000 bytes. */
const MAX_TOKEN_LENGTH = 65_536;

/**
 * A base64 token as it may go in a `proxy-authorization` header or come in a challenge: 1 to 65 536 characters of the
 * base64 alphabet, `=` only as padding at the end. Anything else from `step()` would be a header injection.
 */
function isBase64Token(value: unknown): value is string {
    if (typeof value !== 'string' || value.length < 1 || value.length > MAX_TOKEN_LENGTH) return false;
    const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
    const body = value.length - padding;
    if (body < 1) return false;
    for (let i = 0; i < body; i++) {
        const c = value.charAt(i);
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '+' || c === '/')) return false;
    }
    return true;
}

/** The proxy's token for `scheme` in a 407's `proxy-authenticate` headers: `NTLM <base64>`. */
function challengeFor(headers: string, scheme: string): string | undefined {
    for (const value of headerValues(headers, 'proxy-authenticate')) {
        const word = firstWord(value);
        if (word.toLowerCase() !== scheme.toLowerCase()) continue;
        const token = value.slice(word.length).trim();
        if (isBase64Token(token)) return token;
    }
    return undefined;
}

/**
 * How many body bytes follow a 407 when the connection can carry the next CONNECT: one `content-length` of digits, at
 * most 64 KiB, no `transfer-encoding`, and no `close` asked; an HTTP/1.0 answer (`http10`), which closes unless it
 * says otherwise, must ask for `keep-alive`. `undefined` when it cannot.
 */
function reusableBodyLength(headers: string, http10: boolean): number | undefined {
    if (headerValues(headers, 'transfer-encoding').length > 0) return undefined;
    const options = ['connection', 'proxy-connection'].flatMap(name => headerValues(headers, name))
        .flatMap(value => value.split(',')).map(option => option.trim().toLowerCase());
    if (options.includes('close') || (http10 && !options.includes('keep-alive'))) return undefined;
    const lengths = headerValues(headers, 'content-length');
    if (lengths.length !== 1) return undefined;
    const digits = lengths[0];
    if (digits.length < 1 || digits.length > 6 || ![...digits].every(c => c >= '0' && c <= '9')) return undefined;
    const length = Number(digits);
    return length <= MAX_DISCARDED_BODY_BYTES ? length : undefined;
}

type SignInFailure = 'refused' | 'no sign-in' | 'invalid token' | 'hook failed' | 'connection closed' | 'timed out';

/** A sign-in through `proxy.negotiate` that failed. Final: no other address and no retry can change it. */
function signInFailed(reason: SignInFailure, extra: { cause?: unknown; schemes?: readonly string[] } = {}): UltraTonNetworkError {
    const err = new UltraTonNetworkError(`UltraTon: The proxy sign-in failed (${reason}).`, { code: 'ERR_ULTRATON_PROXY_AUTH', ...('cause' in extra ? { cause: extra.cause } : {}) });
    finalRefusals.add(err);
    return extra.schemes ? Object.assign(err, { proxyAuthSchemes: extra.schemes }) : err;
}

/**
 * A sign-in as UltraTon keeps it: the scheme read once from what the caller's function returned and checked against
 * the schemes offered (it goes on the wire), and that object's `step`.
 */
interface Session { readonly scheme: SignInScheme; step(challenge: string | undefined): unknown }

/**
 * Failures of a first leg that the connection could not go on from (the proxy closes after its first 407, said or
 * not, or that 407's body has no length): the sign-in chosen, for tunnelTo to carry to one new connection, and its
 * first token when it was already made (the proxy never answered it, and it is not bound to a connection).
 */
const resumable = new WeakMap<Error, { readonly signIn: Session; readonly token?: string }>();

/** A sign-in carried to a new connection: its first token goes on the first CONNECT. */
interface ResumedSignIn { readonly signIn: Session; readonly token: string }

/**
 * HTTP CONNECT: one request, one response whose status says whether the tunnel is up. With `proxy.negotiate`, a 407
 * that offers NTLM or Negotiate starts a sign-in on the same connection: the 407's body is dropped, the next CONNECT
 * carries the token the caller's function made, and a 407 with a challenge for that scheme asks for the next one.
 */
function connectHandshake(proxy: ProxyConfig, host: string, port: number, resumed?: ResumedSignIn): Handshake {
    const target = authority(host, port);
    const keepAlive = proxy.negotiate === undefined ? '' : 'proxy-connection: keep-alive\r\n';
    const request = (authorization: string | undefined) =>
        `CONNECT ${target} HTTP/1.1\r\nhost: ${target}\r\n${keepAlive}${authorization === undefined ? '' : `proxy-authorization: ${authorization}\r\n`}\r\n`;

    let signIn = resumed?.signIn;
    let steps = resumed ? 1 : 0;
    /** The caller's function was called for this connection, or for the one before it. */
    let started = resumed !== undefined;
    /** The first token of a sign-in begun on this connection, until the proxy answers anything. */
    let unanswered: string | undefined;
    /** While the body of a 407 is being dropped: how much is left, and what to send once it is gone. */
    let dropping: { left: number; then: () => Promise<Buffer | Error> } | undefined;

    /** The next CONNECT, with the token `step()` makes of `challenge`. Never rejects. */
    const nextRequest = async (session: Session, challenge: string | undefined): Promise<Buffer | Error> => {
        steps++;
        let token: unknown;
        try {
            token = await session.step(challenge);
        } catch (cause: unknown) {
            return signInFailed('hook failed', { cause });
        }
        if (!isBase64Token(token)) return signInFailed('invalid token');
        if (challenge === undefined && !resumed) unanswered = token;
        return Buffer.from(request(`${session.scheme} ${token}`), 'latin1');
    };

    /** Asks the caller's function for a sign-in among `offered`. `reusable`: this connection can carry it. Never rejects. */
    const begin = async (offered: readonly SignInScheme[], reusable: boolean): Promise<Buffer | Error> => {
        started = true;
        let chosen: unknown;
        let scheme: unknown;
        let step: unknown;
        try {
            // A copy: the check below is against `offered`, which the caller's function cannot reach.
            chosen = await proxy.negotiate!({ schemes: Object.freeze([...offered]) });
            if (typeof chosen === 'object' && chosen !== null) ({ scheme, step } = chosen as { scheme?: unknown; step?: unknown });
        } catch (cause: unknown) {
            return signInFailed('hook failed', { cause });
        }
        // Read once, above: the scheme written on every CONNECT is `offered`'s own string, never the object's property.
        const picked = offered.find(s => s === scheme);
        if (picked === undefined || typeof step !== 'function') return signInFailed('no sign-in');
        const session: Session = { scheme: picked, step: challenge => Reflect.apply(step, chosen, [challenge]) };
        signIn = session;
        if (reusable) return nextRequest(session, undefined);
        const err = signInFailed('connection closed');
        resumable.set(err, { signIn: session });
        return err;
    };

    return {
        greeting: request(resumed ? `${resumed.signIn.scheme} ${resumed.token}`
            : proxy.auth === undefined ? undefined : `Basic ${Buffer.from(proxy.auth).toString('base64')}`),
        read(received) {
            if (received.length > 0) unanswered = undefined;
            if (dropping) {
                const dropped = Math.min(dropping.left, received.length);
                dropping.left -= dropped;
                if (dropping.left > 0) return dropped > 0 ? { consumed: dropped, more: true } : undefined;
                // The proxy speaks again only after the next CONNECT: anything already here is not an answer to it.
                if (received.length > dropped) return malformedResponse();
                const { then } = dropping;
                dropping = undefined;
                return { consumed: dropped, write: then() };
            }
            const end = received.indexOf('\r\n\r\n');
            if (end === -1) return undefined;
            // "HTTP/1.1 200 Connection established": only the status code is read, never echoed.
            const lineEnd = received.indexOf('\r\n');
            const line = received.subarray(0, lineEnd).toString('latin1');
            const status = statusOf(line);
            if (status === undefined) return malformedResponse();
            if (status >= 200 && status <= 299) return { consumed: end + 4, done: true };
            const headers = received.subarray(lineEnd + 2, end).toString('latin1');
            if (status !== 407 || proxy.negotiate === undefined) return proxyError(status, headers);

            const length = reusableBodyLength(headers, line.startsWith('HTTP/1.0'));
            if (signIn === undefined) {
                const offered = authSchemes(headers).filter((s): s is SignInScheme => (SIGN_IN_SCHEMES as readonly string[]).includes(s));
                // Nothing this client may answer: the plain refusal, and the caller's function is never called.
                if (offered.length === 0) return proxyError(status, headers);
                // This connection ends here: whatever else it carries is dropped with it.
                if (length === undefined) return { consumed: received.length, write: begin(offered, false) };
                dropping = { left: length, then: () => begin(offered, true) };
            } else {
                const session = signIn;
                const challenge = challengeFor(headers, session.scheme);
                if (challenge === undefined || steps >= MAX_SIGN_IN_STEPS) return signInFailed('refused', { schemes: authSchemes(headers) });
                if (length === undefined) return signInFailed('connection closed');
                dropping = { left: length, then: () => nextRequest(session, challenge) };
            }
            return { consumed: end + 4, more: true };
        },
        closed() {
            if (signIn === undefined) return undefined;
            const err = signInFailed('connection closed');
            // The proxy ended the connection after its first 407 without saying so, and never answered the first token.
            if (unanswered !== undefined) resumable.set(err, { signIn, token: unanswered });
            return err;
        },
        signingIn: () => started,
    };
}

/**
 * The 16 bytes of an IPv6 address (an embedded IPv4 and `::` included; a zone dropped), read by the same parser that
 * validated it (dns-pinner's ipv6Groups): the address sent to the proxy can never differ from the one judged.
 */
export function ipv6Bytes(ip: string): Buffer {
    const groups = ipv6Groups(ip);
    if (groups === undefined) throw new TypeError('UltraTon: Not an IPv6 address.');
    const bytes = Buffer.alloc(16);
    groups.forEach((group, i) => bytes.writeUInt16BE(group, i * 2));
    return bytes;
}

/**
 * Throws, before anything is opened, for a target the proxy protocol cannot carry: with a SOCKS5 proxy that resolves
 * names (socks5h), a name over the 255 bytes a SOCKS5 domain field holds. The HTTP/1 engine calls it per hop, since an
 * error raised inside its agent would surface as a network failure; socksHandshake checks it again.
 * @throws {TypeError}
 */
export function assertTunnelable(proxy: ProxyConfig, host: string): void {
    if (proxy.kind === 'socks5' && proxy.resolve === 'proxy' && isIP(host) === 0 && Buffer.byteLength(host) > 255) {
        throw new TypeError('UltraTon: The hostname is too long for a SOCKS5 proxy (at most 255 bytes).');
    }
}

/** SOCKS5 reply codes (RFC 1928 section 6) as readable reasons; the index is the code. */
const SOCKS_REPLIES = ['succeeded', 'general failure', 'connection not allowed by ruleset', 'network unreachable',
    'host unreachable', 'connection refused', 'TTL expired', 'command not supported', 'address type not supported'];
/** Replies no other address can change: the proxy's rules, or a command it does not do. */
const FINAL_SOCKS_REPLIES = new Set([2, 7]);

const socksRefusal = (reason: string, final: boolean) =>
    refusal(`UltraTon: The SOCKS proxy refused the connection (${reason}).`, final);

/**
 * SOCKS5 (RFC 1928) CONNECT: method negotiation, username/password (RFC 1929) when `auth` is set, then the request.
 * The target goes as ATYP IPv4/IPv6 for a validated IP, or as a domain name with `resolve: 'proxy'` (socks5h).
 * @throws {TypeError} For a name longer than the 255 bytes a SOCKS5 domain can hold.
 */
function socksHandshake(proxy: ProxyConfig, host: string, port: number): Handshake {
    const family = isIP(host);
    let address: Buffer;
    if (family === 4) {
        address = Buffer.from([1, ...host.split('.').map(Number)]);
    } else if (family === 6) {
        address = Buffer.concat([Buffer.from([4]), ipv6Bytes(host)]);
    } else {
        // Only with resolve: 'proxy' (socks5h) may a name leave; anything else would quietly drop the DNS pinning.
        if (proxy.resolve !== 'proxy') throw new TypeError('UltraTon: A SOCKS5 target must be a validated IP unless the proxy resolves names.');
        const name = Buffer.from(host);
        if (name.length > 255) throw new TypeError('UltraTon: The hostname is too long for a SOCKS5 proxy (at most 255 bytes).');
        address = Buffer.concat([Buffer.from([3, name.length]), name]);
    }
    const portBytes = Buffer.alloc(2);
    portBytes.writeUInt16BE(port);
    const request = Buffer.concat([Buffer.from([5, 1, 0]), address, portBytes]);

    let stage: 'method' | 'auth' | 'reply' = 'method';
    return {
        // Version 5, then the methods offered: "no authentication", plus username/password when there is `auth`.
        greeting: Buffer.from(proxy.auth === undefined ? [5, 1, 0] : [5, 2, 0, 2]),
        read(r) {
            if (stage === 'method') {
                if (r.length < 2) return undefined;
                if (r[0] !== 5) return malformedResponse();
                if (r[1] === 0) {
                    stage = 'reply';
                    return { consumed: 2, write: request };
                }
                if (r[1] === 2 && proxy.auth !== undefined) {
                    stage = 'auth';
                    const colon = proxy.auth.indexOf(':');
                    const user = Buffer.from(proxy.auth.slice(0, colon));
                    const password = Buffer.from(proxy.auth.slice(colon + 1));
                    return { consumed: 2, write: Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([password.length]), password]) };
                }
                return socksRefusal('no acceptable authentication method', true);
            }
            if (stage === 'auth') {
                if (r.length < 2) return undefined;
                // RFC 1929 says version 1; some servers answer 5. Anything else here is final all the same: the
                // credentials must not be sent again to a proxy that answers them oddly, once per address.
                if (r[0] !== 1 && r[0] !== 5) return socksRefusal('malformed authentication answer', true);
                if (r[1] !== 0) return socksRefusal('authentication failed', true);
                stage = 'reply';
                return { consumed: 2, write: request };
            }
            // VER REP RSV ATYP BND.ADDR BND.PORT: the bound address only tells how long the reply is.
            if (r.length < 2) return undefined;
            if (r[0] !== 5) return malformedResponse();
            if (r[1] !== 0) return socksRefusal(SOCKS_REPLIES.at(r[1]) ?? `reply ${r[1]}`, FINAL_SOCKS_REPLIES.has(r[1]));
            if (r.length < 5) return undefined;
            if (r[2] !== 0) return malformedResponse();
            const addressLength = r[3] === 1 ? 4 : r[3] === 4 ? 16 : r[3] === 3 ? 1 + r[4] : -1;
            if (addressLength === -1) return malformedResponse();
            const total = 4 + addressLength + 2;
            if (r.length < total) return undefined;
            return { consumed: total, done: true };
        },
    };
}

const DEFAULT_PORTS: Record<ProxyConfig['kind'], number> = { connect: 80, socks5: 1080 };

/**
 * Opens a tunnel through the proxy to `host:port` and resolves with the raw socket, paused, once the proxy says it is
 * up. `host` is sent as is: an IP UltraTon already validated, or with `resolve: 'proxy'` the name. The TLS client
 * speaks first over the tunnel, so a proxy that sends anything past its handshake is refused.
 * @throws {UltraTonNetworkError} `ERR_ULTRATON_PROXY` when the proxy refuses or answers outside its protocol; the
 *   usual network mapping (no address in the message) when the proxy cannot be reached.
 */
function openTunnel(proxy: ProxyConfig, host: string, port: number, signal: AbortSignal | undefined, resumed?: ResumedSignIn): Promise<Duplex> {
    return new Promise((resolve, reject) => {
        signal?.throwIfAborted();
        const handshake = proxy.kind === 'socks5' ? socksHandshake(proxy, host, port) : connectHandshake(proxy, host, port, resumed);
        const proxyHost = proxy.url.hostname.replace(/^\[|\]$/g, '');
        const secure = proxy.url.protocol === 'https:';
        const proxyPort = Number(proxy.url.port) || (secure ? 443 : DEFAULT_PORTS[proxy.kind]);
        const socket: net.Socket = secure
            ? tls.connect({
                host: proxyHost,
                port: proxyPort,
                ...(isIP(proxyHost) === 0 ? { servername: proxyHost } : {}),
                ...(proxy.ca !== undefined ? { ca: proxy.ca } : {}),
                minVersion: TLS_MIN_VERSION,
                ALPNProtocols: ['http/1.1'],
            })
            : net.connect({ host: proxyHost, port: proxyPort });

        let received = Buffer.alloc(0);
        let finished = false;
        /** While the caller's sign-in function runs: nothing is read, and an early end waits for its answer. */
        let waiting = false;
        let endedWhileWaiting = false;
        const finish = (err: unknown) => {
            finished = true;
            // A sign-in is never started twice: whatever ended this one (a 502, a malformed answer) is final too.
            if (err instanceof Error && handshake.signingIn?.() && !resumable.has(err)) finalRefusals.add(err);
            socket.off('data', onData);
            socket.off('error', onError);
            socket.off('close', onClose);
            clearTimeout(deadline);
            signal?.removeEventListener('abort', onAbort);
            if (err !== undefined) {
                socket.destroy();
                reject(err);
            }
        };
        // Failing to reach the proxy itself (refused, TLS to it) is the same for every address: final, not retried.
        let reached = false;
        socket.once(secure ? 'secureConnect' : 'connect', () => { reached = true; });
        const ended = () => handshake.closed?.() ?? incompleteResponse();
        const onError = (err: Error) => {
            if (waiting) { endedWhileWaiting = true; return; }
            const mapped = handshake.closed?.() ?? toNetworkError(err);
            if (!reached && mapped instanceof Error) finalRefusals.add(mapped);
            finish(mapped);
        };
        const onClose = () => {
            if (waiting) { endedWhileWaiting = true; return; }
            finish(ended());
        };
        const onAbort = () => finish(signal!.reason);
        const onTimeout = () => {
            if (handshake.signingIn?.()) return finish(signInFailed('timed out'));
            const err = new UltraTonNetworkError('UltraTon: Connection failed (ETIMEDOUT).', { code: 'ETIMEDOUT' });
            // The proxy itself never answered the connect (blackholed): no other address will do better.
            if (!reached) finalRefusals.add(err);
            finish(err);
        };
        const onData = (chunk: Buffer) => {
            received = Buffer.concat([received, chunk]);
            for (;;) {
                const step = handshake.read(received);
                if (step === undefined) {
                    if (received.length > MAX_PROXY_RESPONSE_BYTES) finish(malformedResponse());
                    return;
                }
                if (step instanceof Error) return finish(step);
                received = received.subarray(step.consumed);
                if (step.more) continue;
                if (step.write instanceof Promise) {
                    waiting = true;
                    socket.pause();
                    step.write.then(next => {
                        waiting = false;
                        if (finished) return;
                        if (next instanceof Error) return finish(next);
                        if (endedWhileWaiting) return finish(ended());
                        // The proxy speaks again only after the next CONNECT: bytes that came meanwhile answer nothing.
                        if (socket.readableLength > 0) return finish(malformedResponse());
                        socket.write(next);
                        socket.resume();
                    }, finish);
                    return;
                }
                if (step.write) {
                    socket.write(step.write);
                    continue;
                }
                if (received.length > 0) return finish(malformedResponse());
                finish(undefined);
                // Nothing reads it until TLS takes over: no byte may be emitted to nobody in between.
                socket.pause();
                return resolve(socket);
            }
        };

        socket.on('error', onError);
        socket.on('close', onClose);
        socket.on('data', onData);
        const deadline = setTimeout(onTimeout, PROXY_HANDSHAKE_TIMEOUT_MS);
        signal?.addEventListener('abort', onAbort, { once: true });
        socket.write(handshake.greeting);
    });
}

/**
 * The first token of a sign-in carried to a new connection, within the handshake deadline and the caller's signal.
 * @throws {UltraTonNetworkError} `ERR_ULTRATON_PROXY_AUTH` when `step()` throws or gives no valid token.
 */
async function firstToken(signIn: Session, signal: AbortSignal | undefined): Promise<string> {
    signal?.throwIfAborted();
    const deadline = AbortSignal.any([AbortSignal.timeout(PROXY_HANDSHAKE_TIMEOUT_MS), ...(signal ? [signal] : [])]);
    let onAbort!: () => void;
    const aborted = new Promise<never>((_, reject) => {
        onAbort = () => reject(signal?.aborted ? signal.reason : signInFailed('timed out'));
        deadline.addEventListener('abort', onAbort, { once: true });
    });
    let token: unknown;
    try {
        token = await Promise.race([Promise.resolve().then(() => signIn.step(undefined)), aborted]);
    } catch (cause: unknown) {
        if (signal?.aborted) throw signal.reason;
        throw cause instanceof Error && finalRefusals.has(cause) ? cause : signInFailed('hook failed', { cause });
    } finally {
        deadline.removeEventListener('abort', onAbort);
    }
    if (!isBase64Token(token)) throw signInFailed('invalid token');
    return token;
}

/**
 * A tunnel to the first of `hosts` the proxy connects to, tried in order (Happy Eyeballs through the proxy, one at a
 * time): every one of them was validated already, or with `resolve: 'proxy'` there is just the name. A refusal by the
 * proxy itself (credentials, its rules) is final, and so is an abort.
 */
export async function tunnelTo(proxy: ProxyConfig, hosts: readonly string[], port: number, signal?: AbortSignal): Promise<Duplex> {
    let last: unknown;
    for (const host of hosts) {
        try {
            try {
                return await openTunnel(proxy, host, port, signal);
            } catch (err: unknown) {
                const resume = err instanceof Error ? resumable.get(err) : undefined;
                if (resume === undefined) throw err;
                // The proxy ended the connection after its first 407 (many do): once, the sign-in goes on on a new one,
                // its first token on the first CONNECT. A resumed handshake never asks to be resumed again.
                const token = resume.token ?? await firstToken(resume.signIn, signal);
                return await openTunnel(proxy, host, port, signal, { signIn: resume.signIn, token });
            }
        } catch (err: unknown) {
            if (signal?.aborted || (err instanceof Error && finalRefusals.has(err)) || err instanceof TypeError) throw err;
            last = err;
        }
    }
    throw last;
}
