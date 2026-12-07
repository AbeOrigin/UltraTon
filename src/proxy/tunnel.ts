import net, { isIP } from 'node:net';
import tls from 'node:tls';
import type { Duplex } from 'node:stream';
import { UltraTonNetworkError, toNetworkError } from '../errors.ts';
import type { TlsMaterial, UltraTonProxyNegotiate } from '../types/request-options.types.ts';
import { ipv6Groups } from '../security/dns-pinner.ts';
import { OWN_CONNECT_KEYS, VERIFY_TLS } from '../constants.ts';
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
    if (digits.length !== 3 || !isDigits(digits)) return undefined;
    return endsStatus(line) ? Number(digits) : undefined;
}

/** The line is just the status, or the status and a space (and a reason). */
const endsStatus = (line: string): boolean => line.length === 12 || line.charAt(12) === ' ';

/** The values of every `name` header (given in lowercase) of a header block, trimmed. */
function headerValues(headers: string, name: string): string[] {
    const values: string[] = [];
    for (const line of headers.split('\r\n')) {
        const colon = line.indexOf(':');
        if (colon <= 0 || line.slice(0, colon).toLowerCase() !== name) continue;
        values.push(line.slice(colon + 1).trim());
    }
    return values;
}

const TOKEN_PUNCTUATION = "!#$%&'*+-.^_`|~";
/** An HTTP token (RFC 9110 `tchar`s) of 1 to `max` characters. */
const isAlnum = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
const TCHARS: ReadonlySet<string> = new Set([...TOKEN_PUNCTUATION, ...'0123456789', ...'abcdefghijklmnopqrstuvwxyz', ...'ABCDEFGHIJKLMNOPQRSTUVWXYZ']);
const isDigits = (text: string): boolean => [...text].every(c => c >= '0' && c <= '9');
const isToken = (text: string, max: number) => text.length >= 1 && text.length <= max && [...text].every(c => TCHARS.has(c));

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
    for (const value of headerValues(headers, 'proxy-authenticate')) addSchemes(found, value);
    return [...found.values()];
}

/** Keeps the schemes of the challenges of one `proxy-authenticate` value. */
function addSchemes(found: Map<string, string>, value: string): void {
    for (const piece of splitChallenges(value)) addScheme(found, piece);
}

/** Where the split of a header value is: outside a quoted string, inside one, or just after a backslash in one. */
const PLAIN = 0;
const QUOTED = 1;
const ESCAPED = 2;

/** Where the split is after the character `c`. */
function nextQuoting(state: number, c: string): number {
    if (state === ESCAPED) return QUOTED;
    if (state === QUOTED) return c === '"' ? PLAIN : c === '\\' ? ESCAPED : QUOTED;
    return c === '"' ? QUOTED : PLAIN;
}

/** The pieces of a header value split on commas outside quoted strings. Without a quote, that is every comma. */
const splitChallenges = (value: string): string[] => value.includes('"') ? splitQuoted(value) : value.split(',');

/** The same with quoted strings in it; the backslash of a quoted pair is dropped. */
function splitQuoted(value: string): string[] {
    const pieces: string[] = [];
    let state = PLAIN;
    let piece = '';
    for (const c of `${value},`) {
        const dropped = state === QUOTED && c === '\\';
        const ends = state === PLAIN && c === ',';
        state = nextQuoting(state, c);
        if (dropped) continue;
        if (!ends) {
            piece += c;
            continue;
        }
        pieces.push(piece);
        piece = '';
    }
    return pieces;
}

/** Keeps the scheme a challenge names, unless it is a parameter of the one before it, not a token, or one too many. */
function addScheme(found: Map<string, string>, piece: string): void {
    const challenge = piece.trim();
    const word = firstWord(challenge);
    // `nonce = "x"`: a parameter written with spaces around its `=` (RFC 9110 allows them), not a scheme.
    if (!isToken(word, MAX_SCHEME_LENGTH) || challenge.slice(word.length).trimStart().startsWith('=')) return;
    const key = word.toLowerCase();
    if (!found.has(key) && found.size < MAX_SCHEMES) found.set(key, KNOWN_SCHEMES.get(key) ?? key);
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
    if (!hasTokenLength(value)) return false;
    const body = value.length - paddingOf(value);
    if (body < 1) return false;
    return isBase64Body(value, body);
}

const hasTokenLength = (value: unknown): value is string => typeof value === 'string' && value.length >= 1 && value.length <= MAX_TOKEN_LENGTH;

/** How many `=` end the token: 0, 1 or 2. */
const paddingOf = (value: string): number => value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;

const isBase64Char = (c: string): boolean => isAlnum(c) || c === '+' || c === '/';

function isBase64Body(value: string, body: number): boolean {
    for (let i = 0; i < body; i++) {
        if (!isBase64Char(value.charAt(i))) return false;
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
    if (closesConnection(headers, http10)) return undefined;
    const lengths = headerValues(headers, 'content-length');
    if (lengths.length !== 1) return undefined;
    const length = parseBodyLength(lengths[0]);
    return length !== undefined && length <= MAX_DISCARDED_BODY_BYTES ? length : undefined;
}

/** The answer says `close`, or is HTTP/1.0 without `keep-alive`. */
function closesConnection(headers: string, http10: boolean): boolean {
    const options = ['connection', 'proxy-connection'].flatMap(name => headerValues(headers, name))
        .flatMap(value => value.split(',')).map(option => option.trim().toLowerCase());
    return options.includes('close') || (http10 && !options.includes('keep-alive'));
}

/** A `content-length` of 1 to 6 digits as a number. */
function parseBodyLength(digits: string): number | undefined {
    if (digits.length < 1 || digits.length > 6 || !isDigits(digits)) return undefined;
    return Number(digits);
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
        let asked: Awaited<ReturnType<typeof askNegotiate>>;
        try {
            asked = await askNegotiate(proxy, offered);
        } catch (cause: unknown) {
            return signInFailed('hook failed', { cause });
        }
        const { chosen, scheme, step } = asked;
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

    /** The body of a 407 being dropped: how much is left, and once it is gone, what is sent next. */
    const dropBody = (received: Buffer): HandshakeStep => {
        const state = dropping!;
        const dropped = Math.min(state.left, received.length);
        state.left -= dropped;
        if (state.left > 0) return dropped > 0 ? { consumed: dropped, more: true } : undefined;
        // The proxy speaks again only after the next CONNECT: anything already here is not an answer to it.
        if (received.length > dropped) return malformedResponse();
        const { then } = state;
        dropping = undefined;
        return { consumed: dropped, write: then() };
    };

    /** The first 407: a sign-in is asked for among the schemes this client may answer, if any. */
    const firstChallenge = (head: Head, length: number | undefined): HandshakeStep => {
        const offered = authSchemes(head.headers).filter((s): s is SignInScheme => (SIGN_IN_SCHEMES as readonly string[]).includes(s));
        // Nothing this client may answer: the plain refusal, and the caller's function is never called.
        if (offered.length === 0) return proxyError(head.status, head.headers);
        // This connection ends here: whatever else it carries is dropped with it.
        if (length === undefined) return { consumed: head.total, write: begin(offered, false) };
        dropping = { left: length, then: () => begin(offered, true) };
        return { consumed: head.end + 4, more: true };
    };

    /** A 407 after the sign-in began: the proxy's token for the scheme asks for the next step. */
    const laterChallenge = (head: Head, length: number | undefined, session: Session): HandshakeStep => {
        const challenge = challengeFor(head.headers, session.scheme);
        if (challenge === undefined || steps >= MAX_SIGN_IN_STEPS) return signInFailed('refused', { schemes: authSchemes(head.headers) });
        if (length === undefined) return signInFailed('connection closed');
        dropping = { left: length, then: () => nextRequest(session, challenge) };
        return { consumed: head.end + 4, more: true };
    };

    const answer = (head: Head): HandshakeStep => {
        if (head.status >= 200 && head.status <= 299) return { consumed: head.end + 4, done: true };
        if (head.status !== 407 || proxy.negotiate === undefined) return proxyError(head.status, head.headers);
        const length = reusableBodyLength(head.headers, head.line.startsWith('HTTP/1.0'));
        return signIn === undefined ? firstChallenge(head, length) : laterChallenge(head, length, signIn);
    };

    return {
        greeting: request(resumed ? `${resumed.signIn.scheme} ${resumed.token}`
            : proxy.auth === undefined ? undefined : `Basic ${Buffer.from(proxy.auth).toString('base64')}`),
        read(received) {
            if (received.length > 0) unanswered = undefined;
            if (dropping) return dropBody(received);
            const head = parseHead(received);
            if (head === undefined || head instanceof Error) return head;
            return answer(head);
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

    const state: SocksState = { stage: 'method' };
    return {
        // Version 5, then the methods offered: "no authentication", plus username/password when there is `auth`.
        greeting: Buffer.from(proxy.auth === undefined ? [5, 1, 0] : [5, 2, 0, 2]),
        read: r => readSocks(state, r, proxy, request),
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
        // The run owns the socket and settles the promise.
        new HandshakeRun(dialProxy(proxy), handshake, signal, resolve, reject);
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
        throw firstTokenFailure(cause, signal);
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
        const attempt = await attemptHost(proxy, host, port, signal);
        if ('tunnel' in attempt) return attempt.tunnel;
        last = attempt.error;
    }
    throw last;
}

// ---- the steps of the handshakes ----

/** What a handshake's `read` answers. */
type HandshakeStep = ReturnType<Handshake['read']>;

/** The head of a proxy's answer: its status line and header block, and where the head ends in what was received. */
interface Head {
    /** Where the blank line that ends the head starts. */
    readonly end: number;
    /** How many bytes were received. */
    readonly total: number;
    readonly line: string;
    readonly status: number;
    readonly headers: string;
}

/** `undefined` until the head is complete; an Error when its status line does not follow the protocol. */
function parseHead(received: Buffer): undefined | Error | Head {
    const end = received.indexOf('\r\n\r\n');
    if (end === -1) return undefined;
    // "HTTP/1.1 200 Connection established": only the status code is read, never echoed.
    const lineEnd = received.indexOf('\r\n');
    const line = received.subarray(0, lineEnd).toString('latin1');
    const status = statusOf(line);
    if (status === undefined) return malformedResponse();
    const headers = received.subarray(lineEnd + 2, end).toString('latin1');
    return { end, total: received.length, line, status, headers };
}

/**
 * Calls the caller's `negotiate` with a copy of the schemes offered, and reads what it returned once: the `scheme` and
 * `step` of an object. Anything that is not an object has neither.
 */
async function askNegotiate(proxy: ProxyConfig, offered: readonly SignInScheme[]) {
    // A copy: the check against `offered` is one the caller's function cannot reach.
    const chosen: unknown = await proxy.negotiate!({ schemes: Object.freeze([...offered]) });
    if (typeof chosen !== 'object' || chosen === null) return { chosen, scheme: undefined as unknown, step: undefined as unknown };
    const { scheme, step } = chosen as { scheme?: unknown; step?: unknown };
    return { chosen, scheme, step };
}

type SocksStage = 'method' | 'auth' | 'reply';
interface SocksState { stage: SocksStage }

function readSocks(state: SocksState, r: Buffer, proxy: ProxyConfig, request: Buffer): HandshakeStep {
    if (state.stage === 'method') return readSocksMethod(state, r, proxy, request);
    if (state.stage === 'auth') return readSocksAuth(state, r, request);
    return readSocksReply(r);
}

function readSocksMethod(state: SocksState, r: Buffer, proxy: ProxyConfig, request: Buffer): HandshakeStep {
    if (r.length < 2) return undefined;
    if (r[0] !== 5) return malformedResponse();
    if (r[1] === 0) {
        state.stage = 'reply';
        return { consumed: 2, write: request };
    }
    if (r[1] === 2 && proxy.auth !== undefined) {
        state.stage = 'auth';
        return { consumed: 2, write: passwordRequest(proxy.auth) };
    }
    return socksRefusal('no acceptable authentication method', true);
}

/** RFC 1929: version 1, then the user and the password, each after its length byte. */
function passwordRequest(auth: string): Buffer {
    const colon = auth.indexOf(':');
    const user = Buffer.from(auth.slice(0, colon));
    const password = Buffer.from(auth.slice(colon + 1));
    return Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([password.length]), password]);
}

function readSocksAuth(state: SocksState, r: Buffer, request: Buffer): HandshakeStep {
    if (r.length < 2) return undefined;
    // RFC 1929 says version 1; some servers answer 5. Anything else here is final all the same: the
    // credentials must not be sent again to a proxy that answers them oddly, once per address.
    if (r[0] !== 1 && r[0] !== 5) return socksRefusal('malformed authentication answer', true);
    if (r[1] !== 0) return socksRefusal('authentication failed', true);
    state.stage = 'reply';
    return { consumed: 2, write: request };
}

/** VER REP RSV ATYP BND.ADDR BND.PORT: the bound address only tells how long the reply is. */
function readSocksReply(r: Buffer): HandshakeStep {
    if (r.length < 2) return undefined;
    if (r[0] !== 5) return malformedResponse();
    if (r[1] !== 0) return replyRefusal(r[1]);
    if (r.length < 5) return undefined;
    if (r[2] !== 0) return malformedResponse();
    return boundAddress(r);
}

const replyRefusal = (code: number) => socksRefusal(SOCKS_REPLIES.at(code) ?? `reply ${code}`, FINAL_SOCKS_REPLIES.has(code));

/** How long the bound address of a reply is, by its type; -1 for a type that is none of IPv4, a name or IPv6. */
const bindLength = (r: Buffer): number => r[3] === 1 ? 4 : r[3] === 4 ? 16 : r[3] === 3 ? 1 + r[4] : -1;

function boundAddress(r: Buffer): HandshakeStep {
    const addressLength = bindLength(r);
    if (addressLength === -1) return malformedResponse();
    const total = 4 + addressLength + 2;
    if (r.length < total) return undefined;
    return { consumed: total, done: true };
}

/** The socket to the proxy, over TLS for an `https:` one. */
function dialProxy(proxy: ProxyConfig): { socket: net.Socket; secure: boolean } {
    const proxyHost = proxy.url.hostname.replace(/^\[|\]$/g, '');
    const secure = proxy.url.protocol === 'https:';
    const proxyPort = Number(proxy.url.port) || (secure ? 443 : DEFAULT_PORTS[proxy.kind]);
    // Every key Node reads is the object's own (OWN_CONNECT_KEYS): a `path` or a CA polluted on Object.prototype would
    // otherwise send the connection, proxy credentials included, to a local pipe, or trust that CA for the proxy.
    // Verification is explicit (VERIFY_TLS): tls.connect's default follows NODE_TLS_REJECT_UNAUTHORIZED at runtime.
    const socket: net.Socket = secure
        ? tls.connect({
            ...OWN_CONNECT_KEYS,
            host: proxyHost,
            port: proxyPort,
            ...(isIP(proxyHost) === 0 ? { servername: proxyHost } : {}),
            // Own key only: the config holds `ca` only when one was given.
            ca: Object.hasOwn(proxy, 'ca') ? proxy.ca : undefined,
            ...VERIFY_TLS,
            ALPNProtocols: ['http/1.1'],
        })
        : net.connect({ ...OWN_CONNECT_KEYS, host: proxyHost, port: proxyPort });
    return { socket, secure };
}

/**
 * One handshake in progress on a socket to the proxy: feeds what arrives to the handshake, writes what it says, and ends
 * with the socket (resolved, paused) or with an error. It owns the socket until then.
 */
class HandshakeRun {
    readonly #socket: net.Socket;
    readonly #handshake: Handshake;
    readonly #signal: AbortSignal | undefined;
    readonly #resolve: (socket: Duplex) => void;
    readonly #reject: (err: unknown) => void;
    readonly #deadline: ReturnType<typeof setTimeout>;
    #received = Buffer.alloc(0);
    #finished = false;
    /** While the caller's sign-in function runs: nothing is read, and an early end waits for its answer. */
    #waiting = false;
    #endedWhileWaiting = false;
    // Failing to reach the proxy itself (refused, TLS to it) is the same for every address: final, not retried.
    #reached = false;

    constructor(link: { socket: net.Socket; secure: boolean }, handshake: Handshake, signal: AbortSignal | undefined, resolve: (socket: Duplex) => void, reject: (err: unknown) => void) {
        this.#socket = link.socket;
        this.#handshake = handshake;
        this.#signal = signal;
        this.#resolve = resolve;
        this.#reject = reject;
        link.socket.once(link.secure ? 'secureConnect' : 'connect', () => { this.#reached = true; });
        link.socket.on('error', this.#onError);
        link.socket.on('close', this.#onClose);
        link.socket.on('data', this.#onData);
        this.#deadline = setTimeout(this.#onTimeout, PROXY_HANDSHAKE_TIMEOUT_MS);
        signal?.addEventListener('abort', this.#onAbort, { once: true });
        link.socket.write(handshake.greeting);
    }

    #finish = (err: unknown) => {
        this.#finished = true;
        // A sign-in is never started twice: whatever ended this one (a 502, a malformed answer) is final too.
        if (err instanceof Error && this.#handshake.signingIn?.() && !resumable.has(err)) finalRefusals.add(err);
        this.#socket.off('data', this.#onData);
        this.#socket.off('error', this.#onError);
        this.#socket.off('close', this.#onClose);
        clearTimeout(this.#deadline);
        this.#signal?.removeEventListener('abort', this.#onAbort);
        if (err !== undefined) {
            this.#socket.destroy();
            this.#reject(err);
        }
    };

    #ended = () => this.#handshake.closed?.() ?? incompleteResponse();

    #onError = (err: Error) => {
        if (this.#waiting) {
            this.#endedWhileWaiting = true;
            return;
        }
        const mapped = this.#handshake.closed?.() ?? toNetworkError(err);
        if (!this.#reached && mapped instanceof Error) finalRefusals.add(mapped);
        this.#finish(mapped);
    };

    #onClose = () => {
        if (this.#waiting) {
            this.#endedWhileWaiting = true;
            return;
        }
        this.#finish(this.#ended());
    };

    #onAbort = () => this.#finish(this.#signal!.reason);

    #onTimeout = () => {
        if (this.#handshake.signingIn?.()) return this.#finish(signInFailed('timed out'));
        const err = new UltraTonNetworkError('UltraTon: Connection failed (ETIMEDOUT).', { code: 'ETIMEDOUT' });
        // The proxy itself never answered the connect (blackholed): no other address will do better.
        if (!this.#reached) finalRefusals.add(err);
        this.#finish(err);
    };

    #onData = (chunk: Buffer) => {
        this.#received = Buffer.concat([this.#received, chunk]);
        while (this.#advance()) { /* one step of the handshake per turn, while it has more to say */ }
    };

    /** One step of the handshake. `true` when there may be another one in what was received. */
    #advance(): boolean {
        const step = this.#handshake.read(this.#received);
        if (step === undefined || step instanceof Error) return this.#halt(step);
        this.#received = this.#received.subarray(step.consumed);
        if (step.more) return true;
        if (step.write instanceof Promise) return this.#waitFor(step.write);
        if (step.write) return this.#write(step.write);
        return this.#complete();
    }

    /** The handshake failed, or needs more bytes (and may not be sent more than the proxy's answer can be). */
    #halt(step: undefined | Error): false {
        if (step instanceof Error) this.#finish(step);
        else if (this.#received.length > MAX_PROXY_RESPONSE_BYTES) this.#finish(malformedResponse());
        return false;
    }

    #write(bytes: Buffer): true {
        this.#socket.write(bytes);
        return true;
    }

    /** The next CONNECT is being made by the caller's function: nothing is read until it is. */
    #waitFor(write: Promise<Buffer | Error>): false {
        this.#waiting = true;
        this.#socket.pause();
        write.then(next => this.#resume(next), this.#finish);
        return false;
    }

    #resume(next: Buffer | Error): void {
        this.#waiting = false;
        if (this.#finished) return;
        if (next instanceof Error) return this.#finish(next);
        if (this.#endedWhileWaiting) return this.#finish(this.#ended());
        // The proxy speaks again only after the next CONNECT: bytes that came meanwhile answer nothing.
        if (this.#socket.readableLength > 0) return this.#finish(malformedResponse());
        this.#socket.write(next);
        this.#socket.resume();
    }

    /** The tunnel is up, unless the proxy sent anything past its handshake. */
    #complete(): false {
        if (this.#received.length > 0) {
            this.#finish(malformedResponse());
            return false;
        }
        this.#finish(undefined);
        // Nothing reads it until TLS takes over: no byte may be emitted to nobody in between.
        this.#socket.pause();
        this.#resolve(this.#socket);
        return false;
    }
}

/** One host of `tunnelTo`: the tunnel, or the error that decides whether the next host is tried. */
async function attemptHost(proxy: ProxyConfig, host: string, port: number, signal: AbortSignal | undefined): Promise<{ tunnel: Duplex } | { error: unknown }> {
    try {
        return { tunnel: await tunnelToHost(proxy, host, port, signal) };
    } catch (err: unknown) {
        if (isFinalFailure(err, signal)) throw err;
        return { error: err };
    }
}

/** An abort, a refusal by the proxy itself, or a bad argument: no other address changes it. */
const isFinalFailure = (err: unknown, signal: AbortSignal | undefined): boolean =>
    Boolean(signal?.aborted) || (err instanceof Error && finalRefusals.has(err)) || err instanceof TypeError;

async function tunnelToHost(proxy: ProxyConfig, host: string, port: number, signal: AbortSignal | undefined): Promise<Duplex> {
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
}

/** What a failed `step()` of the first token rejects with: the abort's reason, a final refusal, or a failed hook. */
function firstTokenFailure(cause: unknown, signal: AbortSignal | undefined): unknown {
    if (signal?.aborted) return signal.reason;
    return cause instanceof Error && finalRefusals.has(cause) ? cause : signInFailed('hook failed', { cause });
}
