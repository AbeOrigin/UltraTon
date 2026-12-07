import * as http from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';
import tls from 'node:tls';
import type { Duplex } from 'node:stream';
import { SecureHttpError } from './errors.ts';
import { resolveSecureAgentOptions } from './helpers/request-options.ts';
import { isLoopbackHost } from './helpers/url-parser.ts';
import { KEEP_ALIVE } from './helpers/keep-alive.ts';
import { pinnedLookup, resolveAndPinAll, type ReservedIpPolicy } from './security/dns-pinner.ts';
import type { TlsMaterial } from './types/request-options.types.ts';
import { IDLE_SOCKET_TIMEOUT_MS, OWN_CONNECT_KEYS, TLS_MIN_VERSION, VERIFY_TLS } from './constants.ts';

/** The options of {@link createSecureAgents}. All optional; the defaults are the client's. */
export interface UltraTonSecureAgentOptions {
    /** As the client's `permitReservedIps`: `false` by default, `true`, or an allowlist of IPs, CIDRs and hostnames. */
    readonly permitReservedIps?: ReservedIpPolicy;
    /** As the client's `tls`: extra CAs (`ca`) and a client certificate (`cert`, `key`). Verification cannot be turned off. */
    readonly tls?: { readonly ca?: TlsMaterial; readonly cert?: TlsMaterial; readonly key?: TlsMaterial };
    /**
     * Plain `http:` is only allowed to loopback names and addresses by default, as in the client. `true` lifts that
     * scheme rule for the `http` agent, for internal services without TLS; the address policy still applies in full.
     */
    readonly allowPlainHttp?: boolean;
}

/** An `http.Agent` and an `https.Agent` that only ever connect to addresses UltraTon validated. */
export interface UltraTonSecureAgents {
    /** For `http:` URLs: loopback only, unless `allowPlainHttp` is set. */
    readonly http: http.Agent;
    /** For `https:` URLs, with TLS always verified. */
    readonly https: https.Agent;
    /** Destroys both agents: lets `using agents = createSecureAgents()` free their sockets when the block ends. */
    [Symbol.dispose](): void;
}

type Connect = (options: any) => Duplex;
type Callback = (err: Error | null, socket: Duplex) => void;
/** Node ignores the socket argument when there is an error. */
const noSocket = undefined as unknown as Duplex;

/**
 * Refuses a forward-proxy request: a CONNECT, or a request line with an absolute URL (`GET http://target/`). The agent
 * only sees, and validates, the proxy's address; the proxy would pick the real target, unchecked. axios does this by
 * default when HTTP_PROXY is set. The asterisk form (`OPTIONS *`) is a request to the host itself, so it passes.
 * Reported the way Node's own agent reports a socket it could not create.
 * @returns `true` when the request was refused.
 */
function refuseForwardProxy(req: http.ClientRequest): boolean {
    if (req.method !== 'CONNECT' && (req.path.startsWith('/') || req.path === '*')) return false;
    const err = new SecureHttpError(
        "UltraTon: A secure agent refuses forward-proxy requests (CONNECT or an absolute URL): the proxy, not the agent, would pick the target. Turn the library's proxy off (axios: proxy: false), or use UltraTonClient's 'proxy' option.",
        { code: 'ERR_ULTRATON_AGENT_PROXY' },
    );
    (req as unknown as { onSocket(socket: null, err: Error): void }).onSocket(null, err);
    return true;
}

/**
 * A host Node does not take for an IP but a URL parser reads as an IPv4: `127.1`, `0x7f.0.0.1`, `0177.0.0.1`,
 * `2130706433`, fullwidth digits. The client never sees one (its URL parser canonicalizes the host first), but a library
 * may hand one to the agent as is. getaddrinfo may resolve it to that IPv4 while TLS checks it as a DNS name: the
 * confusion behind CVE-2026-106069, -106072 and -105483 in unpatched Node releases.
 */
export function isLooseIpv4(host: string): boolean {
    if (isIP(host) !== 0) return false;
    try {
        return isIP(new URL(`http://${host}/`).hostname) === 4;
    } catch {
        return false;
    }
}

/** Node hands the agent the bare host (no brackets around an IPv6 literal); the loopback name check expects them. */
const hostOf = (options: any): string => String(options.host ?? 'localhost').replace(/^\[|\]$/g, '').toLowerCase();

const hasSocketPath = (options: any): boolean => options.socketPath !== undefined && options.socketPath !== null;

/** Node's agent fills in servername from the request's Host header when the library sets none: judged too. */
const isNonCanonical = (options: any, host: string): boolean =>
    isLooseIpv4(host) || isLooseIpv4(typeof options.servername === 'string' ? options.servername.toLowerCase() : '');

/** Why this connection must not be opened, before any address is resolved; `undefined` when nothing stops it. */
function refuseTarget(options: any, plainHttp: boolean): Error | undefined {
    if (hasSocketPath(options)) return new TypeError("UltraTon: A secure agent never connects to a socket path ('socketPath').");
    const host = hostOf(options);
    if (isNonCanonical(options, host)) {
        return new SecureHttpError('UltraTon: A secure agent refuses an IP address in a non-canonical form; write it as a dotted-decimal IPv4.', { code: 'ERR_ULTRATON_NON_CANONICAL_IP' });
    }
    if (plainHttp && !isLoopbackHost(isIP(host) === 6 ? `[${host}]` : host)) {
        return new SecureHttpError('UltraTon: Plain http is only allowed for loopback hosts; use https.', { code: 'ERR_ULTRATON_PLAIN_HTTP' });
    }
    return undefined;
}

/**
 * Resolves and validates the target, then opens the socket through `connect` (the agent's own net/tls connect) with a
 * lookup pinned to the validated addresses. Everything the calling library passed that could point the socket
 * elsewhere is overridden: its `lookup` is replaced, a `socket`/`fd`/`handle` to reuse is dropped, and a
 * `socketPath` is refused.
 */
function secureConnect(connect: Connect, options: any, callback: Callback, policy: ReservedIpPolicy, plainHttp: boolean): void {
    const refusal = refuseTarget(options, plainHttp);
    if (refusal) return callback(refusal, noSocket);
    resolveAndPinAll(hostOf(options), policy, plainHttp).then(addresses => {
        let socket: Duplex;
        try {
            const { socket: _socket, fd: _fd, handle: _handle, ...own } = options;
            // OWN_CONNECT_KEYS first: every key net/tls.connect reads is then the object's own, never one polluted
            // on Object.prototype (a `path` to a local pipe, a CA).
            socket = connect({ ...OWN_CONNECT_KEYS, ...own, lookup: pinnedLookup(addresses) });
        } catch (err: unknown) {
            return callback(err as Error, noSocket);
        }
        callback(null, socket);
    }, (err: Error) => callback(err, noSocket));
}

/**
 * An `http.Agent` and an `https.Agent` that apply UltraTon's SSRF policy to any client that takes an agent: axios
 * (`httpAgent`/`httpsAgent`), got (`agent: { http, https }`), node-fetch (`agent`) and Node's `http.request`.
 *
 * Every new socket resolves its host and validates **every** address against `permitReservedIps`, then connects only
 * to those (DNS rebinding blocked); IP literals are judged as themselves; plain `http:` reaches loopback only unless
 * `allowPlainHttp`; TLS is always verified, whatever the request options say, against the agents' own `tls.ca` (or
 * the system roots) with a TLS 1.2 floor: a request-level `ca`, `secureContext`, `pfx`, `secureProtocol`, `ciphers` or
 * `minVersion` is ignored. Redirects the library follows open their
 * own sockets through the agent, so each hop is checked too. Each pair has its own keep-alive pool.
 *
 * The agents protect the connection only. Body size, timeouts, header validation, `baseUrl` and decompression limits
 * stay with the library using them; `UltraTonClient` covers all of it. A library's own proxy is refused
 * (`ERR_ULTRATON_AGENT_PROXY`), since the proxy would pick the target: turn it off (axios: `proxy: false`). Connection
 * failures to an allowed address are Node's own errors and may name that address. Call `destroy()` on both agents
 * when done.
 *
 * On a Node.js release without the October 2026 keep-alive fix (before 22.23.4, 24.22.1, 26.12.1), the agents run
 * with keep-alive off, and setting `keepAlive`, `maxSockets` or `maxTotalSockets` on them throws
 * (`ERR_ULTRATON_AGENT_KEEP_ALIVE`): each would let a socket reach the next request while it still holds bytes the
 * server wrote early.
 * @throws {TypeError} On an unknown option or a value of the wrong type, as the client constructor does.
 */
export function createSecureAgents(options?: UltraTonSecureAgentOptions): UltraTonSecureAgents {
    const { permitReservedIps: policy, tls: tlsMaterial, allowPlainHttp } = resolveSecureAgentOptions(options);
    // Own key only: a `ca` read through the prototype could be one polluted on Object.prototype.
    const agentCa = Object.hasOwn(tlsMaterial, 'ca') ? tlsMaterial.ca : undefined;

    class SecureHttpAgent extends http.Agent {
        addRequest(req: http.ClientRequest, requestOptions: unknown): void {
            if (refuseForwardProxy(req)) return;
            (http.Agent.prototype as unknown as { addRequest(r: unknown, o: unknown): void }).addRequest.call(this, req, requestOptions);
        }

        override createConnection(connectOptions: any, callback?: Callback): undefined {
            const connect: Connect = opts => super.createConnection(opts) as Duplex;
            secureConnect(connect, connectOptions, callback!, policy, !allowPlainHttp);
            return undefined;
        }
    }

    class SecureHttpsAgent extends https.Agent {
        addRequest(req: http.ClientRequest, requestOptions: unknown): void {
            if (refuseForwardProxy(req)) return;
            (https.Agent.prototype as unknown as { addRequest(r: unknown, o: unknown): void }).addRequest.call(this, req, requestOptions);
        }

        override createConnection(connectOptions: any, callback?: Callback): undefined {
            // Certificate checks stay on: a library's rejectUnauthorized: false or no-op checkServerIdentity is ignored,
            // and so is NODE_TLS_REJECT_UNAUTHORIZED=0 (VERIFY_TLS). Trust and the protocol floor are the agent's
            // alone: the request's secureContext, pfx or secureProtocol (each would bring its own CAs or floor) are
            // dropped, `ca` is the agent's `tls.ca` (the system roots when unset), the ciphers are Node's defaults and
            // minVersion is TLS 1.2.
            // The TLS name is the host the socket goes to, as in the client: never a `servername` the library set, nor
            // one Node derived from its Host header, which would check the certificate against a name while the socket
            // goes to another address (the CVE-2026-106069 family). An IP literal gets no SNI and is checked as itself.
            const connect: Connect = opts => super.createConnection({
                ...opts,
                secureContext: undefined,
                pfx: undefined,
                secureProtocol: undefined,
                ca: agentCa,
                ciphers: tls.DEFAULT_CIPHERS,
                ...VERIFY_TLS,
                servername: isIP(String(opts.host)) === 0 ? opts.host : undefined,
            }) as Duplex;
            secureConnect(connect, connectOptions, callback!, policy, false);
            return undefined;
        }
    }

    const agents = {
        // keepAlive is off on a Node whose pooled-socket reuse is unsafe (CVE-2026-105481): see KEEP_ALIVE.
        http: new SecureHttpAgent({ keepAlive: KEEP_ALIVE, timeout: IDLE_SOCKET_TIMEOUT_MS }),
        https: new SecureHttpsAgent({ keepAlive: KEEP_ALIVE, timeout: IDLE_SOCKET_TIMEOUT_MS, minVersion: TLS_MIN_VERSION, ...tlsMaterial }),
        [Symbol.dispose](): void {
            agents.http.destroy();
            agents.https.destroy();
        },
    };
    if (!KEEP_ALIVE) {
        refuseSocketReuse(agents.http);
        refuseSocketReuse(agents.https);
    }
    return Object.freeze(agents);
}

/**
 * The agent settings that would let a socket be reused, with what each must stay at, on a Node without the keep-alive
 * fix (CVE-2026-105481). keepAlive pools the socket. A socket limit makes a request wait in the agent's queue, and when
 * a response ends Node hands its socket straight to that request, before it checks keepAlive; a finite maxSockets also
 * makes Node ask for keep-alive whatever the agent says. Either way the next request reads whatever the server wrote
 * after the response.
 */
const NO_REUSE = [
    ['keepAlive', false, "turn 'keepAlive' on"],
    ['maxSockets', Infinity, "take a 'maxSockets' limit"],
    ['maxTotalSockets', Infinity, "take a 'maxTotalSockets' limit"],
] as const;

/**
 * Pins keepAlive off and the socket limits at Infinity, so no socket is ever handed to a second request: each is closed
 * after its response. The agents are frozen in their container only, so this is done on each one; setting another
 * value throws rather than being ignored, and setting the pinned value is accepted.
 */
function refuseSocketReuse(agent: http.Agent): void {
    for (const [key, pinned, action] of NO_REUSE) {
        // configurable must be explicit: Node's constructor already defined the key, and an omitted attribute keeps its value.
        Object.defineProperty(agent, key, {
            configurable: false,
            enumerable: true,
            get: () => pinned,
            set: (value: unknown) => {
                if (value === pinned) return;
                throw new SecureHttpError(
                    `UltraTon: A secure agent cannot ${action} on this Node.js release, which lacks the keep-alive fix (CVE-2026-105481). Upgrade Node.js to 22.23.4, 24.22.1, 26.12.1 or later.`,
                    { code: 'ERR_ULTRATON_AGENT_KEEP_ALIVE' },
                );
            },
        });
    }
}
