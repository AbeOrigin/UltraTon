import { IncomingMessage, ClientRequest } from "node:http";
import { absoluteTimeout, bodyTooLarge, clientClosed, idleTimeout, remainingBudget, toNetworkError, UltraTonNetworkError } from "../errors.ts";
import { buildSafeRequestOptions } from "../helpers/request-options.ts";
import { parseSafeUrl } from "../helpers/url-parser.ts";
import type { ResolvedRequestOptions, SecureUltraTonRequestOptions, TlsOptions } from "../types/request-options.types.ts";
import type { UltraTonRedirect, UltraTonResponse, UltraTonStreamResponse } from "../types/request-response.ts";
import { assertAllowedIp, assertProxyResolvedName, policyKey, resolveAndPinAll } from "../security/dns-pinner.ts";
import type { ReservedIpPolicy } from "../security/dns-pinner.ts";
import * as http from 'node:http';
import * as https from 'node:https';
import type { LookupOptions, LookupAddress } from 'node:dns';
import { promisify } from 'node:util';
import { urlToHttpOptions } from 'node:url';
import { HTTP_CODES_REDIRECTS, IDLE_SOCKET_TIMEOUT_MS, MAX_FREE_SOCKETS, OWN_CONNECT_KEYS, OWN_TLS_KEYS, VERIFY_TLS } from '../constants.ts';
import { followRedirect } from '../helpers/redirect-headers.ts';
import { createResponse, createStreamResponse, declaredBodyLength, incompleteResponse, NO_REDIRECTS, responseHeaders } from '../helpers/response.ts';
import { BodyReader, createBodyStream } from '../helpers/body-reader.ts';
import { KEEP_ALIVE } from '../helpers/keep-alive.ts';
import { frameBody, isSinkClosed, limitRequestBody, StreamedBody } from '../helpers/request-body.ts';
import { assertTunnelable, kTunnelSignal, tunnelTo, type ProxyConfig } from '../proxy/tunnel.ts';
import { isIP, type Socket } from 'node:net';
import tls from 'node:tls';
import { finished, type Duplex } from 'node:stream';
import type { HopTimings, TimingsCollector } from '../helpers/diagnostics.ts';

// Node only runs the custom `lookup` (the SSRF check) when it opens a NEW socket, and its default agent pools sockets by
// host:port alone, so a socket opened under one reserved-IP policy would be reused by a request under another and skip the check.
// Hence one keep-alive agent pair per policy: sockets are never shared across policies. The map belongs to one engine (one
// client), so two clients never share a socket either, whatever their policies or TLS settings.
// Idle pooled sockets are reaped after IDLE_SOCKET_TIMEOUT_MS, as with Node's global agent: without it a hostile server
// reached through N hostnames could pin N file descriptors for as long as it keeps them open.
// ponytail: one agent pair per distinct policy, never evicted, so the map grows with distinct allowlists; the ceiling is the
// number of policies an app uses. Same upgrade path as the compiled-allowlist cache: bound it if lists ever come from request-time input.

/**
 * An HTTPS agent whose sockets are TLS over a CONNECT tunnel through the proxy. The tunnel goes to an address the
 * request's own `lookup` resolved and validated (all of them, tried in order), or with `resolve: 'proxy'` to the name;
 * TLS then runs to the target with its SNI and certificate check on the hostname, exactly as on a direct socket. Keep-alive
 * pools the tunnelled sockets like any others, per policy (one agent per policy, see Http1Engine).
 */
class TunnelAgent extends https.Agent {
    readonly #proxy: ProxyConfig;
    readonly #signal: AbortSignal;

    constructor(options: https.AgentOptions, proxy: ProxyConfig, signal: AbortSignal) {
        super(options);
        this.#proxy = proxy;
        this.#signal = signal;
    }

    override createConnection(options: any, callback: (err: Error | null, socket?: Duplex) => void): undefined {
        const host = String(options.host);
        const port = Number(options.port) || 443;
        // An IP literal was judged by request() already, and has nothing to resolve.
        // Every validated address of the host, through the request's own pinning `lookup` (see _executeSingleNetworkHop).
        const hosts: Promise<string[]> = this.#proxy.resolve === 'proxy' || isIP(host) !== 0
            ? Promise.resolve([host])
            : promisify(options.lookup)(host, { all: true }).then((all: LookupAddress[]) => all.map(a => a.address));
        // close() or this request giving up (abort, timeout) tears down a tunnel still being set up.
        const hop: unknown = options[kTunnelSignal];
        const signal = hop instanceof AbortSignal ? AbortSignal.any([this.#signal, hop]) : this.#signal;
        hosts
            .then(list => tunnelTo(this.#proxy, list, port, signal))
            .then(raw => {
                // Only TLS material and the target: nothing from the request options can point the socket elsewhere.
                // `host` is what the certificate is checked against when there is no SNI (an IP literal): without it
                // Node would fall back to the name of the socket it wraps, the proxy's, and accept the proxy's own cert.
                // ponytail: no TLS session resumption through the proxy (https.Agent's session cache lives in the
                // createConnection this replaces); a full handshake per new tunnel, add the cache if that ever costs.
                // Every other key Node reads is held as the object's own (OWN_CONNECT_KEYS): none comes from
                // Object.prototype, and verification does not follow NODE_TLS_REJECT_UNAUTHORIZED (VERIFY_TLS).
                const { ca, cert, key, servername } = options;
                callback(null, tls.connect({ ...OWN_CONNECT_KEYS, socket: raw, host, ca, cert, key, servername, ...VERIFY_TLS, ALPNProtocols: ['http/1.1'] }));
            }, (err: Error) => callback(err));
        return undefined;
    }
}

/** What one hop of the exchange came to. */
type HopOutcome = { statusCode: number, headers: http.IncomingHttpHeaders, data: Buffer, bodySize?: number, isRedirect: boolean, body?: ReadableStream<Uint8Array>, socket?: Duplex, head?: Buffer };

/** One hop in progress: what its handlers share. `timer` is the absolute timeout, `bodyError` the streamed body's own failure. */
interface HopState {
    readonly reqOpts: SecureUltraTonRequestOptions;
    readonly body: Buffer | StreamedBody | undefined;
    readonly followRedirects: boolean;
    readonly stream: { maxBodySize: number } | undefined;
    readonly phases: HopTimings | undefined;
    readonly upgrade: boolean | undefined;
    readonly hop: AbortController | undefined;
    readonly resolve: (outcome: HopOutcome) => void;
    readonly reject: (err: unknown) => void;
    onSocketTimeout: () => void;
    timer: NodeJS.Timeout | undefined;
    bodyError: unknown;
    /** UltraTon's own idle timer from the first 1xx head (see #onInformation); `undefined` until one arrives. */
    infoTimer?: NodeJS.Timeout;
}

/** The hostname of a URL without the brackets of an IPv6 literal, so that it parses as an IP. Names pass through. */
const bareHostname = (urlObj: URL): string => urlObj.hostname.replace(/^\[|\]$/g, '');

/**
 * A target tunnelled through `proxy`: one the proxy protocol can carry and, when the proxy resolves names, not a
 * loopback name (`localhost`, `*.localhost`) the policy refuses: the proxy would reach its own loopback with it.
 */
function assertProxyTarget(proxy: ProxyConfig, host: string, policy: ReservedIpPolicy): void {
    assertTunnelable(proxy, host);
    if (proxy.resolve === 'proxy') assertProxyResolvedName(host, policy);
}

/** A streamed body cannot be sent again: a 307/308 is returned to the caller instead of being followed. */
const canFollow = (state: HopState, status: number): boolean =>
    state.followRedirects && !(state.body instanceof StreamedBody && (status === 307 || status === 308));

/** A redirect that will be followed: its body is skipped (never buffered, so never held to maxBodySize); one that will not be is an ordinary response, as on HTTP/2. */
function isFollowed(state: HopState, res: IncomingMessage): boolean {
    const status = res.statusCode;
    const isRedirect = status !== undefined && HTTP_CODES_REDIRECTS.has(status);
    return isRedirect && Boolean(res.headers.location) && canFollow(state, status as number);
}

/**
 * The response is complete while the upload is still open (the server answered early): the socket cannot be reused, and
 * a stalled or endless source must not hold it, so the request is ended here.
 */
const stopUpload = (req: ClientRequest, body: Buffer | StreamedBody | undefined): void => {
    // Any body: a server that answers early and never reads a buffered upload must not pin the socket either.
    if (body !== undefined && !req.writableFinished) req.destroy();
};

const tunnelSignalOf = (hop: AbortController | undefined, signal: AbortSignal | undefined): AbortSignal | undefined =>
    hop && signal ? AbortSignal.any([hop.signal, signal]) : hop?.signal;

/**
 * A 101 to a request that asked for no upgrade: a protocol violation (RFC 9110 section 15.2.2) Node does not report
 * (with no 'upgrade' listener it destroys the socket and emits neither 'response' nor 'error'). Not retried.
 */
const unexpectedUpgrade = () =>
    new UltraTonNetworkError('UltraTon: Connection failed (HPE_INVALID_STATUS).', { code: 'HPE_INVALID_STATUS' });

/**
 * `hop`, bounded by `signal` whatever Node's request state: `abort` runs when the caller aborts while the hop is
 * pending. The listener is removed once the hop settles, so a long-lived signal does not collect one per request.
 */
function boundBySignal(hop: Promise<HopOutcome>, signal: AbortSignal | undefined, abort: () => void): Promise<HopOutcome> {
    if (!signal) return hop;
    signal.addEventListener('abort', abort, { once: true });
    const off = () => signal.removeEventListener('abort', abort);
    hop.then(off, off);
    return hop;
}

/** What the diagnostics events need of the socket of a hop: when it connected, was secured, and the request sent. */
function watchPhases(req: ClientRequest, phases: HopTimings): void {
    req.once('socket', socket => phaseSocket(req, phases, socket));
    // The request and its body were flushed to the socket, which is up by then.
    req.once('finish', () => phases.mark('sent'));
}

function phaseSocket(req: ClientRequest, phases: HopTimings, socket: Socket): void {
    // A pooled socket had no lookup nor connect of its own.
    if (req.reusedSocket) return phases.reused();
    // The lookup is marked by `lookup`: it can answer before this event.
    if (socket.connecting) {
        socket.once('connect', () => phases.mark('connect'));
    } else {
        // A tunnel through the proxy, handed over once up: its lookup ran inside TunnelAgent.
        phases.mark('connect');
    }
    if (socket instanceof tls.TLSSocket) socket.once('secureConnect', () => phases.mark('secure'));
}

/**
 * Events, not `for await`: the async iterator costs a promise and a microtask turn per chunk. finished() rejects as the
 * iterator did: a socket error, or a close before 'end' (ERR_STREAM_PREMATURE_CLOSE). A write that throws (maxBodySize,
 * a decoding error) destroys `res` with it, as leaving the loop did.
 */
function readInto(res: IncomingMessage, reader: BodyReader): Promise<void> {
    return new Promise<void>((resolve, reject) => {
        res.on('data', (chunk: Buffer) => {
            try {
                reader.write(chunk);
            } catch (err: unknown) {
                res.destroy(err as Error);
            }
        });
        finished(res, err => (err ? reject(err) : resolve()));
    });
}

/** A hop that is a redirect to follow. */
const isFollowedRedirect = (hop: HopOutcome, reqOpts: SecureUltraTonRequestOptions): boolean =>
    hop.isRedirect && Boolean(hop.headers.location) && reqOpts.maxRedirects > 0;

/** The hop as the response reports it among its redirects. */
const redirectRecord = (urlObj: URL, hop: HopOutcome, reqOpts: SecureUltraTonRequestOptions) => Object.freeze(reqOpts.redirectHopHeaders
    ? { url: urlObj.href, statusCode: hop.statusCode, headers: responseHeaders(hop.headers) }
    : { url: urlObj.href, statusCode: hop.statusCode });

function finalResponse<T>(hop: HopOutcome, url: string, redirects: UltraTonRedirect[]): UltraTonResponse<T> | UltraTonStreamResponse {
    const followed = redirects.length > 0 ? Object.freeze(redirects) : NO_REDIRECTS;
    if (hop.body) return createStreamResponse(hop.statusCode, hop.headers, hop.body, url, followed);
    return createResponse<T>(hop.statusCode, hop.headers, hop.data, url, followed, hop.bodySize);
}

/** The HTTP/1.1 engine behind `UltraTonClient`. Not public: the client validates and merges the options it receives. */
export class Http1Engine {
    readonly #agentsByPolicy = new Map<string, { http: http.Agent; https: https.Agent }>();
    readonly #tls: TlsOptions;
    // Internal testing interceptor (kTransport)
    readonly #transport?: typeof https.request | typeof http.request;
    readonly #proxy?: ProxyConfig;
    /** The client's `allowPlainHttp`: plain http to any host, not only loopback. */
    readonly #allowPlainHttp: boolean;
    /** Aborted by close(): a tunnel still being set up through the proxy is torn down with it. */
    readonly #closing = new AbortController();
    #closed = false;

    /**
     * @param tls - The client's validated `ca`/`cert`/`key`, applied to its HTTPS agents.
     * @param transport - Replacement for `http.request`/`https.request`, used strictly for internal testing.
     * @param proxy - The client's validated `proxy`: every `https:` request is tunnelled through it.
     * @param allowPlainHttp - The client's `allowPlainHttp` (never with a proxy, which plain http would bypass).
     */
    constructor(tls: TlsOptions = {}, transport?: typeof https.request | typeof http.request, proxy?: ProxyConfig, allowPlainHttp = false) {
        this.#tls = tls;
        this.#transport = transport;
        this.#proxy = proxy;
        this.#allowPlainHttp = allowPlainHttp;
    }

    /** Destroys every pooled socket (in-flight requests on them fail) and refuses any later request. */
    public close(): void {
        this.#closed = true;
        this.#closing.abort(clientClosed());
        for (const agents of this.#agentsByPolicy.values()) {
            agents.http.destroy();
            agents.https.destroy();
        }
        this.#agentsByPolicy.clear();
    }

    #agentFor(policy: ReservedIpPolicy, protocol: string): http.Agent {
        const key = policyKey(policy);
        let agents = this.#agentsByPolicy.get(key);
        if (!agents) {
            // Node merges an agent's own options over every request's, own keys only: the trust keys and the socket
            // path are set here (undefined where unused) so that none is read from Object.prototype, and verification
            // is explicit so that NODE_TLS_REJECT_UNAUTHORIZED=0 set at runtime does not turn it off.
            const tlsOptions = { keepAlive: KEEP_ALIVE, timeout: IDLE_SOCKET_TIMEOUT_MS, maxFreeSockets: MAX_FREE_SOCKETS, ...OWN_TLS_KEYS, ...this.#tls, ...VERIFY_TLS };
            agents = {
                // keepAlive is off on a Node whose pooled-socket reuse is unsafe (CVE-2026-105481): see KEEP_ALIVE.
                http: new http.Agent({ keepAlive: KEEP_ALIVE, timeout: IDLE_SOCKET_TIMEOUT_MS, maxFreeSockets: MAX_FREE_SOCKETS }),
                https: this.#proxy
                    ? new TunnelAgent(tlsOptions, this.#proxy, this.#closing.signal)
                    : new https.Agent(tlsOptions),
            };
            this.#agentsByPolicy.set(key, agents);
        }
        return protocol === 'http:' ? agents.http : agents.https;
    }

    private async _consumeResponseBuffer(
        res: IncomingMessage,
        req: ClientRequest,
        reqOpts: SecureUltraTonRequestOptions,
        executionTimer: NodeJS.Timeout | undefined
    ): Promise<{ data: Buffer, wireBytes: number, size: number }> {
        // A decoding failure or a decoded overflow surfaces asynchronously: destroying the request ends the loop below.
        const reader = new BodyReader({
            maxBodySize: reqOpts.maxBodySize,
            contentEncoding: res.headers['content-encoding'],
            decompress: reqOpts.decompress,
            tooLarge: () => bodyTooLarge(reqOpts.maxBodySize),
            onError: () => req.destroy(),
            discard: reqOpts.discardBody,
        });

        try {
            // A decoding failure or a decoded overflow surfaces asynchronously: destroying the request ends the loop below.
            await readInto(res, reader);
        } catch (err: unknown) {
            throw this.#failedBody(err, reader, req, reqOpts, executionTimer);
        }

        // The absolute timeout still runs while the queued compressed bytes finish decoding.
        try {
            const data = await reader.end();
            // close() or an abort during that last stretch wins over the decoded body, as it would mid-body.
            if (reqOpts.signal?.aborted) throw reqOpts.signal.reason;
            if (this.#closed) throw clientClosed();
            return { data, wireBytes: reader.wireBytes, size: reader.size };
        } finally {
            clearTimeout(executionTimer);
        }
    }

    /** What a body that failed to arrive is reported as. */
    #failedBody(err: unknown, reader: BodyReader, req: ClientRequest, reqOpts: SecureUltraTonRequestOptions, executionTimer: NodeJS.Timeout | undefined): unknown {
        clearTimeout(executionTimer);
        if (reader.error) {
            req.destroy();
            return reader.error;
        }
        reader.destroy();
        // A caller abort is not a network fault: it surfaces as the signal's own reason, like before the body started.
        if (reqOpts.signal?.aborted) return reqOpts.signal.reason;
        // close() destroyed the socket mid-body: say so instead of reporting a reset connection.
        if (this.#closed) return clientClosed();
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        // A socket error with a code (ECONNRESET, ERR_STREAM_PREMATURE_CLOSE, ...) maps like any other network error;
        // a stream that just ends early has none, which is a reset connection as far as the caller is concerned.
        return typeof code === 'string' ? toNetworkError(err) : incompleteResponse(err);
    }

    private _executeSingleNetworkHop(
        urlObj: URL,
        reqOpts: SecureUltraTonRequestOptions,
        body: Buffer | StreamedBody | undefined,
        currentTimeoutMs: number,
        followRedirects: boolean,
        stream?: { maxBodySize: number },
        phases?: HopTimings,
        upgrade?: boolean
    ): Promise<HopOutcome> {
        let abort = (): void => undefined;
        const outcome = new Promise<HopOutcome>((resolve, reject) => {
            // The body dictates the framing (see frameBody); chunked is set here so Node frames it that way for every method.
            const headers = { ...reqOpts.headers };
            frameBody(headers, body, true);
            const state: HopState = {
                reqOpts, body, followRedirects, stream, phases, upgrade,
                // Ends a proxy tunnel still being set up for this hop when the hop gives up: abort, timeout (see TunnelAgent).
                // Only a proxy tunnel uses it: without a proxy no controller is made per hop.
                hop: this.#proxy ? new AbortController() : undefined,
                resolve, reject,
                onSocketTimeout: () => undefined,
                timer: undefined,
                bodyError: undefined,
            };

            // Before the request: creating it is what opens a new socket and starts its lookup.
            phases?.mark('start');
            const req = this.#open(urlObj, this.#nodeOptions(urlObj, state, headers));
            this.#armTimer(req, state, currentTimeoutMs);
            // Only while someone listens to the diagnostics events (see observeRequest): otherwise no listener is added.
            if (phases) watchPhases(req, phases);
            // Without a listener of its own, a 101 to an ordinary request would leave it pending forever (see unexpectedUpgrade).
            req.on('upgrade', upgrade
                ? (res: IncomingMessage, socket: Duplex, head: Buffer) => this.#onUpgrade(req, state, res, socket, head)
                : (_res: IncomingMessage, socket: Duplex) => this.#unaskedUpgrade(req, state, socket));
            abort = () => this.#onAbort(req, state);
            req.on('response', (res: IncomingMessage) => this.#onResponse(req, state, res));
            state.onSocketTimeout = () => this.#onSocketTimeout(req, state);
            req.on('timeout', state.onSocketTimeout);
            if (reqOpts.socketTimeoutMs > 0) req.on('information', () => this.#onInformation(req, state));
            req.on('error', (err: Error) => this.#onError(req, state, err));
            this.#sendBody(req, state);
        });
        return boundBySignal(outcome, reqOpts.signal, () => abort());
    }

    /**
     * Opens the request. Node gets one options object, the URL's parts as its own keys (what Node itself makes of a URL
     * argument): handed a URL, Node tells it from an options object by reading `url.path`, which a URL lacks, so a
     * `path` polluted on Object.prototype would make it misread both arguments.
     */
    #open(urlObj: URL, options: https.RequestOptions): ClientRequest {
        if (this.#transport) return this.#transport(urlObj, options);
        const request = urlObj.protocol === 'http:' ? http.request : https.request;
        return request(Object.assign(urlToHttpOptions(urlObj), options));
    }

    /** Only what Node reads: the rest of reqOpts (limits, policy, redirects) is UltraTon's, and Node copies every key of this object into the request's options. */
    #nodeOptions(urlObj: URL, state: HopState, headers: SecureUltraTonRequestOptions['headers']) {
        const { reqOpts, hop, phases } = state;
        // The TLS name comes from the URL, which WHATWG canonicalized, never from a caller's Host header: Node's agent
        // would otherwise take it from there, and a non-canonical IP (`127.1`) checked as a DNS name is the confusion
        // behind CVE-2026-106069/-106072. An IP literal gets '': no SNI, and the certificate is checked against the IP.
        const bare = bareHostname(urlObj);
        return {
            method: reqOpts.method,
            auth: reqOpts.auth,
            signal: reqOpts.signal,
            ...(hop ? { [kTunnelSignal]: tunnelSignalOf(hop, reqOpts.signal) } : {}),
            servername: isIP(bare) === 0 ? bare : '',
            // The strict parser whatever the process flags: a NODE_OPTIONS=--insecure-http-parser would otherwise accept
            // smuggling shapes (Transfer-Encoding with Content-Length, bare LF, obs-fold) on every response.
            insecureHTTPParser: false,
            headers,
            timeout: reqOpts.socketTimeoutMs,
            agent: this.#agentFor(reqOpts.permitReservedIps, urlObj.protocol),
            lookup: this.#pinnedLookup(urlObj, reqOpts, phases),
        };
    }

    #pinnedLookup(urlObj: URL, reqOpts: SecureUltraTonRequestOptions, phases: HopTimings | undefined) {
        return (lookupHostname: string, lookupOptions: LookupOptions, callback: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void) => {
            // Over plain http every address must also be loopback: a `*.localhost` name can resolve anywhere.
            // `allowPlainHttp` lifts that rule; the policy still judges every address.
            resolveAndPinAll(lookupHostname, reqOpts.permitReservedIps, urlObj.protocol === 'http:' && !this.#allowPlainHttp)
                .then(addresses => {
                    // Only a new socket (or a tunnel, see TunnelAgent) looks up, and never an IP literal.
                    phases?.mark('lookup');
                    // close() ran while DNS was pending: a socket opened now would outlive it, unpooled and unreachable.
                    if (this.#closed) throw clientClosed();
                    // With autoSelectFamily (Node's default) the socket asks for every address and races them
                    // (Happy Eyeballs). Each one was validated, so whichever connects is allowed.
                    if (lookupOptions.all) callback(null, addresses);
                    else callback(null, addresses[0].address, addresses[0].family);
                })
                .catch(err => {
                    // Passing the error back into the Node HTTP machinery so it emits an 'error' event on req
                    callback(err as NodeJS.ErrnoException, '', 4);
                });
        };
    }

    #armTimer(req: ClientRequest, state: HopState, currentTimeoutMs: number): void {
        if (currentTimeoutMs <= 0) return;
        state.timer = setTimeout(() => {
            state.hop?.abort();
            req.destroy();
            state.reject(absoluteTimeout(state.reqOpts.timeoutMs));
        }, currentTimeoutMs);
    }

    /** Node hands the socket over and takes it out of the agent's pool: it never serves HTTP again. The request's timeout and the agent's idle timeout stay armed on it until the WebSocket disarms them. */
    #onUpgrade(req: ClientRequest, state: HopState, res: IncomingMessage, socket: Duplex, head: Buffer): void {
        clearTimeout(state.timer);
        req.off('timeout', state.onSocketTimeout);
        state.resolve({ statusCode: res.statusCode as number, headers: res.headers, data: Buffer.alloc(0), isRedirect: false, socket, head });
    }

    /** A 101 the request did not ask for: the socket Node handed over is destroyed, the hop fails. */
    #unaskedUpgrade(req: ClientRequest, state: HopState, socket: Duplex): void {
        socket.destroy();
        req.destroy();
        clearTimeout(state.timer);
        state.hop?.abort();
        state.reject(unexpectedUpgrade());
    }

    /** The caller aborted: the hop settles with the signal's reason even when Node has stopped reporting on the request. */
    #onAbort(req: ClientRequest, state: HopState): void {
        state.hop?.abort();
        req.destroy();
        clearTimeout(state.timer);
        state.reject(state.reqOpts.signal?.reason);
    }

    #onResponse(req: ClientRequest, state: HopState, res: IncomingMessage): void {
        state.phases?.mark('response');
        if (state.upgrade) return this.#declinedUpgrade(req, state, res);
        if ((res.statusCode as number) < 200) return this.#informationalFinal(req, state, res);
        if (isFollowed(state, res)) return this.#redirected(req, state, res);
        if (state.stream) return this.#streamed(req, state, res, state.stream);
        this.#buffered(req, state, res);
    }

    /**
     * A 1xx that Node handed over as the final response: a 101 without the upgrade headers (Node reports other 1xx
     * as 'information'). Never a response (RFC 9110 section 15.2): the hop fails as for an unasked upgrade, and the
     * socket is destroyed, so whatever the server wrote after it never reaches another request.
     */
    #informationalFinal(req: ClientRequest, state: HopState, res: IncomingMessage): void {
        res.destroy();
        req.destroy();
        clearTimeout(state.timer);
        state.hop?.abort();
        state.reject(unexpectedUpgrade());
    }

    /** An upgrade the server declined (any status, a 101 without the upgrade headers included): the status and headers only, the body unread, the socket destroyed rather than pooled. */
    #declinedUpgrade(req: ClientRequest, state: HopState, res: IncomingMessage): void {
        clearTimeout(state.timer);
        res.destroy();
        req.destroy();
        state.resolve({ statusCode: res.statusCode as number, headers: res.headers, data: Buffer.alloc(0), isRedirect: false });
    }

    #redirected(req: ClientRequest, state: HopState, res: IncomingMessage): void {
        res.destroy(); // Dump incoming V8 buffers natively before recurse
        req.destroy(); // Kill socket cleanly
        clearTimeout(state.timer);
        state.resolve({
            statusCode: res.statusCode as number,
            headers: res.headers,
            data: Buffer.alloc(0),
            isRedirect: true
        });
    }

    /**
     * A stream hands the body over with the headers. timeoutMs covered the wait for them; from here the socket's own idle
     * timer must stop (a paused socket is idle whenever the consumer is slow) and the body stream's timer, which only
     * runs while the consumer waits for data, takes over.
     */
    #streamed(req: ClientRequest, state: HopState, res: IncomingMessage, stream: { maxBodySize: number }): void {
        const { reqOpts } = state;
        clearTimeout(state.timer);
        req.setTimeout(0);
        req.off('timeout', state.onSocketTimeout);
        state.resolve({
            statusCode: res.statusCode as number,
            headers: res.headers,
            data: Buffer.alloc(0),
            isRedirect: false,
            body: createBodyStream({
                source: res,
                contentEncoding: res.headers['content-encoding'],
                decompress: reqOpts.decompress,
                maxBodySize: stream.maxBodySize,
                declaredLength: declaredBodyLength(reqOpts.method, res.statusCode as number, res.headers),
                socketTimeoutMs: reqOpts.socketTimeoutMs,
                signal: reqOpts.signal,
                tooLarge: () => bodyTooLarge(stream.maxBodySize),
                idle: () => idleTimeout(reqOpts.socketTimeoutMs),
                mapError: err => state.bodyError ?? (this.#closed ? clientClosed() : toNetworkError(err)),
                onSourceEnd: () => stopUpload(req, state.body),
            }),
        });
    }

    #buffered(req: ClientRequest, state: HopState, res: IncomingMessage): void {
        this._consumeResponseBuffer(res, req, state.reqOpts, state.timer)
            .then(consumed => this.#bufferedDone(req, state, res, consumed))
            .catch(state.reject);
    }

    #bufferedDone(req: ClientRequest, state: HopState, res: IncomingMessage, { data, wireBytes, size }: { data: Buffer, wireBytes: number, size: number }): void {
        const { reqOpts } = state;
        // llhttp already fails a body cut short of its content-length; checked here too so both
        // engines share one rule and a truncated body can never resolve as a success. The
        // content-length counts the bytes on the wire, before any content-encoding is undone.
        const declared = declaredBodyLength(reqOpts.method, res.statusCode as number, res.headers);
        if (declared !== undefined && wireBytes !== declared) return state.reject(incompleteResponse());
        state.resolve({
            statusCode: res.statusCode as number,
            headers: res.headers,
            data,
            bodySize: reqOpts.discardBody ? size : undefined,
            isRedirect: false
        });
        stopUpload(req, state.body);
    }

    /**
     * A 1xx head before the final response. Node's socket timer is reset by every byte, a 1xx included, so a server
     * sending them forever would hold the request with `timeoutMs: 0`. From the first one, UltraTon's own timer runs:
     * later 1xx heads never reset it, upload progress (bytes written to the socket) does, and the final response, an
     * upgrade or the end of the request stop it. The request fails as idle `socketTimeoutMs` after the first 1xx or the
     * last upload progress, at most twice that after the last progress, as on HTTP/2.
     */
    #onInformation(req: ClientRequest, state: HopState): void {
        if (state.infoTimer !== undefined) return;
        const stop = () => clearTimeout(state.infoTimer);
        req.once('response', stop);
        req.once('upgrade', stop);
        req.once('close', stop);
        this.#armInfoTimer(req, state, req.socket?.bytesWritten ?? 0);
    }

    #armInfoTimer(req: ClientRequest, state: HopState, written: number): void {
        state.infoTimer = setTimeout(() => {
            const now = req.socket?.bytesWritten ?? 0;
            if (now !== written) return this.#armInfoTimer(req, state, now);
            this.#onSocketTimeout(req, state);
        }, state.reqOpts.socketTimeoutMs);
        state.infoTimer.unref();
    }

    #onSocketTimeout(req: ClientRequest, state: HopState): void {
        state.hop?.abort();
        req.destroy();
        clearTimeout(state.timer);
        state.reject(idleTimeout(state.reqOpts.socketTimeoutMs));
    }

    #onError(req: ClientRequest, state: HopState, err: Error): void {
        req.destroy();
        clearTimeout(state.timer);
        const { signal } = state.reqOpts;
        // close() destroyed the socket: that is the reason, not the reset it causes.
        // Node's socket/TLS messages embed the resolved IP and port: map them to a code-only error.
        // A caller abort is reported as the signal's reason (Node's own AbortError only wraps it).
        state.reject(state.bodyError ?? (signal?.aborted ? signal.reason : this.#closed ? clientClosed() : toNetworkError(err)));
    }

    /**
     * Each chunk is read only once the previous one reached the socket. The request ending first (answered, aborted, timed
     * out) reports its own outcome. The body's own failure ends the exchange with that error, even once the server started
     * answering: the response cannot complete without the body. A response already read in full has resolved and keeps its result.
     */
    #sendBody(req: ClientRequest, state: HopState): void {
        const { body } = state;
        if (!(body instanceof StreamedBody)) {
            req.end(body);
            return;
        }
        body.pump(req).then(() => req.end(), (err: unknown) => this.#bodyFailed(req, state, err));
    }

    #bodyFailed(req: ClientRequest, state: HopState, err: unknown): void {
        if (isSinkClosed(err)) return;
        state.bodyError = err;
        clearTimeout(state.timer);
        state.hop?.abort();
        state.reject(err);
        req.destroy();
    }

    /**
     * The checks every hop passes before anything is resolved or opened: a closed engine, an aborted signal (its reason
     * is thrown), the URL, a reserved IP literal (Node never calls `lookup` for one, so the DNS pinner cannot guard it)
     * and, through a proxy, whether the target can be tunnelled (and, when the proxy resolves it, is not a refused loopback name).
     */
    #hopTarget(url: string, reqOpts: SecureUltraTonRequestOptions): URL {
        if (this.#closed) throw clientClosed();
        reqOpts.signal?.throwIfAborted();
        const urlObj: URL = parseSafeUrl(url, undefined, this.#allowPlainHttp);
        // URL.hostname keeps the brackets on IPv6 literals; strip them so they parse as IPs. Hostnames pass through.
        // For a literal the "hostname" is the literal itself, which no hostname entry of an allowlist can match.
        const bare = bareHostname(urlObj);
        assertAllowedIp(bare, reqOpts.permitReservedIps, bare);
        if (this.#proxy && urlObj.protocol === 'https:') assertProxyTarget(this.#proxy, bare, reqOpts.permitReservedIps);
        return urlObj;
    }

    /**
     * Sends a WebSocket upgrade (a GET with `upgradeHeaders` on top of the request's) over the same pinned path as any
     * request: the policy's agent, the pinned `lookup`, the proxy tunnel for `https:`, `timeoutMs` until the answer.
     * Redirects are never followed. With a 101 that Node took for an upgrade, resolves with the socket (no longer in
     * the pool) and the bytes that came after the headers; with any other answer, with its status and headers only.
     */
    public async upgrade(url: string, options: ResolvedRequestOptions, upgradeHeaders: Record<string, string>): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; socket?: Duplex; head?: Buffer }> {
        const reqOpts = buildSafeRequestOptions(options);
        const urlObj = this.#hopTarget(url, reqOpts);
        const sent = { ...reqOpts, headers: { ...reqOpts.headers, ...upgradeHeaders } } as SecureUltraTonRequestOptions;
        const hop = await this._executeSingleNetworkHop(urlObj, sent, undefined, reqOpts.timeoutMs, false, undefined, undefined, true);
        return { statusCode: hop.statusCode, headers: hop.headers, socket: hop.socket, head: hop.head };
    }

    /**
     * @param options - Already validated, serialized (`json`) and merged with the client defaults by `UltraTonClient`.
     * @param timings - Where each hop records its phases; only while someone listens to the diagnostics events.
     */
    public async request<T = unknown>(url: string, options: ResolvedRequestOptions, stream?: undefined, timings?: TimingsCollector): Promise<UltraTonResponse<T>>;
    public async request(url: string, options: ResolvedRequestOptions, stream: { maxBodySize?: number }, timings?: TimingsCollector): Promise<UltraTonStreamResponse>;
    public async request<T = unknown>(url: string, options: ResolvedRequestOptions, stream?: { maxBodySize?: number }, timings?: TimingsCollector): Promise<UltraTonResponse<T> | UltraTonStreamResponse> {
        const startTime = Date.now();
        // The hops followed so far, as the response reports them.
        const redirects: UltraTonRedirect[] = [];
        let currentUrl = url;
        let currentOptions: ResolvedRequestOptions = options;

        let reqOpts: SecureUltraTonRequestOptions = buildSafeRequestOptions(currentOptions);
        // Before connecting: a buffered body over maxRequestBodySize throws here, a streamed one as it is read.
        limitRequestBody(currentOptions.body, reqOpts.maxRequestBodySize);

        while (true) {
            const urlObj = this.#hopTarget(currentUrl, reqOpts);
            const currentTimeoutMs = remainingBudget(reqOpts.timeoutMs, startTime);

            const hop = await this._executeSingleNetworkHop(urlObj, reqOpts, currentOptions.body, currentTimeoutMs, reqOpts.maxRedirects > 0,
                stream && { maxBodySize: stream.maxBodySize ?? reqOpts.maxBodySize }, timings?.hop());

            if (!isFollowedRedirect(hop, reqOpts)) return finalResponse<T>(hop, currentUrl, redirects);
            const next = followRedirect(hop.statusCode, hop.headers.location!, urlObj, currentOptions, reqOpts, redirects.length, this.#allowPlainHttp);
            redirects.push(redirectRecord(urlObj, hop, reqOpts));
            currentUrl = next.url;
            currentOptions = next.options;
            reqOpts = buildSafeRequestOptions(currentOptions);
        }
    }
}
