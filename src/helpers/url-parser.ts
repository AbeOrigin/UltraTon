import { isIP } from "node:net";
import { SecureHttpError } from "../errors.ts";

/**
 * Loopback names: `localhost`, any `*.localhost` (RFC 6761) with non-empty labels, IPv4 literals in 127.0.0.0/8 and
 * `[::1]`. The WHATWG parser has already lowercased the host and normalized IP literals (`127.1` is `127.0.0.1`,
 * `[0:0::1]` is `[::1]`). A name is only a name: the engines also require every address it resolves to be loopback.
 */
export const isLoopbackHost = (hostname: string): boolean =>
    hostname === 'localhost' ||
    /^(?:[^.]+\.)+localhost$/.test(hostname) ||
    hostname === '[::1]' ||
    (isIP(hostname) === 4 && hostname.startsWith('127.'));

/** Loopback names of common hosts files (Debian, Red Hat): a resolver on the proxy answers them with 127.0.0.1 or ::1. */
const HOSTS_FILE_LOOPBACK: ReadonlySet<string> = new Set([
    'localhost.localdomain', 'localhost4', 'localhost4.localdomain4', 'localhost6', 'localhost6.localdomain6',
    'ip6-localhost', 'ip6-loopback',
]);

/**
 * A name some resolver answers with a loopback address by definition, for a name resolved elsewhere (the proxy's
 * resolver, `resolve: 'proxy'`): `localhost` as the last label whatever comes before it (empty labels included,
 * `a..localhost`, `.localhost`), and the hosts-file loopback names. Wider than isLoopbackHost on purpose: there a
 * name opens plain http, here it is refused. Lowercase, trailing dots already removed.
 */
export const isLoopbackName = (name: string): boolean =>
    name === 'localhost' || name.endsWith('.localhost') || HOSTS_FILE_LOOPBACK.has(name);

/**
 * Safely parses a URL, avoids logging malformed strings,
 * blocks inline credential usage per RFC 3986 §3.2.1, and enforces HTTPS (plain HTTP only for loopback names).
 * 
 * @param url The URL string to parse (or relative path if base is provided)
 * @param base The base URL (used during redirects)
 * @param allowPlainHttp The client's `allowPlainHttp`: plain http to any host. The address policy still applies.
 */
export function parseSafeUrl(url: string, base?: string, allowPlainHttp = false): URL {
    const urlObj = parseUrl(url, base);

    if (urlObj.username || urlObj.password) {
        throw new SecureHttpError(`UltraTon: Credentials in URL authority are strictly prohibited. Use the 'auth' option instead.`);
    }

    assertScheme(urlObj, allowPlainHttp);
    return urlObj;
}

/** The URL (against `base` when there is one), or a SecureHttpError that does not echo the malformed string. */
function parseUrl(url: string, base: string | undefined): URL {
    try {
        return base ? new URL(url, base) : new URL(url);
    } catch {
        throw new SecureHttpError(base ? "UltraTon: Invalid redirect location provided." : "UltraTon: Invalid URL provided.");
    }
}

/** https, or plain http where it is allowed; any other scheme is refused. */
function assertScheme(url: URL, allowPlainHttp: boolean): void {
    if (url.protocol === 'https:') return;
    if (url.protocol !== 'http:') throw new SecureHttpError(`UltraTon: Unsupported protocol "${url.protocol}"`);
    // [Loopback Escape Hatch] Accept plain HTTP only for loopback names, for local development and testing.
    // This only skips the https requirement. A `*.localhost` name is resolved like any other, so both engines
    // also reject the hop unless every address it resolves to is loopback (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104),
    // and every address is still judged by the reserved-IP policy: the caller must also set `permitReservedIps`
    // to allow them (true, or an allowlist such as ['127.0.0.0/8', '::1'] or ['localhost']). Redirects from
    // https to http stay rejected. A client with `allowPlainHttp` lifts the loopback rule, never the policy.
    if (allowPlainHttp || isLoopbackHost(url.hostname)) return;
    throw new SecureHttpError('UltraTon: Plain http is only allowed for loopback hosts; use https.', { code: 'ERR_ULTRATON_PLAIN_HTTP' });
}
