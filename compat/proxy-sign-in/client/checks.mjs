// The checks of compat/proxy-sign-in: UltraTon's proxy.negotiate against real Squids and a real MIT Kerberos KDC.
// Each check prints `PASS n (...)` or `FAIL n (...)` with its evidence; `INFO` lines are observations that pass or
// fail nothing. The process exits 0 only if every check passed.
import fs from 'node:fs';
import net from 'node:net';
import dns from 'node:dns/promises';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { isDeepStrictEqual } from 'node:util';
import kerberos from 'kerberos';
import ntlm from 'httpntlm/ntlm.js';
// The branch's UltraTon, mounted read-only from the repository (see docker-compose.yml).
import { UltraTonClient } from '/ultraton/src/index.ts';

const REALM = 'ULTRATON.TEST';
const USER = `alice@${REALM}`;
const PASSWORD = 'alice-password'; // made up, see kdc/entrypoint.sh
const HARNESS_NET = '10.213.47.0/24';
const TARGET_HOST = 'target.ultraton.test';
const TARGET = `https://${TARGET_HOST}:8443/`;
const CA = fs.readFileSync('/shared/ca.pem', 'utf8');
const ENGINES = [{ name: 'HTTP/1.1', http2: false, version: '1.1' }, { name: 'HTTP/2', http2: true, version: '2.0' }];
const PROXIES = {
    negotiate: { host: 'proxy.ultraton.test', log: '/logs/negotiate-access.log', offers: ['Negotiate'] },
    ntlm: { host: 'ntlm-proxy.ultraton.test', log: '/logs/ntlm-access.log', offers: ['NTLM'] },
    closing: { host: 'closing-proxy.ultraton.test', log: '/logs/closing-access.log', offers: ['Negotiate', 'NTLM'] },
};

let passed = 0;
let failed = 0;
function report(id, ok, what, evidence) {
    if (ok) passed++; else failed++;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${id}: ${what}${evidence ? `\n       ${evidence.split('\n').join('\n       ')}` : ''}`);
}
const info = text => console.log(`INFO ${text}`);

// ---------------------------------------------------------------------------------------------------------------
// The sign-in functions.

// Check 8: the README's hook, word for word, except the service string. GSSAPI (MIT krb5) names a host-based service
// `HTTP@host`; `HTTP/host` is the form of a Kerberos principal and of Windows SSPI.
const readmeHook = proxyHost => async ({ schemes }) => {
    if (!schemes.includes('Negotiate')) return undefined; // give up: ERR_ULTRATON_PROXY_AUTH
    const session = await kerberos.initializeClient(`HTTP@${proxyHost}`, { mechOID: kerberos.GSS_MECH_OID_SPNEGO });
    // challenge: the proxy's base64 token, undefined on the first step. Return the next base64 token.
    return { scheme: 'Negotiate', step: challenge => session.step(challenge ?? '') };
};

// The README's hook exactly as printed there (`HTTP/${proxyHost}`), to record what it does on Linux.
const readmeHookVerbatim = proxyHost => async ({ schemes }) => {
    if (!schemes.includes('Negotiate')) return undefined; // give up: ERR_ULTRATON_PROXY_AUTH
    const session = await kerberos.initializeClient(`HTTP/${proxyHost}`, { mechOID: kerberos.GSS_MECH_OID_SPNEGO });
    return { scheme: 'Negotiate', step: challenge => session.step(challenge ?? '') };
};

// Check 5: NTLM tokens from a real implementation (httpntlm's ntlm.js: type 1, then type 3 from the proxy's type 2),
// not hand-made bytes. ntlm_fake_auth accepts any user and password.
const NTLM_ACCOUNT = { username: 'alice', password: 'not-checked-by-ntlm_fake_auth', domain: 'ULTRATON', workstation: 'CLIENT' };
const stripScheme = header => header.replace(/^NTLM /, '');
const ntlmHook = async ({ schemes }) => {
    if (!schemes.includes('NTLM')) return undefined;
    return {
        scheme: 'NTLM',
        step: challenge => {
            if (challenge === undefined) return stripScheme(ntlm.createType1Message(NTLM_ACCOUNT));
            let parseError;
            const type2 = ntlm.parseType2Message(`NTLM ${challenge}`, err => { parseError = err; });
            if (parseError || !type2) throw parseError ?? new Error('not an NTLM type 2 message');
            return stripScheme(ntlm.createType3Message(type2, NTLM_ACCOUNT));
        },
    };
};

/** Wraps a sign-in function to count its calls and steps and keep every token, for checks 3 and 6. */
function counted(hook) {
    const stats = { calls: 0, steps: 0, offers: [], tokens: [], challenges: [] };
    const negotiate = async offer => {
        stats.calls++;
        stats.offers.push([...offer.schemes]);
        const signIn = await hook(offer);
        if (signIn === undefined) return undefined;
        return {
            scheme: signIn.scheme,
            step: async challenge => {
                stats.steps++;
                if (challenge !== undefined) stats.challenges.push(challenge);
                const token = await signIn.step(challenge);
                stats.tokens.push(token);
                return token;
            },
        };
    };
    return { negotiate, stats };
}

// ---------------------------------------------------------------------------------------------------------------
// Squid's access logs (logformat `signin` in proxy/common.inc).

function readLog(proxy) {
    let text;
    try { text = fs.readFileSync(proxy.log, 'utf8'); } catch { return []; }
    return text.split('\n').filter(Boolean).map(line => {
        const entry = { line };
        for (const part of line.split(' ').slice(1)) {
            const eq = part.indexOf('=');
            if (eq > 0) entry[part.slice(0, eq)] = part.slice(eq + 1);
        }
        return entry;
    });
}

/** The lines written since `from`, once `ready(lines)` holds (or 5 s passed) and nothing new came for 400 ms. */
async function logSince(proxy, from, ready = lines => lines.length > 0) {
    const end = Date.now() + 5000;
    while (!ready(readLog(proxy).slice(from)) && Date.now() < end) await sleep(100);
    let count = -1;
    while (readLog(proxy).length !== count && Date.now() < end + 2000) {
        count = readLog(proxy).length;
        await sleep(400);
    }
    return readLog(proxy).slice(from);
}

const connects = (lines, status) => lines.filter(l => l.method === 'CONNECT' && l.status === status);
const show = lines => lines.map(l => l.line).join('\n') || '(no log line)';

// ---------------------------------------------------------------------------------------------------------------
// UltraTon runs.

function clientFor(proxy, engine, negotiate) {
    return new UltraTonClient({
        proxy: { url: `http://${proxy.host}:3128`, ...(negotiate ? { negotiate } : {}) },
        permitReservedIps: [HARNESS_NET],
        tls: { ca: CA },
        http2: engine.http2,
    });
}

/** `requests` GETs to the target through `proxy` on one client, then the client closed and Squid's lines collected. */
async function run(proxy, engine, hook, requests = 2) {
    const from = readLog(proxy).length;
    const counter = hook ? counted(hook) : undefined;
    const client = clientFor(proxy, engine, counter?.negotiate);
    const responses = [];
    let error;
    let ms;
    const start = performance.now();
    try {
        for (let i = 0; i < requests; i++) {
            const res = await client.get(TARGET);
            if (i === 0) ms = Math.round(performance.now() - start);
            responses.push({ status: res.statusCode, body: res.json() });
        }
    } catch (err) {
        error = err;
        ms = Math.round(performance.now() - start);
    } finally {
        await client.close();
    }
    // Squid logs a CONNECT that succeeded when its tunnel ends: closing the client ends it.
    const lines = await logSince(proxy, from, ls => (error ? ls.length > 0 : connects(ls, '200').length > 0));
    return { responses, error, ms, stats: counter?.stats, lines };
}

const describeError = err => (err ? `${err.code ?? err.name}: ${err.message}${err.cause ? ` (cause: ${err.cause.message ?? err.cause})` : ''}` : 'no error');

function responsesOk(r, engine) {
    return !r.error && r.responses.length > 0
        && r.responses.every(x => x.status === 200 && x.body.ok === true && x.body.httpVersion === engine.version && x.body.sawProxyAuthorization === false);
}

/** Every leg of the sign-in (the 407s and the 200) on one TCP connection to the proxy. */
const onePort = lines => new Set(lines.map(l => l.port)).size === 1;

// ---------------------------------------------------------------------------------------------------------------
// Raw probes: what Squid itself sends, outside UltraTon. Observations only (INFO).

const redact = value => value.replace(/\b(Negotiate|NTLM) ([A-Za-z0-9+/=]{12,})/g, (_, s, t) => `${s} <${t.length} base64 chars>`);

/** One connection; each `leg(previousHead)` returns the proxy-authorization to send (or '' for none, null to stop). */
async function probe(host, targetIp, legs) {
    const socket = net.connect(3128, host);
    socket.on('error', () => {});
    let buf = Buffer.alloc(0);
    let closed = false;
    let wake = () => {};
    socket.on('data', d => { buf = Buffer.concat([buf, d]); wake(); });
    socket.on('close', () => { closed = true; wake(); });
    await once(socket, 'connect');
    const until = async (test, ms = 3000) => {
        const end = Date.now() + ms;
        while (!test() && !closed && Date.now() < end) await new Promise(r => { wake = r; setTimeout(r, 100); });
        return test();
    };
    const heads = [];
    let previous;
    for (const leg of legs) {
        const auth = await leg(previous);
        if (auth === null) break;
        if (closed) { heads.push('(connection closed before this leg)'); break; }
        socket.write(`CONNECT ${targetIp}:8443 HTTP/1.1\r\nhost: ${targetIp}:8443\r\nproxy-connection: keep-alive\r\n${auth ? `proxy-authorization: ${auth}\r\n` : ''}\r\n`);
        if (!await until(() => buf.includes('\r\n\r\n'))) { heads.push(closed ? '(closed without an answer)' : '(no answer in 3 s)'); break; }
        const end = buf.indexOf('\r\n\r\n');
        const head = buf.subarray(0, end).toString('latin1');
        const length = Number(/\r\ncontent-length:\s*(\d+)/i.exec(head)?.[1] ?? 0);
        await until(() => buf.length >= end + 4 + length);
        buf = buf.subarray(Math.min(buf.length, end + 4 + length));
        heads.push(head);
        previous = head;
        if (head.startsWith('HTTP/1.1 200')) break;
    }
    // Does the proxy close after this answer, said or not?
    await until(() => false, 1500);
    const closedAfter = closed;
    socket.destroy();
    return { heads, closedAfter };
}

function printProbe(label, { heads, closedAfter }) {
    heads.forEach((head, i) => {
        const lines = head.split('\r\n').filter(l => !/^(date|expires|x-squid-error|x-cache|x-cache-lookup|via|mime-version|server):/i.test(l));
        info(`probe ${label}, answer ${i + 1}: ${redact(lines.join(' | '))}`);
    });
    info(`probe ${label}: connection ${closedAfter ? 'closed by the proxy' : 'still open'} 1.5 s after the last answer`);
}

async function probes() {
    const { address: targetIp } = await dns.lookup(TARGET_HOST);
    for (const [name, proxy] of Object.entries(PROXIES)) {
        try {
            printProbe(`${name} (no credentials)`, await probe(proxy.host, targetIp, [() => '']));
        } catch (err) { info(`probe ${name} failed: ${err.message}`); }
    }
    try {
        const session = await kerberos.initializeClient(`HTTP@${PROXIES.negotiate.host}`, { mechOID: kerberos.GSS_MECH_OID_SPNEGO });
        const token = await session.step('');
        info(`kerberos step('') returned a ${typeof token} of ${token.length} characters, starting ${JSON.stringify(token.slice(0, 3))} (SPNEGO)`);
        printProbe('proxy (Negotiate, raw)', await probe(PROXIES.negotiate.host, targetIp, [() => '', () => `Negotiate ${token}`]));
    } catch (err) { info(`probe Negotiate failed: ${err.message}`); }
    try {
        const signIn = await ntlmHook({ schemes: ['NTLM'] });
        printProbe('ntlm-proxy (NTLM, raw)', await probe(PROXIES.ntlm.host, targetIp, [
            () => '',
            () => `NTLM ${signIn.step(undefined)}`,
            head => {
                const challenge = /\r\nproxy-authenticate:\s*NTLM ([A-Za-z0-9+/=]+)/i.exec(head)?.[1];
                return challenge ? `NTLM ${signIn.step(challenge)}` : null;
            },
        ]));
    } catch (err) { info(`probe NTLM failed: ${err.message}`); }
}

// ---------------------------------------------------------------------------------------------------------------
// The checks.

const FORBIDDEN_IN_ERRORS = ['YII', 'TlRMTVNT', 'krb5cc', 'alice', 'ultraton.test', '10.213.47.'];

/** Strings that must never appear in an error's message or enumerable properties (tokens, tickets, names, addresses). */
function leaks(err, tokens) {
    const enumerable = {};
    for (const key of Object.keys(err)) enumerable[key] = err[key];
    const text = `${err.message}\n${JSON.stringify(enumerable)}`;
    return [...FORBIDDEN_IN_ERRORS, ...tokens.filter(t => typeof t === 'string' && t.length > 0)].filter(s => text.includes(s));
}

function kinit() {
    execFileSync('kinit', [USER], { input: `${PASSWORD}\n`, stdio: ['pipe', 'ignore', 'pipe'] });
    return execFileSync('klist', [], { encoding: 'utf8' });
}

async function check1() {
    for (const [name, proxy] of Object.entries(PROXIES)) {
        for (const engine of ENGINES) {
            const r = await run(proxy, engine, undefined, 1);
            const ok = r.error?.code === 'ERR_ULTRATON_PROXY' && isDeepStrictEqual(r.error.proxyAuthSchemes, proxy.offers);
            report(`1 (${name}, ${engine.name})`, ok,
                `no negotiate: ERR_ULTRATON_PROXY, proxyAuthSchemes = ${JSON.stringify(proxy.offers)}`,
                `got ${describeError(r.error)}, proxyAuthSchemes = ${JSON.stringify(r.error?.proxyAuthSchemes)}\n${show(r.lines)}`);
        }
    }
}

const negotiateRuns = {};
async function check2and6Negotiate() {
    const proxy = PROXIES.negotiate;
    for (const engine of ENGINES) {
        const r = await run(proxy, engine, readmeHook(proxy.host), 2);
        negotiateRuns[engine.name] = r;
        const ok200 = connects(r.lines, '200');
        const signedIn = responsesOk(r, engine) && ok200.length === 1 && ok200[0].user === USER;
        report(`2 (${engine.name})`, signedIn,
            `Negotiate (Kerberos, README hook): 200 from the target, Squid logs the CONNECT as ${USER}`,
            `${describeError(r.error)}; ${r.responses.length} responses ${JSON.stringify(r.responses.map(x => x.status))}, first in ${r.ms} ms\n${show(r.lines)}`);
        const legs = r.lines.filter(l => l.method === 'CONNECT');
        const signedInOnce = r.stats.calls === 1 && r.stats.steps === 1 && r.responses.length === 2
            && connects(r.lines, '407').length === 1 && ok200.length === 1 && legs.length === 2 && onePort(legs);
        report(`6 (Negotiate, ${engine.name})`, signedInOnce,
            'two requests, one sign-in: one call, one step, one 407 and one 200 on one connection to the proxy',
            `calls=${r.stats.calls} steps=${r.stats.steps} offers=${JSON.stringify(r.stats.offers)}; ports ${JSON.stringify(legs.map(l => l.port))}`);
    }
}

async function check5and6Ntlm() {
    const proxy = PROXIES.ntlm;
    for (const engine of ENGINES) {
        const r = await run(proxy, engine, ntlmHook, 2);
        const ok200 = connects(r.lines, '200');
        const signedIn = responsesOk(r, engine) && ok200.length === 1 && ok200[0].user.includes(NTLM_ACCOUNT.username);
        report(`5 (${engine.name})`, signedIn,
            'NTLM (type 1/2/3 through ntlm_fake_auth, tokens from httpntlm): 200 from the target, Squid logs the user the client sent',
            `${describeError(r.error)}; ${r.responses.length} responses ${JSON.stringify(r.responses.map(x => x.status))}, first in ${r.ms} ms\n${show(r.lines)}`);
        const legs = r.lines.filter(l => l.method === 'CONNECT');
        const signedInOnce = r.stats.calls === 1 && r.stats.steps === 2 && r.responses.length === 2
            && connects(r.lines, '407').length === 2 && ok200.length === 1 && legs.length === 3 && onePort(legs);
        report(`6 (NTLM, ${engine.name})`, signedInOnce,
            'two requests, one sign-in: one call, two steps, two 407s and one 200 on one connection to the proxy',
            `calls=${r.stats.calls} steps=${r.stats.steps} offers=${JSON.stringify(r.stats.offers)}; ports ${JSON.stringify(legs.map(l => l.port))}`);
    }
}

async function check7() {
    const proxy = PROXIES.closing;
    const cases = [
        { scheme: 'Negotiate', hook: readmeHook(proxy.host), steps: 1, user: l => l.user === USER },
        { scheme: 'NTLM', hook: ntlmHook, steps: 2, user: l => l.user.includes(NTLM_ACCOUNT.username) },
    ];
    for (const c of cases) {
        for (const engine of ENGINES) {
            const r = await run(proxy, engine, c.hook, 2);
            const legs = r.lines.filter(l => l.method === 'CONNECT');
            const ok200 = connects(r.lines, '200');
            const first = legs[0];
            const rest = legs.slice(1);
            // The first 407 on one connection, everything after it on exactly one other.
            const reconnectedOnce = first?.status === '407' && rest.length === c.steps && onePort(rest) && rest[0].port !== first.port;
            const ok = responsesOk(r, engine) && r.stats.calls === 1 && r.stats.steps === c.steps
                && ok200.length === 1 && c.user(ok200[0]) && reconnectedOnce;
            report(`7 (${c.scheme}, ${engine.name})`, ok,
                `proxy closes after its first 407 (keep_alive off): signed in on one new connection, one call, ${c.steps} step(s)`,
                `${describeError(r.error)}; calls=${r.stats.calls} steps=${r.stats.steps} offers=${JSON.stringify(r.stats.offers)}; first in ${r.ms} ms\n${show(r.lines)}`);
        }
    }
}

async function check4() {
    const proxy = PROXIES.negotiate;
    for (const engine of ENGINES) {
        const r = await run(proxy, engine, async () => undefined, 1);
        const ok = r.error?.code === 'ERR_ULTRATON_PROXY_AUTH' && r.error.message === 'UltraTon: The proxy sign-in failed (no sign-in).'
            && r.stats.calls === 1 && r.stats.steps === 0 && r.lines.filter(l => l.method === 'CONNECT').length === 1;
        report(`4 (${engine.name})`, ok, 'a hook that returns undefined: ERR_ULTRATON_PROXY_AUTH (no sign-in), no CONNECT after the 407',
            `got ${describeError(r.error)} in ${r.ms} ms; calls=${r.stats.calls}\n${show(r.lines)}`);
    }
}

async function check8() {
    const both = ENGINES.every(e => {
        const r = negotiateRuns[e.name];
        return r && responsesOk(r, e) && connects(r.lines, '200')[0]?.user === USER;
    });
    const proxy = PROXIES.negotiate;
    const r = await run(proxy, ENGINES[0], readmeHookVerbatim(proxy.host), 1);
    const verbatim = r.error ? describeError(r.error) : `signed in (${JSON.stringify(r.responses.map(x => x.status))})`;
    report('8', both,
        'the README hook, changed only from `HTTP/${proxyHost}` to `HTTP@${proxyHost}`, is the hook of check 2 and signed in on both engines',
        `the README's own form (HTTP/${proxy.host}) on Linux, HTTP/1.1: ${verbatim}\n${show(r.lines)}`);
}

async function check3() {
    execFileSync('kdestroy', ['-A']);
    let klistFails = false;
    try { execFileSync('klist', [], { stdio: 'ignore' }); } catch { klistFails = true; }
    const proxy = PROXIES.negotiate;
    for (const engine of ENGINES) {
        const r = await run(proxy, engine, readmeHook(proxy.host), 1);
        const leaked = r.error ? leaks(r.error, r.stats.tokens) : ['(no error)'];
        const ok = klistFails && r.error?.code === 'ERR_ULTRATON_PROXY_AUTH'
            && /^UltraTon: The proxy sign-in failed \([a-z -]+\)\.$/.test(r.error.message)
            && r.ms < 2000 && leaked.length === 0 && r.lines.filter(l => l.method === 'CONNECT').length === 1;
        report(`3 (${engine.name})`, ok,
            'no ticket (kdestroy): ERR_ULTRATON_PROXY_AUTH in well under 10 s, no CONNECT after the 407, no token, ticket, name or address in the error',
            `got ${describeError(r.error)} in ${r.ms} ms; enumerable keys ${JSON.stringify(r.error ? Object.keys(r.error) : [])}; `
            + `found in error: ${JSON.stringify(leaked)}; tokens made: ${r.stats.tokens.length}\n${show(r.lines)}`);
    }
}

// ---------------------------------------------------------------------------------------------------------------

const started = performance.now();
console.log(`client: node ${process.version}, kerberos ${JSON.parse(fs.readFileSync('/harness/node_modules/kerberos/package.json', 'utf8')).version}, `
    + `httpntlm ${JSON.parse(fs.readFileSync('/harness/node_modules/httpntlm/package.json', 'utf8')).version}, `
    + `ultraton ${JSON.parse(fs.readFileSync('/ultraton/package.json', 'utf8')).version} (src/ of the checked-out branch)`);
try {
    info(`kinit ${USER}:\n${kinit().trim()}`);
    await probes();
    await check1();
    await check2and6Negotiate();
    await check5and6Ntlm();
    await check7();
    await check4();
    await check8();
    await check3(); // last: it destroys the ticket
} catch (err) {
    report('harness', false, 'the checks could not run', err.stack ?? String(err));
}
console.log(`\n${passed} passed, ${failed} failed, in ${((performance.now() - started) / 1000).toFixed(1)} s`);
process.exitCode = failed === 0 && passed > 0 ? 0 : 1;
