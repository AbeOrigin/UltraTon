/**
 * The header firewall on both engines and through every way a header gets in: a request's headers (a string and an
 * array value), the client's default headers, `userAgent`, a `headers` function, `extend()` and `websocket()`.
 * - Values: Node's HTTP/1 rule (tab, visible ASCII, 0x80-0xFF) on both engines. HTTP/2 writes a header value as
 *   latin1, keeping the low byte of each UTF-16 unit, so '\u560D\u560A' would go out as CR LF.
 * - Names: an RFC 9110 token, checked as written: KELVIN SIGN (U+212A) lowercases to 'k', so 'Coo\u212Aie' would
 *   otherwise reach the wire as 'cookie' past any denylist the caller applied to the names it was given. Two names
 *   that differ only in case are refused rather than one silently replacing the other.
 * - Host: refused on both engines; on HTTP/1 it would send the request to another virtual host of an allowed address.
 * Every case fails validation before connecting: HTTP/1 at a port nothing listens on, HTTP/2 with a connect that throws.
 */
import { describe, it, mock, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { UltraTonClient } from '../src/http-client.ts';
import { Http2SessionManager } from '../src/engines/http2-session-manager.ts';
import { kSessionManager } from '../src/internal.ts';
import { buildSafeRequestOptions } from '../src/helpers/request-options.ts';
import type { UltraTonClientOptions } from '../src/types/request-options.types.ts';

const URL_ = 'https://127.0.0.1:1/';

/** A client of the engine whose requests all fail validation; on HTTP/2 a connect is recorded and refused. */
function clientOf(t: TestContext, http2: boolean, options: UltraTonClientOptions = {}) {
    const connect = mock.fn(() => { throw new Error('connectFn must not be reached'); });
    const extra = http2 ? { http2: true, [kSessionManager]: new Http2SessionManager({}, connect as never) } : {};
    const client = new UltraTonClient({ permitReservedIps: true, ...options, ...extra } as UltraTonClientOptions);
    t.after(() => client.close());
    return { client, connect };
}

function typeError(message: RegExp) {
    return (err: Error) => {
        assert.ok(err instanceof TypeError, `${err.name}: ${err.message}`);
        assert.match(err.message, message);
        return true;
    };
}

/** Every way a header gets into a request, each expected to throw or reject with `message`. */
async function assertRefusedEverywhere(t: TestContext, http2: boolean, name: string, value: string, message: RegExp) {
    const { client, connect } = clientOf(t, http2);
    const refused = typeError(message);
    await assert.rejects(client.get(URL_, { headers: { [name]: value } }), refused, 'request header');
    await assert.rejects(client.get(URL_, { headers: { [name]: ['ok', value] } }), refused, 'request header array');
    await assert.rejects(client.websocket('wss://127.0.0.1:1/', { headers: { [name]: value } }), refused, 'websocket header');
    assert.throws(() => new UltraTonClient({ http2, headers: { [name]: value } }), refused, 'client default');
    assert.throws(() => client.extend({ headers: { [name]: value } }), refused, 'extend()');
    const { client: computed } = clientOf(t, http2, { headers: () => ({ [name]: value }) });
    await assert.rejects(computed.get(URL_), refused, 'headers function');
    // Composed with extend(): both functions are called per request, their results merged.
    const composed = computed.extend({ headers: () => ({ 'x-other': '1' }) });
    t.after(() => composed.close());
    await assert.rejects(composed.get(URL_), refused, 'composed headers functions');
    assert.equal(connect.mock.callCount(), 0);
}

for (const http2 of [false, true]) {
    const engine = http2 ? 'HTTP/2' : 'HTTP/1.1';

    describe(`header values outside tab, visible ASCII and 0x80-0xFF are refused (${engine})`, () => {
        const values: [string, string][] = [
            ['U+560D U+560A, CR LF once truncated to a byte', 'a\u560D\u560Ab: evil'],
            ['U+0100, NUL once truncated', 'a\u0100b'],
            ['a C0 control', 'a\u0001b'],
            ['DEL', 'a\u007Fb'],
            ['an emoji', 'a\u{1F600}b'],
        ];
        for (const [label, value] of values) {
            it(label, async t => {
                await assertRefusedEverywhere(t, http2, 'x-v', value, /^UltraTon: Header (array )?value for 'x-v' contains/);
            });
        }

        it('in userAgent', () => {
            assert.throws(() => new UltraTonClient({ http2, userAgent: 'a\u560D\u560Ab' }), typeError(/^UltraTon: Header value for 'user-agent' contains/));
        });

        it('keeps the existing message for CR, LF and NUL', async t => {
            const { client } = clientOf(t, http2);
            await assert.rejects(client.get(URL_, { headers: { 'x-v': 'a\r\nb' } }),
                typeError(/^UltraTon: Header value for 'x-v' contains invalid CRLF characters\.$/));
        });
    });

    describe(`header names must be RFC 9110 tokens as written (${engine})`, () => {
        for (const name of ['Coo\u212Aie', 'X-Api-\u212Aey', 'x a', 'x-a:b', 'x-a\u560D\u560Ainjected', 'caf\u00E9', '']) {
            it(JSON.stringify(name), async t => {
                await assertRefusedEverywhere(t, http2, name, 'v', /^UltraTon: Header key '.*' is not a valid header name/);
            });
        }

        it('two names that differ only in case are refused, not merged', async t => {
            const { client, connect } = clientOf(t, http2);
            const twice = typeError(/^UltraTon: Header 'accept' is set more than once/);
            await assert.rejects(client.get(URL_, { headers: { Accept: 'a', accept: 'b' } }), twice);
            await assert.rejects(client.get(URL_, { headers: { accept: 'a', Accept: 'b' } }), twice);
            assert.throws(() => new UltraTonClient({ http2, headers: { Accept: 'a', ACCEPT: 'b' } }), typeError(/^UltraTon: Header 'accept' is set more than once/));
            const { client: computed } = clientOf(t, http2, { headers: () => ({ Accept: 'a', accept: 'b' }) });
            await assert.rejects(computed.get(URL_), twice);
            const composed = computed.extend({ headers: () => ({ 'x-other': '1' }) });
            t.after(() => composed.close());
            await assert.rejects(composed.get(URL_), twice);
            assert.equal(connect.mock.callCount(), 0);
        });
    });

    describe(`a host header is refused (${engine})`, () => {
        for (const [label, name, value] of [['host', 'host', 'internal-admin.corp'], ['Host, mixed case', 'Host', 'internal-admin.corp'], ['HOST', 'HOST', '127.0.0.1']] as const) {
            it(label, async t => {
                await assertRefusedEverywhere(t, http2, name, value, /^UltraTon: The 'host' header cannot be set/);
            });
        }
    });
}

describe('the header firewall still takes what it took', () => {
    it('tab, visible ASCII and Latin-1 values; any token name; unset duplicates', () => {
        const { headers } = buildSafeRequestOptions({
            headers: {
                'x-a': 'caf\u00E9\tok ~', 'X-B': ['\u00FF', 'v'], "!#$%&'*+-.^_`|~09AZaz": '1',
                'Content-Type': undefined, 'content-type': 'text/plain', 'X-N': null as never, 'x-n': '2',
            },
        });
        assert.deepEqual({ ...headers }, {
            'x-a': 'caf\u00E9\tok ~', 'x-b': ['\u00FF', 'v'], "!#$%&'*+-.^_`|~09azaz": '1', 'content-type': 'text/plain', 'x-n': '2',
        });
    });
});
