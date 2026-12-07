/**
 * Error messages quote some of the caller's input (a header name, a method, an option name). A CR or LF in that input
 * must not reach the message raw, or a message written to a log could forge a line of its own. Ordinary input still
 * reads exactly as before. No network: every call fails validation before connecting.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { UltraTonClient } from '../src/http-client.ts';
import { printable } from '../src/helpers/request-options.ts';

const URL_ = 'https://127.0.0.1:1/';

async function messageOf(fn: () => unknown): Promise<string> {
    try {
        await fn();
    } catch (err) {
        return (err as Error).message;
    }
    assert.fail('expected a rejection');
}

const LINE_BREAKS = /[\r\n\u0085\u2028\u2029]/;

describe('error messages escape control characters from caller input', () => {
    const client = new UltraTonClient({ permitReservedIps: true });

    const cases: [string, () => unknown, string][] = [
        ['a header name', () => client.get(URL_, { headers: { 'x\r\nInjected: 1': 'v' } }), "Header key 'x\\x0D\\x0AInjected: 1'"],
        ['a method', () => client.request('GET\r\nFAKE', URL_), "received 'GET\\x0D\\x0AFAKE'"],
        ['an unknown request option', () => client.get(URL_, { ['x\r\nFAKE']: 1 } as never), "Unknown option 'x\\x0D\\x0AFAKE'"],
        ['an unknown client option', () => new UltraTonClient({ ['x\nFAKE']: 1 } as never), "Unknown option 'x\\x0AFAKE'"],
        ['a permitReservedIps entry', () => new UltraTonClient({ permitReservedIps: ['a\r\nFAKE'] }), "entry 'a\\x0D\\x0AFAKE'"],
        ['a retry.methods entry', () => client.get(URL_, { retry: { methods: ['A\r\nFAKE'] } } as never), "received 'A\\x0D\\x0AFAKE'"],
        ['an unknown retry option', () => client.get(URL_, { retry: { ['x\u2028y']: 1 } } as never), "Unknown retry option 'x\\u2028y'"],
        ['an unknown tls option', () => new UltraTonClient({ tls: { ['x\ry']: 1 } } as never), "Unknown tls option 'x\\x0Dy'"],
        ['a redirectHeaders value', () => client.get(URL_, { redirectHeaders: 'x\ny' } as never), "received 'x\\x0Ay'"],
    ];
    for (const [label, fn, quoted] of cases) {
        it(`in ${label}`, async () => {
            const message = await messageOf(fn);
            assert.doesNotMatch(message, LINE_BREAKS);
            assert.ok(message.includes(quoted), message);
        });
    }

    it('leaves the messages for ordinary input as they were', async () => {
        assert.equal(await messageOf(() => client.request('get', URL_)),
            "UltraTon: Expected 'method' to be an HTTP method in uppercase (GET, PROPFIND, PURGE, ...), received 'get'.");
        assert.equal(await messageOf(() => new UltraTonClient({ permitReservedIps: ['not an ip!'] })),
            "UltraTon: Invalid permitReservedIps entry 'not an ip!': expected an IP, CIDR or hostname.");
        assert.match(await messageOf(() => client.get(URL_, { tiemout: 1 } as never)), /^UltraTon: Unknown option 'tiemout'\./);
        assert.equal(await messageOf(() => client.get(URL_, { headers: { ':path': '/' } })),
            "UltraTon: Header key ':path' is an HTTP/2 pseudo-header and cannot be set.");
    });

    it('printable() escapes C0, DEL, C1 and the Unicode line separators only', () => {
        assert.equal(printable('a\u0000\t\u001b\u007f\u0085\u2028\u2029b'), 'a\\x00\\x09\\x1B\\x7F\\x85\\u2028\\u2029b');
        assert.equal(printable('ñ € \u{1F600} ok'), 'ñ € \u{1F600} ok');
    });

    it('closes the client', async () => {
        await client.close();
    });
});
