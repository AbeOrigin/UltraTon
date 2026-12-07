/**
 * Certificate checks and the socket's destination cannot be changed process-wide after the client is built: not by
 * NODE_TLS_REJECT_UNAUTHORIZED=0 set at runtime, nor by a key polluted on Object.prototype that Node's own option
 * reads would pick up (ca, secureContext, rejectUnauthorized, checkServerIdentity, path, socketPath). Every TLS and
 * socket option object UltraTon hands to Node holds these keys as its own. Run in a child process (see
 * fixtures/tls-pollution-child.ts): polluting the prototype or the environment of the test runner would leak into
 * every other test.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const child = fileURLToPath(new URL('./fixtures/tls-pollution-child.ts', import.meta.url));
const guard = new URL('./fixtures/loopback-only.ts', import.meta.url).href;

async function run(attack: string): Promise<{ results: Record<string, string>; pipeHits: number }> {
    const { NODE_DEBUG: _off, NODE_TLS_REJECT_UNAUTHORIZED: _env, ...env } = process.env;
    const { stdout } = await promisify(execFile)(process.execPath, ['--import', guard, child, attack], { env, timeout: 50_000 });
    return JSON.parse(stdout);
}

describe('TLS and connect options Node reads are the client\'s own, whatever the process does later', () => {
    for (const attack of ['env', 'ca', 'secureContext', 'rejectUnauthorized', 'checkServerIdentity', 'path', 'socketPath']) {
        it(attack === 'env' ? 'NODE_TLS_REJECT_UNAUTHORIZED=0 set at runtime' : `Object.prototype.${attack} polluted`, { timeout: 60_000 }, async () => {
            const { results, pipeHits } = await run(attack);
            for (const [name, outcome] of Object.entries(results)) {
                if (name.includes('trusted') && !name.includes('untrusted')) assert.equal(outcome, 'ok:target', name);
                else assert.equal(outcome, 'DEPTH_ZERO_SELF_SIGNED_CERT', name);
            }
            assert.equal(pipeHits, 0);
        });
    }
});
