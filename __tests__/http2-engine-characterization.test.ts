/**
 * Behaviour of the HTTP/2 engine that no other test reaches: written before its stream code was split into steps, so
 * that the split is held to what it did.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { UltraTonClient } from '../src/http-client.ts';
import { kSessionManager } from '../src/internal.ts';

/** A session pool that hands out `session` once `gate` settles. */
function fakePool(session: unknown, gate: Promise<void> = Promise.resolve()) {
  const calls = { closeAll: 0 };
  const manager = {
    allowPlainHttp: false,
    getSession: async () => { await gate; return session; },
    closeAll: () => { calls.closeAll++; },
    retire: () => undefined,
  };
  return { manager, calls };
}

describe('HTTP/2 engine paths the other tests do not reach', () => {
  it('a session that refuses to open the stream is a network error with a code and no address', async (t) => {
    const session = { request: () => { throw Object.assign(new Error('connect ECONNRESET 10.0.0.5:443'), { code: 'ECONNRESET' }); } };
    const { manager } = fakePool(session);
    const client = new UltraTonClient({ http2: true, permitReservedIps: true, [kSessionManager]: manager } as any);
    t.after(() => client.close());
    await assert.rejects(client.get('https://example.test/'), (err: any) => {
      assert.equal(err.name, 'UltraTonNetworkError');
      assert.equal(err.code, 'ECONNRESET');
      assert.ok(!err.message.includes('10.0.0.5'));
      return true;
    });
  });

  it('a client closed while the session was being acquired drops the pool and fails as closed', async (t) => {
    let open!: () => void;
    const { manager, calls } = fakePool({ request: () => { throw new Error('no stream must be opened'); } }, new Promise<void>(r => { open = r; }));
    const client = new UltraTonClient({ http2: true, permitReservedIps: true, [kSessionManager]: manager } as any);
    t.after(() => client.close());
    const pending = client.get('https://example.test/');
    // Let the request reach the pool, then close the client before the pool answers.
    await new Promise(r => setImmediate(r));
    client.close();
    const closedBefore = calls.closeAll;
    open();
    await assert.rejects(pending, { message: 'UltraTon: Client is closed.' });
    assert.equal(calls.closeAll, closedBefore + 1);
  });
});
