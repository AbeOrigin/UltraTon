/** secureConnect's other exit: the agent's own connect throws after the address was validated. */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createSecureAgents } from '../src/agents.ts';

describe('createSecureAgents: the underlying connect throws', () => {
    it('hands the request the error, and never a socket', async (t) => {
        const agents = createSecureAgents({ permitReservedIps: true, allowPlainHttp: true });
        t.after(() => agents[Symbol.dispose]());
        // A loopback IP literal passes every check and is never resolved; port 99999 makes net.connect throw before any I/O.
        const error = await new Promise<NodeJS.ErrnoException>((resolve) => {
            const req = http.request({ agent: agents.http, host: '127.0.0.1', port: 99999 });
            req.on('error', resolve);
            req.end();
        });
        assert.equal(error.code, 'ERR_SOCKET_BAD_PORT');
    });
});
