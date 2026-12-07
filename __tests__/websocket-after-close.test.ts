/**
 * Nothing after a close frame is read, so bytes a server sends after it (in the same chunk or later) cannot turn a
 * clean close into a failure. A protocol violation still fails the connection, but the messages completed before it
 * are handed on first. Loopback only, small payloads.
 */
import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { UltraTonClient } from '../src/http-client.ts';
import { kWebSocketCloseTimeout } from '../src/internal.ts';
import { FrameError, FrameParser } from '../src/helpers/websocket.ts';
import { accepting, closePayload, frame, wsServer } from './fixtures/ws-server.ts';

const TEXT = 0x1;
const CLOSE = 0x8;
const RESERVED_BITS = Buffer.from([0xf1, 0x00]);
const HUGE_LENGTH = Buffer.from([0x82, 0x7f, 0, 0, 0, 1, 0, 0, 0, 0]);

function client(t: TestContext): UltraTonClient {
    const c = new UltraTonClient({ permitReservedIps: true, [kWebSocketCloseTimeout]: 300 } as never);
    t.after(() => c.close());
    return c;
}

describe('FrameParser: after a close frame', () => {
    it('stops at the close frame and ignores the rest of the chunk and any later one', () => {
        const parser = new FrameParser(1024);
        const items = parser.push(Buffer.concat([frame(TEXT, 'hello'), frame(CLOSE, closePayload(1000, '')), RESERVED_BITS]));
        assert.deepEqual(items, [{ kind: 'message', data: 'hello' }, { kind: 'close', code: 1000, reason: '' }]);
        assert.deepEqual(parser.push(HUGE_LENGTH), []);
    });

    it('hands on what was complete before a violation with the FrameError', () => {
        const parser = new FrameParser(1024);
        assert.throws(() => parser.push(Buffer.concat([frame(TEXT, 'one'), frame(TEXT, 'two'), RESERVED_BITS])), (err: unknown) => {
            assert.ok(err instanceof FrameError);
            assert.equal(err.closeCode, 1002);
            assert.deepEqual(err.items, [{ kind: 'message', data: 'one' }, { kind: 'message', data: 'two' }]);
            return true;
        });
    });
});

describe('websocket(): bytes after the server closes', () => {
    for (const [label, tail] of [['reserved bits', RESERVED_BITS], ['a length over maxMessageSize', HUGE_LENGTH]] as const) {
        it(`a close followed by a frame with ${label}, in the same chunk, is still a clean end`, async (t) => {
            const server = await wsServer(t, accepting(p => {
                p.socket.write(Buffer.concat([frame(TEXT, 'hello'), frame(CLOSE, closePayload(1000, '')), tail]));
            }));
            const ws = await client(t).websocket(server.url());
            const got: unknown[] = [];
            for await (const message of ws) got.push(message);
            assert.deepEqual(got, ['hello']);
            assert.equal(ws.closeCode, 1000);
        });
    }

    it('a violation after complete messages in the same chunk delivers them, then fails', async (t) => {
        const server = await wsServer(t, accepting(p => {
            p.socket.write(Buffer.concat([frame(TEXT, 'one'), frame(TEXT, 'two'), RESERVED_BITS]));
        }));
        const ws = await client(t).websocket(server.url());
        const iterator = ws[Symbol.asyncIterator]();
        assert.deepEqual(await iterator.next(), { done: false, value: 'one' });
        assert.deepEqual(await iterator.next(), { done: false, value: 'two' });
        await assert.rejects(iterator.next(), { code: 'ERR_ULTRATON_WS_PROTOCOL' });
    });
});
