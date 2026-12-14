// Happy-path realtime tests: the wasm transport (web_sys::WebSocket on
// Node's global WebSocket) against a working Phoenix WebSocket server
// (phoenix-mock-server.js).
//
// The JS API of WasmRealtimeClient is connect / disconnect / isConnected /
// setAuth (no channels), so these cover the connection lifecycle: the
// upgrade URL, connect, idempotent connect, clean client close, reconnect
// after a client disconnect, and server-initiated close -> automatic
// reconnect.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createPhoenixMockServer } = require('./phoenix-mock-server.js');

const TEST_KEY = 'test-anon-key';

/**
 * Wait until `cond()` is true, re-checking every few ms; fails after
 * `timeoutMs`. For the client's synchronous `isConnected()`, which has no
 * event to await (the server-side events are awaited directly).
 */
async function until(label, cond, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe('Realtime client against a Phoenix server', () => {
  let mock;
  let client;
  let realtime;

  beforeEach(async () => {
    mock = await createPhoenixMockServer();
    client = new WasmSupabaseClient(mock.url, TEST_KEY);
    realtime = client.realtime();
  });

  afterEach(async () => {
    try {
      await realtime.disconnect();
    } catch {
      // already disconnected
    }
    realtime.free();
    client.free();
    await mock.close();
  });

  it('connects to /realtime/v1/websocket with apikey and vsn', async () => {
    const accepted = mock.nextConnection(0);
    await realtime.connect();
    const conn = await accepted;

    assert.equal(realtime.isConnected(), true);
    assert.equal(conn.query.apikey, TEST_KEY);
    assert.equal(conn.query.vsn, '1.0.0');
    assert.equal(conn.closed, false);
    assert.equal(mock.connections.length, 1);
  });

  it('a second connect while open is a no-op on the same socket', async () => {
    await realtime.connect();
    await realtime.connect();
    // Another handle to the same client shares the connection.
    const other = client.realtime();
    try {
      await other.connect();
      assert.equal(other.isConnected(), true);
    } finally {
      other.free();
    }
    assert.equal(mock.connections.length, 1);
    assert.equal(mock.connections[0].closed, false);
  });

  it('disconnect closes the socket cleanly and connect opens a new one', async () => {
    await realtime.connect();
    const first = await mock.nextConnection(0);

    await realtime.disconnect();
    assert.equal(realtime.isConnected(), false);
    const code = await mock.nextClose(first);
    // A client close() with no code arrives as 1005 (no status) at the server.
    assert.ok(code === 1000 || code === 1005, `clean close code, got ${code}`);
    // No channels were joined: the client sent nothing but (possibly) heartbeats.
    assert.deepEqual(
      mock.frames.filter((f) => f.msg.event !== 'heartbeat'),
      [],
    );

    await realtime.connect();
    const second = await mock.nextConnection(1);
    assert.equal(realtime.isConnected(), true);
    assert.equal(second.closed, false);
    // The disconnect stopped reconnects: no third socket shows up.
    assert.equal(mock.connections.length, 2);
  });

  it('reconnects after a server-initiated close', async () => {
    await realtime.connect();
    const first = await mock.nextConnection(0);

    const reconnected = mock.nextConnection(1);
    mock.closeConnection(first, 1000);
    await mock.nextClose(first);

    // The first backoff interval (1 s by default) elapses, then a new socket.
    const second = await reconnected;
    await until('isConnected after reconnect', () => realtime.isConnected());
    assert.equal(second.query.apikey, TEST_KEY);
    assert.equal(second.closed, false);

    // The reconnected socket is the live one: a disconnect closes it.
    await realtime.disconnect();
    assert.equal(realtime.isConnected(), false);
    await mock.nextClose(second);
    assert.equal(mock.connections.length, 2);
  });
});
