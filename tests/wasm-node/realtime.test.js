const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');

const TEST_URL = 'http://127.0.0.1:9999';
const TEST_KEY = 'test-anon-key';

describe('Realtime client', () => {
  it('isConnected returns false before connect', () => {
    const client = new WasmSupabaseClient(TEST_URL, TEST_KEY);
    const realtime = client.realtime();
    assert.equal(realtime.isConnected(), false);
    realtime.free();
    client.free();
  });

  it('connect rejects when server unavailable', async () => {
    // Use a URL where no WebSocket server is running
    const client = new WasmSupabaseClient('http://127.0.0.1:1', TEST_KEY);
    const realtime = client.realtime();
    await assert.rejects(realtime.connect(), (err) => {
      assert.ok(err instanceof Error, 'rejects with an Error object');
      assert.equal(err.name, 'RealtimeError');
      return true;
    });
    realtime.free();
    client.free();
  });

  it('disconnect during a connect tears down the half-open socket', async () => {
    // A TCP server that accepts the connection but never answers the
    // WebSocket upgrade, so the connect stays in flight.
    const sockets = [];
    let accepted;
    const acceptedP = new Promise((resolve) => { accepted = resolve; });
    const server = net.createServer((socket) => {
      sockets.push(socket);
      socket.on('error', () => {});
      accepted(socket);
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    try {
      const client = new WasmSupabaseClient(`http://127.0.0.1:${port}`, TEST_KEY);
      const realtime = client.realtime();
      const connecting = realtime.connect();
      const socket = await acceptedP;
      const closed = new Promise((resolve) => socket.on('close', resolve));

      await realtime.disconnect();
      // The abandoned connect reports the disconnect...
      await assert.rejects(connecting, (err) => {
        assert.equal(err.name, 'RealtimeError');
        return true;
      });
      assert.equal(realtime.isConnected(), false);
      // ...and the client closes the half-open socket instead of leaking it
      // (and its event handlers) until the process exits.
      let timer;
      const timedOut = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('socket not closed after disconnect')), 5000);
      });
      try {
        await Promise.race([closed, timedOut]);
      } finally {
        clearTimeout(timer);
      }
      realtime.free();
      client.free();
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('realtime() returns handles to the same client', () => {
    const client = new WasmSupabaseClient(TEST_URL, TEST_KEY);
    const a = client.realtime();
    const b = client.realtime();
    assert.equal(a.isConnected(), false);
    assert.equal(b.isConnected(), false);
    a.free();
    b.free();
    client.free();
  });
});
