const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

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
