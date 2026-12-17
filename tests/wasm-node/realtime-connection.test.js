// Happy-path realtime tests: the wasm transport (web_sys::WebSocket on
// Node's global WebSocket) against a working Phoenix WebSocket server
// (phoenix-mock-server.js).

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createPhoenixMockServer, PRESENCE_PEER } = require('./phoenix-mock-server.js');
const { createMockServer } = require('./mock-server.js');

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

  it('channel subscribe, broadcast echo, status callback, channels() and removeChannel()', async () => {
    const statuses = [];
    const received = [];

    const builder = realtime.channel('room-chat', {
      config: { broadcast: { ack: true, self: true } },
    });
    builder.onBroadcast('mock:echoed', (payload) => received.push(payload));
    const ch = await builder.subscribe((status, err) => statuses.push({ status, err }));
    builder.free();

    assert.equal(ch.name(), 'room-chat');
    assert.equal(ch.topic(), 'realtime:room-chat');
    assert.equal(await ch.state(), 'joined');

    await until('SUBSCRIBED status callback', () => statuses.some((s) => s.status === 'SUBSCRIBED'));
    assert.equal(statuses[0].err, null);

    const listed = realtime.channels();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].topic(), 'realtime:room-chat');
    listed.forEach((c) => c.free());

    await ch.sendBroadcast('mock:echo', { hello: 'wasm', n: 42 });
    await until('broadcast echo received', () => received.length === 1);
    assert.deepEqual(received[0], { hello: 'wasm', n: 42 });

    await ch.updateAccessToken('refreshed-jwt');
    const tokenFrame = await mock.nextFrame((m) => m.event === 'access_token' && m.topic === 'realtime:room-chat');
    assert.equal(tokenFrame.msg.payload.access_token, 'refreshed-jwt');

    await realtime.setAuth('client-jwt');
    await realtime.clearAuth();

    await realtime.removeChannel(ch);
    assert.equal(await ch.state(), 'closed');
    assert.equal(realtime.channels().length, 0);
    await until('CLOSED status callback', () => statuses.some((s) => s.status === 'CLOSED'));
    ch.free();
  });

  it('channel presence sync, track, join, untrack, leave and presenceState()', async () => {
    const syncs = [];
    const joins = [];
    const leaves = [];

    const ch = await realtime
      .channel('room-presence', { config: { presence: { key: 'me' } } })
      .onPresenceSync((state) => syncs.push(state))
      .onPresenceJoin((key, metas) => joins.push({ key, metas }))
      .onPresenceLeave((key, metas) => leaves.push({ key, metas }))
      .subscribe();

    await until('initial presence sync', () => syncs.length >= 1);
    const initial = await ch.presenceState();
    assert.ok(initial[PRESENCE_PEER.key], 'peer present in initial presenceState');

    await ch.track({ status: 'online' });
    await until('presence join for me', () => joins.some((j) => j.key === 'me'));
    const afterTrack = await ch.presenceState();
    assert.ok(afterTrack['me'], 'tracked user present in presenceState');
    assert.equal(afterTrack['me'][0].status, 'online');

    await ch.untrack();
    await until('presence leave for me', () => leaves.some((l) => l.key === 'me'));
    const afterUntrack = await ch.presenceState();
    assert.equal(afterUntrack['me'], undefined);

    await realtime.removeAllChannels();
    assert.equal(realtime.channels().length, 0);
    ch.free();
  });

  it('channel onPostgresChanges receives server change events', async () => {
    const changes = [];
    const ch = await realtime
      .channel('room-db')
      .onPostgresChanges({ event: 'INSERT', schema: 'public', table: 'messages' }, (payload) => {
        changes.push(payload);
      })
      .subscribe();

    const conn = await mock.nextConnection(0);
    const joinFrame = await mock.nextFrame((m) => m.event === 'phx_join' && m.topic === 'realtime:room-db');
    assert.equal(joinFrame.msg.payload.config.postgres_changes[0].table, 'messages');

    // Push a postgres_changes message from the mock server.
    mock.push(conn, {
      topic: 'realtime:room-db',
      event: 'postgres_changes',
      payload: {
        data: {
          schema: 'public',
          table: 'messages',
          type: 'INSERT',
          commit_timestamp: '2026-01-01T00:00:00Z',
          columns: [{ name: 'id', type: 'int4' }, { name: 'body', type: 'text' }],
          record: { id: 7, body: 'hi from pg' },
        },
        ids: [1],
      },
      ref: null,
      join_ref: joinFrame.msg.join_ref ?? joinFrame.msg.ref,
    });

    await until('postgres_changes callback fired', () => changes.length === 1);
    assert.equal(changes[0].table, 'messages');
    assert.equal(changes[0].type, 'INSERT');
    assert.deepEqual(changes[0].record, { id: 7, body: 'hi from pg' });

    await ch.unsubscribe();
    ch.free();
  });

  it('HTTP broadcast() and channel.httpSend() POST to /realtime/v1/api/broadcast', async () => {
    const httpMock = await createMockServer(TEST_KEY);
    httpMock.setResponse('POST', '/realtime/v1/api/broadcast', { status: 202, body: {} });
    const httpClient = new WasmSupabaseClient(httpMock.url, TEST_KEY);
    const httpRealtime = httpClient.realtime();
    try {
      await httpRealtime.broadcast('announcements', 'ping', { ok: true });
      const req = httpMock.requestLog.find((r) => r.path === '/realtime/v1/api/broadcast');
      assert.ok(req, 'POST /realtime/v1/api/broadcast sent');
      const body = JSON.parse(req.body);
      assert.equal(body.messages[0].topic, 'announcements');
      assert.equal(body.messages[0].event, 'ping');
      assert.deepEqual(body.messages[0].payload, { ok: true });
    } finally {
      httpRealtime.free();
      httpClient.free();
      await httpMock.close();
    }
  });

  it('postgresChangesOptions, onSystem, notifyForeground, and notifyNetworkAvailable work end-to-end', async () => {
    const sysPayloads = [];
    const ch = await realtime
      .channel('room-pg-wait', {
        config: {
          postgresChangesOptions: { wait: true, timeout: 7500 },
        },
      })
      .onPostgresChanges({ event: 'INSERT', schema: 'public', table: 'todos' }, () => {})
      .onSystem((payload) => sysPayloads.push(payload))
      .subscribe();

    const conn = await mock.nextConnection(0);
    const joinFrame = await mock.nextFrame(
      (m) => m.event === 'phx_join' && m.topic === 'realtime:room-pg-wait',
    );
    assert.deepEqual(joinFrame.msg.payload.config.postgres_changes_options, {
      wait: true,
      timeout: 7500,
    });

    // Push a system frame and verify onSystem callback fires.
    mock.push(conn, {
      topic: 'realtime:room-pg-wait',
      event: 'system',
      payload: { status: 'ok', message: 'Subscribed to PostgreSQL' },
      ref: null,
      join_ref: joinFrame.msg.join_ref ?? joinFrame.msg.ref,
    });
    await until('onSystem callback fired', () => sysPayloads.length === 1);
    assert.equal(sysPayloads[0].status, 'ok');

    // Lifecycle wake hints do not throw and are callable on a live client.
    await realtime.notifyForeground();
    await realtime.notifyNetworkAvailable();

    await ch.unsubscribe();
    ch.free();
  });
});
