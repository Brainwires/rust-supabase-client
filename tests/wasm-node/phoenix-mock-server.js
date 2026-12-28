// A mock Supabase Realtime (protocol 2.0.0: Phoenix V2 JSON arrays and the
// binary user broadcast frame) WebSocket server for the wasm Node tests,
// built on `ws`. Frames are arrays on the wire and objects
// ({join_ref, ref, topic, event, payload}) everywhere else in this file.
//
// Speaks the frames the Rust client sends and expects (see
// crates/supabase-client-realtime/src/protocol.rs and machine/):
//   heartbeat     (topic "phoenix") -> phx_reply ok
//   phx_join      -> phx_reply ok {postgres_changes: []}, then, if the join
//                    config enables presence, a presence_state holding one
//                    peer (PRESENCE_PEER)
//   broadcast     -> phx_reply ok when the join config asked for acks
//                    (config.broadcast.ack), else nothing; then the magic
//                    events below
//   presence      -> track: phx_reply ok, then a presence_diff joining the
//                    join's presence key (config.presence.key, else "anon")
//                    with the tracked payload; untrack: phx_reply ok, then a
//                    presence_diff leaving it
//   access_token  -> recorded only (Supabase Realtime does not reply)
//   phx_leave     -> phx_reply ok, then phx_close
//
// Magic broadcast events, so a client test that cannot reach the server
// (a wasm32 test) can still make it push or close:
//   mock:echo     -> pushes a broadcast `mock:echoed` with the same payload
//   mock:binary   -> pushes a binary user broadcast `mock:echoed` with the
//                    same payload and the metadata {id: "mock"}, as the
//                    server sends a database or HTTP broadcast
//   mock:frames   -> pushes a broadcast `mock:frames` whose payload is
//                    {events: [{topic, event}, ...]}: every frame this
//                    connection received before this one (heartbeats left
//                    out), plus {connection: <index>, heartbeats: <count>}
//   mock:close    -> closes the socket (code 1000) after the ack
//   mock:heartbeats {count: n}
//                 -> pushes the `mock:frames` reply (above) once this
//                    connection has received n heartbeats (at once if it
//                    already has), so a test waits on heartbeats by event
//
// Everything the server receives is recorded in `frames`; tests wait on
// events (`nextConnection`, `nextFrame`, `nextClose`) rather than sleeping.
//
// CLI (used by `make wasm-test-realtime-transport`):
//   node phoenix-mock-server.js --url-file <path>
// listens on an ephemeral 127.0.0.1 port, writes its base URL to <path>
// (atomically, once listening) and runs until SIGTERM / SIGINT.

const http = require('node:http');
const { WebSocketServer } = require('ws');

const WS_PATH = '/realtime/v1/websocket';

/** The peer every presence-enabled join finds in its presence_state. */
const PRESENCE_PEER = { key: 'mock-peer', meta: { phx_ref: 'peer-ref-1', name: 'peer' } };

/**
 * Start the mock on an ephemeral 127.0.0.1 port.
 * @returns {Promise<{
 *   url: string,
 *   connections: Array,
 *   frames: Array,
 *   nextConnection: Function,
 *   nextFrame: Function,
 *   nextClose: Function,
 *   push: Function,
 *   close: Function,
 * }>}
 */
async function createPhoenixMockServer({ log } = {}) {
  const server = http.createServer((req, res) => {
    res.writeHead(404);
    res.end();
  });
  const wss = new WebSocketServer({ noServer: true });

  /** Every accepted connection: { id, socket, url, query, closed, closeCode }. */
  const connections = [];
  /** Every frame received: { conn, msg } (msg is the parsed JSON). */
  const frames = [];
  const waiters = [];

  function notify() {
    for (const w of [...waiters]) {
      const value = w.check();
      if (value !== undefined) {
        waiters.splice(waiters.indexOf(w), 1);
        clearTimeout(w.timer);
        w.resolve(value);
      }
    }
  }

  /**
   * Resolve with `check()`'s first non-undefined result, re-evaluated on
   * every server event; reject after `timeoutMs`.
   */
  function waitFor(label, check, timeoutMs = 5000) {
    const now = check();
    if (now !== undefined) return Promise.resolve(now);
    return new Promise((resolve, reject) => {
      const w = { check, resolve };
      w.timer = setTimeout(() => {
        waiters.splice(waiters.indexOf(w), 1);
        reject(new Error(`mock realtime: timed out waiting for ${label}`));
      }, timeoutMs);
      waiters.push(w);
    });
  }

  function send(conn, msg) {
    conn.socket.send(JSON.stringify([msg.join_ref ?? null, msg.ref ?? null, msg.topic, msg.event, msg.payload]));
  }

  /** Send a binary user broadcast frame (kind 4, JSON payload). */
  function sendUserBroadcast(conn, topic, event, payload, meta) {
    const parts = [topic, event, meta ? JSON.stringify(meta) : '', JSON.stringify(payload)].map((p) => Buffer.from(p));
    const header = Buffer.from([4, parts[0].length, parts[1].length, parts[2].length, 1]);
    conn.socket.send(Buffer.concat([header, ...parts]), { binary: true });
  }

  function reply(conn, msg, status, response = {}) {
    send(conn, {
      topic: msg.topic,
      event: 'phx_reply',
      payload: { status, response },
      ref: msg.ref,
      join_ref: msg.join_ref ?? null,
    });
  }

  /** Joined channels per connection: topic -> { joinRef, config }. */
  function handle(conn, msg) {
    switch (msg.event) {
      case 'heartbeat':
        reply(conn, msg, 'ok');
        conn.heartbeats += 1;
        for (const w of conn.heartbeatWaiters.filter((w) => conn.heartbeats >= w.count)) {
          conn.heartbeatWaiters.splice(conn.heartbeatWaiters.indexOf(w), 1);
          w.fire();
        }
        break;
      case 'phx_join': {
        const config = (msg.payload && msg.payload.config) || {};
        conn.channels.set(msg.topic, { joinRef: msg.join_ref ?? msg.ref, config });
        const pgChanges = Array.isArray(config.postgres_changes)
          ? config.postgres_changes.map((f, idx) => ({ id: idx + 1, ...f }))
          : [];
        reply(conn, msg, 'ok', { postgres_changes: pgChanges });
        if (config.presence && config.presence.enabled) {
          send(conn, {
            topic: msg.topic,
            event: 'presence_state',
            payload: { [PRESENCE_PEER.key]: { metas: [PRESENCE_PEER.meta] } },
            ref: null,
            join_ref: msg.join_ref ?? msg.ref,
          });
        }
        break;
      }
      case 'broadcast': {
        const ch = conn.channels.get(msg.topic);
        if (ch && ch.config.broadcast && ch.config.broadcast.ack) reply(conn, msg, 'ok');
        const inner = msg.payload || {};
        const pushBroadcast = (event, payload) =>
          send(conn, {
            topic: msg.topic,
            event: 'broadcast',
            payload: { type: 'broadcast', event, payload },
            ref: null,
            join_ref: msg.join_ref ?? null,
          });
        const framesReport = () => {
          const events = frames
            .filter((f) => f.conn === conn.id && f.msg !== msg && f.msg.event !== 'heartbeat')
            .map((f) => ({ topic: f.msg.topic, event: f.msg.event }));
          return { connection: conn.id, events, heartbeats: conn.heartbeats };
        };
        if (inner.event === 'mock:echo') {
          pushBroadcast('mock:echoed', inner.payload ?? {});
        } else if (inner.event === 'mock:binary') {
          sendUserBroadcast(conn, msg.topic, 'mock:echoed', inner.payload ?? {}, { id: 'mock' });
        } else if (inner.event === 'mock:frames') {
          pushBroadcast('mock:frames', framesReport());
        } else if (inner.event === 'mock:heartbeats') {
          const count = (inner.payload && inner.payload.count) || 1;
          const fire = () => pushBroadcast('mock:frames', framesReport());
          if (conn.heartbeats >= count) fire();
          else conn.heartbeatWaiters.push({ count, fire });
        } else if (inner.event === 'mock:close') {
          conn.socket.close(1000);
        }
        break;
      }
      case 'presence': {
        const ch = conn.channels.get(msg.topic);
        reply(conn, msg, 'ok');
        if (!ch) break;
        const key = (ch.config.presence && ch.config.presence.key) || 'anon';
        const inner = msg.payload || {};
        if (inner.event === 'track') {
          ch.presenceRef = `ref-${conn.id}-${msg.ref}`;
          const meta = { ...(inner.payload || {}), phx_ref: ch.presenceRef };
          ch.presenceMeta = meta;
          send(conn, {
            topic: msg.topic,
            event: 'presence_diff',
            payload: { joins: { [key]: { metas: [meta] } }, leaves: {} },
            ref: null,
            join_ref: ch.joinRef,
          });
        } else if (inner.event === 'untrack' && ch.presenceMeta) {
          send(conn, {
            topic: msg.topic,
            event: 'presence_diff',
            payload: { joins: {}, leaves: { [key]: { metas: [ch.presenceMeta] } } },
            ref: null,
            join_ref: ch.joinRef,
          });
          ch.presenceMeta = null;
        }
        break;
      }
      case 'phx_leave':
        reply(conn, msg, 'ok');
        conn.channels.delete(msg.topic);
        send(conn, {
          topic: msg.topic,
          event: 'phx_close',
          payload: {},
          ref: msg.ref,
          join_ref: msg.join_ref ?? null,
        });
        break;
      default:
        // access_token, presence track/untrack, ...: recorded only.
        break;
    }
  }

  server.on('upgrade', (req, socket, head) => {
    const parsed = new URL(req.url, 'http://127.0.0.1');
    if (parsed.pathname !== WS_PATH) {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      const conn = {
        id: connections.length,
        socket: ws,
        url: req.url,
        query: Object.fromEntries(parsed.searchParams),
        channels: new Map(),
        heartbeats: 0,
        heartbeatWaiters: [],
        closed: false,
        closeCode: null,
      };
      connections.push(conn);
      if (log) log(`conn #${conn.id} open ${req.url}`);
      ws.on('message', (data, isBinary) => {
        if (isBinary) return;
        let msg;
        try {
          const [join_ref, ref, topic, event, payload] = JSON.parse(data.toString());
          msg = { join_ref, ref, topic, event, payload };
        } catch {
          return;
        }
        frames.push({ conn: conn.id, msg });
        if (log && msg.event !== 'heartbeat') log(`conn #${conn.id} <- ${msg.event} ${msg.topic}`);
        handle(conn, msg);
        notify();
      });
      ws.on('close', (code) => {
        if (log) log(`conn #${conn.id} closed (${code})`);
        conn.closed = true;
        conn.closeCode = code;
        notify();
      });
      ws.on('error', () => {});
      notify();
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  return {
    url: `http://127.0.0.1:${port}`,
    connections,
    frames,

    /** The connection with index `index` (default: the next new one). */
    nextConnection(index = connections.length, timeoutMs) {
      return waitFor(`connection #${index}`, () => connections[index], timeoutMs);
    },

    /** The first recorded frame at or after `from` matching `pred`. */
    nextFrame(pred, from = 0, timeoutMs) {
      return waitFor(
        'a matching frame',
        () => frames.slice(from).find((f) => pred(f.msg, f.conn)),
        timeoutMs,
      );
    },

    /** Resolves with the close code once `conn` is closed. */
    nextClose(conn, timeoutMs) {
      return waitFor(`close of connection #${conn.id}`, () => (conn.closed ? conn.closeCode : undefined), timeoutMs);
    },

    /** Push a raw Phoenix frame to `conn`. */
    push(conn, msg) {
      send(conn, msg);
    },

    /** Server-initiated close of `conn` (a close frame, code 1000 by default). */
    closeConnection(conn, code = 1000) {
      conn.socket.close(code);
    },

    async close() {
      for (const w of waiters.splice(0)) clearTimeout(w.timer);
      for (const c of connections) c.socket.terminate();
      wss.close();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

module.exports = { createPhoenixMockServer, PRESENCE_PEER };

if (require.main === module) {
  const fs = require('node:fs');
  const args = process.argv.slice(2);
  const at = args.indexOf('--url-file');
  const urlFile = at >= 0 ? args[at + 1] : null;
  const log = (line) => process.stderr.write(`[phoenix-mock] ${line}\n`);
  createPhoenixMockServer({ log: process.env.PHOENIX_MOCK_QUIET ? null : log }).then((mock) => {
    if (urlFile) {
      fs.writeFileSync(`${urlFile}.tmp`, mock.url);
      fs.renameSync(`${urlFile}.tmp`, urlFile);
    }
    log(`listening on ${mock.url}`);
    const stop = () => mock.close().then(() => process.exit(0));
    process.on('SIGTERM', stop);
    process.on('SIGINT', stop);
  });
}
