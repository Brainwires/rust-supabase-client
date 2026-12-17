const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createMockServer, MOCK_SESSION, MOCK_USER, MOCK_AUTH_RESPONSE } = require('./mock-server.js');

const API_KEY = 'test-anon-key';
const BEARER_USER = `Bearer ${MOCK_SESSION.access_token}`;
const BEARER_ANON = `Bearer ${API_KEY}`;

/** A JWT-shaped token with the given payload (signature not checked here). */
function unsignedJwt(payload) {
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.c2ln`;
}

describe('Auth client', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  it('signUp returns auth response', async () => {
    const signupMock = await createMockServer(API_KEY);
    signupMock.setResponse('POST', '/auth/v1/signup', { status: 200, body: MOCK_AUTH_RESPONSE });

    const client = new WasmSupabaseClient(signupMock.url, API_KEY);
    const auth = client.auth();
    const resp = await auth.signUp('test@example.com', 'password123');
    assert.ok(resp);
    assert.ok(resp.user);
    assert.equal(resp.user.id, MOCK_USER.id);
    auth.free();
    client.free();
    await signupMock.close();
  });

  it('signInWithPassword returns session', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    const session = await auth.signInWithPassword('test@example.com', 'password123');
    assert.ok(session);
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    assert.equal(session.refresh_token, MOCK_SESSION.refresh_token);
    assert.equal(session.user.id, MOCK_USER.id);
    auth.free();
    client.free();
  });

  it('signInAnonymously returns session', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    // signInAnonymously POSTs to /auth/v1/signup with an empty body
    const session = await auth.signInAnonymously();
    assert.ok(session);
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    assert.equal(session.token_type, 'bearer');
    auth.free();
    client.free();
  });

  it('signInWithOtp resolves', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    await auth.signInWithOtp('test@example.com');
    auth.free();
    client.free();
  });

  it('getUser(token) returns user object', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    const user = await auth.getUser('mock-access-token');
    assert.ok(user);
    assert.equal(user.id, MOCK_USER.id);
    assert.equal(user.email, MOCK_USER.email);
    auth.free();
    client.free();
  });

  it('getUser() without a token uses the current session', async () => {
    const userMock = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(userMock.url, API_KEY);
    const auth = client.auth();
    await auth.signInWithPassword('test@example.com', 'password123');
    userMock.requestLog.length = 0;
    const user = await auth.getUser();
    assert.equal(user.id, MOCK_USER.id);
    const req = userMock.requestLog.find((r) => r.path === '/auth/v1/user');
    assert.ok(req, 'GET /auth/v1/user was sent');
    assert.equal(req.headers['authorization'], BEARER_USER);
    auth.free();
    client.free();
    await userMock.close();
  });

  it('getUser() without a session rejects with AuthSessionMissingError', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    await assert.rejects(auth.getUser(), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.name, 'AuthSessionMissingError');
      return true;
    });
    auth.free();
    client.free();
  });

  it('signOut resolves after signIn and clears the session', async () => {
    const signoutMock = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(signoutMock.url, API_KEY);
    const auth = client.auth();
    await auth.signInWithPassword('test@example.com', 'password123');
    assert.equal(client.getAccessToken(), MOCK_SESSION.access_token);
    await auth.signOut();
    assert.equal(await auth.getSession(), null);
    assert.equal(client.getAccessToken(), undefined);
    auth.free();
    client.free();
    await signoutMock.close();
  });

  it('resetPasswordForEmail resolves', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    await auth.resetPasswordForEmail('test@example.com');
    auth.free();
    client.free();
  });

  it('getSession returns null initially', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    const session = await auth.getSession();
    assert.equal(session, null);
    auth.free();
    client.free();
  });

  it('setSession validates the tokens with GET /user and stores the session', async () => {
    const userMock = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(userMock.url, API_KEY);
    const auth = client.auth();
    // An unexpired access token is checked with GET /user (supabase-js).
    const token = unsignedJwt({ sub: MOCK_USER.id, exp: Math.floor(Date.now() / 1000) + 3600 });
    const stored = await auth.setSession({ access_token: token, refresh_token: 'saved-refresh' });
    assert.equal(stored.access_token, token);
    assert.equal(stored.user.id, MOCK_USER.id);
    const req = userMock.requestLog.find((r) => r.path === '/auth/v1/user');
    assert.ok(req, 'GET /auth/v1/user was sent');
    assert.equal(req.headers['authorization'], `Bearer ${token}`);
    const session = await auth.getSession();
    assert.equal(session.access_token, token);
    assert.equal(session.refresh_token, 'saved-refresh');
    assert.equal(client.getAccessToken(), token);
    auth.free();
    client.free();
    await userMock.close();
  });

  it('setSession with an expired access token refreshes the session', async () => {
    const refreshMock = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(refreshMock.url, API_KEY);
    const auth = client.auth();
    const expired = unsignedJwt({ sub: MOCK_USER.id, exp: 1000 });
    const session = await auth.setSession({ access_token: expired, refresh_token: 'saved-refresh' });
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    const req = refreshMock.requestLog.find((r) => r.path === '/auth/v1/token');
    assert.ok(req, 'POST /auth/v1/token was sent');
    assert.equal(JSON.parse(req.body).refresh_token, 'saved-refresh');
    assert.equal(client.getAccessToken(), MOCK_SESSION.access_token);
    auth.free();
    client.free();
    await refreshMock.close();
  });

  it('setSession rejects a non-JWT access token with an AuthError', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    await assert.rejects(auth.setSession(MOCK_SESSION), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.name, 'AuthError');
      assert.match(err.message, /Invalid token/);
      return true;
    });
    assert.equal(await auth.getSession(), null);
    auth.free();
    client.free();
  });

  it('setSession rejects a malformed session with a TypeError-named Error', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const auth = client.auth();
    await assert.rejects(auth.setSession({ nope: true }), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.name, 'TypeError');
      return true;
    });
    auth.free();
    client.free();
  });

  it('invalid credentials rejects with an AuthApiError carrying status and code', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('POST', '/auth/v1/token', {
      status: 400,
      body: { msg: 'Invalid login credentials', error_code: 'invalid_credentials' },
    });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    const auth = client.auth();
    await assert.rejects(auth.signInWithPassword('wrong@test.com', 'badpass'), (err) => {
      assert.ok(err instanceof Error, 'rejects with an Error object');
      assert.equal(err.name, 'AuthApiError');
      assert.equal(err.status, 400);
      assert.equal(err.code, 'invalid_credentials');
      assert.match(err.message, /Invalid login credentials/);
      return true;
    });
    auth.free();
    client.free();
    await errorMock.close();
  });
});

describe('Shared session across services', () => {
  it('auth() returns handles to the same session', async () => {
    const m = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const first = client.auth();
    await first.signInWithPassword('test@example.com', 'password123');
    first.free();

    const second = client.auth();
    const session = await second.getSession();
    assert.ok(session, 'session survives between auth() calls');
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    second.free();
    client.free();
    await m.close();
  });

  it('after signIn, queries, storage, functions and graphql send the user JWT', async () => {
    const m = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const auth = client.auth();
    await auth.signInWithPassword('test@example.com', 'password123');

    m.requestLog.length = 0;
    await client.fromSelect('users', '*');
    const storage = client.storage();
    await storage.listBuckets();
    const functions = client.functions();
    await functions.invoke('hello', { body: { a: 1 } });
    const graphql = client.graphql();
    await graphql.execute('query { __typename }', null);

    for (const prefix of ['/rest/v1/', '/storage/v1/', '/functions/v1/', '/graphql/v1']) {
      const req = m.requestLog.find((r) => r.path.startsWith(prefix));
      assert.ok(req, `request to ${prefix} was sent`);
      assert.equal(req.headers['authorization'], BEARER_USER, `${prefix} uses the user JWT`);
      assert.equal(req.headers['apikey'], API_KEY, `${prefix} keeps the apikey`);
    }

    // Sign-out goes back to the anon key everywhere.
    await auth.signOut();
    m.requestLog.length = 0;
    await client.fromSelect('users', '*');
    await storage.listBuckets();
    for (const prefix of ['/rest/v1/', '/storage/v1/']) {
      const req = m.requestLog.find((r) => r.path.startsWith(prefix));
      assert.equal(req.headers['authorization'], BEARER_ANON, `${prefix} back to anon key`);
    }

    auth.free();
    storage.free();
    functions.free();
    graphql.free();
    client.free();
    await m.close();
  });

  it('setAccessToken applies to storage, functions and graphql', async () => {
    const m = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(m.url, API_KEY);
    // Handles created before the token is set still follow it.
    const storage = client.storage();
    const functions = client.functions();
    const graphql = client.graphql();
    client.setAccessToken('manual-jwt');

    m.requestLog.length = 0;
    await storage.listBuckets();
    await functions.invoke('hello');
    await graphql.execute('query { __typename }');
    await client.fromSelect('users', '*');
    for (const prefix of ['/rest/v1/', '/storage/v1/', '/functions/v1/', '/graphql/v1']) {
      const req = m.requestLog.find((r) => r.path.startsWith(prefix));
      assert.ok(req, `request to ${prefix} was sent`);
      assert.equal(req.headers['authorization'], 'Bearer manual-jwt', `${prefix} uses the token`);
    }

    storage.free();
    functions.free();
    graphql.free();
    client.free();
    await m.close();
  });
});

/**
 * Collect the events an auth client's `onAuthStateChange` delivers, with a
 * `waitFor(predicate)` that resolves once one matches (or fails after `ms`).
 */
function collectEvents(auth) {
  const events = [];
  const waiters = [];
  const sub = auth.onAuthStateChange((event, session) => {
    events.push({ event, session });
    for (const wake of waiters.splice(0)) wake();
  });
  return {
    events,
    sub,
    async waitFor(predicate, ms = 3000) {
      const deadline = Date.now() + ms;
      while (!events.some(predicate)) {
        if (Date.now() > deadline) {
          throw new Error(`timed out waiting for an event; got ${JSON.stringify(events.map((e) => e.event))}`);
        }
        await new Promise((resolve) => {
          waiters.push(resolve);
          setTimeout(resolve, 25);
        });
      }
      return events.find(predicate);
    },
  };
}

describe('Session persistence options (Node has no localStorage)', () => {
  it('the default is an in-memory session: two clients do not share it', async () => {
    const m = await createMockServer(API_KEY);
    const a = WasmSupabaseClient.withOptions(m.url, API_KEY, undefined);
    const authA = a.auth();
    await authA.signInWithPassword('test@example.com', 'password123');
    const b = new WasmSupabaseClient(m.url, API_KEY);
    const authB = b.auth();
    assert.equal(await authB.getSession(), null, 'no shared storage in Node');
    authA.free();
    authB.free();
    a.free();
    b.free();
    await m.close();
  });

  it('withOptions accepts persistSession: false, storageKey, crossTab and flowType', async () => {
    const m = await createMockServer(API_KEY);
    const client = WasmSupabaseClient.withOptions(m.url, API_KEY, {
      auth: { persistSession: false, storageKey: 'my-key', crossTab: false, flowType: 'pkce' },
    });
    const auth = client.auth();
    const session = await auth.signInWithPassword('test@example.com', 'password123');
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    // PKCE: the OAuth URL carries a code challenge.
    const url = await auth.getOAuthUrl('github');
    assert.match(url, /code_challenge=/);
    auth.free();
    client.free();
    await m.close();
  });

  it('withOptions({ auth: { persistSession: true } }) throws where there is no localStorage', async () => {
    assert.throws(
      () => WasmSupabaseClient.withOptions('https://example.supabase.co', API_KEY, { auth: { persistSession: true } }),
      (err) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /localStorage/);
        return true;
      },
    );
  });

  it('withOptions rejects an unknown flowType with a TypeError', async () => {
    assert.throws(
      () => WasmSupabaseClient.withOptions('https://example.supabase.co', API_KEY, { auth: { flowType: 'magic' } }),
      (err) => {
        assert.equal(err.name, 'TypeError');
        assert.match(err.message, /flowType/);
        return true;
      },
    );
  });
});

describe('onAuthStateChange, initialize, auto refresh', () => {
  it('delivers INITIAL_SESSION, then SIGNED_IN and SIGNED_OUT; unsubscribe stops it', async () => {
    const m = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const auth = client.auth();
    const collected = collectEvents(auth);

    const initial = await collected.waitFor((e) => e.event === 'INITIAL_SESSION');
    assert.equal(initial.session, null);

    await auth.signInWithPassword('test@example.com', 'password123');
    const signedIn = await collected.waitFor((e) => e.event === 'SIGNED_IN');
    assert.equal(signedIn.session.access_token, MOCK_SESSION.access_token);
    assert.equal(signedIn.session.user.id, MOCK_USER.id);

    await auth.signOut();
    const signedOut = await collected.waitFor((e) => e.event === 'SIGNED_OUT');
    assert.equal(signedOut.session, null);

    collected.sub.unsubscribe();
    const seen = collected.events.length;
    await auth.signInWithPassword('test@example.com', 'password123');
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(collected.events.length, seen, 'no events after unsubscribe');

    collected.sub.free();
    auth.free();
    client.free();
    await m.close();
  });

  it('a subscription created after sign-in starts with INITIAL_SESSION carrying the session', async () => {
    const m = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const auth = client.auth();
    await auth.signInWithPassword('test@example.com', 'password123');
    const collected = collectEvents(auth);
    const initial = await collected.waitFor((e) => e.event === 'INITIAL_SESSION');
    assert.equal(initial.session.access_token, MOCK_SESSION.access_token);
    collected.sub.free();
    auth.free();
    client.free();
    await m.close();
  });

  it('initialize() resolves null without a session and the session after sign-in', async () => {
    const m = await createMockServer(API_KEY);
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const auth = client.auth();
    assert.equal(await auth.initialize(), null);
    await auth.signInWithPassword('test@example.com', 'password123');
    const session = await auth.initialize();
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    auth.free();
    client.free();
    await m.close();
  });

  it('the background refresh runs by default (autoRefreshToken: true, supabase-js parity)', async () => {
    const client = new WasmSupabaseClient('https://example.supabase.co', API_KEY);
    const auth = client.auth();
    assert.equal(auth.isAutoRefreshRunning(), true);
    auth.stopAutoRefresh();
    assert.equal(auth.isAutoRefreshRunning(), false);
    auth.startAutoRefresh();
    assert.equal(auth.isAutoRefreshRunning(), true);
    // free() stops the loop (and its timer), so the process can exit.
    auth.free();
    client.free();
  });

  it('an unfreed client with the default background refresh does not keep a Node process alive', async () => {
    // auth-js unrefs its ticker; a child process that creates a client, starts
    // the loop (auth() with the default autoRefreshToken: true) and never frees
    // anything must still exit on its own.
    const { execFile } = require('node:child_process');
    const pkg = require.resolve('../../pkg/node/supabase_client_wasm.js');
    const script = `
      const { WasmSupabaseClient } = require(${JSON.stringify(pkg)});
      const client = new WasmSupabaseClient('https://example.supabase.co', 'anon');
      const auth = client.auth();
      if (!auth.isAutoRefreshRunning()) throw new Error('auto refresh not running');
      auth.startAutoRefresh();
      process.stdout.write('ready');
    `;
    const start = Date.now();
    const { code, stdout } = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['-e', script], { timeout: 10_000 }, (err, stdout, stderr) => {
        if (err && err.killed) reject(new Error(`child did not exit within 10 s (a live timer?)\n${stderr}`));
        else if (err) reject(new Error(`${err.message}\n${stderr}`));
        else resolve({ code: 0, stdout });
      });
    });
    assert.equal(code, 0);
    assert.equal(stdout, 'ready');
    assert.ok(Date.now() - start < 10_000, 'exited before the timeout');
  });

  it('autoRefreshToken: false leaves the background refresh off until startAutoRefresh()', async () => {
    const client = WasmSupabaseClient.withOptions('https://example.supabase.co', API_KEY, {
      auth: { autoRefreshToken: false },
    });
    const auth = client.auth();
    assert.equal(auth.isAutoRefreshRunning(), false);
    auth.startAutoRefresh();
    assert.equal(auth.isAutoRefreshRunning(), true);
    auth.stopAutoRefresh();
    auth.free();
    client.free();
  });
});

describe('Cross-tab sync over BroadcastChannel (two clients in one process)', () => {
  it('a sign-in in one client reaches another with the same storage key, without a request', async () => {
    const m = await createMockServer(API_KEY);
    const options = { auth: { crossTab: true, storageKey: 'sb-crosstab-test' } };
    const a = WasmSupabaseClient.withOptions(m.url, API_KEY, options);
    const b = WasmSupabaseClient.withOptions(m.url, API_KEY, options);
    const authA = a.auth();
    const authB = b.auth();
    const onB = collectEvents(authB);
    await onB.waitFor((e) => e.event === 'INITIAL_SESSION');

    await authA.signInWithPassword('test@example.com', 'password123');
    const signedIn = await onB.waitFor((e) => e.event === 'SIGNED_IN');
    assert.equal(signedIn.session.access_token, MOCK_SESSION.access_token);

    // B adopted the session: no request of its own, and its shared token
    // slot follows it.
    m.requestLog.length = 0;
    const session = await authB.getSession();
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    assert.equal(session.refresh_token, MOCK_SESSION.refresh_token);
    assert.equal(m.requestLog.length, 0, 'B made no request');
    assert.equal(b.getAccessToken(), MOCK_SESSION.access_token);

    // A sign-out in A signs B out too.
    await authA.signOut();
    const signedOut = await onB.waitFor((e) => e.event === 'SIGNED_OUT');
    assert.equal(signedOut.session, null);
    assert.equal(await authB.getSession(), null);
    assert.equal(b.getAccessToken(), undefined);

    onB.sub.free();
    authA.free();
    authB.free();
    a.free();
    b.free();
    await m.close();
  });

  it('a session set in one client (setSession) is adopted by the other, and the adopted event is not echoed back', async () => {
    const m = await createMockServer(API_KEY);
    const options = { auth: { crossTab: true, storageKey: 'sb-crosstab-echo' } };
    const a = WasmSupabaseClient.withOptions(m.url, API_KEY, options);
    const b = WasmSupabaseClient.withOptions(m.url, API_KEY, options);
    const authA = a.auth();
    const authB = b.auth();
    const onA = collectEvents(authA);
    const onB = collectEvents(authB);
    await onA.waitFor((e) => e.event === 'INITIAL_SESSION');
    await onB.waitFor((e) => e.event === 'INITIAL_SESSION');

    const token = unsignedJwt({ sub: MOCK_USER.id, exp: Math.floor(Date.now() / 1000) + 3600 });
    await authA.setSession({ access_token: token, refresh_token: 'saved-refresh' });
    const adopted = await onB.waitFor((e) => e.event === 'SIGNED_IN');
    assert.equal(adopted.session.access_token, token);

    // A hears its own SIGNED_IN exactly once: B does not post what it adopted.
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(onA.events.filter((e) => e.event === 'SIGNED_IN').length, 1);
    assert.equal(onB.events.filter((e) => e.event === 'SIGNED_IN').length, 1);

    onA.sub.free();
    onB.sub.free();
    authA.free();
    authB.free();
    a.free();
    b.free();
    await m.close();
  });

  it('clients with different storage keys do not sync', async () => {
    const m = await createMockServer(API_KEY);
    const a = WasmSupabaseClient.withOptions(m.url, API_KEY, { auth: { crossTab: true, storageKey: 'sb-key-a' } });
    const b = WasmSupabaseClient.withOptions(m.url, API_KEY, { auth: { crossTab: true, storageKey: 'sb-key-b' } });
    const authA = a.auth();
    const authB = b.auth();
    const onB = collectEvents(authB);
    await onB.waitFor((e) => e.event === 'INITIAL_SESSION');
    await authA.signInWithPassword('test@example.com', 'password123');
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.ok(!onB.events.some((e) => e.event === 'SIGNED_IN'), 'B heard nothing');
    assert.equal(await authB.getSession(), null);
    onB.sub.free();
    authA.free();
    authB.free();
    a.free();
    b.free();
    await m.close();
  });

  it('without crossTab a client does not listen', async () => {
    const m = await createMockServer(API_KEY);
    const a = WasmSupabaseClient.withOptions(m.url, API_KEY, { auth: { crossTab: true, storageKey: 'sb-key-c' } });
    const b = WasmSupabaseClient.withOptions(m.url, API_KEY, { auth: { storageKey: 'sb-key-c' } });
    const authA = a.auth();
    const authB = b.auth();
    const onB = collectEvents(authB);
    await onB.waitFor((e) => e.event === 'INITIAL_SESSION');
    await authA.signInWithPassword('test@example.com', 'password123');
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.ok(!onB.events.some((e) => e.event === 'SIGNED_IN'), 'B heard nothing');
    onB.sub.free();
    authA.free();
    authB.free();
    a.free();
    b.free();
    await m.close();
  });

  it('eager auth initialization in crossTab mode adopts a sign-in even before b.auth() is called', async () => {
    const m = await createMockServer(API_KEY);
    const options = { auth: { crossTab: true, storageKey: 'sb-eager-crosstab' } };
    const a = WasmSupabaseClient.withOptions(m.url, API_KEY, options);
    // Client B never calls b.auth(): eager initialization still wires up the
    // BroadcastChannel listener and shared access token slot.
    const b = WasmSupabaseClient.withOptions(m.url, API_KEY, options);
    const authA = a.auth();

    await authA.signInWithPassword('test@example.com', 'password123');
    const deadline = Date.now() + 3000;
    while (b.getAccessToken() !== MOCK_SESSION.access_token) {
      if (Date.now() > deadline) throw new Error('timed out waiting for client B to adopt token');
      await new Promise((r) => setTimeout(r, 15));
    }

    m.requestLog.length = 0;
    await b.fromSelect('users', '*');
    const req = m.requestLog.find((r) => r.path === '/rest/v1/users');
    assert.equal(req.headers['authorization'], BEARER_USER);

    authA.free();
    a.free();
    b.free();
    await m.close();
  });
});

describe('Auth parity methods (updateUser, verifyOtp, exchangeCodeForSession, options)', () => {
  it('updateUser sends PUT /auth/v1/user with session token and rejects when signed out', async () => {
    const m = await createMockServer(API_KEY);
    m.setResponse('PUT', '/auth/v1/user', {
      status: 200,
      body: { ...MOCK_USER, email: 'updated@example.com' },
    });
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const auth = client.auth();

    await assert.rejects(auth.updateUser({ email: 'updated@example.com' }), (err) => {
      assert.equal(err.name, 'AuthSessionMissingError');
      return true;
    });

    await auth.signInWithPassword('test@example.com', 'password123');
    m.requestLog.length = 0;
    const updated = await auth.updateUser(
      { email: 'updated@example.com', data: { name: 'Updated' } },
      { emailRedirectTo: 'https://app.example.com/confirmed' },
    );
    assert.equal(updated.email, 'updated@example.com');
    const req = m.requestLog.find((r) => r.method === 'PUT' && r.path === '/auth/v1/user');
    assert.ok(req);
    assert.equal(req.headers['authorization'], BEARER_USER);
    assert.match(req.query, /redirect_to=https%3A%2F%2Fapp\.example\.com%2Fconfirmed/);
    assert.deepEqual(JSON.parse(req.body), {
      email: 'updated@example.com',
      data: { name: 'Updated' },
    });

    auth.free();
    client.free();
    await m.close();
  });

  it('verifyOtp verifies an email OTP and stores the session', async () => {
    const m = await createMockServer(API_KEY);
    m.setResponse('POST', '/auth/v1/verify', { status: 200, body: MOCK_SESSION });
    const client = new WasmSupabaseClient(m.url, API_KEY);
    const auth = client.auth();

    const session = await auth.verifyOtp(
      { email: 'test@example.com', token: '123456', type: 'email' },
      { redirectTo: 'https://app.example.com/done' },
    );
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    assert.equal(client.getAccessToken(), MOCK_SESSION.access_token);
    const req = m.requestLog.find((r) => r.method === 'POST' && r.path === '/auth/v1/verify');
    assert.ok(req);
    assert.match(req.query, /redirect_to=/);
    assert.equal(JSON.parse(req.body).token, '123456');

    auth.free();
    client.free();
    await m.close();
  });

  it('getOAuthUrl forwards redirectTo/scopes and exchangeCodeForSession exchanges PKCE code', async () => {
    const m = await createMockServer(API_KEY);
    const client = WasmSupabaseClient.withOptions(m.url, API_KEY, {
      auth: { flowType: 'pkce' },
    });
    const auth = client.auth();

    const url = await auth.getOAuthUrl('github', {
      redirectTo: 'https://app.example.com/cb',
      scopes: 'repo read:user',
    });
    assert.match(url, /redirect_to=https%3A%2F%2Fapp\.example\.com%2Fcb/);
    assert.match(url, /scopes=repo\+read%3Auser|scopes=repo%20read%3Auser/);
    assert.match(url, /code_challenge=/);

    const session = await auth.exchangeCodeForSession('pkce-auth-code');
    assert.equal(session.access_token, MOCK_SESSION.access_token);
    const req = m.requestLog.find((r) => r.path === '/auth/v1/token');
    assert.ok(req);
    assert.match(req.query, /grant_type=pkce/);
    const body = JSON.parse(req.body);
    assert.equal(body.auth_code, 'pkce-auth-code');
    assert.ok(body.code_verifier && body.code_verifier.length > 10);

    await auth.resetPasswordForEmail('test@example.com', {
      redirectTo: 'https://app.example.com/reset',
    });
    const recoverReq = m.requestLog.find((r) => r.path === '/auth/v1/recover');
    assert.ok(recoverReq);
    assert.match(recoverReq.query, /redirect_to=https%3A%2F%2Fapp\.example\.com%2Freset/);

    auth.free();
    client.free();
    await m.close();
  });

  it('refreshSession and handleRedirectUrl cover refresh and redirect outcomes', async () => {
    const m = await createMockServer(API_KEY);
    const refreshedSession = {
      ...MOCK_SESSION,
      access_token: 'refreshed-access-token',
      refresh_token: 'refreshed-refresh-token',
    };
    m.setResponse('POST', '/auth/v1/token', (req, res) => {
      const body = req.url.includes('grant_type=refresh_token') ? refreshedSession : MOCK_SESSION;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    });

    const client = WasmSupabaseClient.withOptions(m.url, API_KEY, {
      auth: { flowType: 'pkce' },
    });
    const auth = client.auth();
    try {
      await auth.signInWithPassword('test@example.com', 'password123');
      const refreshed = await auth.refreshSession();
      assert.equal(refreshed.access_token, 'refreshed-access-token');
      assert.equal(client.getAccessToken(), 'refreshed-access-token');

      // Non-auth URL -> not_auth_redirect
      const ignored = await auth.handleRedirectUrl('https://app.example.com/about');
      assert.equal(ignored.outcome, 'not_auth_redirect');

      // PKCE redirect URL -> exchanges code for session
      await auth.getOAuthUrl('github');
      const pkce = await auth.handleRedirectUrl('https://app.example.com/cb?code=cb-code-1');
      assert.equal(pkce.outcome, 'session');
      assert.equal(pkce.session.access_token, MOCK_SESSION.access_token);
    } finally {
      auth.free();
      client.free();
      await m.close();
    }
  });
});
