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
