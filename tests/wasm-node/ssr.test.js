const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');

const {
  WasmSsrClient,
  validateNextRedirect,
  isSafeRelativePath,
  encodeCookiePayload,
  decodeCookiePayload,
  splitCookieChunks,
  readChunkedCookie,
} = require('../../pkg/node/supabase_client_wasm.js');
const { createMockServer, MOCK_SESSION, MOCK_USER } = require('./mock-server.js');

const API_KEY = 'test-anon-key';

describe('SSR cookie helpers & WasmSsrClient', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  it('validateNextRedirect and isSafeRelativePath block open-redirect attacks', () => {
    assert.equal(validateNextRedirect('/dashboard?tab=1#top', '/'), '/dashboard?tab=1#top');
    assert.equal(isSafeRelativePath('/settings'), true);

    for (const evil of [
      '',
      'https://evil.com',
      '//evil.com/phish',
      '/\\evil.com',
      'javascript:alert(1)',
      '/ok\r\nLocation: https://evil.com',
      'relative-without-slash',
    ]) {
      assert.equal(isSafeRelativePath(evil), false, `expected ${JSON.stringify(evil)} unsafe`);
      assert.equal(validateNextRedirect(evil, '/home'), '/home');
    }
    assert.equal(validateNextRedirect(null, '//evil.com'), '/');
  });

  it('encodeCookiePayload / decodeCookiePayload / splitCookieChunks / readChunkedCookie round-trip', () => {
    const payload = JSON.stringify({ access_token: 'x'.repeat(7000), refresh_token: 'rt' });
    const encoded = encodeCookiePayload(payload);
    assert.ok(encoded.startsWith('base64-'));
    assert.equal(decodeCookiePayload(encoded), payload);

    const chunks = splitCookieChunks('sb-test-auth-token', encoded);
    assert.ok(chunks.length >= 3);
    assert.equal(chunks[0].name, 'sb-test-auth-token.0');
    assert.equal(readChunkedCookie(chunks, 'sb-test-auth-token'), payload);
  });

  it('WasmSsrClient initializes from chunked cookies, verifies user, and builds HydrationSession without refresh_token', async () => {
    const rawSession = JSON.stringify({
      ...MOCK_SESSION,
      expires_at: Math.floor(Date.now() / 1000) + 3600,
    });
    const encoded = encodeCookiePayload(rawSession);
    const chunks = splitCookieChunks('sb-custom-auth', encoded, 120);
    const cookieHeader = chunks.map((c) => `${c.name}=${encodeURIComponent(c.value)}`).join('; ');

    const ssr = new WasmSsrClient(mock.url, API_KEY, cookieHeader, {
      devLocalhost: true,
      storageKey: 'sb-custom-auth',
    });
    try {
      const session = await ssr.initializeSession();
      assert.ok(session);
      assert.equal(session.access_token, MOCK_SESSION.access_token);

      const user = await ssr.verifiedUser();
      assert.equal(user.id, MOCK_USER.id);

      const safeHydration = await ssr.hydrationSession(false);
      assert.ok(safeHydration);
      assert.equal(safeHydration.user.id, MOCK_USER.id);
      assert.equal(safeHydration.access_token, undefined);
      assert.equal('refresh_token' in safeHydration, false);

      const withToken = await ssr.hydrationSession(true);
      assert.equal(withToken.access_token, MOCK_SESSION.access_token);

      // Underlying client carries the cookie-loaded session token for PostgREST queries.
      const client = ssr.client();
      assert.equal(client.getAccessToken(), MOCK_SESSION.access_token);
      client.free();
    } finally {
      ssr.free();
    }
  });

  it('WasmSsrClient signInWithPassword writes HttpOnly Set-Cookie headers into the jar', async () => {
    const ssr = new WasmSsrClient(mock.url, API_KEY, '', {
      devLocalhost: true,
      storageKey: 'sb-login-test',
    });
    try {
      const auth = ssr.auth();
      const session = await auth.signInWithPassword('test@example.com', 'password123');
      assert.equal(session.user.id, MOCK_USER.id);
      auth.free();

      const writes = ssr.cookieWrites();
      assert.ok(writes.length >= 1);
      assert.equal(writes[0].options.httpOnly, true);
      assert.equal(writes[0].options.secure, false);
      assert.equal(writes[0].options.sameSite, 'Lax');

      const headers = ssr.setCookieHeaders();
      assert.ok(headers.length >= 1);
      assert.ok(headers[0].includes('HttpOnly'));
      assert.ok(headers[0].includes('SameSite=Lax'));
    } finally {
      ssr.free();
    }
  });

  it('WasmSsrClient verifiedClaims() and handlePkceCallback() work end-to-end', async () => {
    // 1. verifiedClaims() with HS256-shaped JWT (falls back to GET /auth/v1/user)
    const b64url = (obj) =>
      Buffer.from(JSON.stringify(obj))
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const jwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({
      sub: MOCK_USER.id,
      email: MOCK_USER.email,
      exp,
    })}.c2ln`;
    const rawSession = JSON.stringify({ ...MOCK_SESSION, access_token: jwt, expires_at: exp });
    const cookieHeader = `sb-claims-test=${encodeCookiePayload(rawSession)}`;

    const ssr = new WasmSsrClient(mock.url, API_KEY, cookieHeader, {
      devLocalhost: true,
      storageKey: 'sb-claims-test',
    });
    try {
      await ssr.initializeSession();
      const verified = await ssr.verifiedClaims();
      assert.equal(verified.claims.email, MOCK_USER.email);
      assert.equal(verified.header.alg, 'HS256');
    } finally {
      ssr.free();
    }

    // 2. handlePkceCallback() exchanges code using PKCE verifier cookie and sanitizes next
    const verifierCookie = `sb-cb-test-code-verifier=${encodeCookiePayload(
      'verifier_secret_123456789012345678901234567890',
    )}`;
    const cbSsr = new WasmSsrClient(mock.url, API_KEY, verifierCookie, {
      devLocalhost: true,
      storageKey: 'sb-cb-test',
    });
    try {
      const outcome = await cbSsr.handlePkceCallback(
        { code: 'pkce-code-123', next: 'https://evil.example/steal' },
        '/dashboard',
      );
      assert.equal(outcome.redirectTo, '/dashboard');
      assert.equal(outcome.session.access_token, MOCK_SESSION.access_token);
      assert.ok(cbSsr.setCookieHeaders().length >= 1);
    } finally {
      cbSsr.free();
    }
  });
});
