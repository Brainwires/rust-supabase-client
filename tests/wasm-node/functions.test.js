const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createMockServer, MOCK_FUNCTION_RESPONSE } = require('./mock-server.js');

const API_KEY = 'test-anon-key';

describe('Functions client', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  function lastRequest(path) {
    const matches = mock.requestLog.filter((r) => r.path === path);
    return matches[matches.length - 1];
  }

  it('invoke with a JSON body resolves to the parsed JSON response', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    const result = await functions.invoke('hello', { body: { name: 'World' } });
    // Plain objects, like JSON.parse output.
    assert.ok(!(result instanceof Map), 'result is a plain object');
    assert.deepEqual(result, MOCK_FUNCTION_RESPONSE);
    functions.free();
    client.free();
  });

  it('invoke sends a JSON body as application/json', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    await functions.invoke('process', { body: { input: 42 } });

    const req = lastRequest('/functions/v1/process');
    assert.ok(req, 'request was logged');
    assert.equal(req.method, 'POST');
    assert.match(req.headers['content-type'], /application\/json/);
    assert.deepEqual(JSON.parse(req.body), { input: 42 });
    functions.free();
    client.free();
  });

  it('invoke sends a string body as text/plain', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    await functions.invoke('echo-text', { body: 'hello there' });

    const req = lastRequest('/functions/v1/echo-text');
    assert.ok(req, 'request was logged');
    assert.match(req.headers['content-type'], /text\/plain/);
    assert.equal(req.body, 'hello there');
    functions.free();
    client.free();
  });

  it('invoke sends a Uint8Array body as application/octet-stream', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    await functions.invoke('echo-bytes', { body: new TextEncoder().encode('raw-bytes') });

    const req = lastRequest('/functions/v1/echo-bytes');
    assert.ok(req, 'request was logged');
    assert.equal(req.headers['content-type'], 'application/octet-stream');
    assert.equal(req.body, 'raw-bytes');
    functions.free();
    client.free();
  });

  it('invoke without options sends no body', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    await functions.invoke('no-body');
    const req = lastRequest('/functions/v1/no-body');
    assert.ok(req, 'request was logged');
    assert.equal(req.body, '');
    functions.free();
    client.free();
  });

  it('invoke passes method, headers and region', async () => {
    mock.requestLog.length = 0;
    mock.setResponse('GET', '/functions/v1/', { status: 200, body: { via: 'get' } });
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    const result = await functions.invoke('status', {
      method: 'GET',
      headers: { 'x-custom': 'yes' },
      region: 'eu-west-1',
    });
    assert.deepEqual(result, { via: 'get' });

    const req = lastRequest('/functions/v1/status');
    assert.ok(req, 'request was logged');
    assert.equal(req.method, 'GET');
    assert.equal(req.headers['x-custom'], 'yes');
    assert.equal(req.headers['x-region'], 'eu-west-1');
    functions.free();
    client.free();
  });

  it('invoke rejects an unknown method with a TypeError-named Error', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    await assert.rejects(functions.invoke('hello', { method: 'FETCH' }), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.name, 'TypeError');
      return true;
    });
    functions.free();
    client.free();
  });

  it('text responses resolve to a string', async () => {
    const textMock = await createMockServer(API_KEY);
    textMock.setResponse('POST', '/functions/v1/', {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      body: 'plain answer',
    });
    const client = new WasmSupabaseClient(textMock.url, API_KEY);
    const functions = client.functions();
    const result = await functions.invoke('text');
    assert.equal(result, 'plain answer');
    functions.free();
    client.free();
    await textMock.close();
  });

  it('binary responses resolve to a Uint8Array', async () => {
    const binMock = await createMockServer(API_KEY);
    binMock.setResponse('POST', '/functions/v1/', {
      status: 200,
      headers: { 'Content-Type': 'application/octet-stream' },
      body: 'bytes!',
    });
    const client = new WasmSupabaseClient(binMock.url, API_KEY);
    const functions = client.functions();
    const result = await functions.invoke('bin');
    assert.ok(result instanceof Uint8Array, 'result is a Uint8Array');
    assert.equal(new TextDecoder().decode(result), 'bytes!');
    functions.free();
    client.free();
    await binMock.close();
  });

  it('server 500 rejects with a FunctionsHttpError carrying status', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('POST', '/functions/v1/', {
      status: 500,
      body: { message: 'Function crashed' },
    });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    const functions = client.functions();
    await assert.rejects(functions.invoke('broken', { body: { data: true } }), (err) => {
      assert.ok(err instanceof Error, 'rejects with an Error object');
      assert.equal(err.name, 'FunctionsHttpError');
      assert.equal(err.status, 500);
      return true;
    });
    functions.free();
    client.free();
    await errorMock.close();
  });

  it('setAuth and clearAuth override the bearer token', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const functions = client.functions();
    functions.setAuth('fn-custom-jwt');
    await functions.invoke('authed');
    assert.equal(lastRequest('/functions/v1/authed').headers['authorization'], 'Bearer fn-custom-jwt');

    functions.clearAuth();
    await functions.invoke('authed');
    assert.equal(lastRequest('/functions/v1/authed').headers['authorization'], `Bearer ${API_KEY}`);
    functions.free();
    client.free();
  });

  it('timeout option aborts a slow function invocation', async () => {
    const slowMock = await createMockServer(API_KEY);
    let timer;
    slowMock.setResponse('POST', '/functions/v1/slow', (_req, res) => {
      timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        }
      }, 2000);
    });
    const client = new WasmSupabaseClient(slowMock.url, API_KEY);
    const functions = client.functions();
    try {
      await assert.rejects(functions.invoke('slow', { timeout: 50 }), (err) => {
        assert.ok(err instanceof Error);
        assert.equal(err.name, 'FunctionsFetchError');
        return true;
      });
    } finally {
      clearTimeout(timer);
      functions.free();
      client.free();
      await slowMock.close();
    }
  });
});
