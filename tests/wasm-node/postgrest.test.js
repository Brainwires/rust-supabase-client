const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createMockServer, MOCK_ROWS } = require('./mock-server.js');

const API_KEY = 'test-anon-key';

describe('PostgREST CRUD', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  it('fromSelect returns array of rows', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const rows = await client.fromSelect('users', '*');
    assert.ok(Array.isArray(rows));
    assert.equal(rows.length, MOCK_ROWS.length);
    // Rows are plain objects, like JSON.parse output.
    assert.ok(!(rows[0] instanceof Map), 'rows are plain objects');
    assert.deepEqual(rows[0], { id: 1, name: 'Alice' });
    client.free();
  });

  it('fromSelect sends correct headers', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    await client.fromSelect('users', '*');

    const req = mock.requestLog.find((r) => r.path.startsWith('/rest/v1/'));
    assert.ok(req, 'request was logged');
    assert.equal(req.headers['apikey'], API_KEY);
    assert.ok(req.headers['authorization'], 'Authorization header present');
    assert.ok(req.headers['authorization'].includes('Bearer'), 'Authorization is Bearer token');
    client.free();
  });

  it('fromInsert with JSON object succeeds', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const result = await client.fromInsert('users', { name: 'Charlie', email: 'charlie@test.com' });
    assert.ok(result);
    client.free();
  });

  it('fromUpdate with eq filter succeeds', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const result = await client.fromUpdate('users', { name: 'Updated' }, 'id', '1');
    assert.ok(result);
    client.free();
  });

  it('fromDelete with eq filter succeeds', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const result = await client.fromDelete('users', 'id', '1');
    assert.ok(result);
    client.free();
  });

  it('server 500 causes rejection on select', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('GET', '/rest/v1/', { status: 500, body: 'Internal Server Error' });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    await assert.rejects(async () => await client.fromSelect('users', '*'));
    client.free();
    await errorMock.close();
  });

  it('server 401 causes rejection on select', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('GET', '/rest/v1/', {
      status: 401,
      body: { message: 'JWT expired', code: 'PGRST301' },
    });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    await assert.rejects(client.fromSelect('users', '*'), (err) => {
      assert.ok(err instanceof Error, 'rejects with an Error object');
      assert.equal(err.name, 'PostgrestError');
      assert.equal(err.status, 401);
      assert.equal(err.code, 'PGRST301');
      return true;
    });
    client.free();
    await errorMock.close();
  });

  it('setAccessToken makes queries send the user JWT', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    client.setAccessToken('user-jwt');
    await client.fromSelect('users', '*');
    const req = mock.requestLog.find((r) => r.path.startsWith('/rest/v1/'));
    assert.equal(req.headers['authorization'], 'Bearer user-jwt');
    assert.equal(req.headers['apikey'], API_KEY);
    client.free();
  });

  it('fromInsert rejects a non-object row with a TypeError-named Error', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    await assert.rejects(client.fromInsert('users', [1, 2]), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.name, 'TypeError');
      return true;
    });
    client.free();
  });

  it('fromSelect sends request to correct table path', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    await client.fromSelect('cities', 'id,name');

    const req = mock.requestLog.find((r) => r.path === '/rest/v1/cities');
    assert.ok(req, 'request was sent to /rest/v1/cities');
    assert.equal(req.method, 'GET');
    client.free();
  });
});
