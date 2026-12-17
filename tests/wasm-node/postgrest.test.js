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

describe('Fluent PostgREST query builder (from + rpc)', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  it('from().select() chains filters, modifiers, count and schema', async () => {
    mock.requestLog.length = 0;
    mock.setResponse('GET', '/rest/v1/cities', {
      status: 200,
      headers: { 'Content-Range': '0-1/42' },
      body: MOCK_ROWS,
    });
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const res = await client
      .from('cities')
      .select('id,name', { count: 'exact' })
      .eq('active', true)
      .neq('role', 'guest')
      .gte('age', 18)
      .in('id', [1, 2])
      .is('deleted_at', null)
      .order('name', { ascending: false, nullsFirst: true })
      .limit(5)
      .schema('custom')
      .execute();

    assert.deepEqual(res.data, MOCK_ROWS);
    assert.equal(res.count, 42);
    assert.equal(res.status, 200);

    const req = mock.requestLog.find((r) => r.path === '/rest/v1/cities');
    assert.ok(req);
    assert.equal(req.headers['accept-profile'], 'custom');
    assert.match(req.headers['prefer'], /count=exact/);
    assert.match(req.query, /select=id,name/);
    assert.match(req.query, /active=eq\.true/);
    assert.match(req.query, /role=neq\.guest/);
    assert.match(req.query, /age=gte\.18/);
    assert.match(req.query, /id=in\.\(1,2\)/);
    assert.match(req.query, /deleted_at=is\.null/);
    assert.match(req.query, /order=name\.desc\.nullsfirst/);
    assert.match(req.query, /limit=5/);
    client.free();
  });

  it('single() and maybeSingle() unwrap single rows and handle empty results', async () => {
    const m = await createMockServer(API_KEY);
    m.setResponse('GET', '/rest/v1/one', { status: 200, body: { id: 1, name: 'Alice' } });
    m.setResponse('GET', '/rest/v1/empty', { status: 200, body: [] });
    const client = new WasmSupabaseClient(m.url, API_KEY);

    const one = await client.from('one').select('*').single().execute();
    assert.deepEqual(one.data, { id: 1, name: 'Alice' });

    const maybeNone = await client.from('empty').select('*').maybeSingle().execute();
    assert.equal(maybeNone.data, null);

    await assert.rejects(client.from('empty').select('*').single().execute());

    client.free();
    await m.close();
  });

  it('insert, upsert, update and delete support options, filters and returning select()', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);

    await client
      .from('items')
      .insert([{ name: 'a' }, { name: 'b', note: 'hi' }], { defaultToNull: false })
      .select('id,name')
      .execute();
    const ins = mock.requestLog.find((r) => r.method === 'POST' && r.path === '/rest/v1/items');
    assert.ok(ins);
    assert.match(ins.headers['prefer'], /missing=default/);
    assert.match(ins.headers['prefer'], /return=representation/);
    assert.match(ins.query, /select=id,name/);

    mock.requestLog.length = 0;
    await client
      .from('items')
      .upsert({ id: 1, name: 'a' }, { onConflict: 'id', ignoreDuplicates: true })
      .select()
      .execute();
    const ups = mock.requestLog.find((r) => r.method === 'POST' && r.path === '/rest/v1/items');
    assert.ok(ups);
    assert.match(ups.headers['prefer'], /resolution=ignore-duplicates/);
    assert.match(ups.query, /on_conflict=id/);

    mock.requestLog.length = 0;
    await client.from('items').update({ name: 'updated' }).eq('id', 1).select().execute();
    const upd = mock.requestLog.find((r) => r.method === 'PATCH' && r.path === '/rest/v1/items');
    assert.ok(upd);
    assert.match(upd.query, /id=eq\.1/);

    mock.requestLog.length = 0;
    await client.from('items').delete().eq('id', 1).execute();
    const del = mock.requestLog.find((r) => r.method === 'DELETE' && r.path === '/rest/v1/items');
    assert.ok(del);
    assert.match(del.query, /id=eq\.1/);

    client.free();
  });

  it('rpc() sends POST or GET with filters and modifiers', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);

    const postRes = await client.rpc('add_numbers', { a: 1, b: 2 }).execute();
    assert.deepEqual(postRes.data, MOCK_ROWS);
    const postReq = mock.requestLog.find((r) => r.path === '/rest/v1/rpc/add_numbers');
    assert.equal(postReq.method, 'POST');
    assert.deepEqual(JSON.parse(postReq.body), { a: 1, b: 2 });

    mock.requestLog.length = 0;
    await client
      .rpc('list_cities', { country: 'NZ' }, { get: true })
      .eq('active', true)
      .limit(3)
      .execute();
    const getReq = mock.requestLog.find((r) => r.path === '/rest/v1/rpc/list_cities');
    assert.equal(getReq.method, 'GET');
    assert.match(getReq.query, /country=NZ/);
    assert.match(getReq.query, /active=eq\.true/);
    assert.match(getReq.query, /limit=3/);

    client.free();
  });

  it('covers remaining PostgREST filters, modifiers, and openapiSpec()', async () => {
    const m = await createMockServer(API_KEY);
    m.setResponse('GET', '/rest/v1/', (req, res) => {
      if (req.url === '/rest/v1/' && req.headers['accept'] === 'application/openapi+json') {
        res.writeHead(200, { 'Content-Type': 'application/openapi+json' });
        res.end(JSON.stringify({ swagger: '2.0', definitions: { items: {} } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(MOCK_ROWS));
    });
    m.setResponse('PATCH', '/rest/v1/', { status: 200, body: MOCK_ROWS });

    const client = new WasmSupabaseClient(m.url, API_KEY);
    try {
      // openapiSpec() with explicit schema
      const spec = await client.openapiSpec('public');
      assert.equal(spec.swagger, '2.0');
      const specReq = m.requestLog.find((r) => r.path === '/rest/v1/');
      assert.equal(specReq.headers['accept'], 'application/openapi+json');
      assert.equal(specReq.headers['accept-profile'], 'public');

      // Remaining filter operators & modifiers on select()
      m.requestLog.length = 0;
      await client
        .from('articles')
        .select('*')
        .contains('tags', ['rust', 'wasm'])
        .containedBy('tags', ['rust', 'wasm', 'db'])
        .overlaps('tags', ['rust'])
        .ilike('title', '%supa%')
        .regex('slug', '^[a-z]+$')
        .regexIcase('code', '^ab')
        .notIn('status', ['deleted', 'spam'])
        .textSearch('body', 'postgres', { type: 'websearch', config: 'english' })
        .range(10, 19)
        .stripNulls()
        .noRetry()
        .execute();

      const qReq = m.requestLog.find((r) => r.path === '/rest/v1/articles');
      assert.ok(qReq);
      assert.match(qReq.query, /tags=cs\./);
      assert.match(qReq.query, /tags=cd\./);
      assert.match(qReq.query, /tags=ov\./);
      assert.match(qReq.query, /title=ilike\./);
      assert.match(qReq.query, /slug=match\./);
      assert.match(qReq.query, /code=imatch\./);
      assert.match(qReq.query, /status=not\.in\./);
      assert.match(qReq.query, /body=wfts\(english\)\./);
      assert.equal(qReq.headers['range'], '10-19');
      assert.equal(qReq.headers['accept'], 'application/vnd.pgrst.array+json;nulls=stripped');

      // rollback() and maxAffected() on update()
      m.requestLog.length = 0;
      await client
        .from('articles')
        .update({ published: true })
        .eq('id', 1)
        .rollback()
        .maxAffected(3)
        .execute();
      const uReq = m.requestLog.find((r) => r.method === 'PATCH' && r.path === '/rest/v1/articles');
      assert.ok(uReq);
      assert.match(uReq.headers['prefer'], /tx=rollback/);
      assert.match(uReq.headers['prefer'], /max-affected=3/);
    } finally {
      client.free();
      await m.close();
    }
  });
});
