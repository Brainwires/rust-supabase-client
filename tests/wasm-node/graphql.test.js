const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createMockServer, MOCK_GRAPHQL_RESPONSE } = require('./mock-server.js');

const API_KEY = 'test-anon-key';

describe('GraphQL client', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  it('execute resolves to { data, errors }', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const graphql = client.graphql();
    const result = await graphql.execute('query { userCollection { edges { node { id name } } } }', null);
    assert.ok(result);
    // Plain objects, like JSON.parse output.
    assert.ok(!(result.data instanceof Map), 'data is a plain object');
    assert.deepEqual(result.data, MOCK_GRAPHQL_RESPONSE.data);
    assert.deepEqual(result.errors, []);
    assert.equal(result.data.userCollection.edges[0].node.name, 'Alice');
    graphql.free();
    client.free();
  });

  it('execute with variables and operationName passes them through', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const graphql = client.graphql();
    await graphql.execute('query Node($id: ID!) { node(id: $id) { id } }', { id: '123' }, 'Node');

    const req = mock.requestLog.find((r) => r.path === '/graphql/v1');
    assert.ok(req, 'request was logged');
    const body = JSON.parse(req.body);
    assert.deepEqual(body.variables, { id: '123' });
    assert.equal(body.operationName, 'Node');
    graphql.free();
    client.free();
  });

  it('execute with null / omitted variables works', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const graphql = client.graphql();
    assert.ok((await graphql.execute('query { __typename }', null)).data);
    assert.ok((await graphql.execute('query { __typename }')).data);
    graphql.free();
    client.free();
  });

  it('GraphQL errors without data are returned, not thrown', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('POST', '/graphql/v1', {
      status: 200,
      body: {
        data: null,
        errors: [{ message: 'Syntax error in query', locations: [{ line: 1, column: 9 }] }],
      },
    });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    const graphql = client.graphql();
    const result = await graphql.execute('invalid { query', null);
    assert.equal(result.data, null);
    assert.equal(result.errors.length, 1);
    assert.equal(result.errors[0].message, 'Syntax error in query');
    assert.deepEqual(result.errors[0].locations, [{ line: 1, column: 9 }]);
    graphql.free();
    client.free();
    await errorMock.close();
  });

  it('partial data keeps both data and errors', async () => {
    const partialMock = await createMockServer(API_KEY);
    partialMock.setResponse('POST', '/graphql/v1', {
      status: 200,
      body: {
        data: { a: 1, b: null },
        errors: [{ message: 'b failed', path: ['b'] }],
      },
    });

    const client = new WasmSupabaseClient(partialMock.url, API_KEY);
    const graphql = client.graphql();
    const result = await graphql.execute('query { a b }');
    assert.deepEqual(result.data, { a: 1, b: null });
    assert.equal(result.errors[0].message, 'b failed');
    assert.deepEqual(result.errors[0].path, ['b']);
    graphql.free();
    client.free();
    await partialMock.close();
  });

  it('HTTP errors reject with a GraphqlError carrying status', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('POST', '/graphql/v1', { status: 500, body: { message: 'boom' } });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    const graphql = client.graphql();
    await assert.rejects(graphql.execute('query { a }'), (err) => {
      assert.ok(err instanceof Error, 'rejects with an Error object');
      assert.equal(err.name, 'GraphqlError');
      assert.equal(err.status, 500);
      return true;
    });
    graphql.free();
    client.free();
    await errorMock.close();
  });

  it('setAuth overrides the bearer token for this client', async () => {
    mock.requestLog.length = 0;
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const graphql = client.graphql();
    graphql.setAuth('graphql-jwt');
    await graphql.execute('query { __typename }');
    const req = mock.requestLog.find((r) => r.path === '/graphql/v1');
    assert.equal(req.headers['authorization'], 'Bearer graphql-jwt');
    graphql.free();
    client.free();
  });
});
