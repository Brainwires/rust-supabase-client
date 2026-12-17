const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');

const { WasmSupabaseClient } = require('../../pkg/node/supabase_client_wasm.js');
const { createMockServer, MOCK_BUCKETS, MOCK_BUCKET } = require('./mock-server.js');

const API_KEY = 'test-anon-key';

const MOCK_FILES = [
  {
    name: 'a.txt',
    id: 'file-1',
    updated_at: '2024-01-01T00:00:00Z',
    created_at: '2024-01-01T00:00:00Z',
    last_accessed_at: '2024-01-01T00:00:00Z',
    metadata: { size: 5, mimetype: 'text/plain' },
  },
];

describe('Storage buckets', () => {
  let mock;

  before(async () => {
    mock = await createMockServer(API_KEY);
  });

  after(async () => {
    await mock.close();
  });

  it('listBuckets returns array', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const storage = client.storage();
    const buckets = await storage.listBuckets();
    assert.ok(Array.isArray(buckets));
    assert.equal(buckets.length, MOCK_BUCKETS.length);
    assert.equal(buckets[0].id, 'avatars');
    assert.equal(buckets[1].id, 'documents');
    storage.free();
    client.free();
  });

  it('getBucket returns object', async () => {
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const storage = client.storage();
    const bucket = await storage.getBucket('avatars');
    assert.ok(bucket);
    assert.equal(typeof bucket, 'object');
    assert.equal(bucket.id, MOCK_BUCKET.id);
    assert.equal(bucket.name, MOCK_BUCKET.name);
    storage.free();
    client.free();
  });

  it('createBucket sends options and returns the name', async () => {
    mock.requestLog.length = 0;
    mock.setResponse('POST', '/storage/v1/bucket', { status: 200, body: { name: 'photos' } });
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const storage = client.storage();
    const created = await storage.createBucket('photos', {
      public: true,
      fileSizeLimit: 1024,
      allowedMimeTypes: ['image/png'],
    });
    assert.deepEqual(created, { name: 'photos' });

    const req = mock.requestLog.find((r) => r.method === 'POST' && r.path === '/storage/v1/bucket');
    assert.ok(req, 'request was logged');
    const body = JSON.parse(req.body);
    assert.equal(body.id, 'photos');
    assert.equal(body.public, true);
    assert.equal(body.file_size_limit, 1024);
    assert.deepEqual(body.allowed_mime_types, ['image/png']);
    storage.free();
    client.free();
  });

  it('updateBucket, emptyBucket and deleteBucket resolve', async () => {
    mock.requestLog.length = 0;
    mock.setResponse('PUT', '/storage/v1/bucket/', { status: 200, body: { message: 'ok' } });
    mock.setResponse('POST', '/storage/v1/bucket/', { status: 200, body: { message: 'ok' } });
    mock.setResponse('DELETE', '/storage/v1/bucket/', { status: 200, body: { message: 'ok' } });
    const client = new WasmSupabaseClient(mock.url, API_KEY);
    const storage = client.storage();
    await storage.updateBucket('photos', { public: false });
    await storage.emptyBucket('photos');
    await storage.deleteBucket('photos');

    assert.ok(mock.requestLog.find((r) => r.method === 'PUT' && r.path === '/storage/v1/bucket/photos'));
    assert.ok(mock.requestLog.find((r) => r.method === 'POST' && r.path === '/storage/v1/bucket/photos/empty'));
    assert.ok(mock.requestLog.find((r) => r.method === 'DELETE' && r.path === '/storage/v1/bucket/photos'));
    storage.free();
    client.free();
  });

  it('404 bucket rejects with a StorageApiError carrying status', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('GET', '/storage/v1/bucket/', {
      status: 404,
      body: { message: 'Bucket not found', statusCode: '404', error: 'not_found' },
    });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    const storage = client.storage();
    await assert.rejects(storage.getBucket('nonexistent'), (err) => {
      assert.ok(err instanceof Error, 'rejects with an Error object');
      assert.equal(err.name, 'StorageApiError');
      assert.equal(err.status, 404);
      assert.equal(err.code, 'not_found');
      assert.match(err.message, /Bucket not found/);
      return true;
    });
    storage.free();
    client.free();
    await errorMock.close();
  });

  it('server 500 causes rejection on listBuckets', async () => {
    const errorMock = await createMockServer(API_KEY);
    errorMock.setResponse('GET', '/storage/v1/bucket', {
      status: 500,
      body: { message: 'Internal Server Error' },
    });

    const client = new WasmSupabaseClient(errorMock.url, API_KEY);
    const storage = client.storage();
    await assert.rejects(storage.listBuckets(), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.status, 500);
      return true;
    });
    storage.free();
    client.free();
    await errorMock.close();
  });
});

describe('Storage files', () => {
  let mock;
  let client;
  let bucket;

  before(async () => {
    mock = await createMockServer(API_KEY);
    client = new WasmSupabaseClient(mock.url, API_KEY);
    const storage = client.storage();
    bucket = storage.from('avatars');
    storage.free();
  });

  after(async () => {
    bucket.free();
    client.free();
    await mock.close();
  });

  beforeEach(() => {
    mock.requestLog.length = 0;
  });

  function find(method, path) {
    return mock.requestLog.find((r) => r.method === method && r.path === path);
  }

  it('upload sends bytes with content type, upsert and cache control', async () => {
    mock.setResponse('POST', '/storage/v1/object/avatars/', {
      status: 200,
      body: { Id: 'obj-1', Key: 'avatars/folder/a.txt' },
    });
    const result = await bucket.upload('folder/a.txt', new TextEncoder().encode('hello'), {
      contentType: 'text/plain',
      upsert: true,
      cacheControl: '3600',
    });
    assert.deepEqual(result, { id: 'obj-1', path: 'folder/a.txt', fullPath: 'avatars/folder/a.txt' });

    const req = find('POST', '/storage/v1/object/avatars/folder/a.txt');
    assert.ok(req, 'request was logged');
    assert.equal(req.body, 'hello');
    assert.equal(req.headers['content-type'], 'text/plain');
    assert.equal(req.headers['x-upsert'], 'true');
    assert.match(req.headers['cache-control'], /3600/);
  });

  it('upload forwards custom headers without overriding its own', async () => {
    mock.setResponse('POST', '/storage/v1/object/avatars/', {
      status: 200,
      body: { Id: 'obj-2', Key: 'avatars/h.txt' },
    });
    await bucket.upload('h.txt', new TextEncoder().encode('hi'), {
      contentType: 'text/plain',
      upsert: true,
      headers: { 'X-Custom': 'yes', 'Content-Type': 'evil/type', 'x-upsert': 'false', apikey: 'evil' },
    });
    const req = find('POST', '/storage/v1/object/avatars/h.txt');
    assert.ok(req, 'request was logged');
    assert.equal(req.headers['x-custom'], 'yes');
    assert.equal(req.headers['content-type'], 'text/plain');
    assert.equal(req.headers['x-upsert'], 'true');
    assert.equal(req.headers['apikey'], API_KEY);
  });

  it('upload without options defaults to application/octet-stream', async () => {
    await bucket.upload('b.bin', new Uint8Array([1, 2, 3]));
    const req = find('POST', '/storage/v1/object/avatars/b.bin');
    assert.ok(req, 'request was logged');
    assert.equal(req.headers['content-type'], 'application/octet-stream');
  });

  it('update replaces a file with PUT', async () => {
    mock.setResponse('PUT', '/storage/v1/object/avatars/', {
      status: 200,
      body: { Id: 'obj-1', Key: 'avatars/a.txt' },
    });
    const result = await bucket.update('a.txt', new TextEncoder().encode('new'), { contentType: 'text/plain' });
    assert.equal(result.fullPath, 'avatars/a.txt');
    assert.ok(find('PUT', '/storage/v1/object/avatars/a.txt'));
  });

  it('download resolves to a Uint8Array', async () => {
    mock.setResponse('GET', '/storage/v1/object/avatars/', {
      status: 200,
      headers: { 'Content-Type': 'application/octet-stream' },
      body: 'file-contents',
    });
    const data = await bucket.download('a.txt');
    assert.ok(data instanceof Uint8Array, 'data is a Uint8Array');
    assert.equal(new TextDecoder().decode(data), 'file-contents');
  });

  it('list sends prefix and search options', async () => {
    mock.setResponse('POST', '/storage/v1/object/list/', { status: 200, body: MOCK_FILES });
    const files = await bucket.list('folder', {
      limit: 10,
      offset: 5,
      sortBy: { column: 'name', order: 'desc' },
      search: 'a',
    });
    assert.deepEqual(files, MOCK_FILES);

    const req = find('POST', '/storage/v1/object/list/avatars');
    assert.ok(req, 'request was logged');
    const body = JSON.parse(req.body);
    assert.equal(body.prefix, 'folder');
    assert.equal(body.limit, 10);
    assert.equal(body.offset, 5);
    assert.deepEqual(body.sortBy, { column: 'name', order: 'desc' });
    assert.equal(body.search, 'a');
  });

  it('list without arguments lists the bucket root', async () => {
    mock.setResponse('POST', '/storage/v1/object/list/', { status: 200, body: [] });
    const files = await bucket.list();
    assert.deepEqual(files, []);
    const body = JSON.parse(find('POST', '/storage/v1/object/list/avatars').body);
    assert.equal(body.prefix, '');
  });

  it('move and copy send source and destination', async () => {
    mock.setResponse('POST', '/storage/v1/object/move', { status: 200, body: { message: 'Successfully moved' } });
    mock.setResponse('POST', '/storage/v1/object/copy', { status: 200, body: { Key: 'avatars/b.txt' } });
    await bucket.move('a.txt', 'b.txt');
    const key = await bucket.copy('a.txt', 'b.txt');
    assert.equal(key, 'avatars/b.txt');

    for (const op of ['move', 'copy']) {
      const req = find('POST', `/storage/v1/object/${op}`);
      assert.ok(req, `${op} was sent`);
      const body = JSON.parse(req.body);
      assert.equal(body.bucketId, 'avatars');
      assert.equal(body.sourceKey, 'a.txt');
      assert.equal(body.destinationKey, 'b.txt');
    }
  });

  it('remove sends the prefixes and returns the removed objects', async () => {
    mock.setResponse('DELETE', '/storage/v1/object/avatars', { status: 200, body: MOCK_FILES });
    const removed = await bucket.remove(['a.txt', 'folder/b.txt']);
    assert.deepEqual(removed, MOCK_FILES);
    const req = find('DELETE', '/storage/v1/object/avatars');
    assert.ok(req, 'request was logged');
    assert.deepEqual(JSON.parse(req.body).prefixes, ['a.txt', 'folder/b.txt']);
  });

  it('exists resolves true / false from the object info', async () => {
    const infoPath = '/storage/v1/object/info/authenticated/avatars/';
    mock.setResponse('GET', infoPath, { status: 200, body: { id: 'obj-1', name: 'a.txt' } });
    assert.equal(await bucket.exists('a.txt'), true);
    assert.ok(find('GET', `${infoPath}a.txt`), 'GET object/info was sent');
    mock.setResponse('GET', infoPath, {
      status: 400,
      body: { statusCode: '404', error: 'NoSuchKey', code: 'NoSuchKey', message: 'Object not found' },
    });
    assert.equal(await bucket.exists('missing.txt'), false);
  });

  it('createSignedUrl returns an absolute URL', async () => {
    mock.setResponse('POST', '/storage/v1/object/sign/avatars/', {
      status: 200,
      body: { signedURL: '/object/sign/avatars/a.txt?token=abc' },
    });
    const url = await bucket.createSignedUrl('a.txt', 60);
    assert.equal(url, `${mock.url}/storage/v1/object/sign/avatars/a.txt?token=abc`);
    const req = find('POST', '/storage/v1/object/sign/avatars/a.txt');
    assert.equal(JSON.parse(req.body).expiresIn, 60);
  });

  it('createSignedUrls returns one entry per path', async () => {
    mock.setResponse('POST', '/storage/v1/object/sign/avatars', {
      status: 200,
      body: [
        { path: 'a.txt', signedURL: '/object/sign/avatars/a.txt?token=1', error: null },
        { path: 'missing.txt', signedURL: null, error: 'Either the object does not exist or you do not have access to it' },
      ],
    });
    const entries = await bucket.createSignedUrls(['a.txt', 'missing.txt'], 120);
    assert.equal(entries.length, 2);
    assert.equal(entries[0].path, 'a.txt');
    assert.equal(entries[0].signedUrl, `${mock.url}/storage/v1/object/sign/avatars/a.txt?token=1`);
    assert.equal(entries[0].error, null);
    assert.equal(entries[1].signedUrl, null);
    assert.ok(entries[1].error);
    const body = JSON.parse(find('POST', '/storage/v1/object/sign/avatars').body);
    assert.deepEqual(body.paths, ['a.txt', 'missing.txt']);
    assert.equal(body.expiresIn, 120);
  });

  it('getPublicUrl builds the URL without a request', () => {
    const url = bucket.getPublicUrl('folder/a.txt');
    assert.equal(url, `${mock.url}/storage/v1/object/public/avatars/folder/a.txt`);
    assert.equal(mock.requestLog.length, 0);
  });

  it('createSignedUploadUrl + uploadToSignedUrl', async () => {
    mock.setResponse('POST', '/storage/v1/object/upload/sign/', {
      status: 200,
      body: { url: '/object/upload/sign/avatars/up.txt?token=tok-1' },
    });
    mock.setResponse('PUT', '/storage/v1/object/upload/sign/', {
      status: 200,
      body: { Key: 'avatars/up.txt' },
    });
    const signed = await bucket.createSignedUploadUrl('up.txt');
    assert.equal(signed.token, 'tok-1');
    assert.equal(signed.path, 'up.txt');
    assert.equal(signed.signedUrl, `${mock.url}/storage/v1/object/upload/sign/avatars/up.txt?token=tok-1`);

    await bucket.uploadToSignedUrl('up.txt', signed.token, new TextEncoder().encode('data'), {
      contentType: 'text/plain',
    });
    const req = find('PUT', '/storage/v1/object/upload/sign/avatars/up.txt');
    assert.ok(req, 'upload request was logged');
    assert.match(req.query, /token=tok-1/);
    assert.equal(req.body, 'data');
    assert.equal(req.headers['content-type'], 'text/plain');
  });

  it('a bad sortBy.order rejects with a TypeError-named Error', async () => {
    await assert.rejects(bucket.list(null, { sortBy: { column: 'name', order: 'sideways' } }), (err) => {
      assert.ok(err instanceof Error);
      assert.equal(err.name, 'TypeError');
      return true;
    });
  });

  it('setAuth and clearAuth override the bearer token on storage requests', async () => {
    const storage = client.storage();
    storage.setAuth('storage-override-jwt');
    await storage.listBuckets();
    const req1 = find('GET', '/storage/v1/bucket');
    assert.equal(req1.headers['authorization'], 'Bearer storage-override-jwt');

    mock.requestLog.length = 0;
    storage.clearAuth();
    await storage.listBuckets();
    const req2 = find('GET', '/storage/v1/bucket');
    assert.equal(req2.headers['authorization'], `Bearer ${API_KEY}`);
    storage.free();
  });

  it('info(), listV2(), tryGetPublicUrl() and download/signedUrl options work', async () => {
    mock.setResponse('GET', '/storage/v1/object/info/authenticated/avatars/', {
      status: 200,
      body: { id: 'obj-1', name: 'a.txt', size: 123, content_type: 'text/plain' },
    });
    const info = await bucket.info('a.txt');
    assert.equal(info.id, 'obj-1');
    assert.equal(info.size, 123);

    mock.setResponse('POST', '/storage/v1/object/list-v2/avatars', {
      status: 200,
      body: { hasNext: false, folders: [{ name: 'sub', key: 'sub/' }], objects: [], nextCursor: null },
    });
    const v2 = await bucket.listV2({ limit: 5, prefix: 'folder/', withDelimiter: true });
    assert.equal(v2.hasNext, false);
    assert.equal(v2.folders[0].name, 'sub');

    const transformed = bucket.tryGetPublicUrl('photo.png', {
      transform: { width: 200, height: 100, resize: 'cover' },
      download: 'avatar.png',
    });
    assert.match(transformed, /\/storage\/v1\/render\/image\/public\/avatars\/photo\.png/);
    assert.match(transformed, /width=200/);
    assert.match(transformed, /download=avatar\.png/);

    assert.throws(() => bucket.tryGetPublicUrl('../secret.txt'), (err) => {
      assert.equal(err.name, 'StorageError');
      return true;
    });

    mock.setResponse('POST', '/storage/v1/object/upload/sign/', {
      status: 200,
      body: { url: '/object/upload/sign/avatars/up2.txt?token=tok-2' },
    });
    await bucket.createSignedUploadUrl('up2.txt', { upsert: true });
    const upReq = find('POST', '/storage/v1/object/upload/sign/avatars/up2.txt');
    assert.equal(upReq.headers['x-upsert'], 'true');

    mock.setResponse('POST', '/storage/v1/object/avatars/', {
      status: 200,
      body: { Id: 'obj-gz', Key: 'avatars/data.json.gz' },
    });
    await bucket.upload('data.json.gz', new Uint8Array([0x1f, 0x8b]), {
      contentType: 'application/json',
      contentEncoding: 'gzip',
    });
    const gzReq = find('POST', '/storage/v1/object/avatars/data.json.gz');
    assert.equal(gzReq.headers['content-encoding'], 'gzip');
  });

  it('purgeProjectCache() and removeVersion() send the expected requests', async () => {
    const storage = client.storage();
    mock.setResponse('DELETE', '/storage/v1/cdn', { status: 200, body: { message: 'purged' } });
    await storage.purgeProjectCache({ transformations: true });
    const purgeReq = find('DELETE', '/storage/v1/cdn');
    assert.ok(purgeReq, 'DELETE /storage/v1/cdn sent');
    assert.match(purgeReq.query, /transformations=true/);
    storage.free();

    mock.setResponse('DELETE', '/storage/v1/object/avatars', { status: 200, body: MOCK_FILES });
    const removed = await bucket.removeVersion('a.txt', 'ver-42');
    assert.deepEqual(removed, MOCK_FILES);
    const rmReq = find('DELETE', '/storage/v1/object/avatars');
    assert.ok(rmReq);
    assert.equal(rmReq.body.includes('ver-42'), true);
  });
});
