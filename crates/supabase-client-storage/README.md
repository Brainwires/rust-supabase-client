# supabase-client-storage

Storage HTTP client for supabase-client.

> **Note:** This crate is part of the [`supabase-client-sdk`](https://crates.io/crates/supabase-client-sdk) workspace. Most users should depend on `supabase-client-sdk` with the `storage` feature rather than using this crate directly.

## Key Features

- **`SupabaseClientStorageExt`** extension trait — adds `.storage()` to `SupabaseClient`
- **`StorageClient`** — Supabase Object Storage HTTP client via reqwest
- Bucket management: create, list, get, update, empty, delete; bucket `type`,
  `versioning_status` (`BucketOptions::bucket_type` / `versioning_status`), and
  lifecycle policies (`get_bucket_lifecycle`, `update_bucket_lifecycle`, `delete_bucket_lifecycle`)
- File operations: upload, download, update, list, move, copy, remove
- Move/copy options: destination bucket, `source_version_id`, and for copies
  `copy_metadata` / replacement metadata (`MoveOptions`, `CopyOptions`)
- `list_v2`: cursor pagination with optional folder grouping
- File metadata (`info`, `info_with_version`) and existence checking (`exists`,
  which reads the object info so a missing bucket or bad token is an error, not `false`)
- Signed URLs for time-limited access and delegated uploads
- Public URL construction for public buckets (path segments percent-encoded);
  `try_get_public_url` validates the path instead of silently dropping segments
- `DownloadOptions`: image transform, download filename, `cache_nonce` and
  `version_id` for downloads, public URLs and signed URLs
- `FileOptions`: `cache_control`, `content_type`, `content_encoding`, `upsert`, `metadata`, `headers`
- CDN cache purge for an object (`purge_cache`) or a bucket (`purge_bucket_cache`)
- Streaming uploads/downloads and TUS resumable uploads (native targets)
- Vector buckets, indexes and similarity queries (`storage.vectors()`)
- Analytics (Apache Iceberg) buckets and their REST catalog — namespaces and
  tables (`storage.analytics()`)
- `set_auth()` for a user JWT; clients from `client.storage()` follow the signed-in session
- Object paths are normalized like storage-js (`"/a//b/"` is `a/b`); paths with `.` or `..`
  segments are rejected, including keys passed to move, copy and remove
- API errors carry the HTTP status and the server's error code (`StorageError::code()`)

## Usage

```rust
use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_storage::SupabaseClientStorageExt;
use supabase_client_storage::FileOptions;

let client = SupabaseClient::new(SupabaseConfig::new("https://your-project.supabase.co", "your-anon-key"))?;
let storage = client.storage()?;

// Upload a file
let file_api = storage.from("photos");
let data = std::fs::read("photo.png")?;
file_api.upload("folder/photo.png", data, FileOptions::new()
    .content_type("image/png")
    .cache_control("3600") // seconds; sent as `max-age=3600`
    .upsert(true)
).await?;

// Download
let bytes = file_api.download("folder/photo.png").await?;
```

### Download options and public URLs

```rust
use supabase_client_storage::{DownloadOptions, TransformOptions};

let opts = DownloadOptions::new()
    .transform(TransformOptions::new().width(200).quality(80))
    .download("thumb.png")       // Content-Disposition: attachment
    .cache_nonce("v2");          // bust CDN caches
let url = file_api.get_public_url_with_options("folder/photo.png", &opts)?;
let signed = file_api.create_signed_url_with_options("folder/photo.png", 60, &opts).await?;
let thumb = file_api.download_with_options("folder/photo.png", &opts).await?;

// Validating variant of get_public_url
let url = file_api.try_get_public_url("folder/photo.png")?;
```

### Listing with `list_v2`

```rust
use supabase_client_storage::SearchV2Options;

let mut opts = SearchV2Options::new().prefix("folder/").with_delimiter(true).limit(100);
loop {
    let page = file_api.list_v2(Some(opts.clone())).await?;
    for obj in &page.objects { println!("{}", obj.name); }
    match page.next_cursor.filter(|_| page.has_next) {
        Some(cursor) => opts = opts.cursor(&cursor),
        None => break,
    }
}
```

### Streaming and resumable (TUS) uploads (native only)

```rust
use futures_util::StreamExt;

// Stream a body without buffering it
let file = tokio::fs::File::open("video.mp4").await?;
let len = file.metadata().await?.len();
let stream = tokio_util::io::ReaderStream::new(file);
file_api.upload_stream("video.mp4", stream, Some(len), FileOptions::new()).await?;

// Stream a download
let mut body = file_api.download_stream("video.mp4").await?;
while let Some(chunk) = body.next().await { let _bytes = chunk?; }

// Resumable upload in 6 MB chunks, reading from disk
let result = file_api
    .resumable_upload_file("big/video.mp4", "video.mp4")
    .content_type("video/mp4")
    .cache_control("3600") // TUS metadata takes seconds only
    .on_progress(|sent, total| println!("{sent}/{total}"))
    .send()
    .await?;
```

### Vector buckets

```rust
use supabase_client_storage::vectors::{CreateIndexOptions, QueryVectorsOptions, VectorObject};

let vectors = storage.vectors();
vectors.create_bucket("embeddings").await?;
let bucket = vectors.from("embeddings");
bucket.create_index(CreateIndexOptions::new("docs", 3, "cosine")).await?;
let index = bucket.index("docs");
index.put_vectors(vec![VectorObject::new("doc-1", vec![0.1, 0.2, 0.3])]).await?;
let hits = index.query_vectors(QueryVectorsOptions::new(vec![0.1, 0.2, 0.3], 5)).await?;
```

### Analytics buckets and the Iceberg catalog

The catalog lives at `/storage/v1/iceberg/v1/<bucket>/...` and requires a
`service_role` key. Schemas and table metadata are `serde_json::Value`.

```rust
use supabase_client_storage::CreateTableRequest;
use serde_json::json;

let analytics = storage.analytics();
analytics.create_bucket("lake").await?;
let catalog = analytics.from("lake");
catalog.create_namespace(&["sales"], None).await?;
let schema = json!({"type": "struct", "schema-id": 0, "fields": [
    {"id": 1, "name": "id", "type": "long", "required": true}
]});
let table = catalog
    .create_table(&["sales"], &CreateTableRequest::new("orders", schema))
    .await?;
let tables = catalog.list_tables(&["sales"], None).await?;
catalog.drop_table(&["sales"], "orders", true).await?;
```

## License

Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
