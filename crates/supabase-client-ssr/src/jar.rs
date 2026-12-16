//! Framework-agnostic [`CookieJar`] trait, [`InMemoryCookieJar`], and
//! [`CookieSessionStore`] implementing `supabase_client_auth::SessionStore`.

use std::sync::{Arc, Mutex};

use supabase_client_auth::{MaybeSendSync, SessionStore, StoreFuture};

use crate::chunking::{build_delete_cookie_writes, build_set_cookie_writes, read_chunked_cookie};
use crate::cookie::{parse_cookie_header, serialize_set_cookie, CookieOptions, CookieWrite};
use crate::error::SsrError;

/// Framework-agnostic cookie adapter (mirrors `@supabase/ssr`'s `getAll` / `setAll`).
///
/// Implement this trait to bridge any HTTP framework's request/response cookies
/// to [`CookieSessionStore`], or use [`InMemoryCookieJar`] directly for
/// `http::HeaderMap`-based servers (Axum, Actix, Leptos, Dioxus, Spin, etc.).
pub trait CookieJar: MaybeSendSync + 'static {
    /// Return all cookies currently visible on this request (including any
    /// updates written earlier during the same request).
    fn get_all(&self) -> Vec<(String, String)>;

    /// Record cookie writes (`Set-Cookie` mutations) to emit on the response.
    fn set_all(&self, cookies: Vec<CookieWrite>);
}

#[derive(Debug, Default)]
struct JarInner {
    /// Live cookie view (initial request cookies updated with in-request writes).
    current: Vec<(String, String)>,
    /// Ordered list of `Set-Cookie` mutations to emit on the outgoing response.
    pending_writes: Vec<CookieWrite>,
}

/// Request-scoped in-memory [`CookieJar`].
///
/// Construct from an incoming `Cookie` header (or [`http::HeaderMap`]), pass
/// `Arc<InMemoryCookieJar>` into [`create_server_client`](crate::create_server_client),
/// and flush [`set_cookie_headers`](Self::set_cookie_headers) onto the HTTP
/// response before returning.
#[derive(Debug, Default)]
pub struct InMemoryCookieJar {
    inner: Mutex<JarInner>,
}

impl InMemoryCookieJar {
    /// Create an empty cookie jar (no incoming request cookies).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a jar populated from a raw HTTP `Cookie` header value.
    pub fn from_cookie_header(header: &str) -> Self {
        Self {
            inner: Mutex::new(JarInner {
                current: parse_cookie_header(header),
                pending_writes: Vec::new(),
            }),
        }
    }

    /// Create a jar populated from all `Cookie` headers in an [`http::HeaderMap`].
    pub fn from_headers(headers: &http::HeaderMap) -> Self {
        let mut current = Vec::new();
        for val in headers.get_all(http::header::COOKIE) {
            if let Ok(text) = val.to_str() {
                current.extend(parse_cookie_header(text));
            }
        }
        Self {
            inner: Mutex::new(JarInner {
                current,
                pending_writes: Vec::new(),
            }),
        }
    }

    /// Return all pending [`CookieWrite`] mutations recorded during this request.
    pub fn pending_writes(&self) -> Vec<CookieWrite> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_writes
            .clone()
    }

    /// Serialize all pending cookie writes into `Set-Cookie` header strings.
    pub fn set_cookie_headers(&self) -> Result<Vec<String>, SsrError> {
        let writes = self.pending_writes();
        writes.iter().map(serialize_set_cookie).collect()
    }

    /// Append all pending `Set-Cookie` headers onto an [`http::HeaderMap`].
    pub fn append_to_headers(&self, headers: &mut http::HeaderMap) -> Result<(), SsrError> {
        for raw in self.set_cookie_headers()? {
            let value = http::HeaderValue::from_str(&raw)
                .map_err(|e| SsrError::InvalidCookie(e.to_string()))?;
            headers.append(http::header::SET_COOKIE, value);
        }
        Ok(())
    }
}

impl CookieJar for InMemoryCookieJar {
    fn get_all(&self) -> Vec<(String, String)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current
            .clone()
    }

    fn set_all(&self, cookies: Vec<CookieWrite>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for w in cookies {
            guard.current.retain(|(name, _)| name != &w.name);
            if w.options.max_age != Some(0) {
                guard.current.push((w.name.clone(), w.value.clone()));
            }
            // Deduplicate pending writes to the same cookie name (latest wins).
            guard.pending_writes.retain(|prev| prev.name != w.name);
            guard.pending_writes.push(w);
        }
    }
}

/// `SessionStore` backed by a request-scoped [`CookieJar`] with automatic
/// `@supabase/ssr`-compatible 4 KB chunking and `base64-` encoding.
pub struct CookieSessionStore<J: CookieJar + ?Sized = dyn CookieJar> {
    jar: Arc<J>,
    options: CookieOptions,
}

impl<J: CookieJar + ?Sized> std::fmt::Debug for CookieSessionStore<J> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieSessionStore")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl<J: CookieJar + ?Sized> CookieSessionStore<J> {
    /// Create a cookie-backed session store wrapping `jar` with `options`.
    pub fn new(jar: Arc<J>, options: CookieOptions) -> Self {
        Self { jar, options }
    }

    /// Access the underlying cookie jar.
    pub fn jar(&self) -> &Arc<J> {
        &self.jar
    }
}

impl<J: CookieJar + ?Sized> SessionStore for CookieSessionStore<J> {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        let cookies = self.jar.get_all();
        let value = read_chunked_cookie(key, &cookies);
        Box::pin(async move { Ok(value) })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        let existing = self.jar.get_all();
        let writes = build_set_cookie_writes(key, value, &existing, &self.options);
        self.jar.set_all(writes);
        Box::pin(async { Ok(()) })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        let existing = self.jar.get_all();
        let writes = build_delete_cookie_writes(key, &existing, &self.options);
        self.jar.set_all(writes);
        Box::pin(async { Ok(()) })
    }

    fn is_shared(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cookie_session_store_persists_chunks_and_emits_set_cookie() {
        let jar = Arc::new(InMemoryCookieJar::new());
        let store = CookieSessionStore::new(Arc::clone(&jar), CookieOptions::default());
        assert!(store.is_shared());

        let big_session = format!(r#"{{"token":"{}"}}"#, "a".repeat(5_000));
        store
            .set_item("sb-proj-auth-token", &big_session)
            .await
            .unwrap();

        let loaded = store.get_item("sb-proj-auth-token").await.unwrap();
        assert_eq!(loaded.as_deref(), Some(big_session.as_str()));

        let mut headers = http::HeaderMap::new();
        jar.append_to_headers(&mut headers).unwrap();
        let set_cookies: Vec<_> = headers.get_all(http::header::SET_COOKIE).iter().collect();
        assert!(
            set_cookies.len() >= 2,
            "expected chunked Set-Cookie headers"
        );

        store.remove_item("sb-proj-auth-token").await.unwrap();
        assert_eq!(store.get_item("sb-proj-auth-token").await.unwrap(), None);
    }

    #[tokio::test]
    async fn jar_reads_multiple_cookie_headers() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::COOKIE,
            http::HeaderValue::from_static("sb-proj-auth-token=raw_val"),
        );
        headers.append(
            http::header::COOKIE,
            http::HeaderValue::from_static("other=123"),
        );
        let jar = Arc::new(InMemoryCookieJar::from_headers(&headers));
        let store = CookieSessionStore::new(jar, CookieOptions::default());
        assert_eq!(
            store
                .get_item("sb-proj-auth-token")
                .await
                .unwrap()
                .as_deref(),
            Some("raw_val")
        );
    }
}
