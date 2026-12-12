//! Session persistence.
//!
//! An [`AuthClient`](crate::AuthClient) keeps its session in memory and
//! mirrors it into a [`SessionStore`]: a key/value store of strings, the same
//! shape as the `storage` option of `supabase-js` (`getItem`, `setItem`,
//! `removeItem`). The session is written on every sign-in, refresh and
//! sign-out and loaded again by [`AuthClient::initialize`](crate::AuthClient::initialize)
//! (or lazily by the first `get_session()`), so a process restart, or a page
//! reload on wasm, resumes the signed-in user.
//!
//! [`MemoryStore`] is the default and forgets everything when dropped. On
//! native targets the `file-store` feature adds [`FileStore`], a JSON file;
//! on wasm32 `LocalStorageStore` is the browser's `localStorage`.
//! Implement the trait yourself to persist into a keychain or a database.
//! A store other clients write too (tabs, processes) should say so with
//! [`SessionStore::is_shared`].

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::error::AuthError;

/// `Send + Sync` on native targets, nothing on wasm32, where futures and
/// trait objects are single-threaded. Implemented for every type that
/// qualifies, so you never name it.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}

/// `Send + Sync` on native targets, nothing on wasm32, where futures and
/// trait objects are single-threaded. Implemented for every type that
/// qualifies, so you never name it.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// The boxed future a [`SessionStore`] method returns (`Send` on native
/// targets, not on wasm32).
#[cfg(not(target_arch = "wasm32"))]
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AuthError>> + Send + 'a>>;
/// The boxed future a [`SessionStore`] method returns (`Send` on native
/// targets, not on wasm32).
#[cfg(target_arch = "wasm32")]
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AuthError>> + 'a>>;

/// Where the auth client persists its session (and the PKCE code verifier).
///
/// Keys are plain strings chosen by the client (`<storage_key>` and
/// `<storage_key>-code-verifier`); values are opaque strings. Failures are
/// reported as [`AuthError::Storage`]; the client logs write failures and
/// keeps working from memory.
///
/// # Example
/// ```ignore
/// use std::sync::Arc;
/// use supabase_client_auth::{AuthClient, AuthClientOptions, MemoryStore};
///
/// let store = Arc::new(MemoryStore::new());
/// let auth = AuthClient::with_options(
///     "https://your-project.supabase.co",
///     "your-anon-key",
///     AuthClientOptions::new().storage(store),
/// )?;
/// ```
pub trait SessionStore: MaybeSendSync + 'static {
    /// Return the value stored under `key`, or `None`.
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>>;
    /// Store `value` under `key`, replacing any previous value.
    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()>;
    /// Remove `key`; removing a missing key is not an error.
    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()>;
    /// Whether other clients (browser tabs, processes) may write the same
    /// keys while this client runs. `true` turns on the client's cross-tab
    /// mode by default (see
    /// [`AuthClientOptions::cross_tab`](crate::AuthClientOptions::cross_tab)):
    /// a refresh result is committed only if storage still holds the chain
    /// it was obtained for, and a tab that falls behind adopts the stored
    /// session instead of deleting it. `false` (the default) for a store
    /// this client owns alone, like [`MemoryStore`]. `FileStore` and
    /// `LocalStorageStore` are shared.
    fn is_shared(&self) -> bool {
        false
    }
}

/// In-memory [`SessionStore`]; the default. Nothing survives the process.
#[derive(Debug, Default)]
pub struct MemoryStore {
    items: Mutex<HashMap<String, String>>,
}

impl MemoryStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn items(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.items
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl SessionStore for MemoryStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        Box::pin(async move { Ok(self.items().get(key).cloned()) })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.items().insert(key.to_string(), value.to_string());
            Ok(())
        })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.items().remove(key);
            Ok(())
        })
    }
}

impl<S: SessionStore> SessionStore for Arc<S> {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        (**self).get_item(key)
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        (**self).set_item(key, value)
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        (**self).remove_item(key)
    }

    fn is_shared(&self) -> bool {
        (**self).is_shared()
    }
}

/// [`SessionStore`] on the browser's `window.localStorage` (wasm32 only):
/// what `supabase-js` uses by default (`persistSession: true`), so a page
/// reload resumes the signed-in user and every tab of the origin shares
/// the session. It reports itself as [shared](SessionStore::is_shared), so
/// an [`AuthClient`](crate::AuthClient) on it runs in cross-tab mode unless
/// [`AuthClientOptions::cross_tab(false)`](crate::AuthClientOptions::cross_tab)
/// says otherwise.
///
/// [`LocalStorageStore::new`] fails with [`AuthError::Storage`] where there
/// is no `window.localStorage` (Node.js, a worker, a browser that blocks
/// storage): fall back to [`MemoryStore`] then. Reads and writes are
/// synchronous in the browser; a quota or security error is reported as
/// `AuthError::Storage`.
#[cfg(target_arch = "wasm32")]
#[cfg_attr(docsrs, doc(cfg(target_arch = "wasm32")))]
pub struct LocalStorageStore {
    storage: web_sys::Storage,
}

#[cfg(target_arch = "wasm32")]
impl std::fmt::Debug for LocalStorageStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalStorageStore").finish()
    }
}

#[cfg(target_arch = "wasm32")]
impl LocalStorageStore {
    /// `window.localStorage`, or `AuthError::Storage` when the environment
    /// has no window (Node.js, a worker) or no usable local storage.
    pub fn new() -> Result<Self, AuthError> {
        let window = web_sys::window().ok_or_else(|| {
            AuthError::Storage(
                "window.localStorage is not available: no window (not a browser document)"
                    .to_string(),
            )
        })?;
        match window.local_storage() {
            Ok(Some(storage)) => Ok(Self { storage }),
            Ok(None) => Err(AuthError::Storage(
                "window.localStorage is not available".to_string(),
            )),
            Err(err) => Err(AuthError::Storage(format!(
                "window.localStorage is not accessible: {}",
                js_error_message(&err)
            ))),
        }
    }

    /// Whether `window.localStorage` can be used here.
    pub fn is_available() -> bool {
        Self::new().is_ok()
    }
}

/// The message of a JS exception (`DOMException` / `Error`), or its
/// `Debug` form.
#[cfg(target_arch = "wasm32")]
fn js_error_message(err: &wasm_bindgen::JsValue) -> String {
    if let Some(message) = js_sys::Reflect::get(err, &"message".into())
        .ok()
        .and_then(|m| m.as_string())
    {
        return message;
    }
    format!("{err:?}")
}

#[cfg(target_arch = "wasm32")]
impl SessionStore for LocalStorageStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        let result = self
            .storage
            .get_item(key)
            .map_err(|e| AuthError::Storage(js_error_message(&e)));
        Box::pin(async move { result })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        let result = self
            .storage
            .set_item(key, value)
            .map_err(|e| AuthError::Storage(js_error_message(&e)));
        Box::pin(async move { result })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        let result = self
            .storage
            .remove_item(key)
            .map_err(|e| AuthError::Storage(js_error_message(&e)));
        Box::pin(async move { result })
    }

    /// Every tab of the origin reads and writes the same keys.
    fn is_shared(&self) -> bool {
        true
    }
}

/// [`SessionStore`] backed by a JSON file (`{"key": "value", ...}`).
///
/// The whole file is rewritten on every change (atomically, via a uniquely
/// named temporary file in the same directory, created exclusively and
/// renamed over the target) and has mode `0600` on Unix, even if an older
/// file had wider permissions, since it holds the refresh token. Suitable for CLIs and desktop apps; not
/// available on wasm32.
#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "file-store")))]
#[derive(Debug)]
pub struct FileStore {
    path: std::path::PathBuf,
    /// Serializes read-modify-write cycles within this process.
    lock: Mutex<()>,
}

#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
impl FileStore {
    /// Persist into `path`. The file and its parent directories are created
    /// on the first write.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    /// The file this store reads and writes.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn load(&self) -> Result<HashMap<String, String>, AuthError> {
        match std::fs::read(&self.path) {
            Ok(bytes) if bytes.is_empty() => Ok(HashMap::new()),
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                AuthError::Storage(format!(
                    "session file {} is not valid JSON: {}",
                    self.path.display(),
                    e
                ))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(AuthError::Storage(format!(
                "cannot read session file {}: {}",
                self.path.display(),
                e
            ))),
        }
    }

    fn save(&self, items: &HashMap<String, String>) -> Result<(), AuthError> {
        use std::io::Write;

        let storage_err = |what: &str, e: std::io::Error| {
            AuthError::Storage(format!("cannot {} {}: {}", what, self.path.display(), e))
        };
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| storage_err("create directory for", e))?;
        }
        let json = serde_json::to_vec_pretty(items)?;
        let dir = match self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => parent,
            None => std::path::Path::new("."),
        };
        // `.<name>.<random>.tmp`: always longer than `<name>`, so it can never
        // be the target itself.
        let name = self.path.file_name().ok_or_else(|| {
            AuthError::Storage(format!(
                "session file path {} has no file name",
                self.path.display()
            ))
        })?;
        let mut prefix = std::ffi::OsString::from(".");
        prefix.push(name);
        prefix.push(".");
        // A fresh, randomly named file created with O_CREAT | O_EXCL (so an
        // existing file or symlink at that name is never opened or followed)
        // and mode 0600; it is removed again if anything below fails.
        let mut tmp = tempfile::Builder::new()
            .prefix(&prefix)
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(|e| storage_err("create temporary file for", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| storage_err("set permissions on temporary file for", e))?;
        }
        tmp.write_all(&json)
            .and_then(|()| tmp.as_file().sync_all())
            .map_err(|e| storage_err("write session file", e))?;
        tmp.persist(&self.path)
            .map(drop)
            .map_err(|e| storage_err("replace session file", e.error))
    }

    fn with_items<T>(
        &self,
        f: impl FnOnce(&mut HashMap<String, String>) -> T,
        write: bool,
    ) -> Result<T, AuthError> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut items = self.load()?;
        let out = f(&mut items);
        if write {
            self.save(&items)?;
        }
        Ok(out)
    }
}

#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
impl SessionStore for FileStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        Box::pin(async move { self.with_items(|items| items.get(key).cloned(), false) })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.with_items(
                |items| {
                    items.insert(key.to_string(), value.to_string());
                },
                true,
            )
        })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.with_items(
                |items| {
                    items.remove(key);
                },
                true,
            )
        })
    }

    /// A session file is shared by every process that opens it (several
    /// CLI invocations, a daemon and a CLI): the commit guard applies, at
    /// the cost of one extra file read per refresh. Opt out with
    /// `AuthClientOptions::cross_tab(false)`.
    fn is_shared(&self) -> bool {
        true
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))] // tokio / wiremock: native-only dev-dependencies
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_store_roundtrip() {
        let store = MemoryStore::new();
        assert_eq!(store.get_item("k").await.unwrap(), None);
        store.set_item("k", "v").await.unwrap();
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("v"));
        store.set_item("k", "w").await.unwrap();
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("w"));
        store.remove_item("k").await.unwrap();
        store.remove_item("k").await.unwrap();
        assert_eq!(store.get_item("k").await.unwrap(), None);
    }

    #[tokio::test]
    async fn store_is_object_safe_behind_arc() {
        let store: Arc<dyn SessionStore> = Arc::new(MemoryStore::new());
        store.set_item("a", "1").await.unwrap();
        assert_eq!(store.get_item("a").await.unwrap().as_deref(), Some("1"));
    }

    #[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn file_store_roundtrip_and_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let path = dir.join("nested").join("session.json");
        let store = FileStore::new(&path);
        assert_eq!(store.get_item("k").await.unwrap(), None);
        store.set_item("k", "v").await.unwrap();
        store.set_item("other", "x").await.unwrap();
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("v"));

        // A second store on the same file sees the data (process restart).
        let again = FileStore::new(&path);
        assert_eq!(again.get_item("k").await.unwrap().as_deref(), Some("v"));
        again.remove_item("k").await.unwrap();
        assert_eq!(store.get_item("k").await.unwrap(), None);
        assert_eq!(store.get_item("other").await.unwrap().as_deref(), Some("x"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "mode {:o}", mode);
        }
        assert!(!path.with_extension("tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_does_not_follow_a_symlink_at_the_old_tmp_path() {
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-link-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"precious").unwrap();
        // Earlier versions wrote through `session.tmp`, a predictable name.
        std::os::unix::fs::symlink(&victim, path.with_extension("tmp")).unwrap();

        let store = FileStore::new(&path);
        store.set_item("k", "v").await.unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert!(std::fs::symlink_metadata(path.with_extension("tmp"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("v"));
        // No temporary files are left behind.
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["session.json", "session.tmp", "victim.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_tightens_an_existing_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-mode-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        FileStore::new(&path).set_item("k", "v").await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {:o}", mode);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn file_store_rejects_corrupt_file() {
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-bad-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.json");
        std::fs::write(&path, b"not json").unwrap();
        let store = FileStore::new(&path);
        assert!(matches!(
            store.get_item("k").await,
            Err(AuthError::Storage(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-{}-{}-{}",
            tag,
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(all(feature = "file-store", unix))]
    fn names_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_write_into_a_read_only_directory_fails_cleanly() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("ro");
        let path = dir.join("session.json");
        std::fs::write(&path, br#"{"k":"old"}"#).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Permission bits do not bind root (or some CI sandboxes): nothing to test then.
        let probe = dir.join("probe");
        if std::fs::write(&probe, b"x").is_ok() {
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skipped: directory permissions are not enforced for this user");
            return;
        }

        let store = FileStore::new(&path);
        let err = store.set_item("k", "new").await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage(m) if m.contains("temporary file")),
            "{err:?}"
        );
        assert!(matches!(
            store.remove_item("k").await,
            Err(AuthError::Storage(_))
        ));
        // A missing parent that cannot be created there.
        let nested = FileStore::new(dir.join("sub").join("session.json"));
        assert_eq!(nested.get_item("k").await.unwrap(), None);
        assert!(matches!(
            nested.set_item("k", "v").await,
            Err(AuthError::Storage(m)) if m.contains("create directory")
        ));
        // Nothing was left behind and the old contents are intact and readable.
        assert_eq!(names_in(&dir), ["session.json"]);
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("old"));

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_parent_that_is_a_file_is_a_storage_error() {
        let dir = scratch_dir("parent");
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, b"x").unwrap();
        let store = FileStore::new(blocker.join("sub").join("session.json"));
        // Reading through a non-directory is an error, not "no session"...
        assert!(matches!(
            store.get_item("k").await,
            Err(AuthError::Storage(m)) if m.contains("cannot read")
        ));
        // ...and a write, which reads the current contents first, fails
        // the same way before trying to create the directory.
        let err = store.set_item("k", "v").await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage(m) if m.contains("cannot read")),
            "{err:?}"
        );
        assert_eq!(names_in(&dir), ["not-a-dir"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_missing_parents_are_created_on_first_write() {
        let dir = scratch_dir("mkdir");
        let path = dir.join("a").join("b").join("session.json");
        let store = FileStore::new(&path);
        // Reading never creates anything.
        assert_eq!(store.get_item("k").await.unwrap(), None);
        assert!(!dir.join("a").exists());
        store.set_item("k", "v").await.unwrap();
        assert_eq!(names_in(path.parent().unwrap()), ["session.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_read_errors_are_storage_errors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_dir("read");

        // The path is a directory: reading fails (not NotFound), so writes
        // fail too instead of clobbering it.
        let as_dir = dir.join("session.json");
        std::fs::create_dir_all(&as_dir).unwrap();
        let store = FileStore::new(&as_dir);
        let err = store.get_item("k").await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage(m) if m.contains("cannot read")),
            "{err:?}"
        );
        assert!(matches!(
            store.set_item("k", "v").await,
            Err(AuthError::Storage(_))
        ));
        assert!(as_dir.is_dir());

        // An unreadable file (where permissions are enforced).
        let locked = dir.join("locked.json");
        std::fs::write(&locked, br#"{"k":"v"}"#).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&locked).is_err() {
            let store = FileStore::new(&locked);
            assert!(matches!(
                store.get_item("k").await,
                Err(AuthError::Storage(m)) if m.contains("cannot read")
            ));
            // A write needs the current contents first: refused, file untouched.
            assert!(store.set_item("k", "w").await.is_err());
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&locked).unwrap(), br#"{"k":"v"}"#);
        assert_eq!(names_in(&dir), ["locked.json", "session.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
