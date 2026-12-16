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
///
/// # Several processes on one file
///
/// A session file is [shared](SessionStore::is_shared): several CLI
/// invocations, or a daemon and a CLI, may hold it at once, and each write
/// is a read-modify-write of the whole file. Every operation therefore
/// takes an OS advisory lock (`flock` on Unix, `LockFileEx` on Windows;
/// exclusive for a write, shared for a read) on a lock file next to the
/// session file, `.<name>.lock`, created with mode `0600` and never
/// removed, so two processes cannot interleave their cycles and one restore
/// a refresh token the other has just spent. The session file itself is
/// not locked: it is replaced by rename on every write. A write fails with
/// [`AuthError::Storage`] if the lock file cannot be created or is a
/// symbolic link; a read then goes ahead without the lock (a rename is
/// atomic, so it still sees a whole file).
///
/// The file I/O (and the wait for the lock) runs on Tokio's blocking pool
/// when the store is used inside a Tokio runtime, and on the caller's
/// thread otherwise.
#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "file-store")))]
#[derive(Debug)]
pub struct FileStore {
    path: std::path::PathBuf,
    /// Serializes read-modify-write cycles within this process, in front of
    /// the OS lock: cheaper than contending on the file, and it keeps one
    /// process's blocking threads from piling up on the lock file.
    lock: Arc<Mutex<()>>,
}

/// One read or write of a [`FileStore`], owned so it can run on another
/// thread. A read answers the value; a write answers `None`.
#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
enum FileOp {
    Get(String),
    Set(String, String),
    Remove(String),
}

#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
impl FileStore {
    /// Persist into `path`. The file and its parent directories are created
    /// on the first write.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// The file this store reads and writes.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Run `op` under the in-process mutex and the OS lock, on the blocking
    /// pool when there is a runtime.
    async fn run(&self, op: FileOp) -> Result<Option<String>, AuthError> {
        let path = self.path.clone();
        let lock = self.lock.clone();
        let body = move || {
            let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            file_store::apply(&path, op)
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle.spawn_blocking(body).await.unwrap_or_else(|e| {
                Err(AuthError::Storage(format!(
                    "session file operation did not complete: {e}"
                )))
            }),
            Err(_) => body(),
        }
    }
}

/// The file side of [`FileStore`]: plain blocking functions on a path.
#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
mod file_store {
    use std::collections::HashMap;
    use std::fs::{File, OpenOptions};
    use std::path::{Path, PathBuf};

    use super::FileOp;
    use crate::error::AuthError;

    /// `cannot <what> <path>: <e>`.
    fn storage_err(path: &Path, what: &str, e: std::io::Error) -> AuthError {
        AuthError::Storage(format!("cannot {} {}: {}", what, path.display(), e))
    }

    /// The file name of `path`, or the error of a path without one.
    fn file_name(path: &Path) -> Result<&std::ffi::OsStr, AuthError> {
        path.file_name().ok_or_else(|| {
            AuthError::Storage(format!(
                "session file path {} has no file name",
                path.display()
            ))
        })
    }

    /// The directory `path` is in (`.` for a bare file name).
    fn dir_of(path: &Path) -> &Path {
        match path.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => parent,
            None => Path::new("."),
        }
    }

    /// `op` on the session file at `path`, under the OS lock.
    pub(super) fn apply(path: &Path, op: FileOp) -> Result<Option<String>, AuthError> {
        match op {
            FileOp::Get(key) => {
                let _lock = FileLock::shared(path);
                Ok(load(path)?.remove(&key))
            }
            FileOp::Set(key, value) => {
                let _lock = FileLock::exclusive(path)?;
                let mut items = load(path)?;
                items.insert(key, value);
                save(path, &items)?;
                Ok(None)
            }
            FileOp::Remove(key) => {
                let _lock = FileLock::exclusive(path)?;
                let mut items = load(path)?;
                items.remove(&key);
                save(path, &items)?;
                Ok(None)
            }
        }
    }

    fn load(path: &Path) -> Result<HashMap<String, String>, AuthError> {
        use std::io::Read;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match options.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(storage_err(path, "read session file", e)),
        };
        let meta = file
            .metadata()
            .map_err(|e| storage_err(path, "read session file metadata", e))?;
        if !meta.is_file() {
            return Err(storage_err(
                path,
                "read session file",
                std::io::Error::other("not a regular file"),
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| storage_err(path, "read session file", e))?;
        if bytes.is_empty() {
            return Ok(HashMap::new());
        }
        serde_json::from_slice(&bytes).map_err(|e| {
            AuthError::Storage(format!(
                "session file {} is not valid JSON: {}",
                path.display(),
                e
            ))
        })
    }

    /// Create the directory of `path` (a write is about to happen there).
    fn create_dir(path: &Path) -> Result<(), AuthError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| storage_err(path, "create directory for", e))?;
        }
        Ok(())
    }

    fn save(path: &Path, items: &HashMap<String, String>) -> Result<(), AuthError> {
        use std::io::Write;

        let json = serde_json::to_vec_pretty(items)?;
        // `.<name>.<random>.tmp`: always longer than `<name>`, so it can never
        // be the target itself.
        let mut prefix = std::ffi::OsString::from(".");
        prefix.push(file_name(path)?);
        prefix.push(".");
        // A fresh, randomly named file created with O_CREAT | O_EXCL (so an
        // existing file or symlink at that name is never opened or followed)
        // and mode 0600; it is removed again if anything below fails.
        let mut tmp = tempfile::Builder::new()
            .prefix(&prefix)
            .suffix(".tmp")
            .tempfile_in(dir_of(path))
            .map_err(|e| storage_err(path, "create temporary file for", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| storage_err(path, "set permissions on temporary file for", e))?;
        }
        tmp.write_all(&json)
            .and_then(|()| tmp.as_file().sync_all())
            .map_err(|e| storage_err(path, "write session file", e))?;
        tmp.persist(path)
            .map(drop)
            .map_err(|e| storage_err(path, "replace session file", e.error))
    }

    /// An OS advisory lock on `.<name>.lock` next to the session file
    /// (`File::lock` / `lock_shared`: `flock`, `LockFileEx`), released when
    /// dropped (the descriptor is closed). The lock file is never removed:
    /// a process that unlinked it would leave the next one locking a
    /// different inode than the processes still holding the old one.
    struct FileLock(#[allow(dead_code)] File);

    impl FileLock {
        /// `<dir>/.<name>.lock`.
        fn path_for(path: &Path) -> Result<PathBuf, AuthError> {
            let mut name = std::ffi::OsString::from(".");
            name.push(file_name(path)?);
            name.push(".lock");
            Ok(dir_of(path).join(name))
        }

        /// Open the lock file, creating it (mode 0600) if `create`. Opened
        /// for reading and writing, as `File::lock` wants on every
        /// platform. A symbolic link at that name is refused atomically via
        /// `O_NOFOLLOW` on Unix (preventing dangling-symlink target creation
        /// and TOCTOU races), and non-regular files (e.g. FIFOs) are rejected.
        fn open(lock_path: &Path, create: bool) -> std::io::Result<File> {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create(create);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let file = match options.open(lock_path) {
                Ok(f) => f,
                #[cfg(unix)]
                Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                    return Err(std::io::Error::other("it is a symbolic link"));
                }
                Err(e) => return Err(e),
            };
            if !file.metadata()?.is_file() {
                return Err(std::io::Error::other("lock path is not a regular file"));
            }
            #[cfg(not(unix))]
            if std::fs::symlink_metadata(lock_path)?
                .file_type()
                .is_symlink()
            {
                return Err(std::io::Error::other("it is a symbolic link"));
            }
            Ok(file)
        }

        /// The exclusive lock of a write; the directory is created first.
        /// Failing to lock fails the write: without the lock a concurrent
        /// process could lose this update, or this write could restore a
        /// refresh token it has spent.
        fn exclusive(path: &Path) -> Result<Self, AuthError> {
            create_dir(path)?;
            let lock_path = Self::path_for(path)?;
            let file = Self::open(&lock_path, true)
                .map_err(|e| storage_err(&lock_path, "create lock file", e))?;
            file.lock()
                .map_err(|e| storage_err(&lock_path, "lock", e))?;
            Ok(Self(file))
        }

        /// The shared lock of a read, if the lock file exists and can be
        /// locked; `None` otherwise, and the read goes ahead without it (it
        /// never creates anything, and a rename is atomic, so it sees a
        /// whole file either way).
        fn shared(path: &Path) -> Option<Self> {
            let lock_path = Self::path_for(path).ok()?;
            let file = Self::open(&lock_path, false).ok()?;
            file.lock_shared().ok()?;
            Some(Self(file))
        }
    }
}

#[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
impl SessionStore for FileStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        Box::pin(async move { self.run(FileOp::Get(key.to_string())).await })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.run(FileOp::Set(key.to_string(), value.to_string()))
                .await
                .map(drop)
        })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move { self.run(FileOp::Remove(key.to_string())).await.map(drop) })
    }

    /// A session file is shared by every process that opens it (several
    /// CLI invocations, a daemon and a CLI): the commit guard applies, at
    /// the cost of one extra file read per refresh. Opt out with
    /// `AuthClientOptions::cross_tab(false)`.
    fn is_shared(&self) -> bool {
        true
    }
}

/// Pluggable low-level backend for [`KeyringStore`] (feature `keyring-store`,
/// native targets only).
///
/// The default backend delegates to the operating system's credential manager
/// (macOS Keychain, Windows Credential Manager, or Linux Secret Service via the
/// `keyring` crate). Implement this trait to inject a mock vault in tests or to
/// wrap a custom hardware/HSM secret store.
#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "keyring-store")))]
pub trait KeyringBackend: Send + Sync + 'static {
    /// Read the secret stored for `(service, key)`, returning `Ok(None)` when
    /// no entry exists.
    fn get(&self, service: &str, key: &str) -> Result<Option<String>, String>;
    /// Write or replace the secret stored for `(service, key)`.
    fn set(&self, service: &str, key: &str, value: &str) -> Result<(), String>;
    /// Remove `(service, key)`; removing a missing entry must return `Ok(())`.
    fn delete(&self, service: &str, key: &str) -> Result<(), String>;
}

#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
struct OsKeyringBackend;

#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
impl KeyringBackend for OsKeyringBackend {
    fn get(&self, service: &str, key: &str) -> Result<Option<String>, String> {
        let entry = keyring::Entry::new(service, key).map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn set(&self, service: &str, key: &str, value: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(service, key).map_err(|e| e.to_string())?;
        entry.set_password(value).map_err(|e| e.to_string())
    }

    fn delete(&self, service: &str, key: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(service, key).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Native OS credential-store [`SessionStore`] (feature `keyring-store`).
///
/// Persists Supabase auth sessions and PKCE code verifiers inside the platform's
/// native secret store:
/// - **macOS**: Keychain
/// - **Windows**: Credential Manager
/// - **Linux**: Secret Service (GNOME Keyring / KWallet)
///
/// Blocking keyring calls run on Tokio's blocking thread pool when a Tokio
/// runtime is active so async tasks are never stalled. Because multiple CLI or
/// desktop app instances share the OS keychain, [`SessionStore::is_shared`]
/// returns `true`.
#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
#[cfg_attr(docsrs, doc(cfg(feature = "keyring-store")))]
#[derive(Clone)]
pub struct KeyringStore {
    service: Arc<str>,
    backend: Arc<dyn KeyringBackend>,
}

#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
impl std::fmt::Debug for KeyringStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringStore")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
enum KeyringOp {
    Get(String),
    Set(String, String),
    Remove(String),
}

#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
impl KeyringStore {
    /// Create a [`KeyringStore`] backed by the operating system's native
    /// credential store under the given application `service` identifier
    /// (for example `"com.example.myapp"`).
    pub fn new(service: impl Into<String>) -> Self {
        Self::with_backend(service, Arc::new(OsKeyringBackend))
    }

    /// Create a [`KeyringStore`] with an explicit [`KeyringBackend`] (useful
    /// for deterministic unit/CI testing or custom vault integrations).
    pub fn with_backend(service: impl Into<String>, backend: Arc<dyn KeyringBackend>) -> Self {
        let s: String = service.into();
        Self {
            service: Arc::from(s),
            backend,
        }
    }

    /// The keyring service identifier configured for this store.
    pub fn service(&self) -> &str {
        &self.service
    }

    fn execute(
        service: &str,
        backend: &dyn KeyringBackend,
        op: KeyringOp,
    ) -> Result<Option<String>, AuthError> {
        match op {
            KeyringOp::Get(key) => backend
                .get(service, &key)
                .map_err(|e| AuthError::Storage(format!("keyring get '{key}': {e}"))),
            KeyringOp::Set(key, value) => backend
                .set(service, &key, &value)
                .map(|()| None)
                .map_err(|e| AuthError::Storage(format!("keyring set '{key}': {e}"))),
            KeyringOp::Remove(key) => backend
                .delete(service, &key)
                .map(|()| None)
                .map_err(|e| AuthError::Storage(format!("keyring delete '{key}': {e}"))),
        }
    }

    async fn run(&self, op: KeyringOp) -> Result<Option<String>, AuthError> {
        let service = Arc::clone(&self.service);
        let backend = Arc::clone(&self.backend);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle
                .spawn_blocking(move || Self::execute(&service, backend.as_ref(), op))
                .await
                .map_err(|e| AuthError::Storage(format!("keyring worker failed: {e}")))?
        } else {
            Self::execute(&service, backend.as_ref(), op)
        }
    }
}

#[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
impl SessionStore for KeyringStore {
    fn get_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<String>> {
        Box::pin(async move { self.run(KeyringOp::Get(key.to_string())).await })
    }

    fn set_item<'a>(&'a self, key: &'a str, value: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.run(KeyringOp::Set(key.to_string(), value.to_string()))
                .await
                .map(drop)
        })
    }

    fn remove_item<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move { self.run(KeyringOp::Remove(key.to_string())).await.map(drop) })
    }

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
        assert_eq!(
            names,
            [
                ".session.json.lock",
                "session.json",
                "session.tmp",
                "victim.txt"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The lock file has a predictable name too: a symlink planted there is
    /// not followed (a write refuses to run unlocked; a read goes ahead
    /// without the lock).
    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_does_not_follow_a_symlink_at_the_lock_path() {
        let dir = scratch_dir("lock-link");
        let path = dir.join("session.json");
        std::fs::write(&path, br#"{"k":"old"}"#).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"precious").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(".session.json.lock")).unwrap();

        let store = FileStore::new(&path);
        let err = store.set_item("k", "new").await.unwrap_err();
        assert!(
            matches!(err, AuthError::Storage(_)),
            "expected Storage error, got {err:?}"
        );
        // Dangling symlink at lock path must NOT create the target file.
        let _ = std::fs::remove_file(dir.join(".session.json.lock"));
        let non_existent = dir.join("must-not-be-created.txt");
        std::os::unix::fs::symlink(&non_existent, dir.join(".session.json.lock")).unwrap();
        let err = store.set_item("k", "new2").await.unwrap_err();
        assert!(matches!(err, AuthError::Storage(_)), "{err:?}");
        assert!(
            !non_existent.exists(),
            "dangling lock symlink must not create target file"
        );
        let _ = std::fs::remove_file(dir.join(".session.json.lock"));

        // Symlink at the session file itself is refused by load().
        let _ = std::fs::remove_file(&path);
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        let err = store.get_item("k").await.unwrap_err();
        assert!(matches!(err, AuthError::Storage(_)), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "file-store", unix))]
    #[tokio::test]
    async fn file_store_does_not_follow_a_symlink_at_the_lock_path_victim_untouched() {
        let dir = scratch_dir("lock-link-victim");
        let path = dir.join("session.json");
        std::fs::write(&path, br#"{"k":"old"}"#).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"precious").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(".session.json.lock")).unwrap();
        let store = FileStore::new(&path);
        let err = store.set_item("k", "new").await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage(m) if m.contains("lock file") && m.contains("symbolic link")),
            "{err:?}"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        assert_eq!(store.get_item("k").await.unwrap().as_deref(), Some("old"));
        assert_eq!(
            names_in(&dir),
            [".session.json.lock", "session.json", "victim.txt"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Separate `FileStore`s on one file (separate processes, as far as the
    /// OS lock is concerned: `flock` is per open file description) writing
    /// distinct keys at once: every write is kept. Without the OS lock the
    /// load-modify-save cycles interleave and most writes are lost.
    #[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn file_store_concurrent_writers_lose_no_update() {
        const WRITERS: usize = 6;
        const WRITES: usize = 20;
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-race-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let path = dir.join("session.json");
        let mut tasks = Vec::new();
        for w in 0..WRITERS {
            let path = path.clone();
            tasks.push(tokio::spawn(async move {
                let store = FileStore::new(&path);
                for i in 0..WRITES {
                    store.set_item(&format!("w{w}-{i}"), "v").await.unwrap();
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let store = FileStore::new(&path);
        let mut missing = Vec::new();
        for w in 0..WRITERS {
            for i in 0..WRITES {
                let key = format!("w{w}-{i}");
                if store.get_item(&key).await.unwrap().is_none() {
                    missing.push(key);
                }
            }
        }
        assert!(missing.is_empty(), "lost writes: {missing:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let lock = std::fs::metadata(dir.join(".session.json.lock")).unwrap();
            assert_eq!(lock.permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same, from plain threads with no Tokio runtime: the store's
    /// futures then do their I/O on the first poll.
    #[cfg(all(feature = "file-store", not(target_arch = "wasm32")))]
    #[test]
    fn file_store_concurrent_writers_without_a_runtime_lose_no_update() {
        use std::task::{Context, Poll, Waker};

        const WRITERS: usize = 6;
        const WRITES: usize = 20;
        fn complete<T>(fut: impl Future<Output = T>) -> T {
            let mut fut = std::pin::pin!(fut);
            match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(value) => value,
                Poll::Pending => panic!("a FileStore future is synchronous without a runtime"),
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "supabase-auth-file-store-threads-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let path = dir.join("session.json");
        let threads: Vec<_> = (0..WRITERS)
            .map(|w| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = FileStore::new(&path);
                    for i in 0..WRITES {
                        complete(store.set_item(&format!("w{w}-{i}"), "v")).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let store = FileStore::new(&path);
        for w in 0..WRITERS {
            for i in 0..WRITES {
                let key = format!("w{w}-{i}");
                assert_eq!(
                    complete(store.get_item(&key)).unwrap().as_deref(),
                    Some("v"),
                    "{key} was lost"
                );
            }
        }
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
        // The lock file cannot be created there (nor could the temporary file).
        let err = store.set_item("k", "new").await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage(m) if m.contains("lock file")),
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
        // ...and a write, which creates the directory for its lock file
        // first, fails there and touches nothing.
        let err = store.set_item("k", "v").await.unwrap_err();
        assert!(
            matches!(&err, AuthError::Storage(m) if m.contains("create directory")),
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
        assert_eq!(
            names_in(path.parent().unwrap()),
            [".session.json.lock", "session.json"]
        );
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
        // The refused writes create their lock files and nothing else.
        let mut expected = vec![".session.json.lock", "locked.json", "session.json"];
        if std::fs::read(&locked).is_err() {
            let store = FileStore::new(&locked);
            assert!(matches!(
                store.get_item("k").await,
                Err(AuthError::Storage(m)) if m.contains("cannot read")
            ));
            // A write needs the current contents first: refused, file untouched.
            assert!(store.set_item("k", "w").await.is_err());
            expected.insert(0, ".locked.json.lock");
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&locked).unwrap(), br#"{"k":"v"}"#);
        assert_eq!(names_in(&dir), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(feature = "keyring-store", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn keyring_store_roundtrip_and_error_mapping() {
        #[derive(Default)]
        struct MockVault {
            entries: Mutex<HashMap<(String, String), String>>,
            fail_next: Mutex<Option<String>>,
        }

        impl KeyringBackend for MockVault {
            fn get(&self, service: &str, key: &str) -> Result<Option<String>, String> {
                if let Some(msg) = self.fail_next.lock().unwrap().take() {
                    return Err(msg);
                }
                Ok(self
                    .entries
                    .lock()
                    .unwrap()
                    .get(&(service.to_string(), key.to_string()))
                    .cloned())
            }

            fn set(&self, service: &str, key: &str, value: &str) -> Result<(), String> {
                if let Some(msg) = self.fail_next.lock().unwrap().take() {
                    return Err(msg);
                }
                self.entries
                    .lock()
                    .unwrap()
                    .insert((service.to_string(), key.to_string()), value.to_string());
                Ok(())
            }

            fn delete(&self, service: &str, key: &str) -> Result<(), String> {
                if let Some(msg) = self.fail_next.lock().unwrap().take() {
                    return Err(msg);
                }
                self.entries
                    .lock()
                    .unwrap()
                    .remove(&(service.to_string(), key.to_string()));
                Ok(())
            }
        }

        let vault = Arc::new(MockVault::default());
        let store = KeyringStore::with_backend(
            "com.brainwires.test",
            Arc::clone(&vault) as Arc<dyn KeyringBackend>,
        );
        assert_eq!(store.service(), "com.brainwires.test");
        assert!(store.is_shared());
        assert!(format!("{store:?}").contains("com.brainwires.test"));

        // Empty read returns None; delete of missing key is idempotent Ok(()).
        assert_eq!(store.get_item("sb-ref-auth-token").await.unwrap(), None);
        store.remove_item("sb-ref-auth-token").await.unwrap();

        // Set / get / overwrite / delete round-trip.
        store
            .set_item("sb-ref-auth-token", "session-1")
            .await
            .unwrap();
        assert_eq!(
            store
                .get_item("sb-ref-auth-token")
                .await
                .unwrap()
                .as_deref(),
            Some("session-1")
        );
        store
            .set_item("sb-ref-auth-token", "session-2")
            .await
            .unwrap();
        assert_eq!(
            store
                .get_item("sb-ref-auth-token")
                .await
                .unwrap()
                .as_deref(),
            Some("session-2")
        );
        store.remove_item("sb-ref-auth-token").await.unwrap();
        assert_eq!(store.get_item("sb-ref-auth-token").await.unwrap(), None);

        // Backend errors map cleanly to AuthError::Storage.
        *vault.fail_next.lock().unwrap() = Some("keychain locked".to_string());
        let err = store.get_item("sb-ref-auth-token").await.unwrap_err();
        assert!(matches!(err, AuthError::Storage(ref m) if m.contains("keychain locked")));

        *vault.fail_next.lock().unwrap() = Some("permission denied".to_string());
        let err = store.set_item("sb-ref-auth-token", "v").await.unwrap_err();
        assert!(matches!(err, AuthError::Storage(ref m) if m.contains("permission denied")));

        *vault.fail_next.lock().unwrap() = Some("service unavailable".to_string());
        let err = store.remove_item("sb-ref-auth-token").await.unwrap_err();
        assert!(matches!(err, AuthError::Storage(ref m) if m.contains("service unavailable")));

        // Verify `KeyringStore::new` constructs cleanly with the OS backend.
        let os_store = KeyringStore::new("com.brainwires.os-smoke");
        assert_eq!(os_store.service(), "com.brainwires.os-smoke");
    }
}
