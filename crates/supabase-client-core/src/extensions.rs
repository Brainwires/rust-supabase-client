//! Typed per-client extension slots.
//!
//! A [`SupabaseClient`](crate::SupabaseClient) owns one [`Extensions`] map,
//! shared by all of its clones. Service crates cache per-client state in it,
//! keyed by type: the auth crate keeps the client's one shared `AuthClient`
//! there, so every `client.auth()` call (on any clone) returns the same
//! session. Values live as long as the `SupabaseClient` (its last clone).
//!
//! On native targets a value must be `Send + Sync`; on wasm32 (single
//! threaded, and some service state is deliberately not `Send` there) any
//! `'static` type is accepted.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

/// Bound for a value stored in [`Extensions`]: `Any + Send + Sync + 'static`
/// on native targets, `Any + 'static` on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait Extension: Any + Send + Sync + 'static {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Any + Send + Sync + 'static> Extension for T {}

/// Bound for a value stored in [`Extensions`]: `Any + Send + Sync + 'static`
/// on native targets, `Any + 'static` on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait Extension: Any + 'static {}
#[cfg(target_arch = "wasm32")]
impl<T: Any + 'static> Extension for T {}

// Each entry is a `Box<dyn Any>` whose concrete type is `Arc<T>`, so a lookup
// downcasts to `Arc<T>` with `downcast_ref` on both targets (std only offers
// `Arc<dyn Any + Send + Sync>::downcast`, which wasm32 values cannot meet).
#[cfg(not(target_arch = "wasm32"))]
type AnyBox = Box<dyn Any + Send + Sync>;
#[cfg(target_arch = "wasm32")]
type AnyBox = Box<dyn Any>;

/// A type-keyed map of shared values, see the [module docs](self).
#[derive(Default)]
pub struct Extensions {
    map: RwLock<HashMap<TypeId, AnyBox>>,
}

impl Extensions {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of type `T`, if one is stored.
    pub fn get<T: Extension>(&self) -> Option<Arc<T>> {
        let map = self.map.read().unwrap_or_else(|p| p.into_inner());
        map.get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<Arc<T>>())
            .cloned()
    }

    /// Store `value`, replacing a previous value of the same type, and return
    /// the stored handle.
    pub fn insert<T: Extension>(&self, value: T) -> Arc<T> {
        let arc = Arc::new(value);
        let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
        map.insert(TypeId::of::<T>(), Box::new(arc.clone()));
        arc
    }

    /// The value of type `T`, creating it with `init` (under the write lock,
    /// so `init` runs at most once per missing value) if none is stored.
    ///
    /// `init` must not touch this map (it would deadlock); read anything it
    /// needs from the map first.
    pub fn get_or_insert_with<T: Extension>(&self, init: impl FnOnce() -> T) -> Arc<T> {
        match self.get_or_try_insert_with::<T, std::convert::Infallible>(|| Ok(init())) {
            Ok(v) => v,
        }
    }

    /// Like [`get_or_insert_with`](Self::get_or_insert_with), for a fallible
    /// initializer. An error leaves the map unchanged.
    pub fn get_or_try_insert_with<T: Extension, E>(
        &self,
        init: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        if let Some(v) = self.get::<T>() {
            return Ok(v);
        }
        let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = map
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<Arc<T>>())
        {
            return Ok(v.clone());
        }
        let arc = Arc::new(init()?);
        map.insert(TypeId::of::<T>(), Box::new(arc.clone()));
        Ok(arc)
    }

    /// Remove and return the value of type `T`.
    pub fn remove<T: Extension>(&self) -> Option<Arc<T>> {
        let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
        map.remove(&TypeId::of::<T>())
            .and_then(|b| b.downcast::<Arc<T>>().ok())
            .map(|b| *b)
    }

    /// Whether a value of type `T` is stored.
    pub fn contains<T: Extension>(&self) -> bool {
        let map = self.map.read().unwrap_or_else(|p| p.into_inner());
        map.contains_key(&TypeId::of::<T>())
    }

    /// Number of stored values.
    pub fn len(&self) -> usize {
        self.map.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extensions")
            .field("len", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct Counter(u32);
    #[derive(Debug, PartialEq)]
    struct Name(String);

    #[test]
    fn get_insert_remove_by_type() {
        let ext = Extensions::new();
        assert!(ext.is_empty());
        assert!(ext.get::<Counter>().is_none());
        let c = ext.insert(Counter(1));
        assert_eq!(*c, Counter(1));
        assert_eq!(*ext.get::<Counter>().unwrap(), Counter(1));
        assert!(Arc::ptr_eq(&c, &ext.get::<Counter>().unwrap()));
        assert!(ext.get::<Name>().is_none());
        ext.insert(Name("x".into()));
        assert_eq!(ext.len(), 2);
        // Replacing keeps the type key but changes the value.
        ext.insert(Counter(2));
        assert_eq!(*ext.get::<Counter>().unwrap(), Counter(2));
        assert_eq!(ext.len(), 2);
        assert_eq!(*ext.remove::<Counter>().unwrap(), Counter(2));
        assert!(!ext.contains::<Counter>());
        assert!(ext.contains::<Name>());
    }

    #[test]
    fn get_or_insert_runs_init_once() {
        let ext = Extensions::new();
        let mut calls = 0;
        let a = ext.get_or_insert_with(|| {
            calls += 1;
            Counter(7)
        });
        let b = ext.get_or_insert_with(|| {
            calls += 1;
            Counter(8)
        });
        assert_eq!(calls, 1);
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(*b, Counter(7));
    }

    #[test]
    fn failed_init_leaves_map_unchanged() {
        let ext = Extensions::new();
        let r: Result<Arc<Counter>, &str> = ext.get_or_try_insert_with(|| Err("no"));
        assert_eq!(r.unwrap_err(), "no");
        assert!(!ext.contains::<Counter>());
        let ok: Result<Arc<Counter>, &str> = ext.get_or_try_insert_with(|| Ok(Counter(1)));
        assert_eq!(*ok.unwrap(), Counter(1));
    }

    #[test]
    fn debug_shows_only_len() {
        let ext = Extensions::new();
        ext.insert(Name("secret".into()));
        let dbg = format!("{:?}", ext);
        assert!(dbg.contains("len: 1"), "{dbg}");
        assert!(!dbg.contains("secret"));
    }
}
