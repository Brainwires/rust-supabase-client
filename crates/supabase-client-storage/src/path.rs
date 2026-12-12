//! Validation of bucket ids and object paths that end up in request URLs.
//!
//! Each piece is pushed as its own URL path segment (so `?`, `#`, `%` and
//! spaces are percent-encoded), and `.`/`..` segments are rejected so a
//! caller-supplied name can never move the request to another endpoint.
//!
//! Object paths are normalized like storage-js (`_removeEmptyFolders`):
//! leading and trailing slashes are stripped and repeated slashes collapse
//! to one, so `"/a//b/"` addresses the object `a/b`.

use crate::error::StorageError;

/// Validate a bucket id: one non-empty segment that is not `.` or `..`.
pub(crate) fn bucket_segment(id: &str) -> Result<&str, StorageError> {
    if id.is_empty() || id == "." || id == ".." || id.contains('/') {
        return Err(StorageError::InvalidPath(format!(
            "invalid bucket id {:?}: must be a single non-empty path segment other than \".\" or \"..\"",
            id
        )));
    }
    Ok(id)
}

/// Split an object path on `/`, dropping empty segments (leading, trailing
/// and repeated slashes) and rejecting `.` and `..` segments.
pub(crate) fn object_segments(path: &str) -> Result<Vec<&str>, StorageError> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(StorageError::InvalidPath(format!(
            "object path {:?} is empty",
            path
        )));
    }
    if segments.iter().any(|seg| *seg == "." || *seg == "..") {
        return Err(StorageError::InvalidPath(format!(
            "invalid object path {:?}: segments must not be \".\" or \"..\"",
            path
        )));
    }
    Ok(segments)
}

/// The normalized object key (`"/a//b/"` -> `"a/b"`), validated like
/// [`object_segments`].
pub(crate) fn normalize_object_path(path: &str) -> Result<String, StorageError> {
    Ok(object_segments(path)?.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_rejects_traversal() {
        for bad in ["", ".", "..", "a/b", "../../rest/v1/x"] {
            assert!(bucket_segment(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(bucket_segment("avatars").unwrap(), "avatars");
        assert_eq!(bucket_segment("a b?c#d").unwrap(), "a b?c#d");
    }

    #[test]
    fn object_rejects_traversal() {
        for bad in ["", "/", "//", "../x", "a/../b", "a/./b", ".", "/../a"] {
            assert!(object_segments(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(
            object_segments("dir/a b#c.png").unwrap(),
            vec!["dir", "a b#c.png"]
        );
        assert_eq!(object_segments("...").unwrap(), vec!["..."]);
    }

    #[test]
    fn object_paths_are_normalized_like_storage_js() {
        assert_eq!(object_segments("/a").unwrap(), vec!["a"]);
        assert_eq!(object_segments("a/").unwrap(), vec!["a"]);
        assert_eq!(object_segments("a//b").unwrap(), vec!["a", "b"]);
        assert_eq!(object_segments("//a///b//").unwrap(), vec!["a", "b"]);
        assert_eq!(normalize_object_path("/dir//f.txt/").unwrap(), "dir/f.txt");
    }
}
