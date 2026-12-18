//! Validation of bucket ids and object paths that end up in request URLs.
//!
//! Each piece is pushed as its own URL path segment (so `?`, `#`, `%` and
//! spaces are percent-encoded), and `.`/`..` segments are rejected so a
//! caller-supplied name can never move the request to another endpoint.
//!
//! ASCII tab, LF and CR are rejected too: `Url` silently deletes them from
//! its input, so `"a\tb"` would address `ab` and `".\t."` would become a
//! `..` segment after the dot-segment check.
//!
//! Object paths are normalized like storage-js (`_removeEmptyFolders`):
//! leading and trailing slashes are stripped and repeated slashes collapse
//! to one, so `"/a//b/"` addresses the object `a/b`.

use crate::error::StorageError;

/// Characters `Url` strips from its input (WHATWG URL parsing).
pub(crate) const STRIPPED_BY_URL: [char; 3] = ['\t', '\n', '\r'];

/// Validate a bucket id: one non-empty segment that is not `.` or `..`
/// and has no tab or newline.
pub(crate) fn bucket_segment(id: &str) -> Result<&str, StorageError> {
    if id.is_empty() || id == "." || id == ".." || id.contains('/') || id.contains(STRIPPED_BY_URL)
    {
        return Err(StorageError::InvalidPath(format!(
            "invalid bucket id {:?}: must be a single non-empty path segment other than \".\" or \"..\", without tabs or newlines",
            id
        )));
    }
    Ok(id)
}

/// Split an object path on `/`, dropping empty segments (leading, trailing
/// and repeated slashes) and rejecting `.` and `..` segments and paths with
/// a tab or newline.
pub(crate) fn object_segments(path: &str) -> Result<Vec<&str>, StorageError> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(StorageError::InvalidPath(format!(
            "object path {:?} is empty",
            path
        )));
    }
    if path.contains(STRIPPED_BY_URL) {
        return Err(StorageError::InvalidPath(format!(
            "invalid object path {:?}: must not contain tabs or newlines",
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

    // ─── Property tests: request paths never leave the bucket prefix ───

    use crate::StorageClient;
    use proptest::prelude::*;

    /// Percent-decode one URL path segment.
    fn decode(seg: &str) -> String {
        let bytes = seg.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    /// The decoded path segments of `url`.
    fn decoded_segments(url: &url::Url) -> Vec<String> {
        url.path_segments().unwrap().map(decode).collect()
    }

    /// One object path segment: arbitrary text without `/`, or one of the
    /// inputs that path handling has to get right.
    fn segment() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => "[^/]{0,12}",
            1 => prop::sample::select(vec![
                "", ".", "..", "...", "%2e%2e", "%2E%2E", "%2e", ".%2e", "%2F", "%00",
                "\\", "..\\..", "a\\..\\b", "\0", "a\0b", " ", "a b", "#", "?", "%",
                "\t", ".\t.", ".\n.", "\r..", "a\tb", "..\n",
                "+", "&", "=", ";", "é", "日本", "🦀", "a?b#c%d+e", "\u{1f}", "\u{7f}",
            ])
            .prop_map(str::to_string),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Valid paths round-trip segment by segment under
        /// `/storage/v1/object/<bucket>/`; paths with `.`/`..` segments or
        /// no segments are rejected. Never a different prefix.
        #[test]
        fn object_url_segments_round_trip(
            segs in prop::collection::vec(segment(), 0..6),
            leading in "/{0,2}",
            trailing in "/{0,2}",
        ) {
            let path = format!("{leading}{}{trailing}", segs.join("/"));
            let expected: Vec<&str> =
                segs.iter().map(String::as_str).filter(|s| !s.is_empty()).collect();
            let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
            let result = st.from("b").object_url(&["object"], &path);
            let invalid = expected.is_empty()
                || expected.iter().any(|s| *s == "." || *s == ".." || s.contains(STRIPPED_BY_URL));
            if invalid {
                prop_assert!(matches!(result, Err(StorageError::InvalidPath(_))), "{:?}: {:?}", path, result);
            } else {
                let url = result.unwrap();
                prop_assert_eq!(url.host_str(), Some("x.supabase.co"));
                prop_assert!(url.query().is_none());
                prop_assert!(url.fragment().is_none());
                let got = decoded_segments(&url);
                prop_assert_eq!(&got[..4], &["storage", "v1", "object", "b"][..]);
                prop_assert_eq!(&got[4..], &expected[..], "{:?} -> {}", path, url);
                // The normalized key is the same segments joined by `/`.
                prop_assert_eq!(normalize_object_path(&path).unwrap(), expected.join("/"));
            }
        }

        /// The infallible public-URL builders drop bad segments instead of
        /// failing, but the URL always stays under the bucket prefix.
        #[test]
        fn public_url_stays_under_bucket_prefix(
            segs in prop::collection::vec(segment(), 0..6),
        ) {
            let path = segs.join("/");
            let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
            let url = url::Url::parse(&st.from("b").get_public_url(&path)).unwrap();
            prop_assert!(url.query().is_none());
            let got = decoded_segments(&url);
            prop_assert_eq!(&got[..5], &["storage", "v1", "object", "public", "b"][..]);
            // `Url` deletes tabs and newlines; dot segments that leaves
            // are dropped, never resolved.
            let kept: Vec<String> = segs
                .iter()
                .map(|s| s.replace(STRIPPED_BY_URL, ""))
                .filter(|s| !s.is_empty() && s != "." && s != "..")
                .collect();
            let rest: Vec<String> = got[5..].iter().filter(|s| !s.is_empty()).cloned().collect();
            prop_assert_eq!(rest, kept);
        }

        /// Bucket ids are one segment: anything else is rejected, and an
        /// accepted id round-trips through the URL.
        #[test]
        fn bucket_segment_round_trips(id in segment(), slash in any::<bool>()) {
            let id = if slash { format!("{id}/x") } else { id };
            let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
            let result = st.from(&id).object_url(&["object"], "f");
            if id.is_empty() || id == "." || id == ".." || id.contains('/') || id.contains(STRIPPED_BY_URL) {
                prop_assert!(matches!(result, Err(StorageError::InvalidPath(_))));
                prop_assert!(bucket_segment(&id).is_err());
            } else {
                let got = decoded_segments(&result.unwrap());
                prop_assert_eq!(got, vec!["storage", "v1", "object", id.as_str(), "f"]);
            }
        }
    }

    #[test]
    fn explicit_encodings() {
        let st = StorageClient::new("https://x.supabase.co", "k").unwrap();
        let cases = [
            (
                "é/日本/🦀.png",
                "/storage/v1/object/b/%C3%A9/%E6%97%A5%E6%9C%AC/%F0%9F%A6%80.png",
            ),
            ("a b/c", "/storage/v1/object/b/a%20b/c"),
            ("#/?/%/+", "/storage/v1/object/b/%23/%3F/%25/+"),
            // Encoded dots and slashes are literal names, not traversal.
            ("%2e%2e/%2F", "/storage/v1/object/b/%252e%252e/%252F"),
            // Backslash is not a separator (special-scheme parsers would
            // treat a raw `\` as `/`, so it is escaped).
            ("..\\..\\rest", "/storage/v1/object/b/..%5C..%5Crest"),
            ("a\0b", "/storage/v1/object/b/a%00b"),
            ("//lead//double//", "/storage/v1/object/b/lead/double"),
        ];
        for (input, want) in cases {
            let url = st.from("b").object_url(&["object"], input).unwrap();
            assert_eq!(url.path(), want, "{input:?}");
            assert!(
                url.query().is_none() && url.fragment().is_none(),
                "{input:?}"
            );
        }
        for bad in [
            "..",
            "a/..",
            "./a",
            "a/./b",
            "//..//",
            "",
            "///",
            "a\tb",
            "x/.\t./.\t./rest/v1/t",
            ".\n./.\r./x",
        ] {
            assert!(
                matches!(
                    st.from("b").object_url(&["object"], bad),
                    Err(StorageError::InvalidPath(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod lean_oracle_storage_path_tests {
        use super::*;
        use std::io::{BufRead, BufReader, Write};
        use std::path::PathBuf;
        use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
        use std::sync::{Mutex, OnceLock};

        struct LeanOracle {
            child: Child,
            stdin: ChildStdin,
            stdout: BufReader<ChildStdout>,
        }

        impl LeanOracle {
            fn spawn() -> Option<Self> {
                let bin = std::env::var_os("SUPABASE_LEAN_ORACLE")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                            .join("../../formal/lean/.lake/build/bin/supabase-oracle")
                    });
                if !bin.exists() {
                    if std::env::var_os("SUPABASE_LEAN_ORACLE").is_some() {
                        panic!("SUPABASE_LEAN_ORACLE set to {:?}, but file not found", bin);
                    }
                    return None;
                }
                let mut child = Command::new(&bin)
                    .arg("batch")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("spawn supabase-oracle");
                let stdin = child.stdin.take().expect("oracle stdin");
                let stdout = BufReader::new(child.stdout.take().expect("oracle stdout"));
                Some(Self {
                    child,
                    stdin,
                    stdout,
                })
            }

            fn query(&mut self, cmd: &str) -> String {
                writeln!(self.stdin, "{cmd}").expect("write to oracle");
                self.stdin.flush().expect("flush oracle");
                let mut line = String::new();
                self.stdout.read_line(&mut line).expect("read from oracle");
                line.trim_end_matches(['\r', '\n']).to_string()
            }
        }

        impl Drop for LeanOracle {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }

        fn with_oracle<R>(f: impl FnOnce(&mut LeanOracle) -> R) -> Option<R> {
            static ORACLE: OnceLock<Mutex<Option<LeanOracle>>> = OnceLock::new();
            let mutex = ORACLE.get_or_init(|| Mutex::new(LeanOracle::spawn()));
            let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_mut().map(f)
        }

        fn oracle_available() -> bool {
            with_oracle(|_| ()).is_some()
        }

        fn hex_encode_str(s: &str) -> String {
            if s.is_empty() {
                return "-".to_string();
            }
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(s.len() * 2);
            for &b in s.as_bytes() {
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            out
        }

        fn hex_decode_str(hex: &str) -> String {
            if hex == "-" {
                return String::new();
            }
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            String::from_utf8(bytes).unwrap()
        }

        fn proptest_cfg() -> ProptestConfig {
            let mut cfg = ProptestConfig::default();
            if std::env::var_os("PROPTEST_CASES").is_none() {
                cfg.cases = 256;
            }
            cfg
        }

        proptest! {
            #![proptest_config(proptest_cfg())]

            /// Fuzz `bucket_segment` against Lean `StoragePathAndTus.bucketSegment`.
            #[test]
            fn lean_oracle_proptest_storage_bucket_segment(
                id in segment(),
                slash in any::<bool>(),
            ) {
                if !oracle_available() {
                    return Ok(());
                }
                let raw = if slash { format!("{id}/x") } else { id };
                let lean = with_oracle(|o| {
                    o.query(&format!("storage-bucket-hex {}", hex_encode_str(&raw)))
                })
                .unwrap();
                let rust_ok = bucket_segment(&raw).is_ok();
                prop_assert_eq!(rust_ok, lean == "ok", "bucket_segment mismatch for {:?}", raw);
            }

            /// Fuzz `normalize_object_path` against Lean `StoragePathAndTus.normalizeObjectPath`.
            #[test]
            fn lean_oracle_proptest_storage_object_path(
                segs in prop::collection::vec(segment(), 0..6),
                leading in "/{0,2}",
                trailing in "/{0,2}",
            ) {
                if !oracle_available() {
                    return Ok(());
                }
                let path = format!("{leading}{}{trailing}", segs.join("/"));
                let lean = with_oracle(|o| {
                    o.query(&format!("storage-obj-hex {}", hex_encode_str(&path)))
                })
                .unwrap();
                match normalize_object_path(&path) {
                    Ok(norm) => {
                        let expected_hex = lean
                            .strip_prefix("ok ")
                            .expect("Lean should accept valid object path");
                        prop_assert_eq!(norm, hex_decode_str(expected_hex));
                    }
                    Err(_) => {
                        prop_assert_eq!(lean, "err", "Lean should reject invalid path {:?}", path);
                    }
                }
            }
        }
    }
}
