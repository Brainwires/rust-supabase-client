//! `@supabase/ssr`-compatible `base64-` encoding and 4 KB cookie chunking.
//!
//! Supabase sessions (especially with custom JWT claims or provider tokens)
//! routinely exceed the 4,096-byte browser cookie limit. Following
//! `@supabase/ssr`, values are encoded as `base64-<base64url_no_pad(utf8)>` and
//! split across `<key>.0`, `<key>.1`, ... when their serialized length exceeds
//! [`MAX_CHUNK_SIZE`] (3,180 bytes).

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::cookie::{CookieOptions, CookieWrite};

/// Prefix used by `@supabase/ssr` for URL-safe base64-encoded cookie payloads.
pub const BASE64_PREFIX: &str = "base64-";

/// Maximum byte length of one cookie chunk's encoded value (matches
/// `@supabase/ssr`'s `MAX_CHUNK_SIZE = 3180`, leaving headroom for cookie name
/// and attributes under the 4,096-byte browser limit).
pub const MAX_CHUNK_SIZE: usize = 3180;

/// Encode a UTF-8 storage string into the `@supabase/ssr` `base64-` wire format.
pub fn encode_cookie_payload(raw: &str) -> String {
    let mut out = String::with_capacity(BASE64_PREFIX.len() + raw.len() * 4 / 3 + 4);
    out.push_str(BASE64_PREFIX);
    URL_SAFE_NO_PAD.encode_string(raw.as_bytes(), &mut out);
    out
}

/// Decode a `@supabase/ssr` cookie payload.
///
/// Values prefixed with `base64-` are decoded via URL-safe Base64 (accepting
/// padded or unpadded input); unprefixed values are returned verbatim for
/// backwards compatibility with raw JSON cookies.
pub fn decode_cookie_payload(encoded: &str) -> Option<String> {
    if let Some(b64) = encoded.strip_prefix(BASE64_PREFIX) {
        let stripped = b64.trim_end_matches('=');
        let bytes = URL_SAFE_NO_PAD.decode(stripped).ok()?;
        String::from_utf8(bytes).ok()
    } else {
        Some(encoded.to_string())
    }
}

/// Split an ASCII-safe encoded payload string into chunks of at most
/// `max_chunk_size` bytes.
///
/// Every returned chunk is non-empty (except when `encoded` itself is empty,
/// which produces one empty chunk so single-cookie writes still store `""`).
pub fn split_chunks(encoded: &str, max_chunk_size: usize) -> Vec<String> {
    let cap = max_chunk_size.max(1);
    if encoded.len() <= cap {
        return vec![encoded.to_string()];
    }
    let mut chunks = Vec::with_capacity(encoded.len().div_ceil(cap));
    let mut rest = encoded;
    while !rest.is_empty() {
        let mut cut = rest.len().min(cap);
        while cut > 0 && !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            // Single multi-byte char wider than `cap`; take that one char.
            cut = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        let (head, tail) = rest.split_at(cut);
        chunks.push(head.to_string());
        rest = tail;
    }
    chunks
}

/// Parse a chunk index from `cookie_name` if it has the form `<key>.<digits>`.
fn chunk_index_of(key: &str, cookie_name: &str) -> Option<usize> {
    let suffix = cookie_name.strip_prefix(key)?.strip_prefix('.')?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse().ok()
}

/// Reassemble and decode the stored value for `key` from a list of cookies.
///
/// Checks an unchunked cookie `<key>` first; otherwise collects contiguous
/// `<key>.0`, `<key>.1`, ... chunks until the first gap.
pub fn read_chunked_cookie(key: &str, cookies: &[(String, String)]) -> Option<String> {
    if let Some((_, value)) = cookies.iter().rev().find(|(name, _)| name == key) {
        return decode_cookie_payload(value);
    }

    let mut indexed: BTreeMap<usize, &str> = BTreeMap::new();
    for (name, value) in cookies {
        if let Some(idx) = chunk_index_of(key, name) {
            indexed.insert(idx, value.as_str());
        }
    }
    if indexed.is_empty() {
        return None;
    }

    let mut combined = String::new();
    for idx in 0.. {
        match indexed.get(&idx) {
            Some(part) => combined.push_str(part),
            None => break,
        }
    }
    if combined.is_empty() {
        return None;
    }
    decode_cookie_payload(&combined)
}

/// Build the exact set of [`CookieWrite`] mutations needed to store `raw_value`
/// under `key` (writing either `<key>` or `<key>.0..N`, and expiring any stale
/// chunks or single cookie left over from a previous write).
pub fn build_set_cookie_writes(
    key: &str,
    raw_value: &str,
    existing_cookies: &[(String, String)],
    options: &CookieOptions,
) -> Vec<CookieWrite> {
    build_set_cookie_writes_with_limit(key, raw_value, existing_cookies, options, MAX_CHUNK_SIZE)
}

/// Same as [`build_set_cookie_writes`] with an explicit chunk size limit.
pub fn build_set_cookie_writes_with_limit(
    key: &str,
    raw_value: &str,
    existing_cookies: &[(String, String)],
    options: &CookieOptions,
    max_chunk_size: usize,
) -> Vec<CookieWrite> {
    let encoded = encode_cookie_payload(raw_value);
    let chunks = split_chunks(&encoded, max_chunk_size);
    let mut writes = Vec::new();

    if chunks.len() == 1 {
        writes.push(CookieWrite::set(key, &chunks[0], options.clone()));
        // Expire any stale chunked cookies `<key>.0`, `<key>.1`, ...
        let mut stale: Vec<usize> = existing_cookies
            .iter()
            .filter_map(|(name, _)| chunk_index_of(key, name))
            .collect();
        stale.sort_unstable();
        stale.dedup();
        for idx in stale {
            writes.push(CookieWrite::delete(format!("{key}.{idx}"), options.clone()));
        }
    } else {
        // Expire stale single cookie if present.
        if existing_cookies.iter().any(|(name, _)| name == key) {
            writes.push(CookieWrite::delete(key, options.clone()));
        }
        for (idx, chunk) in chunks.iter().enumerate() {
            writes.push(CookieWrite::set(
                format!("{key}.{idx}"),
                chunk,
                options.clone(),
            ));
        }
        // Expire any trailing stale chunks `>= chunks.len()`.
        let mut stale: Vec<usize> = existing_cookies
            .iter()
            .filter_map(|(name, _)| chunk_index_of(key, name))
            .filter(|&idx| idx >= chunks.len())
            .collect();
        stale.sort_unstable();
        stale.dedup();
        for idx in stale {
            writes.push(CookieWrite::delete(format!("{key}.{idx}"), options.clone()));
        }
    }

    writes
}

/// Build the [`CookieWrite`] deletions needed to completely remove `key` and
/// every `<key>.<idx>` chunk.
pub fn build_delete_cookie_writes(
    key: &str,
    existing_cookies: &[(String, String)],
    options: &CookieOptions,
) -> Vec<CookieWrite> {
    let mut writes = Vec::new();
    let has_single = existing_cookies.iter().any(|(name, _)| name == key);
    let mut indices: Vec<usize> = existing_cookies
        .iter()
        .filter_map(|(name, _)| chunk_index_of(key, name))
        .collect();
    indices.sort_unstable();
    indices.dedup();

    if has_single || indices.is_empty() {
        writes.push(CookieWrite::delete(key, options.clone()));
    }
    for idx in indices {
        writes.push(CookieWrite::delete(format!("{key}.{idx}"), options.clone()));
    }
    writes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(state: &mut Vec<(String, String)>, writes: Vec<CookieWrite>) {
        for w in writes {
            state.retain(|(k, _)| k != &w.name);
            if w.options.max_age != Some(0) {
                state.push((w.name, w.value));
            }
        }
    }

    #[test]
    fn small_payload_uses_single_cookie_and_base64_prefix() {
        let mut jar = Vec::new();
        let writes = build_set_cookie_writes(
            "sb-demo-auth-token",
            r#"{"access_token":"jwt","refresh_token":"rt"}"#,
            &jar,
            &CookieOptions::default(),
        );
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].name, "sb-demo-auth-token");
        assert!(writes[0].value.starts_with(BASE64_PREFIX));
        apply(&mut jar, writes);
        assert_eq!(
            read_chunked_cookie("sb-demo-auth-token", &jar).as_deref(),
            Some(r#"{"access_token":"jwt","refresh_token":"rt"}"#)
        );
    }

    #[test]
    fn large_payload_chunks_and_cleans_up_stale_chunks() {
        let mut jar = Vec::new();
        let big = "x".repeat(8_000);
        let writes =
            build_set_cookie_writes("sb-demo-auth-token", &big, &jar, &CookieOptions::default());
        assert!(
            writes.len() >= 4,
            "expected >= 4 chunks, got {}",
            writes.len()
        );
        for w in &writes {
            assert!(w.value.len() <= MAX_CHUNK_SIZE);
        }
        apply(&mut jar, writes);
        assert_eq!(
            read_chunked_cookie("sb-demo-auth-token", &jar).as_deref(),
            Some(big.as_str())
        );

        // Shrink to a smaller chunked value -> trailing chunks must be expired!
        let medium = "y".repeat(3_500);
        let writes2 = build_set_cookie_writes(
            "sb-demo-auth-token",
            &medium,
            &jar,
            &CookieOptions::default(),
        );
        assert!(writes2.iter().any(|w| w.options.max_age == Some(0)));
        apply(&mut jar, writes2);
        assert_eq!(
            read_chunked_cookie("sb-demo-auth-token", &jar).as_deref(),
            Some(medium.as_str())
        );

        // Shrink to single cookie -> all .0/.1 chunks must be expired!
        let writes3 = build_set_cookie_writes(
            "sb-demo-auth-token",
            "small",
            &jar,
            &CookieOptions::default(),
        );
        apply(&mut jar, writes3);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar[0].0, "sb-demo-auth-token");
        assert_eq!(
            read_chunked_cookie("sb-demo-auth-token", &jar).as_deref(),
            Some("small")
        );

        // Delete removes everything.
        let del = build_delete_cookie_writes("sb-demo-auth-token", &jar, &CookieOptions::default());
        apply(&mut jar, del);
        assert!(jar.is_empty());
        assert_eq!(read_chunked_cookie("sb-demo-auth-token", &jar), None);
    }

    #[test]
    fn raw_unprefixed_cookie_decodes_verbatim() {
        let jar = vec![(
            "sb-demo-auth-token".to_string(),
            r#"{"access_token":"raw"}"#.to_string(),
        )];
        assert_eq!(
            read_chunked_cookie("sb-demo-auth-token", &jar).as_deref(),
            Some(r#"{"access_token":"raw"}"#)
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod prop_tests {
        use super::*;
        use crate::callback::{is_safe_relative_path, validate_next_redirect};
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn chunking_roundtrips_arbitrary_utf8_and_respects_size_ceiling(
                payload in "\\PC{0,9000}",
                max_chunk in 64usize..4000,
            ) {
                let encoded = encode_cookie_payload(&payload);
                prop_assert!(encoded.starts_with(BASE64_PREFIX));
                let chunks = split_chunks(&encoded, max_chunk);
                prop_assert!(!chunks.is_empty());
                for val in &chunks {
                    prop_assert!(val.len() <= max_chunk, "chunk exceeded max_chunk: {}", val.len());
                }
                let mut jar = Vec::new();
                let writes = build_set_cookie_writes_with_limit(
                    "sb-prop",
                    &payload,
                    &jar,
                    &CookieOptions::default(),
                    max_chunk,
                );
                apply(&mut jar, writes);
                let recovered = read_chunked_cookie("sb-prop", &jar);
                prop_assert_eq!(recovered.as_deref(), Some(payload.as_str()));
            }

            #[test]
            fn validate_next_redirect_never_panics_and_blocks_open_redirects(raw in "\\PC{0,160}") {
                let out = validate_next_redirect(Some(&raw), "/fallback");
                prop_assert!(out.starts_with('/'));
                prop_assert!(!out.starts_with("//"));
                prop_assert!(!out.starts_with("/\\"));
                prop_assert!(!out.contains('\r'));
                prop_assert!(!out.contains('\n'));
                prop_assert!(is_safe_relative_path(&out));
            }
        }
    }
}
