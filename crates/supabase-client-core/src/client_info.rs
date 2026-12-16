//! Structured `X-Client-Info` header formatting, library parameters, and
//! per-request `features` merging.
//!
//! Follows the Supabase SDK `X-Client-Info` specification:
//!
//! ```text
//! X-Client-Info: supabase-rust/<version>; platform=<Platform>; platform-architecture=<GOARCH>[; key=value ...]
//! ```

use std::collections::BTreeSet;
use std::fmt::Write;

use crate::error::{SupabaseError, SupabaseResult};
use crate::http::CLIENT_INFO;

/// SDK-owned parameter keys reserved case-insensitively when libraries append
/// custom parameters via [`ClientBuilder::client_info_param`](crate::ClientBuilder::client_info_param).
const RESERVED_KEYS: &[&str] = &[
    "platform",
    "platform-version",
    "platform-architecture",
    "runtime",
    "runtime-version",
    "framework",
    "framework-version",
    "features",
];

/// Platform name matching the Supabase SDK capability-matrix table.
pub fn detected_platform() -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    {
        Some("macOS")
    }
    #[cfg(target_os = "linux")]
    {
        Some("Linux")
    }
    #[cfg(target_os = "windows")]
    {
        Some("Windows")
    }
    #[cfg(target_os = "android")]
    {
        Some("Android")
    }
    #[cfg(target_os = "ios")]
    {
        Some("iOS")
    }
    #[cfg(target_os = "wasi")]
    {
        Some("WASIp1")
    }
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    {
        Some("browser")
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "android",
        target_os = "ios",
        target_os = "wasi",
        target_arch = "wasm32",
    )))]
    {
        let os = std::env::consts::OS;
        if os.is_empty() {
            None
        } else {
            Some(os)
        }
    }
}

/// CPU / target architecture using Go's `GOARCH` naming convention as required
/// by the Supabase SDK `X-Client-Info` specification.
pub fn detected_architecture() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86" => Some("386"),
        "x86_64" => Some("amd64"),
        "arm" => Some("arm"),
        "aarch64" => Some("arm64"),
        "loongarch64" => Some("loong64"),
        "mips" => Some("mips"),
        "mips64" => Some("mips64"),
        "powerpc64" => {
            if cfg!(target_endian = "little") {
                Some("ppc64le")
            } else {
                Some("ppc64")
            }
        }
        "riscv64" => Some("riscv64"),
        "s390x" => Some("s390x"),
        "wasm32" | "wasm64" => Some("wasm"),
        _ => None,
    }
}

/// Default structured `X-Client-Info` header value for this target:
/// `supabase-rust/<version>; platform=<Platform>; platform-architecture=<GOARCH>`.
pub fn default_client_info() -> String {
    let mut out = String::from(CLIENT_INFO);
    if let Some(platform) = detected_platform() {
        let _ = write!(out, "; platform={platform}");
    }
    if let Some(arch) = detected_architecture() {
        let _ = write!(out, "; platform-architecture={arch}");
    }
    out
}

/// Validate a library-supplied `X-Client-Info` parameter key (`^[A-Za-z0-9_-]+$`).
fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Percent-encode a parameter value per the `X-Client-Info` spec:
/// every byte outside printable ASCII (`0x20..=0x7E`), `;`, and `%` is encoded
/// as uppercase `%XX`; spaces are sent literally.
fn encode_param_value(trimmed: &str) -> String {
    let mut out = String::with_capacity(trimmed.len());
    for byte in trimmed.as_bytes() {
        if (0x20..=0x7E).contains(byte) && *byte != b';' && *byte != b'%' {
            out.push(*byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Validate and append library-supplied `key=value` parameters to an existing
/// `X-Client-Info` header value (`base`).
///
/// When `params` is empty, `base` is returned untouched.
pub fn append_client_info_params(
    base: &str,
    params: &[(String, String)],
) -> SupabaseResult<String> {
    if params.is_empty() {
        return Ok(base.to_string());
    }

    // Collect keys already present in `base` (case-insensitively).
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for seg in base.split(';').skip(1) {
        if let Some((k, _)) = seg.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                seen.insert(k.to_ascii_lowercase());
            }
        }
    }

    let mut out = String::from(base);
    for (key, value) in params {
        if !is_valid_key(key) {
            return Err(SupabaseError::Config(format!(
                "invalid X-Client-Info parameter key {:?}: must match ^[A-Za-z0-9_-]+$",
                key
            )));
        }
        let lower = key.to_ascii_lowercase();
        if RESERVED_KEYS.contains(&lower.as_str()) {
            return Err(SupabaseError::Config(format!(
                "X-Client-Info parameter key {:?} is reserved by the SDK",
                key
            )));
        }
        if !seen.insert(lower) {
            return Err(SupabaseError::Config(format!(
                "duplicate X-Client-Info parameter key {:?}",
                key
            )));
        }
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(SupabaseError::Config(format!(
                "X-Client-Info parameter {:?} must have a non-empty value",
                key
            )));
        }
        let encoded = encode_param_value(trimmed);
        let _ = write!(out, "; {key}={encoded}");
    }

    Ok(out)
}

/// Return `base` with `features` merged into a single sorted, deduplicated
/// `features=<tok1>,<tok2>` parameter (preserving any existing `features`
/// tokens from `base`).
pub fn with_client_info_features(base: &str, features: &[&str]) -> String {
    if features.is_empty() {
        return base.to_string();
    }

    let mut merged: BTreeSet<String> = features
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if merged.is_empty() {
        return base.to_string();
    }

    let mut kept_segments: Vec<&str> = Vec::new();
    for (idx, seg) in base.split(';').enumerate() {
        let trimmed = seg.trim();
        if idx > 0 {
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("features") {
                    for tok in v.split(',') {
                        let tok = tok.trim();
                        if !tok.is_empty() {
                            merged.insert(tok.to_string());
                        }
                    }
                    continue;
                }
            }
        }
        if !trimmed.is_empty() {
            kept_segments.push(trimmed);
        }
    }

    let mut out = kept_segments.join("; ");
    let feat_list: Vec<&str> = merged.iter().map(String::as_str).collect();
    if !out.is_empty() {
        out.push_str("; ");
    }
    let _ = write!(out, "features={}", feat_list.join(","));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_client_info_contains_product_platform_and_arch() {
        let info = default_client_info();
        assert!(info.starts_with(CLIENT_INFO), "{info}");
        if let Some(p) = detected_platform() {
            assert!(info.contains(&format!("; platform={p}")), "{info}");
        }
        if let Some(a) = detected_architecture() {
            assert!(
                info.contains(&format!("; platform-architecture={a}")),
                "{info}"
            );
        }
    }

    #[test]
    fn append_params_encodes_and_preserves_order() {
        let base = "supabase-rust/0.6.3; platform=Linux";
        let got = append_client_info_params(
            base,
            &[
                ("via".into(), "  my-lib/1.2.0  ".into()),
                ("middleware".into(), "oauth-protected-resource".into()),
                ("note".into(), "a;b%c café".into()),
            ],
        )
        .unwrap();
        assert_eq!(
            got,
            "supabase-rust/0.6.3; platform=Linux; via=my-lib/1.2.0; middleware=oauth-protected-resource; note=a%3Bb%25c caf%C3%A9"
        );
    }

    #[test]
    fn append_params_rejects_invalid_reserved_duplicate_and_empty() {
        let base = "supabase-rust/0.6.3; via=first/1.0";
        // Invalid key
        assert!(append_client_info_params(base, &[("bad key".into(), "x".into())]).is_err());
        assert!(append_client_info_params(base, &[("".into(), "x".into())]).is_err());
        // Reserved keys (case-insensitive)
        for reserved in [
            "platform",
            "Platform",
            "platform-version",
            "platform-architecture",
            "runtime",
            "runtime-version",
            "framework",
            "framework-version",
            "features",
            "FEATURES",
        ] {
            assert!(
                append_client_info_params(base, &[(reserved.into(), "x".into())]).is_err(),
                "{reserved} must be rejected"
            );
        }
        // Duplicate against base (case-insensitive)
        assert!(append_client_info_params(base, &[("VIA".into(), "second/2.0".into())]).is_err());
        // Duplicate within params (case-insensitive)
        assert!(append_client_info_params(
            "supabase-rust/0.6.3",
            &[("foo".into(), "1".into()), ("FOO".into(), "2".into())]
        )
        .is_err());
        // Empty after trimming
        assert!(append_client_info_params(base, &[("custom".into(), "   ".into())]).is_err());
    }

    #[test]
    fn with_features_merges_deduplicates_and_sorts() {
        assert_eq!(
            with_client_info_features("supabase-rust/0.6.3; platform=macOS", &["typed-api"]),
            "supabase-rust/0.6.3; platform=macOS; features=typed-api"
        );
        assert_eq!(
            with_client_info_features(
                "custom/1.0; Features=zeta,typed-api; via=app/1",
                &["typed-api", "alpha"]
            ),
            "custom/1.0; via=app/1; features=alpha,typed-api,zeta"
        );
    }
}
