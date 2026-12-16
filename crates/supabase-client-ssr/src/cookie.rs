//! RFC 6265 cookie parsing, validation, and `Set-Cookie` serialization with
//! secure SSR defaults (`HttpOnly; Secure; SameSite=Lax; Path=/`).

use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};

use crate::error::SsrError;

/// Default cookie lifetime matching `@supabase/ssr` (400 days, the RFC/browser
/// upper cap).
pub const DEFAULT_COOKIE_MAX_AGE_SECS: i64 = 400 * 24 * 60 * 60;

/// Characters that must be percent-encoded inside a cookie value (matches JS
/// `encodeURIComponent` for RFC 6265 cookie-octet safety).
const COOKIE_VALUE_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b',')
    .add(b';')
    .add(b'\\')
    .add(b'%');

/// `SameSite` attribute of a `Set-Cookie` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameSite {
    /// `SameSite=Lax` (recommended default for OAuth / PKCE top-level redirects).
    #[default]
    Lax,
    /// `SameSite=Strict`.
    Strict,
    /// `SameSite=None` (requires `Secure`).
    None,
}

impl SameSite {
    /// Header attribute text.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
            Self::None => "None",
        }
    }
}

/// Attributes applied to cookies written by [`CookieSessionStore`](crate::CookieSessionStore).
///
/// Defaults to secure production values matching `@supabase/ssr`:
/// - `http_only = true`
/// - `secure = true`
/// - `same_site = SameSite::Lax`
/// - `path = "/"`
/// - `max_age = Some(400 days)`
///
/// For local `http://localhost` development, use [`CookieOptions::dev_localhost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieOptions {
    /// Cookie `Path` attribute (default: `"/"`).
    pub path: String,
    /// Optional `Domain` attribute (default: `None` — host-only cookie).
    pub domain: Option<String>,
    /// Optional `Max-Age` in seconds (default: `Some(400 days)`).
    pub max_age: Option<i64>,
    /// `HttpOnly` flag (default: `true`).
    pub http_only: bool,
    /// `Secure` flag (default: `true`).
    pub secure: bool,
    /// `SameSite` attribute (default: `SameSite::Lax`).
    pub same_site: SameSite,
}

impl Default for CookieOptions {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            domain: None,
            max_age: Some(DEFAULT_COOKIE_MAX_AGE_SECS),
            http_only: true,
            secure: true,
            same_site: SameSite::Lax,
        }
    }
}

impl CookieOptions {
    /// Create secure production cookie options (same as `Default`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Cookie options suitable for local `http://localhost` development
    /// (`secure = false`, keeping `http_only = true` and `same_site = Lax`).
    pub fn dev_localhost() -> Self {
        Self {
            secure: false,
            ..Self::default()
        }
    }

    /// Set the `Path` attribute.
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// Set the `Domain` attribute.
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Set `Max-Age` in seconds (`None` makes a session cookie).
    pub fn max_age(mut self, seconds: Option<i64>) -> Self {
        self.max_age = seconds;
        self
    }

    /// Set `HttpOnly`.
    pub fn http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }

    /// Set `Secure`.
    pub fn secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    /// Set `SameSite`.
    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }
}

/// A cookie mutation requested by the SSR session store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieWrite {
    /// Cookie name (e.g. `sb-<ref>-auth-token` or `sb-<ref>-auth-token.0`).
    pub name: String,
    /// Raw cookie value (empty string when expiring/deleting a cookie).
    pub value: String,
    /// Attributes to attach to the `Set-Cookie` header.
    pub options: CookieOptions,
}

impl CookieWrite {
    /// Build a cookie write that stores `value` under `name`.
    pub fn set(name: impl Into<String>, value: impl Into<String>, options: CookieOptions) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            options,
        }
    }

    /// Build a cookie write that expires/deletes `name` immediately (`Max-Age=0`).
    pub fn delete(name: impl Into<String>, mut options: CookieOptions) -> Self {
        options.max_age = Some(0);
        Self {
            name: name.into(),
            value: String::new(),
            options,
        }
    }
}

/// Validate an RFC 6265 / RFC 9110 cookie token name.
pub fn validate_cookie_name(name: &str) -> Result<(), SsrError> {
    if name.is_empty() {
        return Err(SsrError::InvalidCookie(
            "cookie name must not be empty".to_string(),
        ));
    }
    for b in name.bytes() {
        let valid = b > 0x20
            && b < 0x7f
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            );
        if !valid {
            return Err(SsrError::InvalidCookie(format!(
                "cookie name contains illegal byte 0x{b:02x}"
            )));
        }
    }
    Ok(())
}

fn validate_attr_value(label: &str, val: &str) -> Result<(), SsrError> {
    if val.bytes().any(|b| b < 0x20 || b == 0x7f || b == b';') {
        return Err(SsrError::InvalidCookie(format!(
            "cookie {label} contains illegal control character or semicolon"
        )));
    }
    Ok(())
}

/// Percent-encode a cookie value for safe RFC 6265 transmission.
pub fn encode_cookie_value(raw: &str) -> String {
    utf8_percent_encode(raw, COOKIE_VALUE_ENCODE_SET).to_string()
}

/// Serialize a [`CookieWrite`] into a `Set-Cookie` HTTP header value.
pub fn serialize_set_cookie(write: &CookieWrite) -> Result<String, SsrError> {
    validate_cookie_name(&write.name)?;
    validate_attr_value("Path", &write.options.path)?;
    if let Some(domain) = &write.options.domain {
        validate_attr_value("Domain", domain)?;
    }
    if write.options.same_site == SameSite::None && !write.options.secure {
        return Err(SsrError::InvalidCookie(
            "SameSite=None requires Secure=true".to_string(),
        ));
    }

    let encoded_val = encode_cookie_value(&write.value);
    let mut out = format!("{}={}", write.name, encoded_val);

    if !write.options.path.is_empty() {
        out.push_str("; Path=");
        out.push_str(&write.options.path);
    }
    if let Some(domain) = &write.options.domain {
        if !domain.is_empty() {
            out.push_str("; Domain=");
            out.push_str(domain);
        }
    }
    if let Some(max_age) = write.options.max_age {
        out.push_str(&format!("; Max-Age={max_age}"));
        if max_age <= 0 {
            out.push_str("; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
        }
    }
    if write.options.http_only {
        out.push_str("; HttpOnly");
    }
    if write.options.secure {
        out.push_str("; Secure");
    }
    out.push_str("; SameSite=");
    out.push_str(write.options.same_site.as_str());
    Ok(out)
}

/// Parse an HTTP `Cookie` request header (`a=1; b=2`) into `(name, value)` pairs.
///
/// Percent-decodes values losslessly when valid UTF-8 and ignores empty segments.
pub fn parse_cookie_header(header: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in header.split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((name, val)) = pair.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let val = val.trim();
        let val = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val);
        let decoded = percent_decode_str(val)
            .decode_utf8()
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| val.to_string());
        out.push((name.to_string(), decoded));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_are_secure() {
        let opts = CookieOptions::default();
        assert!(opts.http_only);
        assert!(opts.secure);
        assert_eq!(opts.same_site, SameSite::Lax);
        assert_eq!(opts.path, "/");
        assert_eq!(opts.max_age, Some(DEFAULT_COOKIE_MAX_AGE_SECS));
    }

    #[test]
    fn serialize_and_parse_roundtrip() {
        let w = CookieWrite::set(
            "sb-ref-auth-token",
            "base64-abc_123-XYZ",
            CookieOptions::new().domain("example.com"),
        );
        let header = serialize_set_cookie(&w).unwrap();
        assert!(
            header.starts_with("sb-ref-auth-token=base64-abc_123-XYZ; Path=/; Domain=example.com;")
        );
        assert!(header.contains("; HttpOnly; Secure; SameSite=Lax"));

        let del = CookieWrite::delete("sb-ref-auth-token.0", CookieOptions::dev_localhost());
        let del_hdr = serialize_set_cookie(&del).unwrap();
        assert!(del_hdr.contains("Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
        assert!(!del_hdr.contains("; Secure"));

        let parsed =
            parse_cookie_header("a=1; sb-ref-auth-token=base64-abc_123-XYZ; quoted=\"hi\"");
        assert_eq!(
            parsed,
            vec![
                ("a".into(), "1".into()),
                ("sb-ref-auth-token".into(), "base64-abc_123-XYZ".into()),
                ("quoted".into(), "hi".into()),
            ]
        );
    }

    #[test]
    fn rejects_header_injection_and_insecure_same_site_none() {
        assert!(
            serialize_set_cookie(&CookieWrite::set("bad;name", "v", CookieOptions::default()))
                .is_err()
        );
        assert!(serialize_set_cookie(&CookieWrite::set(
            "ok",
            "v",
            CookieOptions::default().path("/\r\nX-Evil: 1")
        ))
        .is_err());
        assert!(serialize_set_cookie(&CookieWrite::set(
            "ok",
            "v",
            CookieOptions::default()
                .secure(false)
                .same_site(SameSite::None)
        ))
        .is_err());
    }
}
