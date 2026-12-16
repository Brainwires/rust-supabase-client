//! PKCE `/auth/callback` handler and open-redirect-safe `next` validation.

use serde::Deserialize;
use supabase_client_auth::{AuthClient, Session};

use crate::error::SsrError;

/// Query parameters commonly received on a PKCE `/auth/callback` route.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CallbackQuery {
    /// Authorization code returned by Supabase GoTrue / OAuth provider.
    #[serde(default)]
    pub code: Option<String>,
    /// Optional post-login relative path (validated via [`validate_next_redirect`]).
    #[serde(default)]
    pub next: Option<String>,
    /// Optional OAuth error code.
    #[serde(default)]
    pub error: Option<String>,
    /// Optional OAuth error description.
    #[serde(default)]
    pub error_description: Option<String>,
}

/// Successful outcome of [`handle_pkce_callback`].
#[derive(Debug, Clone)]
pub struct CallbackOutcome {
    /// The newly established session (already written to the `CookieSessionStore`).
    pub session: Session,
    /// Validated safe relative redirect destination (never an open redirect).
    pub redirect_to: String,
}

/// Validate an untrusted `next` redirect parameter, preventing open redirects.
///
/// Accepts ONLY safe same-origin relative paths:
/// - Must start with `/`
/// - Must NOT start with `//` (protocol-relative redirect to another host)
/// - Must NOT contain backslashes (`\`, which browsers normalize to `/` in URLs)
/// - Must NOT contain ASCII control characters (`\r`, `\n`, `\t`, NUL, DEL)
///
/// Any rejected or absent `next` falls back to `default` (or `"/"` if `default`
/// itself is invalid).
pub fn validate_next_redirect(next: Option<&str>, default: &str) -> String {
    let fallback = if is_safe_relative_path(default) {
        default
    } else {
        "/"
    };
    match next {
        Some(candidate) if is_safe_relative_path(candidate) => candidate.to_string(),
        _ => fallback.to_string(),
    }
}

/// Returns `true` iff `path` is a safe same-origin relative redirect target.
pub fn is_safe_relative_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return false;
    }
    if bytes.len() >= 2 && (bytes[1] == b'/' || bytes[1] == b'\\') {
        return false;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    true
}

/// Exchange an OAuth / magic-link PKCE `?code=` query parameter using the
/// verifier persisted in `auth`'s [`CookieSessionStore`](crate::CookieSessionStore),
/// returning the established [`Session`] and validated safe `redirect_to` path.
pub async fn handle_pkce_callback(
    auth: &AuthClient,
    query: &CallbackQuery,
    default_next: &str,
) -> Result<CallbackOutcome, SsrError> {
    if let Some(err) = query.error.as_deref().filter(|s| !s.is_empty()) {
        let detail = query
            .error_description
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(err);
        return Err(SsrError::InvalidCallback(detail.to_string()));
    }

    let code = query
        .code
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SsrError::InvalidCallback("missing authorization code".to_string()))?;

    let session = auth.exchange_code_for_session(code, None).await?;
    let redirect_to = validate_next_redirect(query.next.as_deref(), default_next);

    Ok(CallbackOutcome {
        session,
        redirect_to,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_next_redirect_blocks_open_redirects() {
        assert_eq!(
            validate_next_redirect(Some("/dashboard"), "/"),
            "/dashboard"
        );
        assert_eq!(
            validate_next_redirect(Some("/settings?tab=billing#top"), "/"),
            "/settings?tab=billing#top"
        );
        assert_eq!(validate_next_redirect(Some("/"), "/home"), "/");

        // Open-redirect attack vectors MUST all fall back safely:
        for evil in [
            "",
            "https://evil.com",
            "http://evil.com/phish",
            "//evil.com",
            "//evil.com/path",
            r"/\evil.com",
            r"/dashboard\..\evil",
            "javascript:alert(1)",
            "/ok\r\nLocation: https://evil.com",
            "/ok\x00evil",
            "dashboard",
        ] {
            assert_eq!(
                validate_next_redirect(Some(evil), "/home"),
                "/home",
                "should reject {evil:?}"
            );
        }

        // Unsafe default itself falls back to "/".
        assert_eq!(validate_next_redirect(None, "//evil.com"), "/");
    }
}
