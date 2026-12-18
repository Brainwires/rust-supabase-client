//! JWT decoding and (with the `jwt-verify` feature) local signature
//! verification against the project's JWKS.
//!
//! [`AuthClient::get_claims`](crate::AuthClient::get_claims) uses this the way
//! `supabase-js` `getClaims()` does: tokens signed with an asymmetric key
//! (`RS256`, `ES256`, `EdDSA`) whose `kid` is in
//! `/auth/v1/.well-known/jwks.json` are verified here without a round trip;
//! anything else (`HS256`, no `kid`, unknown key) is validated by GoTrue via
//! `GET /user`.

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::AuthError;

/// Clock skew tolerated when checking `exp` and `nbf`.
pub const JWT_LEEWAY_SECS: i64 = 5;

/// The JOSE header of a JWT.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    /// Signing algorithm (`HS256`, `RS256`, `ES256`, `EdDSA`, ...).
    #[serde(default)]
    pub alg: Option<String>,
    /// Id of the signing key in the JWKS.
    #[serde(default)]
    pub kid: Option<String>,
    /// Token type, normally `JWT`.
    #[serde(default)]
    pub typ: Option<String>,
}

/// Claims returned by [`AuthClient::get_claims`](crate::AuthClient::get_claims).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct VerifiedClaims {
    /// The payload (`sub`, `exp`, `role`, `email`, `aal`, `amr`, custom claims...).
    pub claims: JsonValue,
    /// The JOSE header.
    pub header: JwtHeader,
    /// The raw signature bytes.
    pub signature: Vec<u8>,
}

/// A JWT split into its parts. `signed` is `header.payload` as sent, the
/// input to signature verification.
#[cfg_attr(not(feature = "jwt-verify"), allow(dead_code))]
pub(crate) struct DecodedJwt {
    pub header: JwtHeader,
    pub claims: JsonValue,
    pub signature: Vec<u8>,
    pub signed: String,
}

impl DecodedJwt {
    pub(crate) fn into_verified(self) -> VerifiedClaims {
        VerifiedClaims {
            claims: self.claims,
            header: self.header,
            signature: self.signature,
        }
    }
}

fn b64(part: &str, what: &str) -> Result<Vec<u8>, AuthError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part.trim_end_matches('='))
        .map_err(|e| AuthError::InvalidToken(format!("Invalid base64 in JWT {}: {}", what, e)))
}

/// Split and decode a JWT without checking anything about it.
pub(crate) fn decode_jwt(token: &str) -> Result<DecodedJwt, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::InvalidToken(
            "JWT must have 3 parts separated by '.'".to_string(),
        ));
    }
    let header: JwtHeader = serde_json::from_slice(&b64(parts[0], "header")?)
        .map_err(|e| AuthError::InvalidToken(format!("Invalid JSON in JWT header: {}", e)))?;
    let claims = decode_payload(parts[1])?;
    let signature = b64(parts[2], "signature")?;
    Ok(DecodedJwt {
        header,
        claims,
        signature,
        signed: format!("{}.{}", parts[0], parts[1]),
    })
}

/// Decode only the payload of a JWT (lenient: the header and signature are
/// not looked at).
pub(crate) fn decode_claims_unverified(token: &str) -> Result<JsonValue, AuthError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AuthError::InvalidToken(
            "JWT must have 3 parts separated by '.'".to_string(),
        ));
    }
    decode_payload(parts[1])
}

fn decode_payload(part: &str) -> Result<JsonValue, AuthError> {
    let claims: JsonValue = serde_json::from_slice(&b64(part, "payload")?)
        .map_err(|e| AuthError::InvalidToken(format!("Invalid JSON in JWT payload: {}", e)))?;
    if !claims.is_object() {
        return Err(AuthError::InvalidToken(
            "JWT payload is not a JSON object".to_string(),
        ));
    }
    Ok(claims)
}

/// Additional claim checks for
/// [`AuthClient::get_claims_with_options`](crate::AuthClient::get_claims_with_options)
/// and
/// [`AuthClient::get_claims_with_keys_and_options`](crate::AuthClient::get_claims_with_keys_and_options).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct JwtVerifyOptions {
    /// Expected `iss` (issuer) claim, e.g. `"https://<project>.supabase.co/auth/v1"`.
    pub issuer: Option<String>,
    /// Expected `aud` (audience) claim, e.g. `"authenticated"`. Matches either
    /// a string `aud` or an array `aud` containing this value (RFC 7519 §4.1.3).
    pub audience: Option<String>,
}

impl JwtVerifyOptions {
    /// Create empty options (only `exp`, `nbf`, and signature are checked).
    pub fn new() -> Self {
        Self::default()
    }

    /// Require the token's `iss` claim to equal `issuer`.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Require the token's `aud` claim to match `audience`.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }
}

/// Check `exp` (required) and `nbf` (optional) against `now`, with
/// [`JWT_LEEWAY_SECS`] of tolerance.
pub(crate) fn validate_times(claims: &JsonValue, now: i64) -> Result<(), AuthError> {
    let exp = claims
        .get("exp")
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| AuthError::InvalidToken("Missing exp claim".to_string()))?;
    // Saturating: `exp` / `nbf` come from the (unverified) token and may be
    // anywhere in the i64 range.
    if exp.saturating_add(JWT_LEEWAY_SECS) <= now {
        return Err(AuthError::InvalidToken("JWT has expired".to_string()));
    }
    if let Some(raw_nbf) = claims.get("nbf") {
        if !raw_nbf.is_null() {
            let nbf = raw_nbf
                .as_i64()
                .ok_or_else(|| AuthError::InvalidToken("Invalid nbf claim".to_string()))?;
            if nbf.saturating_sub(JWT_LEEWAY_SECS) > now {
                return Err(AuthError::InvalidToken("JWT is not valid yet".to_string()));
            }
        }
    }
    Ok(())
}

/// Validate optional `iss` and `aud` expectations from [`JwtVerifyOptions`].
pub(crate) fn validate_options(
    claims: &JsonValue,
    options: &JwtVerifyOptions,
) -> Result<(), AuthError> {
    if let Some(expected_iss) = &options.issuer {
        let actual = claims.get("iss").and_then(JsonValue::as_str);
        if actual != Some(expected_iss.as_str()) {
            return Err(AuthError::InvalidToken(
                "JWT issuer (iss) does not match expected issuer".to_string(),
            ));
        }
    }
    if let Some(expected_aud) = &options.audience {
        let matches = match claims.get("aud") {
            Some(JsonValue::String(s)) => s == expected_aud,
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .any(|v| v.as_str() == Some(expected_aud.as_str())),
            _ => false,
        };
        if !matches {
            return Err(AuthError::InvalidToken(
                "JWT audience (aud) does not match expected audience".to_string(),
            ));
        }
    }
    Ok(())
}

/// Whether `alg` is one this crate can verify locally. `HS*` (shared
/// secret) never is.
#[cfg_attr(not(feature = "jwt-verify"), allow(dead_code))]
pub(crate) fn is_locally_verifiable(alg: &str) -> bool {
    matches!(alg, "RS256" | "ES256" | "EdDSA")
}

#[cfg(feature = "jwt-verify")]
pub(crate) use verify::verify_signature;

#[cfg(feature = "jwt-verify")]
mod verify {
    use super::*;
    use crate::types::Jwk;

    fn field<'a>(
        jwk: &'a Jwk,
        value: &'a Option<String>,
        name: &str,
    ) -> Result<Vec<u8>, AuthError> {
        let v = value.as_deref().ok_or_else(|| {
            AuthError::InvalidToken(format!(
                "JWK {} is missing the {} field",
                jwk.kid.as_deref().unwrap_or("<no kid>"),
                name
            ))
        })?;
        b64(v, "key material")
    }

    fn bad(what: &str) -> AuthError {
        AuthError::InvalidToken(format!("Invalid JWT signature: {}", what))
    }

    /// Verify `signature` over `signed` with `jwk`, which must match `alg`.
    pub(crate) fn verify_signature(
        alg: &str,
        jwk: &Jwk,
        signed: &[u8],
        signature: &[u8],
    ) -> Result<(), AuthError> {
        if let Some(key_use) = jwk.use_.as_deref() {
            if key_use != "sig" {
                return Err(AuthError::InvalidToken(format!(
                    "JWK {} is not a signing key (use = {})",
                    jwk.kid.as_deref().unwrap_or("<no kid>"),
                    key_use
                )));
            }
        }
        if let Some(ops) = jwk.key_ops.as_deref() {
            if !ops.iter().any(|op| op == "verify") {
                return Err(AuthError::InvalidToken(format!(
                    "JWK {} does not allow the verify operation",
                    jwk.kid.as_deref().unwrap_or("<no kid>")
                )));
            }
        }
        if let Some(key_alg) = jwk.alg.as_deref() {
            if key_alg != alg {
                return Err(AuthError::InvalidToken(format!(
                    "JWT alg {} does not match the signing key's alg {}",
                    alg, key_alg
                )));
            }
        }
        match alg {
            "RS256" => {
                if jwk.kty != "RSA" {
                    return Err(bad("RS256 token but the key is not an RSA key"));
                }
                use rsa::signature::Verifier;
                // Variable-time decoding is fine: n and e are public.
                let n = rsa::BoxedUint::from_be_slice_vartime(&field(jwk, &jwk.n, "n")?);
                let e = rsa::BoxedUint::from_be_slice_vartime(&field(jwk, &jwk.e, "e")?);
                let key = rsa::PublicKey::new(n, e)
                    .map_err(|e| AuthError::InvalidToken(format!("Invalid RSA JWK: {}", e)))?;
                let verifying = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key);
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| bad("malformed RSA signature"))?;
                verifying
                    .verify(signed, &sig)
                    .map_err(|_| bad("signature does not match"))
            }
            "ES256" => {
                if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                    return Err(bad("ES256 token but the key is not a P-256 EC key"));
                }
                use p256::ecdsa::signature::Verifier;
                let x = field(jwk, &jwk.x, "x")?;
                let y = field(jwk, &jwk.y, "y")?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(AuthError::InvalidToken(
                        "Invalid EC JWK: coordinates must be 32 bytes".to_string(),
                    ));
                }
                // Uncompressed SEC1 point: 0x04 || x || y.
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map_err(|e| AuthError::InvalidToken(format!("Invalid EC JWK: {}", e)))?;
                let sig = p256::ecdsa::Signature::from_slice(signature)
                    .map_err(|_| bad("malformed ECDSA signature"))?;
                verifying
                    .verify(signed, &sig)
                    .map_err(|_| bad("signature does not match"))
            }
            "EdDSA" => {
                if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                    return Err(bad("EdDSA token but the key is not an Ed25519 key"));
                }
                let x = field(jwk, &jwk.x, "x")?;
                let x: [u8; 32] = x.as_slice().try_into().map_err(|_| {
                    AuthError::InvalidToken("Invalid Ed25519 JWK: x must be 32 bytes".to_string())
                })?;
                let verifying = ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .map_err(|e| AuthError::InvalidToken(format!("Invalid Ed25519 JWK: {}", e)))?;
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| bad("malformed Ed25519 signature"))?;
                verifying
                    .verify_strict(signed, &sig)
                    .map_err(|_| bad("signature does not match"))
            }
            other => Err(AuthError::InvalidToken(format!(
                "unsupported JWT alg for local verification: {}",
                other
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64e(s: &str) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
    }

    #[test]
    fn decodes_header_and_claims() {
        let token = format!(
            "{}.{}.{}",
            b64e(r#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#),
            b64e(r#"{"sub":"u1","exp":2000000000}"#),
            b64e("sig")
        );
        let d = decode_jwt(&token).unwrap();
        assert_eq!(d.header.alg.as_deref(), Some("ES256"));
        assert_eq!(d.header.kid.as_deref(), Some("k1"));
        assert_eq!(d.claims["sub"], "u1");
        assert_eq!(d.signature, b"sig");
        assert!(token.starts_with(&d.signed));
        assert_eq!(d.signed.matches('.').count(), 1);
    }

    #[test]
    fn rejects_non_object_payload() {
        let token = format!(
            "{}.{}.{}",
            b64e(r#"{"alg":"HS256"}"#),
            b64e("[1,2]"),
            b64e("s")
        );
        assert!(matches!(
            decode_jwt(&token),
            Err(AuthError::InvalidToken(_))
        ));
        assert!(matches!(
            decode_claims_unverified(&token),
            Err(AuthError::InvalidToken(_))
        ));
    }

    #[test]
    fn validates_exp_and_nbf_with_leeway() {
        let now = 1_000_000;
        let ok = serde_json::json!({"exp": now + 100});
        validate_times(&ok, now).unwrap();
        // Just expired, within leeway: still accepted.
        let edge = serde_json::json!({"exp": now - JWT_LEEWAY_SECS + 1});
        validate_times(&edge, now).unwrap();
        let expired = serde_json::json!({"exp": now - JWT_LEEWAY_SECS});
        assert!(matches!(
            validate_times(&expired, now),
            Err(AuthError::InvalidToken(m)) if m.contains("expired")
        ));
        let missing = serde_json::json!({"sub": "u1"});
        assert!(matches!(
            validate_times(&missing, now),
            Err(AuthError::InvalidToken(m)) if m.contains("exp")
        ));
        let future = serde_json::json!({"exp": now + 100, "nbf": now + JWT_LEEWAY_SECS + 1});
        assert!(matches!(
            validate_times(&future, now),
            Err(AuthError::InvalidToken(m)) if m.contains("not valid yet")
        ));
        let nbf_ok = serde_json::json!({"exp": now + 100, "nbf": now + JWT_LEEWAY_SECS});
        validate_times(&nbf_ok, now).unwrap();
    }

    #[test]
    fn extreme_exp_and_nbf_do_not_overflow() {
        let now = 1_000_000;
        let far = serde_json::json!({"exp": i64::MAX, "nbf": i64::MIN});
        validate_times(&far, now).unwrap();
        let past = serde_json::json!({"exp": i64::MIN});
        assert!(validate_times(&past, now).is_err());
        let not_yet = serde_json::json!({"exp": i64::MAX, "nbf": i64::MAX});
        assert!(validate_times(&not_yet, now).is_err());
    }

    #[cfg(feature = "jwt-verify")]
    #[test]
    fn rejects_jwks_entries_not_meant_for_verification() {
        let jwk = |extra: serde_json::Value| -> crate::types::Jwk {
            let mut v = serde_json::json!({
                "kty": "EC", "crv": "P-256", "kid": "k", "alg": "ES256",
                "x": b64e("x"), "y": b64e("y")
            });
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value(v).unwrap()
        };
        let err = |j: &crate::types::Jwk| match verify_signature("ES256", j, b"m", b"s") {
            Err(AuthError::InvalidToken(m)) => m,
            other => panic!("expected InvalidToken, got {:?}", other),
        };
        assert!(err(&jwk(serde_json::json!({"use": "enc"}))).contains("not a signing key"));
        assert!(err(&jwk(serde_json::json!({"key_ops": ["encrypt"]}))).contains("verify"));
        assert!(err(&jwk(serde_json::json!({"key_ops": []}))).contains("verify"));
        // `use: sig` / `key_ops: [verify]` (or neither) pass these checks and
        // fail later, on the bogus key material.
        for ok in [
            serde_json::json!({"use": "sig", "key_ops": ["verify"]}),
            serde_json::json!({}),
        ] {
            let m = err(&jwk(ok));
            assert!(
                !m.contains("signing key") && !m.contains("verify operation"),
                "{m}"
            );
        }
    }

    #[test]
    fn non_integer_nbf_is_rejected_and_options_check_iss_and_aud() {
        // Non-integer nbf must not silently bypass nbf enforcement.
        for bad_nbf in [
            serde_json::json!({"exp": 2000, "nbf": "9999999999"}),
            serde_json::json!({"exp": 2000, "nbf": 9999999999.5}),
            serde_json::json!({"exp": 2000, "nbf": true}),
        ] {
            assert!(
                matches!(
                    validate_times(&bad_nbf, 1000),
                    Err(AuthError::InvalidToken(_))
                ),
                "{bad_nbf}"
            );
        }
        // Absent or null nbf is allowed.
        assert!(validate_times(&serde_json::json!({"exp": 2000, "nbf": null}), 1000).is_ok());

        // iss & aud checks
        let claims = serde_json::json!({
            "iss": "https://proj.supabase.co/auth/v1",
            "aud": "authenticated"
        });
        assert!(validate_options(
            &claims,
            &JwtVerifyOptions::new()
                .issuer("https://proj.supabase.co/auth/v1")
                .audience("authenticated")
        )
        .is_ok());
        assert!(validate_options(
            &claims,
            &JwtVerifyOptions::new().issuer("https://other.supabase.co/auth/v1")
        )
        .is_err());
        assert!(
            validate_options(&claims, &JwtVerifyOptions::new().audience("service_role")).is_err()
        );
        // Array aud per RFC 7519 §4.1.3.
        let arr_aud = serde_json::json!({"aud": ["other", "authenticated"]});
        assert!(
            validate_options(&arr_aud, &JwtVerifyOptions::new().audience("authenticated")).is_ok()
        );
    }

    #[test]
    fn malformed_tokens_are_rejected_before_anything_else() {
        let h = b64e(r#"{"alg":"ES256","kid":"k"}"#);
        let p = b64e(r#"{"sub":"u1","exp":2000000000}"#);
        let sig = b64e("sig");
        for token in [
            String::new(),
            ".".to_string(),
            "..".to_string(),
            format!("{h}.{p}"),
            format!("{h}.{p}.{sig}.{sig}"),
            // Standard (not URL-safe) alphabet and stray characters.
            format!("{h}.{p}.ab+/"),
            format!("{h}.{p}.a b"),
            format!("{h}!.{p}.{sig}"),
            format!("{h}.{p}*.{sig}"),
            // Header that is not a JSON object / not JSON.
            format!("{}.{p}.{sig}", b64e("\"x\"")),
            format!("{}.{p}.{sig}", b64e("[1]")),
            format!("{}.{p}.{sig}", b64e("{")),
            format!("{}.{p}.{sig}", b64e(r#"{"alg":1}"#)),
            // Payload that is not a JSON object.
            format!("{h}.{}.{sig}", b64e("null")),
            format!("{h}.{}.{sig}", b64e("\"s\"")),
            format!("{h}..{sig}"),
        ] {
            assert!(
                matches!(decode_jwt(&token), Err(AuthError::InvalidToken(_))),
                "accepted {token:?}"
            );
        }
        // An empty signature segment decodes (to no bytes); verification,
        // not decoding, is what rejects it.
        let d = decode_jwt(&format!("{h}.{p}.")).unwrap();
        assert!(d.signature.is_empty());
        // Trailing base64 padding is tolerated.
        let d = decode_jwt(&format!("{h}.{p}.{sig}==")).unwrap();
        assert_eq!(d.signature, b"sig");
    }

    #[test]
    fn exp_and_nbf_must_be_integers_and_are_checked_at_the_leeway_edges() {
        let now = 1_000_000;
        // A non-integer `exp` counts as missing: rejected, never "no expiry".
        for exp in [
            serde_json::json!("2000000000"),
            serde_json::json!(2e9),
            serde_json::json!(null),
            serde_json::json!(true),
        ] {
            assert!(
                matches!(
                    validate_times(&serde_json::json!({"exp": exp}), now),
                    Err(AuthError::InvalidToken(m)) if m.contains("exp")
                ),
                "exp {exp}"
            );
        }
        // exp: valid up to (exclusive) now - leeway.
        validate_times(&serde_json::json!({"exp": now - JWT_LEEWAY_SECS + 1}), now).unwrap();
        assert!(validate_times(&serde_json::json!({"exp": now - JWT_LEEWAY_SECS}), now).is_err());
        assert!(validate_times(&serde_json::json!({"exp": now - 3600}), now).is_err());
        // nbf: valid from now + leeway (inclusive).
        let exp = now + 600;
        validate_times(
            &serde_json::json!({"exp": exp, "nbf": now + JWT_LEEWAY_SECS}),
            now,
        )
        .unwrap();
        assert!(validate_times(
            &serde_json::json!({"exp": exp, "nbf": now + JWT_LEEWAY_SECS + 1}),
            now
        )
        .is_err());
        assert!(validate_times(&serde_json::json!({"exp": exp, "nbf": now + 3600}), now).is_err());
        validate_times(&serde_json::json!({"exp": exp, "nbf": now - 3600}), now).unwrap();
    }

    #[test]
    fn local_verification_algs() {
        assert!(is_locally_verifiable("RS256"));
        assert!(is_locally_verifiable("ES256"));
        assert!(is_locally_verifiable("EdDSA"));
        assert!(!is_locally_verifiable("HS256"));
        assert!(!is_locally_verifiable("PS256"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod lean_oracle_jwt_tests {
        use super::*;
        use proptest::prelude::*;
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

        fn proptest_cfg() -> ProptestConfig {
            let mut cfg = ProptestConfig::default();
            if std::env::var_os("PROPTEST_CASES").is_none() {
                cfg.cases = 256;
            }
            cfg
        }

        proptest! {
            #![proptest_config(proptest_cfg())]

            /// Fuzz `is_locally_verifiable` over known + arbitrary alg strings against Lean `JwtVerify`.
            #[test]
            fn lean_oracle_proptest_jwt_alg_allowlist(
                alg in prop_oneof![
                    Just("RS256".to_string()),
                    Just("ES256".to_string()),
                    Just("EdDSA".to_string()),
                    Just("HS256".to_string()),
                    Just("HS384".to_string()),
                    Just("HS512".to_string()),
                    Just("none".to_string()),
                    Just("NONE".to_string()),
                    Just("PS256".to_string()),
                    Just("".to_string()),
                    "[a-zA-Z0-9_\\-]{0,12}",
                ]
            ) {
                if !oracle_available() {
                    return Ok(());
                }
                let expected = with_oracle(|o| o.query(&format!("jwt-alg-hex {}", hex_encode_str(&alg)))).unwrap() == "1";
                prop_assert_eq!(is_locally_verifiable(&alg), expected);
            }

            /// Fuzz `validate_times` around `exp` and `nbf` leeway boundaries against Lean `JwtVerify`.
            #[test]
            fn lean_oracle_proptest_jwt_validate_times(
                now in 1_000_000i64..2_000_000i64,
                exp_delta in prop::option::of(-20i64..20i64),
                nbf_mode in 0u8..4,
                nbf_delta in -20i64..20i64,
            ) {
                if !oracle_available() {
                    return Ok(());
                }
                let mut map = serde_json::Map::new();
                let exp_arg = match exp_delta {
                    None => "-".to_string(),
                    Some(d) => {
                        let e = now + d;
                        map.insert("exp".to_string(), serde_json::json!(e));
                        e.to_string()
                    }
                };
                let nbf_arg = match nbf_mode {
                    0 => "none".to_string(),
                    1 => {
                        map.insert("nbf".to_string(), serde_json::Value::Null);
                        "none".to_string()
                    }
                    2 => {
                        map.insert("nbf".to_string(), serde_json::json!("not-an-int"));
                        "bad".to_string()
                    }
                    _ => {
                        let n = now + nbf_delta;
                        map.insert("nbf".to_string(), serde_json::json!(n));
                        format!("int:{n}")
                    }
                };
                let expected = with_oracle(|o| {
                    o.query(&format!("jwt-times {exp_arg} {nbf_arg} {now}"))
                })
                .unwrap() == "1";
                let got = validate_times(&serde_json::Value::Object(map), now).is_ok();
                prop_assert_eq!(got, expected);
            }

            /// Fuzz `validate_options` (`iss` & string/array `aud`) against Lean `JwtVerify`.
            #[test]
            fn lean_oracle_proptest_jwt_validate_options(
                exp_iss in prop::option::of(prop_oneof![Just("issA"), Just("issB")]),
                act_iss in prop::option::of(prop_oneof![Just("issA"), Just("issB"), Just("issC")]),
                exp_aud in prop::option::of(prop_oneof![Just("aud1"), Just("aud2")]),
                aud_as_array in any::<bool>(),
                act_auds in prop::collection::vec(prop_oneof![Just("aud1"), Just("aud2"), Just("aud3")], 0..3),
            ) {
                if !oracle_available() {
                    return Ok(());
                }
                let mut map = serde_json::Map::new();
                if let Some(i) = act_iss {
                    map.insert("iss".to_string(), serde_json::json!(i));
                }
                let lean_auds: Vec<&str> = if aud_as_array {
                    map.insert("aud".to_string(), serde_json::json!(act_auds));
                    act_auds.clone()
                } else if let Some(&first) = act_auds.first() {
                    map.insert("aud".to_string(), serde_json::json!(first));
                    vec![first]
                } else {
                    vec![]
                };
                let mut opts = JwtVerifyOptions::new();
                if let Some(i) = exp_iss {
                    opts = opts.issuer(i);
                }
                if let Some(a) = exp_aud {
                    opts = opts.audience(a);
                }
                let auds_csv = if lean_auds.is_empty() {
                    "-".to_string()
                } else {
                    lean_auds.join(",")
                };
                let expected = with_oracle(|o| {
                    o.query(&format!(
                        "jwt-iss-aud {} {} {} {auds_csv}",
                        exp_iss.unwrap_or("-"),
                        act_iss.unwrap_or("-"),
                        exp_aud.unwrap_or("-"),
                    ))
                })
                .unwrap() == "1";
                let got = validate_options(&serde_json::Value::Object(map), &opts).is_ok();
                prop_assert_eq!(got, expected);
            }
        }

        #[cfg(feature = "jwt-verify")]
        proptest! {
            #![proptest_config(proptest_cfg())]

            /// Fuzz JWK metadata & algorithm/key-type rejection in `verify_signature`
            /// against Lean `JwtVerify::jwkCompatible`: whenever Lean rejects a
            /// JWK/alg combination, Rust MUST reject it before crypto verification!
            #[test]
            fn lean_oracle_proptest_jwt_jwk_guards(
                alg in prop_oneof![Just("RS256"), Just("ES256"), Just("EdDSA"), Just("HS256"), Just("none")],
                kty in prop_oneof![Just("RSA"), Just("EC"), Just("OKP"), Just("oct")],
                crv in prop::option::of(prop_oneof![Just("P-256"), Just("P-384"), Just("Ed25519")]),
                use_ in prop::option::of(prop_oneof![Just("sig"), Just("enc")]),
                ops_mode in 0u8..4,
                jwk_alg in prop::option::of(prop_oneof![Just("RS256"), Just("ES256"), Just("EdDSA"), Just("HS256")]),
            ) {
                if !oracle_available() {
                    return Ok(());
                }
                let (key_ops, ops_arg) = match ops_mode {
                    0 => (None, "-"),
                    1 => (Some(vec![]), "EMPTY"),
                    2 => (Some(vec!["sign".to_string()]), "sign"),
                    _ => (Some(vec!["verify".to_string()]), "verify"),
                };
                let lean_compat = with_oracle(|o| {
                    o.query(&format!(
                        "jwt-jwk {alg} {kty} {} {} {ops_arg} {}",
                        crv.unwrap_or("-"),
                        use_.unwrap_or("-"),
                        jwk_alg.unwrap_or("-"),
                    ))
                })
                .unwrap() == "1";

                let jwk: crate::types::Jwk = serde_json::from_value(serde_json::json!({
                    "kty": kty,
                    "crv": crv,
                    "use": use_,
                    "key_ops": key_ops,
                    "alg": jwk_alg,
                }))
                .unwrap();

                let res = verify_signature(alg, &jwk, b"h.p", b"sig");
                if !lean_compat {
                    // Fail-closed: whenever Lean says incompatible, Rust MUST return Err
                    // AND not with a "missing field" key-material error (metadata guard fires first).
                    let err_msg = res.unwrap_err().to_string();
                    prop_assert!(
                        !err_msg.contains("is missing the"),
                        "metadata guard should reject before key material check: {err_msg}"
                    );
                } else {
                    // Compatible metadata proceeds to key-material extraction (missing n/x/y).
                    let err_msg = res.unwrap_err().to_string();
                    prop_assert!(
                        err_msg.contains("is missing the"),
                        "expected key-material check after passing metadata guards, got: {err_msg}"
                    );
                }
            }
        }
    }
}
