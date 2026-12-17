//! Deterministic Rust identifier sanitization, keyword escaping, and
//! English table-name singularization.
//!
//! The rules in [`sanitize_snake_ident`] and [`sanitize_pascal_ident`] are
//! formally modeled and proved in `formal/lean/SupabaseFormal/CodegenIdent.lean`
//! and differentially verified against Rust in CI (`make lean`).

/// Strict and reserved Rust keywords (through Rust 2024) that cannot be used
/// unescaped as identifiers.
pub const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen",
];

/// Keywords that Rust forbids even in raw-identifier (`r#...`) form.
pub const NON_RAW_KEYWORDS: &[&str] = &["self", "Self", "super", "crate"];

/// Returns `true` if `s` is a strict or reserved Rust keyword.
pub fn is_rust_keyword(s: &str) -> bool {
    RUST_KEYWORDS.contains(&s)
}

/// Returns `true` if `s` cannot be escaped with `r#` in Rust.
pub fn is_non_raw_keyword(s: &str) -> bool {
    NON_RAW_KEYWORDS.contains(&s)
}

/// Sanitize an arbitrary database identifier (column, function, schema, arg)
/// into a valid, warning-free Rust `snake_case` identifier.
///
/// Guarantees (also formally proved in Lean 4):
/// - Output is never empty.
/// - Non-raw-escapable keywords (`self`, `Self`, `super`, `crate`) receive a
///   trailing `_` (`self_`, `super_`, `crate_`).
/// - Other Rust keywords receive a `r#` raw-identifier prefix (`r#type`,
///   `r#match`, `r#async`, …).
/// - Leading ASCII digits are prefixed with `_`.
/// - All non-ASCII-alphanumeric characters are collapsed into single `_`
///   separators; if nothing alphanumeric remains, `"field"` is returned.
pub fn sanitize_snake_ident(raw: &str) -> String {
    let mut base = String::with_capacity(raw.len() + 2);
    let mut prev_was_sep = true;
    let mut prev_was_lower_or_digit = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() {
                if prev_was_lower_or_digit && !base.is_empty() && !base.ends_with('_') {
                    base.push('_');
                }
                base.push(ch.to_ascii_lowercase());
                prev_was_lower_or_digit = false;
            } else {
                base.push(ch);
                prev_was_lower_or_digit = true;
            }
            prev_was_sep = false;
        } else if !prev_was_sep {
            base.push('_');
            prev_was_sep = true;
            prev_was_lower_or_digit = false;
        }
    }

    while base.ends_with('_') {
        base.pop();
    }
    while base.starts_with('_') {
        base.remove(0);
    }

    if base.is_empty() {
        return "field".to_string();
    }

    if base.as_bytes()[0].is_ascii_digit() {
        base.insert(0, '_');
    }

    escape_rust_ident(&base)
}

/// Escape an already-sanitized identifier candidate if it collides with a Rust
/// keyword.
pub fn escape_rust_ident(ident: &str) -> String {
    if is_non_raw_keyword(ident) {
        format!("{ident}_")
    } else if is_rust_keyword(ident) {
        format!("r#{ident}")
    } else {
        ident.to_string()
    }
}

/// Sanitize an arbitrary database identifier (table, enum, variant, function)
/// into a valid, warning-free Rust `PascalCase` type or variant identifier.
///
/// Guarantees (also formally proved in Lean 4):
/// - Output is never empty.
/// - Always starts with an uppercase ASCII letter (`A..=Z`), prefixing `'T'`
///   when the cleaned name starts with a digit or is empty.
/// - Contains only ASCII alphanumeric characters.
/// - Never equals `"Self"` (renamed to `"SelfType"`).
pub fn sanitize_pascal_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut start_word = true;
    let mut prev_was_lower = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() {
                if start_word || prev_was_lower {
                    out.push(ch);
                } else {
                    out.push(ch.to_ascii_lowercase());
                }
                start_word = false;
                prev_was_lower = false;
            } else if ch.is_ascii_lowercase() {
                if start_word {
                    out.push(ch.to_ascii_uppercase());
                } else {
                    out.push(ch);
                }
                start_word = false;
                prev_was_lower = true;
            } else {
                // ASCII digit
                out.push(ch);
                start_word = true;
                prev_was_lower = false;
            }
        } else {
            start_word = true;
            prev_was_lower = false;
        }
    }

    if out.is_empty() {
        return "T".to_string();
    }

    if !out.as_bytes()[0].is_ascii_uppercase() {
        out.insert(0, 'T');
    }

    if out == "Self" {
        return "SelfType".to_string();
    }

    out
}

/// Convert a plural snake_case table name to a singular form suitable for a
/// Rust row struct name (e.g. `cities` -> `city`, `users` -> `user`,
/// `statuses` -> `status`, `addresses` -> `address`, `people` -> `person`).
pub fn singularize(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if let Some((prefix, last)) = lower.rsplit_once('_') {
        let singular_last = singularize_word(last);
        format!("{prefix}_{singular_last}")
    } else {
        singularize_word(&lower)
    }
}

fn singularize_word(word: &str) -> String {
    match word {
        "people" => return "person".to_string(),
        "children" => return "child".to_string(),
        "men" => return "man".to_string(),
        "women" => return "woman".to_string(),
        "indices" => return "index".to_string(),
        "matrices" => return "matrix".to_string(),
        "statuses" => return "status".to_string(),
        "addresses" => return "address".to_string(),
        "aliases" => return "alias".to_string(),
        "caches" => return "cache".to_string(),
        "news" | "series" | "species" | "data" | "metadata" => return word.to_string(),
        _ => {}
    }

    if word.len() > 3 && word.ends_with("ies") {
        let stem = &word[..word.len() - 3];
        return format!("{stem}y");
    }
    if word.len() > 3
        && (word.ends_with("sses")
            || word.ends_with("shes")
            || word.ends_with("ches")
            || word.ends_with("xes")
            || word.ends_with("zes"))
    {
        return word[..word.len() - 2].to_string();
    }
    if word.len() > 2
        && word.ends_with('s')
        && !word.ends_with("ss")
        && !word.ends_with("us")
        && !word.ends_with("is")
    {
        return word[..word.len() - 1].to_string();
    }
    word.to_string()
}

/// Returns the unescaped serde field name that Rust derives for a field with
/// identifier `rust_ident` (strips `r#` prefix since `serde` strips raw-ident
/// prefixes automatically).
pub fn serde_default_name(rust_ident: &str) -> &str {
    rust_ident.strip_prefix("r#").unwrap_or(rust_ident)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake_ident_handles_keywords_digits_and_symbols() {
        assert_eq!(sanitize_snake_ident("country_id"), "country_id");
        assert_eq!(sanitize_snake_ident("camelCaseCol"), "camel_case_col");
        assert_eq!(sanitize_snake_ident("type"), "r#type");
        assert_eq!(sanitize_snake_ident("match"), "r#match");
        assert_eq!(sanitize_snake_ident("async"), "r#async");
        assert_eq!(sanitize_snake_ident("gen"), "r#gen");
        assert_eq!(sanitize_snake_ident("self"), "self_");
        assert_eq!(sanitize_snake_ident("super"), "super_");
        assert_eq!(sanitize_snake_ident("crate"), "crate_");
        assert_eq!(sanitize_snake_ident("123col"), "_123col");
        assert_eq!(sanitize_snake_ident("foo-bar.baz"), "foo_bar_baz");
        assert_eq!(sanitize_snake_ident("___"), "field");
        assert_eq!(sanitize_snake_ident(""), "field");
    }

    #[test]
    fn pascal_ident_handles_edge_cases() {
        assert_eq!(sanitize_pascal_ident("cities"), "Cities");
        assert_eq!(sanitize_pascal_ident("order_status"), "OrderStatus");
        assert_eq!(sanitize_pascal_ident("in-progress"), "InProgress");
        assert_eq!(sanitize_pascal_ident("2fa_codes"), "T2FaCodes");
        assert_eq!(sanitize_pascal_ident("self"), "SelfType");
        assert_eq!(sanitize_pascal_ident("Self"), "SelfType");
        assert_eq!(sanitize_pascal_ident("___"), "T");
        assert_eq!(sanitize_pascal_ident(""), "T");
        assert_eq!(sanitize_pascal_ident("userProfile"), "UserProfile");
    }

    #[test]
    fn singularize_handles_common_table_names() {
        assert_eq!(singularize("cities"), "city");
        assert_eq!(singularize("countries"), "country");
        assert_eq!(singularize("users"), "user");
        assert_eq!(singularize("user_profiles"), "user_profile");
        assert_eq!(singularize("statuses"), "status");
        assert_eq!(singularize("addresses"), "address");
        assert_eq!(singularize("boxes"), "box");
        assert_eq!(singularize("batches"), "batch");
        assert_eq!(singularize("people"), "person");
        assert_eq!(singularize("status"), "status");
        assert_eq!(singularize("address"), "address");
        assert_eq!(singularize("analysis"), "analysis");
        assert_eq!(singularize("metadata"), "metadata");
    }

    #[test]
    fn serde_default_name_strips_raw_prefix() {
        assert_eq!(serde_default_name("r#type"), "type");
        assert_eq!(serde_default_name("self_"), "self_");
        assert_eq!(serde_default_name("name"), "name");
    }

    mod prop_tests {
        use super::*;
        use crate::openapi::parse_openapi_json;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn sanitize_idents_are_always_non_empty_and_keyword_safe(raw in "\\PC{0,96}") {
                let snake = sanitize_snake_ident(&raw);
                prop_assert!(!snake.is_empty());
                prop_assert!(!is_rust_keyword(&snake), "unescaped keyword: {snake}");
                prop_assert!(!is_non_raw_keyword(&snake), "non-raw keyword: {snake}");

                let pascal = sanitize_pascal_ident(&raw);
                prop_assert!(!pascal.is_empty());
                prop_assert!(!is_rust_keyword(&pascal), "unescaped pascal keyword: {pascal}");
                prop_assert!(!is_non_raw_keyword(&pascal), "non-raw pascal keyword: {pascal}");
            }

            #[test]
            fn parse_openapi_json_never_panics_on_arbitrary_input(raw in "\\PC{0,256}") {
                let _ = parse_openapi_json(&raw, "public");
            }
        }
    }
}
