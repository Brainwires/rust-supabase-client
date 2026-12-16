use proc_macro2::Span;
use syn::meta::ParseNestedMeta;
use syn::{Attribute, DeriveInput, Field, Ident, LitStr, Meta, Token};

/// Parsed struct-level attributes from `#[table(...)]` (plus the
/// `rename_all` of `#[serde(...)]`).
#[derive(Debug)]
pub struct TableAttrs {
    pub name: String,
    pub schema: Option<String>,
    /// `#[table(rename_all = "...")]`: the rule deriving column names from
    /// field names.
    pub rename_all: Option<RenameRule>,
    /// `#[serde(rename_all = "...")]` (the deserialize side).
    pub serde_rename_all: Option<RenameRule>,
}

/// Parsed field-level attributes.
#[derive(Debug)]
pub struct FieldAttrs {
    /// `#[column(name = "...")]` and the span of the name literal.
    pub column_name: Option<(String, Span)>,
    pub is_primary_key: bool,
    pub auto_generate: bool,
    pub skip: bool,
    pub read_only: bool,
    /// Span of the `#[primary_key]` attribute.
    pub primary_key_span: Option<Span>,
    /// The name serde deserializes this field from (`#[serde(rename)]`).
    pub serde_rename: Option<String>,
    /// `#[serde(alias = "...")]` names.
    pub serde_aliases: Vec<String>,
}

/// A serde `rename_all` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameRule {
    Lower,
    Upper,
    Pascal,
    Camel,
    Snake,
    ScreamingSnake,
    Kebab,
    ScreamingKebab,
}

impl RenameRule {
    const ALL: &'static [(&'static str, RenameRule)] = &[
        ("lowercase", RenameRule::Lower),
        ("UPPERCASE", RenameRule::Upper),
        ("PascalCase", RenameRule::Pascal),
        ("camelCase", RenameRule::Camel),
        ("snake_case", RenameRule::Snake),
        ("SCREAMING_SNAKE_CASE", RenameRule::ScreamingSnake),
        ("kebab-case", RenameRule::Kebab),
        ("SCREAMING-KEBAB-CASE", RenameRule::ScreamingKebab),
    ];

    fn from_lit(lit: &LitStr) -> syn::Result<Self> {
        let value = lit.value();
        Self::ALL
            .iter()
            .find(|(name, _)| *name == value)
            .map(|(_, rule)| *rule)
            .ok_or_else(|| {
                let names: Vec<&str> = Self::ALL.iter().map(|(n, _)| *n).collect();
                syn::Error::new(
                    lit.span(),
                    format!(
                        "unknown rename_all rule {value:?}, expected one of {}",
                        names.join(", ")
                    ),
                )
            })
    }

    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, rule)| *rule == self)
            .map(|(name, _)| *name)
            .unwrap_or("snake_case")
    }

    /// Apply the rule to a (snake_case) field name, exactly like serde does
    /// for struct fields.
    pub fn apply_to_field(self, field: &str) -> String {
        match self {
            Self::Lower | Self::Snake => field.to_string(),
            Self::Upper | Self::ScreamingSnake => field.to_ascii_uppercase(),
            Self::Pascal => {
                let mut pascal = String::new();
                let mut capitalize = true;
                for ch in field.chars() {
                    if ch == '_' {
                        capitalize = true;
                    } else if capitalize {
                        pascal.push(ch.to_ascii_uppercase());
                        capitalize = false;
                    } else {
                        pascal.push(ch);
                    }
                }
                pascal
            }
            Self::Camel => {
                let pascal = Self::Pascal.apply_to_field(field);
                let mut chars = pascal.chars();
                match chars.next() {
                    Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
                    None => pascal,
                }
            }
            Self::Kebab => field.replace('_', "-"),
            Self::ScreamingKebab => field.to_ascii_uppercase().replace('_', "-"),
        }
    }
}

impl TableAttrs {
    pub fn from_derive_input(input: &DeriveInput) -> syn::Result<Self> {
        let mut name = None;
        let mut schema = None;
        let mut rename_all: Option<(RenameRule, Span)> = None;

        for attr in &input.attrs {
            if !attr.path().is_ident("table") {
                continue;
            }
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("name") {
                    let _eq: Token![=] = meta.input.parse()?;
                    let lit: LitStr = meta.input.parse()?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(
                            lit.span(),
                            "#[table(name = ...)] must not be empty",
                        ));
                    }
                    name = Some(lit.value());
                    Ok(())
                } else if meta.path.is_ident("schema") {
                    let _eq: Token![=] = meta.input.parse()?;
                    let lit: LitStr = meta.input.parse()?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(
                            lit.span(),
                            "#[table(schema = ...)] must not be empty",
                        ));
                    }
                    schema = Some(lit.value());
                    Ok(())
                } else if meta.path.is_ident("rename_all") {
                    let _eq: Token![=] = meta.input.parse()?;
                    let lit: LitStr = meta.input.parse()?;
                    rename_all = Some((RenameRule::from_lit(&lit)?, lit.span()));
                    Ok(())
                } else {
                    Err(meta.error("expected `name`, `schema`, or `rename_all`"))
                }
            })?;
        }

        let serde_rename_all = serde_container_rename_all(&input.attrs)?;
        if let (Some((table_rule, span)), Some(serde_rule)) = (rename_all, serde_rename_all) {
            if table_rule != serde_rule {
                return Err(syn::Error::new(
                    span,
                    format!(
                        "#[table(rename_all = \"{}\")] does not match #[serde(rename_all = \"{}\")]; \
                         rows are deserialized by column name, so both must use the same rule",
                        table_rule.name(),
                        serde_rule.name()
                    ),
                ));
            }
        }

        let name = name.unwrap_or_else(|| {
            // Default to snake_case of struct name
            to_snake_case(&input.ident.to_string())
        });

        Ok(Self {
            name,
            schema,
            rename_all: rename_all.map(|(rule, _)| rule),
            serde_rename_all,
        })
    }
}

/// Skip the value of a nested meta item we do not care about
/// (`key = expr`, `key(...)` or a bare `key`).
fn skip_meta(meta: &ParseNestedMeta) -> syn::Result<()> {
    if meta.input.peek(Token![=]) {
        let _eq: Token![=] = meta.input.parse()?;
        let _value: syn::Expr = meta.input.parse()?;
    } else if meta.input.peek(syn::token::Paren) {
        let content;
        syn::parenthesized!(content in meta.input);
        let _rest: proc_macro2::TokenStream = content.parse()?;
    }
    Ok(())
}

/// Parse a serde name value: `key = "x"` or `key(deserialize = "x", ...)`,
/// returning the deserialize-side name (if any).
fn serde_name_value(meta: &ParseNestedMeta) -> syn::Result<Option<LitStr>> {
    if meta.input.peek(Token![=]) {
        let _eq: Token![=] = meta.input.parse()?;
        return Ok(Some(meta.input.parse()?));
    }
    let mut de = None;
    meta.parse_nested_meta(|inner| {
        if inner.path.is_ident("deserialize") {
            let _eq: Token![=] = inner.input.parse()?;
            de = Some(inner.input.parse()?);
            Ok(())
        } else {
            skip_meta(&inner)
        }
    })?;
    Ok(de)
}

/// The deserialize `rename_all` rule of `#[serde(...)]` on the struct.
fn serde_container_rename_all(attrs: &[Attribute]) -> syn::Result<Option<RenameRule>> {
    let mut rule = None;
    for attr in attrs {
        if !attr.path().is_ident("serde") || !matches!(attr.meta, Meta::List(_)) {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("rename_all") {
                if let Some(lit) = serde_name_value(&meta)? {
                    rule = Some(RenameRule::from_lit(&lit)?);
                }
                Ok(())
            } else {
                skip_meta(&meta)
            }
        })?;
    }
    Ok(rule)
}

impl FieldAttrs {
    pub fn from_field(field: &Field) -> syn::Result<Self> {
        let mut column_name = None;
        let mut is_primary_key = false;
        let mut auto_generate = false;
        let mut skip = false;
        let mut read_only = false;
        let mut primary_key_span = None;
        let mut serde_rename = None;
        let mut serde_aliases = Vec::new();

        for attr in &field.attrs {
            if attr.path().is_ident("primary_key") {
                is_primary_key = true;
                primary_key_span = Some(
                    attr.path()
                        .get_ident()
                        .map_or_else(Span::call_site, Ident::span),
                );
                // Check for #[primary_key(auto_generate)]; reject #[primary_key = ...].
                match &attr.meta {
                    Meta::Path(_) => {}
                    Meta::List(_) => {
                        attr.parse_nested_meta(|meta| {
                            if meta.path.is_ident("auto_generate") {
                                auto_generate = true;
                                Ok(())
                            } else {
                                Err(meta.error("expected `auto_generate`"))
                            }
                        })?;
                    }
                    Meta::NameValue(_) => {
                        return Err(syn::Error::new_spanned(
                            attr,
                            "expected `#[primary_key]` or `#[primary_key(auto_generate)]`",
                        ));
                    }
                }
            } else if attr.path().is_ident("column") {
                attr.parse_nested_meta(|meta| {
                    if meta.path.is_ident("name") {
                        let _eq: Token![=] = meta.input.parse()?;
                        let lit: LitStr = meta.input.parse()?;
                        if lit.value().trim().is_empty() {
                            return Err(syn::Error::new(
                                lit.span(),
                                "#[column(name = ...)] must not be empty",
                            ));
                        }
                        column_name = Some((lit.value(), lit.span()));
                        Ok(())
                    } else if meta.path.is_ident("skip") {
                        skip = true;
                        Ok(())
                    } else if meta.path.is_ident("auto_generate") {
                        auto_generate = true;
                        Ok(())
                    } else if meta.path.is_ident("read_only") {
                        read_only = true;
                        Ok(())
                    } else {
                        Err(meta.error("expected `name`, `skip`, `auto_generate`, or `read_only`"))
                    }
                })?;
            } else if attr.path().is_ident("serde") && matches!(attr.meta, Meta::List(_)) {
                attr.parse_nested_meta(|meta| {
                    if meta.path.is_ident("rename") {
                        if let Some(lit) = serde_name_value(&meta)? {
                            serde_rename = Some(lit.value());
                        }
                        Ok(())
                    } else if meta.path.is_ident("alias") {
                        let _eq: Token![=] = meta.input.parse()?;
                        let lit: LitStr = meta.input.parse()?;
                        serde_aliases.push(lit.value());
                        Ok(())
                    } else {
                        skip_meta(&meta)
                    }
                })?;
            }
        }

        Ok(Self {
            column_name,
            is_primary_key,
            auto_generate,
            skip,
            read_only,
            primary_key_span,
            serde_rename,
            serde_aliases,
        })
    }
}

/// Convert a CamelCase name to snake_case, keeping acronyms together:
/// `HTTPLog` → `http_log`, `UserID` → `user_id`, `City` → `city`.
pub(crate) fn to_snake_case(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut result = String::with_capacity(s.len() + 4);
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_lowercase());
                // Start a new word after a lowercase letter or digit
                // (`myName`), or at the last capital of an acronym that is
                // followed by a lowercase letter (`HTTPLog` → `HTTP` + `Log`).
                let word_start = prev.is_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_uppercase() && next_is_lower);
                if word_start && !result.ends_with('_') {
                    result.push('_');
                }
            }
            result.extend(ch.to_lowercase());
        } else {
            result.push(ch);
        }
    }
    result
}

/// Information about a single field after parsing.
#[derive(Debug)]
pub struct ParsedField {
    pub ident: Ident,
    pub column_name: String,
    pub is_primary_key: bool,
    pub auto_generate: bool,
    pub skip: bool,
    pub read_only: bool,
}

/// Parse all fields of a struct named `struct_ident`, checking them against
/// the table attributes and serde's field names.
pub fn parse_fields(
    struct_ident: &Ident,
    fields: &syn::Fields,
    table: &TableAttrs,
) -> syn::Result<Vec<ParsedField>> {
    let named = match fields {
        syn::Fields::Named(named) => named,
        _ => {
            return Err(syn::Error::new_spanned(
                struct_ident,
                "Table can only be derived for structs with named fields",
            ))
        }
    };

    named
        .named
        .iter()
        .map(|field| {
            let ident = field.ident.clone().expect("named field must have ident");
            let attrs = FieldAttrs::from_field(field)?;

            if attrs.skip && attrs.is_primary_key {
                return Err(syn::Error::new(
                    attrs.primary_key_span.unwrap_or_else(|| ident.span()),
                    "a #[column(skip)] field cannot be a #[primary_key]",
                ));
            }

            // serde strips the `r#` of raw identifiers.
            let field_name = ident.to_string();
            let field_name = field_name.strip_prefix("r#").unwrap_or(&field_name);

            let serde_name = attrs.serde_rename.clone().unwrap_or_else(|| {
                table
                    .serde_rename_all
                    .map_or_else(|| field_name.to_string(), |r| r.apply_to_field(field_name))
            });

            let (column_name, span) = match &attrs.column_name {
                Some((name, span)) => (name.clone(), *span),
                None => match table.rename_all {
                    Some(rule) => (rule.apply_to_field(field_name), ident.span()),
                    // Default: the name serde deserializes the field from.
                    None => (serde_name.clone(), ident.span()),
                },
            };

            if !attrs.skip
                && column_name != serde_name
                && !attrs.serde_aliases.contains(&column_name)
            {
                return Err(syn::Error::new(
                    span,
                    format!(
                        "column `{column_name}` does not match the serde name `{serde_name}` of \
                         field `{field_name}`; rows are deserialized by column name, so add \
                         #[serde(rename = \"{column_name}\")] to the field (or a matching \
                         #[serde(rename_all = \"...\")] to the struct)"
                    ),
                ));
            }

            Ok(ParsedField {
                ident,
                column_name,
                is_primary_key: attrs.is_primary_key,
                auto_generate: attrs.auto_generate,
                skip: attrs.skip,
                read_only: attrs.read_only,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    fn parse(input: &DeriveInput) -> syn::Result<Vec<ParsedField>> {
        let table = TableAttrs::from_derive_input(input)?;
        match &input.data {
            syn::Data::Struct(s) => parse_fields(&input.ident, &s.fields, &table),
            _ => unreachable!(),
        }
    }

    fn err(input: DeriveInput) -> String {
        parse(&input).unwrap_err().to_string()
    }

    #[test]
    fn snake_case_handles_acronyms() {
        assert_eq!(to_snake_case("City"), "city");
        assert_eq!(to_snake_case("HTTPLog"), "http_log");
        assert_eq!(to_snake_case("UserID"), "user_id");
        assert_eq!(to_snake_case("MyHTTPServer2"), "my_http_server2");
        assert_eq!(to_snake_case("Version2Data"), "version2_data");
        assert_eq!(to_snake_case("already_snake"), "already_snake");
        assert_eq!(to_snake_case("A"), "a");
    }

    #[test]
    fn default_table_name_uses_snake_case() {
        let input: DeriveInput = parse_quote! { struct HTTPLog { id: i32 } };
        assert_eq!(
            TableAttrs::from_derive_input(&input).unwrap().name,
            "http_log"
        );
    }

    #[test]
    fn column_name_must_match_serde_name() {
        let msg = err(parse_quote! {
            struct T { #[column(name = "full_name")] name: String }
        });
        assert!(msg.contains("#[serde(rename = \"full_name\")]"), "{msg}");

        // Matching serde rename (also the rename(deserialize = ..) form) is fine.
        let fields = parse(&parse_quote! {
            struct T {
                #[column(name = "full_name")]
                #[serde(rename = "full_name")]
                name: String,
                #[serde(default, rename(serialize = "x", deserialize = "y"))]
                #[column(name = "y")]
                other: String,
                #[serde(alias = "zz")]
                #[column(name = "zz")]
                aliased: String,
            }
        })
        .unwrap();
        assert_eq!(fields[0].column_name, "full_name");
        assert_eq!(fields[1].column_name, "y");
        assert_eq!(fields[2].column_name, "zz");

        let msg = err(parse_quote! {
            struct T { #[serde(rename = "a")] #[column(name = "b")] f: i32 }
        });
        assert!(
            msg.contains("column `b` does not match the serde name `a`"),
            "{msg}"
        );
    }

    #[test]
    fn column_defaults_to_serde_name() {
        let fields = parse(&parse_quote! {
            #[serde(rename_all = "camelCase")]
            struct T { user_id: i32, #[serde(rename = "X")] x: i32, r#type: String }
        })
        .unwrap();
        assert_eq!(fields[0].column_name, "userId");
        assert_eq!(fields[1].column_name, "X");
        assert_eq!(fields[2].column_name, "type");
    }

    #[test]
    fn table_rename_all() {
        let fields = parse(&parse_quote! {
            #[table(rename_all = "camelCase")]
            #[serde(rename_all = "camelCase")]
            struct T { user_id: i32 }
        })
        .unwrap();
        assert_eq!(fields[0].column_name, "userId");

        let msg = err(parse_quote! {
            #[table(rename_all = "camelCase")]
            #[serde(rename_all = "PascalCase")]
            struct T { user_id: i32 }
        });
        assert!(msg.contains("does not match #[serde(rename_all"), "{msg}");

        // No serde rule: the renamed column differs from serde's field name.
        let msg = err(parse_quote! {
            #[table(rename_all = "SCREAMING_SNAKE_CASE")]
            struct T { user_id: i32 }
        });
        assert!(msg.contains("column `USER_ID`"), "{msg}");

        let msg = err(parse_quote! {
            #[table(rename_all = "weird")]
            struct T { a: i32 }
        });
        assert!(msg.contains("unknown rename_all rule"), "{msg}");
    }

    #[test]
    fn rename_rules_match_serde() {
        let f = "user_http_id";
        assert_eq!(RenameRule::Lower.apply_to_field(f), "user_http_id");
        assert_eq!(RenameRule::Upper.apply_to_field(f), "USER_HTTP_ID");
        assert_eq!(RenameRule::Pascal.apply_to_field(f), "UserHttpId");
        assert_eq!(RenameRule::Camel.apply_to_field(f), "userHttpId");
        assert_eq!(RenameRule::Snake.apply_to_field(f), "user_http_id");
        assert_eq!(RenameRule::ScreamingSnake.apply_to_field(f), "USER_HTTP_ID");
        assert_eq!(RenameRule::Kebab.apply_to_field(f), "user-http-id");
        assert_eq!(RenameRule::ScreamingKebab.apply_to_field(f), "USER-HTTP-ID");
    }

    #[test]
    fn skip_and_primary_key_is_an_error() {
        let msg = err(parse_quote! {
            struct T { #[primary_key] #[column(skip)] id: i32 }
        });
        assert!(msg.contains("cannot be a #[primary_key]"), "{msg}");
    }

    #[test]
    fn tuple_struct_is_an_error() {
        let msg = err(parse_quote! { struct T(i32); });
        assert!(msg.contains("named fields"), "{msg}");
    }

    #[test]
    fn read_only_and_auto_generate_flags() {
        let fields = parse(&parse_quote! {
            struct T {
                #[primary_key(auto_generate)] id: i32,
                #[column(auto_generate)] created_at: String,
                #[column(read_only)] total: i64,
                #[column(skip)] cache: String,
            }
        })
        .unwrap();
        assert!(fields[0].is_primary_key && fields[0].auto_generate);
        assert!(fields[1].auto_generate && !fields[1].read_only);
        assert!(fields[2].read_only);
        assert!(fields[3].skip);
    }

    #[test]
    fn unknown_column_option_is_an_error() {
        let msg = err(parse_quote! { struct T { #[column(bogus)] a: i32 } });
        assert!(msg.contains("read_only"), "{msg}");
    }
}
