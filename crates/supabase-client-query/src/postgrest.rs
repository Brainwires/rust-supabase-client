use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value as JsonValue;

use crate::sql::{
    ArrayRangeOperator, CountOption, ExplainOptions, FilterCondition, FilterOperator, IsValue,
    OrderDirection, ParamStore, PatternOperator, SqlOperation, SqlParam, SqlParts, TextSearchType,
};

/// Percent-encode set for user-controlled values, column names, table and
/// function names: everything except the RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`). PostgREST decodes the query
/// string before parsing it, so `&`, `#`, `+`, `%`, `=` etc. in a value can
/// no longer break or inject query parameters.
const VALUE_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Percent-encode set for the `select` parameter. The PostgREST select
/// syntax characters `(`, `)`, `,`, `:`, `*` and `!` are RFC 3986 sub-delims
/// that are safe in a query string, so they are kept readable; everything
/// else outside the unreserved set is encoded.
const SELECT_ENCODE_SET: &AsciiSet = &VALUE_ENCODE_SET
    .remove(b'(')
    .remove(b')')
    .remove(b',')
    .remove(b':')
    .remove(b'*')
    .remove(b'!');

/// Percent-encode a user-controlled value for the URL (see [`VALUE_ENCODE_SET`]).
fn encode_value(value: &str) -> String {
    utf8_percent_encode(value, VALUE_ENCODE_SET).to_string()
}

/// Percent-encode a `select` column list for the URL (see [`SELECT_ENCODE_SET`]).
fn encode_select(select: &str) -> String {
    utf8_percent_encode(select, SELECT_ENCODE_SET).to_string()
}

/// Build a header value, reporting an error instead of panicking when the
/// (possibly user-supplied) string is not a valid HTTP header value.
fn header_value(name: &str, value: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(value).map_err(|e| format!("Invalid {} header value: {}", name, e))
}

/// Refuse to build a request when a filter or modifier failed validation,
/// so the request is never sent without that filter.
fn check_valid(parts: &SqlParts) -> Result<(), String> {
    match parts.first_invalid() {
        Some(msg) => Err(msg.to_string()),
        None => Ok(()),
    }
}

/// Compute the `Range` header value for an offset/limit pair.
///
/// Returns `None` when no header should be sent: no offset/limit, or a limit
/// of zero (an inclusive range cannot express "no rows"; the `limit=0` query
/// parameter already does). Negative values and ranges that overflow `i64`
/// are errors.
fn range_header(offset: Option<i64>, limit: Option<i64>) -> Result<Option<String>, String> {
    if offset.is_none() && limit.is_none() {
        return Ok(None);
    }
    let from = offset.unwrap_or(0);
    if from < 0 {
        return Err(format!("Invalid range: offset {from} is negative"));
    }
    match limit {
        None => Ok(Some(format!("{from}-"))),
        Some(l) if l < 0 => Err(format!("Invalid range: limit {l} is negative")),
        Some(0) => Ok(None),
        Some(l) => {
            let to = from
                .checked_add(l - 1)
                .ok_or_else(|| format!("Invalid range: offset {from} + limit {l} overflows"))?;
            Ok(Some(format!("{from}-{to}")))
        }
    }
}

/// Push the `order` and `limit` query parameters. Shared by SELECT and the
/// UPDATE/DELETE builders (PostgREST applies both to limited mutations).
fn push_order_limit_params(parts: &SqlParts, query_params: &mut Vec<String>) {
    if !parts.orders.is_empty() {
        let order_parts: Vec<String> = parts
            .orders
            .iter()
            .map(|o| {
                let dir = match o.direction {
                    OrderDirection::Ascending => "asc",
                    OrderDirection::Descending => "desc",
                };
                let nulls = match &o.nulls {
                    Some(crate::sql::NullsPosition::First) => ".nullsfirst",
                    Some(crate::sql::NullsPosition::Last) => ".nullslast",
                    None => "",
                };
                format!("{}.{}{}", encode_value(&o.column), dir, nulls)
            })
            .collect();
        query_params.push(format!("order={}", order_parts.join(",")));
    }

    if let Some(limit) = parts.limit {
        query_params.push(format!("limit={}", limit));
    }
}

/// Fail instead of silently dropping row modifiers a mutation cannot honour:
/// `offset`/`range()` on UPDATE/DELETE, and any of `order`/`limit`/`offset`
/// on INSERT/UPSERT.
fn check_mutation_modifiers(parts: &SqlParts, operation: SqlOperation) -> Result<(), String> {
    let name = match operation {
        SqlOperation::Update => "UPDATE",
        SqlOperation::Delete => "DELETE",
        SqlOperation::Insert => "INSERT",
        SqlOperation::Upsert => "UPSERT",
        SqlOperation::Select => return Ok(()),
    };
    if matches!(operation, SqlOperation::Update | SqlOperation::Delete) {
        if parts.offset.is_some() {
            return Err(format!(
                "offset/range() is not supported on {name}; use order() + limit()"
            ));
        }
    } else if !parts.orders.is_empty() || parts.limit.is_some() || parts.offset.is_some() {
        return Err(format!(
            "order()/limit()/range() are not supported on {name}"
        ));
    }
    Ok(())
}

/// `single()` / `maybe_single()` on a mutation: ask PostgREST for a single
/// object. PostgREST then rolls the mutation back unless exactly one row is
/// affected. No `limit` is sent, so the set of mutated rows is unchanged.
fn apply_mutation_single(parts: &SqlParts, headers: &mut HeaderMap) {
    if parts.single || parts.maybe_single {
        headers.insert(
            "Accept",
            HeaderValue::from_static("application/vnd.pgrst.object+json"),
        );
    }
}

/// Build PostgREST URL and headers for a SELECT query.
pub fn build_postgrest_select(
    base_url: &str,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<(String, HeaderMap), String> {
    check_valid(parts)?;
    let table = &parts.table;
    let mut url = format!(
        "{}/rest/v1/{}",
        base_url.trim_end_matches('/'),
        encode_value(table)
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();

    // Select columns
    if let Some(ref cols) = parts.select_columns {
        // Strip double-quotes from column names for PostgREST
        let cleaned = cols
            .split(',')
            .map(|c| c.trim().trim_matches('"'))
            .collect::<Vec<_>>()
            .join(",");
        query_params.push(format!("select={}", encode_select(&cleaned)));
    }

    // Filters
    render_filters_to_params(&parts.filters, params, &mut query_params)?;

    // Order + limit
    push_order_limit_params(parts, &mut query_params);

    // Offset
    if let Some(offset) = parts.offset {
        query_params.push(format!("offset={}", offset));
    }

    // Range header
    if let Some(range) = range_header(parts.offset, parts.limit)? {
        headers.insert("Range", header_value("Range", &range)?);
        headers.insert("Range-Unit", HeaderValue::from_static("items"));
    }

    // Single row
    if parts.single {
        headers.insert(
            "Accept",
            HeaderValue::from_static("application/vnd.pgrst.object+json"),
        );
    }

    // Prefer header (compose count + head)
    {
        let mut prefer_parts = Vec::new();
        if parts.head {
            // Head mode always implies count=exact
            prefer_parts.push("count=exact".to_string());
        } else if let Some(count_val) = count_option_prefer(parts.count) {
            prefer_parts.push(count_val.to_string());
        }
        if !prefer_parts.is_empty() {
            headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);
        }
    }

    // Explain
    if let Some(ref opts) = parts.explain {
        headers.insert("Accept", build_explain_accept(opts));
    }

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Accept-Profile", header_value("Accept-Profile", schema)?);
    }

    // Build URL
    if !query_params.is_empty() {
        url.push('?');
        url.push_str(&query_params.join("&"));
    }

    Ok((url, headers))
}

/// Build PostgREST URL, headers, and body for an INSERT query.
pub fn build_postgrest_insert(
    base_url: &str,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<(String, HeaderMap, JsonValue), String> {
    check_valid(parts)?;
    check_mutation_modifiers(parts, SqlOperation::Insert)?;
    let table = &parts.table;
    let url = format!(
        "{}/rest/v1/{}",
        base_url.trim_end_matches('/'),
        encode_value(table)
    );
    let mut headers = HeaderMap::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    apply_mutation_single(parts, &mut headers);

    // Prefer header (compose return + count)
    {
        let mut prefer_parts = Vec::new();
        if parts.returning.is_some() {
            prefer_parts.push("return=representation");
        } else {
            prefer_parts.push("return=minimal");
        }
        if let Some(count_val) = count_option_prefer(parts.count) {
            prefer_parts.push(count_val);
        }
        headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);
    }

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Build body
    let body = build_insert_body(parts, params)?;

    Ok((url, headers, body))
}

/// Build PostgREST URL, headers, and body for an UPDATE query.
pub fn build_postgrest_update(
    base_url: &str,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<(String, HeaderMap, JsonValue), String> {
    check_valid(parts)?;
    check_mutation_modifiers(parts, SqlOperation::Update)?;
    let table = &parts.table;
    let mut url = format!(
        "{}/rest/v1/{}",
        base_url.trim_end_matches('/'),
        encode_value(table)
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    apply_mutation_single(parts, &mut headers);

    // Prefer header (compose return + count)
    {
        let mut prefer_parts = Vec::new();
        if parts.returning.is_some() {
            prefer_parts.push("return=representation");
        } else {
            prefer_parts.push("return=minimal");
        }
        if let Some(count_val) = count_option_prefer(parts.count) {
            prefer_parts.push(count_val);
        }
        headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);
    }

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Filters
    render_filters_to_params(&parts.filters, params, &mut query_params)?;

    // Order + limit (limited update)
    push_order_limit_params(parts, &mut query_params);

    if !query_params.is_empty() {
        url.push('?');
        url.push_str(&query_params.join("&"));
    }

    // Build SET body
    let body = build_set_body(&parts.set_clauses, params)?;

    Ok((url, headers, body))
}

/// Build PostgREST URL and headers for a DELETE query.
pub fn build_postgrest_delete(
    base_url: &str,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<(String, HeaderMap), String> {
    check_valid(parts)?;
    check_mutation_modifiers(parts, SqlOperation::Delete)?;
    let table = &parts.table;
    let mut url = format!(
        "{}/rest/v1/{}",
        base_url.trim_end_matches('/'),
        encode_value(table)
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();
    apply_mutation_single(parts, &mut headers);

    // Prefer header (compose return + count)
    {
        let mut prefer_parts = Vec::new();
        if parts.returning.is_some() {
            prefer_parts.push("return=representation");
        } else {
            prefer_parts.push("return=minimal");
        }
        if let Some(count_val) = count_option_prefer(parts.count) {
            prefer_parts.push(count_val);
        }
        headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);
    }

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Filters
    render_filters_to_params(&parts.filters, params, &mut query_params)?;

    // Order + limit (limited delete)
    push_order_limit_params(parts, &mut query_params);

    if !query_params.is_empty() {
        url.push('?');
        url.push_str(&query_params.join("&"));
    }

    Ok((url, headers))
}

/// Build PostgREST URL, headers, and body for an UPSERT query.
pub fn build_postgrest_upsert(
    base_url: &str,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<(String, HeaderMap, JsonValue), String> {
    check_valid(parts)?;
    check_mutation_modifiers(parts, SqlOperation::Upsert)?;
    let table = &parts.table;
    let mut url = format!(
        "{}/rest/v1/{}",
        base_url.trim_end_matches('/'),
        encode_value(table)
    );
    let mut headers = HeaderMap::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    apply_mutation_single(parts, &mut headers);

    // Upsert resolution preference (compose resolution + return + count)
    let mut prefer_parts: Vec<&str> = Vec::new();

    if parts.ignore_duplicates {
        prefer_parts.push("resolution=ignore-duplicates");
    } else {
        prefer_parts.push("resolution=merge-duplicates");
    }

    if parts.returning.is_some() {
        prefer_parts.push("return=representation");
    } else {
        prefer_parts.push("return=minimal");
    }

    // We need to handle count separately since count_option_prefer returns &'static str
    let count_str = count_option_prefer(parts.count);
    if let Some(cv) = count_str {
        prefer_parts.push(cv);
    }

    headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);

    // Conflict columns as on_conflict query param
    if !parts.conflict_columns.is_empty() {
        let conflict = parts
            .conflict_columns
            .iter()
            .map(|c| encode_value(c))
            .collect::<Vec<_>>()
            .join(",");
        url.push_str(&format!(
            "{}on_conflict={}",
            if url.contains('?') { "&" } else { "?" },
            conflict
        ));
    }

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Build body (same as insert)
    let body = build_insert_body(parts, params)?;

    Ok((url, headers, body))
}

/// Build PostgREST URL and headers for an RPC call.
pub fn build_postgrest_rpc(
    base_url: &str,
    function: &str,
    args: &JsonValue,
    rollback: bool,
) -> (String, HeaderMap, JsonValue) {
    let url = format!(
        "{}/rest/v1/rpc/{}",
        base_url.trim_end_matches('/'),
        encode_value(function)
    );
    let mut headers = HeaderMap::new();
    headers.insert("Content-Type", HeaderValue::from_static("application/json"));

    if rollback {
        // handling=strict makes PostgREST reject the request when it is not
        // allowed to honour tx=rollback (db-tx-end not set to *-allow-override)
        // instead of silently committing.
        headers.insert(
            "Prefer",
            HeaderValue::from_static("tx=rollback,handling=strict"),
        );
    }

    let body = if args.is_null() {
        JsonValue::Object(serde_json::Map::new())
    } else {
        args.clone()
    };

    (url, headers, body)
}

// ─── Internal Helpers ──────────────────────────────────────

/// Convert a CountOption to its PostgREST Prefer header value.
fn count_option_prefer(option: CountOption) -> Option<&'static str> {
    match option {
        CountOption::None => None,
        CountOption::Exact => Some("count=exact"),
        CountOption::Planned => Some("count=planned"),
        CountOption::Estimated => Some("count=estimated"),
    }
}

/// Render a SqlParam value as a PostgREST string.
///
/// The result is the raw PostgREST value syntax; it is *not* percent-encoded
/// or list-quoted. The URL builders in this module apply both before placing
/// it in a query string.
pub fn render_param_value(param: &SqlParam) -> String {
    match param {
        SqlParam::Null => "null".to_string(),
        SqlParam::Bool(b) => b.to_string(),
        SqlParam::I16(n) => n.to_string(),
        SqlParam::I32(n) => n.to_string(),
        SqlParam::I64(n) => n.to_string(),
        SqlParam::F32(n) => n.to_string(),
        SqlParam::F64(n) => n.to_string(),
        SqlParam::Text(s) => s.clone(),
        SqlParam::Uuid(u) => u.to_string(),
        SqlParam::Timestamp(t) => t.to_string(),
        SqlParam::TimestampTz(t) => t.to_rfc3339(),
        SqlParam::Date(d) => d.to_string(),
        SqlParam::Time(t) => t.to_string(),
        SqlParam::Json(v) => v.to_string(),
        SqlParam::ByteArray(b) => format!("\\x{}", hex_encode(b)),
        SqlParam::TextArray(arr) => format!(
            "{{{}}}",
            arr.iter()
                .map(|s| backslash_quote(s))
                .collect::<Vec<_>>()
                .join(",")
        ),
        SqlParam::I32Array(arr) => format!(
            "{{{}}}",
            arr.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
        SqlParam::I64Array(arr) => format!(
            "{{{}}}",
            arr.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

/// Render a SqlParam value as a JSON value (for request bodies).
fn param_to_json(param: &SqlParam) -> JsonValue {
    match param {
        SqlParam::Null => JsonValue::Null,
        SqlParam::Bool(b) => JsonValue::Bool(*b),
        SqlParam::I16(n) => JsonValue::Number((*n as i64).into()),
        SqlParam::I32(n) => JsonValue::Number((*n as i64).into()),
        SqlParam::I64(n) => JsonValue::Number((*n).into()),
        SqlParam::F32(n) => serde_json::Number::from_f64(*n as f64)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        SqlParam::F64(n) => serde_json::Number::from_f64(*n)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        SqlParam::Text(s) => JsonValue::String(s.clone()),
        SqlParam::Uuid(u) => JsonValue::String(u.to_string()),
        SqlParam::Timestamp(t) => JsonValue::String(t.to_string()),
        SqlParam::TimestampTz(t) => JsonValue::String(t.to_rfc3339()),
        SqlParam::Date(d) => JsonValue::String(d.to_string()),
        SqlParam::Time(t) => JsonValue::String(t.to_string()),
        SqlParam::Json(v) => v.clone(),
        SqlParam::ByteArray(b) => JsonValue::String(format!("\\x{}", hex_encode(b))),
        SqlParam::TextArray(arr) => {
            JsonValue::Array(arr.iter().map(|s| JsonValue::String(s.clone())).collect())
        }
        SqlParam::I32Array(arr) => JsonValue::Array(
            arr.iter()
                .map(|n| JsonValue::Number((*n as i64).into()))
                .collect(),
        ),
        SqlParam::I64Array(arr) => {
            JsonValue::Array(arr.iter().map(|n| JsonValue::Number((*n).into())).collect())
        }
    }
}

/// Wrap `s` in double quotes, backslash-escaping `\` and `"`. Used for
/// Postgres array literal elements and PostgREST list values, so a value
/// cannot close the quotes and add more elements.
fn backslash_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Where a rendered filter is embedded, which decides whether PostgREST
/// list quoting applies to its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterContext {
    /// `column=op.value` as its own query parameter: PostgREST reads the
    /// value to the end of the parameter, so no quoting is needed (or allowed).
    TopLevel,
    /// Inside `in.(...)`, `or=(...)` or `and=(...)`, where `,` `.` `:` `(` `)`
    /// and `"` are syntax and values containing them must be quoted.
    List,
}

/// Render a parameter value for the given context and percent-encode it.
fn render_value(param: &SqlParam, ctx: FilterContext) -> String {
    let raw = render_param_value(param);
    match ctx {
        FilterContext::TopLevel => encode_value(&raw),
        FilterContext::List => encode_value(&quote_list_value(&raw)),
    }
}

/// Quote a value for use inside a PostgREST list or logic tree when it
/// contains characters the list grammar would otherwise treat as syntax.
/// `"` and `\` inside the value are backslash-escaped, per PostgREST rules.
fn quote_list_value(value: &str) -> String {
    const NEEDS_QUOTING: &[char] = &[',', '.', ':', '(', ')', '"', '\\'];
    if !value.is_empty() && !value.contains(NEEDS_QUOTING) {
        return value.to_string();
    }
    backslash_quote(value)
}

/// Render a column name for the given context and percent-encode it.
///
/// Inside `or=(...)` / `and=(...)` a column name containing list syntax
/// (`,` `.` `:` `(` `)` `"` `\\`) is double-quoted so it cannot split the
/// logic tree into extra conditions.
fn render_column(column: &str, ctx: FilterContext) -> String {
    match ctx {
        FilterContext::TopLevel => encode_value(column),
        FilterContext::List => encode_value(&quote_list_value(column)),
    }
}

/// Whether a rendered filter key is a logic-tree operator (`or` / `and`,
/// optionally negated) whose value is a parenthesised list rather than `op.value`.
fn is_logic_key(key: &str) -> bool {
    matches!(key, "or" | "and" | "not.or" | "not.and")
}

/// Convert a `(key, rhs)` pair into PostgREST logic-tree item syntax:
/// `col.op.value` for plain filters, `or(...)` / `and(...)` for nested trees.
fn logic_tree_item(key: &str, rhs: &str) -> String {
    if is_logic_key(key) {
        format!("{}{}", key, rhs)
    } else {
        format!("{}.{}", key, rhs)
    }
}

/// Render the children of an `or` / `and` tree as `(child,child,...)`.
fn render_logic_tree(
    conditions: &[FilterCondition],
    params: &ParamStore,
) -> Result<String, String> {
    let mut items = Vec::new();
    for cond in conditions {
        let mut sub = Vec::new();
        render_filter(cond, params, FilterContext::List, &mut sub)?;
        items.extend(sub.iter().map(|(key, rhs)| logic_tree_item(key, rhs)));
    }
    Ok(format!("({})", items.join(",")))
}

/// PostgREST operator for an array/range operator. Each one is the
/// PostgREST spelling of the SQL operator returned by
/// [`ArrayRangeOperator::as_sql`].
fn array_range_operator(operator: ArrayRangeOperator) -> &'static str {
    match operator {
        ArrayRangeOperator::Contains => "cs",       // @>
        ArrayRangeOperator::ContainedBy => "cd",    // <@
        ArrayRangeOperator::Overlaps => "ov",       // &&
        ArrayRangeOperator::RangeGt => "sr",        // >>  strictly right of
        ArrayRangeOperator::RangeGte => "nxl",      // &>  does not extend to the left of
        ArrayRangeOperator::RangeLt => "sl",        // <<  strictly left of
        ArrayRangeOperator::RangeLte => "nxr",      // &<  does not extend to the right of
        ArrayRangeOperator::RangeAdjacent => "adj", // -|-
    }
}

/// Render a single filter condition as `(key, value)` query-parameter pairs.
///
/// Both halves are returned already percent-encoded. `key` is the column
/// name, or `or` / `and` / `not.or` / `not.and` for logic trees.
fn render_filter(
    condition: &FilterCondition,
    params: &ParamStore,
    ctx: FilterContext,
    output: &mut Vec<(String, String)>,
) -> Result<(), String> {
    match condition {
        FilterCondition::Comparison {
            column,
            operator,
            param_index,
        } => {
            let op = match operator {
                FilterOperator::Eq => "eq",
                FilterOperator::Neq => "neq",
                FilterOperator::Gt => "gt",
                FilterOperator::Gte => "gte",
                FilterOperator::Lt => "lt",
                FilterOperator::Lte => "lte",
            };
            let param = params
                .get(*param_index - 1)
                .ok_or_else(|| format!("Missing param at index {}", param_index))?;
            let val = render_value(param, ctx);
            output.push((render_column(column, ctx), format!("{}.{}", op, val)));
        }
        FilterCondition::Is { column, value } => {
            let rhs = match value {
                IsValue::Null => "is.null",
                IsValue::NotNull => "not.is.null",
                IsValue::True => "is.true",
                IsValue::False => "is.false",
            };
            output.push((render_column(column, ctx), rhs.to_string()));
        }
        FilterCondition::In {
            column,
            param_indices,
        } => {
            let vals: Result<Vec<String>, String> = param_indices
                .iter()
                .map(|idx| {
                    let param = params
                        .get(*idx - 1)
                        .ok_or_else(|| format!("Missing param at index {}", idx))?;
                    Ok(render_value(param, FilterContext::List))
                })
                .collect();
            let val_list = vals?.join(",");
            output.push((render_column(column, ctx), format!("in.({})", val_list)));
        }
        FilterCondition::Pattern {
            column,
            operator,
            param_index,
        } => {
            let op = match operator {
                PatternOperator::Like => "like",
                PatternOperator::ILike => "ilike",
            };
            let param = params
                .get(*param_index - 1)
                .ok_or_else(|| format!("Missing param at index {}", param_index))?;
            let val = render_value(param, ctx);
            output.push((render_column(column, ctx), format!("{}.{}", op, val)));
        }
        FilterCondition::TextSearch {
            column,
            query_param_index,
            config,
            search_type,
        } => {
            let op = match search_type {
                TextSearchType::Plain => "plfts",
                TextSearchType::Phrase => "phfts",
                TextSearchType::Websearch => "wfts",
            };
            let param = params
                .get(*query_param_index - 1)
                .ok_or_else(|| format!("Missing param at index {}", query_param_index))?;
            let val = render_value(param, ctx);
            if let Some(cfg) = config {
                output.push((
                    render_column(column, ctx),
                    format!("{}({}).{}", op, encode_value(cfg), val),
                ));
            } else {
                output.push((render_column(column, ctx), format!("{}.{}", op, val)));
            }
        }
        FilterCondition::ArrayRange {
            column,
            operator,
            param_index,
        } => {
            let op = array_range_operator(*operator);
            let param = params
                .get(*param_index - 1)
                .ok_or_else(|| format!("Missing param at index {}", param_index))?;
            let val = render_value(param, ctx);
            output.push((render_column(column, ctx), format!("{}.{}", op, val)));
        }
        FilterCondition::Not(inner) => {
            // Render inner, then prefix with not.
            let mut inner_pairs = Vec::new();
            render_filter(inner, params, ctx, &mut inner_pairs)?;
            for (key, rhs) in inner_pairs {
                if is_logic_key(&key) {
                    // A whole tree is negated as not.or=(...) / not.and=(...)
                    output.push((format!("not.{}", key), rhs));
                } else {
                    output.push((key, format!("not.{}", rhs)));
                }
            }
        }
        FilterCondition::Or(conditions) => {
            // PostgREST or syntax: or=(filter1,filter2)
            output.push(("or".to_string(), render_logic_tree(conditions, params)?));
        }
        FilterCondition::And(conditions) => {
            output.push(("and".to_string(), render_logic_tree(conditions, params)?));
        }
        FilterCondition::Invalid(msg) => return Err(msg.clone()),
        FilterCondition::Raw(sql) => {
            // Raw SQL cannot be directly translated to PostgREST
            return Err(format!(
                "Raw SQL filter '{}' cannot be used with PostgREST backend",
                sql
            ));
        }
        FilterCondition::Match { conditions } => {
            for (col, idx) in conditions {
                let param = params
                    .get(*idx - 1)
                    .ok_or_else(|| format!("Missing param at index {}", idx))?;
                let val = render_value(param, ctx);
                output.push((render_column(col, ctx), format!("eq.{}", val)));
            }
        }
    }
    Ok(())
}

fn render_filters_to_params(
    filters: &[FilterCondition],
    params: &ParamStore,
    output: &mut Vec<String>,
) -> Result<(), String> {
    for filter in filters {
        let mut pairs = Vec::new();
        render_filter(filter, params, FilterContext::TopLevel, &mut pairs)?;
        output.extend(
            pairs
                .into_iter()
                .map(|(key, value)| format!("{}={}", key, value)),
        );
    }
    Ok(())
}

/// Build the insert/upsert JSON body from SqlParts.
fn build_insert_body(parts: &SqlParts, params: &ParamStore) -> Result<JsonValue, String> {
    if parts.many_rows.is_empty() {
        // Single row from set_clauses
        let mut obj = serde_json::Map::new();
        for (col, idx) in &parts.set_clauses {
            let param = params
                .get(*idx - 1)
                .ok_or_else(|| format!("Missing param at index {}", idx))?;
            obj.insert(col.clone(), param_to_json(param));
        }
        Ok(JsonValue::Object(obj))
    } else {
        // Multiple rows
        let rows: Result<Vec<JsonValue>, String> = parts
            .many_rows
            .iter()
            .map(|row| {
                let mut obj = serde_json::Map::new();
                for (col, idx) in row {
                    let param = params
                        .get(*idx - 1)
                        .ok_or_else(|| format!("Missing param at index {}", idx))?;
                    obj.insert(col.clone(), param_to_json(param));
                }
                Ok(JsonValue::Object(obj))
            })
            .collect();
        Ok(JsonValue::Array(rows?))
    }
}

/// Build the SET body for UPDATE operations.
fn build_set_body(
    set_clauses: &[(String, usize)],
    params: &ParamStore,
) -> Result<JsonValue, String> {
    let mut obj = serde_json::Map::new();
    for (col, idx) in set_clauses {
        let param = params
            .get(*idx - 1)
            .ok_or_else(|| format!("Missing param at index {}", idx))?;
        obj.insert(col.clone(), param_to_json(param));
    }
    Ok(JsonValue::Object(obj))
}

fn build_explain_accept(opts: &ExplainOptions) -> HeaderValue {
    let mut parts = vec!["application/vnd.pgrst.plan"];
    if opts.analyze {
        parts.push("+json; for=\"application/vnd.pgrst.plan+analyze\"");
    }
    // Simplify: PostgREST uses Accept header for plan format
    HeaderValue::from_static("application/vnd.pgrst.plan+json")
}

#[cfg(test)]
#[allow(clippy::approx_constant)]
mod tests {
    use super::*;
    use crate::sql::*;

    fn make_params(values: Vec<SqlParam>) -> ParamStore {
        let mut store = ParamStore::new();
        for v in values {
            store.push(v);
        }
        store
    }

    // ─── SELECT Tests ───────────────────────────────────────

    #[test]
    fn test_select_simple() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        let params = ParamStore::new();
        let (url, _headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/cities");
    }

    #[test]
    fn test_select_with_columns() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.select_columns = Some("\"name\", \"country_id\"".to_string());
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?select=name,country_id"
        );
    }

    #[test]
    fn test_select_with_eq_filter() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "name".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::Text("Auckland".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?name=eq.Auckland"
        );
    }

    #[test]
    fn test_select_with_multiple_filters() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "country_id".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        parts.filters.push(FilterCondition::Comparison {
            column: "population".to_string(),
            operator: FilterOperator::Gt,
            param_index: 2,
        });
        let params = make_params(vec![SqlParam::I32(1), SqlParam::I64(100000)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("country_id=eq.1"));
        assert!(url.contains("population=gt.100000"));
    }

    #[test]
    fn test_select_with_order() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.orders.push(OrderClause {
            column: "name".to_string(),
            direction: OrderDirection::Ascending,
            nulls: None,
        });
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/cities?order=name.asc");
    }

    #[test]
    fn test_select_with_order_nulls() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.orders.push(OrderClause {
            column: "name".to_string(),
            direction: OrderDirection::Descending,
            nulls: Some(NullsPosition::Last),
        });
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("order=name.desc.nullslast"));
    }

    #[test]
    fn test_select_with_limit() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.limit = Some(10);
        let params = ParamStore::new();
        let (url, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("limit=10"));
        assert!(headers.contains_key("Range"));
    }

    #[test]
    fn test_select_with_limit_offset() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.limit = Some(10);
        parts.offset = Some(5);
        let params = ParamStore::new();
        let (url, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("limit=10"));
        assert!(url.contains("offset=5"));
        assert_eq!(headers.get("Range").unwrap(), "5-14");
    }

    #[test]
    fn test_select_single() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.single = true;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            headers.get("Accept").unwrap(),
            "application/vnd.pgrst.object+json"
        );
    }

    #[test]
    fn test_select_count() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.count = CountOption::Exact;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(headers.get("Prefer").unwrap(), "count=exact");
    }

    #[test]
    fn test_select_head_mode() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.head = true;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(headers.get("Prefer").unwrap(), "count=exact");
    }

    // ─── Filter Tests ───────────────────────────────────────

    #[test]
    fn test_filter_is_null() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Is {
            column: "deleted_at".to_string(),
            value: IsValue::Null,
        });
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("deleted_at=is.null"));
    }

    #[test]
    fn test_filter_in() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::In {
            column: "id".to_string(),
            param_indices: vec![1, 2, 3],
        });
        let params = make_params(vec![SqlParam::I32(1), SqlParam::I32(2), SqlParam::I32(3)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("id=in.(1,2,3)"));
    }

    #[test]
    fn test_filter_like() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Pattern {
            column: "name".to_string(),
            operator: PatternOperator::Like,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::Text("%auck%".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        // `%` must be percent-encoded or the server would see a broken escape
        assert!(url.contains("name=like.%25auck%25"));
    }

    #[test]
    fn test_filter_ilike() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Pattern {
            column: "name".to_string(),
            operator: PatternOperator::ILike,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::Text("%auck%".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("name=ilike.%25auck%25"));
    }

    #[test]
    fn test_filter_text_search() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::TextSearch {
            column: "fts".to_string(),
            query_param_index: 1,
            config: Some("english".to_string()),
            search_type: TextSearchType::Plain,
        });
        let params = make_params(vec![SqlParam::Text("hello".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("fts=plfts(english).hello"));
    }

    #[test]
    fn test_filter_contains() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::ArrayRange {
            column: "tags".to_string(),
            operator: ArrayRangeOperator::Contains,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::TextArray(vec![
            "a".to_string(),
            "b".to_string(),
        ])]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        // {"a","b"} percent-encoded (`{`, `"` and `}` are not valid URL characters)
        assert!(url.contains("tags=cs.%7B%22a%22%2C%22b%22%7D"));
    }

    #[test]
    fn test_filter_not() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Not(Box::new(
            FilterCondition::Comparison {
                column: "active".to_string(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
        )));
        let params = make_params(vec![SqlParam::Bool(true)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("active=not.eq.true"));
    }

    #[test]
    fn test_filter_or() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Or(vec![
            FilterCondition::Comparison {
                column: "name".to_string(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
            FilterCondition::Comparison {
                column: "name".to_string(),
                operator: FilterOperator::Eq,
                param_index: 2,
            },
        ]));
        let params = make_params(vec![
            SqlParam::Text("Auckland".to_string()),
            SqlParam::Text("Wellington".to_string()),
        ]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("or=(name.eq.Auckland,name.eq.Wellington)"));
    }

    #[test]
    fn test_filter_match() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Match {
            conditions: vec![("name".to_string(), 1), ("country_id".to_string(), 2)],
        });
        let params = make_params(vec![
            SqlParam::Text("Auckland".to_string()),
            SqlParam::I32(1),
        ]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("name=eq.Auckland"));
        assert!(url.contains("country_id=eq.1"));
    }

    #[test]
    fn test_raw_filter_errors() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Raw("1=1".to_string()));
        let params = ParamStore::new();
        let result = build_postgrest_select("http://localhost:64321", &parts, &params);
        assert!(result.is_err());
    }

    // ─── INSERT Tests ───────────────────────────────────────

    #[test]
    fn test_insert_single() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1), ("country_id".to_string(), 2)];
        parts.returning = Some("*".to_string());
        let params = make_params(vec![
            SqlParam::Text("Auckland".to_string()),
            SqlParam::I32(1),
        ]);
        let (url, headers, body) =
            build_postgrest_insert("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/cities");
        assert_eq!(headers.get("Prefer").unwrap(), "return=representation");
        assert_eq!(body["name"], "Auckland");
        assert_eq!(body["country_id"], 1);
    }

    #[test]
    fn test_insert_many() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.many_rows = vec![
            vec![("name".to_string(), 1), ("country_id".to_string(), 2)],
            vec![("name".to_string(), 3), ("country_id".to_string(), 4)],
        ];
        let params = make_params(vec![
            SqlParam::Text("Auckland".to_string()),
            SqlParam::I32(1),
            SqlParam::Text("Wellington".to_string()),
            SqlParam::I32(1),
        ]);
        let (_, _, body) =
            build_postgrest_insert("http://localhost:64321", &parts, &params).unwrap();
        assert!(body.is_array());
        assert_eq!(body.as_array().unwrap().len(), 2);
    }

    // ─── UPDATE Tests ───────────────────────────────────────

    #[test]
    fn test_update_with_filter() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1)];
        parts.filters.push(FilterCondition::Comparison {
            column: "id".to_string(),
            operator: FilterOperator::Eq,
            param_index: 2,
        });
        parts.returning = Some("*".to_string());
        let params = make_params(vec![
            SqlParam::Text("New Auckland".to_string()),
            SqlParam::I32(1),
        ]);
        let (url, headers, body) =
            build_postgrest_update("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("id=eq.1"));
        assert_eq!(headers.get("Prefer").unwrap(), "return=representation");
        assert_eq!(body["name"], "New Auckland");
    }

    // ─── DELETE Tests ───────────────────────────────────────

    #[test]
    fn test_delete_with_filter() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "id".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        parts.returning = Some("*".to_string());
        let params = make_params(vec![SqlParam::I32(1)]);
        let (url, headers) =
            build_postgrest_delete("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("id=eq.1"));
        assert_eq!(headers.get("Prefer").unwrap(), "return=representation");
    }

    // ─── UPSERT Tests ───────────────────────────────────────

    #[test]
    fn test_upsert_merge_duplicates() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_columns = vec!["id".to_string()];
        parts.returning = Some("*".to_string());
        let params = make_params(vec![
            SqlParam::I32(1),
            SqlParam::Text("Auckland".to_string()),
        ]);
        let (url, headers, _) =
            build_postgrest_upsert("http://localhost:64321", &parts, &params).unwrap();
        assert!(url.contains("on_conflict=id"));
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("resolution=merge-duplicates"));
        assert!(prefer.contains("return=representation"));
    }

    #[test]
    fn test_upsert_ignore_duplicates() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_columns = vec!["id".to_string()];
        parts.ignore_duplicates = true;
        let params = make_params(vec![
            SqlParam::I32(1),
            SqlParam::Text("Auckland".to_string()),
        ]);
        let (_, headers, _) =
            build_postgrest_upsert("http://localhost:64321", &parts, &params).unwrap();
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("resolution=ignore-duplicates"));
    }

    // ─── RPC Tests ──────────────────────────────────────────

    #[test]
    fn test_rpc_simple() {
        let args = serde_json::json!({"name": "Auckland"});
        let (url, headers, body) =
            build_postgrest_rpc("http://localhost:64321", "get_city", &args, false);
        assert_eq!(url, "http://localhost:64321/rest/v1/rpc/get_city");
        assert_eq!(headers.get("Content-Type").unwrap(), "application/json");
        assert_eq!(body["name"], "Auckland");
    }

    #[test]
    fn test_rpc_no_args() {
        let args = serde_json::json!(null);
        let (_, _, body) = build_postgrest_rpc("http://localhost:64321", "get_all", &args, false);
        assert!(body.is_object());
        assert!(body.as_object().unwrap().is_empty());
    }

    #[test]
    fn test_rpc_rollback() {
        let args = serde_json::json!({"name": "Auckland"});
        let (_, headers, _) =
            build_postgrest_rpc("http://localhost:64321", "get_city", &args, true);
        assert_eq!(
            headers.get("Prefer").unwrap(),
            "tx=rollback,handling=strict"
        );
    }

    #[test]
    fn test_rpc_no_rollback_no_prefer() {
        let args = serde_json::json!({"name": "Auckland"});
        let (_, headers, _) =
            build_postgrest_rpc("http://localhost:64321", "get_city", &args, false);
        assert!(headers.get("Prefer").is_none());
    }

    // ─── Param Value Rendering ──────────────────────────────

    #[test]
    fn test_render_param_null() {
        assert_eq!(render_param_value(&SqlParam::Null), "null");
    }

    #[test]
    fn test_render_param_bool() {
        assert_eq!(render_param_value(&SqlParam::Bool(true)), "true");
        assert_eq!(render_param_value(&SqlParam::Bool(false)), "false");
    }

    #[test]
    fn test_render_param_numbers() {
        assert_eq!(render_param_value(&SqlParam::I32(42)), "42");
        assert_eq!(render_param_value(&SqlParam::I64(1000000)), "1000000");
        assert_eq!(render_param_value(&SqlParam::F64(3.14)), "3.14");
    }

    #[test]
    fn test_render_param_text() {
        assert_eq!(
            render_param_value(&SqlParam::Text("hello".to_string())),
            "hello"
        );
    }

    #[test]
    fn test_render_param_uuid() {
        let uuid = uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(
            render_param_value(&SqlParam::Uuid(uuid)),
            "550e8400-e29b-41d4-a716-446655440000"
        );
    }

    // ─── CountOption Tests ──────────────────────────────────

    #[test]
    fn test_select_count_planned() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.count = CountOption::Planned;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(headers.get("Prefer").unwrap(), "count=planned");
    }

    #[test]
    fn test_select_count_estimated() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.count = CountOption::Estimated;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(headers.get("Prefer").unwrap(), "count=estimated");
    }

    #[test]
    fn test_select_count_and_head_compose() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.count = CountOption::Exact;
        parts.head = true;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        // Head mode forces count=exact
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("count=exact"));
    }

    #[test]
    fn test_insert_return_and_count_compose() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1)];
        parts.returning = Some("*".to_string());
        parts.count = CountOption::Exact;
        let params = make_params(vec![SqlParam::Text("Auckland".to_string())]);
        let (_, headers, _) =
            build_postgrest_insert("http://localhost:64321", &parts, &params).unwrap();
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("return=representation"));
        assert!(prefer.contains("count=exact"));
    }

    #[test]
    fn test_update_return_and_count_compose() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1)];
        parts.returning = Some("*".to_string());
        parts.count = CountOption::Planned;
        let params = make_params(vec![SqlParam::Text("Auckland".to_string())]);
        let (_, headers, _) =
            build_postgrest_update("http://localhost:64321", &parts, &params).unwrap();
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("return=representation"));
        assert!(prefer.contains("count=planned"));
    }

    #[test]
    fn test_delete_return_and_count_compose() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "cities");
        parts.returning = Some("*".to_string());
        parts.count = CountOption::Estimated;
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_delete("http://localhost:64321", &parts, &params).unwrap();
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("return=representation"));
        assert!(prefer.contains("count=estimated"));
    }

    #[test]
    fn test_upsert_with_count() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_columns = vec!["id".to_string()];
        parts.returning = Some("*".to_string());
        parts.count = CountOption::Exact;
        let params = make_params(vec![
            SqlParam::I32(1),
            SqlParam::Text("Auckland".to_string()),
        ]);
        let (_, headers, _) =
            build_postgrest_upsert("http://localhost:64321", &parts, &params).unwrap();
        let prefer = headers.get("Prefer").unwrap().to_str().unwrap();
        assert!(prefer.contains("resolution=merge-duplicates"));
        assert!(prefer.contains("return=representation"));
        assert!(prefer.contains("count=exact"));
    }

    #[test]
    fn test_schema_override_select() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.schema_override = Some("custom".to_string());
        let params = ParamStore::new();
        let (_, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(headers.get("Accept-Profile").unwrap(), "custom");
    }

    #[test]
    fn test_schema_override_insert() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.schema_override = Some("custom".to_string());
        parts.set_clauses = vec![("name".to_string(), 1)];
        let params = make_params(vec![SqlParam::Text("Auckland".to_string())]);
        let (_, headers, _) =
            build_postgrest_insert("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(headers.get("Content-Profile").unwrap(), "custom");
    }

    // ─── Header Value Validation ────────────────────────────

    #[test]
    fn test_schema_override_invalid_header_value_is_error_not_panic() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.schema_override = Some("custom\nschema".to_string());
        let params = ParamStore::new();
        let err = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap_err();
        assert!(err.contains("Accept-Profile"), "unexpected error: {}", err);

        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.schema_override = Some("custom\nschema".to_string());
        parts.set_clauses = vec![("name".to_string(), 1)];
        let params = make_params(vec![SqlParam::Text("Auckland".to_string())]);
        let err = build_postgrest_insert("http://localhost:64321", &parts, &params).unwrap_err();
        assert!(err.contains("Content-Profile"), "unexpected error: {}", err);

        let mut parts = SqlParts::new(SqlOperation::Update, "public", "cities");
        parts.schema_override = Some("custom\nschema".to_string());
        assert!(build_postgrest_update("http://localhost:64321", &parts, &params).is_err());

        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "cities");
        parts.schema_override = Some("custom\nschema".to_string());
        assert!(build_postgrest_delete("http://localhost:64321", &parts, &params).is_err());

        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.schema_override = Some("custom\nschema".to_string());
        parts.set_clauses = vec![("name".to_string(), 1)];
        assert!(build_postgrest_upsert("http://localhost:64321", &parts, &params).is_err());
    }

    // ─── URL Encoding ───────────────────────────────────────

    fn eq_filter_url(value: &str) -> String {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "name".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::Text(value.to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        url
    }

    #[test]
    fn test_encode_plain_value_is_unchanged() {
        assert_eq!(
            eq_filter_url("Auck-land_1.0~x"),
            "http://localhost:64321/rest/v1/cities?name=eq.Auck-land_1.0~x"
        );
    }

    #[test]
    fn test_encode_value_with_ampersand_cannot_inject_params() {
        assert_eq!(
            eq_filter_url("x&limit=1"),
            "http://localhost:64321/rest/v1/cities?name=eq.x%26limit%3D1"
        );
    }

    #[test]
    fn test_encode_value_with_hash() {
        assert_eq!(
            eq_filter_url("a#b"),
            "http://localhost:64321/rest/v1/cities?name=eq.a%23b"
        );
    }

    #[test]
    fn test_encode_value_with_plus() {
        assert_eq!(
            eq_filter_url("a+b"),
            "http://localhost:64321/rest/v1/cities?name=eq.a%2Bb"
        );
    }

    #[test]
    fn test_encode_value_with_percent() {
        assert_eq!(
            eq_filter_url("100%"),
            "http://localhost:64321/rest/v1/cities?name=eq.100%25"
        );
    }

    #[test]
    fn test_encode_value_with_space_question_mark_and_unicode() {
        assert_eq!(
            eq_filter_url("a b?c=ü"),
            "http://localhost:64321/rest/v1/cities?name=eq.a%20b%3Fc%3D%C3%BC"
        );
    }

    #[test]
    fn test_encode_top_level_value_keeps_list_syntax_chars_unquoted() {
        // At top level the value runs to the end of the parameter, so a comma
        // or parenthesis is data and must not be quoted (only encoded).
        assert_eq!(
            eq_filter_url("a,b(c)"),
            "http://localhost:64321/rest/v1/cities?name=eq.a%2Cb%28c%29"
        );
    }

    #[test]
    fn test_encode_in_list_quotes_element_with_comma() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::In {
            column: "name".to_string(),
            param_indices: vec![1, 2],
        });
        let params = make_params(vec![
            SqlParam::Text("a,b".to_string()),
            SqlParam::Text("c".to_string()),
        ]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?name=in.(%22a%2Cb%22,c)"
        );
    }

    #[test]
    fn test_encode_in_list_escapes_quotes_and_backslashes() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::In {
            column: "name".to_string(),
            param_indices: vec![1, 2],
        });
        let params = make_params(vec![
            SqlParam::Text("a\"b\\c".to_string()),
            SqlParam::Text("".to_string()),
        ]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        // "a\"b\\c" and "" (empty string must be quoted to survive the list)
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?name=in.(%22a%5C%22b%5C%5Cc%22,%22%22)"
        );
    }

    #[test]
    fn test_encode_in_list_with_ampersand_element() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::In {
            column: "id".to_string(),
            param_indices: vec![1, 2],
        });
        let params = make_params(vec![SqlParam::Text("1&x=2".to_string()), SqlParam::I32(3)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?id=in.(1%26x%3D2,3)"
        );
    }

    #[test]
    fn test_encode_or_tree_quotes_values_with_syntax_chars() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Or(vec![
            FilterCondition::Comparison {
                column: "name".to_string(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
            FilterCondition::Pattern {
                column: "name".to_string(),
                operator: PatternOperator::ILike,
                param_index: 2,
            },
        ]));
        let params = make_params(vec![
            SqlParam::Text("a,b".to_string()),
            SqlParam::Text("x(y)&z".to_string()),
        ]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?or=(name.eq.%22a%2Cb%22,name.ilike.%22x%28y%29%26z%22)"
        );
    }

    #[test]
    fn test_encode_or_tree_with_in_list() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Or(vec![
            FilterCondition::In {
                column: "id".to_string(),
                param_indices: vec![1, 2],
            },
            FilterCondition::Is {
                column: "deleted_at".to_string(),
                value: IsValue::Null,
            },
        ]));
        let params = make_params(vec![SqlParam::I32(1), SqlParam::Text("a,b".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?or=(id.in.(1,%22a%2Cb%22),deleted_at.is.null)"
        );
    }

    #[test]
    fn test_nested_logic_tree_syntax() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::And(vec![
            FilterCondition::Comparison {
                column: "a".to_string(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
            FilterCondition::Or(vec![
                FilterCondition::Comparison {
                    column: "b".to_string(),
                    operator: FilterOperator::Eq,
                    param_index: 2,
                },
                FilterCondition::Comparison {
                    column: "c".to_string(),
                    operator: FilterOperator::Eq,
                    param_index: 3,
                },
            ]),
        ]));
        let params = make_params(vec![SqlParam::I32(1), SqlParam::I32(2), SqlParam::I32(3)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?and=(a.eq.1,or(b.eq.2,c.eq.3))"
        );
    }

    #[test]
    fn test_not_or_tree_syntax() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts
            .filters
            .push(FilterCondition::Not(Box::new(FilterCondition::Or(vec![
                FilterCondition::Comparison {
                    column: "a".to_string(),
                    operator: FilterOperator::Eq,
                    param_index: 1,
                },
                FilterCondition::Comparison {
                    column: "b".to_string(),
                    operator: FilterOperator::Eq,
                    param_index: 2,
                },
            ]))));
        let params = make_params(vec![SqlParam::I32(1), SqlParam::I32(2)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?not.or=(a.eq.1,b.eq.2)"
        );
    }

    #[test]
    fn test_filter_is_not_null() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Is {
            column: "deleted_at".to_string(),
            value: IsValue::NotNull,
        });
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?deleted_at=not.is.null"
        );
    }

    #[test]
    fn test_filter_is_true_false() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Is {
            column: "active".to_string(),
            value: IsValue::True,
        });
        parts.filters.push(FilterCondition::Is {
            column: "banned".to_string(),
            value: IsValue::False,
        });
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?active=is.true&banned=is.false"
        );
    }

    #[test]
    fn test_encode_column_name() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "data->>key&x".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::I32(1)]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?data-%3E%3Ekey%26x=eq.1"
        );
    }

    #[test]
    fn test_encode_text_search_config_and_value() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::TextSearch {
            column: "fts".to_string(),
            query_param_index: 1,
            config: Some("eng&lish".to_string()),
            search_type: TextSearchType::Websearch,
        });
        let params = make_params(vec![SqlParam::Text("fat & rat".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?fts=wfts(eng%26lish).fat%20%26%20rat"
        );
    }

    #[test]
    fn test_encode_match_values() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Match {
            conditions: vec![("name".to_string(), 1)],
        });
        let params = make_params(vec![SqlParam::Text("a&b".to_string())]);
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/cities?name=eq.a%26b");
    }

    #[test]
    fn test_encode_select_keeps_postgrest_syntax() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.select_columns =
            Some("*, author:authors!inner(name), data->>key, count(*)&x".to_string());
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?select=*,author:authors!inner(name),data-%3E%3Ekey,count(*)%26x"
        );
    }

    #[test]
    fn test_encode_order_column() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.orders.push(OrderClause {
            column: "a&b=c".to_string(),
            direction: OrderDirection::Descending,
            nulls: Some(NullsPosition::First),
        });
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?order=a%26b%3Dc.desc.nullsfirst"
        );
    }

    #[test]
    fn test_encode_table_name_in_path() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "my table/x");
        let params = ParamStore::new();
        let (url, _) = build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/my%20table%2Fx");

        let (url, _) = build_postgrest_delete("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/my%20table%2Fx");
    }

    #[test]
    fn test_encode_on_conflict_columns() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1)];
        parts.conflict_columns = vec!["id".to_string(), "a&b".to_string()];
        let params = make_params(vec![SqlParam::I32(1)]);
        let (url, _, _) =
            build_postgrest_upsert("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://localhost:64321/rest/v1/cities?on_conflict=id,a%26b"
        );
    }

    #[test]
    fn test_encode_rpc_function_name() {
        let args = serde_json::json!(null);
        let (url, _, _) = build_postgrest_rpc("http://localhost:64321", "get city?x", &args, false);
        assert_eq!(url, "http://localhost:64321/rest/v1/rpc/get%20city%3Fx");
    }

    #[test]
    fn test_encode_update_and_delete_filters() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1)];
        parts.filters.push(FilterCondition::Comparison {
            column: "slug".to_string(),
            operator: FilterOperator::Eq,
            param_index: 2,
        });
        let params = make_params(vec![
            SqlParam::Text("x".to_string()),
            SqlParam::Text("a&b".to_string()),
        ]);
        let (url, _, _) =
            build_postgrest_update("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/cities?slug=eq.a%26b");

        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "slug".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::Text("a&b".to_string())]);
        let (url, _) = build_postgrest_delete("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(url, "http://localhost:64321/rest/v1/cities?slug=eq.a%26b");
    }

    #[test]
    fn test_quote_list_value() {
        assert_eq!(quote_list_value("plain"), "plain");
        assert_eq!(quote_list_value("a,b"), "\"a,b\"");
        assert_eq!(quote_list_value("1.5"), "\"1.5\"");
        assert_eq!(quote_list_value("a:b"), "\"a:b\"");
        assert_eq!(quote_list_value("(x)"), "\"(x)\"");
        assert_eq!(quote_list_value("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote_list_value("back\\slash"), "\"back\\\\slash\"");
        assert_eq!(quote_list_value(""), "\"\"");
    }

    // ─── Regression tests (security audit) ──────────────────

    fn decoded(url: &str) -> String {
        percent_encoding::percent_decode_str(url)
            .decode_utf8_lossy()
            .to_string()
    }

    #[test]
    fn test_text_array_elements_are_escaped() {
        // Audit Q1: `a","admin` used to become two elements.
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "posts");
        parts.filters.push(FilterCondition::ArrayRange {
            column: "tags".into(),
            operator: ArrayRangeOperator::Contains,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::TextArray(vec![
            "a\",\"admin".into(),
            "back\\slash".into(),
        ])]);
        let (url, _) = build_postgrest_select("http://x", &parts, &params).unwrap();
        assert!(
            decoded(&url).ends_with(r#"tags=cs.{"a\",\"admin","back\\slash"}"#),
            "{}",
            decoded(&url)
        );
    }

    #[test]
    fn test_invalid_filter_fails_every_builder() {
        // Audit Q2 / H1: an invalid filter must never be dropped.
        let params = make_params(vec![SqlParam::I32(1)]);
        for op in [
            SqlOperation::Select,
            SqlOperation::Update,
            SqlOperation::Delete,
            SqlOperation::Insert,
            SqlOperation::Upsert,
        ] {
            let mut parts = SqlParts::new(op, "public", "orders");
            parts.set_clauses.push(("status".into(), 1));
            parts
                .filters
                .push(FilterCondition::Invalid("bad column".into()));
            let err = match op {
                SqlOperation::Select => build_postgrest_select("http://x", &parts, &params).err(),
                SqlOperation::Update => build_postgrest_update("http://x", &parts, &params).err(),
                SqlOperation::Delete => build_postgrest_delete("http://x", &parts, &params).err(),
                SqlOperation::Insert => build_postgrest_insert("http://x", &parts, &params).err(),
                SqlOperation::Upsert => build_postgrest_upsert("http://x", &parts, &params).err(),
            };
            assert_eq!(err.as_deref(), Some("bad column"), "{op:?}");
        }
    }

    #[test]
    fn test_invalid_filter_nested_in_or_fails() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "orders");
        parts
            .filters
            .push(FilterCondition::Or(vec![FilterCondition::Invalid(
                "bad column".into(),
            )]));
        assert!(build_postgrest_delete("http://x", &parts, &ParamStore::new()).is_err());
    }

    #[test]
    fn test_range_header_limit_zero_is_omitted() {
        // Audit Q5: limit(0) used to send `Range: 0--1`.
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.limit = Some(0);
        let (url, h) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert!(url.contains("limit=0"));
        assert!(h.get("Range").is_none());
    }

    #[test]
    fn test_range_header_overflow_is_an_error() {
        // Audit Q5b: offset i64::MAX + limit used to overflow (panic in debug).
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.offset = Some(i64::MAX);
        parts.limit = Some(2);
        assert!(build_postgrest_select("http://x", &parts, &ParamStore::new()).is_err());
    }

    #[test]
    fn test_range_header_negative_values_are_errors() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.limit = Some(-1);
        assert!(build_postgrest_select("http://x", &parts, &ParamStore::new()).is_err());
        parts.limit = None;
        parts.offset = Some(-5);
        assert!(build_postgrest_select("http://x", &parts, &ParamStore::new()).is_err());
    }

    #[test]
    fn test_range_header_offset_only_is_open_ended() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.offset = Some(i64::MAX);
        let (_, h) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(h.get("Range").unwrap(), &format!("{}-", i64::MAX));
    }

    #[test]
    fn test_or_tree_column_names_are_quoted() {
        // A column name containing list syntax must not split the or=() tree.
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.filters.push(FilterCondition::Or(vec![
            FilterCondition::Comparison {
                column: "a,b.eq.1,c".into(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
            FilterCondition::Is {
                column: "plain".into(),
                value: IsValue::Null,
            },
        ]));
        let params = make_params(vec![SqlParam::I32(2)]);
        let (url, _) = build_postgrest_select("http://x", &parts, &params).unwrap();
        assert_eq!(
            decoded(&url),
            r#"http://x/rest/v1/t?or=("a,b.eq.1,c".eq.2,plain.is.null)"#
        );
    }

    #[test]
    fn test_array_range_operators_match_sql() {
        // Every PostgREST operator must be the spelling of the SQL operator
        // the direct-SQL backend emits for the same variant.
        let pairs = [
            (ArrayRangeOperator::Contains, "cs", "@>"),
            (ArrayRangeOperator::ContainedBy, "cd", "<@"),
            (ArrayRangeOperator::Overlaps, "ov", "&&"),
            (ArrayRangeOperator::RangeGt, "sr", ">>"),
            (ArrayRangeOperator::RangeGte, "nxl", "&>"),
            (ArrayRangeOperator::RangeLt, "sl", "<<"),
            (ArrayRangeOperator::RangeLte, "nxr", "&<"),
            (ArrayRangeOperator::RangeAdjacent, "adj", "-|-"),
        ];
        for (op, pgrst, sql) in pairs {
            assert_eq!(array_range_operator(op), pgrst, "{op:?}");
            assert_eq!(op.as_sql(), sql, "{op:?}");
        }
    }

    #[test]
    fn test_range_gt_renders_sr() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.filters.push(FilterCondition::ArrayRange {
            column: "period".into(),
            operator: ArrayRangeOperator::RangeGt,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::Text("[1,5)".into())]);
        let (url, _) = build_postgrest_select("http://x", &parts, &params).unwrap();
        assert_eq!(decoded(&url), "http://x/rest/v1/t?period=sr.[1,5)");
    }

    fn gt_id(parts: &mut SqlParts) -> ParamStore {
        parts.filters.push(FilterCondition::Comparison {
            column: "id".into(),
            operator: FilterOperator::Gt,
            param_index: 1,
        });
        make_params(vec![SqlParam::I32(0)])
    }

    #[test]
    fn test_delete_emits_order_and_limit() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        let params = gt_id(&mut parts);
        parts.orders.push(OrderClause {
            column: "created_at".into(),
            direction: OrderDirection::Descending,
            nulls: None,
        });
        parts.limit = Some(1);
        let (url, headers) = build_postgrest_delete("http://x", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://x/rest/v1/t?id=gt.0&order=created_at.desc&limit=1"
        );
        assert!(!headers.contains_key("Range"));
    }

    #[test]
    fn test_update_emits_order_and_limit() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "t");
        let params = gt_id(&mut parts);
        parts.orders.push(OrderClause {
            column: "id".into(),
            direction: OrderDirection::Ascending,
            nulls: None,
        });
        parts.limit = Some(5);
        let (url, _, _) = build_postgrest_update("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?id=gt.0&order=id.asc&limit=5");
    }

    #[test]
    fn test_update_delete_reject_offset() {
        for op in [SqlOperation::Update, SqlOperation::Delete] {
            let mut parts = SqlParts::new(op, "public", "t");
            let params = gt_id(&mut parts);
            parts.limit = Some(1);
            parts.offset = Some(3);
            let err = if op == SqlOperation::Update {
                build_postgrest_update("http://x", &parts, &params).map(|_| ())
            } else {
                build_postgrest_delete("http://x", &parts, &params).map(|_| ())
            }
            .unwrap_err();
            assert!(err.contains("offset"), "{err}");
        }
    }

    #[test]
    fn test_insert_upsert_reject_row_modifiers() {
        let params = make_params(vec![SqlParam::I32(1)]);
        let modifiers: [fn(&mut SqlParts); 3] = [
            |p| p.limit = Some(1),
            |p| p.offset = Some(1),
            |p| {
                p.orders.push(OrderClause {
                    column: "id".into(),
                    direction: OrderDirection::Ascending,
                    nulls: None,
                })
            },
        ];
        for modify in modifiers {
            let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
            parts.set_clauses = vec![("id".into(), 1)];
            modify(&mut parts);
            assert!(build_postgrest_insert("http://x", &parts, &params).is_err());

            parts.operation = SqlOperation::Upsert;
            assert!(build_postgrest_upsert("http://x", &parts, &params).is_err());
        }
    }

    #[test]
    fn test_mutation_single_sends_object_accept() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "t");
        parts.set_clauses = vec![("name".into(), 2)];
        let mut params = gt_id(&mut parts);
        params.push(SqlParam::Text("x".into()));
        parts.single = true;
        let (url, headers, _) = build_postgrest_update("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?id=gt.0");
        assert_eq!(
            headers.get("Accept").unwrap(),
            "application/vnd.pgrst.object+json"
        );

        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        let params = gt_id(&mut parts);
        parts.maybe_single = true;
        let (url, headers) = build_postgrest_delete("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?id=gt.0");
        assert_eq!(
            headers.get("Accept").unwrap(),
            "application/vnd.pgrst.object+json"
        );
    }
}
