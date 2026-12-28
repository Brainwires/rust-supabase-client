use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value as JsonValue;

use crate::rpc::RpcMethod;
use crate::sql::{
    is_plain_identifier, ArrayRangeOperator, CountOption, ExplainOptions, FilterCondition,
    FilterOperator, IsValue, OrderClause, OrderDirection, ParamStore, PatternOperator,
    SqlOperation, SqlParam, SqlParts, TextSearchType,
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

/// Percent-encode a table or function name as one URL path segment.
///
/// [`encode_value`] leaves `.` unencoded, and the URL parser resolves `.`
/// and `..` segments, so `.from("..")` would request `/rest/` instead of a
/// table under `/rest/v1/`. Empty, `.` and `..` names are rejected. Tabs and
/// newlines are percent-encoded (the parser never sees them raw), but they
/// are ignored for the check anyway so `".\t."` is refused too.
fn rest_path_segment(kind: &str, name: &str) -> Result<String, String> {
    let bare = name.replace(['\t', '\n', '\r'], "");
    if bare.is_empty() || bare == "." || bare == ".." {
        return Err(format!(
            "Invalid {kind} name {name:?}: must not be empty, \".\" or \"..\""
        ));
    }
    Ok(encode_value(name))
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

/// Render one `order` item: `column.asc[.nullsfirst]`.
fn render_order(o: &OrderClause) -> String {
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
}

/// Push the `order` and `limit` query parameters. Shared by SELECT and the
/// UPDATE/DELETE builders (PostgREST applies both to limited mutations).
fn push_order_limit_params(parts: &SqlParts, query_params: &mut Vec<String>) {
    if !parts.orders.is_empty() {
        let order_parts: Vec<String> = parts.orders.iter().map(render_order).collect();
        query_params.push(format!("order={}", order_parts.join(",")));
    }

    if let Some(limit) = parts.limit {
        query_params.push(format!("limit={}", limit));
    }
}

/// Push the modifiers on referenced (embedded) tables:
/// `<table>.order=...`, `<table>.limit=...`, `<table>.offset=...`.
fn push_referenced_params(parts: &SqlParts, query_params: &mut Vec<String>) {
    let mut tables: Vec<&str> = Vec::new();
    for (table, _) in &parts.referenced_orders {
        if !tables.contains(&table.as_str()) {
            tables.push(table);
        }
    }
    for table in tables {
        let items: Vec<String> = parts
            .referenced_orders
            .iter()
            .filter(|(t, _)| t == table)
            .map(|(_, o)| render_order(o))
            .collect();
        query_params.push(format!("{}.order={}", encode_value(table), items.join(",")));
    }
    for (table, limit) in &parts.referenced_limits {
        query_params.push(format!("{}.limit={}", encode_value(table), limit));
    }
    for (table, offset) in &parts.referenced_offsets {
        query_params.push(format!("{}.offset={}", encode_value(table), offset));
    }
}

/// Clean a `select` column list for PostgREST, like postgrest-js: remove
/// whitespace outside double-quoted and single-quoted segments. A double-quoted
/// segment that is a plain identifier (`"name"`, as the builders used to
/// produce) is unquoted; any other quoted identifier (`"first name"`, `"a,b"`)
/// is kept quoted. Single-quoted segments (e.g. `data->>'first name'`) keep
/// their whitespace intact.
pub(crate) fn clean_select(columns: &str) -> String {
    let mut out = String::with_capacity(columns.len());
    let mut chars = columns.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            // Collect the quoted segment; `""` inside is an escaped quote.
            let mut inner = String::new();
            let mut closed = false;
            while let Some(q) = chars.next() {
                if q == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        inner.push_str("\"\"");
                        continue;
                    }
                    closed = true;
                    break;
                }
                inner.push(q);
            }
            if closed && is_plain_identifier(&inner) {
                out.push_str(&inner);
            } else {
                out.push('"');
                out.push_str(&inner);
                if closed {
                    out.push('"');
                }
            }
        } else if c == '\'' {
            out.push('\'');
            while let Some(q) = chars.next() {
                out.push(q);
                if q == '\'' {
                    if chars.peek() == Some(&'\'') {
                        out.push(chars.next().unwrap_or('\''));
                        continue;
                    }
                    break;
                }
            }
        } else if !c.is_whitespace() {
            out.push(c);
        }
    }
    out
}

/// Push `select=<columns>` for a mutation's `select_columns(...)` so the
/// returned representation is projected (and may embed resources).
/// Nothing is sent for `*` (the PostgREST default).
fn push_returning_select(parts: &SqlParts, query_params: &mut Vec<String>) {
    if let Some(ref returning) = parts.returning {
        let cleaned = clean_select(returning);
        if !cleaned.is_empty() && cleaned != "*" {
            query_params.push(format!("select={}", encode_select(&cleaned)));
        }
    }
}

/// Prefer header for INSERT/UPDATE/DELETE (and the return/count part of UPSERT).
fn mutation_prefer(parts: &SqlParts, prefer_parts: &mut Vec<String>) {
    if parts.returning.is_some() {
        prefer_parts.push("return=representation".to_string());
    } else {
        prefer_parts.push("return=minimal".to_string());
    }
    if let Some(count_val) = count_option_prefer(parts.count) {
        prefer_parts.push(count_val.to_string());
    }
    if parts.rollback {
        prefer_parts.push("tx=rollback".to_string());
    }
    if let Some(max) = parts.max_affected {
        prefer_parts.push(format!("max-affected={}", max));
    }
    if parts.rollback || parts.max_affected.is_some() {
        // handling=strict makes PostgREST enforce tx=rollback / max-affected
        // (and reject or roll back) instead of silently ignoring them.
        prefer_parts.push("handling=strict".to_string());
    }
}

/// `columns=` for a bulk insert/upsert (the union of the keys of every row),
/// and `missing=default` when `default_to_null(false)` was requested.
fn push_insert_columns(
    parts: &SqlParts,
    query_params: &mut Vec<String>,
    prefer_parts: &mut Vec<String>,
) {
    if !parts.default_to_null {
        prefer_parts.push("missing=default".to_string());
    }
    if !parts.many_rows.is_empty() {
        // PostgREST decodes the query string before splitting `columns=` on
        // `,`, so a key containing list syntax is double-quoted first (as
        // postgrest-js does) or it would turn into several columns.
        let columns: Vec<String> = parts
            .insert_columns()
            .into_iter()
            .map(|c| encode_value(&quote_list_value(c)))
            .collect();
        if !columns.is_empty() {
            query_params.push(format!("columns={}", columns.join(",")));
        }
    }
}

/// Append `?a&b...` to `url` when there are query parameters.
fn append_query(url: &mut String, query_params: &[String]) {
    if !query_params.is_empty() {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&query_params.join("&"));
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

/// `single()` / `maybe_single()` and `strip_nulls()` `Accept` header for
/// mutations. PostgREST rolls a single-object mutation back unless exactly
/// one row is affected. No `limit` is sent, so the set of mutated rows is
/// unchanged.
fn apply_mutation_accept(parts: &SqlParts, headers: &mut HeaderMap) {
    match (parts.single || parts.maybe_single, parts.strip_nulls) {
        (true, true) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.object+json;nulls=stripped"),
            );
        }
        (true, false) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.object+json"),
            );
        }
        (false, true) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.array+json;nulls=stripped"),
            );
        }
        (false, false) => {}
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
        rest_path_segment("table", table)?
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();

    // Select columns
    if let Some(ref cols) = parts.select_columns {
        let cleaned = clean_select(cols);
        if !cleaned.is_empty() {
            query_params.push(format!("select={}", encode_select(&cleaned)));
        }
    }

    // Filters
    render_filters_to_params(&parts.filters, params, &mut query_params)?;

    // Order + limit
    push_order_limit_params(parts, &mut query_params);

    // Offset
    if let Some(offset) = parts.offset {
        query_params.push(format!("offset={}", offset));
    }

    // Modifiers on referenced (embedded) tables
    push_referenced_params(parts, &mut query_params);

    // Range header
    if let Some(range) = range_header(parts.offset, parts.limit)? {
        headers.insert("Range", header_value("Range", &range)?);
        headers.insert("Range-Unit", HeaderValue::from_static("items"));
    }

    // Single row and/or strip_nulls Accept header
    match (parts.single, parts.strip_nulls) {
        (true, true) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.object+json;nulls=stripped"),
            );
        }
        (true, false) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.object+json"),
            );
        }
        (false, true) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.array+json;nulls=stripped"),
            );
        }
        (false, false) => {}
    }

    // Prefer header (compose count + head)
    {
        let mut prefer_parts = Vec::new();
        if let Some(count_val) = count_option_prefer(parts.count) {
            prefer_parts.push(count_val.to_string());
        } else if parts.head {
            // Head mode without an explicit count option counts exactly
            prefer_parts.push("count=exact".to_string());
        }
        if !prefer_parts.is_empty() {
            headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);
        }
    }

    // Explain: the plan is requested for the media type the query would
    // otherwise return.
    if let Some(ref opts) = parts.explain {
        let for_media = if parts.single {
            "application/vnd.pgrst.object+json"
        } else {
            "application/json"
        };
        headers.insert("Accept", build_explain_accept(opts, for_media)?);
    }

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Accept-Profile", header_value("Accept-Profile", schema)?);
    }

    // Build URL
    append_query(&mut url, &query_params);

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
    let mut url = format!(
        "{}/rest/v1/{}",
        base_url.trim_end_matches('/'),
        rest_path_segment("table", table)?
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    apply_mutation_accept(parts, &mut headers);

    // Prefer header (compose return + count + missing)
    let mut prefer_parts = Vec::new();
    mutation_prefer(parts, &mut prefer_parts);
    push_insert_columns(parts, &mut query_params, &mut prefer_parts);
    headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    push_returning_select(parts, &mut query_params);
    push_referenced_params(parts, &mut query_params);
    append_query(&mut url, &query_params);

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
        rest_path_segment("table", table)?
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    apply_mutation_accept(parts, &mut headers);

    // Prefer header (compose return + count)
    let mut prefer_parts = Vec::new();
    mutation_prefer(parts, &mut prefer_parts);
    headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Returned columns
    push_returning_select(parts, &mut query_params);

    // Filters
    render_filters_to_params(&parts.filters, params, &mut query_params)?;

    // Order + limit (limited update)
    push_order_limit_params(parts, &mut query_params);
    push_referenced_params(parts, &mut query_params);

    append_query(&mut url, &query_params);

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
        rest_path_segment("table", table)?
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();
    apply_mutation_accept(parts, &mut headers);

    // Prefer header (compose return + count)
    let mut prefer_parts = Vec::new();
    mutation_prefer(parts, &mut prefer_parts);
    headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Returned columns
    push_returning_select(parts, &mut query_params);

    // Filters
    render_filters_to_params(&parts.filters, params, &mut query_params)?;

    // Order + limit (limited delete)
    push_order_limit_params(parts, &mut query_params);
    push_referenced_params(parts, &mut query_params);

    append_query(&mut url, &query_params);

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
        rest_path_segment("table", table)?
    );
    let mut headers = HeaderMap::new();

    headers.insert("Content-Type", HeaderValue::from_static("application/json"));
    apply_mutation_accept(parts, &mut headers);

    // Upsert resolution preference (compose resolution + return + count + missing)
    let mut prefer_parts: Vec<String> = Vec::new();
    let mut query_params = Vec::new();

    if parts.ignore_duplicates {
        prefer_parts.push("resolution=ignore-duplicates".to_string());
    } else {
        prefer_parts.push("resolution=merge-duplicates".to_string());
    }
    mutation_prefer(parts, &mut prefer_parts);
    push_insert_columns(parts, &mut query_params, &mut prefer_parts);

    headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);

    // Reject direct-SQL-only on_conflict_constraint on PostgREST so it is not
    // silently ignored and upserted against the table's primary key instead.
    if parts.conflict_constraint.is_some() {
        return Err(
            "on_conflict_constraint() is only supported with the direct-sql backend; \
             use on_conflict(&[...]) with PostgREST"
                .to_string(),
        );
    }

    // Conflict columns as on_conflict query param (validate and quote list
    // separators so `,` cannot inject additional conflict targets).
    if !parts.conflict_columns.is_empty() {
        let mut encoded = Vec::with_capacity(parts.conflict_columns.len());
        for c in &parts.conflict_columns {
            crate::sql::validate_column_name(c).map_err(|e| e.to_string())?;
            encoded.push(encode_value(&quote_list_value(c)));
        }
        query_params.push(format!("on_conflict={}", encoded.join(",")));
    }
    push_returning_select(parts, &mut query_params);
    push_referenced_params(parts, &mut query_params);
    append_query(&mut url, &query_params);

    // Schema override
    if let Some(ref schema) = parts.schema_override {
        headers.insert("Content-Profile", header_value("Content-Profile", schema)?);
    }

    // Build body (same as insert)
    let body = build_insert_body(parts, params)?;

    Ok((url, headers, body))
}

/// Build PostgREST URL, headers and (for POST) body for an RPC call with
/// filters and modifiers (for set-returning functions).
///
/// With [`RpcMethod::Get`] / [`RpcMethod::Head`] the arguments are sent as
/// query parameters (the function must be `STABLE` or `IMMUTABLE`); `null`
/// arguments are left out so the function's default applies. Arrays are
/// sent as Postgres array literals, objects as JSON. With
/// [`RpcMethod::Post`] they are the JSON body.
#[allow(clippy::too_many_arguments)]
pub fn build_postgrest_rpc_request(
    base_url: &str,
    function: &str,
    args: &JsonValue,
    rollback: bool,
    method: RpcMethod,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<(String, HeaderMap, Option<JsonValue>), String> {
    check_valid(parts)?;
    let mut url = format!(
        "{}/rest/v1/rpc/{}",
        base_url.trim_end_matches('/'),
        rest_path_segment("function", function)?
    );
    let mut headers = HeaderMap::new();
    let mut query_params = Vec::new();

    if method != RpcMethod::Post {
        if let JsonValue::Object(map) = args {
            for (name, value) in map {
                if value.is_null() {
                    continue;
                }
                query_params.push(format!(
                    "{}={}",
                    encode_value(name),
                    encode_value(&rpc_arg_value(value))
                ));
            }
        }
    }

    if let Some(ref cols) = parts.select_columns {
        let cleaned = clean_select(cols);
        if !cleaned.is_empty() && cleaned != "*" {
            query_params.push(format!("select={}", encode_select(&cleaned)));
        }
    }
    render_filters_to_params(&parts.filters, params, &mut query_params)?;
    push_order_limit_params(parts, &mut query_params);
    if let Some(offset) = parts.offset {
        if offset < 0 {
            return Err(format!("Invalid range: offset {offset} is negative"));
        }
        query_params.push(format!("offset={}", offset));
    }
    push_referenced_params(parts, &mut query_params);
    append_query(&mut url, &query_params);

    let mut prefer_parts: Vec<String> = Vec::new();
    if rollback {
        prefer_parts.push("tx=rollback".to_string());
    }
    if let Some(max) = parts.max_affected {
        prefer_parts.push(format!("max-affected={}", max));
    }
    if rollback || parts.max_affected.is_some() {
        // handling=strict makes PostgREST enforce tx=rollback / max-affected
        // instead of silently ignoring them.
        prefer_parts.push("handling=strict".to_string());
    }
    if let Some(count_val) = count_option_prefer(parts.count) {
        prefer_parts.push(count_val.to_string());
    } else if method == RpcMethod::Head || parts.head {
        prefer_parts.push("count=exact".to_string());
    }
    if !prefer_parts.is_empty() {
        headers.insert("Prefer", header_value("Prefer", &prefer_parts.join(","))?);
    }

    match (parts.single, parts.strip_nulls) {
        (true, true) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.object+json;nulls=stripped"),
            );
        }
        (true, false) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.object+json"),
            );
        }
        (false, true) => {
            headers.insert(
                "Accept",
                HeaderValue::from_static("application/vnd.pgrst.array+json;nulls=stripped"),
            );
        }
        (false, false) => {}
    }

    let body = if method == RpcMethod::Post {
        headers.insert("Content-Type", HeaderValue::from_static("application/json"));
        Some(if args.is_null() {
            JsonValue::Object(serde_json::Map::new())
        } else {
            args.clone()
        })
    } else {
        None
    };

    Ok((url, headers, body))
}

/// Render an RPC argument as a query-string value (GET/HEAD calls).
fn rpc_arg_value(value: &JsonValue) -> String {
    match value {
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(items) => format!(
            "{{{}}}",
            items
                .iter()
                .map(|item| match item {
                    JsonValue::String(s) => backslash_quote(s),
                    JsonValue::Null => "NULL".to_string(),
                    JsonValue::Object(_) => backslash_quote(&item.to_string()),
                    other => rpc_arg_value(other),
                })
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => other.to_string(),
    }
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
        SqlParam::F32(n) => render_float(*n as f64),
        SqlParam::F64(n) => render_float(*n),
        SqlParam::Text(s) => s.clone(),
        SqlParam::Uuid(u) => u.to_string(),
        SqlParam::Timestamp(t) => crate::sql::format_timestamp(*t),
        SqlParam::TimestampTz(t) => crate::sql::format_timestamptz(*t),
        SqlParam::Date(d) => crate::sql::format_date(*d),
        SqlParam::Time(t) => crate::sql::format_time(*t),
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
        SqlParam::ServerNow => "now".to_string(),
    }
}

/// Render a float the way Postgres spells it: `Infinity`, `-Infinity` and
/// `NaN` for the non-finite values (Rust would print `inf` / `NaN`).
fn render_float(n: f64) -> String {
    if n.is_nan() {
        "NaN".to_string()
    } else if n == f64::INFINITY {
        "Infinity".to_string()
    } else if n == f64::NEG_INFINITY {
        "-Infinity".to_string()
    } else {
        n.to_string()
    }
}

/// JSON number for a float, or an error for a non-finite value (JSON has no
/// representation for it; sending `null` instead would silently write NULL).
fn float_to_json(n: f64) -> Result<JsonValue, String> {
    serde_json::Number::from_f64(n)
        .map(JsonValue::Number)
        .ok_or_else(|| {
            format!(
                "Cannot send the non-finite float {} in a JSON request body",
                render_float(n)
            )
        })
}

/// Render a SqlParam value as a JSON value (for request bodies).
fn param_to_json(param: &SqlParam) -> Result<JsonValue, String> {
    Ok(match param {
        SqlParam::Null => JsonValue::Null,
        SqlParam::Bool(b) => JsonValue::Bool(*b),
        SqlParam::I16(n) => JsonValue::Number((*n as i64).into()),
        SqlParam::I32(n) => JsonValue::Number((*n as i64).into()),
        SqlParam::I64(n) => JsonValue::Number((*n).into()),
        SqlParam::F32(n) => float_to_json(*n as f64)?,
        SqlParam::F64(n) => float_to_json(*n)?,
        SqlParam::Text(s) => JsonValue::String(s.clone()),
        SqlParam::Uuid(u) => JsonValue::String(u.to_string()),
        SqlParam::Timestamp(t) => JsonValue::String(crate::sql::format_timestamp(*t)),
        SqlParam::TimestampTz(t) => JsonValue::String(crate::sql::format_timestamptz(*t)),
        SqlParam::Date(d) => JsonValue::String(crate::sql::format_date(*d)),
        SqlParam::Time(t) => JsonValue::String(crate::sql::format_time(*t)),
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
        SqlParam::ServerNow => JsonValue::String("now".to_string()),
    })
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

/// Maximum nesting depth of PostgREST logic trees (`or`/`and`/`not`).
const MAX_FILTER_DEPTH: usize = 64;

/// Render the children of an `or` / `and` tree as `(child,child,...)`.
fn render_logic_tree(
    conditions: &[FilterCondition],
    params: &ParamStore,
    depth: usize,
) -> Result<String, String> {
    if depth >= MAX_FILTER_DEPTH {
        return Err(format!(
            "filter nesting depth exceeds maximum of {MAX_FILTER_DEPTH}"
        ));
    }
    let mut items = Vec::new();
    for cond in conditions {
        let mut sub = Vec::new();
        render_filter_depth(cond, params, FilterContext::List, &mut sub, depth + 1)?;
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
    render_filter_depth(condition, params, ctx, output, 0)
}

fn param_at(params: &ParamStore, param_index: usize) -> Result<&SqlParam, String> {
    param_index
        .checked_sub(1)
        .and_then(|i| params.get(i))
        .ok_or_else(|| format!("Missing param at index {}", param_index))
}

fn render_filter_depth(
    condition: &FilterCondition,
    params: &ParamStore,
    ctx: FilterContext,
    output: &mut Vec<(String, String)>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_FILTER_DEPTH {
        return Err(format!(
            "filter nesting depth exceeds maximum of {MAX_FILTER_DEPTH}"
        ));
    }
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
                FilterOperator::IsDistinct => "isdistinct",
            };
            let param = param_at(params, *param_index)?;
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
                    let param = param_at(params, *idx)?;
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
                PatternOperator::Regex => "match",
                PatternOperator::RegexIcase => "imatch",
            };
            let param = param_at(params, *param_index)?;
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
                TextSearchType::Tsquery => "fts",
                TextSearchType::Plain => "plfts",
                TextSearchType::Phrase => "phfts",
                TextSearchType::Websearch => "wfts",
            };
            let param = param_at(params, *query_param_index)?;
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
            let param = param_at(params, *param_index)?;
            let val = render_value(param, ctx);
            output.push((render_column(column, ctx), format!("{}.{}", op, val)));
        }
        FilterCondition::Not(inner) => {
            // Render inner, then prefix with not.
            let mut inner_pairs = Vec::new();
            render_filter_depth(inner, params, ctx, &mut inner_pairs, depth + 1)?;
            for (key, rhs) in inner_pairs {
                if let Some(tree) = key.strip_prefix("not.").filter(|k| is_logic_key(k)) {
                    // not(not.or(...)) is or(...)
                    output.push((tree.to_string(), rhs));
                } else if is_logic_key(&key) {
                    // A whole tree is negated as not.or=(...) / not.and=(...)
                    output.push((format!("not.{}", key), rhs));
                } else if let Some(plain) = rhs.strip_prefix("not.") {
                    // Double negation: NOT (col IS NOT NULL) is `is.null`,
                    // not the invalid `not.not.is.null`.
                    output.push((key, plain.to_string()));
                } else {
                    output.push((key, format!("not.{}", rhs)));
                }
            }
        }
        FilterCondition::Or(conditions) => {
            // PostgREST or syntax: or=(filter1,filter2)
            output.push((
                "or".to_string(),
                render_logic_tree(conditions, params, depth)?,
            ));
        }
        FilterCondition::And(conditions) => {
            output.push((
                "and".to_string(),
                render_logic_tree(conditions, params, depth)?,
            ));
        }
        FilterCondition::PatternList {
            column,
            operator,
            quantifier,
            param_index,
        } => {
            let op = match operator {
                PatternOperator::Like => "like",
                PatternOperator::ILike => "ilike",
                PatternOperator::Regex => "match",
                PatternOperator::RegexIcase => "imatch",
            };
            let param = param_at(params, *param_index)?;
            // Use `render_value(param, ctx)` so `FilterContext::List` quotes
            // the Postgres array literal (`"{\"a\",\"b\"}"`) inside `or`/`and`
            // trees, preventing `,` / `)` from breaking out of the operand.
            let val = render_value(param, ctx);
            output.push((
                render_column(column, ctx),
                format!("{}({}).{}", op, quantifier.as_postgrest(), val),
            ));
        }
        FilterCondition::Postgrest {
            column,
            operator,
            value,
            ..
        } => {
            // The operator was validated against the allowlist when the
            // filter was added; the value is raw PostgREST syntax.
            output.push((
                render_column(column, ctx),
                format!("{}.{}", encode_value(operator), encode_value(value)),
            ));
        }
        FilterCondition::OrRaw {
            filters,
            referenced_table,
        } => {
            let key = match referenced_table {
                Some(table) if ctx == FilterContext::TopLevel => {
                    format!("{}.or", encode_value(table))
                }
                Some(_) => {
                    return Err(
                        "or_raw_referenced cannot be nested inside another filter".to_string()
                    )
                }
                None => "or".to_string(),
            };
            output.push((key, format!("({})", encode_value(filters))));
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
        build_set_body(&parts.set_clauses, params)
    } else {
        // Multiple rows. With default_to_null (the default) a column missing
        // from a row is sent as null; otherwise it is left out and, with
        // `Prefer: missing=default` and `columns=`, PostgREST uses the
        // column default.
        let columns = parts.insert_columns();
        let rows: Result<Vec<JsonValue>, String> = parts
            .many_rows
            .iter()
            .map(|row| {
                let mut obj = build_set_map(row, params)?;
                if parts.default_to_null {
                    for col in &columns {
                        obj.entry(col.to_string()).or_insert(JsonValue::Null);
                    }
                }
                Ok(JsonValue::Object(obj))
            })
            .collect();
        Ok(JsonValue::Array(rows?))
    }
}

/// Build a JSON object from `(column, param_index)` pairs.
fn build_set_map(
    pairs: &[(String, usize)],
    params: &ParamStore,
) -> Result<serde_json::Map<String, JsonValue>, String> {
    let mut obj = serde_json::Map::new();
    for (col, idx) in pairs {
        let param = params
            .get(*idx - 1)
            .ok_or_else(|| format!("Missing param at index {}", idx))?;
        obj.insert(col.clone(), param_to_json(param)?);
    }
    Ok(obj)
}

/// Build the SET body for UPDATE operations.
fn build_set_body(
    set_clauses: &[(String, usize)],
    params: &ParamStore,
) -> Result<JsonValue, String> {
    Ok(JsonValue::Object(build_set_map(set_clauses, params)?))
}

/// The `Accept` header asking PostgREST for the execution plan:
/// `application/vnd.pgrst.plan+<format>; for="<media type>"; options=<a|b>`.
/// `for_media` is the media type the query would return without explain.
pub(crate) fn build_explain_accept(
    opts: &ExplainOptions,
    for_media: &str,
) -> Result<HeaderValue, String> {
    let mut value = format!(
        "application/vnd.pgrst.plan+{}; for=\"{}\"",
        opts.format.as_postgrest(),
        for_media
    );
    let options = opts.postgrest_options();
    if !options.is_empty() {
        value.push_str("; options=");
        value.push_str(&options);
    }
    header_value("Accept", &value)
}

#[cfg(test)]
#[allow(clippy::approx_constant)]
mod tests {
    use super::*;
    use crate::sql::*;

    /// The decoded `(name, value)` pairs of a URL's query string, in order.
    fn query_pairs(url: &str) -> Vec<(String, String)> {
        reqwest::Url::parse(url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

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
        assert_eq!(
            query_pairs(&url),
            pairs(&[("country_id", "eq.1"), ("population", "gt.100000")])
        );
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
        assert_eq!(
            query_pairs(&url),
            pairs(&[("order", "name.desc.nullslast")])
        );
    }

    #[test]
    fn test_select_with_limit() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.limit = Some(10);
        let params = ParamStore::new();
        let (url, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(query_pairs(&url), pairs(&[("limit", "10")]));
        assert_eq!(headers.get("Range").unwrap(), "0-9");
    }

    #[test]
    fn test_select_with_limit_offset() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.limit = Some(10);
        parts.offset = Some(5);
        let params = ParamStore::new();
        let (url, headers) =
            build_postgrest_select("http://localhost:64321", &parts, &params).unwrap();
        assert_eq!(
            query_pairs(&url),
            pairs(&[("limit", "10"), ("offset", "5")])
        );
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
        let parts = SqlParts::new(SqlOperation::Select, "public", "get city?x");
        let (url, _, _) = build_postgrest_rpc_request(
            "http://localhost:64321",
            "get city?x",
            &args,
            false,
            RpcMethod::Post,
            &parts,
            &ParamStore::new(),
        )
        .unwrap();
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

    // ─── Audit wave 2 ───────────────────────────────────────

    #[test]
    fn test_clean_select_keeps_quoted_identifiers() {
        assert_eq!(clean_select("\"name\", \"country_id\""), "name,country_id");
        assert_eq!(
            clean_select("id, author:users ( name, email )"),
            "id,author:users(name,email)"
        );
        assert_eq!(clean_select("\"first name\", id"), "\"first name\",id");
        assert_eq!(clean_select("\"a,b\""), "\"a,b\"");
        assert_eq!(clean_select("\"Mixed\"\"q\""), "\"Mixed\"\"q\"");
    }

    #[test]
    fn test_select_embed_with_multiple_columns() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "posts");
        parts.select_columns = Some("id, author(name, email)".into());
        let (url, _) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(url, "http://x/rest/v1/posts?select=id,author(name,email)");
    }

    #[test]
    fn test_explain_accept_header() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.explain = Some(ExplainOptions::default());
        let (_, headers) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(
            headers.get("Accept").unwrap(),
            "application/vnd.pgrst.plan+json; for=\"application/json\""
        );

        parts.explain = Some(ExplainOptions {
            analyze: true,
            verbose: true,
            buffers: true,
            format: ExplainFormat::Text,
            ..Default::default()
        });
        parts.single = true;
        let (_, headers) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(
            headers.get("Accept").unwrap(),
            "application/vnd.pgrst.plan+text; for=\"application/vnd.pgrst.object+json\"; \
             options=analyze|verbose|buffers"
        );
    }

    #[test]
    fn test_head_honours_count_option() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.head = true;
        parts.count = CountOption::Estimated;
        let (_, headers) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(headers.get("Prefer").unwrap(), "count=estimated");
    }

    #[test]
    fn test_not_is_not_null_is_not_double_negated() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts
            .filters
            .push(FilterCondition::Not(Box::new(FilterCondition::Is {
                column: "deleted_at".into(),
                value: IsValue::NotNull,
            })));
        let (url, _) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?deleted_at=is.null");
    }

    #[test]
    fn test_mutations_send_select_for_returning_columns() {
        let params = make_params(vec![SqlParam::I32(1)]);
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
        parts.set_clauses = vec![("a".into(), 1)];
        parts.returning = Some("id, author(name)".into());
        let (url, _, _) = build_postgrest_insert("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?select=id,author(name)");

        parts.operation = SqlOperation::Upsert;
        parts.conflict_columns = vec!["id".into()];
        let (url, _, _) = build_postgrest_upsert("http://x", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://x/rest/v1/t?on_conflict=id&select=id,author(name)"
        );

        let mut parts = SqlParts::new(SqlOperation::Update, "public", "t");
        parts.set_clauses = vec![("a".into(), 1)];
        parts.returning = Some("id".into());
        let (url, _, _) = build_postgrest_update("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?select=id");

        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        parts.returning = Some("*".into());
        let (url, _) = build_postgrest_delete("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t");
    }

    #[test]
    fn test_insert_many_columns_and_missing_default() {
        let params = make_params(vec![SqlParam::I32(1), SqlParam::I32(2), SqlParam::I32(3)]);
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
        parts.many_rows = vec![
            vec![("a".into(), 1), ("b".into(), 2)],
            vec![("c".into(), 3)],
        ];
        let (url, headers, body) = build_postgrest_insert("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?columns=a,b,c");
        assert_eq!(headers.get("Prefer").unwrap(), "return=minimal");
        assert_eq!(
            body,
            serde_json::json!([{"a": 1, "b": 2, "c": null}, {"a": null, "b": null, "c": 3}])
        );

        parts.default_to_null = false;
        let (_, headers, body) = build_postgrest_insert("http://x", &parts, &params).unwrap();
        assert_eq!(
            headers.get("Prefer").unwrap(),
            "return=minimal,missing=default"
        );
        assert_eq!(body, serde_json::json!([{"a": 1, "b": 2}, {"c": 3}]));

        parts.operation = SqlOperation::Upsert;
        let (url, headers, _) = build_postgrest_upsert("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?columns=a,b,c");
        assert_eq!(
            headers.get("Prefer").unwrap(),
            "resolution=merge-duplicates,return=minimal,missing=default"
        );
    }

    #[test]
    fn test_insert_many_columns_quotes_keys_with_list_syntax() {
        let params = make_params(vec![SqlParam::I32(1), SqlParam::I32(2)]);
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
        parts.many_rows = vec![vec![("a,b".into(), 1), ("plain".into(), 2)]];
        let (url, _, _) = build_postgrest_insert("http://x", &parts, &params).unwrap();
        // `"a,b"` stays one column after PostgREST decodes the query string.
        assert_eq!(url, "http://x/rest/v1/t?columns=%22a%2Cb%22,plain");
        parts.operation = SqlOperation::Upsert;
        let (url, _, _) = build_postgrest_upsert("http://x", &parts, &params).unwrap();
        assert_eq!(url, "http://x/rest/v1/t?columns=%22a%2Cb%22,plain");
    }

    #[test]
    fn test_referenced_table_modifiers() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "countries");
        parts.referenced_orders.push((
            "cities".into(),
            OrderClause {
                column: "name".into(),
                direction: OrderDirection::Descending,
                nulls: None,
            },
        ));
        parts.referenced_orders.push((
            "cities".into(),
            OrderClause {
                column: "id".into(),
                direction: OrderDirection::Ascending,
                nulls: Some(NullsPosition::Last),
            },
        ));
        parts.referenced_limits.push(("cities".into(), 2));
        parts.referenced_offsets.push(("cities".into(), 4));
        parts.filters.push(FilterCondition::OrRaw {
            filters: "name.eq.Paris,name.eq.Rome".into(),
            referenced_table: Some("cities".into()),
        });
        let (url, _) = build_postgrest_select("http://x", &parts, &ParamStore::new()).unwrap();
        assert_eq!(
            url,
            "http://x/rest/v1/countries?cities.or=(name.eq.Paris%2Cname.eq.Rome)\
             &cities.order=name.desc,id.asc.nullslast&cities.limit=2&cities.offset=4"
        );
    }

    #[test]
    fn test_postgrest_filter_and_pattern_list_rendering() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.filters.push(FilterCondition::Postgrest {
            column: "id".into(),
            operator: "in".into(),
            value: "(1,2)".into(),
            sql: Box::new(FilterCondition::Invalid("unused".into())),
        });
        parts
            .filters
            .push(FilterCondition::Not(Box::new(FilterCondition::Postgrest {
                column: "tags".into(),
                operator: "cs".into(),
                value: "{a,b}".into(),
                sql: Box::new(FilterCondition::Invalid("unused".into())),
            })));
        parts.filters.push(FilterCondition::PatternList {
            column: "name".into(),
            operator: PatternOperator::Like,
            quantifier: crate::sql::PatternQuantifier::All,
            param_index: 1,
        });
        parts.filters.push(FilterCondition::Comparison {
            column: "x".into(),
            operator: FilterOperator::IsDistinct,
            param_index: 2,
        });
        parts.filters.push(FilterCondition::OrRaw {
            filters: "a.eq.1,b.gt.2".into(),
            referenced_table: None,
        });
        let params = make_params(vec![
            SqlParam::TextArray(vec!["%a%".into(), "b,c".into()]),
            SqlParam::Null,
        ]);
        let (url, _) = build_postgrest_select("http://x", &parts, &params).unwrap();
        assert_eq!(
            url,
            "http://x/rest/v1/t?id=in.%281%2C2%29&tags=not.cs.%7Ba%2Cb%7D\
             &name=like(all).%7B%22%25a%25%22%2C%22b%2Cc%22%7D&x=isdistinct.null\
             &or=(a.eq.1%2Cb.gt.2)"
        );
    }

    #[test]
    fn test_non_finite_floats() {
        assert_eq!(
            render_param_value(&SqlParam::F64(f64::INFINITY)),
            "Infinity"
        );
        assert_eq!(
            render_param_value(&SqlParam::F64(f64::NEG_INFINITY)),
            "-Infinity"
        );
        assert_eq!(render_param_value(&SqlParam::F32(f32::NAN)), "NaN");
        assert_eq!(render_param_value(&SqlParam::F64(1.5)), "1.5");

        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
        parts.set_clauses = vec![("v".into(), 1)];
        let params = make_params(vec![SqlParam::F64(f64::NAN)]);
        let err = build_postgrest_insert("http://x", &parts, &params).unwrap_err();
        assert!(err.contains("non-finite"), "{err}");
    }

    // Date/time params reach PostgREST as the same text chrono produced
    // (`NaiveDateTime`/`NaiveDate`/`NaiveTime` Display, `to_rfc3339()`), in
    // both filter values and JSON bodies.
    #[test]
    fn test_date_time_params_render_like_chrono() {
        use time::macros::{date, datetime, time};
        let cases = [
            (
                SqlParam::Timestamp(datetime!(2024-01-15 10:30:00)),
                "2024-01-15 10:30:00",
            ),
            (
                SqlParam::Timestamp(datetime!(2024-01-15 10:30:00.123456)),
                "2024-01-15 10:30:00.123456",
            ),
            (
                SqlParam::TimestampTz(datetime!(2024-01-15 10:30:00 UTC)),
                "2024-01-15T10:30:00+00:00",
            ),
            (
                SqlParam::TimestampTz(datetime!(2024-01-15 10:30:00.5 UTC)),
                "2024-01-15T10:30:00.500+00:00",
            ),
            (SqlParam::Date(date!(2024 - 06 - 15)), "2024-06-15"),
            (SqlParam::Time(time!(14:30:00)), "14:30:00"),
            (SqlParam::Time(time!(14:30:00.001)), "14:30:00.001"),
        ];
        for (param, expected) in cases {
            assert_eq!(render_param_value(&param), expected);
            assert_eq!(
                param_to_json(&param).unwrap(),
                JsonValue::String(expected.to_string())
            );
        }
    }

    #[test]
    fn test_timestamptz_filter_value_is_encoded_rfc3339() {
        use time::macros::datetime;
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "events");
        parts.filters.push(FilterCondition::Comparison {
            column: "at".to_string(),
            operator: FilterOperator::Gte,
            param_index: 1,
        });
        let params = make_params(vec![SqlParam::TimestampTz(
            datetime!(2024-01-15 10:30:00.25 UTC),
        )]);
        let (url, _) = build_postgrest_select("http://x", &parts, &params).unwrap();
        let expected = format!("at=gte.{}", encode_value("2024-01-15T10:30:00.250+00:00"));
        assert!(url.ends_with(&expected), "{url}");
        // `+` must not reach the URL raw (it would decode as a space).
        assert!(!url.contains('+'), "{url}");
    }
}

/// Property tests: whatever a filter value contains, the built URL decodes
/// back to exactly one query parameter per filter carrying the original value.
#[cfg(test)]
mod encoding_proptests {
    use super::build_postgrest_select;
    use crate::filter::Filterable;
    use crate::sql::TextSearchType;
    use crate::{QueryBackend, QueryBuilder};
    use proptest::prelude::*;
    use std::sync::Arc;

    fn qb() -> QueryBuilder {
        QueryBuilder::new(
            QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from("http://localhost"),
                api_key: Arc::from("key"),
                access_token: None,
                schema: "public".to_string(),
            },
            "public".into(),
            "t".into(),
        )
    }

    fn query_pairs(url: &str) -> Vec<(String, String)> {
        reqwest::Url::parse(url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    /// PostgREST list quoting, written independently of the implementation:
    /// quote when empty or containing list syntax, backslash-escape `"` / `\`.
    fn list_quote(v: &str) -> String {
        if !v.is_empty() && !v.contains([',', '.', ':', '(', ')', '"', '\\']) {
            return v.to_string();
        }
        array_quote(v)
    }

    fn array_quote(v: &str) -> String {
        let mut out = String::from("\"");
        for c in v.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    }

    /// Strings biased towards URL / PostgREST syntax characters, mixed with
    /// arbitrary unicode.
    fn hostile() -> impl Strategy<Value = String> {
        let chars = prop::sample::select(vec![
            '&', '=', '#', '+', '%', ',', '(', ')', '"', '\\', '\r', '\n', '\0', ' ', '.', ':',
            '*', '{', '}', '?', '/', ';', 'a', 'Z', '0', 'é', '漢', '🦀', '\u{7f}',
        ]);
        prop_oneof![
            prop::collection::vec(chars, 0..24).prop_map(String::from_iter),
            any::<String>(),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn filter_values_round_trip_through_the_url(
            a in hostile(),
            b in hostile(),
            c in hostile(),
            d in hostile(),
            e in hostile(),
        ) {
            let s = qb()
                .select("id")
                .eq("name", a.as_str())
                .neq("n", b.as_str())
                .like("title", c.as_str())
                .in_("tag", vec![a.as_str(), d.as_str()])
                .contains("tags", vec![e.clone()])
                .text_search("body", e.as_str(), TextSearchType::Websearch, Some("english"))
                .or_filter(|f| f.eq("x", b.as_str()).ilike("y", d.as_str()));
            let (url, _) = build_postgrest_select("http://localhost", &s.parts, &s.params)
                .expect("valid query");

            let expected: Vec<(String, String)> = vec![
                ("select".into(), "id".into()),
                ("name".into(), format!("eq.{a}")),
                ("n".into(), format!("neq.{b}")),
                ("title".into(), format!("like.{c}")),
                ("tag".into(), format!("in.({},{})", list_quote(&a), list_quote(&d))),
                ("tags".into(), format!("cs.{{{}}}", array_quote(&e))),
                ("body".into(), format!("wfts(english).{e}")),
                (
                    "or".into(),
                    format!("(x.eq.{},y.ilike.{})", list_quote(&b), list_quote(&d)),
                ),
            ];
            prop_assert_eq!(query_pairs(&url), expected, "url: {}", url);
            // Nothing the decoder could misread: no raw separators or spaces.
            let query = url.split_once('?').unwrap().1;
            prop_assert!(!query.contains(['#', '+', ' ', '\n', '\r', '"', '\\']));
        }

        #[test]
        fn or_raw_text_stays_in_one_parameter(raw in hostile()) {
            let s = qb().select("id").or_raw(&raw);
            match build_postgrest_select("http://localhost", &s.parts, &s.params) {
                // Empty / unbalanced input is rejected before any URL is built.
                Err(_) => {}
                Ok((url, _)) => {
                    let got = query_pairs(&url);
                    prop_assert_eq!(got.len(), 2, "url: {}", url);
                    prop_assert_eq!(&got[1], &("or".to_string(), format!("({raw})")));
                }
            }
        }
    }

    #[test]
    fn or_raw_cannot_inject_query_parameters() {
        let s = qb().select("id").or_raw("x&select=*");
        let (url, _) = build_postgrest_select("http://localhost", &s.parts, &s.params).unwrap();
        assert_eq!(
            query_pairs(&url),
            vec![
                ("select".to_string(), "id".to_string()),
                ("or".to_string(), "(x&select=*)".to_string()),
            ]
        );

        // A value that tries to close the `or=(` group: either rejected, or
        // kept inside the single `or` parameter.
        let s = qb().select("id").or_raw("a=eq.1),b.eq.(2");
        match build_postgrest_select("http://localhost", &s.parts, &s.params) {
            Err(e) => assert!(e.contains("unbalanced"), "{e}"),
            Ok((url, _)) => assert_eq!(
                query_pairs(&url),
                vec![
                    ("select".to_string(), "id".to_string()),
                    ("or".to_string(), "(a=eq.1),b.eq.(2)".to_string()),
                ]
            ),
        }

        let s = qb().select("id").or_raw("a.eq.1,b.eq.2&limit=1#frag");
        let (url, _) = build_postgrest_select("http://localhost", &s.parts, &s.params).unwrap();
        let got = query_pairs(&url);
        assert_eq!(got.len(), 2, "{url}");
        assert_eq!(got[1], ("or".into(), "(a.eq.1,b.eq.2&limit=1#frag)".into()));
        assert!(!got.iter().any(|(k, _)| k == "limit"));
    }

    #[test]
    fn not_in_regex_and_regex_icase_filters() {
        let s = qb()
            .select("id")
            .not_in("status", vec!["deleted", "archived"])
            .regex("code", "^[A-Z]+$")
            .regex_icase("email", "@example\\.com$");
        let (url, _) = build_postgrest_select("http://localhost", &s.parts, &s.params).unwrap();
        assert_eq!(
            query_pairs(&url),
            vec![
                ("select".to_string(), "id".to_string()),
                (
                    "status".to_string(),
                    "not.in.(deleted,archived)".to_string()
                ),
                ("code".to_string(), "match.^[A-Z]+$".to_string()),
                ("email".to_string(), "imatch.@example\\.com$".to_string()),
            ]
        );
    }

    #[test]
    fn mutation_rollback_and_max_affected_headers() {
        use super::{
            build_postgrest_delete, build_postgrest_insert, build_postgrest_update,
            build_postgrest_upsert,
        };
        let mut row = supabase_client_core::Row::new();
        row.set("name", "Alice");

        let ins = qb().insert(row.clone()).select().rollback();
        let (_, headers, _) =
            build_postgrest_insert("http://localhost", &ins.parts, &ins.params).unwrap();
        assert_eq!(
            headers.get("Prefer").unwrap().to_str().unwrap(),
            "return=representation,tx=rollback,handling=strict"
        );

        let ups = qb().upsert(row.clone()).rollback();
        let (_, headers, _) =
            build_postgrest_upsert("http://localhost", &ups.parts, &ups.params).unwrap();
        assert_eq!(
            headers.get("Prefer").unwrap().to_str().unwrap(),
            "resolution=merge-duplicates,return=minimal,tx=rollback,handling=strict"
        );

        let upd = qb().update(row).eq("id", 1).max_affected(5).rollback();
        let (_, headers, _) =
            build_postgrest_update("http://localhost", &upd.parts, &upd.params).unwrap();
        assert_eq!(
            headers.get("Prefer").unwrap().to_str().unwrap(),
            "return=minimal,tx=rollback,max-affected=5,handling=strict"
        );

        let del = qb().delete().eq("active", false).max_affected(10);
        let (_, headers) =
            build_postgrest_delete("http://localhost", &del.parts, &del.params).unwrap();
        assert_eq!(
            headers.get("Prefer").unwrap().to_str().unwrap(),
            "return=minimal,max-affected=10,handling=strict"
        );
    }

    #[test]
    fn strip_nulls_accept_headers() {
        use super::{
            build_postgrest_delete, build_postgrest_rpc_request, build_postgrest_update,
            ParamStore, RpcMethod, SqlOperation, SqlParts,
        };
        use crate::Modifiable;
        let s = qb().select("*").strip_nulls();
        let (_, headers) = build_postgrest_select("http://localhost", &s.parts, &s.params).unwrap();
        assert_eq!(
            headers.get("Accept").unwrap().to_str().unwrap(),
            "application/vnd.pgrst.array+json;nulls=stripped"
        );

        let s_single = qb().select("*").single().strip_nulls();
        let (_, headers) =
            build_postgrest_select("http://localhost", &s_single.parts, &s_single.params).unwrap();
        assert_eq!(
            headers.get("Accept").unwrap().to_str().unwrap(),
            "application/vnd.pgrst.object+json;nulls=stripped"
        );

        let mut row = supabase_client_core::Row::new();
        row.set("name", "Bob");
        let upd = qb().update(row).eq("id", 1).select().strip_nulls();
        let (_, headers, _) =
            build_postgrest_update("http://localhost", &upd.parts, &upd.params).unwrap();
        assert_eq!(
            headers.get("Accept").unwrap().to_str().unwrap(),
            "application/vnd.pgrst.array+json;nulls=stripped"
        );

        let del_single = qb()
            .delete()
            .eq("id", 1)
            .select()
            .maybe_single()
            .strip_nulls();
        let (_, headers) =
            build_postgrest_delete("http://localhost", &del_single.parts, &del_single.params)
                .unwrap();
        assert_eq!(
            headers.get("Accept").unwrap().to_str().unwrap(),
            "application/vnd.pgrst.object+json;nulls=stripped"
        );

        let mut rpc_parts = SqlParts::new(SqlOperation::Select, "public", "my_fn");
        rpc_parts.strip_nulls = true;
        rpc_parts.max_affected = Some(3);
        let (_, headers, _) = build_postgrest_rpc_request(
            "http://localhost",
            "my_fn",
            &serde_json::json!({}),
            true,
            RpcMethod::Post,
            &rpc_parts,
            &ParamStore::new(),
        )
        .unwrap();
        assert_eq!(
            headers.get("Accept").unwrap().to_str().unwrap(),
            "application/vnd.pgrst.array+json;nulls=stripped"
        );
        assert_eq!(
            headers.get("Prefer").unwrap().to_str().unwrap(),
            "tx=rollback,max-affected=3,handling=strict"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod lean_oracle_query_tests {
        use super::super::{quote_list_value, range_header, rest_path_segment};
        use proptest::prelude::*;
        use std::io::{BufRead, BufReader, Write};
        use std::path::PathBuf;
        use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
        use std::sync::{Mutex, OnceLock};

        struct Oracle(Child, ChildStdin, BufReader<ChildStdout>);
        impl Drop for Oracle {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        fn query_oracle(cmd: &str) -> Option<String> {
            static ORACLE: OnceLock<Mutex<Option<Oracle>>> = OnceLock::new();
            let mutex = ORACLE.get_or_init(|| {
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
                    return Mutex::new(None);
                }
                let mut child = Command::new(&bin)
                    .arg("batch")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("spawn supabase-oracle");
                let stdin = child.stdin.take().unwrap();
                let stdout = BufReader::new(child.stdout.take().unwrap());
                Mutex::new(Some(Oracle(child, stdin, stdout)))
            });
            let mut guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_mut().map(|o| {
                writeln!(o.1, "{cmd}").unwrap();
                o.1.flush().unwrap();
                let mut line = String::new();
                o.2.read_line(&mut line).unwrap();
                line.trim_end_matches(['\r', '\n']).to_string()
            })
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

            /// Fuzz `quote_list_value` over arbitrary UTF-8 against Lean `QueryFilter.quoteListValue`.
            #[test]
            fn lean_oracle_proptest_postgrest_quote_list(val in "\\PC{0,48}") {
                let Some(lean_hex) = query_oracle(&format!(
                    "q-quote-list-hex {}",
                    hex_encode_str(&val)
                )) else {
                    return Ok(());
                };
                prop_assert_eq!(quote_list_value(&val), hex_decode_str(&lean_hex));
            }

            /// Fuzz `rest_path_segment` traversal validation against Lean `QueryFilter.restPathSegmentValid`.
            #[test]
            fn lean_oracle_proptest_postgrest_rest_segment(
                name in prop_oneof![
                    Just("".to_string()),
                    Just(".".to_string()),
                    Just("..".to_string()),
                    Just(".\t.".to_string()),
                    Just("\n..\r".to_string()),
                    Just("users".to_string()),
                    "[a-zA-Z0-9_\\.\\t\\n\\r]{0,12}",
                ]
            ) {
                let Some(lean) = query_oracle(&format!(
                    "q-rest-seg-hex {}",
                    hex_encode_str(&name)
                )) else {
                    return Ok(());
                };
                prop_assert_eq!(rest_path_segment("table", &name).is_ok(), lean == "1");
            }

            /// Fuzz `range_header` over positive, zero, and negative offsets/limits against Lean `QueryFilter.rangeHeader`.
            #[test]
            fn lean_oracle_proptest_postgrest_range_header(
                offset in prop::option::of(-10i64..10_000),
                limit in prop::option::of(-10i64..10_000),
            ) {
                let off_s = offset.map_or("-".to_string(), |v| v.to_string());
                let lim_s = limit.map_or("-".to_string(), |v| v.to_string());
                let Some(lean) = query_oracle(&format!("q-range {off_s} {lim_s}")) else {
                    return Ok(());
                };
                let rust = match range_header(offset, limit) {
                    Err(_) => "err".to_string(),
                    Ok(None) => "none".to_string(),
                    Ok(Some(s)) => s,
                };
                prop_assert_eq!(rust, lean);
            }
        }
    }
}
