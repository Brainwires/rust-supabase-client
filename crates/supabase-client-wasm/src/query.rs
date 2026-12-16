//! PostgREST query builder and RPC methods on `WasmSupabaseClient` (feature `query`).

use std::cell::RefCell;
use std::rc::Rc;

use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;
use supabase_client_sdk::query::{
    DeleteBuilder, InsertBuilder, NullsPosition, QueryBuilder, RpcBuilder, SelectBuilder, SqlParam,
    UpdateBuilder, UpsertBuilder,
};

use crate::{from_js, from_js_or_default, js_err, to_js_value, type_error, WasmSupabaseClient};

#[wasm_bindgen(typescript_custom_section)]
const TS_QUERY: &'static str = r#"
/** Count strategy for PostgREST queries. */
export type CountOption = "exact" | "planned" | "estimated";

/** Options for `from(table).select(columns?, options?)`. */
export interface SelectOptions {
  count?: CountOption;
  /** Return only the count (HEAD request, no rows). */
  head?: boolean;
}

/** Options for `from(table).insert(data, options?)`. */
export interface InsertOptions {
  count?: CountOption;
  /** Whether keys missing from some rows of a bulk insert default to NULL (`true`) or the column default (`false`). */
  defaultToNull?: boolean;
}

/** Options for `from(table).upsert(data, options?)`. */
export interface UpsertOptions {
  /** Conflict column name (comma-separated string or array of column names). */
  onConflict?: string | string[];
  /** Ignore duplicate rows instead of updating them. */
  ignoreDuplicates?: boolean;
  count?: CountOption;
  defaultToNull?: boolean;
}

/** Options for `from(table).update(data, options?)` and `delete(options?)`. */
export interface MutationOptions {
  count?: CountOption;
}

/** Options for `client.rpc(fnName, params?, options?)`. */
export interface RpcOptions {
  /** Call via HTTP HEAD (count only, no rows). */
  head?: boolean;
  /** Call via HTTP GET (for STABLE/IMMUTABLE functions). */
  get?: boolean;
  count?: CountOption;
  /** Run inside a rolled-back transaction (`Prefer: tx=rollback`). */
  rollback?: boolean;
}

/** Options for `.order(column, options?)`. */
export interface OrderOptions {
  ascending?: boolean;
  nullsFirst?: boolean;
  /** Order rows of an embedded (referenced) table. */
  referencedTable?: string;
}

/** Options for `.limit(count, options?)` and `.range(from, to, options?)`. */
export interface ReferencedTableOptions {
  referencedTable?: string;
}

/** Options for `.textSearch(column, query, options?)`. */
export interface TextSearchOptions {
  /** Postgres text search configuration (e.g. `"english"`). */
  config?: string;
  /** Search parser: `"plain"`, `"phrase"`, `"websearch"`, or omit for raw tsquery. */
  type?: "plain" | "phrase" | "websearch";
}

/** Result returned by `WasmFilterBuilder.execute()`. */
export interface QueryResult<T = Record<string, unknown>[]> {
  data: T;
  count: number | null;
  status: number;
}
"#;

// ── Value conversions ────────────────────────────────────────────────────────

/// Convert a JSON value (expected to be an object) into a Row.
fn json_to_row(json: JsonValue) -> Result<Row, JsValue> {
    match json {
        JsonValue::Object(map) => {
            let mut row = Row::new();
            for (k, v) in map {
                row.set(k, v);
            }
            Ok(row)
        }
        _ => Err(type_error("expected a JSON object")),
    }
}

/// Convert a JS object or array of objects into one or many `Row`s.
enum OneOrManyRows {
    One(Row),
    Many(Vec<Row>),
}

fn json_to_rows(json: JsonValue) -> Result<OneOrManyRows, JsValue> {
    match json {
        JsonValue::Object(_) => Ok(OneOrManyRows::One(json_to_row(json)?)),
        JsonValue::Array(items) => {
            let mut rows = Vec::with_capacity(items.len());
            for item in items {
                rows.push(json_to_row(item)?);
            }
            Ok(OneOrManyRows::Many(rows))
        }
        _ => Err(type_error(
            "expected a JSON object or array of JSON objects",
        )),
    }
}

/// Convert a JSON value from JS into a typed `SqlParam`.
fn json_to_sql_param(val: JsonValue) -> SqlParam {
    match val {
        JsonValue::Null => SqlParam::Null,
        JsonValue::Bool(b) => SqlParam::Bool(b),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlParam::I64(i)
            } else if let Some(f) = n.as_f64() {
                SqlParam::F64(f)
            } else {
                SqlParam::Text(n.to_string())
            }
        }
        JsonValue::String(s) => SqlParam::Text(s),
        JsonValue::Array(arr) => {
            if !arr.is_empty() && arr.iter().all(|v| v.is_string()) {
                SqlParam::TextArray(
                    arr.into_iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                )
            } else if !arr.is_empty() && arr.iter().all(|v| v.as_i64().is_some()) {
                SqlParam::I64Array(arr.into_iter().filter_map(|v| v.as_i64()).collect())
            } else {
                SqlParam::Json(JsonValue::Array(arr))
            }
        }
        JsonValue::Object(map) => SqlParam::Json(JsonValue::Object(map)),
    }
}

fn parse_count_option(opt: &str) -> Result<CountOption, JsValue> {
    match opt {
        "exact" => Ok(CountOption::Exact),
        "planned" => Ok(CountOption::Planned),
        "estimated" => Ok(CountOption::Estimated),
        other => Err(type_error(&format!(
            "count must be \"exact\", \"planned\" or \"estimated\", got {other:?}"
        ))),
    }
}

fn parse_is_value(val: JsValue) -> Result<IsValue, JsValue> {
    if val.is_null() || val.is_undefined() {
        return Ok(IsValue::Null);
    }
    if let Some(b) = val.as_bool() {
        return Ok(if b { IsValue::True } else { IsValue::False });
    }
    if let Some(s) = val.as_string() {
        return match s.to_ascii_lowercase().as_str() {
            "null" => Ok(IsValue::Null),
            "not_null" | "not null" => Ok(IsValue::NotNull),
            "true" => Ok(IsValue::True),
            "false" => Ok(IsValue::False),
            other => Err(type_error(&format!(
                "is() value must be null, true, false, \"null\", \"not_null\", \"true\" or \"false\", got {other:?}"
            ))),
        };
    }
    Err(type_error(
        "is() value must be null, a boolean, or one of \"null\", \"not_null\", \"true\", \"false\"",
    ))
}

fn parse_text_search_type(ty: Option<&str>) -> Result<TextSearchType, JsValue> {
    match ty {
        None => Ok(TextSearchType::Tsquery),
        Some("plain") => Ok(TextSearchType::Plain),
        Some("phrase") => Ok(TextSearchType::Phrase),
        Some("websearch") => Ok(TextSearchType::Websearch),
        Some(other) => Err(type_error(&format!(
            "textSearch type must be \"plain\", \"phrase\" or \"websearch\", got {other:?}"
        ))),
    }
}

// ── JS option structs ────────────────────────────────────────────────────────

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsSelectOptions {
    #[serde(default)]
    count: Option<String>,
    #[serde(default)]
    head: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsInsertOptions {
    #[serde(default)]
    count: Option<String>,
    #[serde(default)]
    default_to_null: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsUpsertOptions {
    #[serde(default)]
    on_conflict: Option<StringOrVec>,
    #[serde(default)]
    ignore_duplicates: Option<bool>,
    #[serde(default)]
    count: Option<String>,
    #[serde(default)]
    default_to_null: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsMutationOptions {
    #[serde(default)]
    count: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsRpcOptions {
    #[serde(default)]
    head: Option<bool>,
    #[serde(default)]
    get: Option<bool>,
    #[serde(default)]
    count: Option<String>,
    #[serde(default)]
    rollback: Option<bool>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsOrderOptions {
    #[serde(default)]
    ascending: Option<bool>,
    #[serde(default)]
    nulls_first: Option<bool>,
    #[serde(default)]
    referenced_table: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsReferencedOptions {
    #[serde(default)]
    referenced_table: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsTextSearchOptions {
    #[serde(default)]
    config: Option<String>,
    #[serde(default, rename = "type")]
    search_type: Option<String>,
}

// ── Entry points on WasmSupabaseClient ───────────────────────────────────────

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// Start a query on `table`. The builder picks up the shared access
    /// token (from `auth()` or `setAccessToken`) when it is created.
    fn query(&self, table: &str) -> QueryBuilder {
        self.inner.from(table)
    }

    /// Start a fluent PostgREST query on `table` (`select`, `insert`,
    /// `upsert`, `update`, `delete`). Chain filters and modifiers, then
    /// finish with `await ...execute()`.
    #[allow(clippy::wrong_self_convention, clippy::should_implement_trait)]
    pub fn from(&self, table: &str) -> WasmQueryBuilder {
        WasmQueryBuilder {
            inner: Rc::new(RefCell::new(Some(self.query(table)))),
        }
    }

    /// Call a Postgres function (RPC) via PostgREST. Returns a filterable /
    /// modifiable builder; finish with `await ...execute()`.
    pub fn rpc(
        &self,
        #[wasm_bindgen(js_name = fnName)] fn_name: &str,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown> | null | undefined")]
        params: JsValue,
        #[wasm_bindgen(unchecked_param_type = "RpcOptions | null | undefined")] options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let args: JsonValue = if params.is_null() || params.is_undefined() {
            JsonValue::Null
        } else {
            from_js(params)?
        };
        let opts: JsRpcOptions = from_js_or_default(options)?;
        let mut builder = self.inner.rpc(fn_name, args).map_err(js_err)?;
        if opts.get == Some(true) {
            builder = builder.get();
        }
        if opts.head == Some(true) {
            builder = builder.head();
        }
        if opts.rollback == Some(true) {
            builder = builder.rollback();
        }
        if let Some(count) = opts.count.as_deref() {
            builder = builder.count_option(parse_count_option(count)?);
        }
        Ok(WasmFilterBuilder::new(InnerBuilder::Rpc(builder)))
    }

    /// Fetch the PostgREST OpenAPI specification for the default schema (or
    /// `schema` when provided).
    #[wasm_bindgen(js_name = openapiSpec)]
    pub async fn openapi_spec(&self, schema: Option<String>) -> Result<JsValue, JsValue> {
        let mut req = self.inner.openapi_spec();
        if let Some(s) = schema.as_deref() {
            req = req.schema(s);
        }
        let spec = req.execute().await.map_err(js_err)?;
        to_js_value(&spec)
    }

    /// Execute a SELECT query on a table. Resolves to an array of row
    /// objects.
    #[wasm_bindgen(js_name = fromSelect, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_select(&self, table: &str, columns: &str) -> Result<JsValue, JsValue> {
        let response = self.query(table).select(columns).execute().await;
        let rows = response.into_result().map_err(js_err)?;
        to_js_value(&rows)
    }

    /// Execute an INSERT query. `data` should be a JSON object (single row).
    #[wasm_bindgen(js_name = fromInsert, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_insert(
        &self,
        table: &str,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] data: JsValue,
    ) -> Result<JsValue, JsValue> {
        let row = json_to_row(from_js(data)?)?;
        let response = self.query(table).insert(row).execute().await;
        let result = response.into_result().map_err(js_err)?;
        to_js_value(&result)
    }

    /// Execute an UPDATE query with eq filter. `data` should be a JSON object.
    ///
    /// An invalid `column` is an error; the update is never sent without
    /// its filter.
    #[wasm_bindgen(js_name = fromUpdate, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_update(
        &self,
        table: &str,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] data: JsValue,
        column: &str,
        value: &str,
    ) -> Result<JsValue, JsValue> {
        let row = json_to_row(from_js(data)?)?;
        let response = self
            .query(table)
            .update(row)
            .eq(column, value)
            .execute()
            .await;
        let result = response.into_result().map_err(js_err)?;
        to_js_value(&result)
    }

    /// Execute a DELETE query with eq filter.
    ///
    /// An invalid `column` is an error; the delete is never sent without
    /// its filter.
    #[wasm_bindgen(js_name = fromDelete, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_delete(
        &self,
        table: &str,
        column: &str,
        value: &str,
    ) -> Result<JsValue, JsValue> {
        let response = self.query(table).delete().eq(column, value).execute().await;
        let result = response.into_result().map_err(js_err)?;
        to_js_value(&result)
    }
}

// ── WasmQueryBuilder ─────────────────────────────────────────────────────────

/// Entry-point fluent PostgREST query builder created by `client.from(table)`.
#[wasm_bindgen]
pub struct WasmQueryBuilder {
    inner: Rc<RefCell<Option<QueryBuilder>>>,
}

impl WasmQueryBuilder {
    fn take(&self) -> Result<QueryBuilder, JsValue> {
        self.inner
            .borrow_mut()
            .take()
            .ok_or_else(|| type_error("query builder has already been consumed"))
    }
}

#[wasm_bindgen]
impl WasmQueryBuilder {
    /// Override the bearer token for this single query.
    #[wasm_bindgen(js_name = accessToken)]
    pub fn access_token(&self, token: &str) -> Result<WasmQueryBuilder, JsValue> {
        let qb = self.take()?.access_token(token);
        *self.inner.borrow_mut() = Some(qb);
        Ok(Self {
            inner: Rc::clone(&self.inner),
        })
    }

    /// Start a SELECT query (defaults to `"*"`).
    pub fn select(
        &self,
        columns: Option<String>,
        #[wasm_bindgen(unchecked_param_type = "SelectOptions | null | undefined")] options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsSelectOptions = from_js_or_default(options)?;
        let cols = columns.as_deref().unwrap_or("*");
        let mut builder = self.take()?.select(cols);
        if let Some(count) = opts.count.as_deref() {
            builder = builder.count_option(parse_count_option(count)?);
        }
        if opts.head == Some(true) {
            builder = builder.head();
        }
        Ok(WasmFilterBuilder::new(InnerBuilder::Select(builder)))
    }

    /// Start an INSERT query with a single row object or an array of row objects.
    pub fn insert(
        &self,
        #[wasm_bindgen(
            unchecked_param_type = "Record<string, unknown> | Record<string, unknown>[]"
        )]
        data: JsValue,
        #[wasm_bindgen(unchecked_param_type = "InsertOptions | null | undefined")] options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsInsertOptions = from_js_or_default(options)?;
        let rows = json_to_rows(from_js(data)?)?;
        let qb = self.take()?;
        let mut builder = match rows {
            OneOrManyRows::One(row) => qb.insert(row),
            OneOrManyRows::Many(rows) => qb.insert_many(rows),
        };
        if let Some(count) = opts.count.as_deref() {
            builder = builder.count_option(parse_count_option(count)?);
        }
        if let Some(dtn) = opts.default_to_null {
            builder = builder.default_to_null(dtn);
        }
        Ok(WasmFilterBuilder::new(InnerBuilder::Insert(builder)))
    }

    /// Start an UPSERT query with a single row object or an array of row objects.
    pub fn upsert(
        &self,
        #[wasm_bindgen(
            unchecked_param_type = "Record<string, unknown> | Record<string, unknown>[]"
        )]
        data: JsValue,
        #[wasm_bindgen(unchecked_param_type = "UpsertOptions | null | undefined")] options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsUpsertOptions = from_js_or_default(options)?;
        let rows = json_to_rows(from_js(data)?)?;
        let qb = self.take()?;
        let mut builder = match rows {
            OneOrManyRows::One(row) => qb.upsert(row),
            OneOrManyRows::Many(rows) => qb.upsert_many(rows),
        };
        if let Some(conflict) = opts.on_conflict {
            let cols: Vec<String> = match conflict {
                StringOrVec::One(s) => s
                    .split(',')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect(),
                StringOrVec::Many(v) => v,
            };
            let refs: Vec<&str> = cols.iter().map(String::as_str).collect();
            builder = builder.on_conflict(&refs);
        }
        if opts.ignore_duplicates == Some(true) {
            builder = builder.ignore_duplicates();
        }
        if let Some(count) = opts.count.as_deref() {
            builder = builder.count_option(parse_count_option(count)?);
        }
        if let Some(dtn) = opts.default_to_null {
            builder = builder.default_to_null(dtn);
        }
        Ok(WasmFilterBuilder::new(InnerBuilder::Upsert(builder)))
    }

    /// Start an UPDATE query with a JSON object of column values.
    pub fn update(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] data: JsValue,
        #[wasm_bindgen(unchecked_param_type = "MutationOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsMutationOptions = from_js_or_default(options)?;
        let row = json_to_row(from_js(data)?)?;
        let mut builder = self.take()?.update(row);
        if let Some(count) = opts.count.as_deref() {
            builder = builder.count_option(parse_count_option(count)?);
        }
        Ok(WasmFilterBuilder::new(InnerBuilder::Update(builder)))
    }

    /// Start a DELETE query.
    pub fn delete(
        &self,
        #[wasm_bindgen(unchecked_param_type = "MutationOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsMutationOptions = from_js_or_default(options)?;
        let mut builder = self.take()?.delete();
        if let Some(count) = opts.count.as_deref() {
            builder = builder.count_option(parse_count_option(count)?);
        }
        Ok(WasmFilterBuilder::new(InnerBuilder::Delete(builder)))
    }
}

// ── WasmFilterBuilder ────────────────────────────────────────────────────────

enum InnerBuilder {
    Select(SelectBuilder<Row>),
    Insert(InsertBuilder<Row>),
    Upsert(UpsertBuilder<Row>),
    Update(UpdateBuilder<Row>),
    Delete(DeleteBuilder<Row>),
    Rpc(RpcBuilder),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cardinality {
    Many,
    Single,
    MaybeSingle,
}

struct FilterBuilderState {
    builder: Option<InnerBuilder>,
    cardinality: Cardinality,
}

/// Fluent PostgREST filter and modifier builder.
///
/// Returned by `client.from(table).select()/insert()/upsert()/update()/delete()`
/// and `client.rpc(...)`. Both chained calls and separate statements work;
/// finish with `await builder.execute()`.
#[wasm_bindgen]
pub struct WasmFilterBuilder {
    state: Rc<RefCell<FilterBuilderState>>,
}

impl WasmFilterBuilder {
    fn new(builder: InnerBuilder) -> Self {
        Self {
            state: Rc::new(RefCell::new(FilterBuilderState {
                builder: Some(builder),
                cardinality: Cardinality::Many,
            })),
        }
    }

    fn map_inner(
        &self,
        f: impl FnOnce(InnerBuilder) -> Result<InnerBuilder, JsValue>,
    ) -> Result<Self, JsValue> {
        let mut guard = self.state.borrow_mut();
        let builder = guard
            .builder
            .take()
            .ok_or_else(|| type_error("query has already been executed"))?;
        match f(builder) {
            Ok(updated) => {
                guard.builder = Some(updated);
                Ok(Self {
                    state: Rc::clone(&self.state),
                })
            }
            Err(err) => Err(err),
        }
    }

    fn apply_filter(
        &self,
        f_select: impl FnOnce(SelectBuilder<Row>) -> SelectBuilder<Row>,
        f_update: impl FnOnce(UpdateBuilder<Row>) -> UpdateBuilder<Row>,
        f_delete: impl FnOnce(DeleteBuilder<Row>) -> DeleteBuilder<Row>,
        f_rpc: impl FnOnce(RpcBuilder) -> RpcBuilder,
    ) -> Result<Self, JsValue> {
        self.map_inner(|inner| match inner {
            InnerBuilder::Select(b) => Ok(InnerBuilder::Select(f_select(b))),
            InnerBuilder::Update(b) => Ok(InnerBuilder::Update(f_update(b))),
            InnerBuilder::Delete(b) => Ok(InnerBuilder::Delete(f_delete(b))),
            InnerBuilder::Rpc(b) => Ok(InnerBuilder::Rpc(f_rpc(b))),
            InnerBuilder::Insert(_) | InnerBuilder::Upsert(_) => Err(type_error(
                "filters cannot be applied to insert or upsert queries",
            )),
        })
    }

    fn apply_modifier(
        &self,
        f_select: impl FnOnce(SelectBuilder<Row>) -> SelectBuilder<Row>,
        f_insert: impl FnOnce(InsertBuilder<Row>) -> InsertBuilder<Row>,
        f_upsert: impl FnOnce(UpsertBuilder<Row>) -> UpsertBuilder<Row>,
        f_update: impl FnOnce(UpdateBuilder<Row>) -> UpdateBuilder<Row>,
        f_delete: impl FnOnce(DeleteBuilder<Row>) -> DeleteBuilder<Row>,
        f_rpc: impl FnOnce(RpcBuilder) -> RpcBuilder,
    ) -> Result<Self, JsValue> {
        self.map_inner(|inner| {
            Ok(match inner {
                InnerBuilder::Select(b) => InnerBuilder::Select(f_select(b)),
                InnerBuilder::Insert(b) => InnerBuilder::Insert(f_insert(b)),
                InnerBuilder::Upsert(b) => InnerBuilder::Upsert(f_upsert(b)),
                InnerBuilder::Update(b) => InnerBuilder::Update(f_update(b)),
                InnerBuilder::Delete(b) => InnerBuilder::Delete(f_delete(b)),
                InnerBuilder::Rpc(b) => InnerBuilder::Rpc(f_rpc(b)),
            })
        })
    }
}

fn js_number_to_i64(n: f64, label: &str) -> Result<i64, JsValue> {
    if !n.is_finite() || n.fract() != 0.0 || n.abs() > 9_007_199_254_740_991.0 {
        return Err(type_error(&format!("{label} must be a safe integer")));
    }
    Ok(n as i64)
}

#[wasm_bindgen]
impl WasmFilterBuilder {
    /// Filter: `column = value`.
    pub fn eq(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.eq(column, param.clone()),
            |b| b.eq(column, param.clone()),
            |b| b.eq(column, param.clone()),
            |b| b.eq(column, param.clone()),
        )
    }

    /// Filter: `column != value`.
    pub fn neq(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.neq(column, param.clone()),
            |b| b.neq(column, param.clone()),
            |b| b.neq(column, param.clone()),
            |b| b.neq(column, param.clone()),
        )
    }

    /// Filter: `column > value`.
    pub fn gt(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.gt(column, param.clone()),
            |b| b.gt(column, param.clone()),
            |b| b.gt(column, param.clone()),
            |b| b.gt(column, param.clone()),
        )
    }

    /// Filter: `column >= value`.
    pub fn gte(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.gte(column, param.clone()),
            |b| b.gte(column, param.clone()),
            |b| b.gte(column, param.clone()),
            |b| b.gte(column, param.clone()),
        )
    }

    /// Filter: `column < value`.
    pub fn lt(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.lt(column, param.clone()),
            |b| b.lt(column, param.clone()),
            |b| b.lt(column, param.clone()),
            |b| b.lt(column, param.clone()),
        )
    }

    /// Filter: `column <= value`.
    pub fn lte(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.lte(column, param.clone()),
            |b| b.lte(column, param.clone()),
            |b| b.lte(column, param.clone()),
            |b| b.lte(column, param.clone()),
        )
    }

    /// Filter: `column @> value`.
    pub fn contains(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.contains(column, param.clone()),
            |b| b.contains(column, param.clone()),
            |b| b.contains(column, param.clone()),
            |b| b.contains(column, param.clone()),
        )
    }

    /// Filter: `column <@ value`.
    #[wasm_bindgen(js_name = containedBy)]
    pub fn contained_by(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.contained_by(column, param.clone()),
            |b| b.contained_by(column, param.clone()),
            |b| b.contained_by(column, param.clone()),
            |b| b.contained_by(column, param.clone()),
        )
    }

    /// Filter: `column && value`.
    pub fn overlaps(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let param = json_to_sql_param(from_js(value)?);
        self.apply_filter(
            |b| b.overlaps(column, param.clone()),
            |b| b.overlaps(column, param.clone()),
            |b| b.overlaps(column, param.clone()),
            |b| b.overlaps(column, param.clone()),
        )
    }

    /// Filter: `column LIKE pattern`.
    pub fn like(&self, column: &str, pattern: &str) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.like(column, pattern),
            |b| b.like(column, pattern),
            |b| b.like(column, pattern),
            |b| b.like(column, pattern),
        )
    }

    /// Filter: `column ILIKE pattern` (case-insensitive).
    pub fn ilike(&self, column: &str, pattern: &str) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.ilike(column, pattern),
            |b| b.ilike(column, pattern),
            |b| b.ilike(column, pattern),
            |b| b.ilike(column, pattern),
        )
    }

    /// Filter: `column ~ pattern` (case-sensitive POSIX regex, PostgREST `match`).
    pub fn regex(&self, column: &str, pattern: &str) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.regex(column, pattern),
            |b| b.regex(column, pattern),
            |b| b.regex(column, pattern),
            |b| b.regex(column, pattern),
        )
    }

    /// Filter: `column ~* pattern` (case-insensitive POSIX regex, PostgREST `imatch`).
    #[wasm_bindgen(js_name = regexIcase)]
    pub fn regex_icase(&self, column: &str, pattern: &str) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.regex_icase(column, pattern),
            |b| b.regex_icase(column, pattern),
            |b| b.regex_icase(column, pattern),
            |b| b.regex_icase(column, pattern),
        )
    }

    /// Filter: `column IS NULL` / `IS NOT NULL` / `IS TRUE` / `IS FALSE`.
    pub fn is(&self, column: &str, value: JsValue) -> Result<WasmFilterBuilder, JsValue> {
        let is_val = parse_is_value(value)?;
        self.apply_filter(
            |b| b.is(column, is_val),
            |b| b.is(column, is_val),
            |b| b.is(column, is_val),
            |b| b.is(column, is_val),
        )
    }

    /// Filter: `column IN (values...)`.
    #[wasm_bindgen(js_name = "in")]
    pub fn in_filter(
        &self,
        column: &str,
        #[wasm_bindgen(unchecked_param_type = "unknown[]")] values: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let raw: Vec<JsonValue> = from_js(values)?;
        let params: Vec<SqlParam> = raw.into_iter().map(json_to_sql_param).collect();
        self.apply_filter(
            |b| b.in_(column, params.clone()),
            |b| b.in_(column, params.clone()),
            |b| b.in_(column, params.clone()),
            |b| b.in_(column, params.clone()),
        )
    }

    /// Filter: `column NOT IN (values...)` (PostgREST `not.in.(...)`).
    #[wasm_bindgen(js_name = notIn)]
    pub fn not_in_filter(
        &self,
        column: &str,
        #[wasm_bindgen(unchecked_param_type = "unknown[]")] values: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let raw: Vec<JsonValue> = from_js(values)?;
        let params: Vec<SqlParam> = raw.into_iter().map(json_to_sql_param).collect();
        self.apply_filter(
            |b| b.not_in(column, params.clone()),
            |b| b.not_in(column, params.clone()),
            |b| b.not_in(column, params.clone()),
            |b| b.not_in(column, params.clone()),
        )
    }

    /// Full-text search filter (`fts`, `plfts`, `phfts`, `wfts`).
    #[wasm_bindgen(js_name = textSearch)]
    pub fn text_search(
        &self,
        column: &str,
        query: &str,
        #[wasm_bindgen(unchecked_param_type = "TextSearchOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsTextSearchOptions = from_js_or_default(options)?;
        let search_type = parse_text_search_type(opts.search_type.as_deref())?;
        let config = opts.config.as_deref();
        self.apply_filter(
            |b| b.text_search(column, query, search_type, config),
            |b| b.text_search(column, query, search_type, config),
            |b| b.text_search(column, query, search_type, config),
            |b| b.text_search(column, query, search_type, config),
        )
    }

    /// Negated PostgREST filter: `not(column, operator, value)`.
    pub fn not(
        &self,
        column: &str,
        operator: &str,
        value: &str,
    ) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.not(column, operator, value),
            |b| b.not(column, operator, value),
            |b| b.not(column, operator, value),
            |b| b.not(column, operator, value),
        )
    }

    /// Raw PostgREST `or=(...)` filter string.
    pub fn or(&self, filters: &str) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.or_raw(filters),
            |b| b.or_raw(filters),
            |b| b.or_raw(filters),
            |b| b.or_raw(filters),
        )
    }

    /// Raw PostgREST operator filter: `filter(column, operator, value)`.
    pub fn filter(
        &self,
        column: &str,
        operator: &str,
        value: &str,
    ) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_filter(
            |b| b.filter(column, operator, value),
            |b| b.filter(column, operator, value),
            |b| b.filter(column, operator, value),
            |b| b.filter(column, operator, value),
        )
    }

    /// Request returning columns on a mutation (`insert`/`upsert`/`update`/`delete`)
    /// or select columns on an `rpc()` result.
    pub fn select(&self, columns: Option<String>) -> Result<WasmFilterBuilder, JsValue> {
        let cols = columns.as_deref().unwrap_or("*");
        self.map_inner(|inner| match inner {
            InnerBuilder::Insert(b) => Ok(InnerBuilder::Insert(if cols == "*" {
                b.select()
            } else {
                b.select_columns(cols)
            })),
            InnerBuilder::Upsert(b) => Ok(InnerBuilder::Upsert(if cols == "*" {
                b.select()
            } else {
                b.select_columns(cols)
            })),
            InnerBuilder::Update(b) => Ok(InnerBuilder::Update(if cols == "*" {
                b.select()
            } else {
                b.select_columns(cols)
            })),
            InnerBuilder::Delete(b) => Ok(InnerBuilder::Delete(if cols == "*" {
                b.select()
            } else {
                b.select_columns(cols)
            })),
            InnerBuilder::Rpc(b) => Ok(InnerBuilder::Rpc(b.select(cols))),
            InnerBuilder::Select(_) => Err(type_error(
                "select() cannot be called twice on a SELECT query",
            )),
        })
    }

    /// Order rows by `column` (defaults to ascending).
    pub fn order(
        &self,
        column: &str,
        #[wasm_bindgen(unchecked_param_type = "OrderOptions | null | undefined")] options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let opts: JsOrderOptions = from_js_or_default(options)?;
        let dir = if opts.ascending.unwrap_or(true) {
            OrderDirection::Ascending
        } else {
            OrderDirection::Descending
        };
        let nulls = opts.nulls_first.map(|first| {
            if first {
                NullsPosition::First
            } else {
                NullsPosition::Last
            }
        });
        let ref_table = opts.referenced_table.as_deref();
        self.apply_modifier(
            |b| apply_order(b, column, dir, nulls, ref_table),
            |b| apply_order(b, column, dir, nulls, ref_table),
            |b| apply_order(b, column, dir, nulls, ref_table),
            |b| apply_order(b, column, dir, nulls, ref_table),
            |b| apply_order(b, column, dir, nulls, ref_table),
            |b| apply_order(b, column, dir, nulls, ref_table),
        )
    }

    /// Limit the number of rows returned.
    pub fn limit(
        &self,
        count: f64,
        #[wasm_bindgen(unchecked_param_type = "ReferencedTableOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let count = js_number_to_i64(count, "limit")?;
        let opts: JsReferencedOptions = from_js_or_default(options)?;
        let ref_table = opts.referenced_table.as_deref();
        self.apply_modifier(
            |b| apply_limit(b, count, ref_table),
            |b| apply_limit(b, count, ref_table),
            |b| apply_limit(b, count, ref_table),
            |b| apply_limit(b, count, ref_table),
            |b| apply_limit(b, count, ref_table),
            |b| apply_limit(b, count, ref_table),
        )
    }

    /// Return rows `from` to `to` (both inclusive, 0-based).
    pub fn range(
        &self,
        from: f64,
        to: f64,
        #[wasm_bindgen(unchecked_param_type = "ReferencedTableOptions | null | undefined")]
        options: JsValue,
    ) -> Result<WasmFilterBuilder, JsValue> {
        let from = js_number_to_i64(from, "range from")?;
        let to = js_number_to_i64(to, "range to")?;
        let opts: JsReferencedOptions = from_js_or_default(options)?;
        let ref_table = opts.referenced_table.as_deref();
        self.apply_modifier(
            |b| apply_range(b, from, to, ref_table),
            |b| apply_range(b, from, to, ref_table),
            |b| apply_range(b, from, to, ref_table),
            |b| apply_range(b, from, to, ref_table),
            |b| apply_range(b, from, to, ref_table),
            |b| apply_range(b, from, to, ref_table),
        )
    }

    /// Expect exactly one row; `execute()` returns `{ data: row, count, status }`
    /// and rejects if 0 or >1 rows match.
    pub fn single(&self) -> Result<WasmFilterBuilder, JsValue> {
        self.state.borrow_mut().cardinality = Cardinality::Single;
        self.apply_modifier(
            Modifiable::single,
            Modifiable::single,
            Modifiable::single,
            Modifiable::single,
            Modifiable::single,
            Modifiable::single,
        )
    }

    /// Expect zero or one row; `execute()` returns `{ data: row | null, count, status }`
    /// and rejects if >1 rows match.
    #[wasm_bindgen(js_name = maybeSingle)]
    pub fn maybe_single(&self) -> Result<WasmFilterBuilder, JsValue> {
        self.state.borrow_mut().cardinality = Cardinality::MaybeSingle;
        self.apply_modifier(
            Modifiable::maybe_single,
            Modifiable::maybe_single,
            Modifiable::maybe_single,
            Modifiable::maybe_single,
            Modifiable::maybe_single,
            Modifiable::maybe_single,
        )
    }

    /// Request a row count (`"exact"` by default, or `"planned"` / `"estimated"`).
    pub fn count(&self, option: Option<String>) -> Result<WasmFilterBuilder, JsValue> {
        let opt = match option.as_deref() {
            None => CountOption::Exact,
            Some(s) => parse_count_option(s)?,
        };
        self.apply_modifier(
            |b| b.count_option(opt),
            |b| b.count_option(opt),
            |b| b.count_option(opt),
            |b| b.count_option(opt),
            |b| b.count_option(opt),
            |b| b.count_option(opt),
        )
    }

    /// Execute as a `HEAD` request (count only, no rows). Valid on SELECT and RPC.
    pub fn head(&self) -> Result<WasmFilterBuilder, JsValue> {
        self.map_inner(|inner| match inner {
            InnerBuilder::Select(b) => Ok(InnerBuilder::Select(b.head())),
            InnerBuilder::Rpc(b) => Ok(InnerBuilder::Rpc(b.head())),
            _ => Err(type_error("head() is only supported on SELECT and RPC")),
        })
    }

    /// Omit `null`-valued properties from response objects (`Accept: ...;nulls=stripped`).
    #[wasm_bindgen(js_name = stripNulls)]
    pub fn strip_nulls(&self) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_modifier(
            Modifiable::strip_nulls,
            Modifiable::strip_nulls,
            Modifiable::strip_nulls,
            Modifiable::strip_nulls,
            Modifiable::strip_nulls,
            Modifiable::strip_nulls,
        )
    }

    /// Run a mutation or RPC inside a rolled-back transaction (dry run).
    pub fn rollback(&self) -> Result<WasmFilterBuilder, JsValue> {
        self.map_inner(|inner| match inner {
            InnerBuilder::Insert(b) => Ok(InnerBuilder::Insert(b.rollback())),
            InnerBuilder::Upsert(b) => Ok(InnerBuilder::Upsert(b.rollback())),
            InnerBuilder::Update(b) => Ok(InnerBuilder::Update(b.rollback())),
            InnerBuilder::Delete(b) => Ok(InnerBuilder::Delete(b.rollback())),
            InnerBuilder::Rpc(b) => Ok(InnerBuilder::Rpc(b.rollback())),
            InnerBuilder::Select(_) => Err(type_error(
                "rollback() is only supported on mutations and RPC",
            )),
        })
    }

    /// Limit the maximum number of rows an UPDATE, DELETE, or RPC may affect.
    #[wasm_bindgen(js_name = maxAffected)]
    pub fn max_affected(&self, max: f64) -> Result<WasmFilterBuilder, JsValue> {
        let max = js_number_to_i64(max, "maxAffected")?;
        if max < 0 {
            return Err(type_error("maxAffected must be a non-negative integer"));
        }
        let max = max as u64;
        self.map_inner(|inner| match inner {
            InnerBuilder::Update(b) => Ok(InnerBuilder::Update(b.max_affected(max))),
            InnerBuilder::Delete(b) => Ok(InnerBuilder::Delete(b.max_affected(max))),
            InnerBuilder::Rpc(b) => Ok(InnerBuilder::Rpc(b.max_affected(max))),
            _ => Err(type_error(
                "maxAffected() is only supported on UPDATE, DELETE, and RPC",
            )),
        })
    }

    /// Override the Postgres schema for this query.
    pub fn schema(&self, name: &str) -> Result<WasmFilterBuilder, JsValue> {
        self.map_inner(|inner| match inner {
            InnerBuilder::Select(b) => Ok(InnerBuilder::Select(b.schema(name))),
            InnerBuilder::Insert(b) => Ok(InnerBuilder::Insert(b.schema(name))),
            InnerBuilder::Upsert(b) => Ok(InnerBuilder::Upsert(b.schema(name))),
            InnerBuilder::Update(b) => Ok(InnerBuilder::Update(b.schema(name))),
            InnerBuilder::Delete(b) => Ok(InnerBuilder::Delete(b.schema(name))),
            InnerBuilder::Rpc(_) => Err(type_error("schema() is not supported on RPC builders")),
        })
    }

    /// Send this query once without retrying transient failures.
    #[wasm_bindgen(js_name = noRetry)]
    pub fn no_retry(&self) -> Result<WasmFilterBuilder, JsValue> {
        self.apply_modifier(
            Modifiable::no_retry,
            Modifiable::no_retry,
            Modifiable::no_retry,
            Modifiable::no_retry,
            Modifiable::no_retry,
            Modifiable::no_retry,
        )
    }

    /// Execute the query and resolve to `{ data, count, status }`.
    ///
    /// Rejects with a `PostgrestError` / `QueryBuilderError` on failure.
    #[wasm_bindgen(unchecked_return_type = "QueryResult<any>")]
    pub async fn execute(&self) -> Result<JsValue, JsValue> {
        let (inner, cardinality) = {
            let mut guard = self.state.borrow_mut();
            let inner = guard
                .builder
                .take()
                .ok_or_else(|| type_error("query has already been executed"))?;
            (inner, guard.cardinality)
        };

        let response = match inner {
            InnerBuilder::Select(b) => b.execute().await,
            InnerBuilder::Insert(b) => b.execute().await,
            InnerBuilder::Upsert(b) => b.execute().await,
            InnerBuilder::Update(b) => b.execute().await,
            InnerBuilder::Delete(b) => b.execute().await,
            InnerBuilder::Rpc(b) => b.execute().await,
        };

        let status = response.status as u16;
        let count = response.count;
        let data_json = match cardinality {
            Cardinality::Many => {
                let rows = response.into_result().map_err(js_err)?;
                serde_json::to_value(&rows).map_err(|e| type_error(&e.to_string()))?
            }
            Cardinality::Single => {
                let row = response.into_single().map_err(js_err)?;
                serde_json::to_value(&row).map_err(|e| type_error(&e.to_string()))?
            }
            Cardinality::MaybeSingle => {
                let row = response.into_maybe_single().map_err(js_err)?;
                serde_json::to_value(&row).map_err(|e| type_error(&e.to_string()))?
            }
        };

        to_js_value(&json!({
            "data": data_json,
            "count": count,
            "status": status,
        }))
    }
}

fn apply_order<M: Modifiable>(
    builder: M,
    column: &str,
    dir: OrderDirection,
    nulls: Option<NullsPosition>,
    referenced_table: Option<&str>,
) -> M {
    match (referenced_table, nulls) {
        (Some(table), Some(nulls)) => {
            builder.order_referenced_with_nulls(table, column, dir, nulls)
        }
        (Some(table), None) => builder.order_referenced(table, column, dir),
        (None, Some(nulls)) => builder.order_with_nulls(column, dir, nulls),
        (None, None) => builder.order(column, dir),
    }
}

fn apply_limit<M: Modifiable>(builder: M, count: i64, referenced_table: Option<&str>) -> M {
    match referenced_table {
        Some(table) => builder.limit_referenced(table, count),
        None => builder.limit(count),
    }
}

fn apply_range<M: Modifiable>(builder: M, from: i64, to: i64, referenced_table: Option<&str>) -> M {
    match referenced_table {
        Some(table) => builder.range_referenced(table, from, to),
        None => builder.range(from, to),
    }
}
