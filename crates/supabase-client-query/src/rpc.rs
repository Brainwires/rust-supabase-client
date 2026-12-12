use std::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

use supabase_client_core::{Row, SupabaseError, SupabaseResponse};

use crate::backend::QueryBackend;
use crate::filter::Filterable;
use crate::modifier::Modifiable;
use crate::sql::{validate_identifier, FilterCondition, ParamStore, SqlOperation, SqlParts};
#[cfg(feature = "direct-sql")]
use crate::sql::{CountOption, SqlParam};

/// HTTP method of a REST RPC call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RpcMethod {
    /// `POST` with the arguments as the JSON body (the default; works for
    /// every function).
    #[default]
    Post,
    /// `GET` with the arguments as query parameters (`STABLE` / `IMMUTABLE`
    /// functions only).
    Get,
    /// `HEAD`: like `GET` but returns no rows, only the count.
    Head,
}

/// State shared by [`RpcBuilder`] and [`TypedRpcBuilder`].
struct RpcCall {
    backend: QueryBackend,
    #[cfg_attr(not(feature = "direct-sql"), allow(dead_code))]
    schema: String,
    function: String,
    args: JsonValue,
    rollback: bool,
    method: RpcMethod,
    /// Filters and modifiers applied to the function's result (for
    /// set-returning functions). `table` is the function name.
    parts: SqlParts,
    /// Filter parameters; with direct SQL the named arguments come first.
    params: ParamStore,
    #[cfg(feature = "direct-sql")]
    named_params: Vec<(String, usize)>,
}

impl RpcCall {
    fn new(
        backend: QueryBackend,
        schema: String,
        function: String,
        args: JsonValue,
    ) -> Result<Self, SupabaseError> {
        validate_identifier(&function, "Function")?;

        #[allow(unused_mut)]
        let mut params = ParamStore::new();
        #[cfg(feature = "direct-sql")]
        let mut named_params = Vec::new();

        if let JsonValue::Object(ref map) = args {
            for (key, _value) in map {
                validate_identifier(key, "Parameter")?;
                #[cfg(feature = "direct-sql")]
                {
                    let idx = params.push(json_value_to_param(_value.clone()));
                    named_params.push((key.clone(), idx));
                }
            }
        } else if !args.is_null() {
            return Err(SupabaseError::query_builder(
                "RPC arguments must be a JSON object or null",
            ));
        }

        let parts = SqlParts::new(SqlOperation::Select, &schema, &function);
        Ok(Self {
            backend,
            schema,
            function,
            args,
            rollback: false,
            method: RpcMethod::Post,
            parts,
            params,
            #[cfg(feature = "direct-sql")]
            named_params,
        })
    }

    fn set_method(&mut self, method: RpcMethod) {
        self.method = method;
        self.parts.head = method == RpcMethod::Head;
    }

    #[cfg(feature = "direct-sql")]
    fn build_sql(&self) -> Result<String, SupabaseError> {
        validate_identifier(&self.schema, "Schema")?;
        validate_identifier(&self.function, "Function")?;

        let param_list: Vec<String> = self
            .named_params
            .iter()
            .map(|(name, idx)| format!("\"{}\" := ${}", name, idx))
            .collect();
        let call = format!(
            "\"{}\".\"{}\"({})",
            self.schema,
            self.function,
            param_list.join(", ")
        );
        self.parts.build_function_select(&call)
    }

    async fn execute_rest<T: DeserializeOwned + Send>(
        &self,
        http: &supabase_client_core::HttpClient,
        base_url: &str,
        api_key: &str,
        schema: &str,
        access_token: Option<&str>,
    ) -> SupabaseResponse<T> {
        let (url, headers, body) = match crate::postgrest::build_postgrest_rpc_request(
            base_url,
            &self.function,
            &self.args,
            self.rollback,
            self.method,
            &self.parts,
            &self.params,
        ) {
            Ok(r) => r,
            Err(e) => return SupabaseResponse::error(SupabaseError::QueryBuilder(e)),
        };
        let method = match self.method {
            RpcMethod::Post => reqwest::Method::POST,
            RpcMethod::Get => reqwest::Method::GET,
            RpcMethod::Head => reqwest::Method::HEAD,
        };
        crate::postgrest_execute::execute_rest_with_token(
            http,
            method,
            &url,
            headers,
            body,
            api_key,
            access_token,
            schema,
            &self.parts,
        )
        .await
    }

    async fn execute<T: DeserializeOwned + Send>(
        &self,
        convert: RowConverter,
    ) -> SupabaseResponse<T> {
        #[cfg(not(feature = "direct-sql"))]
        let () = convert;
        match &self.backend {
            QueryBackend::Rest {
                http,
                base_url,
                api_key,
                schema,
                access_token,
            } => {
                self.execute_rest(http, base_url, api_key, schema, access_token.as_deref())
                    .await
            }
            #[cfg(feature = "direct-sql")]
            QueryBackend::DirectSql { pool } => self.execute_direct(pool, convert).await,
        }
    }

    #[cfg(feature = "direct-sql")]
    async fn execute_direct<T: DeserializeOwned + Send>(
        &self,
        pool: &sqlx::PgPool,
        convert: RowConverter,
    ) -> SupabaseResponse<T> {
        let sql = match self.build_sql() {
            Ok(s) => s,
            Err(e) => return SupabaseResponse::error(e),
        };

        tracing::debug!(sql = %sql, "Executing RPC call");

        let args = match crate::execute::bind_params(&self.params) {
            Ok(a) => a,
            Err(e) => return SupabaseResponse::error(e),
        };

        // `AssertSqlSafe`: `build_sql` quotes the validated function name and
        // identifiers; the arguments and filter values are bound parameters.
        let sql = sqlx::AssertSqlSafe(sql);

        if self.parts.head {
            let query = sqlx::query_scalar_with::<_, i64, _>(sql, args);
            let result = if self.rollback {
                match pool.begin().await {
                    Ok(mut tx) => {
                        let r = query.fetch_one(&mut *tx).await;
                        rollback_tx(tx, r).await
                    }
                    Err(e) => Err(e),
                }
            } else {
                query.fetch_one(pool).await
            };
            return match result {
                Ok(n) => {
                    let mut resp = SupabaseResponse::ok(Vec::new());
                    resp.count = Some(n);
                    resp
                }
                Err(e) => SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
            };
        }

        let query = sqlx::query_with(sql, args);
        let result = if self.rollback {
            match pool.begin().await {
                Ok(mut tx) => {
                    let r = query.fetch_all(&mut *tx).await;
                    rollback_tx(tx, r).await
                }
                Err(e) => Err(e),
            }
        } else {
            query.fetch_all(pool).await
        };
        let rows = match result {
            Ok(rows) => rows,
            Err(e) => return SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
        };

        let mut objects = Vec::with_capacity(rows.len());
        for row in &rows {
            match convert(row) {
                Ok(obj) => objects.push(obj),
                Err(e) => return SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
            }
        }
        let window_count = crate::execute::take_window_count(&self.parts, &mut objects);

        let mut data = Vec::with_capacity(objects.len());
        for obj in objects {
            match serde_json::from_value::<T>(JsonValue::Object(obj)) {
                Ok(val) => data.push(val),
                Err(e) => {
                    return SupabaseResponse::error(SupabaseError::QueryBuilder(format!(
                        "Failed to deserialize row: {}",
                        e
                    )))
                }
            }
        }
        let mut resp = crate::execute::build_response(data, &self.parts);
        if resp.error.is_none() && self.parts.count == CountOption::Exact {
            resp.count = match window_count {
                Some(n) => Some(n),
                None if self.parts.offset.unwrap_or(0) <= 0 => Some(0),
                None => None,
            };
        }
        resp
    }
}

/// Convert a Postgres row into a JSON object (direct SQL only).
#[cfg(feature = "direct-sql")]
type RowConverter =
    fn(&sqlx::postgres::PgRow) -> Result<serde_json::Map<String, JsonValue>, sqlx::Error>;
#[cfg(not(feature = "direct-sql"))]
type RowConverter = ();

#[cfg(feature = "direct-sql")]
const DYNAMIC_ROWS: RowConverter = dynamic_row_to_map;
#[cfg(not(feature = "direct-sql"))]
const DYNAMIC_ROWS: RowConverter = ();
#[cfg(feature = "direct-sql")]
const TYPED_ROWS: RowConverter = typed_row_to_map;
#[cfg(not(feature = "direct-sql"))]
const TYPED_ROWS: RowConverter = ();

/// Row conversion of the untyped [`RpcBuilder`]: JSON, text, integer,
/// float and boolean columns; anything else becomes `null`.
#[cfg(feature = "direct-sql")]
fn dynamic_row_to_map(
    row: &sqlx::postgres::PgRow,
) -> Result<serde_json::Map<String, JsonValue>, sqlx::Error> {
    use sqlx::{Column, Row as PgRowTrait};
    let mut map = serde_json::Map::new();
    for col in row.columns() {
        let name = col.name();
        let value = if let Ok(v) = row.try_get::<JsonValue, _>(name) {
            v
        } else if let Ok(v) = row.try_get::<String, _>(name) {
            JsonValue::String(v)
        } else if let Ok(v) = row.try_get::<i64, _>(name) {
            JsonValue::Number(v.into())
        } else if let Ok(v) = row.try_get::<i32, _>(name) {
            JsonValue::Number(v.into())
        } else if let Ok(v) = row.try_get::<f64, _>(name) {
            serde_json::Number::from_f64(v)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null)
        } else if let Ok(v) = row.try_get::<bool, _>(name) {
            JsonValue::Bool(v)
        } else {
            JsonValue::Null
        };
        map.insert(name.to_string(), value);
    }
    Ok(map)
}

/// Row conversion of [`TypedRpcBuilder`]: through [`Row`]'s `FromRow`.
#[cfg(feature = "direct-sql")]
fn typed_row_to_map(
    row: &sqlx::postgres::PgRow,
) -> Result<serde_json::Map<String, JsonValue>, sqlx::Error> {
    use sqlx::FromRow;
    Ok(Row::from_row(row)?.into_inner().into_iter().collect())
}

/// Builder for RPC (function call) queries.
///
/// Implements [`Filterable`] and [`Modifiable`], so the result of a
/// set-returning function can be filtered, ordered and paginated
/// (`.rpc("list_cities", json!({}))?.eq("country", "NZ").limit(5)`). Over
/// REST these are sent as query parameters on the `rpc/<function>` URL; with
/// direct SQL they become `SELECT * FROM fn(...) WHERE ... ORDER BY ...`.
pub struct RpcBuilder {
    call: RpcCall,
}

impl Filterable for RpcBuilder {
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition> {
        &mut self.call.parts.filters
    }
    fn params_mut(&mut self) -> &mut ParamStore {
        &mut self.call.params
    }
}

impl Modifiable for RpcBuilder {
    fn parts_mut(&mut self) -> &mut SqlParts {
        &mut self.call.parts
    }
}

impl RpcBuilder {
    /// Create a builder that calls the Postgres function `function` in `schema` with named arguments `args` (a JSON object, or `null` for none).
    ///
    /// Returns an error if the function name is not a valid identifier (or an argument name is not), or `args` is neither an object nor `null`.
    pub fn new(
        backend: QueryBackend,
        schema: String,
        function: String,
        args: JsonValue,
    ) -> Result<Self, SupabaseError> {
        Ok(Self {
            call: RpcCall::new(backend, schema, function, args)?,
        })
    }

    /// Run the RPC call inside a transaction that is rolled back.
    /// Useful for testing or dry-run scenarios.
    ///
    /// With the REST backend this sends `Prefer: tx=rollback,handling=strict`,
    /// so PostgREST rejects the call (instead of committing it) when the
    /// server does not allow the transaction override. With the direct-SQL
    /// backend the call runs inside `BEGIN` ... `ROLLBACK`.
    pub fn rollback(mut self) -> Self {
        self.call.rollback = true;
        self
    }

    /// Run the call as a signed-in user. See
    /// [`QueryBuilder::access_token`](crate::QueryBuilder::access_token).
    pub fn access_token(mut self, access_token: &str) -> Self {
        self.call
            .backend
            .set_access_token(Some(access_token.into()));
        self
    }

    /// Call the function with `GET`, sending the arguments as query
    /// parameters (postgrest-js `{ get: true }`). Only `STABLE` and
    /// `IMMUTABLE` functions can be called this way; `null` arguments are
    /// left out. No effect with direct SQL.
    pub fn get(mut self) -> Self {
        self.call.set_method(RpcMethod::Get);
        self
    }

    /// Call the function with `HEAD`: no rows are returned, only the count
    /// (exact unless [`count_option`](Modifiable::count_option) chose
    /// another). With direct SQL this runs `SELECT count(*) FROM fn(...)`.
    pub fn head(mut self) -> Self {
        self.call.set_method(RpcMethod::Head);
        self
    }

    /// Select (and, over REST, embed) columns of the function's result:
    /// `select=` over REST, a plain column list with direct SQL.
    pub fn select(mut self, columns: &str) -> Self {
        self.call.parts.select_columns = crate::builder::select_list(columns);
        self
    }

    /// Execute the RPC call and return dynamic rows.
    pub async fn execute(self) -> SupabaseResponse<Row> {
        self.call.execute(DYNAMIC_ROWS).await
    }
}

/// Typed RPC builder that deserializes results into `T`.
///
/// Implements [`Filterable`] and [`Modifiable`] like [`RpcBuilder`].
pub struct TypedRpcBuilder<T> {
    call: RpcCall,
    _marker: PhantomData<T>,
}

impl<T> Filterable for TypedRpcBuilder<T> {
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition> {
        &mut self.call.parts.filters
    }
    fn params_mut(&mut self) -> &mut ParamStore {
        &mut self.call.params
    }
}

impl<T> Modifiable for TypedRpcBuilder<T> {
    fn parts_mut(&mut self) -> &mut SqlParts {
        &mut self.call.parts
    }
}

impl<T> TypedRpcBuilder<T>
where
    T: DeserializeOwned + Send,
{
    /// Create a builder that calls the Postgres function `function` in `schema` with named arguments `args` (a JSON object, or `null` for none), deserializing the result into `T`.
    ///
    /// Returns an error if the function name is not a valid identifier (or an argument name is not), or `args` is neither an object nor `null`.
    pub fn new(
        backend: QueryBackend,
        schema: String,
        function: String,
        args: JsonValue,
    ) -> Result<Self, SupabaseError> {
        Ok(Self {
            call: RpcCall::new(backend, schema, function, args)?,
            _marker: PhantomData,
        })
    }

    /// Run the RPC call inside a transaction that is rolled back.
    /// See [`RpcBuilder::rollback`].
    pub fn rollback(mut self) -> Self {
        self.call.rollback = true;
        self
    }

    /// Run the call as a signed-in user. See
    /// [`QueryBuilder::access_token`](crate::QueryBuilder::access_token).
    pub fn access_token(mut self, access_token: &str) -> Self {
        self.call
            .backend
            .set_access_token(Some(access_token.into()));
        self
    }

    /// Call the function with `GET`. See [`RpcBuilder::get`].
    pub fn get(mut self) -> Self {
        self.call.set_method(RpcMethod::Get);
        self
    }

    /// Call the function with `HEAD` (count only). See [`RpcBuilder::head`].
    pub fn head(mut self) -> Self {
        self.call.set_method(RpcMethod::Head);
        self
    }

    /// Select columns of the result. See [`RpcBuilder::select`].
    pub fn select(mut self, columns: &str) -> Self {
        self.call.parts.select_columns = crate::builder::select_list(columns);
        self
    }

    /// Execute the typed RPC call.
    pub async fn execute(self) -> SupabaseResponse<T> {
        self.call.execute(TYPED_ROWS).await
    }
}

/// Roll back a `rollback()` RPC transaction, keeping the call's own error
/// when there is one.
#[cfg(feature = "direct-sql")]
async fn rollback_tx<R>(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    result: Result<R, sqlx::Error>,
) -> Result<R, sqlx::Error> {
    let rolled_back = tx.rollback().await;
    let value = result?;
    rolled_back?;
    Ok(value)
}

#[cfg(feature = "direct-sql")]
fn json_value_to_param(value: JsonValue) -> SqlParam {
    match value {
        JsonValue::Null => SqlParam::Null,
        JsonValue::Bool(b) => SqlParam::Bool(b),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
                    SqlParam::I32(i as i32)
                } else {
                    SqlParam::I64(i)
                }
            } else if let Some(f) = n.as_f64() {
                SqlParam::F64(f)
            } else {
                SqlParam::Text(n.to_string())
            }
        }
        JsonValue::String(s) => SqlParam::Text(s),
        other => SqlParam::Json(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::OrderDirection;
    use serde_json::json;
    use std::sync::Arc;

    fn rest() -> QueryBackend {
        QueryBackend::Rest {
            http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
            base_url: Arc::from("http://localhost"),
            api_key: Arc::from("key"),
            access_token: None,
            schema: "public".to_string(),
        }
    }

    fn build(b: &RpcBuilder) -> (String, reqwest::header::HeaderMap, Option<JsonValue>) {
        crate::postgrest::build_postgrest_rpc_request(
            "http://localhost",
            &b.call.function,
            &b.call.args,
            b.call.rollback,
            b.call.method,
            &b.call.parts,
            &b.call.params,
        )
        .unwrap()
    }

    #[test]
    fn test_rpc_post_with_filters_and_modifiers() {
        let b = RpcBuilder::new(rest(), "public".into(), "list".into(), json!({"a": 1}))
            .unwrap()
            .eq("country", "NZ")
            .order("name", OrderDirection::Descending)
            .range(10, 19)
            .count();
        let (url, headers, body) = build(&b);
        assert_eq!(
            url,
            "http://localhost/rest/v1/rpc/list?country=eq.NZ&order=name.desc&limit=10&offset=10"
        );
        assert_eq!(headers.get("Prefer").unwrap(), "count=exact");
        assert_eq!(body, Some(json!({"a": 1})));
    }

    #[test]
    fn test_rpc_get_sends_args_as_query_params() {
        let b = RpcBuilder::new(
            rest(),
            "public".into(),
            "search".into(),
            json!({"q": "a&b", "ids": [1, 2], "tags": ["x,y"], "skip": null}),
        )
        .unwrap()
        .get()
        .select("id,name");
        let (url, headers, body) = build(&b);
        assert!(body.is_none());
        assert!(headers.get("Content-Type").is_none());
        assert!(
            url.starts_with("http://localhost/rest/v1/rpc/search?"),
            "{url}"
        );
        assert!(url.contains("q=a%26b"), "{url}");
        assert!(url.contains("ids=%7B1%2C2%7D"), "{url}");
        assert!(url.contains("tags=%7B%22x%2Cy%22%7D"), "{url}");
        assert!(!url.contains("skip"), "{url}");
        assert!(url.contains("select=id,name"), "{url}");
    }

    #[test]
    fn test_rpc_head_counts_with_chosen_option() {
        let b = RpcBuilder::new(rest(), "public".into(), "f".into(), json!({}))
            .unwrap()
            .head();
        assert!(b.call.parts.head);
        let (_, headers, body) = build(&b);
        assert!(body.is_none());
        assert_eq!(headers.get("Prefer").unwrap(), "count=exact");

        let b = b.count_option(crate::sql::CountOption::Planned).rollback();
        let (_, headers, _) = build(&b);
        assert_eq!(
            headers.get("Prefer").unwrap(),
            "tx=rollback,handling=strict,count=planned"
        );
    }

    #[test]
    fn test_rpc_invalid_filter_is_an_error() {
        let b = RpcBuilder::new(rest(), "public".into(), "f".into(), json!({}))
            .unwrap()
            .eq("bad;", 1);
        assert!(crate::postgrest::build_postgrest_rpc_request(
            "http://localhost",
            "f",
            &json!({}),
            false,
            RpcMethod::Post,
            &b.call.parts,
            &b.call.params,
        )
        .is_err());
    }

    #[cfg(feature = "direct-sql")]
    #[test]
    fn test_rpc_named_params_are_indexed_before_filters() {
        let args = json!({"zeta": "z", "alpha": 1, "mid": null, "big": 5_000_000_000i64});
        let b = RpcBuilder::new(rest(), "public".into(), "f".into(), args.clone())
            .unwrap()
            .eq("col", "filter-value");
        let call = &b.call;
        // One param per argument, numbered 1..=n, then the filter's.
        assert_eq!(call.named_params.len(), 4);
        let mut idx: Vec<usize> = call.named_params.iter().map(|(_, i)| *i).collect();
        idx.sort_unstable();
        assert_eq!(idx, vec![1, 2, 3, 4]);
        assert_eq!(call.params.params().len(), 5);
        let sql = call.build_sql().unwrap();
        for (name, i) in &call.named_params {
            // Each placeholder carries its own argument's value.
            let expected = json_value_to_param(args[name.as_str()].clone());
            assert_eq!(
                format!("{:?}", call.params.get(i - 1).unwrap()),
                format!("{expected:?}"),
                "{name}"
            );
            assert!(sql.contains(&format!("\"{name}\" := ${i}")), "{sql}");
        }
        assert!(sql.ends_with("WHERE \"col\" = $5"), "{sql}");
        assert!(matches!(call.params.get(4), Some(SqlParam::Text(t)) if t == "filter-value"));
        assert!(matches!(
            json_value_to_param(json!(5_000_000_000i64)),
            SqlParam::I64(5_000_000_000)
        ));

        // No / null arguments: no named params, filters start at $1.
        let b = RpcBuilder::new(rest(), "public".into(), "f".into(), JsonValue::Null)
            .unwrap()
            .eq("col", 1);
        assert!(b.call.named_params.is_empty());
        assert_eq!(
            b.call.build_sql().unwrap(),
            "SELECT * FROM \"public\".\"f\"() WHERE \"col\" = $1"
        );
    }

    #[test]
    fn test_rpc_rejects_bad_names_and_non_object_args() {
        assert!(RpcBuilder::new(rest(), "public".into(), "f".into(), json!({"a\"b": 1})).is_err());
        assert!(RpcBuilder::new(rest(), "public".into(), "f".into(), json!({"a\nb": 1})).is_err());
        assert!(RpcBuilder::new(rest(), "public".into(), "f;x".into(), json!({})).is_err());
        assert!(RpcBuilder::new(rest(), "public".into(), "f/*x*/".into(), json!({})).is_err());
        for args in [json!([1, 2]), json!("a"), json!(1), json!(true)] {
            assert!(
                RpcBuilder::new(rest(), "public".into(), "f".into(), args.clone()).is_err(),
                "{args}"
            );
        }
    }

    #[cfg(feature = "direct-sql")]
    #[test]
    fn test_rpc_direct_sql_applies_filters_after_args() {
        let b = RpcBuilder::new(rest(), "public".into(), "f".into(), json!({"a": 1}))
            .unwrap()
            .gt("x", 5)
            .order("x", OrderDirection::Ascending)
            .limit(3);
        assert_eq!(
            b.call.build_sql().unwrap(),
            "SELECT * FROM \"public\".\"f\"(\"a\" := $1) WHERE \"x\" > $2 ORDER BY \"x\" ASC LIMIT 3"
        );
        let b = RpcBuilder::new(rest(), "public".into(), "f".into(), json!({}))
            .unwrap()
            .head();
        assert_eq!(
            b.call.build_sql().unwrap(),
            "SELECT count(*) FROM \"public\".\"f\"()"
        );
    }
}
