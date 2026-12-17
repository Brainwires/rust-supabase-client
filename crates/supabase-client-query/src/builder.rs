use std::marker::PhantomData;

use serde_json::Value as JsonValue;

use supabase_client_core::Row;

use crate::backend::QueryBackend;
use crate::delete::DeleteBuilder;
use crate::insert::InsertBuilder;
use crate::select::SelectBuilder;
use crate::sql::{ParamStore, SqlOperation, SqlParts};
use crate::table::{Table, TableInsert, TableUpdate};
use crate::update::UpdateBuilder;
use crate::upsert::UpsertBuilder;

/// Entry point query builder created by `client.from("table")`.
///
/// Call `.select()`, `.insert()`, `.update()`, `.delete()`, or `.upsert()` to
/// specialize into the appropriate builder type.
pub struct QueryBuilder {
    backend: QueryBackend,
    schema: String,
    table: String,
}

impl QueryBuilder {
    /// Create a builder for `table` in `schema` on the given backend.
    pub fn new(backend: QueryBackend, schema: String, table: String) -> Self {
        Self {
            backend,
            schema,
            table,
        }
    }

    /// Run this query as a signed-in user: send `Authorization: Bearer
    /// <access_token>` (with `apikey: <api key>`) so PostgREST applies row
    /// level security for that user instead of the `anon` role.
    ///
    /// A global `Authorization` header set with `ClientBuilder::header`
    /// takes precedence over the access token, as in supabase-js.
    ///
    /// Ignored by the direct-SQL backend.
    pub fn access_token(mut self, access_token: &str) -> Self {
        self.backend.set_access_token(Some(access_token.into()));
        self
    }

    /// Start a SELECT query.
    /// Pass column expressions like "name, country_id" or "*".
    ///
    /// With the REST backend the full PostgREST select syntax (embedded
    /// resources, aliases, casts) is passed through. With the direct-SQL
    /// backend only `*` and a list of plain column names are accepted;
    /// anything else makes `execute()` return an error.
    pub fn select(self, columns: &str) -> SelectBuilder<Row> {
        let mut parts = SqlParts::new(SqlOperation::Select, &self.schema, &self.table);
        parts.select_columns = select_list(columns);

        SelectBuilder {
            backend: self.backend,
            parts,
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    /// Start an INSERT query with a single row.
    pub fn insert(self, row: Row) -> InsertBuilder<Row> {
        let mut parts = SqlParts::new(SqlOperation::Insert, &self.schema, &self.table);
        let mut params = ParamStore::new();

        let mut entries: Vec<_> = row.into_inner().into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (col, val) in entries {
            let idx = params.push(json_to_sql_param(val));
            parts.set_clauses.push((col, idx));
        }

        InsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start an INSERT query with multiple rows.
    ///
    /// The inserted columns are the union of the keys of all rows (in
    /// first-seen order; sent as PostgREST `columns=`). A key missing from a
    /// row is inserted as NULL, or as the column default after
    /// [`InsertBuilder::default_to_null(false)`](InsertBuilder::default_to_null).
    pub fn insert_many(self, rows: Vec<Row>) -> InsertBuilder<Row> {
        let mut parts = SqlParts::new(SqlOperation::Insert, &self.schema, &self.table);
        let mut params = ParamStore::new();
        push_many_rows(&mut parts, &mut params, rows);

        InsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start an UPDATE query.
    pub fn update(self, row: Row) -> UpdateBuilder<Row> {
        let mut parts = SqlParts::new(SqlOperation::Update, &self.schema, &self.table);
        let mut params = ParamStore::new();

        let mut entries: Vec<_> = row.into_inner().into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (col, val) in entries {
            let idx = params.push(json_to_sql_param(val));
            parts.set_clauses.push((col, idx));
        }

        UpdateBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a DELETE query.
    pub fn delete(self) -> DeleteBuilder<Row> {
        let parts = SqlParts::new(SqlOperation::Delete, &self.schema, &self.table);
        DeleteBuilder {
            backend: self.backend,
            parts,
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    /// Start an UPSERT (INSERT ... ON CONFLICT DO UPDATE) query with a single row.
    pub fn upsert(self, row: Row) -> UpsertBuilder<Row> {
        let mut parts = SqlParts::new(SqlOperation::Upsert, &self.schema, &self.table);
        let mut params = ParamStore::new();

        let mut entries: Vec<_> = row.into_inner().into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (col, val) in entries {
            let idx = params.push(json_to_sql_param(val));
            parts.set_clauses.push((col, idx));
        }

        UpsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start an UPSERT query with multiple rows. Columns are the union of
    /// the keys of all rows, as for [`insert_many`](Self::insert_many).
    pub fn upsert_many(self, rows: Vec<Row>) -> UpsertBuilder<Row> {
        let mut parts = SqlParts::new(SqlOperation::Upsert, &self.schema, &self.table);
        let mut params = ParamStore::new();
        push_many_rows(&mut parts, &mut params, rows);

        UpsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }
}

/// Entry point for typed queries created by `client.from_typed::<T>()`.
pub struct TypedQueryBuilder<T: Table> {
    backend: QueryBackend,
    schema: String,
    _marker: PhantomData<T>,
}

impl<T: Table> TypedQueryBuilder<T> {
    /// Create a typed builder for the table `T` in `schema` on the given backend.
    pub fn new(backend: QueryBackend, schema: String) -> Self {
        Self {
            backend,
            schema,
            _marker: PhantomData,
        }
    }

    /// Run this query as a signed-in user. See [`QueryBuilder::access_token`].
    pub fn access_token(mut self, access_token: &str) -> Self {
        self.backend.set_access_token(Some(access_token.into()));
        self
    }

    /// Start a typed SELECT query (selects all columns by default).
    pub fn select(self) -> SelectBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Select, &self.schema, T::table_name());
        parts.typed_api = true;
        SelectBuilder {
            backend: self.backend,
            parts,
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    /// Start a typed SELECT with specific columns.
    pub fn select_columns(self, columns: &str) -> SelectBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Select, &self.schema, T::table_name());
        parts.typed_api = true;
        parts.select_columns = select_list(columns);
        SelectBuilder {
            backend: self.backend,
            parts,
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    /// Start a typed INSERT from a struct instance.
    pub fn insert(self, value: &T) -> InsertBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Insert, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();

        let columns = T::insertable_columns();
        let values = value.bind_insert();

        for (col, val) in columns.iter().zip(values) {
            let idx = params.push(val);
            parts.set_clauses.push((col.to_string(), idx));
        }

        InsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a typed UPDATE from a struct instance (updates non-PK columns).
    pub fn update(self, value: &T) -> UpdateBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Update, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();

        // SET clauses: the updatable columns (non-PK, not auto-generated or
        // read-only), in the order of `bind_update()`
        let pk_cols = T::primary_key_columns();
        let update_cols = T::updatable_columns();
        let update_vals = value.bind_update();

        for (col, val) in update_cols.iter().zip(update_vals) {
            let idx = params.push(val);
            parts.set_clauses.push((col.to_string(), idx));
        }

        // WHERE clause: primary key match. Without a primary key there is no
        // WHERE clause at all and the UPDATE would rewrite every row, so record
        // an error that `execute()` returns instead.
        let pk_vals = value.bind_primary_key();
        if pk_cols.is_empty() || pk_vals.len() != pk_cols.len() {
            parts
                .filters
                .push(crate::sql::FilterCondition::Invalid(format!(
                    "Typed update on {:?} needs a primary key (mark a field with #[primary_key]); \
                 refusing to update without a WHERE clause",
                    T::table_name()
                )));
        }
        for (col, val) in pk_cols.iter().zip(pk_vals) {
            let idx = params.push(val);
            parts.filters.push(crate::sql::FilterCondition::Comparison {
                column: col.to_string(),
                operator: crate::sql::FilterOperator::Eq,
                param_index: idx,
            });
        }

        UpdateBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a typed DELETE.
    pub fn delete(self) -> DeleteBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Delete, &self.schema, T::table_name());
        parts.typed_api = true;
        DeleteBuilder {
            backend: self.backend,
            parts,
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    /// Start a typed UPSERT from a struct instance.
    pub fn upsert(self, value: &T) -> UpsertBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Upsert, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();

        let pk_cols = T::primary_key_columns();
        let insertable_cols = T::insertable_columns();

        // First add PK columns
        let pk_vals = value.bind_primary_key();
        for (col, val) in pk_cols.iter().zip(pk_vals) {
            let idx = params.push(val);
            parts.set_clauses.push((col.to_string(), idx));
        }

        // Then add insertable columns. A primary key that is not
        // auto-generated is also insertable; it was added above, so skip it
        // here instead of sending the column twice.
        let insert_vals = value.bind_insert();
        for (col, val) in insertable_cols.iter().zip(insert_vals) {
            if pk_cols.contains(col) {
                continue;
            }
            let idx = params.push(val);
            parts.set_clauses.push((col.to_string(), idx));
        }

        parts.conflict_columns = pk_cols.iter().map(|c| c.to_string()).collect();

        UpsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a typed INSERT from a dedicated [`TableInsert<T>`] payload struct
    /// (e.g. a generated `CityInsert` struct with optional defaulted columns
    /// and [`ServerTime`](crate::ServerTime) fields).
    pub fn insert_values<I: TableInsert<T>>(self, value: &I) -> InsertBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Insert, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();
        push_serializable_object(&mut parts, &mut params, value, "insert_values");

        InsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a typed multi-row INSERT from a slice of [`TableInsert<T>`] structs.
    pub fn insert_values_many<I: TableInsert<T>>(self, values: &[I]) -> InsertBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Insert, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();
        let mut rows = Vec::with_capacity(values.len());
        for value in values {
            match serialize_to_row(value, "insert_values_many") {
                Ok(row) => rows.push(row),
                Err(msg) => {
                    parts
                        .filters
                        .push(crate::sql::FilterCondition::Invalid(msg));
                    break;
                }
            }
        }
        if parts.first_invalid().is_none() {
            push_many_rows(&mut parts, &mut params, rows);
        }

        InsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a typed partial UPDATE from a dedicated [`TableUpdate<T>`] patch struct
    /// (e.g. a generated `CityUpdate` struct with optional fields and
    /// [`ServerTime`](crate::ServerTime) fields).
    ///
    /// Chain `.eq(cities::id, ...)` (or any filter) to select the target rows.
    pub fn update_values<U: TableUpdate<T>>(self, value: &U) -> UpdateBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Update, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();
        push_serializable_object(&mut parts, &mut params, value, "update_values");

        UpdateBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }

    /// Start a typed UPSERT from a dedicated [`TableInsert<T>`] payload struct.
    pub fn upsert_values<I: TableInsert<T>>(self, value: &I) -> UpsertBuilder<T> {
        let mut parts = SqlParts::new(SqlOperation::Upsert, &self.schema, T::table_name());
        parts.typed_api = true;
        let mut params = ParamStore::new();
        push_serializable_object(&mut parts, &mut params, value, "upsert_values");
        parts.conflict_columns = T::primary_key_columns()
            .iter()
            .map(|c| c.to_string())
            .collect();

        UpsertBuilder {
            backend: self.backend,
            parts,
            params,
            _marker: PhantomData,
        }
    }
}

fn serialize_to_row<S: serde::Serialize>(value: &S, op: &str) -> Result<Row, String> {
    let json = serde_json::to_value(value)
        .map_err(|e| format!("Failed to serialize payload in {op}: {e}"))?;
    match json {
        JsonValue::Object(map) => {
            let mut row = Row::new();
            for (k, v) in map {
                row.set(k, v);
            }
            Ok(row)
        }
        other => Err(format!(
            "Payload in {op} must serialize to a JSON object, got {}",
            other
        )),
    }
}

fn push_serializable_object<S: serde::Serialize>(
    parts: &mut SqlParts,
    params: &mut ParamStore,
    value: &S,
    op: &str,
) {
    match serialize_to_row(value, op) {
        Ok(row) => {
            let mut entries: Vec<_> = row.into_inner().into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (col, val) in entries {
                let idx = params.push(json_to_sql_param(val));
                parts.set_clauses.push((col, idx));
            }
        }
        Err(msg) => {
            parts
                .filters
                .push(crate::sql::FilterCondition::Invalid(msg));
        }
    }
}

/// Normalize a `select(...)` column list: `None` for all columns (`*` or
/// empty), otherwise the list as given (trimmed). PostgREST select syntax
/// (embeds, aliases, casts) is kept intact; the REST builder strips
/// whitespace and the direct-SQL generator validates and quotes plain
/// column names.
pub(crate) fn select_list(columns: &str) -> Option<String> {
    let columns = columns.trim();
    if columns.is_empty() || columns == "*" {
        None
    } else {
        Some(columns.to_string())
    }
}

/// Like [`select_list`] for a mutation's returned columns: `*` when empty.
pub(crate) fn returning_list(columns: &str) -> String {
    select_list(columns).unwrap_or_else(|| "*".to_string())
}

/// Add the rows of a bulk insert/upsert. Each row keeps only its own keys
/// (sorted); the column list is their union (see `SqlParts::insert_columns`).
fn push_many_rows(parts: &mut SqlParts, params: &mut ParamStore, rows: Vec<Row>) {
    for row in rows {
        let mut entries: Vec<_> = row.into_inner().into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let row_pairs = entries
            .into_iter()
            .map(|(col, val)| {
                let idx = params.push(json_to_sql_param(val));
                (col, idx)
            })
            .collect();
        parts.many_rows.push(row_pairs);
    }
}

/// Convert a serde_json::Value into an SqlParam (visible for testing).
fn json_to_sql_param(value: JsonValue) -> crate::sql::SqlParam {
    match value {
        JsonValue::Null => crate::sql::SqlParam::Null,
        JsonValue::Bool(b) => crate::sql::SqlParam::Bool(b),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
                    crate::sql::SqlParam::I32(i as i32)
                } else {
                    crate::sql::SqlParam::I64(i)
                }
            } else if let Some(f) = n.as_f64() {
                crate::sql::SqlParam::F64(f)
            } else {
                crate::sql::SqlParam::Text(n.to_string())
            }
        }
        JsonValue::String(s) => {
            // Try to parse as UUID
            if let Ok(uuid) = uuid::Uuid::parse_str(&s) {
                crate::sql::SqlParam::Uuid(uuid)
            } else {
                crate::sql::SqlParam::Text(s)
            }
        }
        other => crate::sql::SqlParam::Json(other),
    }
}

#[cfg(test)]
#[allow(clippy::approx_constant)]
mod tests {
    use super::*;
    use crate::backend::QueryBackend;
    use crate::sql::*;
    use serde_json::json;
    use std::sync::Arc;
    use supabase_client_core::Row;

    fn make_backend() -> QueryBackend {
        QueryBackend::Rest {
            http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
            base_url: Arc::from("http://localhost"),
            api_key: Arc::from("key"),
            access_token: None,
            schema: "public".to_string(),
        }
    }

    fn make_query_builder() -> QueryBuilder {
        QueryBuilder::new(make_backend(), "public".to_string(), "test".to_string())
    }

    // ---- select() ----

    #[test]
    fn test_select_star() {
        let builder = make_query_builder().select("*");
        assert!(builder.parts.select_columns.is_none());
    }

    #[test]
    fn test_select_empty() {
        let builder = make_query_builder().select("");
        assert!(builder.parts.select_columns.is_none());
    }

    #[test]
    fn test_select_named_columns() {
        let builder = make_query_builder().select("name, age");
        let cols = builder.parts.select_columns.unwrap();
        assert_eq!(cols, "name, age");
    }

    #[test]
    fn test_select_count_expression_passes_through() {
        let builder = make_query_builder().select("count(*)");
        let cols = builder.parts.select_columns.unwrap();
        assert_eq!(cols, "count(*)");
    }

    #[test]
    fn test_select_quoted_column_passes_through() {
        let builder = make_query_builder().select("\"my_col\"");
        let cols = builder.parts.select_columns.unwrap();
        // Contains quote, passed through unchanged
        assert_eq!(cols, "\"my_col\"");
    }

    // ---- insert() ----

    #[test]
    fn test_insert_sets_up_clauses() {
        let mut row = Row::new();
        row.set("name", json!("Alice"));
        row.set("age", json!(30));

        let builder = make_query_builder().insert(row);
        assert_eq!(builder.parts.operation, SqlOperation::Insert);
        assert_eq!(builder.parts.set_clauses.len(), 2);
        // Sorted by column name: "age" before "name"
        assert_eq!(builder.parts.set_clauses[0].0, "age");
        assert_eq!(builder.parts.set_clauses[1].0, "name");
    }

    // ---- insert_many() ----

    #[test]
    fn test_insert_many_sets_up_many_rows() {
        let mut row1 = Row::new();
        row1.set("name", json!("Alice"));
        row1.set("age", json!(30));

        let mut row2 = Row::new();
        row2.set("name", json!("Bob"));
        row2.set("age", json!(25));

        let builder = make_query_builder().insert_many(vec![row1, row2]);
        assert_eq!(builder.parts.operation, SqlOperation::Insert);
        assert_eq!(builder.parts.many_rows.len(), 2);
        // Each row should have 2 column entries
        assert_eq!(builder.parts.many_rows[0].len(), 2);
        assert_eq!(builder.parts.many_rows[1].len(), 2);
    }

    #[test]
    fn test_insert_many_empty() {
        let builder = make_query_builder().insert_many(vec![]);
        assert!(builder.parts.many_rows.is_empty());
    }

    // ---- delete() ----

    #[test]
    fn test_delete_creates_builder() {
        let builder = make_query_builder().delete();
        assert_eq!(builder.parts.operation, SqlOperation::Delete);
        assert!(builder.params.is_empty());
        assert!(builder.parts.filters.is_empty());
    }

    // ---- update() ----

    #[test]
    fn test_update_sets_up_clauses() {
        let mut row = Row::new();
        row.set("name", json!("Updated"));

        let builder = make_query_builder().update(row);
        assert_eq!(builder.parts.operation, SqlOperation::Update);
        assert_eq!(builder.parts.set_clauses.len(), 1);
        assert_eq!(builder.parts.set_clauses[0].0, "name");
    }

    // ---- upsert() ----

    #[test]
    fn test_upsert_sets_up_clauses() {
        let mut row = Row::new();
        row.set("id", json!(1));
        row.set("name", json!("Alice"));

        let builder = make_query_builder().upsert(row);
        assert_eq!(builder.parts.operation, SqlOperation::Upsert);
        assert_eq!(builder.parts.set_clauses.len(), 2);
    }

    // ---- upsert_many() ----

    #[test]
    fn test_upsert_many_sets_up_many_rows() {
        let mut row1 = Row::new();
        row1.set("id", json!(1));
        row1.set("name", json!("Alice"));

        let mut row2 = Row::new();
        row2.set("id", json!(2));
        row2.set("name", json!("Bob"));

        let builder = make_query_builder().upsert_many(vec![row1, row2]);
        assert_eq!(builder.parts.operation, SqlOperation::Upsert);
        assert_eq!(builder.parts.many_rows.len(), 2);
    }

    // ---- json_to_sql_param (tested through insert) ----

    #[test]
    fn test_json_to_sql_param_null() {
        let param = json_to_sql_param(json!(null));
        assert!(matches!(param, SqlParam::Null));
    }

    #[test]
    fn test_json_to_sql_param_bool() {
        let param = json_to_sql_param(json!(true));
        assert!(matches!(param, SqlParam::Bool(true)));
        let param = json_to_sql_param(json!(false));
        assert!(matches!(param, SqlParam::Bool(false)));
    }

    #[test]
    fn test_json_to_sql_param_int_small() {
        // Small integer fits in i32
        let param = json_to_sql_param(json!(42));
        assert!(matches!(param, SqlParam::I32(42)));
    }

    #[test]
    fn test_json_to_sql_param_int_large() {
        // Large integer that exceeds i32 range
        let big = i64::MAX;
        let param = json_to_sql_param(json!(big));
        assert!(matches!(param, SqlParam::I64(_)));
    }

    #[test]
    fn test_json_to_sql_param_float() {
        let param = json_to_sql_param(json!(3.14));
        match param {
            SqlParam::F64(v) => assert!((v - 3.14).abs() < 0.001),
            _ => panic!("expected F64"),
        }
    }

    #[test]
    fn test_json_to_sql_param_string() {
        let param = json_to_sql_param(json!("hello world"));
        match param {
            SqlParam::Text(s) => assert_eq!(s, "hello world"),
            _ => panic!("expected Text"),
        }
    }

    #[test]
    fn test_json_to_sql_param_uuid_string() {
        let param = json_to_sql_param(json!("550e8400-e29b-41d4-a716-446655440000"));
        match param {
            SqlParam::Uuid(u) => assert_eq!(u.to_string(), "550e8400-e29b-41d4-a716-446655440000"),
            _ => panic!("expected Uuid, got {:?}", param),
        }
    }

    #[test]
    fn test_json_to_sql_param_json_object() {
        let param = json_to_sql_param(json!({"key": "value"}));
        assert!(matches!(param, SqlParam::Json(_)));
    }

    #[test]
    fn test_json_to_sql_param_json_array() {
        let param = json_to_sql_param(json!([1, 2, 3]));
        assert!(matches!(param, SqlParam::Json(_)));
    }

    // ---- TypedQueryBuilder ----

    // Minimal Table implementation for testing
    #[derive(Debug, Clone, serde::Deserialize)]
    struct TestTable {
        id: i32,
        name: String,
    }

    impl crate::table::Table for TestTable {
        fn table_name() -> &'static str {
            "test_table"
        }

        fn primary_key_columns() -> &'static [&'static str] {
            &["id"]
        }

        fn column_names() -> &'static [&'static str] {
            &["id", "name"]
        }

        fn insertable_columns() -> &'static [&'static str] {
            &["name"]
        }

        fn field_to_column(field: &str) -> Option<&'static str> {
            match field {
                "id" => Some("id"),
                "name" => Some("name"),
                _ => None,
            }
        }

        fn column_to_field(column: &str) -> Option<&'static str> {
            match column {
                "id" => Some("id"),
                "name" => Some("name"),
                _ => None,
            }
        }

        fn bind_insert(&self) -> Vec<SqlParam> {
            vec![SqlParam::Text(self.name.clone())]
        }

        fn bind_update(&self) -> Vec<SqlParam> {
            vec![SqlParam::Text(self.name.clone())]
        }

        fn bind_primary_key(&self) -> Vec<SqlParam> {
            vec![SqlParam::I32(self.id)]
        }
    }

    #[test]
    fn test_typed_query_builder_select() {
        let typed_builder: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".to_string());
        let select_builder = typed_builder.select();
        assert_eq!(select_builder.parts.table, "test_table");
        assert!(select_builder.parts.select_columns.is_none());
    }

    #[test]
    fn test_typed_query_builder_select_columns() {
        let typed_builder: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".to_string());
        let select_builder = typed_builder.select_columns("id, name");
        let cols = select_builder.parts.select_columns.unwrap();
        assert_eq!(cols, "id, name");
    }

    #[test]
    fn test_typed_query_builder_delete() {
        let typed_builder: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".to_string());
        let delete_builder = typed_builder.delete();
        assert_eq!(delete_builder.parts.operation, SqlOperation::Delete);
        assert_eq!(delete_builder.parts.table, "test_table");
    }

    #[test]
    fn test_typed_query_builder_insert() {
        let typed_builder: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".to_string());
        let value = TestTable {
            id: 1,
            name: "Alice".to_string(),
        };
        let insert_builder = typed_builder.insert(&value);
        assert_eq!(insert_builder.parts.operation, SqlOperation::Insert);
        assert_eq!(insert_builder.parts.set_clauses.len(), 1);
        assert_eq!(insert_builder.parts.set_clauses[0].0, "name");
    }

    #[test]
    fn test_typed_query_builder_update() {
        let typed_builder: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".to_string());
        let value = TestTable {
            id: 1,
            name: "Updated".to_string(),
        };
        let update_builder = typed_builder.update(&value);
        assert_eq!(update_builder.parts.operation, SqlOperation::Update);
        // Should have 1 set clause (name, excluding PK)
        assert_eq!(update_builder.parts.set_clauses.len(), 1);
        // Should have 1 filter for PK
        assert_eq!(update_builder.parts.filters.len(), 1);
    }

    #[test]
    fn test_typed_query_builder_upsert() {
        let typed_builder: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".to_string());
        let value = TestTable {
            id: 1,
            name: "Alice".to_string(),
        };
        let upsert_builder = typed_builder.upsert(&value);
        assert_eq!(upsert_builder.parts.operation, SqlOperation::Upsert);
        // Should have PK + insertable columns in set_clauses
        assert_eq!(upsert_builder.parts.set_clauses.len(), 2);
        // Conflict columns should be set to PK
        assert_eq!(upsert_builder.parts.conflict_columns, vec!["id"]);
    }

    // ---- Regression tests (security audit) ----

    /// A table without a primary key.
    #[derive(Debug, Clone, serde::Deserialize)]
    struct NoPkTable {
        name: String,
    }

    impl crate::table::Table for NoPkTable {
        fn table_name() -> &'static str {
            "no_pk"
        }
        fn primary_key_columns() -> &'static [&'static str] {
            &[]
        }
        fn column_names() -> &'static [&'static str] {
            &["name"]
        }
        fn insertable_columns() -> &'static [&'static str] {
            &["name"]
        }
        fn field_to_column(_: &str) -> Option<&'static str> {
            Some("name")
        }
        fn column_to_field(_: &str) -> Option<&'static str> {
            Some("name")
        }
        fn bind_insert(&self) -> Vec<SqlParam> {
            vec![SqlParam::Text(self.name.clone())]
        }
        fn bind_update(&self) -> Vec<SqlParam> {
            vec![SqlParam::Text(self.name.clone())]
        }
        fn bind_primary_key(&self) -> Vec<SqlParam> {
            vec![]
        }
    }

    /// A table whose primary key is not auto-generated (so it is insertable).
    #[derive(Debug, Clone, serde::Deserialize)]
    struct ManualPkTable {
        code: String,
        name: String,
    }

    impl crate::table::Table for ManualPkTable {
        fn table_name() -> &'static str {
            "manual_pk"
        }
        fn primary_key_columns() -> &'static [&'static str] {
            &["code"]
        }
        fn column_names() -> &'static [&'static str] {
            &["code", "name"]
        }
        fn insertable_columns() -> &'static [&'static str] {
            &["code", "name"]
        }
        fn field_to_column(f: &str) -> Option<&'static str> {
            Self::column_names().iter().copied().find(|c| *c == f)
        }
        fn column_to_field(c: &str) -> Option<&'static str> {
            Self::column_names().iter().copied().find(|f| *f == c)
        }
        fn bind_insert(&self) -> Vec<SqlParam> {
            vec![
                SqlParam::Text(self.code.clone()),
                SqlParam::Text(self.name.clone()),
            ]
        }
        fn bind_update(&self) -> Vec<SqlParam> {
            vec![SqlParam::Text(self.name.clone())]
        }
        fn bind_primary_key(&self) -> Vec<SqlParam> {
            vec![SqlParam::Text(self.code.clone())]
        }
    }

    #[test]
    fn test_typed_update_without_primary_key_is_an_error() {
        let builder = TypedQueryBuilder::<NoPkTable>::new(make_backend(), "public".into())
            .update(&NoPkTable { name: "x".into() });
        assert!(builder.parts.check_valid().is_err());
        let err =
            crate::postgrest::build_postgrest_update("http://x", &builder.parts, &builder.params)
                .unwrap_err();
        assert!(err.contains("primary key"), "{err}");
    }

    #[tokio::test]
    async fn test_typed_update_without_primary_key_sends_nothing() {
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let backend = QueryBackend::Rest {
            http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
            base_url: Arc::from(server.uri().as_str()),
            api_key: Arc::from("anon"),
            access_token: None,
            schema: "public".into(),
        };
        let resp = TypedQueryBuilder::<NoPkTable>::new(backend, "public".into())
            .update(&NoPkTable { name: "x".into() })
            .execute()
            .await;
        assert!(resp.error.is_some());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn test_typed_upsert_does_not_duplicate_insertable_primary_key() {
        let builder = TypedQueryBuilder::<ManualPkTable>::new(make_backend(), "public".into())
            .upsert(&ManualPkTable {
                code: "nz".into(),
                name: "New Zealand".into(),
            });
        let cols: Vec<&str> = builder
            .parts
            .set_clauses
            .iter()
            .map(|(c, _)| c.as_str())
            .collect();
        assert_eq!(cols, vec!["code", "name"]);
    }

    #[test]
    fn test_access_token_is_set_on_backend() {
        let builder = make_query_builder().access_token("user-jwt");
        assert_eq!(builder.backend.access_token(), Some("user-jwt"));
        let typed: TypedQueryBuilder<TestTable> =
            TypedQueryBuilder::new(make_backend(), "public".into()).access_token("user-jwt");
        assert_eq!(typed.backend.access_token(), Some("user-jwt"));
    }
}
