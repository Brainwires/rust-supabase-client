use serde::de::DeserializeOwned;
use sqlx::postgres::PgArguments;
use sqlx::{Arguments, AssertSqlSafe, PgPool};

use supabase_client_core::{Row, StatusCode, SupabaseError, SupabaseResponse};

use crate::sql::{CountOption, ParamStore, SqlParam, SqlParts};

/// Untyped SQL `NULL` (PostgreSQL OID `0` / `InvalidOid`), allowing
/// PostgreSQL to infer the parameter type from the target column or operator
/// rather than forcing `TEXT` OID (`25`).
struct UntypedNull;

impl sqlx::Type<sqlx::Postgres> for UntypedNull {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(0))
    }
}

impl sqlx::Encode<'_, sqlx::Postgres> for UntypedNull {
    fn encode_by_ref(
        &self,
        _buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        Ok(sqlx::encode::IsNull::Yes)
    }
}

/// Untyped PostgreSQL special datetime literal `"now"` (OID `0` / `UNKNOWN`),
/// letting PostgreSQL parse `"now"` as the server transaction timestamp for
/// `timestamptz`, `timestamp`, `date`, and `time` columns.
struct UntypedServerNow;

impl sqlx::Type<sqlx::Postgres> for UntypedServerNow {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(0))
    }
}

impl sqlx::Encode<'_, sqlx::Postgres> for UntypedServerNow {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        buf.extend_from_slice(b"now");
        Ok(sqlx::encode::IsNull::No)
    }
}

/// Bind all SqlParam values into PgArguments.
pub fn bind_params(params: &ParamStore) -> Result<PgArguments, SupabaseError> {
    let mut args = PgArguments::default();
    for param in params.params() {
        let err_map = |e: sqlx::error::BoxDynError| SupabaseError::QueryBuilder(e.to_string());
        match param {
            SqlParam::Null => args.add(UntypedNull).map_err(err_map)?,
            SqlParam::Bool(v) => args.add(v).map_err(err_map)?,
            SqlParam::I16(v) => args.add(v).map_err(err_map)?,
            SqlParam::I32(v) => args.add(v).map_err(err_map)?,
            SqlParam::I64(v) => args.add(v).map_err(err_map)?,
            SqlParam::F32(v) => args.add(v).map_err(err_map)?,
            SqlParam::F64(v) => args.add(v).map_err(err_map)?,
            SqlParam::Text(v) => args.add(v.as_str()).map_err(err_map)?,
            SqlParam::Uuid(v) => args.add(v).map_err(err_map)?,
            SqlParam::Timestamp(v) => args.add(v).map_err(err_map)?,
            SqlParam::TimestampTz(v) => args.add(v).map_err(err_map)?,
            SqlParam::Date(v) => args.add(v).map_err(err_map)?,
            SqlParam::Time(v) => args.add(v).map_err(err_map)?,
            SqlParam::Json(v) => args.add(v).map_err(err_map)?,
            SqlParam::ByteArray(v) => args.add(v.as_slice()).map_err(err_map)?,
            SqlParam::TextArray(v) => args.add(v).map_err(err_map)?,
            SqlParam::I32Array(v) => args.add(v).map_err(err_map)?,
            SqlParam::I64Array(v) => args.add(v).map_err(err_map)?,
            SqlParam::ServerNow => args.add(UntypedServerNow).map_err(err_map)?,
        }
    }
    Ok(args)
}

/// Execute a typed query and return `SupabaseResponse<T>`.
///
/// Queries rows as `Row` (which implements `sqlx::FromRow`) and then
/// deserializes each row to `T` via serde, so callers don't need
/// `FromRow + Unpin` bounds.
pub async fn execute_typed<T>(
    pool: &PgPool,
    parts: &SqlParts,
    params: &ParamStore,
) -> SupabaseResponse<T>
where
    T: DeserializeOwned + Send,
{
    let sql = match parts.build_sql() {
        Ok(s) => s,
        Err(e) => return SupabaseResponse::error(e),
    };

    tracing::debug!(sql = %sql, "Executing query");

    let args = match bind_params(params) {
        Ok(a) => a,
        Err(e) => return SupabaseResponse::error(e),
    };

    // `AssertSqlSafe`: the statement text comes from `SqlParts::build_sql`,
    // which quotes validated identifiers; every value is a bound parameter.
    let sql = AssertSqlSafe(sql);

    // HEAD SELECT: `build_sql` emits `SELECT count(*) FROM ...`; fetch the
    // scalar count and return no rows (matching PostgREST `HEAD`).
    if parts.head && parts.operation == crate::sql::SqlOperation::Select && parts.explain.is_none()
    {
        return match sqlx::query_scalar_with::<_, i64, _>(sql, args)
            .fetch_one(pool)
            .await
        {
            Ok(count) => SupabaseResponse::ok(Vec::new()).with_count(count),
            Err(e) => SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
        };
    }

    let is_mutation = matches!(
        parts.operation,
        crate::sql::SqlOperation::Insert
            | crate::sql::SqlOperation::Update
            | crate::sql::SqlOperation::Delete
            | crate::sql::SqlOperation::Upsert
    );

    // Mutations with `single()`, `maybe_single()`, `rollback`, or
    // `max_affected` run inside a transaction so violations (or dry runs) roll
    // back cleanly instead of committing unintended changes.
    if is_mutation
        && (parts.single || parts.maybe_single || parts.rollback || parts.max_affected.is_some())
    {
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => return SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
        };
        if parts.returning.is_none() {
            match sqlx::query_with(sql, args).execute(&mut *tx).await {
                Ok(result) => {
                    let affected = result.rows_affected();
                    if let Some(max) = parts.max_affected {
                        if affected > max {
                            let _ = tx.rollback().await;
                            return SupabaseResponse::error(SupabaseError::postgrest(
                                400,
                                format!(
                                    "The query affects {} rows, which exceeds max_affected ({})",
                                    affected, max
                                ),
                                Some("PGRST124".to_string()),
                            ));
                        }
                    }
                    if parts.single && affected == 0 {
                        let _ = tx.rollback().await;
                        return SupabaseResponse::error(SupabaseError::NoRows);
                    }
                    if (parts.single || parts.maybe_single) && affected > 1 {
                        let _ = tx.rollback().await;
                        return SupabaseResponse::error(SupabaseError::MultipleRows(
                            affected as usize,
                        ));
                    }
                    if parts.rollback {
                        if let Err(e) = tx.rollback().await {
                            return SupabaseResponse::error(SupabaseError::Database(Box::new(e)));
                        }
                    } else if let Err(e) = tx.commit().await {
                        return SupabaseResponse::error(SupabaseError::Database(Box::new(e)));
                    }
                    let mut resp = SupabaseResponse::<T>::no_content();
                    resp.count = Some(affected as i64);
                    return resp;
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return SupabaseResponse::error(SupabaseError::Database(Box::new(e)));
                }
            }
        }
        match sqlx::query_as_with::<_, Row, _>(sql, args)
            .fetch_all(&mut *tx)
            .await
        {
            Ok(rows) => {
                if let Some(max) = parts.max_affected {
                    if (rows.len() as u64) > max {
                        let _ = tx.rollback().await;
                        return SupabaseResponse::error(SupabaseError::postgrest(
                            400,
                            format!(
                                "The query affects {} rows, which exceeds max_affected ({})",
                                rows.len(),
                                max
                            ),
                            Some("PGRST124".to_string()),
                        ));
                    }
                }
                let mut data = Vec::with_capacity(rows.len());
                for row in rows {
                    let mut obj: serde_json::Map<String, serde_json::Value> =
                        row.into_inner().into_iter().collect();
                    if parts.strip_nulls {
                        obj.retain(|_, v| !v.is_null());
                    }
                    match serde_json::from_value::<T>(serde_json::Value::Object(obj)) {
                        Ok(val) => data.push(val),
                        Err(e) => {
                            let _ = tx.rollback().await;
                            return SupabaseResponse::error(SupabaseError::QueryBuilder(format!(
                                "Failed to deserialize row: {}",
                                e
                            )));
                        }
                    }
                }
                let resp = build_response(data, parts);
                if resp.error.is_some() {
                    let _ = tx.rollback().await;
                    return resp;
                }
                if parts.rollback {
                    if let Err(e) = tx.rollback().await {
                        return SupabaseResponse::error(SupabaseError::Database(Box::new(e)));
                    }
                } else if let Err(e) = tx.commit().await {
                    return SupabaseResponse::error(SupabaseError::Database(Box::new(e)));
                }
                return resp;
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return SupabaseResponse::error(SupabaseError::Database(Box::new(e)));
            }
        }
    }

    // For operations without RETURNING that don't need rows back
    if parts.returning.is_none() && is_mutation {
        match sqlx::query_with(sql, args).execute(pool).await {
            Ok(result) => {
                let mut resp = SupabaseResponse::<T>::no_content();
                resp.count = Some(result.rows_affected() as i64);
                resp
            }
            Err(e) => SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
        }
    } else {
        // Query as Row (which implements FromRow), then deserialize to T via serde.
        // This makes direct-sql behavior consistent with REST mode (both go through serde).
        match sqlx::query_as_with::<_, Row, _>(sql, args)
            .fetch_all(pool)
            .await
        {
            Ok(rows) => {
                let mut objects: Vec<serde_json::Map<String, serde_json::Value>> = rows
                    .into_iter()
                    .map(|row| row.into_inner().into_iter().collect())
                    .collect();
                let window_count = take_window_count(parts, &mut objects);

                let mut data = Vec::with_capacity(objects.len());
                for mut obj in objects {
                    if parts.strip_nulls {
                        obj.retain(|_, v| !v.is_null());
                    }
                    match serde_json::from_value::<T>(serde_json::Value::Object(obj)) {
                        Ok(val) => data.push(val),
                        Err(e) => {
                            return SupabaseResponse::error(SupabaseError::QueryBuilder(format!(
                                "Failed to deserialize row: {}",
                                e
                            )))
                        }
                    }
                }
                let mut resp = build_response(data, parts);
                let counted_select = parts.count == CountOption::Exact
                    && parts.operation == crate::sql::SqlOperation::Select
                    && !parts.head
                    && parts.explain.is_none();
                if resp.error.is_none() && counted_select {
                    resp.count = match window_count {
                        Some(n) => Some(n),
                        // No rows and no offset: nothing matches.
                        None if parts.offset.unwrap_or(0) <= 0 => Some(0),
                        // No rows past an offset: the window count is unknown,
                        // so count the matching rows separately.
                        None => match count_matching_rows(pool, parts, params).await {
                            Ok(n) => Some(n),
                            Err(e) => return SupabaseResponse::error(e),
                        },
                    };
                }
                resp
            }
            Err(e) => SupabaseResponse::error(SupabaseError::Database(Box::new(e))),
        }
    }
}

/// Name of the `COUNT(*) OVER()` column added to `count=exact` selects.
pub(crate) const COUNT_COLUMN: &str = "__count";

/// For a `count=exact` SELECT, remove the [`COUNT_COLUMN`] window column from
/// every row and return its value (the total number of matching rows,
/// ignoring LIMIT/OFFSET). Returns `None` when there are no rows or the
/// query is not a counted SELECT.
pub(crate) fn take_window_count(
    parts: &SqlParts,
    rows: &mut [serde_json::Map<String, serde_json::Value>],
) -> Option<i64> {
    if parts.count != CountOption::Exact
        || parts.operation != crate::sql::SqlOperation::Select
        || parts.head
        || parts.explain.is_some()
    {
        return None;
    }
    let mut count = None;
    for row in rows.iter_mut() {
        if let Some(v) = row.remove(COUNT_COLUMN) {
            count = count.or_else(|| v.as_i64());
        }
    }
    count
}

/// Run `SELECT count(*)` with the same filters as `parts`.
async fn count_matching_rows(
    pool: &PgPool,
    parts: &SqlParts,
    params: &ParamStore,
) -> Result<i64, SupabaseError> {
    let mut head = parts.clone();
    head.head = true;
    head.explain = None;
    head.orders.clear();
    head.limit = None;
    head.offset = None;
    let sql = head.build_sql()?;
    let args = bind_params(params)?;
    // Same statement shape as `execute_typed`: validated identifiers, bound values.
    sqlx::query_scalar_with::<_, i64, _>(AssertSqlSafe(sql), args)
        .fetch_one(pool)
        .await
        .map_err(SupabaseError::from)
}

/// Build a response applying single/maybe_single/count semantics.
pub(crate) fn build_response<T>(data: Vec<T>, parts: &SqlParts) -> SupabaseResponse<T> {
    let status = match parts.operation {
        crate::sql::SqlOperation::Insert | crate::sql::SqlOperation::Upsert => StatusCode::Created,
        _ => StatusCode::Ok,
    };

    if parts.single {
        match data.len() {
            0 => return SupabaseResponse::error(SupabaseError::NoRows),
            1 => {}
            n => return SupabaseResponse::error(SupabaseError::MultipleRows(n)),
        }
    }

    if parts.maybe_single {
        match data.len() {
            0 | 1 => {}
            n => return SupabaseResponse::error(SupabaseError::MultipleRows(n)),
        }
    }

    let mut resp = SupabaseResponse::ok(data);
    resp.status = status;

    if parts.count == CountOption::Exact {
        resp.count = Some(resp.data.len() as i64);
    }

    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::SqlOperation;
    use serde_json::json;

    fn rows(values: Vec<serde_json::Value>) -> Vec<serde_json::Map<String, serde_json::Value>> {
        values
            .into_iter()
            .map(|v| v.as_object().unwrap().clone())
            .collect()
    }

    #[test]
    fn test_take_window_count_strips_column_and_returns_total() {
        // Audit: count=exact returned data.len() and leaked __count into rows.
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.count = CountOption::Exact;
        parts.limit = Some(2);
        let mut data = rows(vec![
            json!({"id": 1, "__count": 57}),
            json!({"id": 2, "__count": 57}),
        ]);
        assert_eq!(take_window_count(&parts, &mut data), Some(57));
        assert!(data.iter().all(|r| !r.contains_key(COUNT_COLUMN)));
    }

    #[test]
    fn test_take_window_count_ignores_uncounted_queries() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "t");
        let mut data = rows(vec![json!({"id": 1, "__count": 3})]);
        assert_eq!(take_window_count(&parts, &mut data), None);
        assert!(data[0].contains_key(COUNT_COLUMN));
    }

    #[test]
    fn test_build_response_single_maybe_single_and_count_rules() {
        let parts = |f: fn(&mut SqlParts)| {
            let mut p = SqlParts::new(SqlOperation::Select, "public", "t");
            f(&mut p);
            p
        };
        // Plain: rows passed through, 200, no count.
        let r = build_response(vec![1, 2], &parts(|_| {}));
        assert_eq!(r.data, vec![1, 2]);
        assert!(r.error.is_none() && r.count.is_none());
        assert_eq!(r.status, StatusCode::Ok);

        // single(): exactly one row.
        let single = parts(|p| p.single = true);
        assert!(matches!(
            build_response(Vec::<i32>::new(), &single).error,
            Some(SupabaseError::NoRows)
        ));
        assert_eq!(build_response(vec![7], &single).data, vec![7]);
        assert!(matches!(
            build_response(vec![1, 2, 3], &single).error,
            Some(SupabaseError::MultipleRows(3))
        ));

        // maybe_single(): zero or one row.
        let maybe = parts(|p| p.maybe_single = true);
        let r = build_response(Vec::<i32>::new(), &maybe);
        assert!(r.error.is_none() && r.data.is_empty());
        assert_eq!(build_response(vec![7], &maybe).data, vec![7]);
        assert!(matches!(
            build_response(vec![1, 2], &maybe).error,
            Some(SupabaseError::MultipleRows(2))
        ));

        // count=exact counts the returned rows; other options do not.
        let exact = parts(|p| p.count = CountOption::Exact);
        assert_eq!(build_response(vec![1, 2, 3], &exact).count, Some(3));
        assert_eq!(build_response(Vec::<i32>::new(), &exact).count, Some(0));
        for opt in [
            CountOption::Planned,
            CountOption::Estimated,
            CountOption::None,
        ] {
            let mut p = SqlParts::new(SqlOperation::Select, "public", "t");
            p.count = opt;
            assert_eq!(build_response(vec![1], &p).count, None, "{opt:?}");
        }

        // Insert / upsert report 201; update / delete 200.
        for (op, status) in [
            (SqlOperation::Insert, StatusCode::Created),
            (SqlOperation::Upsert, StatusCode::Created),
            (SqlOperation::Update, StatusCode::Ok),
            (SqlOperation::Delete, StatusCode::Ok),
        ] {
            let p = SqlParts::new(op, "public", "t");
            assert_eq!(build_response(vec![1], &p).status, status, "{op:?}");
        }
    }

    #[test]
    fn test_take_window_count_no_rows() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.count = CountOption::Exact;
        assert_eq!(take_window_count(&parts, &mut []), None);
    }

    // ---- bind_params (no database needed) ----
    //
    // `PgArguments` exposes only `len()`, but its `Debug` output lists the
    // bound Postgres types in order and the encoded bytes. Each variant is
    // compared against the Rust value it should be bound as.

    fn expected(add: impl FnOnce(&mut PgArguments)) -> String {
        let mut args = PgArguments::default();
        add(&mut args);
        format!("{args:?}")
    }

    fn bound(params: Vec<SqlParam>) -> PgArguments {
        let mut store = ParamStore::new();
        for p in params {
            store.push(p);
        }
        bind_params(&store).unwrap()
    }

    #[test]
    fn test_bind_params_binds_every_variant_as_its_postgres_type() {
        use time::macros::{date, datetime, time};

        let uuid = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let ts = datetime!(2024-02-29 12:34:56.789);
        let tstz = datetime!(2024-02-29 12:34:56 +02:00);
        let d = date!(2024 - 02 - 29);
        let t = time!(23:59:58.5);
        let j = json!({"a": [1, "two", null]});
        let cases: Vec<(SqlParam, &str, String)> = vec![
            (
                SqlParam::Null,
                "DeclareWithOid(Oid(0))",
                expected(|a| a.add(UntypedNull).unwrap()),
            ),
            (
                SqlParam::Bool(true),
                "Bool",
                expected(|a| a.add(true).unwrap()),
            ),
            (
                SqlParam::I16(-7),
                "Int2",
                expected(|a| a.add(-7i16).unwrap()),
            ),
            (
                SqlParam::I32(i32::MAX),
                "Int4",
                expected(|a| a.add(i32::MAX).unwrap()),
            ),
            (
                SqlParam::I64(i64::MIN),
                "Int8",
                expected(|a| a.add(i64::MIN).unwrap()),
            ),
            (
                SqlParam::F32(1.5),
                "Float4",
                expected(|a| a.add(1.5f32).unwrap()),
            ),
            (
                SqlParam::F64(-0.25),
                "Float8",
                expected(|a| a.add(-0.25f64).unwrap()),
            ),
            (
                SqlParam::Text("héllo 'x'".into()),
                "Text",
                expected(|a| a.add("héllo 'x'").unwrap()),
            ),
            (
                SqlParam::Uuid(uuid),
                "Uuid",
                expected(|a| a.add(uuid).unwrap()),
            ),
            (
                SqlParam::Timestamp(ts),
                "Timestamp",
                expected(|a| a.add(ts).unwrap()),
            ),
            (
                SqlParam::TimestampTz(tstz),
                "Timestamptz",
                expected(|a| a.add(tstz).unwrap()),
            ),
            (SqlParam::Date(d), "Date", expected(|a| a.add(d).unwrap())),
            (SqlParam::Time(t), "Time", expected(|a| a.add(t).unwrap())),
            (
                SqlParam::Json(j.clone()),
                "Jsonb",
                expected(|a| a.add(j.clone()).unwrap()),
            ),
            (
                SqlParam::ByteArray(vec![0, 1, 255]),
                "Bytea",
                expected(|a| a.add(&[0u8, 1, 255][..]).unwrap()),
            ),
            (
                SqlParam::TextArray(vec!["a".into(), "b,c".into()]),
                "TextArray",
                expected(|a| a.add(vec!["a".to_string(), "b,c".to_string()]).unwrap()),
            ),
            (
                SqlParam::I32Array(vec![1, -2]),
                "Int4Array",
                expected(|a| a.add(vec![1i32, -2]).unwrap()),
            ),
            (
                SqlParam::I64Array(vec![i64::MAX]),
                "Int8Array",
                expected(|a| a.add(vec![i64::MAX]).unwrap()),
            ),
        ];
        for (param, type_name, want) in cases {
            let label = format!("{param:?}");
            let args = bound(vec![param]);
            assert_eq!(args.len(), 1, "{label}");
            let got = format!("{args:?}");
            assert_eq!(got, want, "{label}");
            assert!(
                got.contains(&format!("PgTypeInfo({type_name})")),
                "{label}: {got}"
            );
        }
    }

    #[test]
    fn test_bind_params_keeps_placeholder_order() {
        // `$N` placeholders are 1-based positions in the store, so the
        // arguments must be bound in exactly that order.
        let mut store = ParamStore::new();
        assert_eq!(store.push(SqlParam::I32(1)), 1);
        assert_eq!(store.push(SqlParam::Text("a".into())), 2);
        assert_eq!(store.push(SqlParam::Null), 3);
        assert_eq!(store.push(SqlParam::Bool(false)), 4);
        let args = bind_params(&store).unwrap();
        assert_eq!(args.len(), 4);
        let want = expected(|a| {
            a.add(1i32).unwrap();
            a.add("a").unwrap();
            a.add(UntypedNull).unwrap();
            a.add(false).unwrap();
        });
        assert_eq!(format!("{args:?}"), want);

        // A different order binds differently.
        let swapped = bound(vec![
            SqlParam::Text("a".into()),
            SqlParam::I32(1),
            SqlParam::Null,
            SqlParam::Bool(false),
        ]);
        assert_ne!(format!("{swapped:?}"), want);
    }

    #[test]
    fn test_bind_params_empty_store() {
        let args = bind_params(&ParamStore::new()).unwrap();
        assert_eq!(args.len(), 0);
        assert_eq!(format!("{args:?}"), expected(|_| {}));
    }

    #[test]
    fn test_bind_params_matches_generated_placeholders() {
        // The values pushed while generating SQL are bound one per `$N`.
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        let mut store = ParamStore::new();
        let a = store.push(SqlParam::Text("x".into()));
        let b = store.push(SqlParam::I64(5));
        parts.filters.push(crate::sql::FilterCondition::Comparison {
            column: "name".into(),
            operator: crate::sql::FilterOperator::Eq,
            param_index: a,
        });
        parts.filters.push(crate::sql::FilterCondition::Comparison {
            column: "id".into(),
            operator: crate::sql::FilterOperator::Gt,
            param_index: b,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            r#"SELECT * FROM "public"."t" WHERE "name" = $1 AND "id" > $2"#
        );
        assert_eq!(bind_params(&store).unwrap().len(), 2);
    }

    // ---- execute_typed refusals and count rules (no database needed) ----

    fn lazy_pool() -> PgPool {
        // Never connects: every case below must be decided before any I/O.
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/none")
            .unwrap()
    }

    #[tokio::test]
    async fn test_execute_typed_refuses_invalid_sql_before_connecting() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        parts
            .filters
            .push(crate::sql::FilterCondition::Invalid("bad column".into()));
        let resp: SupabaseResponse<serde_json::Value> =
            execute_typed(&lazy_pool(), &parts, &ParamStore::new()).await;
        match resp.error {
            Some(SupabaseError::QueryBuilder(msg)) => assert!(msg.contains("bad column"), "{msg}"),
            other => panic!("expected QueryBuilder error, got {other:?}"),
        }
    }

    #[test]
    fn test_take_window_count_only_for_plain_counted_selects() {
        let row = || rows(vec![json!({"id": 1, "__count": 9})]);
        let counted = |f: fn(&mut SqlParts)| {
            let mut p = SqlParts::new(SqlOperation::Select, "public", "t");
            p.count = CountOption::Exact;
            f(&mut p);
            p
        };
        // head(), explain() and non-select operations have no window column.
        let mut data = row();
        assert_eq!(
            take_window_count(&counted(|p| p.head = true), &mut data),
            None
        );
        assert!(data[0].contains_key(COUNT_COLUMN));
        let mut data = row();
        let explained = counted(|p| p.explain = Some(Default::default()));
        assert_eq!(take_window_count(&explained, &mut data), None);
        for op in [
            SqlOperation::Insert,
            SqlOperation::Update,
            SqlOperation::Delete,
            SqlOperation::Upsert,
        ] {
            let mut p = SqlParts::new(op, "public", "t");
            p.count = CountOption::Exact;
            let mut data = row();
            assert_eq!(take_window_count(&p, &mut data), None, "{op:?}");
        }
        for opt in [CountOption::Planned, CountOption::Estimated] {
            let mut p = SqlParts::new(SqlOperation::Select, "public", "t");
            p.count = opt;
            assert_eq!(take_window_count(&p, &mut row()), None, "{opt:?}");
        }
    }

    #[test]
    fn test_take_window_count_uses_first_integer_and_strips_every_row() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.count = CountOption::Exact;
        // A non-integer value is skipped; the first integer wins.
        let mut data = rows(vec![
            json!({"id": 1, "__count": "nope"}),
            json!({"id": 2, "__count": 12}),
            json!({"id": 3, "__count": 99}),
            json!({"id": 4}),
        ]);
        assert_eq!(take_window_count(&parts, &mut data), Some(12));
        assert!(data.iter().all(|r| !r.contains_key(COUNT_COLUMN)));
        assert_eq!(data.len(), 4);
        // Rows without the column: no count.
        let mut data = rows(vec![json!({"id": 1})]);
        assert_eq!(take_window_count(&parts, &mut data), None);
    }
}
