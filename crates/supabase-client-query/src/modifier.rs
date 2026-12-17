use crate::sql::{
    validate_column_name, CountOption, FilterCondition, NullsPosition, OrderClause, OrderDirection,
    SqlParts,
};

/// Trait providing modifier methods (order, limit, range, single, count).
pub trait Modifiable: Sized {
    /// Get a mutable reference to the SQL parts.
    fn parts_mut(&mut self) -> &mut SqlParts;

    /// Order by a column (accepts `&str` or a typed [`Column`](crate::Column)).
    fn order(mut self, column: impl AsRef<str>, direction: OrderDirection) -> Self {
        let column = column.as_ref();
        if let Err(e) = validate_order_column(column) {
            self.parts_mut()
                .filters
                .push(FilterCondition::Invalid(format!(
                    "Invalid column name in order: {e}"
                )));
            return self;
        }
        self.parts_mut().orders.push(OrderClause {
            column: column.to_string(),
            direction,
            nulls: None,
        });
        self
    }

    /// Order by a column with explicit nulls positioning.
    fn order_with_nulls(
        mut self,
        column: impl AsRef<str>,
        direction: OrderDirection,
        nulls: NullsPosition,
    ) -> Self {
        let column = column.as_ref();
        if let Err(e) = validate_order_column(column) {
            self.parts_mut()
                .filters
                .push(FilterCondition::Invalid(format!(
                    "Invalid column name in order_with_nulls: {e}"
                )));
            return self;
        }
        self.parts_mut().orders.push(OrderClause {
            column: column.to_string(),
            direction,
            nulls: Some(nulls),
        });
        self
    }

    /// Send this query once, ignoring the client's retry policy. Only
    /// `GET` / `HEAD` requests are ever retried, so this matters for selects
    /// and `rpc_get`.
    fn no_retry(mut self) -> Self {
        self.parts_mut().retry = false;
        self
    }

    /// Limit the number of rows returned. A negative `count` makes `execute()`
    /// fail with a query-builder error.
    fn limit(mut self, count: i64) -> Self {
        if count < 0 {
            self.parts_mut()
                .filters
                .push(FilterCondition::Invalid(format!(
                    "limit must be non-negative, got {count}"
                )));
            return self;
        }
        self.parts_mut().limit = Some(count);
        self
    }

    /// Set the range of rows to return: rows `from` to `to`, both inclusive
    /// and 0-based (offset `from`, limit `to - from + 1`).
    ///
    /// A negative `from`, `to < from`, or a range whose length overflows
    /// `i64` makes `execute()` return an error.
    fn range(mut self, from: i64, to: i64) -> Self {
        match range_limit(from, to) {
            Ok(limit) => {
                self.parts_mut().offset = Some(from);
                self.parts_mut().limit = Some(limit);
            }
            Err(msg) => self.parts_mut().filters.push(FilterCondition::Invalid(msg)),
        }
        self
    }

    /// Order the rows of a referenced (embedded) table, e.g.
    /// `select("name, cities(name)")` + `order_referenced("cities", "name", ..)`.
    /// Sent as `<table>.order=<column>.<dir>`. REST only.
    fn order_referenced(
        self,
        referenced_table: &str,
        column: &str,
        direction: OrderDirection,
    ) -> Self {
        push_referenced_order(self, referenced_table, column, direction, None)
    }

    /// [`order_referenced`](Self::order_referenced) with explicit nulls
    /// positioning.
    fn order_referenced_with_nulls(
        self,
        referenced_table: &str,
        column: &str,
        direction: OrderDirection,
        nulls: NullsPosition,
    ) -> Self {
        push_referenced_order(self, referenced_table, column, direction, Some(nulls))
    }

    /// Limit the rows of a referenced (embedded) table
    /// (`<table>.limit=<count>`). REST only.
    fn limit_referenced(mut self, referenced_table: &str, count: i64) -> Self {
        if let Err(msg) = check_referenced_table(referenced_table, "limit_referenced") {
            self.parts_mut().filters.push(FilterCondition::Invalid(msg));
            return self;
        }
        if count < 0 {
            self.parts_mut()
                .filters
                .push(FilterCondition::Invalid(format!(
                    "limit_referenced must be non-negative, got {count}"
                )));
            return self;
        }
        set_referenced(
            &mut self.parts_mut().referenced_limits,
            referenced_table,
            count,
        );
        self
    }

    /// Select rows `from` to `to` (inclusive, 0-based) of a referenced
    /// (embedded) table (`<table>.offset=<from>&<table>.limit=<n>`). REST only.
    fn range_referenced(mut self, referenced_table: &str, from: i64, to: i64) -> Self {
        if let Err(msg) = check_referenced_table(referenced_table, "range_referenced") {
            self.parts_mut().filters.push(FilterCondition::Invalid(msg));
            return self;
        }
        match range_limit(from, to) {
            Ok(limit) => {
                let parts = self.parts_mut();
                set_referenced(&mut parts.referenced_offsets, referenced_table, from);
                set_referenced(&mut parts.referenced_limits, referenced_table, limit);
            }
            Err(msg) => self.parts_mut().filters.push(FilterCondition::Invalid(msg)),
        }
        self
    }

    /// Expect exactly one row. Returns error if 0 or >1 rows.
    ///
    /// On a SELECT this fetches up to two rows to detect extras. Mutation
    /// builders (insert/update/upsert/delete) apply no limit; over REST the
    /// request asks PostgREST for a single object, which rolls the mutation
    /// back unless exactly one row is affected.
    fn single(mut self) -> Self {
        self.parts_mut().single = true;
        self.parts_mut().limit = Some(2); // Fetch 2 to detect >1
        self
    }

    /// Expect zero or one row. Returns error if >1 rows.
    ///
    /// As with [`single`](Self::single), mutation builders apply no limit.
    fn maybe_single(mut self) -> Self {
        self.parts_mut().maybe_single = true;
        self.parts_mut().limit = Some(2);
        self
    }

    /// Request an exact row count.
    fn count(mut self) -> Self {
        self.parts_mut().count = CountOption::Exact;
        self
    }

    /// Request a row count with a specific counting strategy.
    fn count_option(mut self, option: CountOption) -> Self {
        self.parts_mut().count = option;
        self
    }

    /// Omit `null`-valued properties from response objects using PostgREST's
    /// `nulls=stripped` media-type parameter (`Accept: ...;nulls=stripped`,
    /// requires PostgREST 11.2+). With the direct-SQL backend, `null` column
    /// values are stripped from each row object before deserialization.
    fn strip_nulls(mut self) -> Self {
        self.parts_mut().strip_nulls = true;
        self
    }
}

/// The limit for an inclusive `range(from, to)`, or an error message.
pub(crate) fn range_limit(from: i64, to: i64) -> Result<i64, String> {
    if from < 0 {
        return Err(format!("Invalid range({from}, {to}): from is negative"));
    }
    if to < from {
        return Err(format!("Invalid range({from}, {to}): to is less than from"));
    }
    to.checked_sub(from)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| format!("Invalid range({from}, {to}): the range length overflows"))
}

/// Validate an `order` column name: must pass [`validate_column_name`] and
/// must not contain PostgREST `order=` separators (`,` or `.`), which would
/// inject additional sort clauses or override the sort direction.
fn validate_order_column(column: &str) -> Result<(), supabase_client_core::SupabaseError> {
    validate_column_name(column)?;
    if column.contains([',', '.']) {
        return Err(supabase_client_core::SupabaseError::query_builder(format!(
            "order column {:?} must not contain `,` or `.`",
            column
        )));
    }
    Ok(())
}

/// Validate a referenced (embedded) table name used as a query-parameter
/// prefix.
pub(crate) fn check_referenced_table(table: &str, method: &str) -> Result<(), String> {
    validate_column_name(table).map_err(|e| format!("Invalid referenced table in {method}: {e}"))
}

/// Set the value for `table`, replacing an earlier one.
fn set_referenced(list: &mut Vec<(String, i64)>, table: &str, value: i64) {
    match list.iter_mut().find(|(t, _)| t == table) {
        Some(entry) => entry.1 = value,
        None => list.push((table.to_string(), value)),
    }
}

fn push_referenced_order<M: Modifiable>(
    mut builder: M,
    referenced_table: &str,
    column: &str,
    direction: OrderDirection,
    nulls: Option<NullsPosition>,
) -> M {
    let check = check_referenced_table(referenced_table, "order_referenced").and_then(|_| {
        validate_order_column(column)
            .map_err(|e| format!("Invalid column name in order_referenced: {e}"))
    });
    if let Err(msg) = check {
        builder
            .parts_mut()
            .filters
            .push(FilterCondition::Invalid(msg));
        return builder;
    }
    builder.parts_mut().referenced_orders.push((
        referenced_table.to_string(),
        OrderClause {
            column: column.to_string(),
            direction,
            nulls,
        },
    ));
    builder
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::QueryBackend;
    use crate::select::SelectBuilder;
    use crate::sql::*;
    use std::marker::PhantomData;
    use std::sync::Arc;

    fn make_select() -> SelectBuilder<supabase_client_core::Row> {
        SelectBuilder {
            backend: QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from("http://localhost"),
                api_key: Arc::from("key"),
                access_token: None,
                schema: "public".to_string(),
            },
            parts: SqlParts::new(SqlOperation::Select, "public", "test"),
            params: ParamStore::new(),
            _marker: PhantomData,
        }
    }

    #[test]
    fn test_order_ascending() {
        let builder = make_select().order("name", OrderDirection::Ascending);
        assert_eq!(builder.parts.orders.len(), 1);
        assert_eq!(builder.parts.orders[0].column, "name");
        assert_eq!(builder.parts.orders[0].direction, OrderDirection::Ascending);
        assert!(builder.parts.orders[0].nulls.is_none());
    }

    #[test]
    fn test_order_descending() {
        let builder = make_select().order("created_at", OrderDirection::Descending);
        assert_eq!(builder.parts.orders.len(), 1);
        assert_eq!(builder.parts.orders[0].column, "created_at");
        assert_eq!(
            builder.parts.orders[0].direction,
            OrderDirection::Descending
        );
    }

    #[test]
    fn test_order_with_nulls_first() {
        let builder = make_select().order_with_nulls(
            "score",
            OrderDirection::Descending,
            NullsPosition::First,
        );
        assert_eq!(builder.parts.orders.len(), 1);
        assert_eq!(builder.parts.orders[0].column, "score");
        assert_eq!(
            builder.parts.orders[0].direction,
            OrderDirection::Descending
        );
        assert_eq!(builder.parts.orders[0].nulls, Some(NullsPosition::First));
    }

    #[test]
    fn test_order_with_nulls_last() {
        let builder =
            make_select().order_with_nulls("score", OrderDirection::Ascending, NullsPosition::Last);
        assert_eq!(builder.parts.orders[0].nulls, Some(NullsPosition::Last));
    }

    #[test]
    fn test_order_invalid_column_is_an_error() {
        let builder = make_select().order("bad;col", OrderDirection::Ascending);
        assert!(builder.parts.orders.is_empty());
        assert!(builder.parts.check_valid().is_err());
    }

    #[test]
    fn test_order_with_nulls_invalid_column_is_an_error() {
        let builder = make_select().order_with_nulls(
            "bad\"col",
            OrderDirection::Ascending,
            NullsPosition::First,
        );
        assert!(builder.parts.orders.is_empty());
        assert!(builder.parts.check_valid().is_err());
    }

    #[test]
    fn test_limit() {
        let builder = make_select().limit(10);
        assert_eq!(builder.parts.limit, Some(10));
    }

    #[test]
    fn test_range() {
        let builder = make_select().range(5, 14);
        assert_eq!(builder.parts.offset, Some(5));
        assert_eq!(builder.parts.limit, Some(10)); // 14 - 5 + 1 = 10
    }

    #[test]
    fn test_range_single_row() {
        let builder = make_select().range(0, 0);
        assert_eq!(builder.parts.offset, Some(0));
        assert_eq!(builder.parts.limit, Some(1)); // 0 - 0 + 1 = 1
    }

    #[test]
    fn test_single() {
        let builder = make_select().single();
        assert!(builder.parts.single);
        assert_eq!(builder.parts.limit, Some(2));
    }

    #[test]
    fn test_maybe_single() {
        let builder = make_select().maybe_single();
        assert!(builder.parts.maybe_single);
        assert_eq!(builder.parts.limit, Some(2));
    }

    #[test]
    fn test_count() {
        let builder = make_select().count();
        assert_eq!(builder.parts.count, CountOption::Exact);
    }

    #[test]
    fn test_count_option_exact() {
        let builder = make_select().count_option(CountOption::Exact);
        assert_eq!(builder.parts.count, CountOption::Exact);
    }

    #[test]
    fn test_count_option_planned() {
        let builder = make_select().count_option(CountOption::Planned);
        assert_eq!(builder.parts.count, CountOption::Planned);
    }

    #[test]
    fn test_count_option_estimated() {
        let builder = make_select().count_option(CountOption::Estimated);
        assert_eq!(builder.parts.count, CountOption::Estimated);
    }

    #[test]
    fn test_count_option_none() {
        let builder = make_select().count_option(CountOption::None);
        assert_eq!(builder.parts.count, CountOption::None);
    }

    #[test]
    fn test_range_to_before_from_is_an_error() {
        let builder = make_select().range(10, 5);
        assert!(builder.parts.offset.is_none());
        let err = builder.parts.check_valid().unwrap_err().to_string();
        assert!(err.contains("less than from"), "{err}");
    }

    #[test]
    fn test_range_negative_and_overflow_are_errors() {
        assert!(make_select().range(-1, 5).parts.check_valid().is_err());
        assert!(make_select()
            .range(0, i64::MAX)
            .parts
            .check_valid()
            .is_err());
        assert_eq!(range_limit(1, i64::MAX), Ok(i64::MAX));
    }

    #[test]
    fn test_referenced_modifiers() {
        let builder = make_select()
            .order_referenced("cities", "name", OrderDirection::Descending)
            .order_referenced_with_nulls(
                "cities",
                "id",
                OrderDirection::Ascending,
                NullsPosition::First,
            )
            .limit_referenced("cities", 3)
            .range_referenced("cities", 2, 5);
        assert_eq!(builder.parts.referenced_orders.len(), 2);
        assert_eq!(builder.parts.referenced_orders[0].0, "cities");
        // range_referenced replaces the earlier limit
        assert_eq!(builder.parts.referenced_limits, vec![("cities".into(), 4)]);
        assert_eq!(builder.parts.referenced_offsets, vec![("cities".into(), 2)]);
        assert!(builder.parts.check_valid().is_ok());
    }

    #[test]
    fn test_referenced_modifiers_validate_names() {
        let b = make_select().order_referenced("bad;t", "name", OrderDirection::Ascending);
        assert!(b.parts.check_valid().is_err());
        let b = make_select().order_referenced("t", "bad\"", OrderDirection::Ascending);
        assert!(b.parts.check_valid().is_err());
        assert!(make_select()
            .limit_referenced("x--", 1)
            .parts
            .check_valid()
            .is_err());
        assert!(make_select()
            .range_referenced("t", 3, 1)
            .parts
            .check_valid()
            .is_err());
    }
}
