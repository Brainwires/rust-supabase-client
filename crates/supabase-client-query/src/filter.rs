use crate::sql::{
    validate_column_name, validate_text_search_config, ArrayRangeOperator, FilterCondition,
    FilterOperator, IntoSqlParam, IsValue, ParamStore, PatternOperator, PatternQuantifier,
    SqlParam, TextSearchType,
};
use crate::typed_column::{AnyColumn, FilterColumn};

/// Trait providing all filter methods for query builders.
///
/// Implementors must provide access to the internal filter list and param store.
///
/// Column arguments accept both dynamic `&str` names and compile-time-checked
/// [`Column<T, V>`](crate::Column) markers matching `Self::Row` and the value's
/// [`ColumnValue`](crate::ColumnValue) type.
pub trait Filterable: Sized {
    /// Row type of this query builder (used to type-check [`Column`](crate::Column) markers).
    type Row;

    /// Get a mutable reference to the filter list.
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition>;
    /// Get a mutable reference to the parameter store.
    fn params_mut(&mut self) -> &mut ParamStore;

    /// Filter: column = value
    fn eq<V: IntoSqlParam>(mut self, column: impl FilterColumn<Self::Row, V>, value: V) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in eq filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::Eq,
            param_index: idx,
        });
        self
    }

    /// Filter: column != value
    fn neq<V: IntoSqlParam>(mut self, column: impl FilterColumn<Self::Row, V>, value: V) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in neq filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::Neq,
            param_index: idx,
        });
        self
    }

    /// Filter: column > value
    fn gt<V: IntoSqlParam>(mut self, column: impl FilterColumn<Self::Row, V>, value: V) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in gt filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::Gt,
            param_index: idx,
        });
        self
    }

    /// Filter: column >= value
    fn gte<V: IntoSqlParam>(mut self, column: impl FilterColumn<Self::Row, V>, value: V) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in gte filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::Gte,
            param_index: idx,
        });
        self
    }

    /// Filter: column < value
    fn lt<V: IntoSqlParam>(mut self, column: impl FilterColumn<Self::Row, V>, value: V) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in lt filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::Lt,
            param_index: idx,
        });
        self
    }

    /// Filter: column <= value
    fn lte<V: IntoSqlParam>(mut self, column: impl FilterColumn<Self::Row, V>, value: V) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in lte filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::Lte,
            param_index: idx,
        });
        self
    }

    /// Filter: column LIKE pattern
    fn like<V: IntoSqlParam>(
        mut self,
        column: impl FilterColumn<Self::Row, V>,
        pattern: V,
    ) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in like filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(pattern);
        self.filters_mut().push(FilterCondition::Pattern {
            column: column.to_string(),
            operator: PatternOperator::Like,
            param_index: idx,
        });
        self
    }

    /// Filter: column ILIKE pattern (case-insensitive)
    fn ilike<V: IntoSqlParam>(
        mut self,
        column: impl FilterColumn<Self::Row, V>,
        pattern: V,
    ) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in ilike filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(pattern);
        self.filters_mut().push(FilterCondition::Pattern {
            column: column.to_string(),
            operator: PatternOperator::ILike,
            param_index: idx,
        });
        self
    }

    /// Filter: column matches POSIX regular expression case-sensitively
    /// (PostgreSQL `~`, PostgREST `match`).
    fn regex<V: IntoSqlParam>(
        mut self,
        column: impl FilterColumn<Self::Row, V>,
        pattern: V,
    ) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in regex filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(pattern);
        self.filters_mut().push(FilterCondition::Pattern {
            column: column.to_string(),
            operator: PatternOperator::Regex,
            param_index: idx,
        });
        self
    }

    /// Filter: column matches POSIX regular expression case-insensitively
    /// (PostgreSQL `~*`, PostgREST `imatch`).
    fn regex_icase<V: IntoSqlParam>(
        mut self,
        column: impl FilterColumn<Self::Row, V>,
        pattern: V,
    ) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in regex_icase filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(pattern);
        self.filters_mut().push(FilterCondition::Pattern {
            column: column.to_string(),
            operator: PatternOperator::RegexIcase,
            param_index: idx,
        });
        self
    }

    /// Filter: column IS NULL / IS NOT NULL / IS TRUE / IS FALSE
    fn is(mut self, column: impl AnyColumn<Self::Row>, value: IsValue) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in is filter: {e}"
            )));
            return self;
        }
        self.filters_mut().push(FilterCondition::Is {
            column: column.to_string(),
            value,
        });
        self
    }

    /// Filter: column IN (val1, val2, ...)
    fn in_<V: IntoSqlParam>(
        mut self,
        column: impl FilterColumn<Self::Row, V>,
        values: Vec<V>,
    ) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in in_ filter: {e}"
            )));
            return self;
        }
        let indices: Vec<usize> = values
            .into_iter()
            .map(|v| self.params_mut().push_value(v))
            .collect();
        self.filters_mut().push(FilterCondition::In {
            column: column.to_string(),
            param_indices: indices,
        });
        self
    }

    /// Filter: column NOT IN (val1, val2, ...) (PostgREST `not.in.(...)`).
    fn not_in<V: IntoSqlParam>(
        mut self,
        column: impl FilterColumn<Self::Row, V>,
        values: Vec<V>,
    ) -> Self {
        let column = column.column_name();
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in not_in filter: {e}"
            )));
            return self;
        }
        let indices: Vec<usize> = values
            .into_iter()
            .map(|v| self.params_mut().push_value(v))
            .collect();
        self.filters_mut()
            .push(FilterCondition::Not(Box::new(FilterCondition::In {
                column: column.to_string(),
                param_indices: indices,
            })));
        self
    }

    /// Filter: column @> value (contains)
    fn contains(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in contains filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::Contains,
            param_index: idx,
        });
        self
    }

    /// Filter: column <@ value (contained by)
    fn contained_by(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in contained_by filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::ContainedBy,
            param_index: idx,
        });
        self
    }

    /// Filter: column && value (overlaps)
    fn overlaps(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in overlaps filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::Overlaps,
            param_index: idx,
        });
        self
    }

    /// Filter: column >> value (range strictly greater than)
    fn range_gt(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in range_gt filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::RangeGt,
            param_index: idx,
        });
        self
    }

    /// Filter: column &> value (range greater than or equal)
    fn range_gte(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in range_gte filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::RangeGte,
            param_index: idx,
        });
        self
    }

    /// Filter: column << value (range strictly less than)
    fn range_lt(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in range_lt filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::RangeLt,
            param_index: idx,
        });
        self
    }

    /// Filter: column &< value (range less than or equal)
    fn range_lte(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in range_lte filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::RangeLte,
            param_index: idx,
        });
        self
    }

    /// Filter: column -|- value (range adjacent)
    fn range_adjacent(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in range_adjacent filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::ArrayRange {
            column: column.to_string(),
            operator: ArrayRangeOperator::RangeAdjacent,
            param_index: idx,
        });
        self
    }

    /// Full-text search filter.
    fn text_search(
        mut self,
        column: &str,
        query: impl IntoSqlParam,
        search_type: TextSearchType,
        config: Option<&str>,
    ) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in text_search filter: {e}"
            )));
            return self;
        }
        if let Some(Err(e)) = config.map(validate_text_search_config) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid config in text_search filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(query);
        self.filters_mut().push(FilterCondition::TextSearch {
            column: column.to_string(),
            query_param_index: idx,
            config: config.map(|s| s.to_string()),
            search_type,
        });
        self
    }

    /// Negate the filters added in a closure (several are combined with AND):
    /// `.not_filter(|f| f.eq("status", "done"))`.
    ///
    /// Renamed from `not` in 0.4; [`not`](Self::not) now takes a PostgREST
    /// operator like postgrest-js.
    fn not_filter(mut self, f: impl FnOnce(FilterCollector) -> FilterCollector) -> Self {
        let collector = f(FilterCollector::new(self.params_mut()));
        if let Some(condition) = collector.into_single_condition() {
            self.filters_mut()
                .push(FilterCondition::Not(Box::new(condition)));
        }
        self
    }

    /// OR filter: combine multiple conditions with OR.
    fn or_filter(mut self, f: impl FnOnce(FilterCollector) -> FilterCollector) -> Self {
        let collector = f(FilterCollector::new(self.params_mut()));
        let conditions = collector.into_conditions();
        if !conditions.is_empty() {
            self.filters_mut().push(FilterCondition::Or(conditions));
        }
        self
    }

    /// Match multiple column=value pairs (all must match).
    fn match_filter(mut self, pairs: Vec<(&str, impl IntoSqlParam + Clone)>) -> Self {
        let mut conditions: Vec<(String, usize)> = Vec::with_capacity(pairs.len());
        for (col, val) in pairs {
            if let Err(e) = validate_column_name(col) {
                self.filters_mut().push(FilterCondition::Invalid(format!(
                    "Invalid column name in match_filter: {e}"
                )));
                return self;
            }
            let idx = self.params_mut().push_value(val);
            conditions.push((col.to_string(), idx));
        }
        if !conditions.is_empty() {
            self.filters_mut()
                .push(FilterCondition::Match { conditions });
        }
        self
    }

    /// Raw SQL filter escape hatch: `raw_sql` is pasted into the `WHERE`
    /// clause verbatim (wrapped in parentheses).
    ///
    /// **This is an SQL injection sink.** Never build `raw_sql` from user
    /// input; use the typed filter methods (which bind parameters) instead.
    /// Direct-SQL backend only: the REST backend rejects it.
    ///
    /// Renamed from `filter` in 0.4; [`filter`](Self::filter) now takes a
    /// PostgREST operator like postgrest-js.
    fn raw_sql_filter(mut self, raw_sql: &str) -> Self {
        self.filters_mut()
            .push(FilterCondition::Raw(raw_sql.to_string()));
        self
    }

    /// Filter with a PostgREST operator, like postgrest-js `filter()`:
    /// `.filter("id", "in", "(1,2,3)")` sends `id=in.(1,2,3)`.
    ///
    /// `operator` must be a PostgREST operator (`eq`, `neq`, `gt`, `gte`,
    /// `lt`, `lte`, `like`, `ilike`, `match`, `imatch`, `in`, `is`,
    /// `isdistinct`, `fts`, `plfts`, `phfts`, `wfts`, `cs`, `cd`, `ov`, `sl`,
    /// `sr`, `nxr`, `nxl`, `adj`), optionally with a `(any)` / `(all)`
    /// quantifier (`like(all)`) or, for the text search operators, a
    /// configuration (`fts(english)`); anything else makes `execute()` fail.
    /// `value` is raw PostgREST value syntax (`(1,2)` for `in`, `{a,b}` for
    /// arrays); it is percent-encoded but not escaped, so list syntax in it
    /// is interpreted by PostgREST. **Security:** do not interpolate untrusted
    /// user input into `value` for list/range operators (`in`, `cs`, `cd`,
    /// `ov`, etc.) without quoting; prefer typed methods such as [`eq`](Self::eq)
    /// and [`in_`](Self::in_).
    ///
    /// With direct SQL the common operators are translated to SQL; `value`
    /// is then bound as an integer, float, boolean or text parameter
    /// depending on what it parses as. `match`/`imatch` and quantified
    /// operators other than `like`/`ilike` are REST only.
    fn filter(mut self, column: &str, operator: &str, value: &str) -> Self {
        let condition = postgrest_filter(column, operator, value, self.params_mut(), "filter");
        self.filters_mut().push(condition);
        self
    }

    /// Negated PostgREST-operator filter, like postgrest-js `not()`:
    /// `.not("status", "in", "(done,failed)")` sends `status=not.in.(done,failed)`.
    /// See [`filter`](Self::filter) for `operator` and `value`.
    ///
    /// For a negated group of typed filters use
    /// [`not_filter`](Self::not_filter).
    fn not(mut self, column: &str, operator: &str, value: &str) -> Self {
        let condition = postgrest_filter(column, operator, value, self.params_mut(), "not");
        let condition = match condition {
            FilterCondition::Invalid(msg) => FilterCondition::Invalid(msg),
            other => FilterCondition::Not(Box::new(other)),
        };
        self.filters_mut().push(condition);
        self
    }

    /// Filter: column IS DISTINCT FROM value (PostgREST `isdistinct`):
    /// like `neq`, but NULL is treated as a comparable value.
    // Builder method named after PostgREST's `isdistinct` operator (supabase-js
    // `isDistinct`), not a predicate, so it consumes `self` like every filter.
    #[allow(clippy::wrong_self_convention)]
    fn is_distinct(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters_mut().push(FilterCondition::Invalid(format!(
                "Invalid column name in is_distinct filter: {e}"
            )));
            return self;
        }
        let idx = self.params_mut().push_value(value);
        self.filters_mut().push(FilterCondition::Comparison {
            column: column.to_string(),
            operator: FilterOperator::IsDistinct,
            param_index: idx,
        });
        self
    }

    /// Filter: column matches every pattern (`LIKE ALL`, PostgREST `like(all)`).
    fn like_all_of<S: Into<String>>(self, column: &str, patterns: Vec<S>) -> Self {
        push_pattern_list(
            self,
            column,
            patterns,
            PatternOperator::Like,
            PatternQuantifier::All,
            "like_all_of",
        )
    }

    /// Filter: column matches any pattern (`LIKE ANY`, PostgREST `like(any)`).
    fn like_any_of<S: Into<String>>(self, column: &str, patterns: Vec<S>) -> Self {
        push_pattern_list(
            self,
            column,
            patterns,
            PatternOperator::Like,
            PatternQuantifier::Any,
            "like_any_of",
        )
    }

    /// Filter: column matches every pattern, case-insensitively
    /// (`ILIKE ALL`, PostgREST `ilike(all)`).
    fn ilike_all_of<S: Into<String>>(self, column: &str, patterns: Vec<S>) -> Self {
        push_pattern_list(
            self,
            column,
            patterns,
            PatternOperator::ILike,
            PatternQuantifier::All,
            "ilike_all_of",
        )
    }

    /// Filter: column matches any pattern, case-insensitively
    /// (`ILIKE ANY`, PostgREST `ilike(any)`).
    fn ilike_any_of<S: Into<String>>(self, column: &str, patterns: Vec<S>) -> Self {
        push_pattern_list(
            self,
            column,
            patterns,
            PatternOperator::ILike,
            PatternQuantifier::Any,
            "ilike_any_of",
        )
    }

    /// Raw PostgREST `or` filter, like postgrest-js `or()`:
    /// `.or_raw("age.lt.18,age.gt.65")` sends `or=(age.lt.18,age.gt.65)`.
    ///
    /// The string is PostgREST logic-tree syntax and is sent as-is
    /// (percent-encoded); quote values containing `,` `.` `(` `)` `"` `\`
    /// yourself. **Security:** this is a PostgREST filter-injection sink —
    /// never interpolate untrusted user input directly into `filters`; use
    /// [`or_filter`](Self::or_filter) for typed values. Unbalanced parentheses
    /// are rejected. REST only.
    fn or_raw(mut self, filters: &str) -> Self {
        let condition = or_raw_condition(filters, None);
        self.filters_mut().push(condition);
        self
    }

    /// [`or_raw`](Self::or_raw) on a referenced (embedded) table:
    /// `.or_raw_referenced("cities", "name.eq.Paris,name.eq.Rome")` sends
    /// `cities.or=(name.eq.Paris,name.eq.Rome)`. REST only.
    fn or_raw_referenced(mut self, referenced_table: &str, filters: &str) -> Self {
        let condition = or_raw_condition(filters, Some(referenced_table));
        self.filters_mut().push(condition);
        self
    }
}

/// Shared body of the `like_all_of` family.
fn push_pattern_list<F: Filterable, S: Into<String>>(
    mut builder: F,
    column: &str,
    patterns: Vec<S>,
    operator: PatternOperator,
    quantifier: PatternQuantifier,
    method: &str,
) -> F {
    if let Err(e) = validate_column_name(column) {
        builder.filters_mut().push(FilterCondition::Invalid(format!(
            "Invalid column name in {method} filter: {e}"
        )));
        return builder;
    }
    let patterns: Vec<String> = patterns.into_iter().map(Into::into).collect();
    let idx = builder.params_mut().push(SqlParam::TextArray(patterns));
    builder.filters_mut().push(FilterCondition::PatternList {
        column: column.to_string(),
        operator,
        quantifier,
        param_index: idx,
    });
    builder
}

/// Build the condition for `or_raw` / `or_raw_referenced`.
fn or_raw_condition(filters: &str, referenced_table: Option<&str>) -> FilterCondition {
    if let Some(table) = referenced_table {
        if let Err(e) = validate_column_name(table) {
            return FilterCondition::Invalid(format!(
                "Invalid referenced table in or_raw_referenced: {e}"
            ));
        }
    }
    if filters.trim().is_empty() {
        return FilterCondition::Invalid("or_raw filter cannot be empty".to_string());
    }
    if !parens_balanced(filters) {
        return FilterCondition::Invalid(format!(
            "Invalid or_raw filter {filters:?}: unbalanced parentheses"
        ));
    }
    FilterCondition::OrRaw {
        filters: filters.to_string(),
        referenced_table: referenced_table.map(str::to_string),
    }
}

/// Whether the parentheses outside double-quoted segments are balanced.
/// Inside quotes a backslash escapes the next character.
fn parens_balanced(s: &str) -> bool {
    let mut depth: i64 = 0;
    let mut quoted = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => {
                chars.next();
            }
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0 && !quoted
}

/// PostgREST operators accepted by `filter()` / `not()`.
const POSTGREST_OPERATORS: &[&str] = &[
    "eq",
    "neq",
    "gt",
    "gte",
    "lt",
    "lte",
    "like",
    "ilike",
    "match",
    "imatch",
    "in",
    "is",
    "isdistinct",
    "fts",
    "plfts",
    "phfts",
    "wfts",
    "cs",
    "cd",
    "ov",
    "sl",
    "sr",
    "nxr",
    "nxl",
    "adj",
];

/// Operators that take an `(any)` / `(all)` quantifier.
const QUANTIFIABLE_OPERATORS: &[&str] = &[
    "eq", "neq", "gt", "gte", "lt", "lte", "like", "ilike", "match", "imatch",
];

/// Text search operators, which take an optional `(config)`.
const TEXT_SEARCH_OPERATORS: &[&str] = &["fts", "plfts", "phfts", "wfts"];

/// Split a PostgREST operator into its base name and optional
/// parenthesised argument, validating both against the allowlist.
pub(crate) fn parse_postgrest_operator(operator: &str) -> Result<(&str, Option<&str>), String> {
    let (base, arg) = match operator.find('(') {
        Some(open) => {
            let arg = operator[open + 1..]
                .strip_suffix(')')
                .ok_or_else(|| format!("Invalid PostgREST operator {operator:?}"))?;
            (&operator[..open], Some(arg))
        }
        None => (operator, None),
    };
    if !POSTGREST_OPERATORS.contains(&base) {
        return Err(format!(
            "Unknown PostgREST operator {operator:?} (expected one of {})",
            POSTGREST_OPERATORS.join(", ")
        ));
    }
    match arg {
        None => {}
        Some("any" | "all") if QUANTIFIABLE_OPERATORS.contains(&base) => {}
        Some(cfg) if TEXT_SEARCH_OPERATORS.contains(&base) => {
            validate_text_search_config(cfg)
                .map_err(|e| format!("Invalid operator {operator:?}: {e}"))?;
        }
        Some(_) => return Err(format!("Invalid PostgREST operator {operator:?}")),
    }
    Ok((base, arg))
}

/// Build the condition for `filter()` / `not()`.
fn postgrest_filter(
    column: &str,
    operator: &str,
    value: &str,
    params: &mut ParamStore,
    method: &str,
) -> FilterCondition {
    if let Err(e) = validate_column_name(column) {
        return FilterCondition::Invalid(format!("Invalid column name in {method} filter: {e}"));
    }
    let (base, arg) = match parse_postgrest_operator(operator) {
        Ok(parsed) => parsed,
        Err(e) => return FilterCondition::Invalid(format!("Invalid {method} filter: {e}")),
    };
    let sql = postgrest_to_sql(column, base, arg, value, params).unwrap_or_else(|e| {
        FilterCondition::Invalid(format!(
            "{method}({column:?}, {operator:?}, ..) is not supported with direct SQL: {e}"
        ))
    });
    FilterCondition::Postgrest {
        column: column.to_string(),
        operator: operator.to_string(),
        value: value.to_string(),
        sql: Box::new(sql),
    }
}

/// Translate a validated PostgREST operator and raw value into the
/// equivalent direct-SQL condition. Parameters are only pushed when the
/// translation succeeds, so a failed translation leaves no unbound parameter.
fn postgrest_to_sql(
    column: &str,
    base: &str,
    arg: Option<&str>,
    value: &str,
    params: &mut ParamStore,
) -> Result<FilterCondition, String> {
    let column = column.to_string();
    let comparison = |op| -> Option<FilterOperator> {
        Some(match op {
            "eq" => FilterOperator::Eq,
            "neq" => FilterOperator::Neq,
            "gt" => FilterOperator::Gt,
            "gte" => FilterOperator::Gte,
            "lt" => FilterOperator::Lt,
            "lte" => FilterOperator::Lte,
            "isdistinct" => FilterOperator::IsDistinct,
            _ => return None,
        })
    };
    let pattern = |op| match op {
        "like" => Some(PatternOperator::Like),
        "ilike" => Some(PatternOperator::ILike),
        _ => None,
    };
    // PostgREST accepts `*` as the LIKE wildcard (`%` must be URL-encoded).
    let like_pattern = |p: &str| p.replace('*', "%");

    if let Some(operator) = pattern(base) {
        return match arg {
            None => {
                let param_index = params.push(SqlParam::Text(like_pattern(value)));
                Ok(FilterCondition::Pattern {
                    column,
                    operator,
                    param_index,
                })
            }
            Some(q) => {
                let quantifier = if q == "all" {
                    PatternQuantifier::All
                } else {
                    PatternQuantifier::Any
                };
                let items = parse_postgrest_list(value, '{', '}')?;
                let items = items.iter().map(|p| like_pattern(p)).collect();
                let param_index = params.push(SqlParam::TextArray(items));
                Ok(FilterCondition::PatternList {
                    column,
                    operator,
                    quantifier,
                    param_index,
                })
            }
        };
    }
    if arg.is_some() && QUANTIFIABLE_OPERATORS.contains(&base) {
        return Err(format!(
            "quantified operator {base}({})",
            arg.unwrap_or_default()
        ));
    }
    if let Some(operator) = comparison(base) {
        let param_index = params.push(infer_param(value));
        return Ok(FilterCondition::Comparison {
            column,
            operator,
            param_index,
        });
    }
    match base {
        "in" => {
            let items = parse_postgrest_list(value, '(', ')')?;
            let param_indices = items
                .iter()
                .map(|item| params.push(infer_param(item)))
                .collect();
            Ok(FilterCondition::In {
                column,
                param_indices,
            })
        }
        "is" => {
            let value = match value.to_ascii_lowercase().as_str() {
                "null" => IsValue::Null,
                "not_null" => IsValue::NotNull,
                "true" => IsValue::True,
                "false" => IsValue::False,
                other => return Err(format!("unsupported `is` value {other:?}")),
            };
            Ok(FilterCondition::Is { column, value })
        }
        "fts" | "plfts" | "phfts" | "wfts" => {
            let search_type = match base {
                "fts" => TextSearchType::Tsquery,
                "plfts" => TextSearchType::Plain,
                "phfts" => TextSearchType::Phrase,
                _ => TextSearchType::Websearch,
            };
            let query_param_index = params.push(SqlParam::Text(value.to_string()));
            Ok(FilterCondition::TextSearch {
                column,
                query_param_index,
                config: arg.map(str::to_string),
                search_type,
            })
        }
        "cs" | "cd" | "ov" | "sl" | "sr" | "nxr" | "nxl" | "adj" => {
            let operator = match base {
                "cs" => ArrayRangeOperator::Contains,
                "cd" => ArrayRangeOperator::ContainedBy,
                "ov" => ArrayRangeOperator::Overlaps,
                "sl" => ArrayRangeOperator::RangeLt,
                "sr" => ArrayRangeOperator::RangeGt,
                "nxr" => ArrayRangeOperator::RangeLte,
                "nxl" => ArrayRangeOperator::RangeGte,
                _ => ArrayRangeOperator::RangeAdjacent,
            };
            let param_index = params.push(SqlParam::Text(value.to_string()));
            Ok(FilterCondition::ArrayRange {
                column,
                operator,
                param_index,
            })
        }
        other => Err(format!("operator {other:?}")),
    }
}

/// Bind a raw PostgREST value as the most specific parameter type it
/// parses as: integer, finite float, boolean, otherwise text.
fn infer_param(value: &str) -> SqlParam {
    if let Ok(n) = value.parse::<i64>() {
        return match i32::try_from(n) {
            Ok(n) => SqlParam::I32(n),
            Err(_) => SqlParam::I64(n),
        };
    }
    if value.contains(|c: char| c.is_ascii_digit()) {
        if let Ok(f) = value.parse::<f64>() {
            if f.is_finite() {
                return SqlParam::F64(f);
            }
        }
    }
    match value {
        "true" => SqlParam::Bool(true),
        "false" => SqlParam::Bool(false),
        _ => SqlParam::Text(value.to_string()),
    }
}

/// Parse a PostgREST list (`(a,"b,c")` or `{a,b}`) into its unquoted items.
/// Double-quoted items may contain the delimiters; `\` escapes inside quotes.
pub(crate) fn parse_postgrest_list(
    value: &str,
    open: char,
    close: char,
) -> Result<Vec<String>, String> {
    let inner = value
        .trim()
        .strip_prefix(open)
        .and_then(|v| v.strip_suffix(close))
        .ok_or_else(|| format!("expected a list in the form {open}a,b{close}, got {value:?}"))?;
    let mut items = Vec::new();
    if inner.is_empty() {
        return Ok(items);
    }
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => quoted = !quoted,
            ',' if !quoted => items.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    if quoted {
        return Err(format!("unterminated quote in list {value:?}"));
    }
    items.push(current);
    Ok(items)
}

impl Filterable for FilterCollector<'_> {
    type Row = supabase_client_core::Row;
    fn filters_mut(&mut self) -> &mut Vec<FilterCondition> {
        &mut self.filters
    }
    fn params_mut(&mut self) -> &mut ParamStore {
        self.params
    }
}

/// Temporary collector used in closures for `not_filter()` and `or_filter()`.
///
/// It implements [`Filterable`], so every filter method (`in_`, `contains`,
/// `text_search`, `like_all_of`, `filter`, nested `or_filter` /
/// `not_filter`, ...) is available inside the closure.
pub struct FilterCollector<'a> {
    filters: Vec<FilterCondition>,
    params: &'a mut ParamStore,
}

impl<'a> FilterCollector<'a> {
    /// Create a collector that records its filters and bound values in `params`.
    pub fn new(params: &'a mut ParamStore) -> Self {
        Self {
            filters: Vec::new(),
            params,
        }
    }

    /// Match rows where `column` is equal to `value` (`eq`).
    pub fn eq(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(value);
            self.filters.push(FilterCondition::Comparison {
                column: column.to_string(),
                operator: FilterOperator::Eq,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` is not equal to `value` (`neq`).
    pub fn neq(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(value);
            self.filters.push(FilterCondition::Comparison {
                column: column.to_string(),
                operator: FilterOperator::Neq,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` is greater than `value` (`gt`).
    pub fn gt(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(value);
            self.filters.push(FilterCondition::Comparison {
                column: column.to_string(),
                operator: FilterOperator::Gt,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` is greater than or equal to `value` (`gte`).
    pub fn gte(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(value);
            self.filters.push(FilterCondition::Comparison {
                column: column.to_string(),
                operator: FilterOperator::Gte,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` is less than `value` (`lt`).
    pub fn lt(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(value);
            self.filters.push(FilterCondition::Comparison {
                column: column.to_string(),
                operator: FilterOperator::Lt,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` is less than or equal to `value` (`lte`).
    pub fn lte(mut self, column: &str, value: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(value);
            self.filters.push(FilterCondition::Comparison {
                column: column.to_string(),
                operator: FilterOperator::Lte,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` matches the case-sensitive `LIKE` `pattern` (`like`).
    pub fn like(mut self, column: &str, pattern: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(pattern);
            self.filters.push(FilterCondition::Pattern {
                column: column.to_string(),
                operator: PatternOperator::Like,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` matches the case-insensitive `ILIKE` `pattern` (`ilike`).
    pub fn ilike(mut self, column: &str, pattern: impl IntoSqlParam) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            let idx = self.params.push_value(pattern);
            self.filters.push(FilterCondition::Pattern {
                column: column.to_string(),
                operator: PatternOperator::ILike,
                param_index: idx,
            });
        }
        self
    }

    /// Match rows where `column` IS the given [`IsValue`] (`is`): `NULL`, `TRUE` or `FALSE`.
    pub fn is(mut self, column: &str, value: IsValue) -> Self {
        if let Err(e) = validate_column_name(column) {
            self.filters.push(FilterCondition::Invalid(format!(
                "Invalid column name in filter: {e}"
            )));
        } else {
            self.filters.push(FilterCondition::Is {
                column: column.to_string(),
                value,
            });
        }
        self
    }

    /// Consume the collector, returning the recorded conditions (combined with AND by the caller).
    pub fn into_conditions(self) -> Vec<FilterCondition> {
        self.filters
    }

    /// Consume the collector, returning one condition: the only one recorded, an `AND` of several, or `None` when empty.
    pub fn into_single_condition(self) -> Option<FilterCondition> {
        let mut filters = self.filters;
        if filters.len() == 1 {
            Some(filters.remove(0))
        } else if filters.is_empty() {
            None
        } else {
            Some(FilterCondition::And(filters))
        }
    }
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
    fn test_eq_adds_comparison_filter() {
        let builder = make_select().eq("name", "Alice");
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::Comparison {
                column,
                operator,
                param_index,
            } => {
                assert_eq!(column, "name");
                assert_eq!(*operator, FilterOperator::Eq);
                assert_eq!(*param_index, 1);
            }
            _ => panic!("expected Comparison filter"),
        }
    }

    #[test]
    fn test_neq_adds_comparison_filter() {
        let builder = make_select().neq("status", "inactive");
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::Comparison {
                column, operator, ..
            } => {
                assert_eq!(column, "status");
                assert_eq!(*operator, FilterOperator::Neq);
            }
            _ => panic!("expected Comparison filter"),
        }
    }

    #[test]
    fn test_gt_adds_comparison_filter() {
        let builder = make_select().gt("age", 18i32);
        match &builder.parts.filters[0] {
            FilterCondition::Comparison {
                column, operator, ..
            } => {
                assert_eq!(column, "age");
                assert_eq!(*operator, FilterOperator::Gt);
            }
            _ => panic!("expected Comparison filter"),
        }
    }

    #[test]
    fn test_gte_adds_comparison_filter() {
        let builder = make_select().gte("score", 90i32);
        match &builder.parts.filters[0] {
            FilterCondition::Comparison {
                column, operator, ..
            } => {
                assert_eq!(column, "score");
                assert_eq!(*operator, FilterOperator::Gte);
            }
            _ => panic!("expected Comparison filter"),
        }
    }

    #[test]
    fn test_lt_adds_comparison_filter() {
        let builder = make_select().lt("price", 100i32);
        match &builder.parts.filters[0] {
            FilterCondition::Comparison {
                column, operator, ..
            } => {
                assert_eq!(column, "price");
                assert_eq!(*operator, FilterOperator::Lt);
            }
            _ => panic!("expected Comparison filter"),
        }
    }

    #[test]
    fn test_lte_adds_comparison_filter() {
        let builder = make_select().lte("count", 50i32);
        match &builder.parts.filters[0] {
            FilterCondition::Comparison {
                column, operator, ..
            } => {
                assert_eq!(column, "count");
                assert_eq!(*operator, FilterOperator::Lte);
            }
            _ => panic!("expected Comparison filter"),
        }
    }

    #[test]
    fn test_like_adds_pattern_filter() {
        let builder = make_select().like("name", "%test%");
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::Pattern {
                column, operator, ..
            } => {
                assert_eq!(column, "name");
                assert_eq!(*operator, PatternOperator::Like);
            }
            _ => panic!("expected Pattern filter"),
        }
    }

    #[test]
    fn test_ilike_adds_pattern_filter() {
        let builder = make_select().ilike("name", "%TEST%");
        match &builder.parts.filters[0] {
            FilterCondition::Pattern {
                column, operator, ..
            } => {
                assert_eq!(column, "name");
                assert_eq!(*operator, PatternOperator::ILike);
            }
            _ => panic!("expected Pattern filter"),
        }
    }

    #[test]
    fn test_is_null() {
        let builder = make_select().is("deleted_at", IsValue::Null);
        match &builder.parts.filters[0] {
            FilterCondition::Is { column, value } => {
                assert_eq!(column, "deleted_at");
                assert_eq!(*value, IsValue::Null);
            }
            _ => panic!("expected Is filter"),
        }
    }

    #[test]
    fn test_is_not_null() {
        let builder = make_select().is("name", IsValue::NotNull);
        match &builder.parts.filters[0] {
            FilterCondition::Is { value, .. } => assert_eq!(*value, IsValue::NotNull),
            _ => panic!("expected Is filter"),
        }
    }

    #[test]
    fn test_is_true() {
        let builder = make_select().is("active", IsValue::True);
        match &builder.parts.filters[0] {
            FilterCondition::Is { value, .. } => assert_eq!(*value, IsValue::True),
            _ => panic!("expected Is filter"),
        }
    }

    #[test]
    fn test_is_false() {
        let builder = make_select().is("active", IsValue::False);
        match &builder.parts.filters[0] {
            FilterCondition::Is { value, .. } => assert_eq!(*value, IsValue::False),
            _ => panic!("expected Is filter"),
        }
    }

    #[test]
    fn test_in_with_values() {
        let builder = make_select().in_("id", vec![1i32, 2, 3]);
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::In {
                column,
                param_indices,
            } => {
                assert_eq!(column, "id");
                assert_eq!(param_indices.len(), 3);
                assert_eq!(param_indices[0], 1);
                assert_eq!(param_indices[1], 2);
                assert_eq!(param_indices[2], 3);
            }
            _ => panic!("expected In filter"),
        }
    }

    #[test]
    fn test_contains_adds_array_range_filter() {
        let builder = make_select().contains("tags", "rust");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange {
                column, operator, ..
            } => {
                assert_eq!(column, "tags");
                assert_eq!(*operator, ArrayRangeOperator::Contains);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_contained_by_adds_array_range_filter() {
        let builder = make_select().contained_by("tags", "all_tags");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange {
                column, operator, ..
            } => {
                assert_eq!(column, "tags");
                assert_eq!(*operator, ArrayRangeOperator::ContainedBy);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_overlaps_adds_array_range_filter() {
        let builder = make_select().overlaps("tags", "some_tags");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange {
                column, operator, ..
            } => {
                assert_eq!(column, "tags");
                assert_eq!(*operator, ArrayRangeOperator::Overlaps);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_range_gt() {
        let builder = make_select().range_gt("period", "[2024-01-01,2024-12-31]");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange { operator, .. } => {
                assert_eq!(*operator, ArrayRangeOperator::RangeGt);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_range_gte() {
        let builder = make_select().range_gte("period", "[2024-01-01,2024-12-31]");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange { operator, .. } => {
                assert_eq!(*operator, ArrayRangeOperator::RangeGte);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_range_lt() {
        let builder = make_select().range_lt("period", "[2024-01-01,2024-12-31]");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange { operator, .. } => {
                assert_eq!(*operator, ArrayRangeOperator::RangeLt);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_range_lte() {
        let builder = make_select().range_lte("period", "[2024-01-01,2024-12-31]");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange { operator, .. } => {
                assert_eq!(*operator, ArrayRangeOperator::RangeLte);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_range_adjacent() {
        let builder = make_select().range_adjacent("period", "[2024-01-01,2024-12-31]");
        match &builder.parts.filters[0] {
            FilterCondition::ArrayRange { operator, .. } => {
                assert_eq!(*operator, ArrayRangeOperator::RangeAdjacent);
            }
            _ => panic!("expected ArrayRange filter"),
        }
    }

    #[test]
    fn test_text_search_without_config() {
        let builder = make_select().text_search("body", "hello world", TextSearchType::Plain, None);
        match &builder.parts.filters[0] {
            FilterCondition::TextSearch {
                column,
                config,
                search_type,
                ..
            } => {
                assert_eq!(column, "body");
                assert!(config.is_none());
                assert_eq!(*search_type, TextSearchType::Plain);
            }
            _ => panic!("expected TextSearch filter"),
        }
    }

    #[test]
    fn test_text_search_with_config() {
        let builder = make_select().text_search(
            "body",
            "hello world",
            TextSearchType::Websearch,
            Some("english"),
        );
        match &builder.parts.filters[0] {
            FilterCondition::TextSearch {
                config,
                search_type,
                ..
            } => {
                assert_eq!(config.as_deref(), Some("english"));
                assert_eq!(*search_type, TextSearchType::Websearch);
            }
            _ => panic!("expected TextSearch filter"),
        }
    }

    #[test]
    fn test_not_wraps_in_not() {
        let builder = make_select().not_filter(|f| f.eq("active", true));
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::Not(inner) => {
                assert!(matches!(inner.as_ref(), FilterCondition::Comparison { .. }));
            }
            _ => panic!("expected Not filter"),
        }
    }

    #[test]
    fn test_or_filter_wraps_in_or() {
        let builder = make_select().or_filter(|f| f.eq("a", 1i32).eq("b", 2i32));
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::Or(conditions) => {
                assert_eq!(conditions.len(), 2);
            }
            _ => panic!("expected Or filter"),
        }
    }

    #[test]
    fn test_match_filter_creates_match_conditions() {
        let builder = make_select().match_filter(vec![("name", "Alice"), ("age", "30")]);
        assert_eq!(builder.parts.filters.len(), 1);
        match &builder.parts.filters[0] {
            FilterCondition::Match { conditions } => {
                assert_eq!(conditions.len(), 2);
                assert_eq!(conditions[0].0, "name");
                assert_eq!(conditions[1].0, "age");
            }
            _ => panic!("expected Match filter"),
        }
    }

    #[test]
    fn test_filter_raw_sql() {
        let builder = make_select().raw_sql_filter("age > 18 AND status = 'active'");
        match &builder.parts.filters[0] {
            FilterCondition::Raw(sql) => {
                assert_eq!(sql, "age > 18 AND status = 'active'");
            }
            _ => panic!("expected Raw filter"),
        }
    }

    fn assert_rejected<T>(builder: SelectBuilder<T>) {
        assert_eq!(builder.parts.filters.len(), 1);
        assert!(matches!(
            builder.parts.filters[0],
            FilterCondition::Invalid(_)
        ));
        assert!(builder.parts.check_valid().is_err());
    }

    #[test]
    fn test_invalid_column_name_is_recorded_not_dropped() {
        assert_rejected(make_select().eq("bad;col", "value"));
    }

    #[test]
    fn test_invalid_column_name_in_neq_is_recorded() {
        assert_rejected(make_select().neq("bad\"col", "value"));
    }

    #[test]
    fn test_invalid_column_name_in_like_is_recorded() {
        assert_rejected(make_select().like("bad--col", "%test%"));
    }

    #[test]
    fn test_invalid_column_name_in_is_is_recorded() {
        assert_rejected(make_select().is("", IsValue::Null));
    }

    #[test]
    fn test_every_filter_method_records_invalid_column() {
        let bad = "id\"";
        assert_rejected(make_select().eq(bad, 1));
        assert_rejected(make_select().gt(bad, 1));
        assert_rejected(make_select().gte(bad, 1));
        assert_rejected(make_select().lt(bad, 1));
        assert_rejected(make_select().lte(bad, 1));
        assert_rejected(make_select().ilike(bad, "x"));
        assert_rejected(make_select().in_(bad, vec![1, 2]));
        assert_rejected(make_select().contains(bad, "x"));
        assert_rejected(make_select().contained_by(bad, "x"));
        assert_rejected(make_select().overlaps(bad, "x"));
        assert_rejected(make_select().range_gt(bad, "x"));
        assert_rejected(make_select().range_gte(bad, "x"));
        assert_rejected(make_select().range_lt(bad, "x"));
        assert_rejected(make_select().range_lte(bad, "x"));
        assert_rejected(make_select().range_adjacent(bad, "x"));
        assert_rejected(make_select().text_search(bad, "x", TextSearchType::Plain, None));
        assert_rejected(make_select().match_filter(vec![("ok", 1), (bad, 2)]));
    }

    #[test]
    fn test_invalid_text_search_config_is_recorded() {
        assert_rejected(make_select().text_search(
            "body",
            "x",
            TextSearchType::Plain,
            Some("english', $1) OR true OR to_tsquery('english"),
        ));
        let ok = make_select().text_search(
            "body",
            "x",
            TextSearchType::Plain,
            Some("pg_catalog.english"),
        );
        assert!(ok.parts.check_valid().is_ok());
    }

    #[test]
    fn test_invalid_column_inside_not_and_or_is_recorded() {
        let b = make_select().not_filter(|f| f.eq("bad\"", 1));
        assert!(b.parts.check_valid().is_err());
        let b = make_select().or_filter(|f| f.eq("ok", 1).eq("bad\"", 2));
        assert!(b.parts.check_valid().is_err());
    }

    // ---- FilterCollector ----

    #[test]
    fn test_filter_collector_into_conditions() {
        let mut params = ParamStore::new();
        let collector = FilterCollector::new(&mut params)
            .eq("a", 1i32)
            .eq("b", 2i32);
        let conditions = collector.into_conditions();
        assert_eq!(conditions.len(), 2);
    }

    #[test]
    fn test_filter_collector_into_single_condition_single() {
        let mut params = ParamStore::new();
        let collector = FilterCollector::new(&mut params).eq("a", 1i32);
        let condition = collector.into_single_condition();
        assert!(condition.is_some());
        assert!(matches!(
            condition.unwrap(),
            FilterCondition::Comparison { .. }
        ));
    }

    #[test]
    fn test_filter_collector_into_single_condition_empty() {
        let mut params = ParamStore::new();
        let collector = FilterCollector::new(&mut params);
        let condition = collector.into_single_condition();
        assert!(condition.is_none());
    }

    #[test]
    fn test_filter_collector_into_single_condition_multiple() {
        let mut params = ParamStore::new();
        let collector = FilterCollector::new(&mut params)
            .eq("a", 1i32)
            .neq("b", 2i32);
        let condition = collector.into_single_condition();
        assert!(condition.is_some());
        assert!(matches!(condition.unwrap(), FilterCondition::And(_)));
    }

    #[test]
    fn test_filter_collector_all_methods() {
        let mut params = ParamStore::new();
        let collector = FilterCollector::new(&mut params)
            .gt("a", 1i32)
            .gte("b", 2i32)
            .lt("c", 3i32)
            .lte("d", 4i32)
            .like("e", "%test%")
            .ilike("f", "%TEST%")
            .is("g", IsValue::Null);
        let conditions = collector.into_conditions();
        assert_eq!(conditions.len(), 7);
    }

    #[test]
    fn test_filter_collector_invalid_column_recorded() {
        let mut params = ParamStore::new();
        let collector = FilterCollector::new(&mut params)
            .eq("good_col", 1i32)
            .eq("bad;col", 2i32);
        let conditions = collector.into_conditions();
        assert_eq!(conditions.len(), 2);
        assert!(matches!(conditions[1], FilterCondition::Invalid(_)));
    }

    #[test]
    fn test_postgrest_filter_validates_operator() {
        for op in [
            "eq",
            "in",
            "cs",
            "like(all)",
            "ilike(any)",
            "fts(english)",
            "isdistinct",
        ] {
            let b = make_select().filter("c", op, "x");
            assert!(b.parts.check_valid().is_ok(), "{op} should be accepted");
        }
        for op in [
            "",
            "foo",
            "eq;",
            "in(all)",
            "fts(bad cfg)",
            "like(",
            "eq.x",
            "cs(any)",
        ] {
            let b = make_select().filter("c", op, "x");
            assert!(b.parts.check_valid().is_err(), "{op:?} should be rejected");
        }
        assert!(make_select()
            .filter("bad\"", "eq", "1")
            .parts
            .check_valid()
            .is_err());
    }

    #[test]
    fn test_postgrest_filter_translates_to_sql_conditions() {
        let b = make_select().filter("id", "in", "(1,\"a,b\",3)");
        match &b.parts.filters[0] {
            FilterCondition::Postgrest { sql, .. } => match sql.as_ref() {
                FilterCondition::In { param_indices, .. } => {
                    assert_eq!(param_indices.len(), 3);
                    assert!(matches!(b.params.get(0), Some(SqlParam::I32(1))));
                    assert!(matches!(b.params.get(1), Some(SqlParam::Text(t)) if t == "a,b"));
                }
                other => panic!("expected In, got {other:?}"),
            },
            other => panic!("expected Postgrest, got {other:?}"),
        }

        let b = make_select().filter("name", "like", "Al*");
        match &b.parts.filters[0] {
            FilterCondition::Postgrest { sql, .. } => {
                assert!(matches!(sql.as_ref(), FilterCondition::Pattern { .. }));
                assert!(matches!(b.params.get(0), Some(SqlParam::Text(t)) if t == "Al%"));
            }
            other => panic!("unexpected {other:?}"),
        }

        let b = make_select().filter("deleted_at", "is", "null");
        assert!(matches!(
            &b.parts.filters[0],
            FilterCondition::Postgrest { sql, .. }
                if matches!(sql.as_ref(), FilterCondition::Is { value: IsValue::Null, .. })
        ));

        // REST-only operator: valid for REST, Invalid for direct SQL, no params pushed
        let b = make_select().filter("name", "match", "^A");
        assert!(b.parts.check_valid().is_ok());
        assert!(b.params.is_empty());
        assert!(matches!(
            &b.parts.filters[0],
            FilterCondition::Postgrest { sql, .. } if matches!(sql.as_ref(), FilterCondition::Invalid(_))
        ));
    }

    #[test]
    fn test_postgrest_not_wraps_in_not() {
        let b = make_select().not("status", "eq", "done");
        assert!(matches!(&b.parts.filters[0], FilterCondition::Not(inner)
            if matches!(inner.as_ref(), FilterCondition::Postgrest { .. })));
        let b = make_select().not("status", "nope", "done");
        assert!(matches!(&b.parts.filters[0], FilterCondition::Invalid(_)));
    }

    #[test]
    fn test_parse_postgrest_list() {
        assert_eq!(
            parse_postgrest_list("(a,b)", '(', ')').unwrap(),
            vec!["a", "b"]
        );
        assert_eq!(
            parse_postgrest_list("{\"a\\\"b\",c}", '{', '}').unwrap(),
            vec!["a\"b", "c"]
        );
        assert!(parse_postgrest_list("()", '(', ')').unwrap().is_empty());
        assert!(parse_postgrest_list("a,b", '(', ')').is_err());
        assert!(parse_postgrest_list("(\"a)", '(', ')').is_err());
    }

    #[test]
    fn test_infer_param() {
        assert!(matches!(infer_param("12"), SqlParam::I32(12)));
        assert!(matches!(infer_param("5000000000"), SqlParam::I64(_)));
        assert!(matches!(infer_param("1.5"), SqlParam::F64(_)));
        assert!(matches!(infer_param("true"), SqlParam::Bool(true)));
        assert!(matches!(infer_param("inf"), SqlParam::Text(_)));
        assert!(matches!(infer_param("NaN"), SqlParam::Text(_)));
        assert!(matches!(infer_param("abc"), SqlParam::Text(_)));
    }

    #[test]
    fn test_pattern_list_filters() {
        let b = make_select()
            .like_all_of("name", vec!["%a%", "%b%"])
            .ilike_any_of("name", vec!["x%"]);
        assert!(matches!(
            &b.parts.filters[0],
            FilterCondition::PatternList {
                operator: PatternOperator::Like,
                quantifier: PatternQuantifier::All,
                ..
            }
        ));
        assert!(matches!(
            &b.parts.filters[1],
            FilterCondition::PatternList {
                operator: PatternOperator::ILike,
                quantifier: PatternQuantifier::Any,
                ..
            }
        ));
        assert!(matches!(b.params.get(0), Some(SqlParam::TextArray(a)) if a.len() == 2));
        assert!(make_select()
            .like_any_of("bad;", vec!["x"])
            .parts
            .check_valid()
            .is_err());
    }

    #[test]
    fn test_is_distinct() {
        let b = make_select().is_distinct("a", 1);
        assert!(matches!(
            &b.parts.filters[0],
            FilterCondition::Comparison {
                operator: FilterOperator::IsDistinct,
                ..
            }
        ));
    }

    #[test]
    fn test_or_raw_validation() {
        let b = make_select().or_raw("a.eq.1,b.in.(1,2)");
        assert!(matches!(
            &b.parts.filters[0],
            FilterCondition::OrRaw {
                referenced_table: None,
                ..
            }
        ));
        assert!(make_select()
            .or_raw("a.in.(1,2")
            .parts
            .check_valid()
            .is_err());
        assert!(make_select().or_raw("a.eq.1)").parts.check_valid().is_err());
        assert!(make_select().or_raw("").parts.check_valid().is_err());
        // parentheses inside quotes do not count
        assert!(make_select()
            .or_raw("a.eq.\"(\"")
            .parts
            .check_valid()
            .is_ok());
        let b = make_select().or_raw_referenced("cities", "name.eq.x");
        assert!(matches!(&b.parts.filters[0],
            FilterCondition::OrRaw { referenced_table: Some(t), .. } if t == "cities"));
        assert!(make_select()
            .or_raw_referenced("c;", "a.eq.1")
            .parts
            .check_valid()
            .is_err());
    }

    #[test]
    fn test_filter_collector_supports_full_operator_set() {
        let b = make_select().or_filter(|f| {
            f.in_("a", vec![1, 2])
                .contains("tags", vec!["x".to_string()])
                .range_gt("r", "[1,2)")
                .text_search("t", "q", TextSearchType::Websearch, None)
                .like_any_of("n", vec!["a%"])
                .is_distinct("d", 1)
                .filter("e", "eq", "1")
                .not_filter(|g| g.eq("f", 1))
        });
        match &b.parts.filters[0] {
            FilterCondition::Or(conds) => assert_eq!(conds.len(), 8),
            other => panic!("expected Or, got {other:?}"),
        }
    }
}
