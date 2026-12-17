use serde_json::Value as JsonValue;
use time::{Date, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};
use uuid::Uuid;

/// Type-erased SQL parameter for dynamic query building.
///
/// `#[non_exhaustive]`: more SQL types may be added, so a `match` needs a
/// wildcard arm.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum SqlParam {
    /// SQL `NULL` (JSON `null` over PostgREST).
    Null,
    /// A `boolean`.
    Bool(bool),
    /// A `smallint` (`i16`).
    I16(i16),
    /// An `integer` (`i32`).
    I32(i32),
    /// A `bigint` (`i64`).
    I64(i64),
    /// A `real` (`f32`).
    F32(f32),
    /// A `double precision` (`f64`).
    F64(f64),
    /// A `text` / `varchar` string.
    Text(String),
    /// A `uuid`.
    Uuid(Uuid),
    /// `timestamp` (without time zone).
    Timestamp(PrimitiveDateTime),
    /// `timestamptz`. Sent to PostgREST in UTC (`+00:00`).
    TimestampTz(OffsetDateTime),
    /// A `date`.
    Date(Date),
    /// A `time` (without time zone).
    Time(Time),
    /// A `json` / `jsonb` value.
    Json(JsonValue),
    /// A `bytea` value.
    ByteArray(Vec<u8>),
    /// A `text[]` array.
    TextArray(Vec<String>),
    /// An `integer[]` array.
    I32Array(Vec<i32>),
    /// A `bigint[]` array.
    I64Array(Vec<i64>),
    /// Server-evaluated current timestamp/date (`now()` / PostgreSQL `"now"` literal).
    ServerNow,
}

/// Trait for converting Rust types into `SqlParam`.
pub trait IntoSqlParam {
    /// Convert `self` into a type-erased [`SqlParam`].
    fn into_sql_param(self) -> SqlParam;
}

// Implementations for all common types

impl IntoSqlParam for SqlParam {
    fn into_sql_param(self) -> SqlParam {
        self
    }
}

impl IntoSqlParam for bool {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Bool(self)
    }
}

impl IntoSqlParam for i16 {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::I16(self)
    }
}

impl IntoSqlParam for i32 {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::I32(self)
    }
}

impl IntoSqlParam for i64 {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::I64(self)
    }
}

impl IntoSqlParam for f32 {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::F32(self)
    }
}

impl IntoSqlParam for f64 {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::F64(self)
    }
}

impl IntoSqlParam for String {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Text(self)
    }
}

impl IntoSqlParam for &str {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Text(self.to_string())
    }
}

impl IntoSqlParam for Uuid {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Uuid(self)
    }
}

impl IntoSqlParam for PrimitiveDateTime {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Timestamp(self)
    }
}

impl IntoSqlParam for OffsetDateTime {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::TimestampTz(self)
    }
}

impl IntoSqlParam for Date {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Date(self)
    }
}

impl IntoSqlParam for Time {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Time(self)
    }
}

impl IntoSqlParam for JsonValue {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::Json(self)
    }
}

impl IntoSqlParam for Vec<u8> {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::ByteArray(self)
    }
}

impl IntoSqlParam for Vec<String> {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::TextArray(self)
    }
}

impl IntoSqlParam for Vec<i32> {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::I32Array(self)
    }
}

impl IntoSqlParam for Vec<i64> {
    fn into_sql_param(self) -> SqlParam {
        SqlParam::I64Array(self)
    }
}

impl<T: IntoSqlParam> IntoSqlParam for Option<T> {
    fn into_sql_param(self) -> SqlParam {
        match self {
            Some(v) => v.into_sql_param(),
            None => SqlParam::Null,
        }
    }
}

// ---- Date/time text forms ----
//
// PostgREST receives date/time parameters as text (filter values and JSON
// bodies). These keep the exact text the crate sent when it used chrono
// (`NaiveDate` / `NaiveTime` / `NaiveDateTime` Display and
// `DateTime<Utc>::to_rfc3339()`); `time`'s own Display differs. See
// `supabase_client_core::datetime_fmt` for the format rules.

/// `YYYY-MM-DD`.
pub(crate) fn format_date(d: Date) -> String {
    supabase_client_core::datetime_fmt::date(d.year(), d.month().into(), d.day())
}

/// `HH:MM:SS[.fff|.ffffff|.fffffffff]`.
pub(crate) fn format_time(t: Time) -> String {
    supabase_client_core::datetime_fmt::time(t.hour(), t.minute(), t.second(), t.nanosecond())
}

/// `YYYY-MM-DD HH:MM:SS[.fraction]`.
pub(crate) fn format_timestamp(dt: PrimitiveDateTime) -> String {
    use supabase_client_core::datetime_fmt::{write_date, write_time};
    let mut out = String::with_capacity(29);
    write_date(&mut out, dt.year(), dt.month().into(), dt.day());
    out.push(' ');
    write_time(
        &mut out,
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.nanosecond(),
    );
    out
}

/// RFC 3339 in UTC: `YYYY-MM-DDTHH:MM:SS[.fraction]+00:00`. A value whose
/// UTC form is out of `time`'s range keeps its own offset instead.
pub(crate) fn format_timestamptz(dt: OffsetDateTime) -> String {
    use supabase_client_core::datetime_fmt::{write_date, write_offset, write_time};
    let dt = dt.checked_to_offset(UtcOffset::UTC).unwrap_or(dt);
    let mut out = String::with_capacity(35);
    write_date(&mut out, dt.year(), dt.month().into(), dt.day());
    out.push('T');
    write_time(
        &mut out,
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.nanosecond(),
    );
    write_offset(&mut out, dt.offset().whole_seconds());
    out
}

/// Store for collecting parameters during query building.
/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct ParamStore {
    params: Vec<SqlParam>,
}

impl ParamStore {
    pub fn new() -> Self {
        Self { params: Vec::new() }
    }

    /// Push a parameter and return its 1-based index (for `$N` placeholders).
    pub fn push(&mut self, param: SqlParam) -> usize {
        self.params.push(param);
        self.params.len()
    }

    /// Push a value that implements IntoSqlParam.
    pub fn push_value(&mut self, value: impl IntoSqlParam) -> usize {
        self.push(value.into_sql_param())
    }

    /// Get a parameter by 0-based index.
    pub fn get(&self, index: usize) -> Option<&SqlParam> {
        self.params.get(index)
    }

    /// Get all parameters.
    pub fn params(&self) -> &[SqlParam] {
        &self.params
    }

    /// Consume and return all parameters.
    pub fn into_params(self) -> Vec<SqlParam> {
        self.params
    }

    /// Number of parameters stored.
    pub fn len(&self) -> usize {
        self.params.len()
    }

    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }
}

// --- Filter types ---

/// A single filter condition in a WHERE clause.
/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub enum FilterCondition {
    /// column op $N (e.g. "name" = $1)
    Comparison {
        column: String,
        operator: FilterOperator,
        param_index: usize,
    },
    /// column IS NULL / IS NOT NULL / IS TRUE / IS FALSE
    Is { column: String, value: IsValue },
    /// column IN ($1, $2, ...)
    In {
        column: String,
        param_indices: Vec<usize>,
    },
    /// column LIKE/ILIKE $N
    Pattern {
        column: String,
        operator: PatternOperator,
        param_index: usize,
    },
    /// Full-text search: column @@ to_tsquery(config, $N)
    TextSearch {
        column: String,
        query_param_index: usize,
        config: Option<String>,
        search_type: TextSearchType,
    },
    /// Array/range operators (e.g. @>, <@, &&)
    ArrayRange {
        column: String,
        operator: ArrayRangeOperator,
        param_index: usize,
    },
    /// NOT (condition)
    Not(Box<FilterCondition>),
    /// (condition OR condition OR ...)
    Or(Vec<FilterCondition>),
    /// (condition AND condition AND ...) - used inside or_filter
    And(Vec<FilterCondition>),
    /// column LIKE/ILIKE ALL|ANY ($N) where `$N` is a text array of patterns
    /// (PostgREST `like(all).{a,b}`).
    PatternList {
        column: String,
        operator: PatternOperator,
        quantifier: PatternQuantifier,
        param_index: usize,
    },
    /// A filter given in PostgREST syntax by
    /// [`Filterable::filter`](crate::Filterable::filter) /
    /// [`Filterable::not`](crate::Filterable::not): sent as
    /// `column=operator.value` over REST (the operator is validated, the
    /// value is percent-encoded but otherwise passed through). `sql` is the
    /// direct-SQL equivalent, or [`FilterCondition::Invalid`] when the
    /// operator or value has no direct-SQL translation (REST is unaffected).
    Postgrest {
        column: String,
        operator: String,
        value: String,
        sql: Box<FilterCondition>,
    },
    /// A raw PostgREST `or` filter (`a.eq.1,b.gt.2`), optionally on a
    /// referenced (embedded) table (`<table>.or=(...)`). REST only.
    OrRaw {
        filters: String,
        referenced_table: Option<String>,
    },
    /// Raw SQL fragment (escape hatch, direct SQL only). Wrapped in
    /// parentheses when generated. See
    /// [`Filterable::raw_sql_filter`](crate::Filterable::raw_sql_filter).
    Raw(String),
    /// Match multiple column=value conditions (AND)
    Match { conditions: Vec<(String, usize)> },
    /// A filter or modifier that failed validation (for example an invalid
    /// column name). It is kept in the filter list so that building the query
    /// fails with this message instead of silently running without the
    /// filter, which for UPDATE/DELETE would hit the whole table.
    Invalid(String),
}

impl FilterCondition {
    /// Return the message of the first [`FilterCondition::Invalid`] in this
    /// condition tree, if any.
    pub fn first_invalid(&self) -> Option<&str> {
        match self {
            Self::Invalid(msg) => Some(msg),
            Self::Not(inner) => inner.first_invalid(),
            Self::Or(conds) | Self::And(conds) => conds.iter().find_map(|c| c.first_invalid()),
            _ => None,
        }
    }
}

/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOperator {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    /// `IS DISTINCT FROM` (PostgREST `isdistinct`).
    IsDistinct,
}

impl FilterOperator {
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Neq => "!=",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
            Self::IsDistinct => "IS DISTINCT FROM",
        }
    }
}

/// Quantifier of a pattern list filter (`LIKE ALL` / `LIKE ANY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternQuantifier {
    /// Every pattern must match (`like(all)`).
    All,
    /// At least one pattern must match (`like(any)`).
    Any,
}

impl PatternQuantifier {
    /// The SQL keyword (`ALL` / `ANY`).
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Any => "ANY",
        }
    }

    /// The PostgREST spelling (`all` / `any`).
    pub fn as_postgrest(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Any => "any",
        }
    }
}

/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternOperator {
    Like,
    ILike,
    /// Case-sensitive POSIX regular expression (`~`, PostgREST `match`).
    Regex,
    /// Case-insensitive POSIX regular expression (`~*`, PostgREST `imatch`).
    RegexIcase,
}

impl PatternOperator {
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::Like => "LIKE",
            Self::ILike => "ILIKE",
            Self::Regex => "~",
            Self::RegexIcase => "~*",
        }
    }
}

/// Value tested by the `IS` filter (`is.null`, `is.true`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsValue {
    /// `IS NULL`.
    Null,
    /// `IS NOT NULL`.
    NotNull,
    /// `IS TRUE`.
    True,
    /// `IS FALSE`.
    False,
}

impl IsValue {
    /// The SQL predicate (`IS NULL`, `IS NOT NULL`, `IS TRUE`, `IS FALSE`).
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::Null => "IS NULL",
            Self::NotNull => "IS NOT NULL",
            Self::True => "IS TRUE",
            Self::False => "IS FALSE",
        }
    }
}

/// Text-search flavour, selecting the tsquery parser (postgrest-js `type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextSearchType {
    /// `plainto_tsquery` (PostgREST `plfts`): plain text, terms are AND-ed.
    Plain,
    /// `phraseto_tsquery` (PostgREST `phfts`): terms must appear as a phrase.
    Phrase,
    /// `websearch_to_tsquery` (PostgREST `wfts`): web-search-style syntax (quotes, `or`, `-`).
    Websearch,
    /// `to_tsquery` (PostgREST `fts`, the postgrest-js default): the query
    /// uses tsquery syntax (`'fat' & 'rat'`).
    Tsquery,
}

impl TextSearchType {
    /// The PostgreSQL function that parses the query for this search type.
    pub fn function_name(&self) -> &'static str {
        match self {
            Self::Tsquery => "to_tsquery",
            Self::Plain => "plainto_tsquery",
            Self::Phrase => "phraseto_tsquery",
            Self::Websearch => "websearch_to_tsquery",
        }
    }
}

/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayRangeOperator {
    Contains,
    ContainedBy,
    Overlaps,
    RangeGt,
    RangeGte,
    RangeLt,
    RangeLte,
    RangeAdjacent,
}

impl ArrayRangeOperator {
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::Contains => "@>",
            Self::ContainedBy => "<@",
            Self::Overlaps => "&&",
            Self::RangeGt => ">>",
            Self::RangeGte => "&>", // in PostGIS/range context
            Self::RangeLt => "<<",
            Self::RangeLte => "&<",
            Self::RangeAdjacent => "-|-",
        }
    }
}

// --- Order / Modifier types ---

/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct OrderClause {
    pub column: String,
    pub direction: OrderDirection,
    pub nulls: Option<NullsPosition>,
}

/// Sort direction of an `ORDER BY` clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderDirection {
    /// Ascending order (`ASC`).
    Ascending,
    /// Descending order (`DESC`).
    Descending,
}

impl OrderDirection {
    /// The SQL keyword (`ASC` / `DESC`).
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::Ascending => "ASC",
            Self::Descending => "DESC",
        }
    }
}

/// Placement of `NULL` values in an `ORDER BY` clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NullsPosition {
    /// `NULLS FIRST`.
    First,
    /// `NULLS LAST`.
    Last,
}

impl NullsPosition {
    /// The SQL clause (`NULLS FIRST` / `NULLS LAST`).
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::First => "NULLS FIRST",
            Self::Last => "NULLS LAST",
        }
    }
}

/// Count mode for responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountOption {
    /// No count requested.
    None,
    /// Exact count via COUNT(*).
    Exact,
    /// Planned count from query planner (fast, approximate).
    Planned,
    /// Estimated count using statistics (fast, approximate).
    Estimated,
}

// --- SQL Parts ---

/// The type of SQL operation.
/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlOperation {
    Select,
    Insert,
    Update,
    Delete,
    Upsert,
}

/// Collects all the components of a SQL query being built.
/// Not part of the stable API: an internal of the query builder, exposed
/// for the crate's integration tests and `#[doc(hidden)]`.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct SqlParts {
    pub operation: SqlOperation,
    pub schema: String,
    pub table: String,
    /// Columns to select (None = *)
    pub select_columns: Option<String>,
    /// Filter conditions (WHERE)
    pub filters: Vec<FilterCondition>,
    /// ORDER BY clauses
    pub orders: Vec<OrderClause>,
    /// LIMIT
    pub limit: Option<i64>,
    /// OFFSET (from range)
    pub offset: Option<i64>,
    /// Whether to return a single row (enforced at execution)
    pub single: bool,
    /// Whether to return zero or one row
    pub maybe_single: bool,
    /// Count option
    pub count: CountOption,
    /// Insert/Update column-value pairs: Vec<(column, param_index)>
    pub set_clauses: Vec<(String, usize)>,
    /// For insert_many/upsert_many: Vec of rows, each is Vec<(column, param_index)>
    pub many_rows: Vec<Vec<(String, usize)>>,
    /// RETURNING columns (None = don't return, Some("*") = all)
    pub returning: Option<String>,
    /// ON CONFLICT columns (for upsert)
    pub conflict_columns: Vec<String>,
    /// ON CONFLICT constraint name (alternative to columns)
    pub conflict_constraint: Option<String>,
    /// When true, upsert generates ON CONFLICT DO NOTHING instead of DO UPDATE
    pub ignore_duplicates: bool,
    /// Schema override for per-query schema qualification
    pub schema_override: Option<String>,
    /// EXPLAIN options (only for SELECT)
    pub explain: Option<ExplainOptions>,
    /// Head mode: SELECT count(*) only, no rows
    pub head: bool,
    /// INSERT/UPSERT: when `false`, columns missing from some rows of a bulk
    /// insert take their column DEFAULT instead of NULL (REST:
    /// `Prefer: missing=default`). Defaults to `true`.
    pub default_to_null: bool,
    /// `order` on a referenced (embedded) table: `(table, clause)`.
    /// REST only (`<table>.order=...`).
    pub referenced_orders: Vec<(String, OrderClause)>,
    /// `limit` on a referenced (embedded) table: `(table, limit)`.
    /// REST only (`<table>.limit=...`).
    pub referenced_limits: Vec<(String, i64)>,
    /// `offset` on a referenced (embedded) table: `(table, offset)`.
    /// REST only (`<table>.offset=...`).
    pub referenced_offsets: Vec<(String, i64)>,
    /// Whether the client's retry policy applies to this query (REST `GET` /
    /// `HEAD` only). `false` after `.no_retry()`.
    pub retry: bool,
    /// Run a mutation inside a rolled-back transaction (dry run).
    /// REST: `Prefer: tx=rollback,handling=strict`.
    pub rollback: bool,
    /// Maximum number of rows a mutation (`UPDATE` / `DELETE` / `RPC`) may
    /// affect. REST: `Prefer: max-affected=<N>,handling=strict`.
    pub max_affected: Option<u64>,
    /// Omit `null`-valued properties from JSON response objects (PostgREST
    /// 11.2+ `Accept: ...;nulls=stripped`).
    pub strip_nulls: bool,
    /// Built via the type-safe API (`from_typed` / `rpc_typed`). Sends
    /// `features=typed-api` in `X-Client-Info` on PostgREST requests.
    pub typed_api: bool,
}

/// Options for the EXPLAIN modifier.
///
/// The default (like postgrest-js) does not `ANALYZE`, so the query is only
/// planned, not run. Over REST the options are sent in the
/// `application/vnd.pgrst.plan` media type (PostgREST must have
/// `db-plan-enabled`); with direct SQL they become `EXPLAIN (...)` options.
///
/// Build it with [`ExplainOptions::default`] and the chainable setters:
///
/// ```
/// use supabase_client_query::{ExplainFormat, ExplainOptions};
///
/// let opts = ExplainOptions::default()
///     .analyze(true)
///     .verbose(true)
///     .format(ExplainFormat::Text);
/// assert!(opts.analyze && opts.verbose);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ExplainOptions {
    /// Run the query and report actual timings (`ANALYZE`).
    pub analyze: bool,
    /// `VERBOSE` output.
    pub verbose: bool,
    /// Include modified configuration parameters (`SETTINGS`).
    pub settings: bool,
    /// Include buffer usage (`BUFFERS`).
    pub buffers: bool,
    /// Include WAL record generation (`WAL`, requires `analyze`).
    pub wal: bool,
    /// Output format of the plan (default [`ExplainFormat::Json`]).
    pub format: ExplainFormat,
}

impl Default for ExplainOptions {
    fn default() -> Self {
        Self {
            analyze: false,
            verbose: false,
            settings: false,
            buffers: false,
            wal: false,
            format: ExplainFormat::Json,
        }
    }
}

impl ExplainOptions {
    /// Run the query and report actual timings (`ANALYZE`).
    pub fn analyze(mut self, analyze: bool) -> Self {
        self.analyze = analyze;
        self
    }

    /// `VERBOSE` output.
    pub fn verbose(mut self, verbose: bool) -> Self {
        self.verbose = verbose;
        self
    }

    /// Include modified configuration parameters (`SETTINGS`).
    pub fn settings(mut self, settings: bool) -> Self {
        self.settings = settings;
        self
    }

    /// Include buffer usage (`BUFFERS`).
    pub fn buffers(mut self, buffers: bool) -> Self {
        self.buffers = buffers;
        self
    }

    /// Include WAL record generation (`WAL`, requires `analyze`).
    pub fn wal(mut self, wal: bool) -> Self {
        self.wal = wal;
        self
    }

    /// Output format of the plan (default [`ExplainFormat::Json`]).
    pub fn format(mut self, format: ExplainFormat) -> Self {
        self.format = format;
        self
    }

    /// The enabled options in PostgREST spelling, `|`-separated
    /// (`analyze|verbose`), or an empty string.
    pub fn postgrest_options(&self) -> String {
        [
            (self.analyze, "analyze"),
            (self.verbose, "verbose"),
            (self.settings, "settings"),
            (self.buffers, "buffers"),
            (self.wal, "wal"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join("|")
    }
}

/// Output format for EXPLAIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplainFormat {
    /// Plain text plan (`FORMAT TEXT`).
    Text,
    /// JSON plan (`FORMAT JSON`), the default.
    Json,
    /// XML plan (`FORMAT XML`).
    Xml,
    /// YAML plan (`FORMAT YAML`).
    Yaml,
}

impl ExplainFormat {
    /// The PostgREST media type suffix (`application/vnd.pgrst.plan+<suffix>`).
    pub fn as_postgrest(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Xml => "xml",
            Self::Yaml => "yaml",
        }
    }

    /// The SQL `FORMAT` keyword (`TEXT`, `JSON`, `XML`, `YAML`).
    pub fn as_sql(&self) -> &'static str {
        match self {
            Self::Text => "TEXT",
            Self::Json => "JSON",
            Self::Xml => "XML",
            Self::Yaml => "YAML",
        }
    }
}

impl SqlParts {
    pub fn new(
        operation: SqlOperation,
        schema: impl Into<String>,
        table: impl Into<String>,
    ) -> Self {
        Self {
            operation,
            schema: schema.into(),
            table: table.into(),
            select_columns: None,
            filters: Vec::new(),
            orders: Vec::new(),
            limit: None,
            offset: None,
            single: false,
            maybe_single: false,
            count: CountOption::None,
            set_clauses: Vec::new(),
            many_rows: Vec::new(),
            returning: None,
            conflict_columns: Vec::new(),
            conflict_constraint: None,
            ignore_duplicates: false,
            schema_override: None,
            explain: None,
            head: false,
            default_to_null: true,
            referenced_orders: Vec::new(),
            referenced_limits: Vec::new(),
            referenced_offsets: Vec::new(),
            retry: true,
            rollback: false,
            max_affected: None,
            strip_nulls: false,
            typed_api: false,
        }
    }

    /// The columns of an INSERT/UPSERT: the union of the keys of every row
    /// (`set_clauses` for a single row, `many_rows` for a bulk insert), in
    /// first-seen order.
    pub fn insert_columns(&self) -> Vec<&str> {
        let mut columns: Vec<&str> = Vec::new();
        let rows: Vec<&Vec<(String, usize)>> = if self.many_rows.is_empty() {
            vec![&self.set_clauses]
        } else {
            self.many_rows.iter().collect()
        };
        for row in rows {
            for (col, _) in row {
                if !columns.contains(&col.as_str()) {
                    columns.push(col);
                }
            }
        }
        columns
    }

    /// Whether any modifier targets a referenced (embedded) table.
    pub fn has_referenced_modifiers(&self) -> bool {
        !self.referenced_orders.is_empty()
            || !self.referenced_limits.is_empty()
            || !self.referenced_offsets.is_empty()
    }

    /// The message of the first validation error recorded by a filter or
    /// modifier, if any.
    pub fn first_invalid(&self) -> Option<&str> {
        self.filters.iter().find_map(|f| f.first_invalid())
    }

    /// Fail if any filter or modifier recorded a validation error.
    ///
    /// Every query builder (PostgREST and direct SQL) calls this before
    /// generating a request, so a rejected filter is reported by `execute()`
    /// rather than dropped.
    pub fn check_valid(&self) -> Result<(), supabase_client_core::SupabaseError> {
        match self.first_invalid() {
            Some(msg) => Err(supabase_client_core::SupabaseError::query_builder(msg)),
            None => Ok(()),
        }
    }

    /// Get the fully-qualified table name, using schema_override if set.
    pub fn qualified_table(&self) -> String {
        let schema = self.schema_override.as_deref().unwrap_or(&self.schema);
        format!("{}.{}", quote_ident(schema), quote_ident(&self.table))
    }
}

/// Whether an identifier contains a character sequence that is never part of
/// a legitimate table / column / schema name: a double quote (closes a quoted
/// identifier), `;`, an SQL comment opener or closer (`--`, `/*`, `*/`), a
/// backslash, or any control character (NUL, CR, LF, tab, DEL, C1 controls).
///
/// Spaces, unicode letters and PostgREST JSON-path arrows (`data->>key`)
/// remain allowed.
fn has_prohibited_ident_chars(name: &str) -> bool {
    name.chars()
        .any(|c| c == '"' || c == ';' || c == '\\' || c.is_control())
        || name.contains("--")
        || name.contains("/*")
        || name.contains("*/")
}

/// Validate that a column name is safe (no SQL injection).
#[doc(hidden)]
pub fn validate_column_name(name: &str) -> Result<(), supabase_client_core::SupabaseError> {
    if name.is_empty() {
        return Err(supabase_client_core::SupabaseError::query_builder(
            "Column name cannot be empty",
        ));
    }
    if has_prohibited_ident_chars(name) {
        return Err(supabase_client_core::SupabaseError::query_builder(format!(
            "Invalid column name: {name:?} (contains prohibited characters)"
        )));
    }
    Ok(())
}

/// Quote an SQL identifier, doubling any embedded double quotes.
#[doc(hidden)]
pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Whether `name` is a plain, unquoted SQL identifier
/// (`[A-Za-z_][A-Za-z0-9_$]*`).
#[doc(hidden)]
pub fn is_plain_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Validate a full-text search configuration name (`english`,
/// `pg_catalog.english`). Only plain identifiers, optionally schema-qualified,
/// are accepted.
#[doc(hidden)]
pub fn validate_text_search_config(
    config: &str,
) -> Result<(), supabase_client_core::SupabaseError> {
    let mut parts = config.split('.');
    let valid = match (parts.next(), parts.next(), parts.next()) {
        (Some(name), None, None) => is_plain_identifier(name),
        (Some(schema), Some(name), None) => {
            is_plain_identifier(schema) && is_plain_identifier(name)
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(supabase_client_core::SupabaseError::query_builder(format!(
            "Invalid text search config: {config:?} (expected an identifier such as \"english\")"
        )))
    }
}

/// Validate a table or schema name.
#[doc(hidden)]
pub fn validate_identifier(
    name: &str,
    kind: &str,
) -> Result<(), supabase_client_core::SupabaseError> {
    if name.is_empty() {
        return Err(supabase_client_core::SupabaseError::query_builder(format!(
            "{kind} name cannot be empty"
        )));
    }
    if has_prohibited_ident_chars(name) {
        return Err(supabase_client_core::SupabaseError::query_builder(format!(
            "Invalid {kind} name: {name:?} (contains prohibited characters)"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::approx_constant)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::{date, datetime, time};
    use uuid::Uuid;

    // ---- IntoSqlParam conversions ----

    #[test]
    fn test_bool_into_sql_param() {
        let param = true.into_sql_param();
        assert!(matches!(param, SqlParam::Bool(true)));
        let param = false.into_sql_param();
        assert!(matches!(param, SqlParam::Bool(false)));
    }

    #[test]
    fn test_i16_into_sql_param() {
        let param = 42i16.into_sql_param();
        assert!(matches!(param, SqlParam::I16(42)));
    }

    #[test]
    fn test_i32_into_sql_param() {
        let param = 100i32.into_sql_param();
        assert!(matches!(param, SqlParam::I32(100)));
    }

    #[test]
    fn test_i64_into_sql_param() {
        let param = 999_999_999_999i64.into_sql_param();
        assert!(matches!(param, SqlParam::I64(999_999_999_999)));
    }

    #[test]
    fn test_f32_into_sql_param() {
        let param = 3.14f32.into_sql_param();
        match param {
            SqlParam::F32(v) => assert!((v - 3.14).abs() < 0.001),
            _ => panic!("expected F32"),
        }
    }

    #[test]
    fn test_f64_into_sql_param() {
        let param = 2.71828f64.into_sql_param();
        match param {
            SqlParam::F64(v) => assert!((v - 2.71828).abs() < 0.00001),
            _ => panic!("expected F64"),
        }
    }

    #[test]
    fn test_string_into_sql_param() {
        let param = String::from("hello").into_sql_param();
        match param {
            SqlParam::Text(s) => assert_eq!(s, "hello"),
            _ => panic!("expected Text"),
        }
    }

    #[test]
    fn test_str_into_sql_param() {
        let param = "world".into_sql_param();
        match param {
            SqlParam::Text(s) => assert_eq!(s, "world"),
            _ => panic!("expected Text"),
        }
    }

    #[test]
    fn test_uuid_into_sql_param() {
        let uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let param = uuid.into_sql_param();
        match param {
            SqlParam::Uuid(u) => assert_eq!(u.to_string(), "550e8400-e29b-41d4-a716-446655440000"),
            _ => panic!("expected Uuid"),
        }
    }

    #[test]
    fn test_naive_datetime_into_sql_param() {
        let dt = datetime!(2024-01-15 10:30:00);
        let param = dt.into_sql_param();
        assert!(matches!(param, SqlParam::Timestamp(_)));
    }

    #[test]
    fn test_datetime_utc_into_sql_param() {
        let dt = OffsetDateTime::now_utc();
        let param = dt.into_sql_param();
        assert!(matches!(param, SqlParam::TimestampTz(_)));
    }

    #[test]
    fn test_naive_date_into_sql_param() {
        let d = date!(2024 - 06 - 15);
        let param = d.into_sql_param();
        assert!(matches!(param, SqlParam::Date(_)));
    }

    #[test]
    fn test_naive_time_into_sql_param() {
        let t = time!(14:30:00);
        let param = t.into_sql_param();
        assert!(matches!(param, SqlParam::Time(_)));
    }

    #[test]
    fn test_json_value_into_sql_param() {
        let val = json!({"key": "value"});
        let param = val.into_sql_param();
        assert!(matches!(param, SqlParam::Json(_)));
    }

    #[test]
    fn test_vec_u8_into_sql_param() {
        let bytes = vec![1u8, 2, 3];
        let param = bytes.into_sql_param();
        match param {
            SqlParam::ByteArray(b) => assert_eq!(b, vec![1, 2, 3]),
            _ => panic!("expected ByteArray"),
        }
    }

    #[test]
    fn test_vec_string_into_sql_param() {
        let strs = vec!["a".to_string(), "b".to_string()];
        let param = strs.into_sql_param();
        match param {
            SqlParam::TextArray(a) => assert_eq!(a, vec!["a", "b"]),
            _ => panic!("expected TextArray"),
        }
    }

    #[test]
    fn test_vec_i32_into_sql_param() {
        let nums = vec![1i32, 2, 3];
        let param = nums.into_sql_param();
        match param {
            SqlParam::I32Array(a) => assert_eq!(a, vec![1, 2, 3]),
            _ => panic!("expected I32Array"),
        }
    }

    #[test]
    fn test_vec_i64_into_sql_param() {
        let nums = vec![10i64, 20, 30];
        let param = nums.into_sql_param();
        match param {
            SqlParam::I64Array(a) => assert_eq!(a, vec![10, 20, 30]),
            _ => panic!("expected I64Array"),
        }
    }

    #[test]
    fn test_option_some_into_sql_param() {
        let param = Some(42i32).into_sql_param();
        assert!(matches!(param, SqlParam::I32(42)));
    }

    #[test]
    fn test_option_none_into_sql_param() {
        let param: Option<i32> = None;
        let param = param.into_sql_param();
        assert!(matches!(param, SqlParam::Null));
    }

    #[test]
    fn test_sql_param_passthrough() {
        let original = SqlParam::Bool(true);
        let param = original.into_sql_param();
        assert!(matches!(param, SqlParam::Bool(true)));
    }

    // ---- ParamStore ----

    #[test]
    fn test_param_store_new() {
        let store = ParamStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn test_param_store_push_returns_1_based_index() {
        let mut store = ParamStore::new();
        let idx1 = store.push(SqlParam::I32(1));
        assert_eq!(idx1, 1);
        let idx2 = store.push(SqlParam::I32(2));
        assert_eq!(idx2, 2);
        let idx3 = store.push(SqlParam::I32(3));
        assert_eq!(idx3, 3);
    }

    #[test]
    fn test_param_store_push_value() {
        let mut store = ParamStore::new();
        let idx = store.push_value(42i32);
        assert_eq!(idx, 1);
        assert!(matches!(store.get(0), Some(SqlParam::I32(42))));
    }

    #[test]
    fn test_param_store_get() {
        let mut store = ParamStore::new();
        store.push(SqlParam::Text("hello".to_string()));
        assert!(store.get(0).is_some());
        assert!(store.get(1).is_none());
    }

    #[test]
    fn test_param_store_params() {
        let mut store = ParamStore::new();
        store.push(SqlParam::Bool(true));
        store.push(SqlParam::I32(42));
        assert_eq!(store.params().len(), 2);
    }

    #[test]
    fn test_param_store_into_params() {
        let mut store = ParamStore::new();
        store.push(SqlParam::Bool(true));
        let params = store.into_params();
        assert_eq!(params.len(), 1);
        assert!(matches!(params[0], SqlParam::Bool(true)));
    }

    #[test]
    fn test_param_store_len_and_is_empty() {
        let mut store = ParamStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        store.push(SqlParam::Null);
        assert!(!store.is_empty());
        assert_eq!(store.len(), 1);
    }

    // ---- FilterOperator ----

    #[test]
    fn test_filter_operator_as_sql() {
        assert_eq!(FilterOperator::Eq.as_sql(), "=");
        assert_eq!(FilterOperator::Neq.as_sql(), "!=");
        assert_eq!(FilterOperator::Gt.as_sql(), ">");
        assert_eq!(FilterOperator::Gte.as_sql(), ">=");
        assert_eq!(FilterOperator::Lt.as_sql(), "<");
        assert_eq!(FilterOperator::Lte.as_sql(), "<=");
        assert_eq!(FilterOperator::IsDistinct.as_sql(), "IS DISTINCT FROM");
    }

    // ---- PatternOperator ----

    #[test]
    fn test_pattern_operator_as_sql() {
        assert_eq!(PatternOperator::Like.as_sql(), "LIKE");
        assert_eq!(PatternOperator::ILike.as_sql(), "ILIKE");
    }

    // ---- IsValue ----

    #[test]
    fn test_is_value_as_sql() {
        assert_eq!(IsValue::Null.as_sql(), "IS NULL");
        assert_eq!(IsValue::NotNull.as_sql(), "IS NOT NULL");
        assert_eq!(IsValue::True.as_sql(), "IS TRUE");
        assert_eq!(IsValue::False.as_sql(), "IS FALSE");
    }

    // ---- TextSearchType ----

    #[test]
    fn test_text_search_type_function_name() {
        assert_eq!(TextSearchType::Plain.function_name(), "plainto_tsquery");
        assert_eq!(TextSearchType::Phrase.function_name(), "phraseto_tsquery");
        assert_eq!(
            TextSearchType::Websearch.function_name(),
            "websearch_to_tsquery"
        );
    }

    // ---- ArrayRangeOperator ----

    #[test]
    fn test_array_range_operator_as_sql() {
        assert_eq!(ArrayRangeOperator::Contains.as_sql(), "@>");
        assert_eq!(ArrayRangeOperator::ContainedBy.as_sql(), "<@");
        assert_eq!(ArrayRangeOperator::Overlaps.as_sql(), "&&");
        assert_eq!(ArrayRangeOperator::RangeGt.as_sql(), ">>");
        assert_eq!(ArrayRangeOperator::RangeGte.as_sql(), "&>");
        assert_eq!(ArrayRangeOperator::RangeLt.as_sql(), "<<");
        assert_eq!(ArrayRangeOperator::RangeLte.as_sql(), "&<");
        assert_eq!(ArrayRangeOperator::RangeAdjacent.as_sql(), "-|-");
    }

    // ---- OrderDirection ----

    #[test]
    fn test_order_direction_as_sql() {
        assert_eq!(OrderDirection::Ascending.as_sql(), "ASC");
        assert_eq!(OrderDirection::Descending.as_sql(), "DESC");
    }

    // ---- NullsPosition ----

    #[test]
    fn test_nulls_position_as_sql() {
        assert_eq!(NullsPosition::First.as_sql(), "NULLS FIRST");
        assert_eq!(NullsPosition::Last.as_sql(), "NULLS LAST");
    }

    // ---- ExplainFormat ----

    #[test]
    fn test_explain_format_as_sql() {
        assert_eq!(ExplainFormat::Text.as_sql(), "TEXT");
        assert_eq!(ExplainFormat::Json.as_sql(), "JSON");
        assert_eq!(ExplainFormat::Xml.as_sql(), "XML");
        assert_eq!(ExplainFormat::Yaml.as_sql(), "YAML");
    }

    // ---- validate_column_name ----

    #[test]
    fn test_validate_column_name_valid() {
        assert!(validate_column_name("name").is_ok());
        assert!(validate_column_name("user_id").is_ok());
        assert!(validate_column_name("CamelCase").is_ok());
    }

    #[test]
    fn test_validate_column_name_empty() {
        assert!(validate_column_name("").is_err());
    }

    #[test]
    fn test_validate_column_name_with_quotes() {
        assert!(validate_column_name("col\"name").is_err());
    }

    #[test]
    fn test_validate_column_name_with_semicolons() {
        assert!(validate_column_name("col;DROP TABLE").is_err());
    }

    #[test]
    fn test_validate_column_name_with_comment() {
        assert!(validate_column_name("col--comment").is_err());
    }

    // ---- validate_identifier ----

    #[test]
    fn test_validate_identifier_valid() {
        assert!(validate_identifier("my_table", "table").is_ok());
        assert!(validate_identifier("public", "schema").is_ok());
    }

    #[test]
    fn test_validate_identifier_empty() {
        assert!(validate_identifier("", "table").is_err());
    }

    #[test]
    fn test_validate_identifier_prohibited_chars() {
        assert!(validate_identifier("bad\"name", "table").is_err());
        assert!(validate_identifier("bad;name", "table").is_err());
        assert!(validate_identifier("bad--name", "table").is_err());
    }

    /// Characters that can end a quoted identifier, start a comment, or
    /// smuggle a control code into the SQL / URL text.
    const HOSTILE_IDENT_PIECES: &[&str] = &[
        "\0", "\n", "\r", "\t", "\x0b", "\x0c", "\x1b", "\x7f", "\u{85}", "/*", "*/", "\\",
    ];

    #[test]
    fn test_validators_reject_control_chars_comments_and_backslash() {
        for piece in HOSTILE_IDENT_PIECES {
            let name = format!("col{piece}x");
            assert!(
                validate_column_name(&name).is_err(),
                "column {name:?} accepted"
            );
            assert!(
                validate_identifier(&name, "Table").is_err(),
                "identifier {name:?} accepted"
            );
            // Leading / trailing positions too.
            assert!(validate_column_name(piece).is_err(), "{piece:?} accepted");
            assert!(validate_identifier(&format!("{piece}t"), "Table").is_err());
            assert!(validate_identifier(&format!("t{piece}"), "Table").is_err());
        }
    }

    #[test]
    fn test_validators_still_accept_legitimate_names() {
        for name in [
            "id",
            "user_id",
            "CamelCase",
            "_private",
            "col$1",
            "1st_place",
            "first name",
            "données",
            "名前",
            "data->>key",
            "data->nested->leaf",
            "price-usd",
            "a/b",
            "a*b",
        ] {
            assert!(
                validate_column_name(name).is_ok(),
                "column {name:?} rejected"
            );
            assert!(
                validate_identifier(name, "Table").is_ok(),
                "identifier {name:?} rejected"
            );
        }
    }

    // ---- quote_ident / is_plain_identifier / validate_text_search_config ----

    #[test]
    fn test_quote_ident_doubles_embedded_quotes() {
        assert_eq!(quote_ident("users"), "\"users\"");
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
        assert_eq!(quote_ident("\""), "\"\"\"\"");
        assert_eq!(quote_ident("\"\""), "\"\"\"\"\"\"");
        assert_eq!(quote_ident(""), "\"\"");
        assert_eq!(quote_ident("名前"), "\"名前\"");
        // The result always has balanced quotes: stripping the outer pair and
        // undoing the doubling gives back the input.
        for s in ["x\"); DROP TABLE t; --", "\"\"\"", "a\"\"b"] {
            let q = quote_ident(s);
            let inner = &q[1..q.len() - 1];
            assert_eq!(inner.replace("\"\"", "\""), s);
            assert_eq!(inner.matches('"').count() % 2, 0);
        }
    }

    #[test]
    fn test_is_plain_identifier() {
        assert!(is_plain_identifier("a"));
        assert!(is_plain_identifier("_"));
        assert!(is_plain_identifier("_a1"));
        assert!(is_plain_identifier("col$1"));
        assert!(is_plain_identifier("Upper_Case"));
        assert!(!is_plain_identifier(""));
        assert!(!is_plain_identifier("1col"));
        assert!(!is_plain_identifier("$col"));
        assert!(!is_plain_identifier("données"));
        assert!(!is_plain_identifier("名前"));
        assert!(!is_plain_identifier("a b"));
        assert!(!is_plain_identifier("a-b"));
        assert!(!is_plain_identifier("a.b"));
        assert!(!is_plain_identifier("a\"b"));
        assert!(!is_plain_identifier("a\0"));
    }

    #[test]
    fn test_validate_text_search_config() {
        assert!(validate_text_search_config("english").is_ok());
        assert!(validate_text_search_config("pg_catalog.english").is_ok());
        assert!(validate_text_search_config("my_cfg$2").is_ok());
        for bad in [
            "",
            ".",
            "english.",
            ".english",
            "a..b",
            "a.b.c",
            "pg_catalog.english.extra",
            "1english",
            "eng lish",
            "english'",
            "english\0",
            "français",
        ] {
            assert!(
                validate_text_search_config(bad).is_err(),
                "config {bad:?} accepted"
            );
        }
    }

    // ---- SqlParts ----

    #[test]
    fn test_sql_parts_new_defaults() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "users");
        assert_eq!(parts.operation, SqlOperation::Select);
        assert_eq!(parts.schema, "public");
        assert_eq!(parts.table, "users");
        assert!(parts.select_columns.is_none());
        assert!(parts.filters.is_empty());
        assert!(parts.orders.is_empty());
        assert!(parts.limit.is_none());
        assert!(parts.offset.is_none());
        assert!(!parts.single);
        assert!(!parts.maybe_single);
        assert_eq!(parts.count, CountOption::None);
        assert!(parts.set_clauses.is_empty());
        assert!(parts.many_rows.is_empty());
        assert!(parts.returning.is_none());
        assert!(parts.conflict_columns.is_empty());
        assert!(parts.conflict_constraint.is_none());
        assert!(!parts.ignore_duplicates);
        assert!(parts.schema_override.is_none());
        assert!(parts.explain.is_none());
        assert!(!parts.head);
        assert!(parts.default_to_null);
        assert!(!parts.has_referenced_modifiers());
    }

    #[test]
    fn test_insert_columns_union_first_seen() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
        parts.many_rows = vec![
            vec![("b".into(), 1), ("a".into(), 2)],
            vec![("c".into(), 3), ("a".into(), 4)],
        ];
        assert_eq!(parts.insert_columns(), vec!["b", "a", "c"]);
    }

    #[test]
    fn test_explain_postgrest_options() {
        let opts = ExplainOptions {
            analyze: true,
            verbose: true,
            settings: true,
            buffers: true,
            wal: true,
            format: ExplainFormat::Text,
        };
        assert_eq!(
            opts.postgrest_options(),
            "analyze|verbose|settings|buffers|wal"
        );
    }

    #[test]
    fn test_sql_parts_qualified_table_no_override() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "users");
        assert_eq!(parts.qualified_table(), "\"public\".\"users\"");
    }

    #[test]
    fn test_sql_parts_qualified_table_with_override() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "users");
        parts.schema_override = Some("custom_schema".to_string());
        assert_eq!(parts.qualified_table(), "\"custom_schema\".\"users\"");
    }

    #[test]
    fn test_sql_parts_qualified_table_quotes_identifiers() {
        // Unicode / spaces are passed through unchanged inside the quotes.
        let parts = SqlParts::new(SqlOperation::Select, "my schema", "données");
        assert_eq!(parts.qualified_table(), "\"my schema\".\"données\"");
        // Defence in depth: build_sql() rejects a quote in the name before
        // this is reached, but qualified_table() alone must still not let a
        // quote close the identifier.
        let parts = SqlParts::new(SqlOperation::Select, "public", "t\" ; DROP TABLE x; --");
        assert_eq!(
            parts.qualified_table(),
            "\"public\".\"t\"\" ; DROP TABLE x; --\""
        );
        #[cfg(feature = "direct-sql")]
        assert!(parts.build_sql().is_err());
    }

    // ---- ExplainOptions ----

    #[test]
    fn test_explain_options_default() {
        let opts = ExplainOptions::default();
        assert!(!opts.analyze);
        assert!(!opts.settings && !opts.buffers && !opts.wal);
        assert_eq!(opts.postgrest_options(), "");
        assert!(!opts.verbose);
        assert_eq!(opts.format, ExplainFormat::Json);
    }

    // ---- CountOption ----

    #[test]
    fn test_count_option_construction() {
        let _ = CountOption::None;
        let _ = CountOption::Exact;
        let _ = CountOption::Planned;
        let _ = CountOption::Estimated;
        // Verify equality
        assert_eq!(CountOption::None, CountOption::None);
        assert_eq!(CountOption::Exact, CountOption::Exact);
        assert_eq!(CountOption::Planned, CountOption::Planned);
        assert_eq!(CountOption::Estimated, CountOption::Estimated);
        assert_ne!(CountOption::None, CountOption::Exact);
    }

    // ---- Date/time text forms (byte-identical to the chrono-based output) ----
    //
    // Expected strings are what chrono 0.4 printed for the same values:
    // `NaiveDate`/`NaiveTime`/`NaiveDateTime` Display and
    // `DateTime<Utc>::to_rfc3339()`.

    #[test]
    fn test_format_date_matches_chrono() {
        assert_eq!(format_date(date!(2024 - 06 - 15)), "2024-06-15");
        assert_eq!(format_date(date!(0099 - 01 - 02)), "0099-01-02");
        assert_eq!(format_date(date!(-0001 - 12 - 31)), "-0001-12-31");
    }

    #[test]
    fn test_format_time_matches_chrono() {
        assert_eq!(format_time(time!(14:30:00)), "14:30:00");
        assert_eq!(format_time(time!(14:30:00.5)), "14:30:00.500");
        assert_eq!(format_time(time!(14:30:00.123)), "14:30:00.123");
        assert_eq!(format_time(time!(14:30:00.1234)), "14:30:00.123400");
        assert_eq!(format_time(time!(14:30:00.123456)), "14:30:00.123456");
        assert_eq!(format_time(time!(14:30:00.1234567)), "14:30:00.123456700");
        assert_eq!(format_time(time!(23:59:59.999999999)), "23:59:59.999999999");
    }

    #[test]
    fn test_format_timestamp_matches_chrono() {
        assert_eq!(
            format_timestamp(datetime!(2024-01-15 10:30:00)),
            "2024-01-15 10:30:00"
        );
        assert_eq!(
            format_timestamp(datetime!(2024-01-15 10:30:00.000001)),
            "2024-01-15 10:30:00.000001"
        );
        assert_eq!(
            format_timestamp(datetime!(2024-01-15 10:30:00.25)),
            "2024-01-15 10:30:00.250"
        );
    }

    #[test]
    fn test_format_timestamptz_matches_chrono_to_rfc3339() {
        assert_eq!(
            format_timestamptz(datetime!(2024-01-15 10:30:00 UTC)),
            "2024-01-15T10:30:00+00:00"
        );
        assert_eq!(
            format_timestamptz(datetime!(2024-01-15 10:30:00.123 UTC)),
            "2024-01-15T10:30:00.123+00:00"
        );
        assert_eq!(
            format_timestamptz(datetime!(2024-01-15 10:30:00.123456 UTC)),
            "2024-01-15T10:30:00.123456+00:00"
        );
        assert_eq!(
            format_timestamptz(datetime!(2024-01-15 10:30:00.123456789 UTC)),
            "2024-01-15T10:30:00.123456789+00:00"
        );
        // A non-UTC offset is converted to UTC, as `DateTime<Utc>` always was.
        assert_eq!(
            format_timestamptz(datetime!(2024-01-15 05:30:00 -05:00)),
            "2024-01-15T10:30:00+00:00"
        );
    }
}
