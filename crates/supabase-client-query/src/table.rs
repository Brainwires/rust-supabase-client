use crate::sql::SqlParam;

/// Trait for typed table mapping. Implemented by `#[derive(Table)]` or manually.
///
/// Provides metadata about the table structure and methods for binding values
/// to SQL parameters for insert/update/primary-key operations.
pub trait Table: Sized + Send + serde::de::DeserializeOwned {
    /// The database table name (e.g. "cities").
    fn table_name() -> &'static str;

    /// The schema name (defaults to "public").
    fn schema_name() -> &'static str {
        "public"
    }

    /// Primary key column names.
    fn primary_key_columns() -> &'static [&'static str];

    /// All column names (including primary key).
    fn column_names() -> &'static [&'static str];

    /// Columns that can be inserted (excludes auto-generated and read-only
    /// columns).
    fn insertable_columns() -> &'static [&'static str];

    /// Columns set by a typed UPDATE, in the order of
    /// [`bind_update`](Self::bind_update).
    ///
    /// The default is every non-primary-key column of
    /// [`column_names`](Self::column_names). `#[derive(Table)]` overrides it
    /// to also leave out `auto_generate` and `read_only` columns.
    fn updatable_columns() -> Vec<&'static str> {
        let pk = Self::primary_key_columns();
        Self::column_names()
            .iter()
            .filter(|c| !pk.contains(c))
            .copied()
            .collect()
    }

    /// Map a Rust field name to its database column name.
    fn field_to_column(field: &str) -> Option<&'static str>;

    /// Map a database column name to its Rust field name.
    fn column_to_field(column: &str) -> Option<&'static str>;

    /// Extract insert values as SqlParam in the order of `insertable_columns()`.
    fn bind_insert(&self) -> Vec<SqlParam>;

    /// Extract the values of [`updatable_columns`](Self::updatable_columns)
    /// as SqlParam for UPDATE SET clauses.
    fn bind_update(&self) -> Vec<SqlParam>;

    /// Extract primary key values as SqlParam.
    fn bind_primary_key(&self) -> Vec<SqlParam>;
}

/// Marker trait linking a generated (or hand-written) typed `INSERT` payload
/// struct `Self` to its target [`Table`] `T`.
///
/// Used by [`TypedQueryBuilder::insert_values`](crate::TypedQueryBuilder::insert_values)
/// and [`TypedQueryBuilder::upsert_values`](crate::TypedQueryBuilder::upsert_values)
/// to enforce at compile time that an insert struct matches the table being written.
pub trait TableInsert<T: Table>: serde::Serialize {}

/// Marker trait linking a generated (or hand-written) typed `UPDATE` patch
/// struct `Self` to its target [`Table`] `T`.
///
/// Used by [`TypedQueryBuilder::update_values`](crate::TypedQueryBuilder::update_values)
/// to enforce at compile time that an update struct matches the table being updated.
pub trait TableUpdate<T: Table>: serde::Serialize {}
