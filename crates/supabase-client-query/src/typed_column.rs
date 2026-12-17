//! Compile-time-checked column markers ([`Column`]) for typed PostgREST / SQL queries.
//!
//! Generated schemas (from `supabase-client-codegen`) and hand-written models
//! can declare `const` column markers:
//!
//! ```ignore
//! pub mod cities {
//!     use supabase_client_query::Column;
//!     pub const id: Column<super::City, i32> = Column::new("id");
//!     pub const country_id: Column<super::City, i32> = Column::new("country_id");
//!     pub const name: Column<super::City, String> = Column::new("name");
//! }
//! ```
//!
//! Passing `cities::country_id` to `.eq(...)` on `client.from_typed::<City>().select()`
//! enforces at compile time both that `country_id` belongs to `City` **and** that
//! the filter value matches `i32`. Dynamic `&str` column names continue to work
//! identically on every builder.

use std::fmt;
use std::marker::PhantomData;

use serde_json::Value as JsonValue;
use time::{Date, OffsetDateTime, PrimitiveDateTime, Time};
use uuid::Uuid;

use crate::server_time::ServerTime;
use crate::sql::IntoSqlParam;

/// Compile-time-typed marker for a column of table `T` with Rust value type `V`.
///
/// Zero-sized aside from its `&'static str` column name; `Copy`, `Send`, and `Sync`
/// regardless of whether `T` or `V` implement those traits.
///
/// Passing a value of the wrong type for a column is rejected at compile time:
///
/// ```compile_fail
/// use supabase_client_core::{SupabaseClient, SupabaseConfig};
/// use supabase_client_query::{Column, Filterable, SupabaseClientQueryExt, Table};
///
/// #[derive(serde::Deserialize)]
/// struct City { id: i32 }
/// impl Table for City {
///     fn table_name() -> &'static str { "cities" }
///     fn primary_key_columns() -> &'static [&'static str] { &["id"] }
///     fn column_names() -> &'static [&'static str] { &["id"] }
///     fn insertable_columns() -> &'static [&'static str] { &["id"] }
///     fn field_to_column(f: &str) -> Option<&'static str> { (f == "id").then_some("id") }
///     fn column_to_field(c: &str) -> Option<&'static str> { (c == "id").then_some("id") }
///     fn bind_insert(&self) -> Vec<supabase_client_query::SqlParam> { vec![] }
///     fn bind_update(&self) -> Vec<supabase_client_query::SqlParam> { vec![] }
///     fn bind_primary_key(&self) -> Vec<supabase_client_query::SqlParam> { vec![] }
/// }
///
/// const CITY_ID: Column<City, i32> = Column::new("id");
/// let client = SupabaseClient::new(SupabaseConfig::new("http://localhost", "k")).unwrap();
/// // ERROR: `&str` is not compatible with `Column<City, i32>`!
/// let _ = client.from_typed::<City>().select().eq(CITY_ID, "not-an-i32");
/// ```
pub struct Column<T, V> {
    name: &'static str,
    _marker: PhantomData<fn() -> (T, V)>,
}

impl<T, V> Column<T, V> {
    /// Construct a typed column marker for `name`.
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            _marker: PhantomData,
        }
    }

    /// The underlying database column name.
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

impl<T, V> Copy for Column<T, V> {}

impl<T, V> Clone for Column<T, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T, V> fmt::Debug for Column<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Column").field("name", &self.name).finish()
    }
}

impl<T, V> PartialEq for Column<T, V> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl<T, V> Eq for Column<T, V> {}

impl<T, V> AsRef<str> for Column<T, V> {
    fn as_ref(&self) -> &str {
        self.name
    }
}

impl<T, V> fmt::Display for Column<T, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// Marker trait for generated (or hand-written) PostgreSQL enum types so they
/// can be used directly in typed column filters (`.eq(orders::status, OrderStatus::Open)`).
pub trait TypedEnum: IntoSqlParam + Sized {}

/// Value compatibility relation between a filter argument `Self` and a column's
/// Rust type `ColTy`.
pub trait ColumnValue<ColTy>: IntoSqlParam {}

macro_rules! impl_scalar_column_value {
    ($($ty:ty),* $(,)?) => {
        $(
            impl ColumnValue<$ty> for $ty {}
            impl ColumnValue<Option<$ty>> for $ty {}
            impl ColumnValue<Option<$ty>> for Option<$ty> {}
        )*
    };
}

impl_scalar_column_value!(
    bool,
    i16,
    i32,
    i64,
    f32,
    f64,
    Uuid,
    Date,
    Time,
    PrimitiveDateTime,
    OffsetDateTime,
    JsonValue,
    Vec<u8>,
    Vec<String>,
    Vec<i32>,
    Vec<i64>,
);

// String columns accept both `String` and `&str`.
impl ColumnValue<String> for String {}
impl ColumnValue<String> for &str {}
impl ColumnValue<Option<String>> for String {}
impl ColumnValue<Option<String>> for &str {}
impl ColumnValue<Option<String>> for Option<String> {}
impl ColumnValue<Option<String>> for Option<&str> {}

// ServerTime<T> is compatible with temporal columns of type T / Option<T>.
impl<T: ColumnValue<T>> ColumnValue<T> for ServerTime<T> {}
impl<T: ColumnValue<T>> ColumnValue<Option<T>> for ServerTime<T> {}

// Any generated Postgres enum implementing `TypedEnum` is compatible with columns of its own type.
impl<E: TypedEnum> ColumnValue<E> for E {}
impl<E: TypedEnum> ColumnValue<Option<E>> for E {}
impl<E: TypedEnum> ColumnValue<Option<E>> for Option<E> {}

/// Column reference accepted by value-bearing [`Filterable`](crate::Filterable) methods
/// (`.eq`, `.neq`, `.gt`, `.gte`, `.lt`, `.lte`, `.in_`, `.not_in`, `.like`, `.ilike`,
/// `.regex`, `.regex_icase`).
///
/// - String slices (`&str`, `String`, `&String`) are accepted on any query builder
///   with any [`IntoSqlParam`] value.
/// - [`Column<T, ColTy>`] is accepted only on builders whose row type is `T` and only
///   with values satisfying [`ColumnValue<ColTy>`].
pub trait FilterColumn<RowT, Val> {
    /// Extract the database column name.
    fn column_name(&self) -> &str;
}

impl<RowT, Val: IntoSqlParam> FilterColumn<RowT, Val> for &str {
    fn column_name(&self) -> &str {
        self
    }
}

impl<RowT, Val: IntoSqlParam> FilterColumn<RowT, Val> for String {
    fn column_name(&self) -> &str {
        self.as_str()
    }
}

impl<RowT, Val: IntoSqlParam> FilterColumn<RowT, Val> for &String {
    fn column_name(&self) -> &str {
        self.as_str()
    }
}

impl<T, ColTy, Val> FilterColumn<T, Val> for Column<T, ColTy>
where
    Val: ColumnValue<ColTy>,
{
    fn column_name(&self) -> &str {
        self.name
    }
}

/// Column reference accepted by table-scoped filters that don't take a typed
/// scalar matching the column's exact type (e.g. `.is(col, IsValue::Null)`).
pub trait AnyColumn<RowT> {
    /// Extract the database column name.
    fn column_name(&self) -> &str;
}

impl<RowT> AnyColumn<RowT> for &str {
    fn column_name(&self) -> &str {
        self
    }
}

impl<RowT> AnyColumn<RowT> for String {
    fn column_name(&self) -> &str {
        self.as_str()
    }
}

impl<RowT> AnyColumn<RowT> for &String {
    fn column_name(&self) -> &str {
        self.as_str()
    }
}

impl<T, ColTy> AnyColumn<T> for Column<T, ColTy> {
    fn column_name(&self) -> &str {
        self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyRow;

    #[test]
    fn column_marker_traits_and_display() {
        const ID: Column<DummyRow, i32> = Column::new("id");
        let copy = ID;
        assert_eq!(ID, copy);
        assert_eq!(ID.name(), "id");
        assert_eq!(ID.as_ref(), "id");
        assert_eq!(format!("{ID}"), "id");
        assert!(format!("{ID:?}").contains("id"));
        assert_eq!(
            <Column<DummyRow, i32> as FilterColumn<DummyRow, i32>>::column_name(&ID),
            "id"
        );
        assert_eq!(
            <Column<DummyRow, i32> as AnyColumn<DummyRow>>::column_name(&ID),
            "id"
        );
    }

    #[test]
    fn string_column_names_work_for_any_row() {
        let owned = String::from("name");
        assert_eq!(
            <&str as FilterColumn<DummyRow, i32>>::column_name(&"id"),
            "id"
        );
        assert_eq!(
            <String as FilterColumn<DummyRow, i32>>::column_name(&owned),
            "name"
        );
        assert_eq!(
            <&String as FilterColumn<DummyRow, i32>>::column_name(&&owned),
            "name"
        );
        assert_eq!(<&str as AnyColumn<DummyRow>>::column_name(&"id"), "id");
        assert_eq!(<String as AnyColumn<DummyRow>>::column_name(&owned), "name");
        assert_eq!(
            <&String as AnyColumn<DummyRow>>::column_name(&&owned),
            "name"
        );
    }
}
