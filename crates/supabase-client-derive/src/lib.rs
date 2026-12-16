//! Derive macros for the `supabase-client` crate family.
//!
//! Provides `#[derive(Table)]`, which maps a struct to a Supabase/PostgreSQL
//! table. See [`Table`](macro@Table) for the supported `#[table(...)]`,
//! `#[primary_key]` and `#[column(...)]` attributes.
//!
//! Most users get this through `supabase-client-sdk` rather than depending on
//! this crate directly.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

extern crate proc_macro;

mod parse;
mod table_impl;

use proc_macro::TokenStream;
use syn::{parse_macro_input, DeriveInput};

/// Derive the `Table` trait for a struct.
///
/// # Attributes
///
/// ## Struct-level: `#[table(...)]`
/// - `name = "table_name"` - Database table name (defaults to snake_case of
///   struct name, keeping acronyms together: `HTTPLog` -> `http_log`)
/// - `schema = "schema_name"` - Database schema (defaults to "public")
/// - `rename_all = "camelCase"` - Derive column names from field names with a
///   serde `rename_all` rule. Must match `#[serde(rename_all = ...)]` if the
///   struct has one.
///
/// Generic structs are supported; the generics and `where` clause are
/// carried over to the impl.
///
/// ## Field-level: `#[primary_key]` / `#[primary_key(auto_generate)]`
/// - Marks a field as part of the primary key
/// - `auto_generate` excludes it from inserts (e.g., serial/identity columns)
/// - Primary key columns are never in the UPDATE `SET` list
/// - Typed `update()` matches rows on these columns; on a struct without a
///   primary key it returns an error instead of updating every row
///
/// ## Field-level: `#[column(...)]`
/// - `name = "col_name"` - Database column name (defaults to the name serde
///   deserializes the field from: its `#[serde(rename)]`, or the struct's
///   `rename_all` applied to the field name)
/// - `skip` - Skip this field entirely (cannot be combined with `#[primary_key]`)
/// - `auto_generate` - Exclude from inserts and updates (e.g., columns filled
///   by a default or trigger)
/// - `read_only` - Exclude from inserts and updates (e.g., generated or
///   computed columns)
///
/// Rows are deserialized with serde by column name, so a column name must
/// equal the field's serde name (or one of its `#[serde(alias)]`es); a
/// mismatch is a compile error suggesting the `#[serde(rename = "...")]` to add.
///
/// # Example
///
/// ```rust,no_run
/// use serde::Deserialize;
/// use supabase_client_derive::Table;
///
/// #[derive(Table, Deserialize, Debug)]
/// #[table(name = "cities")]
/// struct City {
///     #[primary_key(auto_generate)]
///     pub id: i32,
///     #[column(name = "name")]
///     pub name: String,
///     pub country_id: i32,
/// }
/// ```
#[proc_macro_derive(Table, attributes(table, primary_key, column))]
pub fn derive_table(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match table_impl::expand_table_derive(&input) {
        Ok(tokens) => tokens.into(),
        Err(e) => e.to_compile_error().into(),
    }
}
