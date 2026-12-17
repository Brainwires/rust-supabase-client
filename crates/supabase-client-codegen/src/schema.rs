//! Canonical intermediate representation (IR) for introspected PostgreSQL /
//! Supabase database schemas.
//!
//! Both the PostgREST OpenAPI parser ([`crate::openapi`]) and the direct
//! PostgreSQL introspector ([`crate::introspect_pg`]) populate these types,
//! and [`crate::generator`] emits idiomatic Rust code from them.

use serde::{Deserialize, Serialize};

/// Complete introspected database schema across one or more PostgreSQL schemas.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSchema {
    /// Schemas in deterministic sorted order.
    pub schemas: Vec<SchemaSpec>,
}

/// Introspected contents of a single PostgreSQL schema (e.g. `public`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaSpec {
    /// PostgreSQL schema name (e.g. `"public"`).
    pub name: String,
    /// User-defined PostgreSQL enum types in this schema.
    pub enums: Vec<EnumSpec>,
    /// Tables and views in this schema.
    pub tables: Vec<TableSpec>,
    /// Stored procedures / RPC functions exposed in this schema.
    pub functions: Vec<FunctionSpec>,
}

/// A PostgreSQL `CREATE TYPE ... AS ENUM (...)` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumSpec {
    /// Schema owning the enum.
    pub schema: String,
    /// PostgreSQL type name (e.g. `"order_status"`).
    pub name: String,
    /// Ordered enum variant labels exactly as stored in PostgreSQL.
    pub variants: Vec<String>,
}

/// A database table or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSpec {
    /// Schema owning the table.
    pub schema: String,
    /// Table or view name (e.g. `"cities"`).
    pub name: String,
    /// `true` for database views (read-only by default).
    pub is_view: bool,
    /// Optional table description / SQL comment.
    pub comment: Option<String>,
    /// Columns in deterministic order.
    pub columns: Vec<ColumnSpec>,
    /// Outgoing foreign keys (used to generate embedded relation helpers).
    pub foreign_keys: Vec<ForeignKeySpec>,
}

/// A single column of a table or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnSpec {
    /// Exact database column name.
    pub name: String,
    /// Canonical PostgreSQL type.
    pub pg_type: PgType,
    /// Whether the column allows `NULL`.
    pub nullable: bool,
    /// Whether the column has a server-side `DEFAULT` expression.
    pub has_default: bool,
    /// Whether this column is part of the table's primary key.
    pub is_primary_key: bool,
    /// Whether this column is an identity / serial auto-generated column.
    pub is_identity: bool,
    /// Whether this column is a `GENERATED ALWAYS AS (...)` computed column.
    pub is_generated: bool,
    /// Whether this column should be treated as read-only (not writable).
    pub is_read_only: bool,
    /// Optional column comment / OpenAPI description.
    pub description: Option<String>,
}

impl ColumnSpec {
    /// Returns `true` if this column is omitted from required insert fields
    /// (nullable, has a server default, is identity/auto-generated, or read-only).
    pub fn is_optional_on_insert(&self) -> bool {
        self.nullable
            || self.has_default
            || self.is_identity
            || self.is_generated
            || self.is_read_only
    }

    /// Returns `true` if this column is never written by clients.
    pub fn is_non_writable(&self) -> bool {
        self.is_generated || self.is_read_only
    }
}

/// An outgoing foreign-key relationship (`column -> referenced_table(referenced_column)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeySpec {
    /// Optional PostgreSQL constraint name.
    pub constraint_name: Option<String>,
    /// Local column name on this table.
    pub column: String,
    /// Schema of the referenced table.
    pub referenced_schema: String,
    /// Referenced table name.
    pub referenced_table: String,
    /// Referenced column name.
    pub referenced_column: String,
}

/// A PostgreSQL function callable via PostgREST `/rpc/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSpec {
    /// Schema owning the function.
    pub schema: String,
    /// PostgreSQL function name.
    pub name: String,
    /// Optional description / SQL comment.
    pub description: Option<String>,
    /// Named arguments accepted by the function.
    pub args: Vec<FunctionArgSpec>,
    /// `true` if the function returns `SETOF ...` or `TABLE (...)`.
    pub returns_set: bool,
    /// Return element type (or [`PgType::Void`] / [`PgType::Json`]).
    pub return_type: PgType,
}

/// A named parameter of a PostgreSQL RPC function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionArgSpec {
    /// Exact parameter name as declared in PostgreSQL.
    pub name: String,
    /// Parameter type.
    pub pg_type: PgType,
    /// Whether the caller must supply this parameter.
    pub required: bool,
    /// Whether the parameter has a default value in PostgreSQL.
    pub has_default: bool,
}

/// Canonical PostgreSQL type representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PgType {
    /// `boolean` / `bool`
    Bool,
    /// `smallint` / `int2` / `smallserial`
    Int2,
    /// `integer` / `int4` / `serial`
    Int4,
    /// `bigint` / `int8` / `bigserial`
    Int8,
    /// `real` / `float4`
    Float4,
    /// `double precision` / `float8`
    Float8,
    /// `numeric` / `decimal` (represented as `String` to avoid floating-point loss)
    Numeric,
    /// `text`, `varchar`, `char`, `citext`, `inet`, `cidr`, `macaddr`, etc.
    Text,
    /// `uuid`
    Uuid,
    /// `timestamp without time zone` / `timestamp`
    Timestamp,
    /// `timestamp with time zone` / `timestamptz`
    TimestampTz,
    /// `date`
    Date,
    /// `time without time zone` / `time`
    Time,
    /// `json` / `jsonb`
    Json,
    /// `bytea`
    Bytea,
    /// User-defined PostgreSQL enum type.
    Enum {
        /// Optional owning schema name.
        schema: Option<String>,
        /// Enum type name.
        name: String,
    },
    /// PostgreSQL array (`T[]`).
    Array(Box<PgType>),
    /// `void` (RPC with no return value).
    Void,
    /// Named composite or table row type (e.g. an RPC returning `SETOF cities`).
    Composite(String),
    /// Unrecognized PostgreSQL type (maps cleanly to `serde_json::Value`).
    Unknown(String),
}

impl PgType {
    /// Parse a PostgreSQL type name or PostgREST OpenAPI `format` string into a
    /// canonical [`PgType`].
    pub fn from_pg_name(raw: &str) -> Self {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();

        // Handle explicit `[]` array suffix (e.g. `text[]`, `integer[]`).
        if let Some(inner) = lower.strip_suffix("[]") {
            return Self::Array(Box::new(Self::from_pg_name(inner)));
        }
        // Handle pg_catalog internal array names starting with `_` (e.g. `_text`, `_int4`).
        if let Some(inner) = lower.strip_prefix('_') {
            if !inner.is_empty() {
                return Self::Array(Box::new(Self::from_pg_name(inner)));
            }
        }
        // Strip length/precision modifiers like `character varying(255)` or `numeric(10,2)`.
        let base = lower
            .split('(')
            .next()
            .unwrap_or(lower.as_str())
            .trim()
            .trim_start_matches("pg_catalog.");

        match base {
            "bool" | "boolean" => Self::Bool,
            "int2" | "smallint" | "smallserial" => Self::Int2,
            "int4" | "int" | "integer" | "serial" => Self::Int4,
            "int8" | "bigint" | "bigserial" => Self::Int8,
            "float4" | "real" => Self::Float4,
            "float8" | "double precision" | "double" => Self::Float8,
            "numeric" | "decimal" | "money" => Self::Numeric,
            "text"
            | "varchar"
            | "character varying"
            | "bpchar"
            | "char"
            | "character"
            | "citext"
            | "name"
            | "inet"
            | "cidr"
            | "macaddr"
            | "macaddr8"
            | "xml"
            | "interval"
            | "timetz"
            | "time with time zone" => Self::Text,
            "uuid" => Self::Uuid,
            "timestamptz" | "timestamp with time zone" => Self::TimestampTz,
            "timestamp" | "timestamp without time zone" => Self::Timestamp,
            "date" => Self::Date,
            "time" | "time without time zone" => Self::Time,
            "json" | "jsonb" => Self::Json,
            "bytea" => Self::Bytea,
            "void" => Self::Void,
            other => {
                // Handle schema-qualified user types like `public.order_status`.
                if let Some((schema, name)) = trimmed.split_once('.') {
                    Self::Enum {
                        schema: Some(schema.trim_matches('"').to_string()),
                        name: name.trim_matches('"').to_string(),
                    }
                } else {
                    Self::Unknown(other.to_string())
                }
            }
        }
    }

    /// Returns `true` if this type is a PostgreSQL temporal type that supports
    /// [`ServerTime::Now`](supabase_client_query::ServerTime::Now) in generated
    /// insert and update structs.
    pub fn is_server_time_eligible(&self) -> bool {
        matches!(
            self,
            Self::TimestampTz | Self::Timestamp | Self::Date | Self::Time
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_type_parses_standard_and_array_types() {
        assert_eq!(PgType::from_pg_name("integer"), PgType::Int4);
        assert_eq!(PgType::from_pg_name("int8"), PgType::Int8);
        assert_eq!(PgType::from_pg_name("smallint"), PgType::Int2);
        assert_eq!(PgType::from_pg_name("double precision"), PgType::Float8);
        assert_eq!(PgType::from_pg_name("real"), PgType::Float4);
        assert_eq!(PgType::from_pg_name("boolean"), PgType::Bool);
        assert_eq!(PgType::from_pg_name("character varying(255)"), PgType::Text);
        assert_eq!(PgType::from_pg_name("numeric(10, 2)"), PgType::Numeric);
        assert_eq!(PgType::from_pg_name("uuid"), PgType::Uuid);
        assert_eq!(
            PgType::from_pg_name("timestamp with time zone"),
            PgType::TimestampTz
        );
        assert_eq!(
            PgType::from_pg_name("timestamp without time zone"),
            PgType::Timestamp
        );
        assert_eq!(PgType::from_pg_name("date"), PgType::Date);
        assert_eq!(PgType::from_pg_name("time"), PgType::Time);
        assert_eq!(PgType::from_pg_name("jsonb"), PgType::Json);
        assert_eq!(PgType::from_pg_name("bytea"), PgType::Bytea);
        assert_eq!(PgType::from_pg_name("void"), PgType::Void);
        assert_eq!(
            PgType::from_pg_name("text[]"),
            PgType::Array(Box::new(PgType::Text))
        );
        assert_eq!(
            PgType::from_pg_name("_int4"),
            PgType::Array(Box::new(PgType::Int4))
        );
        assert_eq!(
            PgType::from_pg_name("public.order_status"),
            PgType::Enum {
                schema: Some("public".to_string()),
                name: "order_status".to_string(),
            }
        );
        assert!(PgType::TimestampTz.is_server_time_eligible());
        assert!(PgType::Date.is_server_time_eligible());
        assert!(!PgType::Int4.is_server_time_eligible());
    }
}
