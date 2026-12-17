//! Direct PostgreSQL `information_schema` and `pg_catalog` introspection.
//!
//! The SQL queries and row-to-IR assembly live here so they are always
//! unit-tested offline; live execution against a [`sqlx::PgPool`] is gated
//! behind the `postgres` Cargo feature.

use std::collections::{BTreeMap, BTreeSet};

use crate::schema::{
    ColumnSpec, DatabaseSchema, EnumSpec, ForeignKeySpec, FunctionArgSpec, FunctionSpec, PgType,
    SchemaSpec, TableSpec,
};

/// SQL query to fetch PostgreSQL enum types and their ordered labels from `pg_catalog`.
pub const SQL_ENUMS: &str = r#"
SELECT
    n.nspname AS schema_name,
    t.typname AS enum_name,
    e.enumlabel AS label
FROM pg_type t
JOIN pg_enum e ON e.enumtypid = t.oid
JOIN pg_namespace n ON n.oid = t.typnamespace
WHERE n.nspname = ANY($1)
ORDER BY n.nspname, t.typname, e.enumsortorder
"#;

/// SQL query to fetch tables and views from `information_schema.tables`.
pub const SQL_TABLES: &str = r#"
SELECT
    t.table_schema,
    t.table_name,
    (t.table_type = 'VIEW') AS is_view,
    obj_description((quote_ident(t.table_schema) || '.' || quote_ident(t.table_name))::regclass, 'pg_class') AS comment
FROM information_schema.tables t
WHERE t.table_schema = ANY($1)
  AND t.table_type IN ('BASE TABLE', 'VIEW')
ORDER BY t.table_schema, t.table_name
"#;

/// SQL query to fetch columns and primary-key membership from `information_schema.columns`
/// joined with `pg_index`.
pub const SQL_COLUMNS: &str = r#"
SELECT
    c.table_schema,
    c.table_name,
    c.column_name,
    c.data_type,
    c.udt_schema,
    c.udt_name,
    (c.is_nullable = 'YES') AS is_nullable,
    (c.column_default IS NOT NULL) AS has_default,
    (c.is_identity = 'YES') AS is_identity,
    (c.is_generated <> 'NEVER') AS is_generated,
    EXISTS (
        SELECT 1
        FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        JOIN pg_class cl ON cl.oid = i.indrelid
        JOIN pg_namespace ns ON ns.oid = cl.relnamespace
        WHERE i.indisprimary
          AND ns.nspname = c.table_schema
          AND cl.relname = c.table_name
          AND a.attname = c.column_name
    ) AS is_primary_key
FROM information_schema.columns c
WHERE c.table_schema = ANY($1)
ORDER BY c.table_schema, c.table_name, c.ordinal_position
"#;

/// SQL query to fetch outgoing foreign keys from `pg_constraint`.
pub const SQL_FOREIGN_KEYS: &str = r#"
SELECT
    ns.nspname AS table_schema,
    cl.relname AS table_name,
    con.conname AS constraint_name,
    att.attname AS column_name,
    fns.nspname AS ref_schema,
    fcl.relname AS ref_table,
    fatt.attname AS ref_column
FROM pg_constraint con
JOIN pg_class cl ON cl.oid = con.conrelid
JOIN pg_namespace ns ON ns.oid = cl.relnamespace
JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = con.conkey[1]
JOIN pg_class fcl ON fcl.oid = con.confrelid
JOIN pg_namespace fns ON fns.oid = fcl.relnamespace
JOIN pg_attribute fatt ON fatt.attrelid = con.confrelid AND fatt.attnum = con.confkey[1]
WHERE con.contype = 'f'
  AND ns.nspname = ANY($1)
  AND array_length(con.conkey, 1) = 1
ORDER BY ns.nspname, cl.relname, con.conname
"#;

/// SQL query to fetch RPC-callable PostgreSQL functions from `pg_proc`.
pub const SQL_FUNCTIONS: &str = r#"
SELECT
    n.nspname AS schema_name,
    p.proname AS fn_name,
    p.proretset AS returns_set,
    format_type(p.prorettype, NULL) AS return_type,
    pg_get_function_identity_arguments(p.oid) AS identity_args,
    p.pronargdefaults AS default_arg_count,
    obj_description(p.oid, 'pg_proc') AS description
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = ANY($1)
  AND p.prokind = 'f'
ORDER BY n.nspname, p.proname
"#;

/// Raw row returned by [`SQL_ENUMS`].
#[derive(Debug, Clone)]
pub struct PgEnumRow {
    /// Owning schema name.
    pub schema_name: String,
    /// PostgreSQL enum type name.
    pub enum_name: String,
    /// Single enum variant label.
    pub label: String,
}

/// Raw row returned by [`SQL_TABLES`].
#[derive(Debug, Clone)]
pub struct PgTableRow {
    /// Owning schema name.
    pub table_schema: String,
    /// Table or view name.
    pub table_name: String,
    /// `true` if `table_type = 'VIEW'`.
    pub is_view: bool,
    /// Optional SQL comment.
    pub comment: Option<String>,
}

/// Raw row returned by [`SQL_COLUMNS`].
#[derive(Debug, Clone)]
pub struct PgColumnRow {
    /// Owning schema name.
    pub table_schema: String,
    /// Table or view name.
    pub table_name: String,
    /// Column name.
    pub column_name: String,
    /// SQL `data_type` (`"USER-DEFINED"`, `"ARRAY"`, `"integer"`, …).
    pub data_type: String,
    /// Underlying UDT schema.
    pub udt_schema: String,
    /// Underlying UDT name (e.g. `"int4"`, `"_text"`, `"order_status"`).
    pub udt_name: String,
    /// Whether the column is nullable.
    pub is_nullable: bool,
    /// Whether the column has a `DEFAULT`.
    pub has_default: bool,
    /// Whether the column is an identity column.
    pub is_identity: bool,
    /// Whether the column is a generated column.
    pub is_generated: bool,
    /// Whether the column is part of the primary key.
    pub is_primary_key: bool,
}

/// Raw row returned by [`SQL_FOREIGN_KEYS`].
#[derive(Debug, Clone)]
pub struct PgForeignKeyRow {
    /// Local table schema.
    pub table_schema: String,
    /// Local table name.
    pub table_name: String,
    /// Constraint name.
    pub constraint_name: String,
    /// Local column name.
    pub column_name: String,
    /// Referenced schema name.
    pub ref_schema: String,
    /// Referenced table name.
    pub ref_table: String,
    /// Referenced column name.
    pub ref_column: String,
}

/// Raw row returned by [`SQL_FUNCTIONS`].
#[derive(Debug, Clone)]
pub struct PgFunctionRow {
    /// Owning schema name.
    pub schema_name: String,
    /// Function name.
    pub fn_name: String,
    /// Whether the function returns a set (`SETOF` / `TABLE`).
    pub returns_set: bool,
    /// Formatted PostgreSQL return type.
    pub return_type: String,
    /// Output of `pg_get_function_identity_arguments(oid)`.
    pub identity_args: String,
    /// Number of trailing arguments that have defaults (`pronargdefaults`).
    pub default_arg_count: i16,
    /// Optional function comment.
    pub description: Option<String>,
}

/// Assemble raw catalog rows from PostgreSQL into a canonical [`DatabaseSchema`].
pub fn assemble_pg_schema(
    requested_schemas: &[String],
    enum_rows: Vec<PgEnumRow>,
    table_rows: Vec<PgTableRow>,
    column_rows: Vec<PgColumnRow>,
    fk_rows: Vec<PgForeignKeyRow>,
    fn_rows: Vec<PgFunctionRow>,
) -> DatabaseSchema {
    let mut schemas_map: BTreeMap<String, SchemaSpec> = BTreeMap::new();
    for s in requested_schemas {
        schemas_map.insert(
            s.clone(),
            SchemaSpec {
                name: s.clone(),
                enums: Vec::new(),
                tables: Vec::new(),
                functions: Vec::new(),
            },
        );
    }

    // Group enums by (schema, name).
    let mut enum_groups: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for row in enum_rows {
        enum_groups
            .entry((row.schema_name, row.enum_name))
            .or_default()
            .push(row.label);
    }
    let known_enums: BTreeSet<(String, String)> = enum_groups.keys().cloned().collect();

    for ((schema, name), variants) in enum_groups {
        let entry = schemas_map
            .entry(schema.clone())
            .or_insert_with(|| SchemaSpec {
                name: schema.clone(),
                ..Default::default()
            });
        entry.enums.push(EnumSpec {
            schema,
            name,
            variants,
        });
    }

    // Group columns & FKs by (schema, table).
    let mut cols_by_table: BTreeMap<(String, String), Vec<ColumnSpec>> = BTreeMap::new();
    for row in column_rows {
        let pg_type = resolve_pg_column_type(&row, &known_enums);
        cols_by_table
            .entry((row.table_schema, row.table_name))
            .or_default()
            .push(ColumnSpec {
                name: row.column_name,
                pg_type,
                nullable: row.is_nullable,
                has_default: row.has_default,
                is_primary_key: row.is_primary_key,
                is_identity: row.is_identity,
                is_generated: row.is_generated,
                is_read_only: row.is_generated,
                description: None,
            });
    }

    let mut fks_by_table: BTreeMap<(String, String), Vec<ForeignKeySpec>> = BTreeMap::new();
    for fk in fk_rows {
        fks_by_table
            .entry((fk.table_schema, fk.table_name))
            .or_default()
            .push(ForeignKeySpec {
                constraint_name: Some(fk.constraint_name),
                column: fk.column_name,
                referenced_schema: fk.ref_schema,
                referenced_table: fk.ref_table,
                referenced_column: fk.ref_column,
            });
    }

    let mut known_tables: BTreeSet<(String, String)> = BTreeSet::new();
    for t in &table_rows {
        known_tables.insert((t.table_schema.clone(), t.table_name.clone()));
    }

    for row in table_rows {
        let key = (row.table_schema.clone(), row.table_name.clone());
        let columns = cols_by_table.remove(&key).unwrap_or_default();
        let foreign_keys = fks_by_table.remove(&key).unwrap_or_default();
        let entry = schemas_map
            .entry(row.table_schema.clone())
            .or_insert_with(|| SchemaSpec {
                name: row.table_schema.clone(),
                ..Default::default()
            });
        entry.tables.push(TableSpec {
            schema: row.table_schema,
            name: row.table_name,
            is_view: row.is_view,
            comment: row.comment,
            columns,
            foreign_keys,
        });
    }

    for fn_row in fn_rows {
        let args = parse_identity_arguments(
            &fn_row.identity_args,
            fn_row.default_arg_count.max(0) as usize,
            &fn_row.schema_name,
            &known_enums,
        );
        let return_type = resolve_pg_return_type(
            &fn_row.return_type,
            &fn_row.schema_name,
            &known_tables,
            &known_enums,
        );
        let entry = schemas_map
            .entry(fn_row.schema_name.clone())
            .or_insert_with(|| SchemaSpec {
                name: fn_row.schema_name.clone(),
                ..Default::default()
            });
        entry.functions.push(FunctionSpec {
            schema: fn_row.schema_name,
            name: fn_row.fn_name,
            description: fn_row.description,
            args,
            returns_set: fn_row.returns_set,
            return_type,
        });
    }

    DatabaseSchema {
        schemas: schemas_map.into_values().collect(),
    }
}

fn resolve_pg_column_type(row: &PgColumnRow, known_enums: &BTreeSet<(String, String)>) -> PgType {
    if row.data_type.eq_ignore_ascii_case("USER-DEFINED")
        && known_enums.contains(&(row.udt_schema.clone(), row.udt_name.clone()))
    {
        return PgType::Enum {
            schema: Some(row.udt_schema.clone()),
            name: row.udt_name.clone(),
        };
    }
    if row.data_type.eq_ignore_ascii_case("ARRAY") {
        let elem_udt = row.udt_name.strip_prefix('_').unwrap_or(&row.udt_name);
        if known_enums.contains(&(row.udt_schema.clone(), elem_udt.to_string())) {
            return PgType::Array(Box::new(PgType::Enum {
                schema: Some(row.udt_schema.clone()),
                name: elem_udt.to_string(),
            }));
        }
        return PgType::Array(Box::new(PgType::from_pg_name(elem_udt)));
    }
    let from_udt = PgType::from_pg_name(&row.udt_name);
    if !matches!(from_udt, PgType::Unknown(_)) {
        from_udt
    } else {
        PgType::from_pg_name(&row.data_type)
    }
}

fn resolve_pg_return_type(
    raw: &str,
    schema_name: &str,
    known_tables: &BTreeSet<(String, String)>,
    known_enums: &BTreeSet<(String, String)>,
) -> PgType {
    let trimmed = raw.trim().trim_matches('"');
    let unqualified = trimmed.split('.').next_back().unwrap_or(trimmed);
    if known_tables.contains(&(schema_name.to_string(), unqualified.to_string())) {
        return PgType::Composite(unqualified.to_string());
    }
    if known_enums.contains(&(schema_name.to_string(), unqualified.to_string())) {
        return PgType::Enum {
            schema: Some(schema_name.to_string()),
            name: unqualified.to_string(),
        };
    }
    PgType::from_pg_name(trimmed)
}

/// Parse PostgreSQL `pg_get_function_identity_arguments(oid)` output like
/// `"country_id integer, min_pop bigint"` into structured [`FunctionArgSpec`]s.
pub(crate) fn parse_identity_arguments(
    identity_args: &str,
    default_count: usize,
    schema_name: &str,
    known_enums: &BTreeSet<(String, String)>,
) -> Vec<FunctionArgSpec> {
    let trimmed = identity_args.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let raw_parts: Vec<&str> = split_top_level_commas(trimmed);
    let total = raw_parts.len();
    let required_count = total.saturating_sub(default_count);

    let mut out = Vec::with_capacity(total);
    for (idx, part) in raw_parts.into_iter().enumerate() {
        let p = part.trim();
        // Skip OUT parameters (they belong to return type, not input args).
        if p.to_ascii_uppercase().starts_with("OUT ") {
            continue;
        }
        let cleaned = p
            .strip_prefix("IN ")
            .or_else(|| p.strip_prefix("INOUT "))
            .or_else(|| p.strip_prefix("VARIADIC "))
            .unwrap_or(p)
            .trim();

        let (name, type_str) = match cleaned.split_once(char::is_whitespace) {
            Some((n, t)) => (n.trim_matches('"').to_string(), t.trim()),
            None => (format!("arg_{idx}"), cleaned),
        };
        let unqualified = type_str.split('.').next_back().unwrap_or(type_str);
        let pg_type = if known_enums.contains(&(schema_name.to_string(), unqualified.to_string())) {
            PgType::Enum {
                schema: Some(schema_name.to_string()),
                name: unqualified.to_string(),
            }
        } else {
            PgType::from_pg_name(type_str)
        };
        let required = idx < required_count;
        out.push(FunctionArgSpec {
            name,
            pg_type,
            required,
            has_default: !required,
        });
    }
    out
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

/// Introspect a live PostgreSQL database directly via `information_schema` and
/// `pg_catalog` using an existing [`sqlx::PgPool`].
#[cfg(feature = "postgres")]
pub async fn introspect_postgres(
    pool: &sqlx::PgPool,
    schemas: &[String],
) -> Result<DatabaseSchema, crate::error::CodegenError> {
    use sqlx::Row as _;

    let map_err = |e: sqlx::Error| crate::error::CodegenError::Database(e.to_string());

    let enum_rows: Vec<PgEnumRow> = sqlx::query(SQL_ENUMS)
        .bind(schemas)
        .fetch_all(pool)
        .await
        .map_err(map_err)?
        .into_iter()
        .map(|r| PgEnumRow {
            schema_name: r.get("schema_name"),
            enum_name: r.get("enum_name"),
            label: r.get("label"),
        })
        .collect();

    let table_rows: Vec<PgTableRow> = sqlx::query(SQL_TABLES)
        .bind(schemas)
        .fetch_all(pool)
        .await
        .map_err(map_err)?
        .into_iter()
        .map(|r| PgTableRow {
            table_schema: r.get("table_schema"),
            table_name: r.get("table_name"),
            is_view: r.get("is_view"),
            comment: r.get("comment"),
        })
        .collect();

    let column_rows: Vec<PgColumnRow> = sqlx::query(SQL_COLUMNS)
        .bind(schemas)
        .fetch_all(pool)
        .await
        .map_err(map_err)?
        .into_iter()
        .map(|r| PgColumnRow {
            table_schema: r.get("table_schema"),
            table_name: r.get("table_name"),
            column_name: r.get("column_name"),
            data_type: r.get("data_type"),
            udt_schema: r.get("udt_schema"),
            udt_name: r.get("udt_name"),
            is_nullable: r.get("is_nullable"),
            has_default: r.get("has_default"),
            is_identity: r.get("is_identity"),
            is_generated: r.get("is_generated"),
            is_primary_key: r.get("is_primary_key"),
        })
        .collect();

    let fk_rows: Vec<PgForeignKeyRow> = sqlx::query(SQL_FOREIGN_KEYS)
        .bind(schemas)
        .fetch_all(pool)
        .await
        .map_err(map_err)?
        .into_iter()
        .map(|r| PgForeignKeyRow {
            table_schema: r.get("table_schema"),
            table_name: r.get("table_name"),
            constraint_name: r.get("constraint_name"),
            column_name: r.get("column_name"),
            ref_schema: r.get("ref_schema"),
            ref_table: r.get("ref_table"),
            ref_column: r.get("ref_column"),
        })
        .collect();

    let fn_rows: Vec<PgFunctionRow> = sqlx::query(SQL_FUNCTIONS)
        .bind(schemas)
        .fetch_all(pool)
        .await
        .map_err(map_err)?
        .into_iter()
        .map(|r| PgFunctionRow {
            schema_name: r.get("schema_name"),
            fn_name: r.get("fn_name"),
            returns_set: r.get("returns_set"),
            return_type: r.get("return_type"),
            identity_args: r.get("identity_args"),
            default_arg_count: r.get("default_arg_count"),
            description: r.get("description"),
        })
        .collect();

    Ok(assemble_pg_schema(
        schemas,
        enum_rows,
        table_rows,
        column_rows,
        fk_rows,
        fn_rows,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_pg_catalog_rows_into_canonical_schema() {
        let schema = assemble_pg_schema(
            &["public".to_string()],
            vec![
                PgEnumRow {
                    schema_name: "public".into(),
                    enum_name: "order_status".into(),
                    label: "pending".into(),
                },
                PgEnumRow {
                    schema_name: "public".into(),
                    enum_name: "order_status".into(),
                    label: "paid".into(),
                },
            ],
            vec![PgTableRow {
                table_schema: "public".into(),
                table_name: "orders".into(),
                is_view: false,
                comment: Some("Customer orders".into()),
            }],
            vec![
                PgColumnRow {
                    table_schema: "public".into(),
                    table_name: "orders".into(),
                    column_name: "id".into(),
                    data_type: "uuid".into(),
                    udt_schema: "pg_catalog".into(),
                    udt_name: "uuid".into(),
                    is_nullable: false,
                    has_default: true,
                    is_identity: false,
                    is_generated: false,
                    is_primary_key: true,
                },
                PgColumnRow {
                    table_schema: "public".into(),
                    table_name: "orders".into(),
                    column_name: "status".into(),
                    data_type: "USER-DEFINED".into(),
                    udt_schema: "public".into(),
                    udt_name: "order_status".into(),
                    is_nullable: false,
                    has_default: false,
                    is_identity: false,
                    is_generated: false,
                    is_primary_key: false,
                },
                PgColumnRow {
                    table_schema: "public".into(),
                    table_name: "orders".into(),
                    column_name: "tags".into(),
                    data_type: "ARRAY".into(),
                    udt_schema: "pg_catalog".into(),
                    udt_name: "_text".into(),
                    is_nullable: true,
                    has_default: false,
                    is_identity: false,
                    is_generated: false,
                    is_primary_key: false,
                },
            ],
            vec![PgForeignKeyRow {
                table_schema: "public".into(),
                table_name: "orders".into(),
                constraint_name: "orders_customer_fkey".into(),
                column_name: "customer_id".into(),
                ref_schema: "public".into(),
                ref_table: "customers".into(),
                ref_column: "id".into(),
            }],
            vec![PgFunctionRow {
                schema_name: "public".into(),
                fn_name: "find_orders".into(),
                returns_set: true,
                return_type: "orders".into(),
                identity_args: "target_status order_status, max_rows integer".into(),
                default_arg_count: 1,
                description: Some("Find orders by status".into()),
            }],
        );

        assert_eq!(schema.schemas.len(), 1);
        let s = &schema.schemas[0];
        assert_eq!(s.enums.len(), 1);
        assert_eq!(s.enums[0].variants, vec!["pending", "paid"]);
        assert_eq!(s.tables.len(), 1);
        assert_eq!(s.tables[0].columns.len(), 3);
        assert_eq!(
            s.tables[0].columns[1].pg_type,
            PgType::Enum {
                schema: Some("public".into()),
                name: "order_status".into()
            }
        );
        assert_eq!(
            s.tables[0].columns[2].pg_type,
            PgType::Array(Box::new(PgType::Text))
        );
        assert_eq!(s.tables[0].foreign_keys.len(), 1);
        assert_eq!(s.functions.len(), 1);
        assert_eq!(s.functions[0].args.len(), 2);
        assert!(s.functions[0].args[0].required);
        assert!(!s.functions[0].args[1].required);
        assert_eq!(
            s.functions[0].return_type,
            PgType::Composite("orders".into())
        );
    }
}
