use crate::sql::{
    is_plain_identifier, quote_ident, validate_column_name, validate_identifier,
    validate_text_search_config, CountOption, FilterCondition, SqlOperation, SqlParts,
};
use supabase_client_core::SupabaseError;

impl SqlParts {
    /// Build the complete SQL query string.
    pub fn build_sql(&self) -> Result<String, SupabaseError> {
        self.check_valid()?;
        validate_identifier(&self.schema, "Schema")?;
        validate_identifier(&self.table, "Table")?;
        if let Some(ref s) = self.schema_override {
            validate_identifier(s, "Schema override")?;
        }
        self.check_mutation_modifiers()?;
        self.check_no_referenced_modifiers()?;

        match self.operation {
            SqlOperation::Select => self.build_select_from(&self.qualified_table()),
            SqlOperation::Insert => self.build_insert(),
            SqlOperation::Update => self.build_update(),
            SqlOperation::Delete => self.build_delete(),
            SqlOperation::Upsert => self.build_upsert(),
        }
    }

    /// Postgres has no ORDER BY / LIMIT / OFFSET on INSERT, UPDATE or DELETE,
    /// so refuse a mutation that sets them instead of ignoring them.
    fn check_mutation_modifiers(&self) -> Result<(), SupabaseError> {
        let name = match self.operation {
            SqlOperation::Select => return Ok(()),
            SqlOperation::Insert => "INSERT",
            SqlOperation::Update => "UPDATE",
            SqlOperation::Delete => "DELETE",
            SqlOperation::Upsert => "UPSERT",
        };
        if !self.orders.is_empty() || self.limit.is_some() || self.offset.is_some() {
            return Err(SupabaseError::query_builder(format!(
                "order()/limit()/range() are not supported on {name} with the direct-SQL backend"
            )));
        }
        Ok(())
    }

    /// Build `SELECT ... FROM <function call>` for an RPC call with filters
    /// and modifiers. `call` is the already-validated, quoted function call.
    pub(crate) fn build_function_select(&self, call: &str) -> Result<String, SupabaseError> {
        self.check_valid()?;
        self.check_no_referenced_modifiers()?;
        self.build_select_from(call)
    }

    /// Modifiers on referenced (embedded) tables only exist in PostgREST.
    fn check_no_referenced_modifiers(&self) -> Result<(), SupabaseError> {
        if self.has_referenced_modifiers() {
            return Err(SupabaseError::query_builder(
                "order/limit/range on a referenced table are only supported with the REST \
                 (PostgREST) backend",
            ));
        }
        Ok(())
    }

    fn build_select_from(&self, table: &str) -> Result<String, SupabaseError> {
        let mut sql = if self.head {
            // Head mode: count only, no rows
            let mut s = format!("SELECT count(*) FROM {}", table);
            self.append_where_clause(&mut s)?;
            return self.maybe_wrap_explain(s);
        } else if self.count == CountOption::Exact {
            let cols = render_column_list(self.select_columns.as_deref(), "select")?;
            format!(
                "SELECT {cols}, COUNT(*) OVER() AS \"{}\" FROM {}",
                crate::execute::COUNT_COLUMN,
                table
            )
        } else {
            let cols = render_column_list(self.select_columns.as_deref(), "select")?;
            format!("SELECT {cols} FROM {}", table)
        };

        self.append_where_clause(&mut sql)?;
        self.append_order_clause(&mut sql)?;
        self.append_limit_offset(&mut sql);

        self.maybe_wrap_explain(sql)
    }

    fn build_insert(&self) -> Result<String, SupabaseError> {
        if self.many_rows.is_empty() && self.set_clauses.is_empty() {
            return Err(SupabaseError::query_builder("No values to insert"));
        }
        let (_, mut sql) = self.build_insert_values()?;
        self.append_returning(&mut sql)?;
        Ok(sql)
    }

    /// `INSERT INTO table (cols) VALUES (...), (...)` for INSERT and UPSERT.
    ///
    /// The column list is the union of the keys of every row (first-seen
    /// order). A column missing from a row is `NULL`, or `DEFAULT` when
    /// `default_to_null` is false. Returns the columns and the SQL.
    fn build_insert_values(&self) -> Result<(Vec<&str>, String), SupabaseError> {
        let rows = if self.many_rows.is_empty() {
            vec![&self.set_clauses]
        } else {
            self.many_rows.iter().collect()
        };

        let columns = self.insert_columns();
        for col in &columns {
            validate_column_name(col)?;
        }

        let col_list = columns
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");

        let missing = if self.default_to_null {
            "NULL"
        } else {
            "DEFAULT"
        };
        let value_groups: Vec<String> = rows
            .iter()
            .map(|row| {
                let values: Vec<String> = columns
                    .iter()
                    .map(|col| match row.iter().find(|(c, _)| c == col) {
                        Some((_, idx)) => format!("${}", idx),
                        None => missing.to_string(),
                    })
                    .collect();
                format!("({})", values.join(", "))
            })
            .collect();

        let table = self.qualified_table();
        let sql = format!(
            "INSERT INTO {} ({}) VALUES {}",
            table,
            col_list,
            value_groups.join(", ")
        );
        Ok((columns, sql))
    }

    fn build_update(&self) -> Result<String, SupabaseError> {
        if self.set_clauses.is_empty() {
            return Err(SupabaseError::query_builder("No values to update"));
        }

        let set_parts: Vec<String> = self
            .set_clauses
            .iter()
            .map(|(col, idx)| {
                validate_column_name(col)?;
                Ok(format!("\"{}\" = ${}", col, idx))
            })
            .collect::<Result<Vec<_>, SupabaseError>>()?;

        let table = self.qualified_table();
        let mut sql = format!("UPDATE {} SET {}", table, set_parts.join(", "));

        self.append_where_clause(&mut sql)?;
        self.append_returning(&mut sql)?;
        Ok(sql)
    }

    fn build_delete(&self) -> Result<String, SupabaseError> {
        let table = self.qualified_table();
        let mut sql = format!("DELETE FROM {}", table);
        self.append_where_clause(&mut sql)?;
        self.append_returning(&mut sql)?;
        Ok(sql)
    }

    fn build_upsert(&self) -> Result<String, SupabaseError> {
        if self.many_rows.is_empty() && self.set_clauses.is_empty() {
            return Err(SupabaseError::query_builder("No values to upsert"));
        }

        let (columns, mut sql) = self.build_insert_values()?;
        let has_target = self.conflict_constraint.is_some() || !self.conflict_columns.is_empty();

        // ON CONFLICT clause
        if let Some(ref constraint) = self.conflict_constraint {
            validate_identifier(constraint, "Constraint")?;
            sql.push_str(&format!(
                " ON CONFLICT ON CONSTRAINT {}",
                quote_ident(constraint)
            ));
        } else if !self.conflict_columns.is_empty() {
            let conflict_cols = self
                .conflict_columns
                .iter()
                .map(|c| {
                    validate_column_name(c)?;
                    Ok(quote_ident(c))
                })
                .collect::<Result<Vec<_>, SupabaseError>>()?;
            sql.push_str(&format!(" ON CONFLICT ({})", conflict_cols.join(", ")));
        } else {
            // No conflict target: only valid with DO NOTHING (checked below).
            sql.push_str(" ON CONFLICT");
        }

        // ignore_duplicates → DO NOTHING regardless of columns
        if self.ignore_duplicates {
            sql.push_str(" DO NOTHING");
        } else {
            // DO UPDATE SET for non-conflict columns
            let update_cols: Vec<String> = columns
                .iter()
                .filter(|c| !self.conflict_columns.iter().any(|cc| cc == **c))
                .map(|c| format!("\"{}\" = EXCLUDED.\"{}\"", c, c))
                .collect();

            if update_cols.is_empty() {
                sql.push_str(" DO NOTHING");
            } else if !has_target {
                // `ON CONFLICT DO UPDATE` requires a conflict target.
                return Err(SupabaseError::query_builder(
                    "Upsert with the direct-SQL backend needs a conflict target: call \
                     on_conflict(&[...]) or on_conflict_constraint(...), mark a \
                     #[primary_key] on a typed table, or use ignore_duplicates()",
                ));
            } else {
                sql.push_str(&format!(" DO UPDATE SET {}", update_cols.join(", ")));
            }
        }

        self.append_returning(&mut sql)?;
        Ok(sql)
    }

    fn append_where_clause(&self, sql: &mut String) -> Result<(), SupabaseError> {
        if self.filters.is_empty() {
            return Ok(());
        }

        let conditions: Vec<String> = self
            .filters
            .iter()
            .map(build_filter_sql)
            .collect::<Result<Vec<_>, _>>()?;

        sql.push_str(" WHERE ");
        sql.push_str(&conditions.join(" AND "));
        Ok(())
    }

    fn append_order_clause(&self, sql: &mut String) -> Result<(), SupabaseError> {
        if self.orders.is_empty() {
            return Ok(());
        }

        let parts: Vec<String> = self
            .orders
            .iter()
            .map(|o| {
                validate_column_name(&o.column)?;
                let mut s = format!("\"{}\" {}", o.column, o.direction.as_sql());
                if let Some(nulls) = &o.nulls {
                    s.push(' ');
                    s.push_str(nulls.as_sql());
                }
                Ok(s)
            })
            .collect::<Result<Vec<_>, SupabaseError>>()?;

        sql.push_str(" ORDER BY ");
        sql.push_str(&parts.join(", "));
        Ok(())
    }

    fn append_limit_offset(&self, sql: &mut String) {
        if let Some(limit) = self.limit {
            sql.push_str(&format!(" LIMIT {}", limit));
        }
        if let Some(offset) = self.offset {
            sql.push_str(&format!(" OFFSET {}", offset));
        }
    }

    fn append_returning(&self, sql: &mut String) -> Result<(), SupabaseError> {
        if let Some(ref returning) = self.returning {
            let cols = render_column_list(Some(returning), "returning")?;
            sql.push_str(&format!(" RETURNING {}", cols));
        }
        Ok(())
    }

    fn maybe_wrap_explain(&self, sql: String) -> Result<String, SupabaseError> {
        match &self.explain {
            Some(opts) => {
                let mut options = Vec::new();
                if opts.analyze {
                    options.push("ANALYZE".to_string());
                }
                if opts.verbose {
                    options.push("VERBOSE".to_string());
                }
                if opts.settings {
                    options.push("SETTINGS".to_string());
                }
                if opts.buffers {
                    options.push("BUFFERS".to_string());
                }
                if opts.wal {
                    options.push("WAL".to_string());
                }
                options.push(format!("FORMAT {}", opts.format.as_sql()));
                Ok(format!("EXPLAIN ({}) {}", options.join(", "), sql))
            }
            None => Ok(sql),
        }
    }
}

/// Render a select / returning column list for direct SQL.
///
/// `None`, `""` and `"*"` mean all columns. Otherwise every comma-separated
/// item must be `*`, a plain identifier, or a double-quoted identifier
/// without embedded quotes (what the query builders produce). Expressions,
/// aliases, casts and PostgREST embedded resources are rejected: they would
/// be pasted into the SQL verbatim.
pub(crate) fn render_column_list(list: Option<&str>, kind: &str) -> Result<String, SupabaseError> {
    let list = match list.map(str::trim) {
        None | Some("") | Some("*") => return Ok("*".to_string()),
        Some(l) => l,
    };
    let cols = list
        .split(',')
        .map(|item| {
            let item = item.trim();
            if item == "*" {
                return Ok("*".to_string());
            }
            if let Some(inner) = item
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
            {
                if !inner.is_empty() && !inner.contains('"') && validate_column_name(inner).is_ok()
                {
                    return Ok(quote_ident(inner));
                }
            } else if is_plain_identifier(item) {
                return Ok(quote_ident(item));
            }
            Err(SupabaseError::query_builder(format!(
                "Unsupported {kind} column {item:?} for direct SQL: only `*` and plain \
                 column names are allowed"
            )))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.join(", "))
}

/// Build SQL for a single filter condition.
fn build_filter_sql(condition: &FilterCondition) -> Result<String, SupabaseError> {
    match condition {
        FilterCondition::Comparison {
            column,
            operator,
            param_index,
        } => {
            validate_column_name(column)?;
            Ok(format!(
                "\"{}\" {} ${}",
                column,
                operator.as_sql(),
                param_index
            ))
        }
        FilterCondition::Is { column, value } => {
            validate_column_name(column)?;
            Ok(format!("\"{}\" {}", column, value.as_sql()))
        }
        FilterCondition::In {
            column,
            param_indices,
        } => {
            validate_column_name(column)?;
            if param_indices.is_empty() {
                // IN with empty list → always false
                return Ok("FALSE".to_string());
            }
            let placeholders: Vec<String> =
                param_indices.iter().map(|i| format!("${}", i)).collect();
            Ok(format!("\"{}\" IN ({})", column, placeholders.join(", ")))
        }
        FilterCondition::Pattern {
            column,
            operator,
            param_index,
        } => {
            validate_column_name(column)?;
            Ok(format!(
                "\"{}\" {} ${}",
                column,
                operator.as_sql(),
                param_index
            ))
        }
        FilterCondition::TextSearch {
            column,
            query_param_index,
            config,
            search_type,
        } => {
            validate_column_name(column)?;
            let func = search_type.function_name();
            let ts_query = if let Some(cfg) = config {
                // Only plain (optionally schema-qualified) identifiers pass
                // validation, so the literal cannot contain a quote.
                validate_text_search_config(cfg)?;
                format!("{}('{}'::regconfig, ${})", func, cfg, query_param_index)
            } else {
                format!("{}(${})", func, query_param_index)
            };
            Ok(format!("\"{}\" @@ {}", column, ts_query))
        }
        FilterCondition::ArrayRange {
            column,
            operator,
            param_index,
        } => {
            validate_column_name(column)?;
            Ok(format!(
                "\"{}\" {} ${}",
                column,
                operator.as_sql(),
                param_index
            ))
        }
        FilterCondition::Not(inner) => {
            let inner_sql = build_filter_sql(inner)?;
            Ok(format!("NOT ({})", inner_sql))
        }
        FilterCondition::Or(conditions) => {
            if conditions.is_empty() {
                return Ok("TRUE".to_string());
            }
            let parts: Vec<String> = conditions
                .iter()
                .map(build_filter_sql)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("({})", parts.join(" OR ")))
        }
        FilterCondition::And(conditions) => {
            if conditions.is_empty() {
                return Ok("TRUE".to_string());
            }
            let parts: Vec<String> = conditions
                .iter()
                .map(build_filter_sql)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("({})", parts.join(" AND ")))
        }
        FilterCondition::PatternList {
            column,
            operator,
            quantifier,
            param_index,
        } => {
            validate_column_name(column)?;
            Ok(format!(
                "\"{}\" {} {} (${})",
                column,
                operator.as_sql(),
                quantifier.as_sql(),
                param_index
            ))
        }
        FilterCondition::Postgrest { sql, .. } => build_filter_sql(sql),
        FilterCondition::OrRaw { .. } => Err(SupabaseError::query_builder(
            "or_raw()/or_raw_referenced() take PostgREST syntax and are only supported with \
             the REST (PostgREST) backend; use or_filter() instead",
        )),
        // Parenthesised so a raw `a OR b` cannot escape the AND with the
        // other filters.
        FilterCondition::Raw(sql) => Ok(format!("({})", sql)),
        FilterCondition::Invalid(msg) => Err(SupabaseError::query_builder(msg.clone())),
        FilterCondition::Match { conditions } => {
            let parts: Vec<String> = conditions
                .iter()
                .map(|(col, idx)| {
                    validate_column_name(col)?;
                    Ok(format!("\"{}\" = ${}", col, idx))
                })
                .collect::<Result<Vec<_>, SupabaseError>>()?;
            Ok(format!("({})", parts.join(" AND ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::sql::*;

    #[test]
    fn test_build_select_simple() {
        let parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        let sql = parts.build_sql().unwrap();
        assert_eq!(sql, "SELECT * FROM \"public\".\"cities\"");
    }

    #[test]
    fn test_build_select_with_columns() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.select_columns = Some("\"name\", \"country_id\"".to_string());
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT \"name\", \"country_id\" FROM \"public\".\"cities\""
        );
    }

    #[test]
    fn test_build_select_with_filter() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "name".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE \"name\" = $1"
        );
    }

    #[test]
    fn test_build_select_with_order_limit() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.orders.push(OrderClause {
            column: "name".to_string(),
            direction: OrderDirection::Ascending,
            nulls: None,
        });
        parts.limit = Some(10);
        parts.offset = Some(5);
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" ORDER BY \"name\" ASC LIMIT 10 OFFSET 5"
        );
    }

    #[test]
    fn test_build_insert() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1), ("country_id".to_string(), 2)];
        parts.returning = Some("*".to_string());
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"public\".\"cities\" (\"name\", \"country_id\") VALUES ($1, $2) RETURNING *"
        );
    }

    #[test]
    fn test_build_insert_many() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.many_rows = vec![
            vec![("name".to_string(), 1), ("country_id".to_string(), 2)],
            vec![("name".to_string(), 3), ("country_id".to_string(), 4)],
        ];
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"public\".\"cities\" (\"name\", \"country_id\") VALUES ($1, $2), ($3, $4)"
        );
    }

    #[test]
    fn test_build_update() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "cities");
        parts.set_clauses = vec![("name".to_string(), 1)];
        parts.filters.push(FilterCondition::Comparison {
            column: "id".to_string(),
            operator: FilterOperator::Eq,
            param_index: 2,
        });
        parts.returning = Some("*".to_string());
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "UPDATE \"public\".\"cities\" SET \"name\" = $1 WHERE \"id\" = $2 RETURNING *"
        );
    }

    #[test]
    fn test_build_delete() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "id".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(sql, "DELETE FROM \"public\".\"cities\" WHERE \"id\" = $1");
    }

    #[test]
    fn test_build_upsert() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_columns = vec!["id".to_string()];
        parts.returning = Some("*".to_string());
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"public\".\"cities\" (\"id\", \"name\") VALUES ($1, $2) ON CONFLICT (\"id\") DO UPDATE SET \"name\" = EXCLUDED.\"name\" RETURNING *"
        );
    }

    #[test]
    fn test_build_or_filter() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Or(vec![
            FilterCondition::Comparison {
                column: "name".to_string(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
            FilterCondition::Comparison {
                column: "name".to_string(),
                operator: FilterOperator::Eq,
                param_index: 2,
            },
        ]));
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE (\"name\" = $1 OR \"name\" = $2)"
        );
    }

    #[test]
    fn test_build_not_filter() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Not(Box::new(
            FilterCondition::Comparison {
                column: "active".to_string(),
                operator: FilterOperator::Eq,
                param_index: 1,
            },
        )));
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE NOT (\"active\" = $1)"
        );
    }

    #[test]
    fn test_build_in_filter() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::In {
            column: "id".to_string(),
            param_indices: vec![1, 2, 3],
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE \"id\" IN ($1, $2, $3)"
        );
    }

    #[test]
    fn test_build_is_null() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Is {
            column: "deleted_at".to_string(),
            value: crate::sql::IsValue::Null,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE \"deleted_at\" IS NULL"
        );
    }

    #[test]
    fn test_build_text_search() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::TextSearch {
            column: "fts".to_string(),
            query_param_index: 1,
            config: Some("english".to_string()),
            search_type: crate::sql::TextSearchType::Plain,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE \"fts\" @@ plainto_tsquery('english'::regconfig, $1)"
        );
    }

    #[test]
    fn test_build_select_with_count() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.count = CountOption::Exact;
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT *, COUNT(*) OVER() AS \"__count\" FROM \"public\".\"cities\""
        );
    }

    #[test]
    fn test_invalid_column_name_rejected() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.filters.push(FilterCondition::Comparison {
            column: "name\"; DROP TABLE cities; --".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        assert!(parts.build_sql().is_err());
    }

    // ─── Phase 10: New Feature Tests ─────────────────────────

    #[test]
    fn test_upsert_ignore_duplicates() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_columns = vec!["id".to_string()];
        parts.ignore_duplicates = true;
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"public\".\"cities\" (\"id\", \"name\") VALUES ($1, $2) ON CONFLICT (\"id\") DO NOTHING"
        );
    }

    #[test]
    fn test_upsert_ignore_duplicates_no_conflict_cols() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.ignore_duplicates = true;
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"public\".\"cities\" (\"id\", \"name\") VALUES ($1, $2) ON CONFLICT DO NOTHING"
        );
    }

    #[test]
    fn test_upsert_ignore_duplicates_with_constraint() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_constraint = Some("cities_pkey".to_string());
        parts.ignore_duplicates = true;
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"public\".\"cities\" (\"id\", \"name\") VALUES ($1, $2) ON CONFLICT ON CONSTRAINT \"cities_pkey\" DO NOTHING"
        );
    }

    #[test]
    fn test_schema_override_select() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.schema_override = Some("custom_schema".to_string());
        let sql = parts.build_sql().unwrap();
        assert_eq!(sql, "SELECT * FROM \"custom_schema\".\"cities\"");
    }

    #[test]
    fn test_schema_override_insert() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "cities");
        parts.schema_override = Some("myschema".to_string());
        parts.set_clauses = vec![("name".to_string(), 1)];
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "INSERT INTO \"myschema\".\"cities\" (\"name\") VALUES ($1)"
        );
    }

    #[test]
    fn test_schema_override_update() {
        let mut parts = SqlParts::new(SqlOperation::Update, "public", "cities");
        parts.schema_override = Some("myschema".to_string());
        parts.set_clauses = vec![("name".to_string(), 1)];
        let sql = parts.build_sql().unwrap();
        assert_eq!(sql, "UPDATE \"myschema\".\"cities\" SET \"name\" = $1");
    }

    #[test]
    fn test_schema_override_delete() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "cities");
        parts.schema_override = Some("myschema".to_string());
        parts.filters.push(FilterCondition::Comparison {
            column: "id".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(sql, "DELETE FROM \"myschema\".\"cities\" WHERE \"id\" = $1");
    }

    #[test]
    fn test_schema_override_upsert() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "cities");
        parts.schema_override = Some("myschema".to_string());
        parts.set_clauses = vec![("id".to_string(), 1), ("name".to_string(), 2)];
        parts.conflict_columns = vec!["id".to_string()];
        let sql = parts.build_sql().unwrap();
        assert!(sql.starts_with("INSERT INTO \"myschema\".\"cities\""));
    }

    #[test]
    fn test_explain_default() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.explain = Some(ExplainOptions::default());
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "EXPLAIN (FORMAT JSON) SELECT * FROM \"public\".\"cities\""
        );
    }

    #[test]
    fn test_explain_all_options() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.explain = Some(ExplainOptions {
            analyze: true,
            verbose: true,
            settings: true,
            buffers: true,
            wal: true,
            format: ExplainFormat::Yaml,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "EXPLAIN (ANALYZE, VERBOSE, SETTINGS, BUFFERS, WAL, FORMAT YAML) SELECT * FROM \"public\".\"cities\""
        );
    }

    #[test]
    fn test_explain_with_verbose() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.explain = Some(ExplainOptions {
            analyze: true,
            verbose: true,
            format: ExplainFormat::Text,
            ..Default::default()
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "EXPLAIN (ANALYZE, VERBOSE, FORMAT TEXT) SELECT * FROM \"public\".\"cities\""
        );
    }

    #[test]
    fn test_explain_no_analyze() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.explain = Some(ExplainOptions {
            analyze: false,
            verbose: false,
            format: ExplainFormat::Json,
            ..Default::default()
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "EXPLAIN (FORMAT JSON) SELECT * FROM \"public\".\"cities\""
        );
    }

    #[test]
    fn test_head_mode() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.head = true;
        let sql = parts.build_sql().unwrap();
        assert_eq!(sql, "SELECT count(*) FROM \"public\".\"cities\"");
    }

    #[test]
    fn test_head_mode_with_filters() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.head = true;
        parts.filters.push(FilterCondition::Comparison {
            column: "country".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT count(*) FROM \"public\".\"cities\" WHERE \"country\" = $1"
        );
    }

    #[test]
    fn test_head_mode_ignores_columns_and_order() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.head = true;
        parts.select_columns = Some("\"name\"".to_string());
        parts.orders.push(OrderClause {
            column: "name".to_string(),
            direction: OrderDirection::Ascending,
            nulls: None,
        });
        parts.limit = Some(10);
        let sql = parts.build_sql().unwrap();
        // head mode should not include columns, order, or limit
        assert_eq!(sql, "SELECT count(*) FROM \"public\".\"cities\"");
    }

    #[test]
    fn test_schema_override_validation() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        parts.schema_override = Some("bad;schema".to_string());
        assert!(parts.build_sql().is_err());
    }

    #[test]
    fn test_mutations_reject_order_limit_offset() {
        for op in [
            SqlOperation::Insert,
            SqlOperation::Update,
            SqlOperation::Delete,
            SqlOperation::Upsert,
        ] {
            let base = {
                let mut p = SqlParts::new(op, "public", "cities");
                p.set_clauses = vec![("id".to_string(), 1)];
                p.conflict_columns = vec!["id".to_string()];
                p
            };
            assert!(base.build_sql().is_ok(), "{op:?}");

            let mut p = base.clone();
            p.limit = Some(1);
            assert!(p.build_sql().is_err(), "{op:?} + limit");

            let mut p = base.clone();
            p.offset = Some(1);
            assert!(p.build_sql().is_err(), "{op:?} + offset");

            let mut p = base.clone();
            p.orders.push(OrderClause {
                column: "id".to_string(),
                direction: OrderDirection::Ascending,
                nulls: None,
            });
            assert!(p.build_sql().is_err(), "{op:?} + order");
        }
    }

    #[test]
    fn test_raw_sql_filter_is_parenthesised() {
        let mut parts = SqlParts::new(SqlOperation::Delete, "public", "t");
        parts.filters.push(FilterCondition::Comparison {
            column: "owner".into(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        parts
            .filters
            .push(FilterCondition::Raw("a = 1 OR b = 2".into()));
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "DELETE FROM \"public\".\"t\" WHERE \"owner\" = $1 AND (a = 1 OR b = 2)"
        );
    }

    #[test]
    fn test_insert_many_union_columns_null_or_default() {
        let mut parts = SqlParts::new(SqlOperation::Insert, "public", "t");
        parts.many_rows = vec![
            vec![("a".into(), 1), ("b".into(), 2)],
            vec![("a".into(), 3), ("c".into(), 4)],
        ];
        assert_eq!(
            parts.build_sql().unwrap(),
            "INSERT INTO \"public\".\"t\" (\"a\", \"b\", \"c\") VALUES ($1, $2, NULL), ($3, NULL, $4)"
        );
        parts.default_to_null = false;
        assert_eq!(
            parts.build_sql().unwrap(),
            "INSERT INTO \"public\".\"t\" (\"a\", \"b\", \"c\") VALUES ($1, $2, DEFAULT), ($3, DEFAULT, $4)"
        );
    }

    #[test]
    fn test_upsert_without_conflict_target_is_an_error() {
        let mut parts = SqlParts::new(SqlOperation::Upsert, "public", "t");
        parts.set_clauses = vec![("a".into(), 1)];
        let err = parts.build_sql().unwrap_err().to_string();
        assert!(err.contains("conflict target"), "{err}");
        parts.ignore_duplicates = true;
        assert!(parts
            .build_sql()
            .unwrap()
            .ends_with("ON CONFLICT DO NOTHING"));
    }

    #[test]
    fn test_new_filter_variants_sql() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.filters.push(FilterCondition::PatternList {
            column: "name".into(),
            operator: PatternOperator::ILike,
            quantifier: PatternQuantifier::Any,
            param_index: 1,
        });
        parts.filters.push(FilterCondition::Comparison {
            column: "x".into(),
            operator: FilterOperator::IsDistinct,
            param_index: 2,
        });
        parts.filters.push(FilterCondition::Postgrest {
            column: "y".into(),
            operator: "eq".into(),
            value: "1".into(),
            sql: Box::new(FilterCondition::Comparison {
                column: "y".into(),
                operator: FilterOperator::Eq,
                param_index: 3,
            }),
        });
        assert_eq!(
            parts.build_sql().unwrap(),
            "SELECT * FROM \"public\".\"t\" WHERE \"name\" ILIKE ANY ($1) AND \"x\" IS DISTINCT FROM $2 AND \"y\" = $3"
        );
    }

    #[test]
    fn test_rest_only_constructs_are_errors() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.filters.push(FilterCondition::OrRaw {
            filters: "a.eq.1".into(),
            referenced_table: None,
        });
        assert!(parts.build_sql().is_err());

        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.referenced_limits.push(("c".into(), 1));
        assert!(parts.build_sql().is_err());

        let mut parts = SqlParts::new(SqlOperation::Select, "public", "t");
        parts.filters.push(FilterCondition::Postgrest {
            column: "y".into(),
            operator: "match".into(),
            value: "^a".into(),
            sql: Box::new(FilterCondition::Invalid("no".into())),
        });
        assert!(parts.build_sql().is_err());
    }
}

/// Property tests: user-supplied values only ever reach the SQL as `$n`
/// placeholders bound through the parameter list, never as SQL text.
#[cfg(test)]
mod value_binding_proptests {
    use crate::filter::Filterable;
    use crate::sql::{ParamStore, SqlParam, SqlParts, TextSearchType};
    use crate::{QueryBackend, QueryBuilder};
    use proptest::prelude::*;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use supabase_client_core::Row;

    fn qb() -> QueryBuilder {
        QueryBuilder::new(
            QueryBackend::Rest {
                http: supabase_client_core::HttpClient::new(reqwest::Client::new()),
                base_url: Arc::from("http://localhost"),
                api_key: Arc::from("key"),
                access_token: None,
                schema: "public".to_string(),
            },
            "public".into(),
            "t".into(),
        )
    }

    /// Every `$n` in `sql` (`n` = the digits after `$`).
    fn placeholders(sql: &str) -> Vec<usize> {
        let bytes = sql.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end > start {
                    out.push(sql[start..end].parse().unwrap());
                }
                i = end.max(start);
            } else {
                i += 1;
            }
        }
        out
    }

    /// Placeholders are exactly `$1..=$n` for the `n` bound params, and the
    /// bound text params are exactly `values` (in order).
    fn assert_bound(
        sql: &str,
        params: &ParamStore,
        values: &[String],
    ) -> Result<(), TestCaseError> {
        let used: BTreeSet<usize> = placeholders(sql).into_iter().collect();
        let expected: BTreeSet<usize> = (1..=params.params().len()).collect();
        prop_assert_eq!(&used, &expected, "placeholders in {}", sql);
        prop_assert_eq!(params.params().len(), values.len());
        for (p, v) in params.params().iter().zip(values) {
            match p {
                SqlParam::Text(t) => prop_assert_eq!(t, v),
                SqlParam::Json(serde_json::Value::String(t)) => prop_assert_eq!(t, v),
                other => prop_assert!(false, "unexpected param {:?}", other),
            }
        }
        Ok(())
    }

    /// Build the SQL for the same query shape twice, once with the user
    /// values and once with inert ones: the SQL text must be identical.
    fn sql_of(parts: &SqlParts) -> String {
        parts.build_sql().expect("valid query")
    }

    fn select_sql(a: &str, b: &str, c: &str, d: &str, e: &str) -> (String, ParamStore) {
        let s = qb()
            .select("*")
            .eq("name", a)
            .like("title", b)
            .in_("tag", vec![c, d])
            .contains("tags", vec![e.to_string()])
            .text_search("body", e, TextSearchType::Websearch, Some("english"))
            .or_filter(|f| f.eq("x", a).ilike("y", b));
        (sql_of(&s.parts), s.params)
    }

    fn row(name: &str, note: &str) -> Row {
        let mut r = Row::new();
        r.set("name", serde_json::json!(name));
        r.set("note", serde_json::json!(note));
        r
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn filter_values_are_only_placeholders(
            a in any::<String>(),
            b in any::<String>(),
            c in any::<String>(),
            d in any::<String>(),
            e in any::<String>(),
        ) {
            let (sql, params) = select_sql(&a, &b, &c, &d, &e);
            let (baseline, _) = select_sql("v", "v", "v", "v", "v");
            prop_assert_eq!(&sql, &baseline);
            let tagged = format!("USERVAL{a}");
            prop_assert!(!sql.contains(&tagged));

            let used: BTreeSet<usize> = placeholders(&sql).into_iter().collect();
            // eq, like, in(2), contains, text_search, or(eq, ilike) = 8
            prop_assert_eq!(params.params().len(), 8);
            prop_assert_eq!(used, (1..=8).collect::<BTreeSet<_>>());
            prop_assert!(matches!(params.get(0), Some(SqlParam::Text(t)) if *t == a));
            prop_assert!(matches!(params.get(2), Some(SqlParam::Text(t)) if *t == c));
            prop_assert!(matches!(params.get(4), Some(SqlParam::TextArray(v)) if v == &vec![e.clone()]));
        }

        #[test]
        fn insert_and_update_values_are_only_placeholders(
            name in any::<String>(),
            note in any::<String>(),
            id in any::<String>(),
        ) {
            let ins = qb().insert(row(&name, &note));
            let ins_sql = sql_of(&ins.parts);
            prop_assert_eq!(&ins_sql, &sql_of(&qb().insert(row("v", "v")).parts));
            assert_bound(&ins_sql, &ins.params, &[name.clone(), note.clone()])?;

            let many = qb().insert_many(vec![row(&name, &note), row(&note, &id)]);
            let many_sql = sql_of(&many.parts);
            prop_assert_eq!(
                &many_sql,
                &sql_of(&qb().insert_many(vec![row("v", "v"), row("v", "v")]).parts)
            );
            assert_bound(
                &many_sql,
                &many.params,
                &[name.clone(), note.clone(), note.clone(), id.clone()],
            )?;

            let upd = qb().update(row(&name, &note)).eq("id", id.as_str());
            let upd_sql = sql_of(&upd.parts);
            prop_assert_eq!(
                &upd_sql,
                &sql_of(&qb().update(row("v", "v")).eq("id", "v").parts)
            );
            assert_bound(&upd_sql, &upd.params, &[name, note, id])?;
        }
    }

    #[test]
    fn direct_sql_not_in_regex_and_regex_icase() {
        let s = qb()
            .select("id")
            .not_in("status", vec!["deleted", "archived"])
            .regex("code", "^[A-Z]+$")
            .regex_icase("email", "@example\\.com$");
        let sql = s.parts.build_sql().unwrap();
        assert_eq!(
            sql,
            r#"SELECT "id" FROM "public"."t" WHERE NOT ("status" IN ($1, $2)) AND "code" ~ $3 AND "email" ~* $4"#
        );
    }
}
