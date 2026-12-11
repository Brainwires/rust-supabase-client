//! Offline tests for supabase-client-sdk: the derive macro, response helpers
//! and SQL generation. No Supabase stack or database is needed (moved out of
//! `integration.rs`, which only runs against a live database).
//!
//! Run with: cargo test -p supabase-client-sdk --all-features --test offline

#[cfg(all(feature = "query", feature = "derive"))]
use serde::{Deserialize, Serialize};
use supabase_client_sdk::prelude::*;

#[cfg(all(feature = "query", feature = "derive"))]
use supabase_client_sdk::query::SqlParam;

/// Typed struct for the cities table, using the derive macro.
#[cfg(all(feature = "query", feature = "derive"))]
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, Table)]
#[table(name = "cities")]
struct City {
    #[primary_key(auto_generate)]
    pub id: i32,
    pub name: String,
    pub country_id: i32,
    #[column(name = "population")]
    pub population: Option<i64>,
    pub is_capital: Option<bool>,
    #[column(skip)]
    pub metadata: Option<serde_json::Value>,
    #[column(skip)]
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub created_at: Option<time::OffsetDateTime>,
}

/// Typed struct for countries.
#[cfg(all(feature = "query", feature = "derive"))]
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, Table)]
#[table(name = "countries")]
struct Country {
    #[primary_key(auto_generate)]
    pub id: i32,
    pub name: String,
    pub code: String,
}

// ============================================================
// DERIVE MACRO TESTS
// ============================================================

#[cfg(all(feature = "query", feature = "derive"))]
mod derive_tests {
    use super::*;

    #[test]
    fn table_name() {
        assert_eq!(City::table_name(), "cities");
        assert_eq!(Country::table_name(), "countries");
    }

    #[test]
    fn schema_name() {
        assert_eq!(City::schema_name(), "public");
        assert_eq!(Country::schema_name(), "public");
    }

    #[test]
    fn primary_key_columns() {
        assert_eq!(City::primary_key_columns(), &["id"]);
        assert_eq!(Country::primary_key_columns(), &["id"]);
    }

    #[test]
    fn column_names() {
        let cols = City::column_names();
        assert!(cols.contains(&"id"));
        assert!(cols.contains(&"name"));
        assert!(cols.contains(&"country_id"));
        assert!(cols.contains(&"population"));
        assert!(cols.contains(&"is_capital"));
        // metadata and created_at are skipped
        assert!(!cols.contains(&"metadata"));
        assert!(!cols.contains(&"created_at"));
    }

    #[test]
    fn insertable_columns() {
        let cols = City::insertable_columns();
        // id is auto_generate, so not insertable
        assert!(!cols.contains(&"id"));
        assert!(cols.contains(&"name"));
        assert!(cols.contains(&"country_id"));
    }

    #[test]
    fn field_to_column() {
        assert_eq!(City::field_to_column("name"), Some("name"));
        assert_eq!(City::field_to_column("population"), Some("population"));
        assert_eq!(City::field_to_column("nonexistent"), None);
    }

    #[test]
    fn column_to_field() {
        assert_eq!(City::column_to_field("name"), Some("name"));
        assert_eq!(City::column_to_field("population"), Some("population"));
        assert_eq!(City::column_to_field("nonexistent"), None);
    }

    #[test]
    fn bind_insert() {
        let city = City {
            id: 0,
            name: "Test".to_string(),
            country_id: 1,
            population: Some(100),
            is_capital: Some(true),
            metadata: None,
            created_at: None,
        };
        let params = city.bind_insert();
        assert_eq!(params.len(), City::insertable_columns().len());
    }

    #[test]
    fn bind_primary_key() {
        let city = City {
            id: 42,
            name: "Test".to_string(),
            country_id: 1,
            population: None,
            is_capital: None,
            metadata: None,
            created_at: None,
        };
        let params = city.bind_primary_key();
        assert_eq!(params.len(), 1);
        match &params[0] {
            SqlParam::I32(v) => assert_eq!(*v, 42),
            _ => panic!("Expected I32 for primary key"),
        }
    }
}

// ============================================================
// RESPONSE TESTS
// ============================================================

mod response_tests {
    use super::*;

    #[test]
    fn response_ok() {
        let resp = SupabaseResponse::ok(vec![1, 2, 3]);
        assert!(resp.is_ok());
        assert!(!resp.is_err());
        assert_eq!(resp.first(), Some(&1));
        assert_eq!(resp.into_result().unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn response_error() {
        let resp = SupabaseResponse::<i32>::error(SupabaseError::NoRows);
        assert!(resp.is_err());
        assert!(resp.into_result().is_err());
    }

    #[test]
    fn response_into_single() {
        let resp = SupabaseResponse::ok(vec![42]);
        assert_eq!(resp.into_single().unwrap(), 42);
    }

    #[test]
    fn response_into_single_empty() {
        let resp = SupabaseResponse::<i32>::ok(vec![]);
        assert!(matches!(resp.into_single(), Err(SupabaseError::NoRows)));
    }

    #[test]
    fn response_into_single_multiple() {
        let resp = SupabaseResponse::ok(vec![1, 2]);
        assert!(matches!(
            resp.into_single(),
            Err(SupabaseError::MultipleRows(2))
        ));
    }

    #[test]
    fn response_into_maybe_single() {
        let resp = SupabaseResponse::ok(vec![42]);
        assert_eq!(resp.into_maybe_single().unwrap(), Some(42));

        let resp = SupabaseResponse::<i32>::ok(vec![]);
        assert_eq!(resp.into_maybe_single().unwrap(), None);
    }
}

// ============================================================
// SQL GENERATION TESTS (additional edge cases)
// ============================================================

#[cfg(all(feature = "query", feature = "direct-sql"))]
mod sql_gen {
    use supabase_client_sdk::query::sql::{
        validate_column_name, FilterCondition, FilterOperator, SqlOperation, SqlParts,
    };

    #[test]
    fn reject_sql_injection_in_column() {
        assert!(validate_column_name("name").is_ok());
        assert!(validate_column_name("my_column").is_ok());
        assert!(validate_column_name("col123").is_ok());

        // Injection attempts
        assert!(validate_column_name("name\"").is_err());
        assert!(validate_column_name("name; DROP TABLE").is_err());
        assert!(validate_column_name("name--comment").is_err());
        assert!(validate_column_name("").is_err());
    }

    #[test]
    fn build_complex_where() {
        let mut parts = SqlParts::new(SqlOperation::Select, "public", "cities");
        // name = $1 AND population > $2
        parts.filters.push(FilterCondition::Comparison {
            column: "name".to_string(),
            operator: FilterOperator::Eq,
            param_index: 1,
        });
        parts.filters.push(FilterCondition::Comparison {
            column: "population".to_string(),
            operator: FilterOperator::Gt,
            param_index: 2,
        });
        let sql = parts.build_sql().unwrap();
        assert_eq!(
            sql,
            "SELECT * FROM \"public\".\"cities\" WHERE \"name\" = $1 AND \"population\" > $2"
        );
    }
}
