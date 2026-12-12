use serde::{Deserialize, Serialize};

use crate::error::{GraphqlApiError, GraphqlError};

/// Encode a value for a pg_graphql `JSON` scalar (a `json` or `jsonb` column).
///
/// pg_graphql's `JSON` scalar is a *string* holding serialized JSON, both in
/// responses and in inputs. Use this for `json`/`jsonb` columns in
/// [`MutationBuilder::objects`](crate::MutationBuilder::objects) and
/// [`MutationBuilder::set`](crate::MutationBuilder::set):
///
/// ```
/// use serde_json::json;
/// use supabase_client_graphql::json_scalar;
///
/// let row = json!({
///     "title": "Hello",
///     "config": json_scalar(&json!({"palette": "dark-mode"})).unwrap(),
/// });
/// assert_eq!(row["config"], "{\"palette\":\"dark-mode\"}");
/// ```
///
/// Enum columns need no helper: values are sent as GraphQL variables, where
/// enum values are plain JSON strings.
pub fn json_scalar<T: Serialize + ?Sized>(value: &T) -> Result<serde_json::Value, GraphqlError> {
    Ok(serde_json::Value::String(serde_json::to_string(value)?))
}

/// Raw GraphQL response envelope.
///
/// Every response from the `/graphql/v1` endpoint has this shape.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct GraphqlResponse<T> {
    /// The `data` payload, if any.
    pub data: Option<T>,
    /// Empty when the response has no `errors`, or `"errors": null`.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub errors: Vec<GraphqlApiError>,
}

/// Some servers send `"errors": null` on success; treat it like an absent
/// (or empty) list instead of failing to decode the whole response.
fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Relay-style connection returned by pg_graphql collection queries.
///
/// `T` is the row type (e.g., `BlogRow`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Connection<T> {
    /// The edges (rows with their cursors) in this page.
    pub edges: Vec<Edge<T>>,
    /// Pagination metadata.
    pub page_info: PageInfo,
    /// Total number of matching rows, when requested.
    #[serde(default)]
    pub total_count: Option<i64>,
}

/// A single edge in a Relay connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Edge<T> {
    /// Opaque cursor identifying this edge.
    pub cursor: String,
    /// The row.
    pub node: T,
}

/// Pagination metadata for a Relay connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PageInfo {
    /// Whether more rows exist after this page.
    pub has_next_page: bool,
    /// Whether more rows exist before this page.
    pub has_previous_page: bool,
    /// Cursor of the first edge in the page.
    #[serde(default)]
    pub start_cursor: Option<String>,
    /// Cursor of the last edge in the page.
    #[serde(default)]
    pub end_cursor: Option<String>,
}

/// Result of a mutation (insert, update, delete).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct MutationResult<T> {
    /// Number of rows affected by the mutation.
    pub affected_count: i64,
    /// The affected rows.
    pub records: Vec<T>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_scalar_serializes_to_string() {
        assert_eq!(
            json_scalar(&json!({"a": [1, 2]})).unwrap(),
            json!("{\"a\":[1,2]}")
        );
        assert_eq!(json_scalar(&json!("x")).unwrap(), json!("\"x\""));
        assert_eq!(json_scalar(&json!(null)).unwrap(), json!("null"));
    }

    #[test]
    fn deserialize_connection() {
        let json = json!({
            "edges": [
                {
                    "cursor": "abc123",
                    "node": { "id": 1, "title": "Hello" }
                }
            ],
            "pageInfo": {
                "hasNextPage": true,
                "hasPreviousPage": false,
                "startCursor": "abc123",
                "endCursor": "abc123"
            },
            "totalCount": 42
        });

        let conn: Connection<serde_json::Value> = serde_json::from_value(json).unwrap();
        assert_eq!(conn.edges.len(), 1);
        assert_eq!(conn.edges[0].cursor, "abc123");
        assert!(conn.page_info.has_next_page);
        assert!(!conn.page_info.has_previous_page);
        assert_eq!(conn.total_count, Some(42));
    }

    #[test]
    fn deserialize_connection_no_total_count() {
        let json = json!({
            "edges": [],
            "pageInfo": {
                "hasNextPage": false,
                "hasPreviousPage": false
            }
        });

        let conn: Connection<serde_json::Value> = serde_json::from_value(json).unwrap();
        assert!(conn.edges.is_empty());
        assert_eq!(conn.total_count, None);
    }

    #[test]
    fn deserialize_mutation_result() {
        let json = json!({
            "affectedCount": 2,
            "records": [
                { "id": 1, "title": "A" },
                { "id": 2, "title": "B" }
            ]
        });

        let result: MutationResult<serde_json::Value> = serde_json::from_value(json).unwrap();
        assert_eq!(result.affected_count, 2);
        assert_eq!(result.records.len(), 2);
    }

    #[test]
    fn deserialize_graphql_response_with_data() {
        let json = json!({
            "data": { "blogCollection": { "edges": [] } }
        });

        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_value(json).unwrap();
        assert!(resp.data.is_some());
        assert!(resp.errors.is_empty());
    }

    #[test]
    fn null_or_empty_errors_mean_no_errors() {
        for errors in [json!(null), json!([])] {
            let resp: GraphqlResponse<serde_json::Value> =
                serde_json::from_value(json!({"data": {"x": 1}, "errors": errors})).unwrap();
            assert!(resp.errors.is_empty());
            assert_eq!(resp.data.unwrap()["x"], 1);
        }
    }

    #[test]
    fn deserialize_graphql_response_with_errors() {
        let json = json!({
            "data": null,
            "errors": [
                { "message": "Column not found" }
            ]
        });

        let resp: GraphqlResponse<serde_json::Value> = serde_json::from_value(json).unwrap();
        assert!(resp.data.is_none());
        assert_eq!(resp.errors.len(), 1);
        assert_eq!(resp.errors[0].message, "Column not found");
    }
}
