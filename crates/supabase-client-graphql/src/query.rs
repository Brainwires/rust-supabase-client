use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::client::GraphqlClient;
use crate::error::GraphqlError;
use crate::filter::GqlFilter;
use crate::order::{OrderByDirection, OrderByEntry};
use crate::render;
use crate::selection::Field;
use crate::types::Connection;

/// Builder for GraphQL collection queries.
///
/// Produces Relay-style connection queries against pg_graphql.
///
/// # Example
/// ```ignore
/// let connection = client.collection("blogCollection")
///     .select(&["id", "title", "createdAt"])
///     .filter(GqlFilter::eq("status", "published"))
///     .order_by("createdAt", OrderByDirection::DescNullsLast)
///     .first(10)
///     .total_count()
///     .execute::<BlogRow>().await?;
/// ```
#[derive(Debug)]
pub struct QueryBuilder {
    client: GraphqlClient,
    collection: String,
    type_name: Option<String>,
    select_fields: Vec<Field>,
    filter: Option<GqlFilter>,
    order_by: Vec<OrderByEntry>,
    first: Option<i64>,
    last: Option<i64>,
    after: Option<String>,
    before: Option<String>,
    offset: Option<i64>,
    include_total_count: bool,
}

impl QueryBuilder {
    pub(crate) fn new(client: GraphqlClient, collection: String) -> Self {
        Self {
            client,
            collection,
            type_name: None,
            select_fields: Vec::new(),
            filter: None,
            order_by: Vec::new(),
            first: None,
            last: None,
            after: None,
            before: None,
            offset: None,
            include_total_count: false,
        }
    }

    /// Set the fields to select in each node.
    pub fn select(mut self, fields: &[&str]) -> Self {
        self.select_fields = fields.iter().map(|s| Field::new(*s)).collect();
        self
    }

    /// Set the fields to select in each node as a [`Field`] tree, which can
    /// include nested objects and relationship collections.
    ///
    /// ```
    /// # use supabase_client_graphql::{Field, GraphqlClient};
    /// # let client = GraphqlClient::new("https://example.supabase.co", "key").unwrap();
    /// let (query, _) = client.collection("blogCollection")
    ///     .select_fields(vec![
    ///         Field::new("id"),
    ///         Field::object("author", vec![Field::new("name")]),
    ///     ])
    ///     .build()
    ///     .unwrap();
    /// assert!(query.contains("node { id author { name } }"));
    /// ```
    pub fn select_fields(mut self, fields: impl IntoIterator<Item = Field>) -> Self {
        self.select_fields = fields.into_iter().collect();
        self
    }

    /// Set the table's GraphQL type name, used for the `<Type>Filter`
    /// variable type.
    ///
    /// By default it is the collection name without its `Collection` suffix
    /// (`blogCollection` -> `blog`), which is pg_graphql's naming for a
    /// lower-case table without inflection. Set it when the type name differs,
    /// e.g. `type_name("Blog")` for a table created as `"Blog"`, or for
    /// `inflect_names` and `@graphql({"name": ...})` overrides.
    pub fn type_name(mut self, type_name: &str) -> Self {
        self.type_name = Some(type_name.to_string());
        self
    }

    /// Set a filter condition.
    pub fn filter(mut self, filter: GqlFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Add an order-by clause.
    pub fn order_by(mut self, column: &str, direction: OrderByDirection) -> Self {
        self.order_by.push(OrderByEntry {
            column: column.to_string(),
            direction,
        });
        self
    }

    /// Limit results to the first N items (forward pagination).
    pub fn first(mut self, n: i64) -> Self {
        self.first = Some(n);
        self
    }

    /// Limit results to the last N items (backward pagination).
    pub fn last(mut self, n: i64) -> Self {
        self.last = Some(n);
        self
    }

    /// Set the cursor for forward pagination.
    pub fn after(mut self, cursor: &str) -> Self {
        self.after = Some(cursor.to_string());
        self
    }

    /// Set the cursor for backward pagination.
    pub fn before(mut self, cursor: &str) -> Self {
        self.before = Some(cursor.to_string());
        self
    }

    /// Set the offset for pagination.
    pub fn offset(mut self, n: i64) -> Self {
        self.offset = Some(n);
        self
    }

    /// Include the `totalCount` field in the response.
    pub fn total_count(mut self) -> Self {
        self.include_total_count = true;
        self
    }

    /// Build the query string and variables without executing.
    ///
    /// Returns `(query_string, variables)` for inspection or debugging, or
    /// [`GraphqlError::InvalidInput`] when the collection name, type name, a
    /// selected field, a filter column or an orderBy column is not a valid
    /// GraphQL name. Filter values are sent in `variables` (as `$filter`),
    /// not inlined into the query string.
    pub fn build(&self) -> Result<(String, Value), GraphqlError> {
        render::render_collection_query(
            &self.collection,
            self.type_name.as_deref(),
            &self.select_fields,
            self.filter.as_ref(),
            &self.order_by,
            self.first,
            self.last,
            self.after.as_deref(),
            self.before.as_deref(),
            self.offset,
            self.include_total_count,
        )
    }

    /// Execute the query and return a typed `Connection<T>`.
    ///
    /// The response `data` field is expected to have the shape:
    /// `{ "collectionName": { "edges": [...], "pageInfo": {...}, "totalCount": ... } }`
    pub async fn execute<T: DeserializeOwned>(self) -> Result<Connection<T>, GraphqlError> {
        let (query, variables) = self.build()?;
        let collection_name = self.collection.clone();

        let response = self
            .client
            .execute::<Value>(&query, Some(variables), None)
            .await?;

        // Partial errors alongside data still mean the request failed.
        if !response.errors.is_empty() {
            return Err(GraphqlError::GraphqlErrors(response.errors));
        }

        let data = response.data.ok_or_else(|| {
            GraphqlError::InvalidConfig("No data in GraphQL response".to_string())
        })?;

        let collection_data = data.get(&collection_name).ok_or_else(|| {
            GraphqlError::InvalidConfig(format!(
                "Collection '{}' not found in response data",
                collection_name
            ))
        })?;

        let connection: Connection<T> = serde_json::from_value(collection_data.clone())?;
        Ok(connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_client() -> GraphqlClient {
        GraphqlClient::new("https://example.supabase.co", "test-key").unwrap()
    }

    #[test]
    fn build_simple_query() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id", "title"])
            .first(10);

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("blogCollection"));
        assert!(query.contains("node { id title }"));
        assert!(query.contains("$first: Int"));
        assert_eq!(vars["first"], 10);
    }

    #[test]
    fn build_query_with_filter() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id"])
            .filter(GqlFilter::eq("status", json!("published")));

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("query($filter: blogFilter)"), "{query}");
        assert_eq!(vars["filter"], json!({"status": {"eq": "published"}}));
    }

    #[test]
    fn build_query_with_order() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id"])
            .order_by("createdAt", OrderByDirection::DescNullsLast);

        let (query, _) = builder.build().unwrap();
        assert!(query.contains("orderBy: [{createdAt: DescNullsLast}]"));
    }

    #[test]
    fn build_query_with_total_count() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id"])
            .total_count();

        let (query, _) = builder.build().unwrap();
        assert!(query.contains("totalCount"));
    }

    #[test]
    fn build_query_with_cursors() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id"])
            .first(5)
            .after("abc123");

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("$after: Cursor"));
        assert!(query.contains("after: $after"));
        assert_eq!(vars["after"], "abc123");
    }

    #[test]
    fn build_query_backward_pagination() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id"])
            .last(5)
            .before("xyz789");

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("$last: Int"));
        assert!(query.contains("$before: Cursor"));
        assert_eq!(vars["last"], 5);
        assert_eq!(vars["before"], "xyz789");
    }

    #[test]
    fn build_full_query() {
        let builder = QueryBuilder::new(test_client(), "blogCollection".into())
            .select(&["id", "title", "createdAt"])
            .filter(GqlFilter::and(vec![
                GqlFilter::eq("status", json!("published")),
                GqlFilter::gte("views", json!(100)),
            ]))
            .order_by("createdAt", OrderByDirection::DescNullsLast)
            .first(10)
            .after("cursor123")
            .total_count();

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("blogCollection"));
        assert!(query.contains("node { id title createdAt }"));
        assert!(query.contains("filter:"));
        assert!(query.contains("orderBy:"));
        assert!(query.contains("totalCount"));
        assert_eq!(vars["first"], 10);
        assert_eq!(vars["after"], "cursor123");
    }
}
