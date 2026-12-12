use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::client::GraphqlClient;
use crate::error::GraphqlError;
use crate::filter::GqlFilter;
use crate::render;
use crate::selection::Field;
use crate::types::MutationResult;

/// The kind of mutation operation.
#[derive(Debug, Clone, Copy)]
pub enum MutationKind {
    /// An `insertInto` mutation.
    Insert,
    /// An `update` mutation.
    Update,
    /// A `deleteFrom` mutation.
    Delete,
}

impl From<MutationKind> for render::MutationKind {
    fn from(kind: MutationKind) -> Self {
        match kind {
            MutationKind::Insert => render::MutationKind::Insert,
            MutationKind::Update => render::MutationKind::Update,
            MutationKind::Delete => render::MutationKind::Delete,
        }
    }
}

/// Builder for GraphQL mutations (insert, update, delete).
///
/// # Examples
///
/// ```ignore
/// // Insert
/// let result = client.insert_into("blogCollection")
///     .objects(vec![json!({"title": "New", "body": "Content"})])
///     .returning(&["id", "title"])
///     .execute::<BlogRow>().await?;
///
/// // Update
/// let result = client.update("blogCollection")
///     .set(json!({"title": "Updated"}))
///     .filter(GqlFilter::eq("id", 1))
///     .at_most(1)
///     .returning(&["id", "title"])
///     .execute::<BlogRow>().await?;
///
/// // Delete
/// let result = client.delete_from("blogCollection")
///     .filter(GqlFilter::eq("id", 1))
///     .at_most(1)
///     .returning(&["id"])
///     .execute::<BlogRow>().await?;
/// ```
#[derive(Debug)]
pub struct MutationBuilder {
    client: GraphqlClient,
    collection: String,
    kind: MutationKind,
    type_name: Option<String>,
    returning_fields: Vec<Field>,
    filter: Option<GqlFilter>,
    set: Option<Value>,
    objects: Option<Value>,
    at_most: Option<i64>,
}

impl MutationBuilder {
    pub(crate) fn new(client: GraphqlClient, collection: String, kind: MutationKind) -> Self {
        Self {
            client,
            collection,
            kind,
            type_name: None,
            returning_fields: Vec::new(),
            filter: None,
            set: None,
            objects: None,
            at_most: None,
        }
    }

    /// Set the fields to return in the mutation result.
    pub fn returning(mut self, fields: &[&str]) -> Self {
        self.returning_fields = fields.iter().map(|s| Field::new(*s)).collect();
        self
    }

    /// Set the fields to return as a [`Field`] tree, which can include nested
    /// objects and relationship collections.
    pub fn returning_fields(mut self, fields: impl IntoIterator<Item = Field>) -> Self {
        self.returning_fields = fields.into_iter().collect();
        self
    }

    /// Set the table's GraphQL type name, used for the `<Type>InsertInput`,
    /// `<Type>UpdateInput` and `<Type>Filter` variable types.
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

    /// Set a filter condition (for update/delete).
    pub fn filter(mut self, filter: GqlFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Set the values to update (for update mutations).
    ///
    /// The value must be a JSON object with field names and new values. It
    /// is sent as a `<Type>UpdateInput` variable, so enum columns take plain
    /// strings; `json`/`jsonb` columns take a JSON *string* (see
    /// [`json_scalar`](crate::json_scalar)).
    pub fn set(mut self, values: Value) -> Self {
        self.set = Some(values);
        self
    }

    /// Set the objects to insert (for insert mutations).
    ///
    /// Each value must be a JSON object. They are sent as a
    /// `[<Type>InsertInput!]!` variable, so enum columns take plain strings;
    /// `json`/`jsonb` columns take a JSON *string* (see
    /// [`json_scalar`](crate::json_scalar)).
    pub fn objects(mut self, objects: Vec<Value>) -> Self {
        self.objects = Some(Value::Array(objects));
        self
    }

    /// Limit the number of affected rows (for update/delete).
    pub fn at_most(mut self, n: i64) -> Self {
        self.at_most = Some(n);
        self
    }

    /// Build the mutation string and variables without executing.
    ///
    /// Returns `(query_string, variables)` for inspection or debugging, or
    /// [`GraphqlError::InvalidInput`] when the collection name, type name, a
    /// returning field, a filter column or an object key is not a valid
    /// GraphQL name, or when `set`/`objects` are not JSON objects. Values are
    /// sent in `variables` (`$objects`, `$set`, `$filter`, `$atMost`), not
    /// inlined into the query string.
    pub fn build(&self) -> Result<(String, Value), GraphqlError> {
        render::render_mutation(
            &self.collection,
            self.type_name.as_deref(),
            self.kind.into(),
            &self.returning_fields,
            self.filter.as_ref(),
            self.set.as_ref(),
            self.objects.as_ref(),
            self.at_most,
        )
    }

    /// Execute the mutation and return a typed `MutationResult<T>`.
    ///
    /// The response is expected to have the shape:
    /// `{ "mutationField": { "affectedCount": N, "records": [...] } }`
    pub async fn execute<T: DeserializeOwned>(self) -> Result<MutationResult<T>, GraphqlError> {
        let (query, variables) = self.build()?;

        // The mutation field name to extract from the response
        let mutation_field = render::mutation_field_name(&self.collection, self.kind.into())?;

        let response = self
            .client
            .execute::<Value>(&query, Some(variables), None)
            .await?;

        // Partial errors alongside data still mean the mutation failed.
        if !response.errors.is_empty() {
            return Err(GraphqlError::GraphqlErrors(response.errors));
        }

        let data = response.data.ok_or_else(|| {
            GraphqlError::InvalidConfig("No data in GraphQL response".to_string())
        })?;

        let mutation_data = data.get(&mutation_field).ok_or_else(|| {
            GraphqlError::InvalidConfig(format!(
                "Mutation field '{}' not found in response data",
                mutation_field
            ))
        })?;

        let result: MutationResult<T> = serde_json::from_value(mutation_data.clone())?;
        Ok(result)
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
    fn build_insert_mutation() {
        let builder =
            MutationBuilder::new(test_client(), "blogCollection".into(), MutationKind::Insert)
                .objects(vec![json!({"title": "New", "body": "Content"})])
                .returning(&["id", "title"]);

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("insertIntoBlogCollection"));
        assert!(query.contains("objects: $objects"));
        assert_eq!(vars["objects"][0]["title"], "New");
        assert!(query.contains("records { id title }"));
        assert!(query.contains("affectedCount"));
    }

    #[test]
    fn build_update_mutation() {
        let builder =
            MutationBuilder::new(test_client(), "blogCollection".into(), MutationKind::Update)
                .set(json!({"title": "Updated"}))
                .filter(GqlFilter::eq("id", json!(1)))
                .at_most(1)
                .returning(&["id", "title"]);

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("updateBlogCollection"));
        assert!(query.contains("$set: blogUpdateInput!"));
        assert_eq!(vars["set"], json!({"title": "Updated"}));
        assert_eq!(vars["filter"], json!({"id": {"eq": 1}}));
        assert_eq!(vars["atMost"], 1);
    }

    #[test]
    fn build_delete_mutation() {
        let builder =
            MutationBuilder::new(test_client(), "blogCollection".into(), MutationKind::Delete)
                .filter(GqlFilter::eq("id", json!(1)))
                .at_most(1)
                .returning(&["id"]);

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("deleteFromBlogCollection"));
        assert!(query.contains("filter: $filter"));
        assert_eq!(vars["filter"], json!({"id": {"eq": 1}}));
        assert_eq!(vars["atMost"], 1);
        assert!(query.contains("records { id }"));
    }

    #[test]
    fn build_mutation_no_returning_uses_typename() {
        let builder =
            MutationBuilder::new(test_client(), "blogCollection".into(), MutationKind::Delete)
                .filter(GqlFilter::eq("id", json!(1)));

        let (query, _) = builder.build().unwrap();
        assert!(query.contains("records { __typename }"));
    }

    #[test]
    fn build_insert_multiple_objects() {
        let builder =
            MutationBuilder::new(test_client(), "blogCollection".into(), MutationKind::Insert)
                .objects(vec![json!({"title": "Post 1"}), json!({"title": "Post 2"})])
                .returning(&["id"]);

        let (query, vars) = builder.build().unwrap();
        assert!(query.contains("insertIntoBlogCollection"));
        assert_eq!(vars["objects"].as_array().unwrap().len(), 2);
    }
}
