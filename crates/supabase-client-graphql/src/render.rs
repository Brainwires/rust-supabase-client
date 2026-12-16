//! Internal module for rendering GraphQL query strings from builder state.
//!
//! Every data value (filter operands, `set` values, inserted objects,
//! pagination arguments, `atMost`) is sent as a typed GraphQL variable, never
//! inlined into the document. The variable types follow pg_graphql's naming:
//! `<Type>Filter`, `<Type>InsertInput`, `<Type>UpdateInput`, where `<Type>` is
//! the table's GraphQL type name (see [`resolve_type_name`]). Sending values as
//! variables lets the server coerce them to the column's input type, so enum
//! columns take plain JSON strings.
//!
//! Everything that ends up in the document itself (the collection name,
//! selected fields, the type name, orderBy columns) must be a GraphQL `Name`
//! (`[_A-Za-z][_0-9A-Za-z]*`); anything else is rejected with
//! [`GraphqlError::InvalidInput`]. Filter columns and object keys are checked
//! the same way, so bad input fails before a request is sent. orderBy
//! directions come only from the typed [`OrderByDirection`] enum.
//!
//! [`OrderByDirection`]: crate::order::OrderByDirection

use serde_json::{Map, Value};
use std::fmt::Write;

use crate::error::GraphqlError;
use crate::filter::GqlFilter;
use crate::order::OrderByEntry;
use crate::selection::{Field, FieldKind};

/// Whether `name` is a valid GraphQL `Name`: `^[_A-Za-z][_0-9A-Za-z]*$`.
pub(crate) fn is_graphql_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c == '_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Return `name` if it is a valid GraphQL `Name`, otherwise an
/// [`GraphqlError::InvalidInput`] naming `what` it was used as.
pub(crate) fn validate_name<'a>(name: &'a str, what: &str) -> Result<&'a str, GraphqlError> {
    if is_graphql_name(name) {
        Ok(name)
    } else {
        Err(GraphqlError::InvalidInput(format!(
            "invalid GraphQL {what} {name:?}: must match [_A-Za-z][_0-9A-Za-z]*"
        )))
    }
}

/// The pg_graphql type name for a collection.
///
/// An explicit `type_name` wins. Otherwise it is the collection name without
/// its `Collection` suffix (`blogCollection` -> `blog`), which matches
/// pg_graphql's default (non-inflected) naming for lower-case table names.
/// Tables whose type name differs (quoted mixed-case names such as `"Blog"`,
/// `inflect_names` turned on, or a `@graphql({"name": ...})` comment) need an
/// explicit type name.
pub(crate) fn resolve_type_name(
    collection: &str,
    type_name: Option<&str>,
) -> Result<String, GraphqlError> {
    if let Some(t) = type_name {
        return Ok(validate_name(t, "type name")?.to_string());
    }
    match collection.strip_suffix("Collection") {
        Some(base) if is_graphql_name(base) => Ok(base.to_string()),
        _ => Err(GraphqlError::InvalidInput(format!(
            "cannot derive the GraphQL type name from collection {collection:?}; \
             set it with type_name()"
        ))),
    }
}

/// Maximum nesting depth for GraphQL filter and selection trees.
const MAX_AST_DEPTH: usize = 64;

/// Check every column name in a filter tree.
fn validate_filter(filter: &GqlFilter) -> Result<(), GraphqlError> {
    validate_filter_depth(filter, 0)
}

fn validate_filter_depth(filter: &GqlFilter, depth: usize) -> Result<(), GraphqlError> {
    if depth > MAX_AST_DEPTH {
        return Err(GraphqlError::InvalidInput(format!(
            "filter nesting depth exceeds maximum of {MAX_AST_DEPTH}"
        )));
    }
    match filter {
        GqlFilter::Field { column, .. } | GqlFilter::Is { column, .. } => {
            validate_name(column, "filter column")?;
        }
        GqlFilter::And(filters) | GqlFilter::Or(filters) => {
            for f in filters {
                validate_filter_depth(f, depth + 1)?;
            }
        }
        GqlFilter::Not(inner) => validate_filter_depth(inner, depth + 1)?,
    }
    Ok(())
}

/// Validate that a GraphQL `Int` argument is non-negative and fits in a signed
/// 32-bit integer (per the GraphQL specification).
fn validate_non_negative_int(n: i64, what: &str) -> Result<i64, GraphqlError> {
    if n < 0 || n > i64::from(i32::MAX) {
        return Err(GraphqlError::InvalidInput(format!(
            "{what} must be between 0 and {}, got {n}",
            i32::MAX
        )));
    }
    Ok(n)
}

/// The JSON value of a filter, for use as a `<Type>Filter` variable.
pub(crate) fn filter_to_variable(filter: &GqlFilter) -> Result<Value, GraphqlError> {
    validate_filter(filter)?;
    Ok(filter.to_value())
}

/// Check that `value` is a JSON object whose keys are GraphQL names.
fn validate_input_object(value: &Value, what: &str) -> Result<(), GraphqlError> {
    let Value::Object(map) = value else {
        return Err(GraphqlError::InvalidInput(format!(
            "{what} must be a JSON object"
        )));
    };
    for key in map.keys() {
        validate_name(key, "object key")?;
    }
    Ok(())
}

/// Render one orderBy entry as `{column: Direction}`.
fn order_entry_to_graphql_literal(entry: &OrderByEntry) -> Result<String, GraphqlError> {
    Ok(format!(
        "{{{}: {}}}",
        validate_name(&entry.column, "orderBy column")?,
        entry.direction.as_graphql_literal()
    ))
}

/// Render a selection set body, validating every field name.
fn render_selection(fields: &[Field], what: &str) -> Result<String, GraphqlError> {
    render_selection_depth(fields, what, 0)
}

fn render_selection_depth(
    fields: &[Field],
    what: &str,
    depth: usize,
) -> Result<String, GraphqlError> {
    if depth > MAX_AST_DEPTH {
        return Err(GraphqlError::InvalidInput(format!(
            "selection nesting depth exceeds maximum of {MAX_AST_DEPTH}"
        )));
    }
    if fields.is_empty() {
        return Ok("__typename".to_string());
    }
    let mut parts = Vec::with_capacity(fields.len());
    for field in fields {
        let name = validate_name(&field.name, what)?;
        parts.push(match &field.kind {
            FieldKind::Scalar => name.to_string(),
            FieldKind::Object(children) => format!(
                "{} {{ {} }}",
                name,
                render_selection_depth(children, what, depth + 1)?
            ),
            FieldKind::Connection(children) => format!(
                "{} {{ edges {{ node {{ {} }} }} }}",
                name,
                render_selection_depth(children, what, depth + 1)?
            ),
        });
    }
    Ok(parts.join(" "))
}

/// Render a collection query.
///
/// Produces a query like:
/// ```graphql
/// query($first: Int, $filter: blogFilter) {
///   blogCollection(first: $first, filter: $filter, orderBy: [{...}]) {
///     edges { cursor node { id title } }
///     pageInfo { hasNextPage hasPreviousPage startCursor endCursor }
///     totalCount
///   }
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_collection_query(
    collection: &str,
    type_name: Option<&str>,
    select_fields: &[Field],
    filter: Option<&GqlFilter>,
    order_by: &[OrderByEntry],
    first: Option<i64>,
    last: Option<i64>,
    after: Option<&str>,
    before: Option<&str>,
    offset: Option<i64>,
    include_total_count: bool,
) -> Result<(String, Value), GraphqlError> {
    let collection = validate_name(collection, "collection name")?;
    let mut query = String::with_capacity(256);
    let mut variables = Map::new();

    if let Some(ty) = type_name {
        validate_name(ty, "type name")?;
    }

    // Build argument list
    let mut args = Vec::new();
    let mut var_defs: Vec<String> = Vec::new();

    if let Some(n) = first {
        let n = validate_non_negative_int(n, "first")?;
        var_defs.push("$first: Int".into());
        args.push("first: $first".to_string());
        variables.insert("first".into(), Value::Number(n.into()));
    }

    if let Some(n) = last {
        let n = validate_non_negative_int(n, "last")?;
        var_defs.push("$last: Int".into());
        args.push("last: $last".to_string());
        variables.insert("last".into(), Value::Number(n.into()));
    }

    if let Some(cursor) = after {
        var_defs.push("$after: Cursor".into());
        args.push("after: $after".to_string());
        variables.insert("after".into(), Value::String(cursor.to_string()));
    }

    if let Some(cursor) = before {
        var_defs.push("$before: Cursor".into());
        args.push("before: $before".to_string());
        variables.insert("before".into(), Value::String(cursor.to_string()));
    }

    if let Some(n) = offset {
        let n = validate_non_negative_int(n, "offset")?;
        var_defs.push("$offset: Int".into());
        args.push("offset: $offset".to_string());
        variables.insert("offset".into(), Value::Number(n.into()));
    }

    if let Some(filter) = filter {
        let value = filter_to_variable(filter)?;
        let ty = resolve_type_name(collection, type_name)?;
        var_defs.push(format!("$filter: {ty}Filter"));
        args.push("filter: $filter".to_string());
        variables.insert("filter".into(), value);
    }

    if !order_by.is_empty() {
        let entries = order_by
            .iter()
            .map(order_entry_to_graphql_literal)
            .collect::<Result<Vec<_>, _>>()?;
        args.push(format!("orderBy: [{}]", entries.join(", ")));
    }

    // Selection set
    let node_fields = render_selection(select_fields, "selected field")?;

    // Build query string
    if var_defs.is_empty() {
        query.push_str("query");
    } else {
        let _ = write!(query, "query({})", var_defs.join(", "));
    }

    let _ = write!(query, " {{ {}", collection);

    if !args.is_empty() {
        let _ = write!(query, "({})", args.join(", "));
    }

    let _ = write!(
        query,
        " {{ edges {{ cursor node {{ {} }} }} pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }}",
        node_fields
    );

    if include_total_count {
        query.push_str(" totalCount");
    }

    query.push_str(" } }");

    Ok((query, Value::Object(variables)))
}

/// The kind of mutation to render.
#[derive(Debug, Clone, Copy)]
pub(crate) enum MutationKind {
    Insert,
    Update,
    Delete,
}

/// Derive the pg_graphql mutation field name from a collection name:
/// `blogCollection` becomes `insertIntoBlogCollection`,
/// `updateBlogCollection` or `deleteFromBlogCollection`.
///
/// The collection must be a valid GraphQL name, so its first character is
/// ASCII and can be upper-cased without slicing inside a UTF-8 sequence.
pub(crate) fn mutation_field_name(
    collection: &str,
    kind: MutationKind,
) -> Result<String, GraphqlError> {
    let collection = validate_name(collection, "collection name")?;
    let mut chars = collection.chars();
    let capitalized = match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => unreachable!("validate_name rejects empty names"),
    };
    let prefix = match kind {
        MutationKind::Insert => "insertInto",
        MutationKind::Update => "update",
        MutationKind::Delete => "deleteFrom",
    };
    Ok(format!("{prefix}{capitalized}"))
}

/// Render a mutation query.
///
/// The collection name should match the pg_graphql convention (e.g., `blogCollection`).
/// See [`mutation_field_name`] for the mutation field derived from it and
/// [`resolve_type_name`] for the input type names. Produces, for an update:
/// ```graphql
/// mutation($set: blogUpdateInput!, $filter: blogFilter, $atMost: Int!) {
///   updateBlogCollection(set: $set, filter: $filter, atMost: $atMost) {
///     affectedCount records { id }
///   }
/// }
/// ```
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_mutation(
    collection: &str,
    type_name: Option<&str>,
    kind: MutationKind,
    returning_fields: &[Field],
    filter: Option<&GqlFilter>,
    set: Option<&Value>,
    objects: Option<&Value>,
    at_most: Option<i64>,
) -> Result<(String, Value), GraphqlError> {
    let mut query = String::with_capacity(256);
    let mut variables = Map::new();

    let mutation_field = mutation_field_name(collection, kind)?;
    if let Some(ty) = type_name {
        validate_name(ty, "type name")?;
    }

    // Build argument list
    let mut args = Vec::new();
    let mut var_defs: Vec<String> = Vec::new();

    match kind {
        MutationKind::Insert => {
            if set.is_some() || filter.is_some() || at_most.is_some() {
                return Err(GraphqlError::InvalidInput(
                    "insert mutation does not accept set(), filter(), or at_most()".into(),
                ));
            }
            let objs = objects.ok_or_else(|| {
                GraphqlError::InvalidInput("insert mutation requires objects()".into())
            })?;
            match objs {
                Value::Array(items) => {
                    for item in items {
                        validate_input_object(item, "each inserted object")?;
                    }
                }
                _ => {
                    return Err(GraphqlError::InvalidInput(
                        "objects must be a JSON array of objects".into(),
                    ))
                }
            }
            let ty = resolve_type_name(collection, type_name)?;
            var_defs.push(format!("$objects: [{ty}InsertInput!]!"));
            args.push("objects: $objects".to_string());
            variables.insert("objects".into(), objs.clone());
        }
        MutationKind::Update => {
            if objects.is_some() {
                return Err(GraphqlError::InvalidInput(
                    "update mutation does not accept objects()".into(),
                ));
            }
            let set_val = set.ok_or_else(|| {
                GraphqlError::InvalidInput("update mutation requires set()".into())
            })?;
            validate_input_object(set_val, "set")?;
            let ty = resolve_type_name(collection, type_name)?;
            var_defs.push(format!("$set: {ty}UpdateInput!"));
            args.push("set: $set".to_string());
            variables.insert("set".into(), set_val.clone());
        }
        MutationKind::Delete => {
            if objects.is_some() || set.is_some() {
                return Err(GraphqlError::InvalidInput(
                    "delete mutation does not accept objects() or set()".into(),
                ));
            }
        }
    }

    if matches!(kind, MutationKind::Update | MutationKind::Delete) {
        if let Some(filter) = filter {
            let value = filter_to_variable(filter)?;
            let ty = resolve_type_name(collection, type_name)?;
            var_defs.push(format!("$filter: {ty}Filter"));
            args.push("filter: $filter".to_string());
            variables.insert("filter".into(), value);
        }
        if let Some(n) = at_most {
            let n = validate_non_negative_int(n, "at_most")?;
            var_defs.push("$atMost: Int!".into());
            args.push("atMost: $atMost".to_string());
            variables.insert("atMost".into(), Value::Number(n.into()));
        }
    }

    // Selection set for mutations: affectedCount + records
    let record_fields = render_selection(returning_fields, "returning field")?;

    if var_defs.is_empty() {
        query.push_str("mutation");
    } else {
        let _ = write!(query, "mutation({})", var_defs.join(", "));
    }

    let _ = write!(query, " {{ {}", mutation_field);

    if !args.is_empty() {
        let _ = write!(query, "({})", args.join(", "));
    }

    let _ = write!(
        query,
        " {{ affectedCount records {{ {} }} }} }}",
        record_fields
    );

    Ok((query, Value::Object(variables)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::GqlFilter;
    use crate::order::OrderByDirection;
    use serde_json::json;

    fn f(names: &[&str]) -> Vec<Field> {
        names.iter().map(|n| Field::new(*n)).collect()
    }

    fn query(
        collection: &str,
        fields: &[Field],
        filter: Option<&GqlFilter>,
        order: &[OrderByEntry],
    ) -> Result<(String, Value), GraphqlError> {
        render_collection_query(
            collection, None, fields, filter, order, None, None, None, None, None, false,
        )
    }

    #[test]
    fn graphql_name_validation() {
        for ok in ["a", "_", "blogCollection", "_x9", "A_b_C"] {
            assert!(is_graphql_name(ok), "{ok}");
        }
        for bad in ["", "9a", "a-b", "a b", "é", "a{", "a:b"] {
            assert!(!is_graphql_name(bad), "{bad}");
        }
    }

    #[test]
    fn type_name_derivation() {
        assert_eq!(resolve_type_name("blogCollection", None).unwrap(), "blog");
        assert_eq!(
            resolve_type_name("account_holderCollection", None).unwrap(),
            "account_holder"
        );
        assert_eq!(
            resolve_type_name("blogCollection", Some("Blog")).unwrap(),
            "Blog"
        );
        assert!(resolve_type_name("Collection", None).is_err());
        assert!(resolve_type_name("blogs", None).is_err());
        assert!(resolve_type_name("blogCollection", Some("Blog Filter")).is_err());
    }

    #[test]
    fn render_simple_query() {
        let (query, vars) = render_collection_query(
            "blogCollection",
            None,
            &f(&["id", "title"]),
            None,
            &[],
            Some(10),
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();

        assert!(query.contains("query($first: Int)"));
        assert!(query.contains("blogCollection(first: $first)"));
        assert!(query.contains("node { id title }"));
        assert!(query.contains("pageInfo"));
        assert!(!query.contains("totalCount"));
        assert_eq!(vars["first"], 10);
    }

    #[test]
    fn render_query_filter_is_a_typed_variable() {
        let filter = GqlFilter::eq("status", json!("published"));
        let order = vec![OrderByEntry {
            column: "createdAt".into(),
            direction: OrderByDirection::DescNullsLast,
        }];

        let (query, vars) = render_collection_query(
            "blogCollection",
            None,
            &f(&["id", "title"]),
            Some(&filter),
            &order,
            Some(5),
            None,
            None,
            None,
            None,
            true,
        )
        .unwrap();

        assert!(query.contains("$filter: blogFilter"), "{query}");
        assert!(query.contains("filter: $filter"), "{query}");
        assert!(!query.contains("published"), "{query}");
        assert_eq!(vars["filter"], json!({"status": {"eq": "published"}}));
        assert!(query.contains("orderBy: [{createdAt: DescNullsLast}]"));
        assert!(query.contains("totalCount"));
    }

    #[test]
    fn render_query_filter_uses_explicit_type_name() {
        let filter = GqlFilter::eq("id", 1);
        let (query, _) = render_collection_query(
            "blogCollection",
            Some("Blog"),
            &[],
            Some(&filter),
            &[],
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(query.contains("query($filter: BlogFilter)"), "{query}");
    }

    #[test]
    fn render_is_filter_variable_uses_enum_names() {
        let filter = GqlFilter::and(vec![
            GqlFilter::is_null("deletedAt"),
            GqlFilter::not(GqlFilter::is_not_null("x")),
        ]);
        assert_eq!(
            filter_to_variable(&filter).unwrap(),
            json!({"and": [{"deletedAt": {"is": "NULL"}}, {"not": {"x": {"is": "NOT_NULL"}}}]})
        );
    }

    #[test]
    fn render_rejects_invalid_names() {
        let bad_filter = GqlFilter::eq("id: {eq: 1}}) { x } evil: q(a", json!(1));
        assert!(query("cCollection", &[], Some(&bad_filter), &[]).is_err());
        let nested_bad = GqlFilter::or(vec![GqlFilter::not(GqlFilter::is_null("a b"))]);
        assert!(query("cCollection", &[], Some(&nested_bad), &[]).is_err());
        let bad_order = vec![OrderByEntry {
            column: "a}]".into(),
            direction: OrderByDirection::AscNullsFirst,
        }];
        assert!(query("c", &[], None, &bad_order).is_err());
        assert!(query("c", &f(&["id } evil { x"]), None, &[]).is_err());
        assert!(query("c(x)", &[], None, &[]).is_err());
        assert!(query(
            "c",
            &[Field::object("author", vec![Field::new("x } y")])],
            None,
            &[]
        )
        .is_err());
        assert!(render_mutation(
            "c",
            None,
            MutationKind::Delete,
            &f(&["id } x"]),
            None,
            None,
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn render_nested_selection() {
        let fields = vec![
            Field::new("id"),
            Field::object("author", vec![Field::new("name")]),
            Field::collection(
                "commentCollection",
                vec![Field::new("body"), Field::object("user", vec![])],
            ),
        ];
        let (q, _) = query("blogCollection", &fields, None, &[]).unwrap();
        assert!(
            q.contains(
                "node { id author { name } commentCollection { edges { node { body user { __typename } } } } }"
            ),
            "{q}"
        );
    }

    #[test]
    fn mutation_field_name_handles_bad_collection_without_panicking() {
        // Audit G3: collection[..1] panicked on "" and non-ASCII first chars.
        for name in ["", "éventCollection"] {
            assert!(mutation_field_name(name, MutationKind::Insert).is_err());
        }
        assert_eq!(
            mutation_field_name("blogCollection", MutationKind::Update).unwrap(),
            "updateBlogCollection"
        );
        assert_eq!(
            mutation_field_name("_x", MutationKind::Delete).unwrap(),
            "deleteFrom_x"
        );
    }

    #[test]
    fn render_query_with_cursor() {
        let (query, vars) = render_collection_query(
            "blogCollection",
            None,
            &f(&["id"]),
            None,
            &[],
            Some(10),
            None,
            Some("cursor123"),
            None,
            None,
            false,
        )
        .unwrap();

        assert!(query.contains("$after: Cursor"));
        assert!(query.contains("after: $after"));
        assert_eq!(vars["after"], "cursor123");
    }

    #[test]
    fn render_insert_mutation() {
        let objects = json!([{"title": "New Post", "status": "PUBLISHED"}]);
        let (query, vars) = render_mutation(
            "blogCollection",
            None,
            MutationKind::Insert,
            &f(&["id", "title"]),
            None,
            None,
            Some(&objects),
            None,
        )
        .unwrap();

        assert!(
            query.starts_with("mutation($objects: [blogInsertInput!]!) { insertIntoBlogCollection(objects: $objects)"),
            "{query}"
        );
        assert!(!query.contains("New Post"), "{query}");
        assert_eq!(vars["objects"], objects);
        assert!(query.contains("affectedCount records { id title }"));
    }

    #[test]
    fn render_insert_rejects_non_objects_and_bad_keys() {
        for objects in [json!({"a": 1}), json!([1]), json!([{"a b": 1}])] {
            assert!(
                render_mutation(
                    "blogCollection",
                    None,
                    MutationKind::Insert,
                    &[],
                    None,
                    None,
                    Some(&objects),
                    None
                )
                .is_err(),
                "{objects}"
            );
        }
    }

    #[test]
    fn render_update_mutation() {
        let set = json!({"title": "Updated"});
        let filter = GqlFilter::eq("id", json!(1));

        let (query, vars) = render_mutation(
            "blogCollection",
            Some("Blog"),
            MutationKind::Update,
            &f(&["id", "title"]),
            Some(&filter),
            Some(&set),
            None,
            Some(1),
        )
        .unwrap();

        assert!(
            query.starts_with(
                "mutation($set: BlogUpdateInput!, $filter: BlogFilter, $atMost: Int!) { updateBlogCollection(set: $set, filter: $filter, atMost: $atMost)"
            ),
            "{query}"
        );
        assert_eq!(vars["set"], set);
        assert_eq!(vars["filter"], json!({"id": {"eq": 1}}));
        assert_eq!(vars["atMost"], 1);
    }

    #[test]
    fn render_update_rejects_non_object_set() {
        assert!(render_mutation(
            "blogCollection",
            None,
            MutationKind::Update,
            &[],
            None,
            Some(&json!("x")),
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn render_delete_mutation() {
        let filter = GqlFilter::eq("id", json!(1));

        let (query, vars) = render_mutation(
            "blogCollection",
            None,
            MutationKind::Delete,
            &f(&["id"]),
            Some(&filter),
            None,
            None,
            Some(1),
        )
        .unwrap();

        assert!(query.contains("mutation($filter: blogFilter, $atMost: Int!) { deleteFromBlogCollection(filter: $filter, atMost: $atMost)"), "{query}");
        assert_eq!(vars["filter"], json!({"id": {"eq": 1}}));
        assert!(query.contains("records { id }"));
    }

    #[test]
    fn render_delete_without_filter_needs_no_type_name() {
        let (query, _) = render_mutation(
            "items",
            None,
            MutationKind::Delete,
            &[],
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            query,
            "mutation { deleteFromItems { affectedCount records { __typename } } }"
        );
    }

    #[test]
    fn render_query_no_fields_uses_typename() {
        let (query, _) = query("testCollection", &[], None, &[]).unwrap();
        assert!(query.contains("node { __typename }"));
    }
}
