//! Selection-set trees for nested and relationship fields.
//!
//! [`QueryBuilder::select`](crate::QueryBuilder::select) and
//! [`MutationBuilder::returning`](crate::MutationBuilder::returning) take flat
//! column names. To select fields of a related record, use
//! [`QueryBuilder::select_fields`](crate::QueryBuilder::select_fields) or
//! [`MutationBuilder::returning_fields`](crate::MutationBuilder::returning_fields)
//! with a [`Field`] tree:
//!
//! ```
//! use supabase_client_graphql::Field;
//!
//! let fields = vec![
//!     Field::new("id"),
//!     Field::new("title"),
//!     // to-one relationship: `author { id name }`
//!     Field::object("author", vec![Field::new("id"), Field::new("name")]),
//!     // to-many relationship: `commentCollection { edges { node { id body } } }`
//!     Field::collection("commentCollection", vec![Field::new("id"), Field::new("body")]),
//! ];
//! # let _ = fields;
//! ```
//!
//! Every name is checked to be a GraphQL `Name` when the query is built.

/// One field in a selection set: a scalar column, a nested object
/// (to-one relationship) or a nested Relay connection (to-many relationship).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub(crate) name: String,
    pub(crate) kind: FieldKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FieldKind {
    /// `name`
    Scalar,
    /// `name { children }`
    Object(Vec<Field>),
    /// `name { edges { node { children } } }`
    Connection(Vec<Field>),
}

impl Field {
    /// A scalar field, rendered as `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::Scalar,
        }
    }

    /// A nested object (for example a to-one relationship), rendered as
    /// `name { fields... }`. An empty `fields` renders `name { __typename }`.
    pub fn object(name: impl Into<String>, fields: Vec<Field>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::Object(fields),
        }
    }

    /// A nested pg_graphql collection (a to-many relationship), rendered as
    /// `name { edges { node { fields... } } }`. An empty `fields` selects
    /// `__typename` on each node.
    pub fn collection(name: impl Into<String>, fields: Vec<Field>) -> Self {
        Self {
            name: name.into(),
            kind: FieldKind::Connection(fields),
        }
    }

    /// The field name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl From<&str> for Field {
    fn from(name: &str) -> Self {
        Field::new(name)
    }
}

impl From<String> for Field {
    fn from(name: String) -> Self {
        Field::new(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_constructors_conversions_and_name() {
        let scalar: Field = "id".into();
        assert_eq!(scalar.name(), "id");
        assert_eq!(scalar, Field::from(String::from("id")));

        let obj = Field::object("author", vec![Field::new("id"), Field::new("name")]);
        assert_eq!(obj.name(), "author");
        assert!(matches!(obj.kind, FieldKind::Object(ref v) if v.len() == 2));

        let conn = Field::collection("comments", vec![Field::new("body")]);
        assert_eq!(conn.name(), "comments");
        assert!(matches!(conn.kind, FieldKind::Connection(ref v) if v.len() == 1));
    }
}
