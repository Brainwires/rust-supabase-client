//! A repeated `#[primary_key]` on one field is accepted (it is idempotent),
//! and `#[primary_key]` on several fields is a composite key.
use supabase_client_derive::Table;
use supabase_client_query::Table as _;

#[allow(dead_code)]
#[derive(Debug, Clone, serde::Deserialize, Table)]
#[table(name = "memberships")]
struct Membership {
    #[primary_key]
    #[primary_key]
    user_id: i32,
    #[primary_key]
    org_id: i32,
    role: String,
}

fn main() {
    assert_eq!(Membership::primary_key_columns(), &["user_id", "org_id"]);
}
