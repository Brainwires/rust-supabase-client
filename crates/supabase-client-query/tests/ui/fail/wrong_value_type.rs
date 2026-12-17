use supabase_client_core::{SupabaseClient, SupabaseConfig};
use supabase_client_query::{Column, Filterable, SupabaseClientQueryExt, Table};

#[derive(serde::Deserialize)]
struct City {
    #[allow(dead_code)]
    id: i32,
}

impl Table for City {
    fn table_name() -> &'static str { "cities" }
    fn primary_key_columns() -> &'static [&'static str] { &["id"] }
    fn column_names() -> &'static [&'static str] { &["id"] }
    fn insertable_columns() -> &'static [&'static str] { &["id"] }
    fn field_to_column(f: &str) -> Option<&'static str> { (f == "id").then_some("id") }
    fn column_to_field(c: &str) -> Option<&'static str> { (c == "id").then_some("id") }
    fn bind_insert(&self) -> Vec<supabase_client_query::SqlParam> { vec![] }
    fn bind_update(&self) -> Vec<supabase_client_query::SqlParam> { vec![] }
    fn bind_primary_key(&self) -> Vec<supabase_client_query::SqlParam> { vec![] }
}

const CITY_ID: Column<City, i32> = Column::new("id");

fn main() {
    let client = SupabaseClient::new(SupabaseConfig::new("http://localhost:54321", "k")).unwrap();
    let _ = client.from_typed::<City>().select().eq(CITY_ID, "not-an-i32");
}
