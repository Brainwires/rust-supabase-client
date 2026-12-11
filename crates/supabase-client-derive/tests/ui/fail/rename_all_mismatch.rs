use supabase_client_derive::Table;

#[derive(Table, serde::Deserialize)]
#[table(rename_all = "camelCase")]
#[serde(rename_all = "snake_case")]
struct City {
    country_id: i32,
}

fn main() {}
