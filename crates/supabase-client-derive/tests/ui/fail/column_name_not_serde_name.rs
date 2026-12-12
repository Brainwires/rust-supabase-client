use supabase_client_derive::Table;

#[derive(Table, serde::Deserialize)]
struct City {
    #[column(name = "city_name")]
    name: String,
}

fn main() {}
