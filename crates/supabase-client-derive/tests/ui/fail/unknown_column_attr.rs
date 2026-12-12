use supabase_client_derive::Table;

#[derive(Table)]
struct City {
    id: i32,
    #[column(rename = "title")]
    name: String,
}

fn main() {}
