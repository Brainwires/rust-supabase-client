use supabase_client_derive::Table;

#[derive(Table)]
struct City {
    #[primary_key]
    #[column(skip)]
    id: i32,
    name: String,
}

fn main() {}
