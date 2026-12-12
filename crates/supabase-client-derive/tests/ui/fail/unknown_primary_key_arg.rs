use supabase_client_derive::Table;

#[derive(Table)]
struct City {
    #[primary_key(auto)]
    id: i32,
}

fn main() {}
