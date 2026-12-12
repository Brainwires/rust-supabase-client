use supabase_client_derive::Table;

#[derive(Table)]
#[table(name = 5)]
struct City {
    id: i32,
}

fn main() {}
