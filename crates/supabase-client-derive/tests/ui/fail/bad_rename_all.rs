use supabase_client_derive::Table;

#[derive(Table)]
#[table(rename_all = "camel_case")]
struct City {
    id: i32,
}

fn main() {}
