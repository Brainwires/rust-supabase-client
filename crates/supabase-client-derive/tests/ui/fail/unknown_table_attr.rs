use supabase_client_derive::Table;

#[derive(Table)]
#[table(nmae = "cities")]
struct City {
    id: i32,
}

fn main() {}
