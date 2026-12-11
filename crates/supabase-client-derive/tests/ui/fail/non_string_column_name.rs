use supabase_client_derive::Table;

#[derive(Table)]
struct City {
    #[column(name = city_id)]
    id: i32,
}

fn main() {}
