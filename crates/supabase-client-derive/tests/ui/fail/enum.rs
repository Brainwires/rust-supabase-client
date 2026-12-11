use supabase_client_derive::Table;

#[derive(Table)]
enum Status {
    Active,
    Inactive,
}

fn main() {}
