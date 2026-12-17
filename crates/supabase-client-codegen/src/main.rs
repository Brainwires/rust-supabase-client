//! `cargo-supabase` CLI entry point (`cargo supabase gen types`).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use supabase_client_codegen::cli::{parse_args, CliAction, CliSource, USAGE};
use supabase_client_codegen::{
    generate_from_openapi_file, generate_from_url, write_generated_file, CodegenError,
};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), CodegenError> {
    let action = parse_args(std::env::args().skip(1))?;
    match action {
        CliAction::Help => {
            print!("{USAGE}");
            Ok(())
        }
        CliAction::Version => {
            println!("cargo-supabase {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        CliAction::GenTypes(cmd) => {
            let code = match cmd.source {
                CliSource::OpenApiFile(path) => {
                    let schema = cmd.schemas.first().map(String::as_str).unwrap_or("public");
                    generate_from_openapi_file(&path, schema, &cmd.config)?
                }
                CliSource::SupabaseUrl { url, apikey } => {
                    generate_from_url(&url, &apikey, &cmd.schemas, &cmd.config).await?
                }
                CliSource::DatabaseUrl(db_url) => {
                    run_postgres_source(&db_url, &cmd.schemas, &cmd.config).await?
                }
            };

            if let Some(out_path) = cmd.out_file {
                write_generated_file(&out_path, &code)?;
            } else {
                print!("{code}");
            }
            Ok(())
        }
    }
}

#[cfg(feature = "postgres")]
async fn run_postgres_source(
    db_url: &str,
    schemas: &[String],
    config: &supabase_client_codegen::CodegenConfig,
) -> Result<String, CodegenError> {
    supabase_client_codegen::generate_from_database_url(db_url, schemas, config).await
}

#[cfg(not(feature = "postgres"))]
async fn run_postgres_source(
    _db_url: &str,
    _schemas: &[String],
    _config: &supabase_client_codegen::CodegenConfig,
) -> Result<String, CodegenError> {
    Err(CodegenError::InvalidArgs(
        "--db-url requires building supabase-client-codegen with `--features postgres`".to_string(),
    ))
}
