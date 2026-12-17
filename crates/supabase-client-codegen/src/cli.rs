//! Command-line argument parser for `cargo-supabase gen types`.
//!
//! Supports both `cargo supabase gen types ...` (where Cargo passes `"supabase"`
//! as `argv[1]`) and direct `cargo-supabase gen types ...` invocations.

use std::path::PathBuf;

use crate::error::CodegenError;
use crate::generator::CodegenConfig;

/// Input source for schema introspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliSource {
    /// Local PostgREST OpenAPI JSON file (`--openapi-file <path>`).
    OpenApiFile(PathBuf),
    /// Live Supabase project URL + API key (`--url` / `--apikey`, or env vars).
    SupabaseUrl {
        /// Base Supabase URL (e.g. `https://<ref>.supabase.co` or `http://127.0.0.1:54321`).
        url: String,
        /// Supabase anon/service-role API key.
        apikey: String,
    },
    /// Direct PostgreSQL connection string (`--db-url`, requires `postgres` feature).
    DatabaseUrl(String),
}

/// Parsed `cargo-supabase gen types` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenTypesCommand {
    /// Where to read the schema from.
    pub source: CliSource,
    /// PostgreSQL schemas to introspect (default: `["public"]`).
    pub schemas: Vec<String>,
    /// Output `.rs` file path (`None` prints to stdout).
    pub out_file: Option<PathBuf>,
    /// Rust code generation options.
    pub config: CodegenConfig,
}

/// Top-level CLI action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print usage text and exit 0.
    Help,
    /// Print crate version and exit 0.
    Version,
    /// Run `gen types`.
    GenTypes(GenTypesCommand),
}

/// Usage help text for `cargo-supabase`.
pub const USAGE: &str = "\
cargo-supabase — Generate typed Rust models from a Supabase / PostgreSQL schema

USAGE:
    cargo supabase gen types [OPTIONS]
    cargo-supabase gen types [OPTIONS]

SOURCES (pick one):
    --openapi-file <PATH>    Read PostgREST OpenAPI JSON from a local file
    --url <SUPABASE_URL>     Fetch PostgREST OpenAPI spec from GET /rest/v1/
                             (falls back to SUPABASE_URL env var)
    --apikey <KEY>           Supabase API key for --url (falls back to SUPABASE_ANON_KEY)
    --db-url <POSTGRES_URL>  Introspect PostgreSQL directly via information_schema/pg_catalog
                             (requires `--features postgres`; falls back to DATABASE_URL)

OPTIONS:
    -s, --schema <NAME>      PostgreSQL schema to introspect (repeatable; default: public)
    -o, --out <PATH>         Write generated Rust to file instead of stdout
    --standalone-crates      Target supabase_client_query/derive/core instead of supabase_client_sdk
    --query-crate <PATH>     Override path to supabase-client-query
    --derive-crate <PATH>    Override path to #[derive(Table)]
    --core-crate <PATH>      Override path to SupabaseClient / SupabaseError
    --no-relations           Skip generating <Table>WithRelations structs
    --no-rpc                 Skip generating `pub mod rpc` wrappers
    -h, --help               Print this help message
    -V, --version            Print version
";

/// Parse command-line arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<CliAction, CodegenError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut slice: &[String] = &raw;

    // Cargo invokes `cargo-supabase supabase ...`; strip the leading `"supabase"`.
    if slice.first().map(String::as_str) == Some("supabase") {
        slice = &slice[1..];
    }

    if slice.is_empty()
        || slice.iter().any(|a| a == "-h" || a == "--help")
        || slice.first().map(String::as_str) == Some("help")
    {
        return Ok(CliAction::Help);
    }

    if slice.len() == 1 && (slice[0] == "-V" || slice[0] == "--version") {
        return Ok(CliAction::Version);
    }

    if slice.len() < 2 || slice[0] != "gen" || slice[1] != "types" {
        return Err(CodegenError::InvalidArgs(format!(
            "expected `gen types` subcommand; run with `--help` for usage (got {:?})",
            slice
        )));
    }

    let mut openapi_file: Option<PathBuf> = None;
    let mut url: Option<String> = None;
    let mut apikey: Option<String> = None;
    let mut db_url: Option<String> = None;
    let mut schemas: Vec<String> = Vec::new();
    let mut out_file: Option<PathBuf> = None;
    let mut config = CodegenConfig::default();

    let opts = &slice[2..];
    let mut i = 0;
    while i < opts.len() {
        let flag = opts[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, CodegenError> {
            *idx += 1;
            opts.get(*idx)
                .cloned()
                .ok_or_else(|| CodegenError::InvalidArgs(format!("missing value for {name}")))
        };

        match flag {
            "--openapi-file" => openapi_file = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--url" => url = Some(next_val(&mut i, flag)?),
            "--apikey" => apikey = Some(next_val(&mut i, flag)?),
            "--db-url" => db_url = Some(next_val(&mut i, flag)?),
            "-s" | "--schema" => {
                for part in next_val(&mut i, flag)?.split(',') {
                    let s = part.trim();
                    if !s.is_empty() {
                        schemas.push(s.to_string());
                    }
                }
            }
            "-o" | "--out" => out_file = Some(PathBuf::from(next_val(&mut i, flag)?)),
            "--standalone-crates" => config = CodegenConfig::standalone_crates(),
            "--query-crate" => config.query_crate = next_val(&mut i, flag)?,
            "--derive-crate" => config.derive_crate = next_val(&mut i, flag)?,
            "--core-crate" => config.core_crate = next_val(&mut i, flag)?,
            "--no-relations" => config.include_relations = false,
            "--no-rpc" => config.include_rpc = false,
            other => {
                return Err(CodegenError::InvalidArgs(format!(
                    "unknown option {other:?}; run with `--help` for usage"
                )));
            }
        }
        i += 1;
    }

    if schemas.is_empty() {
        schemas.push("public".to_string());
    }

    let source = if let Some(path) = openapi_file {
        CliSource::OpenApiFile(path)
    } else if let Some(db) = db_url {
        CliSource::DatabaseUrl(db)
    } else if let Some(u) = url {
        let key = apikey
            .or_else(|| std::env::var("SUPABASE_ANON_KEY").ok())
            .ok_or_else(|| {
                CodegenError::InvalidArgs(
                    "missing --apikey (or SUPABASE_ANON_KEY env var) for --url".to_string(),
                )
            })?;
        CliSource::SupabaseUrl {
            url: u,
            apikey: key,
        }
    } else if let (Ok(u), Ok(key)) = (
        std::env::var("SUPABASE_URL"),
        std::env::var("SUPABASE_ANON_KEY"),
    ) {
        CliSource::SupabaseUrl {
            url: u,
            apikey: key,
        }
    } else if let Ok(db) = std::env::var("DATABASE_URL") {
        CliSource::DatabaseUrl(db)
    } else {
        return Err(CodegenError::InvalidArgs(
            "specify one of --openapi-file, --url + --apikey, or --db-url".to_string(),
        ));
    };

    Ok(CliAction::GenTypes(GenTypesCommand {
        source,
        schemas,
        out_file,
        config,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_subcommand_and_direct_invocations() {
        let act = parse_args([
            "supabase",
            "gen",
            "types",
            "--openapi-file",
            "schema.json",
            "-s",
            "public,auth",
            "-o",
            "src/db.rs",
            "--standalone-crates",
            "--no-rpc",
        ])
        .unwrap();

        match act {
            CliAction::GenTypes(cmd) => {
                assert_eq!(
                    cmd.source,
                    CliSource::OpenApiFile(PathBuf::from("schema.json"))
                );
                assert_eq!(cmd.schemas, vec!["public", "auth"]);
                assert_eq!(cmd.out_file, Some(PathBuf::from("src/db.rs")));
                assert_eq!(cmd.config.query_crate, "supabase_client_query");
                assert!(!cmd.config.include_rpc);
            }
            other => panic!("expected GenTypes, got {other:?}"),
        }

        assert_eq!(parse_args(["--help"]).unwrap(), CliAction::Help);
        assert_eq!(parse_args(["--version"]).unwrap(), CliAction::Version);
        assert!(parse_args(["bogus"]).is_err());
        assert!(parse_args(["gen", "types", "--unknown"]).is_err());
        assert!(parse_args(["gen", "types", "--openapi-file"]).is_err());

        let url_cmd = parse_args([
            "gen",
            "types",
            "--url",
            "https://demo.supabase.co",
            "--apikey",
            "anon",
            "--query-crate",
            "q",
            "--derive-crate",
            "d",
            "--core-crate",
            "c",
            "--no-relations",
        ])
        .unwrap();
        match url_cmd {
            CliAction::GenTypes(cmd) => {
                assert_eq!(
                    cmd.source,
                    CliSource::SupabaseUrl {
                        url: "https://demo.supabase.co".into(),
                        apikey: "anon".into(),
                    }
                );
                assert_eq!(cmd.schemas, vec!["public"]);
                assert_eq!(cmd.config.query_crate, "q");
                assert_eq!(cmd.config.derive_crate, "d");
                assert_eq!(cmd.config.core_crate, "c");
                assert!(!cmd.config.include_relations);
            }
            other => panic!("expected GenTypes, got {other:?}"),
        }

        let db_cmd = parse_args(["gen", "types", "--db-url", "postgres://localhost/db"]).unwrap();
        match db_cmd {
            CliAction::GenTypes(cmd) => {
                assert_eq!(
                    cmd.source,
                    CliSource::DatabaseUrl("postgres://localhost/db".into())
                );
            }
            other => panic!("expected GenTypes, got {other:?}"),
        }
    }
}
