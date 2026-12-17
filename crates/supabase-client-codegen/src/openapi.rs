//! PostgREST OpenAPI (Swagger 2.0 and OpenAPI 3.0) schema parser.
//!
//! Parses the JSON document returned by `GET /rest/v1/` (with
//! `Accept: application/openapi+json`) into a [`DatabaseSchema`], requiring no
//! direct PostgreSQL credentials or database password.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as JsonValue;

use crate::error::CodegenError;
use crate::schema::{
    ColumnSpec, DatabaseSchema, EnumSpec, ForeignKeySpec, FunctionArgSpec, FunctionSpec, PgType,
    SchemaSpec, TableSpec,
};

/// Parse a PostgREST OpenAPI JSON string into a [`DatabaseSchema`] for `schema_name`.
pub fn parse_openapi_json(raw: &str, schema_name: &str) -> Result<DatabaseSchema, CodegenError> {
    let doc: JsonValue = serde_json::from_str(raw)
        .map_err(|e| CodegenError::OpenApi(format!("invalid JSON: {e}")))?;
    parse_openapi_value(&doc, schema_name)
}

/// Parse a PostgREST OpenAPI [`serde_json::Value`] into a [`DatabaseSchema`] for `schema_name`.
pub fn parse_openapi_value(
    doc: &JsonValue,
    schema_name: &str,
) -> Result<DatabaseSchema, CodegenError> {
    let root = doc
        .as_object()
        .ok_or_else(|| CodegenError::OpenApi("OpenAPI root must be a JSON object".to_string()))?;

    // Swagger 2.0 uses `definitions`; OpenAPI 3.0 uses `components.schemas`.
    let definitions = root
        .get("definitions")
        .and_then(|v| v.as_object())
        .or_else(|| {
            root.get("components")
                .and_then(|c| c.get("schemas"))
                .and_then(|s| s.as_object())
        });

    let paths = root.get("paths").and_then(|v| v.as_object());

    let mut enums_by_name: BTreeMap<String, EnumSpec> = BTreeMap::new();
    let mut tables = Vec::new();
    let mut known_table_names: BTreeSet<String> = BTreeSet::new();

    if let Some(defs) = definitions {
        // Sort table names deterministically.
        let mut sorted_defs: Vec<(&String, &JsonValue)> = defs.iter().collect();
        sorted_defs.sort_by_key(|(name, _)| *name);

        for (table_name, _) in &sorted_defs {
            known_table_names.insert((*table_name).clone());
        }

        for (table_name, def_val) in sorted_defs {
            let Some(def_obj) = def_val.as_object() else {
                continue;
            };
            let table = parse_table_definition(
                schema_name,
                table_name,
                def_obj,
                paths,
                &mut enums_by_name,
            )?;
            tables.push(table);
        }
    }

    let mut functions = Vec::new();
    if let Some(paths_obj) = paths {
        let mut sorted_paths: Vec<(&String, &JsonValue)> = paths_obj.iter().collect();
        sorted_paths.sort_by_key(|(p, _)| *p);

        for (path_key, path_val) in sorted_paths {
            let Some(fn_name) = path_key.strip_prefix("/rpc/") else {
                continue;
            };
            if fn_name.is_empty() {
                continue;
            }
            if let Some(path_obj) = path_val.as_object() {
                let func = parse_rpc_path(
                    schema_name,
                    fn_name,
                    path_obj,
                    root,
                    &known_table_names,
                    &mut enums_by_name,
                );
                functions.push(func);
            }
        }
    }

    let spec = SchemaSpec {
        name: schema_name.to_string(),
        enums: enums_by_name.into_values().collect(),
        tables,
        functions,
    };

    Ok(DatabaseSchema {
        schemas: vec![spec],
    })
}

fn parse_table_definition(
    schema_name: &str,
    table_name: &str,
    def_obj: &serde_json::Map<String, JsonValue>,
    paths: Option<&serde_json::Map<String, JsonValue>>,
    enums: &mut BTreeMap<String, EnumSpec>,
) -> Result<TableSpec, CodegenError> {
    let required_set: BTreeSet<String> = def_obj
        .get("required")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let comment = def_obj
        .get("description")
        .and_then(|v| v.as_str())
        .map(clean_description)
        .filter(|s| !s.is_empty());

    // PostgREST exposes `post` / `patch` paths for writable tables; views
    // generally only expose `get` (or omit `post` when non-auto-updatable).
    let is_view = paths
        .and_then(|p| p.get(&format!("/{table_name}")))
        .and_then(|v| v.as_object())
        .map(|methods| !methods.contains_key("post") && !methods.contains_key("patch"))
        .unwrap_or(false);

    let mut columns = Vec::new();
    let mut foreign_keys = Vec::new();

    if let Some(props) = def_obj.get("properties").and_then(|v| v.as_object()) {
        // Keep deterministic column ordering (primary keys first in alphabetical order,
        // or preserve BTree sorted order — deterministic across serde_json builds).
        let mut sorted_props: Vec<(&String, &JsonValue)> = props.iter().collect();
        sorted_props.sort_by_key(|(k, _)| *k);

        for (col_name, prop_val) in sorted_props {
            let Some(prop_obj) = prop_val.as_object() else {
                continue;
            };

            let raw_desc = prop_obj
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let is_primary_key = raw_desc.contains("<pk/>") || raw_desc.contains("<pk />");

            for fk in parse_fk_annotations(raw_desc, schema_name, col_name) {
                foreign_keys.push(fk);
            }

            let has_default = prop_obj.contains_key("default");
            let default_str = prop_obj
                .get("default")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let is_identity = default_str.contains("nextval(")
                || default_str.contains("gen_random_uuid(")
                || default_str.contains("uuid_generate_v4(")
                || (is_primary_key && has_default);
            let is_read_only = prop_obj
                .get("readOnly")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            // In PostgREST Swagger 2.0, required lists NOT NULL columns without defaults
            // (and nullable: true is used in OpenAPI 3.0).
            let explicit_nullable = prop_obj.get("nullable").and_then(|v| v.as_bool());
            let nullable = match explicit_nullable {
                Some(n) => n,
                None => !required_set.contains(col_name) && !is_primary_key && !has_default,
            };

            let pg_type = parse_openapi_type(prop_obj, schema_name, table_name, col_name, enums);
            let clean_desc = clean_description(raw_desc);

            columns.push(ColumnSpec {
                name: col_name.clone(),
                pg_type,
                nullable,
                has_default,
                is_primary_key,
                is_identity,
                is_generated: false,
                is_read_only,
                description: if clean_desc.is_empty() {
                    None
                } else {
                    Some(clean_desc)
                },
            });
        }
    }

    // Move primary-key columns to the front while preserving deterministic order within groups.
    columns.sort_by_key(|c| (!c.is_primary_key, c.name.clone()));

    Ok(TableSpec {
        schema: schema_name.to_string(),
        name: table_name.to_string(),
        is_view,
        comment,
        columns,
        foreign_keys,
    })
}

/// Extract PostgREST `<fk table='...' column='...'/>` annotations from a column description.
pub(crate) fn parse_fk_annotations(
    description: &str,
    default_schema: &str,
    local_column: &str,
) -> Vec<ForeignKeySpec> {
    let mut out = Vec::new();
    let mut rest = description;
    while let Some(start) = rest.find("<fk ") {
        let after = &rest[start + 4..];
        let Some(end) = after.find("/>") else {
            break;
        };
        let tag_body = &after[..end];
        let table = extract_attr(tag_body, "table");
        let column = extract_attr(tag_body, "column");
        let schema = extract_attr(tag_body, "schema");
        if let (Some(ref_table), Some(ref_col)) = (table, column) {
            let (ref_schema, clean_table) = if let Some((s, t)) = ref_table.split_once('.') {
                (s.to_string(), t.to_string())
            } else {
                (
                    schema.unwrap_or_else(|| default_schema.to_string()),
                    ref_table,
                )
            };
            out.push(ForeignKeySpec {
                constraint_name: None,
                column: local_column.to_string(),
                referenced_schema: ref_schema,
                referenced_table: clean_table,
                referenced_column: ref_col,
            });
        }
        rest = &after[end + 2..];
    }
    out
}

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("{attr}={quote}");
        if let Some(pos) = tag.find(&needle) {
            let val_start = &tag[pos + needle.len()..];
            if let Some(end) = val_start.find(quote) {
                return Some(val_start[..end].to_string());
            }
        }
    }
    None
}

fn clean_description(raw: &str) -> String {
    // Strip PostgREST's trailing `Note:\nThis is a Primary Key.<pk/>` / `<fk .../>` block.
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "Note:"
            || trimmed.contains("<pk/>")
            || trimmed.contains("<pk />")
            || trimmed.contains("<fk ")
        {
            continue;
        }
        if !trimmed.is_empty() {
            lines.push(trimmed);
        }
    }
    lines.join(" ")
}

fn parse_openapi_type(
    prop_obj: &serde_json::Map<String, JsonValue>,
    schema_name: &str,
    owner_name: &str,
    field_name: &str,
    enums: &mut BTreeMap<String, EnumSpec>,
) -> PgType {
    // Check for inline enum variants first (`"enum": ["pending", "paid"]`).
    if let Some(enum_vals) = prop_obj.get("enum").and_then(|v| v.as_array()) {
        let variants: Vec<String> = enum_vals
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if !variants.is_empty() {
            // PostgREST puts the Postgres enum type name in `format` (e.g. `"public.order_status"`).
            let raw_format = prop_obj.get("format").and_then(|v| v.as_str());
            let enum_name = match raw_format {
                Some(fmt) if !fmt.is_empty() && fmt != "text" && fmt != "character varying" => fmt
                    .split('.')
                    .next_back()
                    .unwrap_or(fmt)
                    .trim_matches('"')
                    .to_string(),
                _ => format!("{owner_name}_{field_name}"),
            };
            enums.entry(enum_name.clone()).or_insert_with(|| EnumSpec {
                schema: schema_name.to_string(),
                name: enum_name.clone(),
                variants,
            });
            return PgType::Enum {
                schema: Some(schema_name.to_string()),
                name: enum_name,
            };
        }
    }

    // Prefer PostgreSQL `format` when PostgREST provides it.
    if let Some(fmt) = prop_obj.get("format").and_then(|v| v.as_str()) {
        let parsed = PgType::from_pg_name(fmt);
        if !matches!(parsed, PgType::Unknown(_)) {
            return parsed;
        }
    }

    // Fall back to OpenAPI JSON Schema `type`.
    match prop_obj.get("type").and_then(|v| v.as_str()) {
        Some("boolean") => PgType::Bool,
        Some("integer") => PgType::Int4,
        Some("number") => PgType::Float8,
        Some("string") => PgType::Text,
        Some("object") => PgType::Json,
        Some("array") => {
            let item_type = prop_obj
                .get("items")
                .and_then(|v| v.as_object())
                .map(|items| parse_openapi_type(items, schema_name, owner_name, field_name, enums))
                .unwrap_or(PgType::Json);
            PgType::Array(Box::new(item_type))
        }
        _ => PgType::Json,
    }
}

fn parse_rpc_path(
    schema_name: &str,
    fn_name: &str,
    path_obj: &serde_json::Map<String, JsonValue>,
    root: &serde_json::Map<String, JsonValue>,
    known_tables: &BTreeSet<String>,
    enums: &mut BTreeMap<String, EnumSpec>,
) -> FunctionSpec {
    // Prefer POST operation (always present for PostgREST RPCs); fall back to GET.
    let op = path_obj
        .get("post")
        .or_else(|| path_obj.get("get"))
        .and_then(|v| v.as_object());

    let description = op
        .and_then(|o| o.get("summary").or_else(|| o.get("description")))
        .and_then(|v| v.as_str())
        .map(clean_description)
        .filter(|s| !s.is_empty());

    let mut args = Vec::new();

    if let Some(op_obj) = op {
        // Swagger 2.0: `parameters` with `in: "body"` schema or `in: "query"`.
        if let Some(params) = op_obj.get("parameters").and_then(|v| v.as_array()) {
            for param in params {
                let Some(p_obj) = resolve_ref(param, root).and_then(|v| v.as_object()) else {
                    continue;
                };
                let loc = p_obj.get("in").and_then(|v| v.as_str()).unwrap_or("");
                if loc == "body" {
                    if let Some(schema) = p_obj
                        .get("schema")
                        .and_then(|s| resolve_ref(s, root))
                        .and_then(|v| v.as_object())
                    {
                        collect_object_args(schema, schema_name, fn_name, enums, &mut args);
                    }
                } else if loc == "query" {
                    if let Some(name) = p_obj.get("name").and_then(|v| v.as_str()) {
                        let required = p_obj
                            .get("required")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let pg_type = parse_openapi_type(p_obj, schema_name, fn_name, name, enums);
                        args.push(FunctionArgSpec {
                            name: name.to_string(),
                            pg_type,
                            required,
                            has_default: !required,
                        });
                    }
                }
            }
        }

        // OpenAPI 3.0: `requestBody.content["application/json"].schema`.
        if args.is_empty() {
            if let Some(schema) = op_obj
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
                .and_then(|j| j.get("schema"))
                .and_then(|s| resolve_ref(s, root))
                .and_then(|v| v.as_object())
            {
                collect_object_args(schema, schema_name, fn_name, enums, &mut args);
            }
        }
    }

    // Parse return schema from 200 response if provided.
    let (returns_set, return_type) = op
        .and_then(|o| o.get("responses"))
        .and_then(|r| r.get("200"))
        .and_then(|r200| {
            r200.get("schema").or_else(|| {
                r200.get("content")
                    .and_then(|c| c.get("application/json"))
                    .and_then(|j| j.get("schema"))
            })
        })
        .map(|resp_schema| {
            parse_rpc_return_schema(resp_schema, root, schema_name, fn_name, known_tables, enums)
        })
        .unwrap_or((false, PgType::Json));

    args.sort_by(|a, b| a.name.cmp(&b.name));

    FunctionSpec {
        schema: schema_name.to_string(),
        name: fn_name.to_string(),
        description,
        args,
        returns_set,
        return_type,
    }
}

fn collect_object_args(
    schema: &serde_json::Map<String, JsonValue>,
    schema_name: &str,
    fn_name: &str,
    enums: &mut BTreeMap<String, EnumSpec>,
    args: &mut Vec<FunctionArgSpec>,
) {
    let required_set: BTreeSet<String> = schema
        .get("required")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
        for (arg_name, prop_val) in props {
            let Some(prop_obj) = prop_val.as_object() else {
                continue;
            };
            let required = required_set.contains(arg_name);
            let pg_type = parse_openapi_type(prop_obj, schema_name, fn_name, arg_name, enums);
            args.push(FunctionArgSpec {
                name: arg_name.clone(),
                pg_type,
                required,
                has_default: !required,
            });
        }
    }
}

fn parse_rpc_return_schema(
    schema: &JsonValue,
    root: &serde_json::Map<String, JsonValue>,
    schema_name: &str,
    fn_name: &str,
    known_tables: &BTreeSet<String>,
    enums: &mut BTreeMap<String, EnumSpec>,
) -> (bool, PgType) {
    if let Some(ref_str) = schema.get("$ref").and_then(|v| v.as_str()) {
        if let Some(def_name) = ref_str.rsplit('/').next() {
            if known_tables.contains(def_name) {
                return (false, PgType::Composite(def_name.to_string()));
            }
        }
    }

    let Some(obj) = resolve_ref(schema, root).and_then(|v| v.as_object()) else {
        return (false, PgType::Json);
    };

    if obj.get("type").and_then(|v| v.as_str()) == Some("array") {
        if let Some(items) = obj.get("items") {
            let (_, elem) =
                parse_rpc_return_schema(items, root, schema_name, fn_name, known_tables, enums);
            return (true, elem);
        }
        return (true, PgType::Json);
    }

    (
        false,
        parse_openapi_type(obj, schema_name, fn_name, "return", enums),
    )
}

fn resolve_ref<'a>(
    val: &'a JsonValue,
    root: &'a serde_json::Map<String, JsonValue>,
) -> Option<&'a JsonValue> {
    if let Some(ref_path) = val.get("$ref").and_then(|v| v.as_str()) {
        let pointer = ref_path.strip_prefix('#').unwrap_or(ref_path);
        let parts: Vec<&str> = pointer.split('/').filter(|s| !s.is_empty()).collect();
        let mut cursor: &JsonValue = root.get(parts.first().copied()?)?;
        for seg in &parts[1..] {
            cursor = cursor.get(*seg)?;
        }
        Some(cursor)
    } else {
        Some(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_swagger2_tables_fks_enums_views_and_rpcs() {
        let doc = json!({
            "swagger": "2.0",
            "definitions": {
                "countries": {
                    "type": "object",
                    "required": ["id", "name"],
                    "properties": {
                        "id": {
                            "type": "integer",
                            "format": "integer",
                            "default": "nextval('countries_id_seq'::regclass)",
                            "description": "Note:\nThis is a Primary Key.<pk/>"
                        },
                        "name": { "type": "string", "format": "text" }
                    }
                },
                "cities": {
                    "type": "object",
                    "required": ["id", "name", "country_id", "status"],
                    "properties": {
                        "id": {
                            "type": "integer",
                            "format": "integer",
                            "default": "nextval('cities_id_seq'::regclass)",
                            "description": "City ID\n\nNote:\nThis is a Primary Key.<pk/>"
                        },
                        "country_id": {
                            "type": "integer",
                            "format": "integer",
                            "description": "Note:\nThis is a Foreign Key to `countries.id`.<fk table='countries' column='id'/>"
                        },
                        "name": { "type": "string", "format": "text" },
                        "status": {
                            "type": "string",
                            "format": "public.city_status",
                            "enum": ["active", "archived"]
                        },
                        "created_at": {
                            "type": "string",
                            "format": "timestamp with time zone",
                            "default": "now()"
                        }
                    }
                },
                "active_cities": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "integer", "format": "integer" },
                        "name": { "type": "string", "format": "text" }
                    }
                }
            },
            "paths": {
                "/countries": { "get": {}, "post": {}, "patch": {} },
                "/cities": { "get": {}, "post": {}, "patch": {} },
                "/active_cities": { "get": {} },
                "/rpc/cities_by_country": {
                    "post": {
                        "summary": "List cities in a country",
                        "parameters": [
                            {
                                "name": "args",
                                "in": "body",
                                "schema": {
                                    "type": "object",
                                    "required": ["country_id"],
                                    "properties": {
                                        "country_id": { "type": "integer", "format": "integer" },
                                        "min_population": { "type": "integer", "format": "bigint" }
                                    }
                                }
                            }
                        ],
                        "responses": {
                            "200": {
                                "schema": {
                                    "type": "array",
                                    "items": { "$ref": "#/definitions/cities" }
                                }
                            }
                        }
                    }
                }
            }
        });

        let schema = parse_openapi_value(&doc, "public").unwrap();
        assert_eq!(schema.schemas.len(), 1);
        let pub_schema = &schema.schemas[0];
        assert_eq!(pub_schema.enums.len(), 1);
        assert_eq!(pub_schema.enums[0].name, "city_status");
        assert_eq!(pub_schema.enums[0].variants, vec!["active", "archived"]);

        let cities = pub_schema
            .tables
            .iter()
            .find(|t| t.name == "cities")
            .unwrap();
        assert!(!cities.is_view);
        assert_eq!(cities.foreign_keys.len(), 1);
        assert_eq!(cities.foreign_keys[0].referenced_table, "countries");
        assert_eq!(cities.foreign_keys[0].referenced_column, "id");

        let id_col = cities.columns.iter().find(|c| c.name == "id").unwrap();
        assert!(id_col.is_primary_key);
        assert!(id_col.is_identity);
        assert_eq!(id_col.description.as_deref(), Some("City ID"));

        let view = pub_schema
            .tables
            .iter()
            .find(|t| t.name == "active_cities")
            .unwrap();
        assert!(view.is_view);

        assert_eq!(pub_schema.functions.len(), 1);
        let rpc = &pub_schema.functions[0];
        assert_eq!(rpc.name, "cities_by_country");
        assert!(rpc.returns_set);
        assert_eq!(rpc.return_type, PgType::Composite("cities".to_string()));
        assert_eq!(rpc.args.len(), 2);
    }

    #[test]
    fn rejects_non_object_openapi() {
        assert!(parse_openapi_json("[]", "public").is_err());
        assert!(parse_openapi_json("{bad json", "public").is_err());
    }

    #[test]
    fn parses_openapi3_components_request_body_query_params_and_arrays() {
        let doc = json!({
            "openapi": "3.0.0",
            "components": {
                "schemas": {
                    "items": {
                        "type": "object",
                        "required": ["id", "tags"],
                        "properties": {
                            "id": { "type": "integer", "format": "int8", "description": "<pk />" },
                            "tags": {
                                "type": "array",
                                "items": { "type": "string", "format": "text" }
                            },
                            "meta": { "type": "object", "nullable": true },
                            "flag": { "type": "boolean" },
                            "score": { "type": "number" },
                            "owner_id": {
                                "type": "string",
                                "format": "uuid",
                                "description": "<fk schema=\"auth\" table=\"users\" column=\"id\"/>"
                            }
                        }
                    }
                }
            },
            "paths": {
                "/items": { "get": {}, "post": {} },
                "/rpc/search_items": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["q"],
                                        "properties": {
                                            "q": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/items" }
                                    }
                                }
                            }
                        }
                    }
                },
                "/rpc/ping": {
                    "get": {
                        "parameters": [
                            { "name": "echo", "in": "query", "required": true, "type": "string" }
                        ],
                        "responses": {
                            "200": { "schema": { "type": "string" } }
                        }
                    }
                }
            }
        });

        let schema = parse_openapi_value(&doc, "public").unwrap();
        let pub_s = &schema.schemas[0];
        assert_eq!(pub_s.tables.len(), 1);
        assert_eq!(pub_s.tables[0].foreign_keys.len(), 1);
        assert_eq!(pub_s.tables[0].foreign_keys[0].referenced_schema, "auth");
        assert_eq!(pub_s.tables[0].foreign_keys[0].referenced_table, "users");
        assert_eq!(pub_s.functions.len(), 2);
        let search = pub_s
            .functions
            .iter()
            .find(|f| f.name == "search_items")
            .unwrap();
        assert_eq!(search.return_type, PgType::Composite("items".to_string()));
        let ping = pub_s.functions.iter().find(|f| f.name == "ping").unwrap();
        assert_eq!(ping.args.len(), 1);
        assert!(ping.args[0].required);
    }
}
