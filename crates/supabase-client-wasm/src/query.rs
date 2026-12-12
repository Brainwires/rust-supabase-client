//! PostgREST query methods on `WasmSupabaseClient` (feature `query`).

use serde_json::Value as JsonValue;
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;

use crate::{from_js, js_err, to_js_value, type_error, WasmSupabaseClient};

/// Convert a JSON value (expected to be an object) into a Row.
fn json_to_row(json: JsonValue) -> Result<Row, JsValue> {
    match json {
        JsonValue::Object(map) => {
            let mut row = Row::new();
            for (k, v) in map {
                row.set(k, v);
            }
            Ok(row)
        }
        _ => Err(type_error("expected a JSON object")),
    }
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// Start a query on `table`. The builder picks up the shared access
    /// token (from `auth()` or `setAccessToken`) when it is created.
    fn query(&self, table: &str) -> supabase_client_sdk::query::QueryBuilder {
        self.inner.from(table)
    }

    /// Execute a SELECT query on a table. Resolves to an array of row
    /// objects.
    #[wasm_bindgen(js_name = fromSelect, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_select(&self, table: &str, columns: &str) -> Result<JsValue, JsValue> {
        let response = self.query(table).select(columns).execute().await;
        let rows = response.into_result().map_err(js_err)?;
        to_js_value(&rows)
    }

    /// Execute an INSERT query. `data` should be a JSON object (single row).
    #[wasm_bindgen(js_name = fromInsert, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_insert(
        &self,
        table: &str,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] data: JsValue,
    ) -> Result<JsValue, JsValue> {
        let row = json_to_row(from_js(data)?)?;
        let response = self.query(table).insert(row).execute().await;
        let result = response.into_result().map_err(js_err)?;
        to_js_value(&result)
    }

    /// Execute an UPDATE query with eq filter. `data` should be a JSON object.
    ///
    /// An invalid `column` is an error; the update is never sent without
    /// its filter.
    #[wasm_bindgen(js_name = fromUpdate, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_update(
        &self,
        table: &str,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] data: JsValue,
        column: &str,
        value: &str,
    ) -> Result<JsValue, JsValue> {
        let row = json_to_row(from_js(data)?)?;
        let response = self
            .query(table)
            .update(row)
            .eq(column, value)
            .execute()
            .await;
        let result = response.into_result().map_err(js_err)?;
        to_js_value(&result)
    }

    /// Execute a DELETE query with eq filter.
    ///
    /// An invalid `column` is an error; the delete is never sent without
    /// its filter.
    #[wasm_bindgen(js_name = fromDelete, unchecked_return_type = "Record<string, unknown>[]")]
    pub async fn from_delete(
        &self,
        table: &str,
        column: &str,
        value: &str,
    ) -> Result<JsValue, JsValue> {
        let response = self.query(table).delete().eq(column, value).execute().await;
        let result = response.into_result().map_err(js_err)?;
        to_js_value(&result)
    }
}
