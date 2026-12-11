//! GraphQL client (feature `graphql`).

use serde_json::{json, Value as JsonValue};
use wasm_bindgen::prelude::*;

use supabase_client_sdk::prelude::*;
use supabase_client_sdk::supabase_client_graphql::GraphqlApiError;

use crate::{from_js, get_or_init, js_err, to_js_value, WasmSupabaseClient};

#[wasm_bindgen(typescript_custom_section)]
const TS_GRAPHQL: &'static str = r#"
/** One entry of a GraphQL `errors` array. */
export interface GraphqlErrorEntry {
  message: string;
  locations: { line: number; column: number }[];
  path: (string | number)[];
  extensions: Record<string, unknown> | null;
}

/** Result of `execute`: GraphQL errors are returned, not thrown. */
export interface GraphqlResult<T = any> {
  data: T | null;
  errors: GraphqlErrorEntry[];
}
"#;

/// GraphQL client for WASM/JavaScript usage.
#[wasm_bindgen]
pub struct WasmGraphqlClient {
    inner: GraphqlClient,
}

#[wasm_bindgen]
impl WasmSupabaseClient {
    /// The GraphQL client. Created on first call; later calls return a
    /// handle to the same client. Requests carry the signed-in user's
    /// access token.
    pub fn graphql(&self) -> Result<WasmGraphqlClient, JsValue> {
        let inner = get_or_init(&self.services.graphql, || self.inner.graphql()).map_err(js_err)?;
        Ok(WasmGraphqlClient { inner })
    }
}

fn error_entry(err: &GraphqlApiError) -> JsonValue {
    json!({
        "message": err.message,
        "locations": err
            .locations
            .iter()
            .map(|l| json!({ "line": l.line, "column": l.column }))
            .collect::<Vec<_>>(),
        "path": err.path,
        "extensions": err.extensions,
    })
}

fn result_object(data: Option<JsonValue>, errors: &[GraphqlApiError]) -> JsonValue {
    json!({
        "data": data.unwrap_or(JsonValue::Null),
        "errors": errors.iter().map(error_entry).collect::<Vec<_>>(),
    })
}

#[wasm_bindgen]
impl WasmGraphqlClient {
    /// Execute a raw GraphQL query. Resolves to `{ data, errors }`; GraphQL
    /// errors (the response's `errors` array) are returned there, while
    /// HTTP and network failures reject.
    ///
    /// @param query - The GraphQL query string
    /// @param variables - Optional variables object
    /// @param operationName - Optional operation name
    #[wasm_bindgen(unchecked_return_type = "GraphqlResult")]
    pub async fn execute(
        &self,
        query: &str,
        #[wasm_bindgen(unchecked_param_type = "Record<string, unknown> | null")] variables: JsValue,
        #[wasm_bindgen(js_name = operationName)] operation_name: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let vars: Option<JsonValue> = if variables.is_null() || variables.is_undefined() {
            None
        } else {
            Some(from_js(variables)?)
        };

        let result = match self
            .inner
            .execute_raw(query, vars, operation_name.as_deref())
            .await
        {
            Ok(response) => result_object(response.data, &response.errors),
            Err(GraphqlError::GraphqlErrors(errors)) => result_object(None, &errors),
            Err(e) => return Err(js_err(e)),
        };
        to_js_value(&result)
    }

    /// Use `token` as the bearer token for this client's requests instead
    /// of the shared session token.
    #[wasm_bindgen(js_name = setAuth)]
    pub fn set_auth(&self, token: &str) {
        self.inner.set_auth(token);
    }

    /// Remove a token set with `setAuth`.
    #[wasm_bindgen(js_name = clearAuth)]
    pub fn clear_auth(&self) {
        self.inner.clear_auth();
    }
}
