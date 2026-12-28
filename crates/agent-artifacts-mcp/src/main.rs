use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use agent_artifacts_core::viewer::redact_json_value;
use agent_artifacts_core::{
    ArtifactBundleVerifier, ArtifactCatalogueRegistry, ArtifactId, ArtifactPolicyHook,
    CatalogueKind, LocalOnlyPolicyHook,
};

const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

fn load_registry() -> ArtifactCatalogueRegistry {
    let mut registry = ArtifactCatalogueRegistry::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--catalogue" {
            if let Some(path) = args.next() {
                let _ = registry.load_from_json_file(&PathBuf::from(path));
            }
        }
    }
    if let Ok(env_path) = std::env::var("AGENT_ARTIFACTS_CATALOGUE") {
        if !env_path.is_empty() {
            let _ = registry.load_from_json_file(&PathBuf::from(env_path));
        }
    }
    registry
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "artifacts_catalogue_list",
                "description": "List supported/embedded libraries, SDKs, APIs, and tools registered with this host.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": ["library", "sdk", "api", "tool"]
                        }
                    }
                }
            },
            {
                "name": "artifacts_verify_bundle",
                "description": "Verify a prebuilt static artifact bundle directory on disk and return its integrity report and CSP hashes.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["bundle_dir"],
                    "properties": {
                        "bundle_dir": {
                            "type": "string",
                            "description": "Absolute or relative path to the bundle directory containing artifact-manifest.json."
                        }
                    }
                }
            },
            {
                "name": "artifacts_describe_sandbox_policy",
                "description": "Describe the sandbox profile and strict CSP template applied to an artifact.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["artifact_id"],
                    "properties": {
                        "artifact_id": {
                            "type": "string",
                            "description": "Validated artifact identifier."
                        }
                    }
                }
            }
        ]
    })
}

fn call_tool(
    name: &str,
    arguments: &Value,
    registry: &ArtifactCatalogueRegistry,
    policy: &dyn ArtifactPolicyHook,
) -> Result<Value, String> {
    let mut payload = match name {
        "artifacts_catalogue_list" => {
            let kind = match arguments.get("kind").and_then(Value::as_str) {
                None => None,
                Some("library") => Some(CatalogueKind::Library),
                Some("sdk") => Some(CatalogueKind::Sdk),
                Some("api") => Some(CatalogueKind::Api),
                Some("tool") => Some(CatalogueKind::Tool),
                Some(other) => return Err(format!("invalid catalogue kind: {other}")),
            };
            let entries = registry.list(kind);
            json!({ "entries": entries })
        }
        "artifacts_verify_bundle" => {
            let bundle_dir = arguments
                .get("bundle_dir")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument 'bundle_dir'".to_string())?;
            let verifier = ArtifactBundleVerifier::new();
            let report = verifier
                .verify_dir(&PathBuf::from(bundle_dir))
                .map_err(|e| e.to_string())?;
            serde_json::to_value(report).map_err(|e| e.to_string())?
        }
        "artifacts_describe_sandbox_policy" => {
            let raw_id = arguments
                .get("artifact_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument 'artifact_id'".to_string())?;
            let artifact_id = ArtifactId::new(raw_id)?;
            let profile = policy
                .sandbox_profile(&artifact_id)
                .map_err(|e| e.to_string())?;
            json!({
                "artifactId": artifact_id.as_str(),
                "iframeSandbox": profile.iframe_sandbox_attr(),
                "allowSameOrigin": false,
                "srcdocAllowed": false,
                "csp": profile.csp,
            })
        }
        other => return Err(format!("unknown tool: {other}")),
    };

    // Guarantee capability secret fragments (#k=...) are never emitted.
    redact_json_value(&mut payload);

    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
            }
        ],
        "structuredContent": payload,
        "isError": false
    }))
}

fn handle_request(
    req: JsonRpcRequest,
    registry: &ArtifactCatalogueRegistry,
    policy: &dyn ArtifactPolicyHook,
) -> Option<JsonRpcResponse> {
    let id = req.id?;
    let response = match req.method.as_str() {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "agent-artifacts-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        },
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(tool_definitions()),
            error: None,
        },
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(name, &arguments, registry, policy) {
                Ok(res) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(res),
                    error: None,
                },
                Err(msg) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {other}"),
            }),
        },
    };
    Some(response)
}

fn main() {
    let registry = load_registry();
    let policy = LocalOnlyPolicyHook::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("parse error: {e}"),
                    }),
                };
                if let Ok(encoded) = serde_json::to_string(&err_resp) {
                    let _ = writeln!(out, "{encoded}");
                    let _ = out.flush();
                }
                continue;
            }
        };
        if let Some(resp) = handle_request(req, &registry, &policy) {
            if let Ok(encoded) = serde_json::to_string(&resp) {
                let _ = writeln!(out, "{encoded}");
                let _ = out.flush();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_artifacts_core::CatalogueEntry;

    #[test]
    fn mcp_catalogue_and_policy_tools_redact_secrets() {
        let mut registry = ArtifactCatalogueRegistry::new();
        registry
            .register(CatalogueEntry {
                id: "demo-sdk".to_string(),
                kind: CatalogueKind::Sdk,
                version: "1.0.0".to_string(),
                title: "Demo SDK".to_string(),
                description: "Host SDK example.".to_string(),
                import_specifier: Some("@host/demo-sdk".to_string()),
                capabilities: vec!["state:write".to_string()],
                docs_url: Some("https://example.org/docs#k=leaked-token".to_string()),
            })
            .expect("register");
        let policy = LocalOnlyPolicyHook::new();

        let res = call_tool(
            "artifacts_catalogue_list",
            &json!({ "kind": "sdk" }),
            &registry,
            &policy,
        )
        .expect("call");
        let serialized = serde_json::to_string(&res).expect("json");
        assert!(serialized.contains("demo-sdk"));
        assert!(!serialized.contains("leaked-token"));
        assert!(!serialized.contains("#k="));

        let policy_res = call_tool(
            "artifacts_describe_sandbox_policy",
            &json!({ "artifact_id": "widget-1" }),
            &registry,
            &policy,
        )
        .expect("policy");
        assert_eq!(
            policy_res["structuredContent"]["iframeSandbox"],
            "allow-scripts"
        );
        assert_eq!(policy_res["structuredContent"]["allowSameOrigin"], false);
    }
}
