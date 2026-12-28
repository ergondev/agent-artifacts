use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use agent_artifacts_core::viewer::{
    redact_capability_fragment, redact_json_value, sanitize_terminal_text,
};
use agent_artifacts_core::{
    ArtifactBundleVerifier, ArtifactCatalogueRegistry, ArtifactId, ArtifactPolicyHook,
    CatalogueKind, LocalOnlyPolicyHook,
};

const PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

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

fn load_registry() -> Result<ArtifactCatalogueRegistry, String> {
    let mut registry = ArtifactCatalogueRegistry::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--catalogue" {
            let path = args
                .next()
                .ok_or_else(|| "missing path after --catalogue".to_string())?;
            registry
                .load_from_json_file(&PathBuf::from(path))
                .map_err(|e| format!("failed to load --catalogue file: {e}"))?;
        }
    }
    if let Ok(env_path) = std::env::var("AGENT_ARTIFACTS_CATALOGUE") {
        if !env_path.is_empty() {
            registry
                .load_from_json_file(&PathBuf::from(env_path))
                .map_err(|e| format!("failed to load AGENT_ARTIFACTS_CATALOGUE file: {e}"))?;
        }
    }
    Ok(registry)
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
            let kind = match arguments.get("kind") {
                None => None,
                Some(Value::String(s)) => match s.as_str() {
                    "library" => Some(CatalogueKind::Library),
                    "sdk" => Some(CatalogueKind::Sdk),
                    "api" => Some(CatalogueKind::Api),
                    "tool" => Some(CatalogueKind::Tool),
                    other => return Err(format!("invalid catalogue kind: {other}")),
                },
                Some(_) => return Err("catalogue 'kind' argument must be a string".to_string()),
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

    // Redact BEFORE serializing to pretty JSON so content[0].text stays valid JSON.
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
                        "content": [{ "type": "text", "text": redact_capability_fragment(&msg) }],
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
                message: format!("method not found: {}", redact_capability_fragment(other)),
            }),
        },
    };
    Some(response)
}

/// Serializes a JSON-RPC response whose values and error messages have already been redacted
/// via [`redact_json_value`] or [`redact_capability_fragment`], without re-running string
/// redaction over already-serialized JSON text.
fn serialize_redacted_response(resp: &JsonRpcResponse) -> Option<String> {
    serde_json::to_string(resp).ok()
}

/// Reads a single newline-delimited line up to `max_bytes`.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            total = total.saturating_add(take);
            if total > max_bytes {
                reader.consume(take);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "input line exceeded maximum allowed size",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            total = total.saturating_add(len);
            if total > max_bytes {
                reader.consume(len);
                // Drain until newline or EOF so the stream remains synchronized.
                loop {
                    let rest = reader.fill_buf()?;
                    if rest.is_empty() {
                        break;
                    }
                    if let Some(pos) = rest.iter().position(|&b| b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    }
                    let rest_len = rest.len();
                    reader.consume(rest_len);
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "input line exceeded maximum allowed size",
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn parse_jsonrpc_request(trimmed: &str) -> Result<JsonRpcRequest, JsonRpcResponse> {
    serde_json::from_str(trimmed).map_err(|e| JsonRpcResponse {
        jsonrpc: "2.0",
        id: Value::Null,
        result: None,
        error: Some(JsonRpcError {
            code: -32700,
            message: redact_capability_fragment(&format!("parse error: {e}")),
        }),
    })
}

fn main() -> ExitCode {
    let registry = match load_registry() {
        Ok(r) => r,
        Err(msg) => {
            eprintln!(
                "error: {}",
                redact_capability_fragment(&sanitize_terminal_text(&msg))
            );
            return ExitCode::FAILURE;
        }
    };
    let policy = LocalOnlyPolicyHook::new();
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    loop {
        let line = match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32600,
                        message: redact_capability_fragment(&format!("invalid request: {e}")),
                    }),
                };
                if let Some(encoded) = serialize_redacted_response(&err_resp) {
                    let _ = writeln!(out, "{encoded}");
                    let _ = out.flush();
                }
                continue;
            }
            Err(e) => {
                eprintln!(
                    "error: stdin read failure: {}",
                    redact_capability_fragment(&sanitize_terminal_text(&e.to_string()))
                );
                return ExitCode::FAILURE;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match parse_jsonrpc_request(trimmed) {
            Ok(r) => r,
            Err(err_resp) => {
                if let Some(encoded) = serialize_redacted_response(&err_resp) {
                    let _ = writeln!(out, "{encoded}");
                    let _ = out.flush();
                }
                continue;
            }
        };
        if let Some(resp) = handle_request(req, &registry, &policy) {
            if let Some(encoded) = serialize_redacted_response(&resp) {
                let _ = writeln!(out, "{encoded}");
                let _ = out.flush();
            }
        }
    }
    ExitCode::SUCCESS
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

        let resp = handle_request(
            JsonRpcRequest {
                jsonrpc: Some("2.0".to_string()),
                id: Some(json!(1)),
                method: "tools/call".to_string(),
                params: json!({
                    "name": "artifacts_catalogue_list",
                    "arguments": { "kind": "sdk" }
                }),
            },
            &registry,
            &policy,
        )
        .expect("response");
        let serialized = serialize_redacted_response(&resp).expect("serialized");
        assert!(serialized.contains("demo-sdk"));
        assert!(!serialized.contains("leaked-token"));
        assert!(!serialized.contains("#k="));

        // Verify content[0].text parses as valid JSON with #k= already redacted.
        let text = resp.result.as_ref().expect("result")["content"][0]["text"]
            .as_str()
            .expect("text string");
        let parsed_text: Value =
            serde_json::from_str(text).expect("content[0].text must be valid JSON");
        assert_eq!(
            parsed_text["entries"][0]["docsUrl"].as_str(),
            Some("https://example.org/docs")
        );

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

    #[test]
    fn mcp_redacts_error_responses_and_rejects_non_string_kind() {
        let registry = ArtifactCatalogueRegistry::new();
        let policy = LocalOnlyPolicyHook::new();

        let resp = handle_request(
            JsonRpcRequest {
                jsonrpc: Some("2.0".to_string()),
                id: Some(json!(2)),
                method: "https://evil.example/m#%6b=secret-err".to_string(),
                params: json!({}),
            },
            &registry,
            &policy,
        )
        .expect("response");
        let serialized = serialize_redacted_response(&resp).expect("serialized");
        assert!(!serialized.contains("secret-err"));
        assert!(!serialized.contains("%6b="));

        let err = call_tool(
            "artifacts_catalogue_list",
            &json!({ "kind": 123 }),
            &registry,
            &policy,
        )
        .expect_err("non-string kind");
        assert!(err.contains("must be a string"));
    }

    #[test]
    fn serialize_redacted_response_preserves_valid_json_with_escaped_newline() {
        let mut registry = ArtifactCatalogueRegistry::new();
        registry
            .register(CatalogueEntry {
                id: "notes-sdk".to_string(),
                kind: CatalogueKind::Sdk,
                version: "1.0.0".to_string(),
                title: "Notes SDK".to_string(),
                description: "Notes #1\nrisk=low".to_string(),
                import_specifier: None,
                capabilities: vec![],
                docs_url: Some("https://example.org/docs#k\t=tabsecret".to_string()),
            })
            .expect("register");
        let policy = LocalOnlyPolicyHook::new();

        let resp = handle_request(
            JsonRpcRequest {
                jsonrpc: Some("2.0".to_string()),
                id: Some(json!(3)),
                method: "tools/call".to_string(),
                params: json!({
                    "name": "artifacts_catalogue_list",
                    "arguments": {}
                }),
            },
            &registry,
            &policy,
        )
        .expect("response");

        let line = serialize_redacted_response(&resp).expect("serialized");
        let outer: Value = serde_json::from_str(&line).expect("outer JSON-RPC line must parse");
        assert!(!line.contains("tabsecret"));

        let text = outer["result"]["content"][0]["text"]
            .as_str()
            .expect("text string");
        let inner: Value = serde_json::from_str(text).expect("content[0].text must parse");
        assert_eq!(
            inner["entries"][0]["description"].as_str(),
            Some("Notes #1\nrisk=low")
        );
        assert_eq!(
            inner["entries"][0]["docsUrl"].as_str(),
            Some("https://example.org/docs")
        );
    }

    #[test]
    fn parse_jsonrpc_request_redacts_capability_secrets_in_parse_error() {
        let err_resp = parse_jsonrpc_request("\"https://a.example/x#k=SECRET\"")
            .expect_err("malformed request must return parse error");
        let encoded = serialize_redacted_response(&err_resp).expect("serialized");
        assert!(!encoded.contains("SECRET"));
        assert!(!encoded.contains("#k="));
        assert!(encoded.contains("parse error"));

        let err_escaped = parse_jsonrpc_request("[\"https://a.example/x#k\\t=TABSECRET\"]")
            .expect_err("malformed request with literal escape must fail");
        let encoded_escaped = serialize_redacted_response(&err_escaped).expect("serialized");
        assert!(!encoded_escaped.contains("TABSECRET"));
    }

    #[test]
    fn bounded_line_reader_rejects_oversized_input() {
        let data = b"0123456789abcdef\nshort\n";
        let mut reader = io::BufReader::new(&data[..]);
        let err = read_bounded_line(&mut reader, 8).expect_err("oversized");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let next = read_bounded_line(&mut reader, 16)
            .expect("next line")
            .expect("some");
        assert_eq!(next, "short\n");
    }
}
