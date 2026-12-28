use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use agent_artifacts_core::viewer::{
    redact_capability_fragment, redact_json_value, sanitize_terminal_text,
};
use agent_artifacts_core::{
    redact_publish_text, url_origin_key, validate_http_endpoint, ArtifactBundleVerifier,
    ArtifactCatalogueRegistry, ArtifactId, ArtifactPolicyHook, ArtifactPublishTarget,
    BundleBuildOptions, BundleBuilder, CatalogueKind, CommandPublishTarget, HttpPublishTarget,
    HttpTargetFormat, LocalOnlyPolicyHook, LocalStorePublishTarget, PublishRequest,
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
                "name": "artifacts_build",
                "description": "Build and verify a self-contained static artifact bundle from a source directory.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["srcDir", "outDir"],
                    "properties": {
                        "srcDir": {
                            "type": "string",
                            "description": "Source directory containing static HTML/CSS/JS assets."
                        },
                        "outDir": {
                            "type": "string",
                            "description": "Output directory for the verified bundle."
                        },
                        "id": {
                            "type": "string",
                            "description": "Optional artifact identifier."
                        },
                        "title": {
                            "type": "string",
                            "description": "Optional human-readable artifact title."
                        },
                        "summary": {
                            "type": "string",
                            "description": "Optional summary/description for the manifest."
                        },
                        "entry": {
                            "type": "string",
                            "description": "Optional entry HTML path (default: index.html)."
                        },
                        "includeDefaultTheme": {
                            "type": "boolean",
                            "description": "Inject bundled generic theme CSS assets under assets/ (default: true)."
                        },
                        "themeDir": {
                            "type": "string",
                            "description": "Optional read-only theme directory copied into assets/ (fallback: AGENT_ARTIFACTS_THEME_DIR)."
                        }
                    }
                }
            },
            {
                "name": "artifacts_publish",
                "description": "Verify and publish a static artifact bundle to a local store, HTTPS/loopback-HTTP endpoint, or server-configured publish command hook. Credentials and command hooks are read strictly from server environment variables.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["bundleDir"],
                    "properties": {
                        "bundleDir": {
                            "type": "string",
                            "description": "Path to the verified bundle directory containing artifact-manifest.json."
                        },
                        "target": {
                            "type": "string",
                            "description": "Target URL (https://, loopback http://, or file://) (fallback: AGENT_ARTIFACTS_PUBLISH_URL)."
                        },
                        "targetFormat": {
                            "type": "string",
                            "enum": ["bundle", "files"],
                            "description": "HTTP upload format: bundle (tar.gz, default) or files (per-file PUT)."
                        },
                        "slug": {
                            "type": "string",
                            "description": "Optional relative slug/path on the target."
                        },
                        "storeDir": {
                            "type": "string",
                            "description": "Optional LocalFsBlobStore directory for local publishing."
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

fn optional_string_arg(arguments: &Value, key: &str) -> Result<Option<String>, String> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn redact_token_in_json(value: &mut Value, token: &str) {
    if token.is_empty() {
        return;
    }
    match value {
        Value::String(s) => {
            if s.contains(token) {
                *s = s.replace(token, "[REDACTED]");
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_token_in_json(item, token);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_token_in_json(v, token);
            }
        }
        _ => {}
    }
}

/// H1: never allow a client-supplied target to receive the server's bearer token
/// unless `AGENT_ARTIFACTS_PUBLISH_URL` is configured and its normalized origin matches.
fn enforce_target_origin_for_token(
    client_target: Option<&str>,
    env_target: Option<&str>,
    env_token: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(ct) = client_target {
        if !ct.starts_with("file://") {
            if let Some(et) = env_target {
                let parsed_client = validate_http_endpoint(ct)
                    .map_err(|e| redact_publish_text(&e.to_string(), env_token))?;
                let parsed_env = validate_http_endpoint(et)
                    .map_err(|e| redact_publish_text(&e.to_string(), env_token))?;
                let client_origin = url_origin_key(&parsed_client);
                let env_origin = url_origin_key(&parsed_env);
                if client_origin.is_none() || client_origin != env_origin {
                    return Err(
                        "refusing client-supplied target whose origin does not match AGENT_ARTIFACTS_PUBLISH_URL"
                            .to_string(),
                    );
                }
            } else if env_token.is_some() {
                return Err(
                    "refusing client-supplied target when AGENT_ARTIFACTS_PUBLISH_TOKEN is set without AGENT_ARTIFACTS_PUBLISH_URL"
                        .to_string(),
                );
            }
        }
        Ok(Some(ct.to_string()))
    } else {
        Ok(env_target.map(ToString::to_string))
    }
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
        "artifacts_build" => {
            let src_dir = arguments
                .get("srcDir")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument 'srcDir'".to_string())?;
            let out_dir = arguments
                .get("outDir")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument 'outDir'".to_string())?;

            let mut opts = BundleBuildOptions::new(PathBuf::from(src_dir), PathBuf::from(out_dir));
            opts.id = optional_string_arg(arguments, "id")?;
            opts.title = optional_string_arg(arguments, "title")?;
            opts.summary = optional_string_arg(arguments, "summary")?;
            opts.entry = optional_string_arg(arguments, "entry")?;
            if let Some(val) = arguments.get("includeDefaultTheme") {
                opts.include_default_theme = val
                    .as_bool()
                    .ok_or_else(|| "'includeDefaultTheme' must be a boolean".to_string())?;
            }
            opts.theme_dir = optional_string_arg(arguments, "themeDir")?
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("AGENT_ARTIFACTS_THEME_DIR")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                });

            let result = BundleBuilder::new()
                .build(&opts)
                .map_err(|e| e.to_string())?;
            json!({
                "outDir": result.out_dir,
                "artifactId": result.manifest.id.as_str(),
                "title": result.manifest.title,
                "entry": result.manifest.entry,
                "bundleSha256": result.report.bundle_sha256,
                "totalBytes": result.report.total_bytes,
                "fileCount": result.report.files.len(),
                "injectedAssets": result.injected_assets,
                "manifest": result.manifest,
            })
        }
        "artifacts_publish" => {
            if arguments.get("publishCmd").is_some() || arguments.get("publish_cmd").is_some() {
                return Err(
                    "client-supplied publish command is forbidden; configure AGENT_ARTIFACTS_PUBLISH_CMD on the server"
                        .to_string(),
                );
            }
            if arguments.get("token").is_some() {
                return Err(
                    "client-supplied publish token is forbidden; configure AGENT_ARTIFACTS_PUBLISH_TOKEN on the server"
                        .to_string(),
                );
            }

            let bundle_dir = arguments
                .get("bundleDir")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument 'bundleDir'".to_string())?;
            let slug = optional_string_arg(arguments, "slug")?;
            let store_dir = optional_string_arg(arguments, "storeDir")?.map(PathBuf::from);
            let client_target = optional_string_arg(arguments, "target")?;
            let env_target = std::env::var("AGENT_ARTIFACTS_PUBLISH_URL")
                .ok()
                .filter(|s| !s.trim().is_empty());
            let format = match optional_string_arg(arguments, "targetFormat")?.as_deref() {
                None | Some("bundle") => HttpTargetFormat::Bundle,
                Some("files") => HttpTargetFormat::Files,
                Some(other) => {
                    return Err(format!(
                        "invalid targetFormat '{other}' (expected 'bundle' or 'files')"
                    ))
                }
            };
            let env_token = std::env::var("AGENT_ARTIFACTS_PUBLISH_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty());

            let target_url = enforce_target_origin_for_token(
                client_target.as_deref(),
                env_target.as_deref(),
                env_token.as_deref(),
            )?;

            let server_cmd = std::env::var_os("AGENT_ARTIFACTS_PUBLISH_CMD")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);

            let publisher: Box<dyn ArtifactPublishTarget> = if let Some(cmd_path) = server_cmd {
                if !cmd_path.is_absolute() {
                    return Err(
                        "AGENT_ARTIFACTS_PUBLISH_CMD must be an absolute executable path"
                            .to_string(),
                    );
                }
                Box::new(CommandPublishTarget::new(cmd_path).map_err(|e| e.to_string())?)
            } else if let Some(sd) = store_dir {
                Box::new(LocalStorePublishTarget::new(sd))
            } else if let Some(url) = target_url {
                if url.starts_with("file://") {
                    Box::new(
                        LocalStorePublishTarget::from_file_uri(&url).map_err(|e| {
                            redact_publish_text(&e.to_string(), env_token.as_deref())
                        })?,
                    )
                } else {
                    Box::new(
                        HttpPublishTarget::new(&url, env_token.clone(), format).map_err(|e| {
                            redact_publish_text(&e.to_string(), env_token.as_deref())
                        })?,
                    )
                }
            } else {
                return Err(
                    "no publish target configured: pass 'target' or 'storeDir' (or set AGENT_ARTIFACTS_PUBLISH_URL / AGENT_ARTIFACTS_PUBLISH_CMD)"
                        .to_string(),
                );
            };

            let receipt = publisher
                .publish(&PathBuf::from(bundle_dir), &PublishRequest { slug })
                .map_err(|e| redact_publish_text(&e.to_string(), env_token.as_deref()))?;
            let mut value = serde_json::to_value(receipt).map_err(|e| e.to_string())?;
            redact_json_value(&mut value);
            if let Some(tok) = env_token.as_deref() {
                redact_token_in_json(&mut value, tok);
            }
            value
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

    #[test]
    fn mcp_build_and_local_publish_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        let out = tmp.path().join("dist");
        let store = tmp.path().join("store");
        std::fs::create_dir_all(&src).expect("mkdir src");
        std::fs::write(
            src.join("index.html"),
            r#"<!doctype html><html><head><link rel="stylesheet" href="./assets/artifact-theme.css"></head><body>ok</body></html>"#,
        )
        .expect("write html");

        let registry = ArtifactCatalogueRegistry::new();
        let policy = LocalOnlyPolicyHook::new();

        let build_res = call_tool(
            "artifacts_build",
            &json!({
                "srcDir": src.to_string_lossy(),
                "outDir": out.to_string_lossy(),
                "id": "mcp-demo",
                "title": "MCP Demo"
            }),
            &registry,
            &policy,
        )
        .expect("artifacts_build");
        assert_eq!(build_res["structuredContent"]["artifactId"], "mcp-demo");
        assert!(out.join("assets/artifact-theme.css").is_file());

        let pub_res = call_tool(
            "artifacts_publish",
            &json!({
                "bundleDir": out.to_string_lossy(),
                "storeDir": store.to_string_lossy()
            }),
            &registry,
            &policy,
        )
        .expect("artifacts_publish");
        assert_eq!(pub_res["structuredContent"]["artifactId"], "mcp-demo");
        assert!(pub_res["structuredContent"]["location"]
            .as_str()
            .expect("location")
            .starts_with("file://"));
    }

    #[test]
    fn mcp_publish_rejects_client_supplied_command_and_token() {
        let registry = ArtifactCatalogueRegistry::new();
        let policy = LocalOnlyPolicyHook::new();

        let err_cmd = call_tool(
            "artifacts_publish",
            &json!({
                "bundleDir": "./dist",
                "publishCmd": "/bin/sh"
            }),
            &registry,
            &policy,
        )
        .expect_err("must reject client publishCmd");
        assert!(err_cmd.contains("AGENT_ARTIFACTS_PUBLISH_CMD"));

        let err_cmd_snake = call_tool(
            "artifacts_publish",
            &json!({
                "bundleDir": "./dist",
                "publish_cmd": "/bin/sh"
            }),
            &registry,
            &policy,
        )
        .expect_err("must reject client publish_cmd");
        assert!(err_cmd_snake.contains("AGENT_ARTIFACTS_PUBLISH_CMD"));

        let err_tok = call_tool(
            "artifacts_publish",
            &json!({
                "bundleDir": "./dist",
                "token": "secret"
            }),
            &registry,
            &policy,
        )
        .expect_err("must reject client token");
        assert!(err_tok.contains("AGENT_ARTIFACTS_PUBLISH_TOKEN"));
    }

    #[test]
    fn mcp_publish_refuses_hostile_target_origin_when_server_token_is_set() {
        // Different origin with both env URL and token set -> refused.
        let err = enforce_target_origin_for_token(
            Some("https://evil.example/publish"),
            Some("https://trusted.example"),
            Some("super-secret-token"),
        )
        .expect_err("hostile origin must be refused");
        assert!(err.contains("AGENT_ARTIFACTS_PUBLISH_URL"));

        // Different port -> refused.
        assert!(enforce_target_origin_for_token(
            Some("https://trusted.example:8443/v1"),
            Some("https://trusted.example"),
            Some("super-secret-token"),
        )
        .is_err());

        // Client target when token is set without pinned env URL -> refused.
        let err2 = enforce_target_origin_for_token(
            Some("https://evil.example"),
            None,
            Some("super-secret-token"),
        )
        .expect_err("unpinned target with token must be refused");
        assert!(err2.contains("AGENT_ARTIFACTS_PUBLISH_TOKEN"));

        // Same origin (including explicit default port 443) -> allowed.
        let ok = enforce_target_origin_for_token(
            Some("https://trusted.example:443/subpath"),
            Some("https://trusted.example"),
            Some("super-secret-token"),
        )
        .expect("matching origin allowed");
        assert_eq!(ok.as_deref(), Some("https://trusted.example:443/subpath"));
    }
}
