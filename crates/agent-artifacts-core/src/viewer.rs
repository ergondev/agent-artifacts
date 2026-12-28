use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::SandboxPolicy;

pub const ASSET_PROTOCOL_VERSION: &str = "agent-artifacts.asset-channel.v1";

/// Builds a strict `Content-Security-Policy` header string for sandboxed static artifacts.
///
/// The resulting policy sets:
/// `default-src 'none'; script-src ...; style-src ...; img-src data: blob:; font-src data:;
///  media-src blob:; connect-src 'none'; worker-src 'none'; frame-src 'none'; object-src 'none';
///  base-uri 'none'; form-action 'none'`.
///
/// When `script_hashes` or `style_hashes` is empty, `'none'` is emitted for that directive.
/// Each hash is normalized to `'sha256-<base64>'` format.
pub fn build_strict_csp(script_hashes: &[String], style_hashes: &[String]) -> String {
    let format_hashes = |hashes: &[String]| -> String {
        if hashes.is_empty() {
            return "'none'".to_string();
        }
        hashes
            .iter()
            .filter_map(|h| normalize_csp_hash(h))
            .collect::<Vec<_>>()
            .join(" ")
    };

    let script_src = {
        let formatted = format_hashes(script_hashes);
        if formatted.is_empty() {
            "'none'".to_string()
        } else {
            formatted
        }
    };
    let style_src = {
        let formatted = format_hashes(style_hashes);
        if formatted.is_empty() {
            "'none'".to_string()
        } else {
            formatted
        }
    };

    format!(
        "default-src 'none'; script-src {script_src}; style-src {style_src}; \
         img-src data: blob:; font-src data:; media-src blob:; \
         connect-src 'none'; worker-src 'none'; frame-src 'none'; \
         object-src 'none'; base-uri 'none'; form-action 'none'"
    )
}

fn normalize_csp_hash(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let inner = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .unwrap_or(trimmed);

    let b64 = if let Some(rest) = inner.strip_prefix("sha256-") {
        rest
    } else {
        inner
    };

    if b64.is_empty()
        || !b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return None;
    }

    Some(format!("'sha256-{b64}'"))
}

/// Builds a sandboxed iframe HTML shell that loads an artifact via `src` (never `srcdoc`)
/// and enforces an opaque origin (never `allow-same-origin`).
pub fn build_sandbox_iframe_html(
    artifact_id: &str,
    entry_url: &str,
    title: &str,
    sandbox_policy: &SandboxPolicy,
) -> String {
    let safe_id = escape_html(artifact_id);
    let safe_url = escape_html(&redact_capability_fragment(entry_url));
    let safe_title = escape_html(title);
    let sandbox_attr = sandbox_policy.iframe_sandbox_attr();
    let frame_csp = build_viewer_shell_csp();

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{frame_csp}">
<meta name="referrer" content="no-referrer">
<title>{safe_title}</title>
</head>
<body data-artifact-id="{safe_id}">
<iframe
  title="{safe_title}"
  src="{safe_url}"
  sandbox="{sandbox_attr}"
  referrerpolicy="no-referrer"
  loading="eager"
></iframe>
</body>
</html>
"#
    )
}

fn build_viewer_shell_csp() -> &'static str {
    "default-src 'none'; frame-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'"
}

/// Strips capability secret fragments (`#k=...` or any fragment parameter named `k`)
/// from a URL string so raw capability links are never exposed in logs or tool outputs.
pub fn redact_capability_fragment(url: &str) -> String {
    let Some((base, fragment)) = url.split_once('#') else {
        return url.to_string();
    };
    let lower = fragment.to_ascii_lowercase();
    if lower.starts_with("k=") || lower.contains("&k=") {
        base.to_string()
    } else {
        url.to_string()
    }
}

/// Recursively strips capability secret fragments from any string values in a JSON tree.
pub fn redact_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            if s.contains('#') {
                *s = redact_capability_fragment(s);
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                redact_json_value(val);
            }
        }
        _ => {}
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Typed request sent from the sandboxed artifact iframe to the host viewer shell
/// over a dedicated `MessageChannel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AssetChannelRequest {
    Ready {
        protocol_version: String,
    },
    ManifestRequest {
        request_id: String,
    },
    AssetRequest {
        request_id: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range_start: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        range_end: Option<u64>,
    },
}

/// Typed response sent from the host viewer shell back to the sandboxed artifact iframe
/// over a dedicated `MessageChannel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AssetChannelResponse {
    Manifest {
        request_id: String,
        protocol_version: String,
        entry: String,
        metadata: BTreeMap<String, Value>,
    },
    AssetChunk {
        request_id: String,
        path: String,
        content_type: String,
        total_bytes: u64,
        offset: u64,
        data_base64: String,
        eof: bool,
    },
    Error {
        request_id: String,
        code: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_strict_csp_with_hashes() {
        let csp = build_strict_csp(
            &["'sha256-abc123=='".to_string()],
            &["def456==".to_string()],
        );
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'sha256-abc123=='"));
        assert!(csp.contains("style-src 'sha256-def456=='"));
        assert!(csp.contains("img-src data: blob:"));
        assert!(csp.contains("font-src data:"));
        assert!(csp.contains("media-src blob:"));
        assert!(csp.contains("connect-src 'none'"));
        assert!(csp.contains("worker-src 'none'"));
        assert!(csp.contains("frame-src 'none'"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("base-uri 'none'"));
        assert!(csp.contains("form-action 'none'"));
    }

    #[test]
    fn builds_strict_csp_with_none_when_empty() {
        let csp = build_strict_csp(&[], &[]);
        assert!(csp.contains("script-src 'none'"));
        assert!(csp.contains("style-src 'none'"));
    }

    #[test]
    fn iframe_wrapper_never_uses_same_origin_or_srcdoc() {
        let mut policy = SandboxPolicy::strict();
        policy.allow_same_origin = true;
        let html = build_sandbox_iframe_html(
            "demo-1",
            "https://viewer.example/artifacts/demo-1#k=supersecret",
            "Demo <Title>",
            &policy,
        );
        assert!(html.contains(r#"sandbox="allow-scripts""#));
        assert!(!html.contains("allow-same-origin"));
        assert!(!html.contains("srcdoc"));
        assert!(!html.contains("supersecret"));
        assert!(html.contains("Demo &lt;Title&gt;"));
    }

    #[test]
    fn redacts_capability_fragments() {
        assert_eq!(
            redact_capability_fragment("https://example.org/a/1#k=secret123"),
            "https://example.org/a/1"
        );
        assert_eq!(
            redact_capability_fragment("https://example.org/a/1#foo=bar&k=secret123"),
            "https://example.org/a/1"
        );
        assert_eq!(
            redact_capability_fragment("https://example.org/a/1#section-2"),
            "https://example.org/a/1#section-2"
        );
    }
}
