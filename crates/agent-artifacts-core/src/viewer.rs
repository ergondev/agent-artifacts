use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::policy::SandboxPolicy;

pub const ASSET_PROTOCOL_VERSION: &str = "agent-artifacts.asset-channel.v1";
pub const MAX_ASSET_RANGE_BYTES: u64 = 10 * 1024 * 1024;

/// Configuration for building the viewer shell HTML and HTTP CSP header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViewerShellConfig {
    /// Optional explicit origin permitted in `frame-src` (defaults to `'self'`).
    pub sandbox_origin: Option<String>,
}

/// Output of [`build_sandbox_iframe_shell`] containing both the HTML document and the
/// exact HTTP `Content-Security-Policy` header value (including the bootstrap script hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerShellResponse {
    pub html: String,
    pub csp: String,
    pub frame_challenge: String,
}

/// Builds a strict `Content-Security-Policy` header string for sandboxed static artifacts.
///
/// Includes `sandbox allow-scripts;` so direct navigation to an artifact URL also runs in
/// an opaque `null` origin and cannot access the viewer origin.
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
        "sandbox allow-scripts; default-src 'none'; script-src {script_src}; style-src {style_src}; \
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

/// Percent-encodes each POSIX path segment for safe inclusion in URL paths.
pub fn encode_url_path_segments(path: &str) -> String {
    path.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// Builds a sandboxed iframe HTML shell and its matching HTTP `Content-Security-Policy` header.
///
/// The embedded bootstrap script creates a dedicated `MessageChannel`, verifies
/// `event.source === iframe.contentWindow`, validates a one-time 128-bit `frameChallenge`,
/// enforces one-time port registration, and validates bounded path/range requests before
/// forwarding them. Its exact SHA-256 hash is returned in the HTTP `Content-Security-Policy`.
pub fn build_sandbox_iframe_shell(
    artifact_id: &str,
    entry_url: &str,
    title: &str,
    sandbox_policy: &SandboxPolicy,
    config: &ViewerShellConfig,
) -> ViewerShellResponse {
    let safe_id = escape_html(artifact_id);
    let safe_url = escape_html(&redact_capability_fragment(entry_url));
    let safe_title = escape_html(title);
    let sandbox_attr = sandbox_policy.iframe_sandbox_attr();
    let frame_challenge = Uuid::new_v4().simple().to_string();
    let base_bundle_url = entry_url
        .rsplit_once('/')
        .map(|(dir, _)| format!("{dir}/"))
        .unwrap_or_else(|| "/".to_string());
    let bootstrap_js = build_message_channel_bootstrap(
        &frame_challenge,
        MAX_ASSET_RANGE_BYTES,
        &redact_capability_fragment(&base_bundle_url),
    );
    let script_hash = sha256_csp_hash(&bootstrap_js);

    let frame_src = config
        .sandbox_origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_safe_origin(s))
        .unwrap_or("'self'");

    let csp = format!(
        "default-src 'none'; connect-src 'self'; script-src {script_hash}; frame-src {frame_src}; \
         base-uri 'none'; form-action 'none'; object-src 'none'"
    );

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{safe_title}</title>
</head>
<body data-artifact-id="{safe_id}">
<iframe
  id="artifact-frame"
  title="{safe_title}"
  src="{safe_url}"
  sandbox="{sandbox_attr}"
  referrerpolicy="no-referrer"
  loading="eager"
></iframe>
<script>{bootstrap_js}</script>
</body>
</html>
"#
    );

    ViewerShellResponse {
        html,
        csp,
        frame_challenge,
    }
}

/// Convenience wrapper returning only the sandboxed iframe HTML string.
pub fn build_sandbox_iframe_html(
    artifact_id: &str,
    entry_url: &str,
    title: &str,
    sandbox_policy: &SandboxPolicy,
) -> String {
    build_sandbox_iframe_shell(
        artifact_id,
        entry_url,
        title,
        sandbox_policy,
        &ViewerShellConfig::default(),
    )
    .html
}

fn build_message_channel_bootstrap(
    frame_challenge: &str,
    max_range_bytes: u64,
    base_bundle_url: &str,
) -> String {
    let base_json = serde_json::to_string(base_bundle_url).unwrap_or_else(|_| "\"/\"".to_string());
    format!(
        r#"(function(){{
"use strict";
const CHALLENGE="{frame_challenge}";
const MAX_RANGE={max_range_bytes};
const BASE_URL={base_json};
const frame=document.getElementById("artifact-frame");
let initialized=false;
let activePort=null;
function isSafePath(p){{
if(typeof p!=="string"||p.length===0||p.length>1024||p.startsWith("/")||p.includes("\\")||p.includes("\0"))return false;
const parts=p.split("/");
for(let i=0;i<parts.length;i++){{const s=parts[i];if(s===""||s==="."||s===".."||s.includes(":"))return false;}}
return true;
}}
function encodePath(p){{
return p.split("/").map(encodeURIComponent).join("/");
}}
function isValidRange(start,end){{
if(!Number.isSafeInteger(start)||start<0)return false;
if(!Number.isSafeInteger(end)||end<start)return false;
if((end-start+1)>MAX_RANGE)return false;
return true;
}}
function handlePortMessage(pe){{
const msg=pe.data;
if(!msg||typeof msg!=="object")return;
if(msg.type==="asset_request"){{
const reqId=String(msg.request_id||"");
if(!isSafePath(msg.path)||!isValidRange(msg.range_start,msg.range_end)){{
activePort.postMessage({{type:"error",request_id:reqId,code:"invalid_request",message:"invalid asset path or bounded range"}});
return;
}}
const expectedLen=msg.range_end-msg.range_start+1;
const expectedPrefix="bytes "+msg.range_start+"-"+msg.range_end+"/";
const url=BASE_URL+encodePath(msg.path);
const rangeHeader="bytes="+msg.range_start+"-"+msg.range_end;
fetch(url,{{method:"GET",credentials:"same-origin",headers:{{"Range":rangeHeader}}}}).then(function(res){{
if(res.status!==206){{
activePort.postMessage({{type:"error",request_id:reqId,code:"range_not_honored",message:"expected HTTP 206, got "+res.status}});
return;
}}
const contentRange=res.headers.get("content-range")||"";
if(!contentRange.startsWith(expectedPrefix)){{
activePort.postMessage({{type:"error",request_id:reqId,code:"invalid_content_range",message:"mismatched Content-Range header"}});
return;
}}
return res.arrayBuffer().then(function(buf){{
if(buf.byteLength>MAX_RANGE||buf.byteLength!==expectedLen){{
activePort.postMessage({{type:"error",request_id:reqId,code:"range_length_mismatch",message:"response length did not match requested range"}});
return;
}}
activePort.postMessage({{type:"asset_chunk",request_id:reqId,path:msg.path,content_type:res.headers.get("content-type")||"application/octet-stream",offset:msg.range_start,byte_length:buf.byteLength,buffer:buf}},[buf]);
}});
}}).catch(function(){{
activePort.postMessage({{type:"error",request_id:reqId,code:"network_error",message:"asset fetch failed"}});
}});
}}
}}
if(frame){{
frame.addEventListener("load",function(){{
if(initialized||!frame.contentWindow)return;
initialized=true;
const channel=new MessageChannel();
activePort=channel.port1;
activePort.onmessage=handlePortMessage;
frame.contentWindow.postMessage({{type:"agent_artifacts_init",challenge:CHALLENGE,protocol_version:"{ASSET_PROTOCOL_VERSION}"}},"*",[channel.port2]);
}});
}}
window.addEventListener("message",function(event){{
if(!frame||event.source!==frame.contentWindow)return;
if(!initialized)return;
const data=event.data;
if(data&&data.type==="agent_artifacts_ack"&&data.challenge===CHALLENGE&&activePort){{
activePort.postMessage({{type:"host_ready",protocol_version:"{ASSET_PROTOCOL_VERSION}"}});
}}
}});
}})();"#
    )
}

fn is_safe_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    !rest.is_empty()
        && !rest
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '"' | '\'' | '<' | '>' | '/'))
}

fn sha256_csp_hash(content: &str) -> String {
    let normalized = content.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
    format!("'sha256-{}'", BASE64_STANDARD.encode(digest))
}

/// Strips any `#...` URL fragment containing a capability key parameter (`k=` or `%6b=`,
/// case-insensitive, ignoring Unicode control characters such as `\t`, `\n`, `\r`, `\u{0007}`,
/// `\u{0085}` as well as literal escape sequences `\t`, `\n`, `\r`, `\u{...}`, `\uXXXX`)
/// across space-delimited tokens in `input`.
///
/// Handles `#k=...`, `#x#k=...`, `#?k=...`, `#/v?k=...`, `#a&k=...`, `#%6b=...`, `#%3Fk=...`,
/// `#!k=...`, `#a,k=...`, `#k\u{0007}=...`, `#k\t=...`, `#\nk=...`, `#k\u{0085}=...`, and
/// multiple URLs within a single string.
pub fn redact_capability_fragment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        if ch == ' ' {
            out.push(ch);
            continue;
        }
        let start = idx;
        let mut end = idx + ch.len_utf8();
        while let Some(&(next_idx, next_ch)) = chars.peek() {
            if next_ch == ' ' {
                break;
            }
            end = next_idx + next_ch.len_utf8();
            chars.next();
        }
        let token = &input[start..end];
        out.push_str(&redact_single_token(token));
    }

    out
}

fn redact_single_token(token: &str) -> String {
    let Some((base, fragment)) = token.split_once('#') else {
        return token.to_string();
    };
    let unescaped = strip_literal_escapes(fragment);
    let filtered: String = unescaped
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .to_ascii_lowercase();
    let decoded = decode_percent_ascii(&filtered);
    if contains_capability_key_param(&decoded) {
        base.to_string()
    } else {
        token.to_string()
    }
}

/// Strips literal backslash escape sequences commonly emitted by `Debug` or JSON formatters
/// (`\t`, `\n`, `\r`, `\u{...}`, `\uXXXX`) before capability fragment matching.
fn strip_literal_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some('t' | 'n' | 'r') => {
                    chars.next();
                    continue;
                }
                Some('u') => {
                    let mut lookahead = chars.clone();
                    lookahead.next(); // consume 'u'
                    if lookahead.peek() == Some(&'{') {
                        lookahead.next(); // consume '{'
                        let mut hex_count = 0usize;
                        let mut closed = false;
                        for next in lookahead.by_ref() {
                            if next == '}' {
                                closed = hex_count > 0;
                                break;
                            }
                            if next.is_ascii_hexdigit() {
                                hex_count += 1;
                            } else {
                                break;
                            }
                        }
                        if closed {
                            chars = lookahead;
                            continue;
                        }
                    } else {
                        let mut hex_count = 0usize;
                        for _ in 0..4 {
                            match lookahead.next() {
                                Some(h) if h.is_ascii_hexdigit() => hex_count += 1,
                                _ => break,
                            }
                        }
                        if hex_count == 4 {
                            chars = lookahead;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(ch);
    }
    out
}

/// Decodes valid `%XX` percent-encoded ASCII bytes to lowercase characters for boundary checks.
fn decode_percent_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded.is_ascii() {
                    let ch = (decoded as char).to_ascii_lowercase();
                    if !ch.is_control() {
                        out.push(ch);
                    }
                    i += 3;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contains_capability_key_param(fragment_lower: &str) -> bool {
    if fragment_lower.starts_with("k=") {
        return true;
    }
    let chars: Vec<char> = fragment_lower.chars().collect();
    chars
        .windows(3)
        .any(|win| !win[0].is_alphanumeric() && win[1] == 'k' && win[2] == '=')
}

/// Recursively strips capability secret fragments from BOTH object keys and string values
/// across a JSON value tree.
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
            let mut new_map = Map::with_capacity(map.len());
            let old = std::mem::take(map);
            for (mut k, mut v) in old {
                if k.contains('#') {
                    k = redact_capability_fragment(&k);
                }
                redact_json_value(&mut v);
                new_map.insert(k, v);
            }
            *map = new_map;
        }
        _ => {}
    }
}

/// Removes ANSI escape sequences and non-printable ASCII control characters for safe
/// terminal output.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip CSI sequence ESC [ ... final_byte
            if let Some(&'[') = chars.peek() {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() && !matches!(ch, '\n' | '\t') {
            continue;
        }
        out.push(ch);
    }
    out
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
    use serde_json::json;

    #[test]
    fn builds_strict_csp_with_sandbox_and_hashes() {
        let csp = build_strict_csp(
            &["'sha256-abc123=='".to_string()],
            &["def456==".to_string()],
        );
        assert!(csp.starts_with("sandbox allow-scripts;"));
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("script-src 'sha256-abc123=='"));
        assert!(csp.contains("style-src 'sha256-def456=='"));
        assert!(csp.contains("connect-src 'none'"));
    }

    #[test]
    fn builds_strict_csp_with_none_when_empty() {
        let csp = build_strict_csp(&[], &[]);
        assert!(csp.contains("sandbox allow-scripts;"));
        assert!(csp.contains("script-src 'none'"));
        assert!(csp.contains("style-src 'none'"));
    }

    #[test]
    fn shell_includes_message_channel_challenge_and_exact_csp_hash() {
        let mut policy = SandboxPolicy::strict();
        policy.allow_same_origin = true;
        let shell = build_sandbox_iframe_shell(
            "demo-1",
            "https://viewer.example/artifacts/demo-1#k=supersecret",
            "Demo <Title>",
            &policy,
            &ViewerShellConfig {
                sandbox_origin: Some("https://sandbox.example".to_string()),
            },
        );
        assert!(shell.html.contains(r#"sandbox="allow-scripts""#));
        assert!(!shell.html.contains("allow-same-origin"));
        assert!(!shell.html.contains("srcdoc"));
        assert!(!shell.html.contains("supersecret"));
        assert!(shell.html.contains("Demo &lt;Title&gt;"));
        assert!(shell.html.contains("event.source!==frame.contentWindow"));
        assert!(shell
            .html
            .contains("if(initialized||!frame.contentWindow)return;"));
        assert!(shell.html.contains("agent_artifacts_init"));
        assert!(shell.html.contains("res.arrayBuffer()"));
        assert!(shell.html.contains("if(res.status!==206)"));
        assert!(shell
            .html
            .contains("if(buf.byteLength>MAX_RANGE||buf.byteLength!==expectedLen)"));
        assert!(shell
            .html
            .contains("if((end-start+1)>MAX_RANGE)return false;"));
        assert!(shell.html.contains(&shell.frame_challenge));
        assert!(shell.csp.contains("frame-src https://sandbox.example"));
        assert!(shell.csp.contains("script-src 'sha256-"));
    }

    #[test]
    fn redacts_all_capability_fragment_variants() {
        for input in [
            "https://example.org/a/1#k=secret123",
            "https://example.org/a/1#x#k=secret123",
            "https://example.org/a/1#?k=secret123",
            "https://example.org/a/1#/v?k=secret123",
            "https://example.org/a/1#%6b=secret123",
            "https://example.org/a/1#%6B=secret123",
            "https://example.org/a/1#foo=bar&k=secret123",
            "https://example.org/a/1#k\u{0007}=secret123",
            "https://example.org/a/1#k\t=secret123",
            "https://example.org/a/1#\nk=secret123",
            "https://example.org/a/1#k\\t=secret123",
            "https://example.org/a/1#k\\n=secret123",
            "https://example.org/a/1#k\\u{7}=secret123",
            "https://example.org/a/1#k\\u0007=secret123",
            "https://example.org/a/1#!k=secret123",
            "https://example.org/a/1#a,k=secret123",
            "https://example.org/a/1#%3Fk=secret123",
            "https://example.org/a/1#k\u{0085}=secret123",
        ] {
            let out = redact_capability_fragment(input);
            assert_eq!(out, "https://example.org/a/1", "failed for {input}");
        }
        assert_eq!(
            redact_capability_fragment("Notes #1\nrisk=low"),
            "Notes #1\nrisk=low"
        );
        let multi = "see https://a.example/x#k=one and https://b.example/y#%6b=two end";
        assert_eq!(
            redact_capability_fragment(multi),
            "see https://a.example/x and https://b.example/y end"
        );
        assert_eq!(
            redact_capability_fragment("https://example.org/a/1#section-2"),
            "https://example.org/a/1#section-2"
        );
    }

    #[test]
    fn redacts_json_keys_and_values() {
        let mut val = json!({
            "https://a.example/#k=keysecret": "ok https://b.example/#%6b=valsecret",
            "nested": [
                "https://c.example/#x#k=arrsecret",
                "https://d.example/#k\u{0007}=bellsecret",
                "https://e.example/#k\t=tabsecret",
                "https://f.example/#\nk=nlsecret"
            ]
        });
        redact_json_value(&mut val);
        let s = serde_json::to_string(&val).expect("json");
        assert!(!s.contains("keysecret"));
        assert!(!s.contains("valsecret"));
        assert!(!s.contains("arrsecret"));
        assert!(!s.contains("bellsecret"));
        assert!(!s.contains("tabsecret"));
        assert!(!s.contains("nlsecret"));
    }

    #[test]
    fn encodes_url_path_segments() {
        assert_eq!(
            encode_url_path_segments("dir name/café.html"),
            "dir%20name/caf%C3%A9.html"
        );
    }

    #[test]
    fn sanitizes_terminal_escape_sequences() {
        assert_eq!(sanitize_terminal_text("ok\x1b[31mred\x1b[0m\x07"), "okred");
    }
}
