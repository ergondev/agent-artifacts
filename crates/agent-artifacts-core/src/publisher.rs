use std::fmt;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use reqwest::blocking::{Client, Response};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tar::{Builder as TarBuilder, Header as TarHeader};

use crate::error::PublishError;
use crate::manifest::{ArtifactReference, ARTIFACT_REFERENCE_SCHEMA_VERSION};
use crate::store::{ArtifactBlobStore, LocalFsBlobStore};
use crate::verifier::{
    open_no_follow, resolve_no_symlink_components, sha256_hex, strip_trailing_slashes,
    validate_and_normalize_posix_path, ArtifactBundleVerifier, VerificationLimits,
    VerificationReport,
};
use crate::viewer::{encode_url_path_segments, redact_capability_fragment, sanitize_terminal_text};

pub const HEADER_ARTIFACT_DIGEST: &str = "x-artifact-digest";
pub const HEADER_ARTIFACT_SLUG: &str = "x-artifact-slug";
pub const HEADER_S3_META_SHA256: &str = "x-amz-meta-sha256";
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 120;
const MAX_HTTP_RESPONSE_BYTES: u64 = 1024 * 1024;
const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 60;
const MAX_HOOK_OUTPUT_BYTES: u64 = 64 * 1024;

/// Upload mode for [`HttpPublishTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpTargetFormat {
    /// Pack the verified bundle into a deterministic `.tar.gz` and send to `/v1/publish` or `/v1/bundles/<slug>`.
    #[default]
    Bundle,
    /// Upload each verified file (plus `artifact-manifest.json`) individually via `PUT <base>/<slug>/<relpath>`.
    Files,
}

/// Per-publish request metadata passed to an [`ArtifactPublishTarget`].
#[derive(Debug, Clone, Default)]
pub struct PublishRequest {
    pub slug: Option<String>,
}

/// Receipt returned after verifying and publishing a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishReceipt {
    pub artifact_id: String,
    pub bundle_digest: String,
    pub location: String,
    pub reference: ArtifactReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_format: Option<HttpTargetFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_stdout: Option<String>,
}

/// Pluggable publish target interface. Implementations MUST verify the bundle via
/// [`ArtifactBundleVerifier`] before publishing.
pub trait ArtifactPublishTarget: Send + Sync {
    fn name(&self) -> &str;
    fn publish(
        &self,
        bundle_dir: &Path,
        request: &PublishRequest,
    ) -> Result<PublishReceipt, PublishError>;
}

/// Verifies `bundle_dir` and returns its canonical path alongside the [`VerificationReport`].
fn verify_for_publish(bundle_dir: &Path) -> Result<(PathBuf, VerificationReport), PublishError> {
    let stripped = strip_trailing_slashes(bundle_dir);
    let report = ArtifactBundleVerifier::new().verify_dir(&stripped)?;
    let canonical = fs::canonicalize(&stripped)?;
    Ok((canonical, report))
}

/// Validates a publish slug against traversal, absolute paths, backslashes, query/fragment, and non-NFC text.
pub fn validate_slug(raw: &str) -> Result<String, PublishError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains(char::is_whitespace)
    {
        return Err(PublishError::InvalidSlug(trimmed.to_string()));
    }
    validate_and_normalize_posix_path(trimmed)
        .map_err(|_| PublishError::InvalidSlug(trimmed.to_string()))
}

/// Redacts both `#k=` capability fragments and an optional raw bearer token from text.
pub fn redact_publish_text(input: &str, token: Option<&str>) -> String {
    let mut out = redact_capability_fragment(input);
    if let Some(tok) = token {
        if !tok.is_empty() {
            out = out.replace(tok, "[REDACTED]");
        }
    }
    out
}

/// Validates an HTTP publish endpoint URL: allows `https://` for any host and `http://`
/// strictly for loopback hosts (`127.0.0.1`, `localhost`, `[::1]`). Rejects fragments,
/// userinfo credentials, and query strings.
pub fn validate_http_endpoint(raw_url: &str) -> Result<Url, PublishError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| PublishError::InvalidTarget(format!("invalid URL: {e}")))?;

    if !parsed.fragment().unwrap_or("").is_empty() {
        return Err(PublishError::InvalidTarget(
            "publish target URL must not contain a fragment".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PublishError::InvalidTarget(
            "publish target URL must not contain userinfo credentials".to_string(),
        ));
    }
    if parsed.query().is_some() {
        return Err(PublishError::InvalidTarget(
            "publish target URL must not contain a query string".to_string(),
        ));
    }

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_loopback_host(&parsed) {
                return Err(PublishError::InsecureTransport(format!(
                    "plain HTTP publish target is only allowed for loopback hosts: {}",
                    parsed.host_str().unwrap_or("<missing-host>")
                )));
            }
        }
        other => {
            return Err(PublishError::InvalidTarget(format!(
                "unsupported publish URL scheme '{other}' (expected https, loopback http, or file)"
            )));
        }
    }
    Ok(parsed)
}

/// Returns a normalized origin key (`scheme://host:port`) for origin-equality checks.
pub fn url_origin_key(url: &Url) -> Option<String> {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some(format!("{scheme}://{host}:{port}"))
}

fn read_verified_file(
    root: &Path,
    rel_path: &str,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<Vec<u8>, PublishError> {
    let full_path = resolve_no_symlink_components(root, rel_path)?;
    let f = open_no_follow(&full_path)?;
    if !f.metadata()?.is_file() {
        return Err(PublishError::InvalidTarget(format!(
            "refusing to read non-regular file '{rel_path}'"
        )));
    }
    let mut content = Vec::new();
    f.take(expected_size.saturating_add(1))
        .read_to_end(&mut content)?;
    if content.len() as u64 != expected_size {
        return Err(PublishError::InvalidTarget(format!(
            "file '{rel_path}' size changed after verification (expected {expected_size}, got {})",
            content.len()
        )));
    }
    let actual_sha = sha256_hex(&content);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(PublishError::InvalidTarget(format!(
            "file '{rel_path}' sha256 changed after verification"
        )));
    }
    Ok(content)
}

fn read_response_bounded(resp: Response, max_bytes: u64) -> Result<String, PublishError> {
    let mut buf = Vec::new();
    resp.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(PublishError::HttpClient(format!(
            "response body exceeded maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn is_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if lower == "localhost" {
        return true;
    }
    lower
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Packs a verified bundle directory into a deterministic `.tar.gz` archive
/// (sorted paths, zeroed mtime/uid/gid/mode/username/groupname, no symlinks).
pub fn pack_deterministic_tar_gz(
    bundle_dir: &Path,
    report: &VerificationReport,
) -> Result<Vec<u8>, PublishError> {
    let stripped = strip_trailing_slashes(bundle_dir);
    let mut files = report.files.clone();
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let gz_buf: Vec<u8> = Vec::new();
    let gz_writer: GzEncoder<Vec<u8>> = GzBuilder::new()
        .mtime(0)
        .write(gz_buf, Compression::default());
    let mut tar_builder = TarBuilder::new(gz_writer);

    for file_meta in &files {
        let safe_rel = validate_and_normalize_posix_path(&file_meta.path)
            .map_err(PublishError::Verification)?;
        let content = read_verified_file(
            &stripped,
            &safe_rel,
            file_meta.size_bytes,
            &file_meta.sha256,
        )?;

        let mut header = TarHeader::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_username("").ok();
        header.set_groupname("").ok();
        header.set_cksum();

        tar_builder.append_data(&mut header, &safe_rel, content.as_slice())?;
    }

    let gz_encoder = tar_builder.into_inner()?;
    let bytes = gz_encoder.finish()?;
    Ok(bytes)
}

/// Built-in publish target storing verified bundles inside a [`LocalFsBlobStore`].
#[derive(Debug, Clone)]
pub struct LocalStorePublishTarget {
    store_dir: PathBuf,
    max_bytes: u64,
}

impl LocalStorePublishTarget {
    pub fn new(store_dir: impl Into<PathBuf>) -> Self {
        Self {
            store_dir: store_dir.into(),
            max_bytes: VerificationLimits::default().max_total_bytes,
        }
    }

    pub fn from_file_uri(uri: &str) -> Result<Self, PublishError> {
        let rest = uri
            .strip_prefix("file://")
            .ok_or_else(|| PublishError::InvalidTarget("expected file:// URI".to_string()))?;
        if rest.is_empty() {
            return Err(PublishError::InvalidTarget(
                "file:// URI must specify a store directory path".to_string(),
            ));
        }
        Ok(Self::new(PathBuf::from(rest)))
    }

    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

impl ArtifactPublishTarget for LocalStorePublishTarget {
    fn name(&self) -> &str {
        "local-store"
    }

    fn publish(
        &self,
        bundle_dir: &Path,
        request: &PublishRequest,
    ) -> Result<PublishReceipt, PublishError> {
        if let Some(ref raw_slug) = request.slug {
            validate_slug(raw_slug)?;
        }
        let (canonical_dir, report) = verify_for_publish(bundle_dir)?;
        let store = LocalFsBlobStore::open(&self.store_dir)?;
        let stored = store.put_verified(&report, &canonical_dir, self.max_bytes)?;

        let canonical_store = fs::canonicalize(&self.store_dir).unwrap_or(self.store_dir.clone());
        let location = format!("file://{}/{}", canonical_store.display(), stored.key);

        let reference = ArtifactReference {
            schema_version: ARTIFACT_REFERENCE_SCHEMA_VERSION.to_string(),
            id: report.manifest.id.clone(),
            digest: report.bundle_sha256.clone(),
            blob_key: Some(stored.key.to_string()),
            entry: report.entry.clone(),
            title: report.manifest.title.clone(),
            kind: report.manifest.kind,
            size_bytes: stored.total_bytes,
            url: Some(location.clone()),
        }
        .sanitized();

        Ok(PublishReceipt {
            artifact_id: report.manifest.id.to_string(),
            bundle_digest: report.bundle_sha256,
            location,
            reference,
            target_format: None,
            command_stdout: None,
        })
    }
}

/// Built-in HTTP/HTTPS publish target supporting deterministic `.tar.gz` bundle uploads
/// (`bundle` format) and S3-compatible per-file `PUT` uploads (`files` format).
#[derive(Clone)]
pub struct HttpPublishTarget {
    base_url: Url,
    token: Option<String>,
    format: HttpTargetFormat,
    client: Client,
}

impl fmt::Debug for HttpPublishTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpPublishTarget")
            .field(
                "base_url",
                &redact_capability_fragment(self.base_url.as_str()),
            )
            .field("has_token", &self.token.is_some())
            .field("format", &self.format)
            .finish()
    }
}

impl HttpPublishTarget {
    pub fn new(
        base_url: &str,
        token: Option<String>,
        format: HttpTargetFormat,
    ) -> Result<Self, PublishError> {
        let parsed = validate_http_endpoint(base_url)?;
        let token = token.filter(|t| !t.trim().is_empty());
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS))
            // M1: disable redirects so a 3xx response cannot redirect to plain HTTP or another host.
            .redirect(RedirectPolicy::none());
        // L7: bypass system proxies for loopback HTTP endpoints.
        if is_loopback_host(&parsed) {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| {
            PublishError::HttpClient(redact_publish_text(&e.to_string(), token.as_deref()))
        })?;
        Ok(Self {
            base_url: parsed,
            token,
            format,
            client,
        })
    }

    fn publish_bundle_archive(
        &self,
        canonical_dir: &Path,
        report: &VerificationReport,
        slug: Option<&str>,
    ) -> Result<PublishReceipt, PublishError> {
        let archive = pack_deterministic_tar_gz(canonical_dir, report)?;
        let digest_header = format!("sha256:{}", report.bundle_sha256);
        let base = self.base_url.as_str().trim_end_matches('/');

        let (method_is_put, endpoint) = if let Some(s) = slug {
            (
                true,
                format!("{base}/v1/bundles/{}", encode_url_path_segments(s)),
            )
        } else {
            (false, format!("{base}/v1/publish"))
        };

        let mut req_builder = if method_is_put {
            self.client.put(&endpoint)
        } else {
            self.client.post(&endpoint)
        };

        req_builder = req_builder
            .header(CONTENT_TYPE, "application/gzip")
            .header(HEADER_ARTIFACT_DIGEST, &digest_header);

        if let Some(s) = slug {
            req_builder = req_builder.header(HEADER_ARTIFACT_SLUG, s);
        }
        if let Some(ref tok) = self.token {
            req_builder = req_builder.header(AUTHORIZATION, format!("Bearer {tok}"));
        }

        let resp = req_builder.body(archive).send().map_err(|e| {
            PublishError::HttpClient(redact_publish_text(&e.to_string(), self.token.as_deref()))
        })?;

        let status = resp.status();
        let body_text = read_response_bounded(resp, MAX_HTTP_RESPONSE_BYTES)?;
        if status.is_redirection() {
            return Err(PublishError::HttpFailed {
                status: status.as_u16(),
                message: "HTTP redirects are not allowed for publish targets".to_string(),
            });
        }
        if !status.is_success() {
            return Err(PublishError::HttpFailed {
                status: status.as_u16(),
                message: sanitize_terminal_text(&redact_publish_text(
                    &body_text,
                    self.token.as_deref(),
                )),
            });
        }

        self.receipt_from_bundle_response(report, &endpoint, status, &body_text)
    }

    fn receipt_from_bundle_response(
        &self,
        report: &VerificationReport,
        endpoint: &str,
        _status: StatusCode,
        body_text: &str,
    ) -> Result<PublishReceipt, PublishError> {
        let parsed: Value = if body_text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body_text).map_err(|e| {
                PublishError::HttpClient(redact_publish_text(
                    &format!("invalid JSON response from publish endpoint: {e}"),
                    self.token.as_deref(),
                ))
            })?
        };

        let location = if let Some(raw_url) = parsed.get("url").and_then(Value::as_str) {
            if raw_url.chars().any(char::is_control) {
                return Err(PublishError::HttpClient(
                    "server returned publish URL containing control characters".to_string(),
                ));
            }
            if raw_url.contains('\\') {
                return Err(PublishError::HttpClient(
                    "server returned publish URL containing backslash".to_string(),
                ));
            }
            if let Some((_, after_scheme)) = raw_url.split_once("://") {
                let authority = after_scheme
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or(after_scheme);
                if authority.contains('@') {
                    return Err(PublishError::HttpClient(
                        "server returned publish URL with embedded credentials".to_string(),
                    ));
                }
            }
            let sanitized =
                sanitize_terminal_text(&redact_publish_text(raw_url, self.token.as_deref()));
            let parsed_url = Url::parse(&sanitized).map_err(|_| {
                PublishError::HttpClient("server returned invalid publish URL".to_string())
            })?;
            if !matches!(parsed_url.scheme(), "http" | "https") {
                return Err(PublishError::HttpClient(
                    "server returned publish URL with disallowed scheme".to_string(),
                ));
            }
            if parsed_url.scheme() == "http" && !is_loopback_host(&parsed_url) {
                return Err(PublishError::HttpClient(
                    "server returned non-loopback plain HTTP publish URL".to_string(),
                ));
            }
            if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
                return Err(PublishError::HttpClient(
                    "server returned publish URL with embedded credentials".to_string(),
                ));
            }
            sanitize_terminal_text(&redact_publish_text(
                parsed_url.as_str(),
                self.token.as_deref(),
            ))
        } else {
            sanitize_terminal_text(&redact_publish_text(endpoint, self.token.as_deref()))
        };

        // L1: verify any server-returned digest against the locally verified digest; never overwrite it.
        if let Some(server_digest) = parsed.get("bundleDigest").and_then(Value::as_str) {
            let trimmed = server_digest
                .strip_prefix("sha256:")
                .unwrap_or(server_digest);
            if !trimmed.eq_ignore_ascii_case(&report.bundle_sha256) {
                return Err(PublishError::HttpClient(
                    "server returned bundleDigest that does not match locally verified digest"
                        .to_string(),
                ));
            }
        }

        // L-2: verify any server-returned reference matches all locally verified bundle metadata,
        // and always construct the returned reference strictly from local verified fields + sanitized URL.
        if let Some(ref_val) = parsed.get("reference") {
            if let Ok(r) = serde_json::from_value::<ArtifactReference>(ref_val.clone()) {
                let ref_digest = r.digest.strip_prefix("sha256:").unwrap_or(&r.digest);
                if r.id != report.manifest.id
                    || !ref_digest.eq_ignore_ascii_case(&report.bundle_sha256)
                    || r.entry != report.entry
                    || r.title != report.manifest.title
                    || r.size_bytes != report.total_bytes
                    || r.kind != report.manifest.kind
                {
                    return Err(PublishError::HttpClient(
                        "server returned reference that does not match locally verified bundle metadata"
                            .to_string(),
                    ));
                }
            }
        }
        let reference = default_reference(report, &location);

        Ok(PublishReceipt {
            artifact_id: report.manifest.id.to_string(),
            bundle_digest: report.bundle_sha256.clone(),
            location,
            reference,
            target_format: Some(HttpTargetFormat::Bundle),
            command_stdout: None,
        })
    }

    fn publish_individual_files(
        &self,
        canonical_dir: &Path,
        report: &VerificationReport,
        slug: Option<&str>,
    ) -> Result<PublishReceipt, PublishError> {
        let effective_slug = match slug {
            Some(s) => s.to_string(),
            None => validate_slug(report.manifest.id.as_str())?,
        };
        let encoded_slug = encode_url_path_segments(&effective_slug);
        let base = self.base_url.as_str().trim_end_matches('/');

        let mut files = report.files.clone();
        files.sort_by(|a, b| a.path.cmp(&b.path));

        for file_meta in &files {
            let safe_rel = validate_and_normalize_posix_path(&file_meta.path)
                .map_err(PublishError::Verification)?;
            let bytes = read_verified_file(
                canonical_dir,
                &safe_rel,
                file_meta.size_bytes,
                &file_meta.sha256,
            )?;

            let url = format!(
                "{base}/{encoded_slug}/{}",
                encode_url_path_segments(&safe_rel)
            );
            let content_type = if file_meta.media_type == "text/html" {
                "text/html; charset=utf-8"
            } else {
                file_meta.media_type.as_str()
            };
            let mut req_builder = self
                .client
                .put(&url)
                .header(CONTENT_TYPE, content_type)
                .header(HEADER_S3_META_SHA256, &file_meta.sha256);

            if let Some(ref tok) = self.token {
                req_builder = req_builder.header(AUTHORIZATION, format!("Bearer {tok}"));
            }

            let resp = req_builder.body(bytes).send().map_err(|e| {
                PublishError::HttpClient(redact_publish_text(&e.to_string(), self.token.as_deref()))
            })?;

            let status = resp.status();
            if status.is_redirection() {
                return Err(PublishError::HttpFailed {
                    status: status.as_u16(),
                    message: format!("HTTP redirect rejected while uploading '{safe_rel}'"),
                });
            }
            if !status.is_success() {
                let body = read_response_bounded(resp, MAX_HTTP_RESPONSE_BYTES).unwrap_or_default();
                return Err(PublishError::HttpFailed {
                    status: status.as_u16(),
                    message: sanitize_terminal_text(&redact_publish_text(
                        &format!("failed uploading '{safe_rel}': {body}"),
                        self.token.as_deref(),
                    )),
                });
            }
        }

        let location = redact_publish_text(
            &format!(
                "{base}/{encoded_slug}/{}",
                encode_url_path_segments(&report.entry)
            ),
            self.token.as_deref(),
        );
        let reference = default_reference(report, &location);

        Ok(PublishReceipt {
            artifact_id: report.manifest.id.to_string(),
            bundle_digest: report.bundle_sha256.clone(),
            location,
            reference,
            target_format: Some(HttpTargetFormat::Files),
            command_stdout: None,
        })
    }
}

impl ArtifactPublishTarget for HttpPublishTarget {
    fn name(&self) -> &str {
        match self.format {
            HttpTargetFormat::Bundle => "http-bundle",
            HttpTargetFormat::Files => "http-files",
        }
    }

    fn publish(
        &self,
        bundle_dir: &Path,
        request: &PublishRequest,
    ) -> Result<PublishReceipt, PublishError> {
        let _ = validate_http_endpoint(self.base_url.as_str())?;
        let slug = match request.slug.as_deref() {
            Some(raw) => Some(validate_slug(raw)?),
            None => None,
        };
        let (canonical_dir, report) = verify_for_publish(bundle_dir)?;

        match self.format {
            HttpTargetFormat::Bundle => {
                self.publish_bundle_archive(&canonical_dir, &report, slug.as_deref())
            }
            HttpTargetFormat::Files => {
                self.publish_individual_files(&canonical_dir, &report, slug.as_deref())
            }
        }
    }
}

/// Built-in publish target that executes a host-configured binary directly (no shell)
/// after verifying the bundle, passing verified metadata through environment variables.
#[derive(Debug, Clone)]
pub struct CommandPublishTarget {
    executable: PathBuf,
    timeout: Duration,
}

impl CommandPublishTarget {
    pub fn new(executable: impl Into<PathBuf>) -> Result<Self, PublishError> {
        let path = executable.into();
        let raw = path.to_string_lossy();
        if raw.trim().is_empty() {
            return Err(PublishError::InvalidTarget(
                "publish command executable path must not be empty".to_string(),
            ));
        }
        Ok(Self {
            executable: path,
            timeout: Duration::from_secs(DEFAULT_HOOK_TIMEOUT_SECS),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

fn read_pipe_bounded<R: Read + Send + 'static>(pipe: Option<R>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut r) = pipe {
            let cap = MAX_HOOK_OUTPUT_BYTES as usize;
            let mut chunk = [0u8; 8192];
            while let Ok(n) = r.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if kept.len() < cap {
                    let remaining = cap - kept.len();
                    let take = n.min(remaining);
                    kept.extend_from_slice(&chunk[..take]);
                }
            }
        }
        let _ = tx.send(kept);
    });
    rx
}

impl ArtifactPublishTarget for CommandPublishTarget {
    fn name(&self) -> &str {
        "command"
    }

    fn publish(
        &self,
        bundle_dir: &Path,
        request: &PublishRequest,
    ) -> Result<PublishReceipt, PublishError> {
        let slug = match request.slug.as_deref() {
            Some(raw) => Some(validate_slug(raw)?),
            None => None,
        };
        let (canonical_dir, report) = verify_for_publish(bundle_dir)?;
        let parent_token = std::env::var("AGENT_ARTIFACTS_PUBLISH_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());

        let mut cmd = Command::new(&self.executable);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // L3: never leak the HTTP publish token into arbitrary hook processes.
            .env_remove("AGENT_ARTIFACTS_PUBLISH_TOKEN")
            .env("AGENT_ARTIFACTS_BUNDLE_DIR", &canonical_dir)
            .env(
                "AGENT_ARTIFACTS_BUNDLE_DIGEST",
                format!("sha256:{}", report.bundle_sha256),
            )
            .env("AGENT_ARTIFACTS_ARTIFACT_ID", report.manifest.id.as_str());
        match slug.as_deref() {
            Some(s) => {
                cmd.env("AGENT_ARTIFACTS_SLUG", s);
            }
            None => {
                cmd.env_remove("AGENT_ARTIFACTS_SLUG");
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|e| {
            PublishError::CommandFailed(sanitize_terminal_text(&redact_publish_text(
                &format!("failed to execute publish hook: {e}"),
                parent_token.as_deref(),
            )))
        })?;
        let child_pid = child.id();

        let stdout_rx = read_pipe_bounded(child.stdout.take());
        let stderr_rx = read_pipe_bounded(child.stderr.take());

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        #[cfg(unix)]
                        {
                            unsafe {
                                libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
                            }
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_rx.recv_timeout(Duration::from_millis(200));
                        let _ = stderr_rx.recv_timeout(Duration::from_millis(200));
                        return Err(PublishError::CommandFailed(format!(
                            "publish hook timed out after {:?}",
                            self.timeout
                        )));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    #[cfg(unix)]
                    {
                        unsafe {
                            libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PublishError::CommandFailed(format!(
                        "failed waiting on publish hook: {e}"
                    )));
                }
            }
        };

        let stdout_bytes = stdout_rx
            .recv_timeout(Duration::from_millis(200))
            .unwrap_or_default();
        let stderr_bytes = stderr_rx
            .recv_timeout(Duration::from_millis(200))
            .unwrap_or_default();
        let stdout = sanitize_terminal_text(&redact_publish_text(
            &String::from_utf8_lossy(&stdout_bytes),
            parent_token.as_deref(),
        ));
        let stderr = sanitize_terminal_text(&redact_publish_text(
            &String::from_utf8_lossy(&stderr_bytes),
            parent_token.as_deref(),
        ));

        if !status.success() {
            let code = status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string());
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(PublishError::CommandFailed(format!(
                "exit {code}: {detail}"
            )));
        }

        let location = if let Some(s) = slug.as_deref() {
            format!("cmd://{}/{}", report.manifest.id, s)
        } else {
            format!("cmd://{}", report.manifest.id)
        };
        let reference = default_reference(&report, &location);

        let trimmed_stdout = stdout.trim();
        Ok(PublishReceipt {
            artifact_id: report.manifest.id.to_string(),
            bundle_digest: report.bundle_sha256,
            location,
            reference,
            target_format: None,
            command_stdout: if trimmed_stdout.is_empty() {
                None
            } else {
                Some(trimmed_stdout.to_string())
            },
        })
    }
}

fn default_reference(report: &VerificationReport, url: &str) -> ArtifactReference {
    ArtifactReference {
        schema_version: ARTIFACT_REFERENCE_SCHEMA_VERSION.to_string(),
        id: report.manifest.id.clone(),
        digest: report.bundle_sha256.clone(),
        blob_key: None,
        entry: report.entry.clone(),
        title: report.manifest.title.clone(),
        kind: report.manifest.kind,
        size_bytes: report.total_bytes,
        url: Some(url.to_string()),
    }
    .sanitized()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::{BundleBuildOptions, BundleBuilder};
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use tempfile::tempdir;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    fn spawn_mock_server(
        status_line: &'static str,
        response_body: &'static str,
        expected_requests: usize,
    ) -> (
        String,
        Arc<Mutex<Vec<RecordedRequest>>>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);

        let handle = thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut tmp).expect("read");
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos + 4);
                    }
                };
                let Some(head_end) = header_end else {
                    continue;
                };
                let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let mut lines = head_str.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();

                let mut headers = BTreeMap::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if key == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.insert(key, val);
                    }
                }

                let mut body = buf[head_end..].to_vec();
                while body.len() < content_len {
                    let n = stream.read(&mut tmp).expect("read body");
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(content_len);

                rec_clone.lock().expect("lock").push(RecordedRequest {
                    method,
                    path,
                    headers,
                    body,
                });

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        (format!("http://{addr}"), recorded, handle)
    }

    fn make_sample_bundle(dir: &Path) -> PathBuf {
        let src = dir.join("src");
        let out = dir.join("dist");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(
            src.join("index.html"),
            r#"<!doctype html><html><head><link rel="stylesheet" href="./assets/artifact-theme.css"></head><body>ok</body></html>"#,
        )
        .expect("write html");
        let mut opts = BundleBuildOptions::new(&src, &out);
        opts.id = Some("sample-bundle".to_string());
        opts.title = Some("Sample Bundle".to_string());
        BundleBuilder::new().build(&opts).expect("build");
        out
    }

    #[test]
    fn rejects_non_loopback_plain_http() {
        let err =
            HttpPublishTarget::new("http://example.com/publish", None, HttpTargetFormat::Bundle)
                .expect_err("must reject plain http to non-loopback");
        assert!(matches!(err, PublishError::InsecureTransport(_)));

        assert!(HttpPublishTarget::new(
            "https://example.com/publish",
            None,
            HttpTargetFormat::Bundle
        )
        .is_ok());
        assert!(
            HttpPublishTarget::new("http://127.0.0.1:8080", None, HttpTargetFormat::Bundle).is_ok()
        );
        assert!(
            HttpPublishTarget::new("http://localhost:8080", None, HttpTargetFormat::Bundle).is_ok()
        );
        assert!(
            HttpPublishTarget::new("http://[::1]:8080", None, HttpTargetFormat::Bundle).is_ok()
        );
    }

    #[test]
    fn local_store_publish_verifies_and_stores_bundle() {
        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());
        let store_dir = tmp.path().join("store");

        let target = LocalStorePublishTarget::new(&store_dir);
        let receipt = target
            .publish(&bundle, &PublishRequest::default())
            .expect("publish local");

        assert_eq!(receipt.artifact_id, "sample-bundle");
        assert!(receipt.location.starts_with("file://"));
        assert_eq!(
            receipt.reference.schema_version,
            ARTIFACT_REFERENCE_SCHEMA_VERSION
        );
        assert!(receipt.reference.blob_key.is_some());
    }

    #[test]
    fn http_bundle_publish_sends_deterministic_tar_gz_and_auth_header() {
        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());

        let (base_url, recorded, handle) = spawn_mock_server(
            "200 OK",
            r#"{"url":"https://viewer.example/r/1#k=secret-frag"}"#,
            1,
        );

        let token = "super-secret-bearer-token-123".to_string();
        let target =
            HttpPublishTarget::new(&base_url, Some(token.clone()), HttpTargetFormat::Bundle)
                .expect("target");
        assert!(!format!("{target:?}").contains(&token));

        let receipt = target
            .publish(
                &bundle,
                &PublishRequest {
                    slug: Some("reports/sample".to_string()),
                },
            )
            .expect("publish http bundle");

        handle.join().expect("server thread");

        let reqs = recorded.lock().expect("lock");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "PUT");
        assert_eq!(reqs[0].path, "/v1/bundles/reports/sample");
        assert_eq!(
            reqs[0].headers.get("content-type").map(String::as_str),
            Some("application/gzip")
        );
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer super-secret-bearer-token-123")
        );
        assert!(reqs[0]
            .headers
            .get("x-artifact-digest")
            .map(|d| d.starts_with("sha256:"))
            .unwrap_or(false));
        assert!(!reqs[0].body.is_empty());

        // Ensure #k= fragment was redacted from returned receipt URL.
        assert_eq!(receipt.location, "https://viewer.example/r/1");
        assert!(!receipt.location.contains("secret-frag"));
    }

    #[test]
    fn http_publish_redacts_token_on_error() {
        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());

        let (base_url, _recorded, handle) = spawn_mock_server(
            "401 Unauthorized",
            r#"bad token my-raw-secret-tok and https://x.example/#k=frag-secret"#,
            1,
        );
        let token = "my-raw-secret-tok".to_string();
        let target =
            HttpPublishTarget::new(&base_url, Some(token.clone()), HttpTargetFormat::Bundle)
                .expect("target");
        let err = target
            .publish(&bundle, &PublishRequest::default())
            .expect_err("must fail on 401");
        handle.join().expect("server thread");

        let msg = err.to_string();
        assert!(!msg.contains(&token));
        assert!(!msg.contains("frag-secret"));
        assert!(msg.contains("[REDACTED]"));
    }

    #[test]
    fn http_files_publish_uploads_each_file_with_sha256_header() {
        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());
        let report = ArtifactBundleVerifier::new()
            .verify_dir(&bundle)
            .expect("verify");
        let expected_count = report.files.len();

        let (base_url, recorded, handle) = spawn_mock_server("200 OK", "{}", expected_count);
        let target = HttpPublishTarget::new(
            &base_url,
            Some("tok-files".to_string()),
            HttpTargetFormat::Files,
        )
        .expect("target");

        let receipt = target
            .publish(
                &bundle,
                &PublishRequest {
                    slug: Some("demo/report".to_string()),
                },
            )
            .expect("publish files");
        handle.join().expect("server thread");

        let reqs = recorded.lock().expect("lock");
        assert_eq!(reqs.len(), expected_count);
        assert!(reqs.iter().any(|r| r.path == "/demo/report/index.html"));
        assert!(reqs
            .iter()
            .any(|r| r.path == "/demo/report/artifact-manifest.json"));
        for req in reqs.iter() {
            assert_eq!(req.method, "PUT");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer tok-files")
            );
            assert!(req.headers.contains_key("content-type"));
            assert_eq!(
                req.headers.get("x-amz-meta-sha256").map(String::len),
                Some(64)
            );
        }
        assert_eq!(receipt.target_format, Some(HttpTargetFormat::Files));
        assert!(receipt.location.ends_with("/demo/report/index.html"));
    }

    #[test]
    fn http_files_publish_rejects_traversal_slug() {
        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());
        let target = HttpPublishTarget::new("http://127.0.0.1:1", None, HttpTargetFormat::Files)
            .expect("target");
        let err = target
            .publish(
                &bundle,
                &PublishRequest {
                    slug: Some("../escape".to_string()),
                },
            )
            .expect_err("traversal slug");
        assert!(matches!(err, PublishError::InvalidSlug(_)));
    }

    #[test]
    fn deterministic_tar_gz_is_byte_identical_across_runs() {
        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());
        let report = ArtifactBundleVerifier::new()
            .verify_dir(&bundle)
            .expect("verify");
        let a = pack_deterministic_tar_gz(&bundle, &report).expect("pack a");
        let b = pack_deterministic_tar_gz(&bundle, &report).expect("pack b");
        assert_eq!(a, b);
    }

    #[cfg(unix)]
    #[test]
    fn command_publish_hook_runs_only_for_verified_bundle_with_env_vars() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());
        let hook_path = tmp.path().join("hook.sh");
        fs::write(
            &hook_path,
            "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$AGENT_ARTIFACTS_BUNDLE_DIR\" \"$AGENT_ARTIFACTS_BUNDLE_DIGEST\" \"$AGENT_ARTIFACTS_ARTIFACT_ID\" \"$AGENT_ARTIFACTS_SLUG\"\n",
        )
        .expect("write hook");
        let mut perms = fs::metadata(&hook_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).expect("chmod");

        let target = CommandPublishTarget::new(&hook_path).expect("cmd target");
        let receipt = target
            .publish(
                &bundle,
                &PublishRequest {
                    slug: Some("team/demo".to_string()),
                },
            )
            .expect("command publish");

        let out = receipt.command_stdout.expect("stdout");
        let parts: Vec<&str> = out.split('|').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts[1].starts_with("sha256:"));
        assert_eq!(parts[2], "sample-bundle");
        assert_eq!(parts[3], "team/demo");

        // Now break the bundle and confirm the hook is NOT executed.
        let marker = tmp.path().join("ran-on-invalid");
        let hook2 = tmp.path().join("hook2.sh");
        fs::write(&hook2, format!("#!/bin/sh\ntouch '{}'\n", marker.display()))
            .expect("write hook2");
        let mut perms2 = fs::metadata(&hook2).expect("meta2").permissions();
        perms2.set_mode(0o755);
        fs::set_permissions(&hook2, perms2).expect("chmod2");

        fs::write(bundle.join("index.html"), "<html>tampered</html>").expect("tamper");
        let err = CommandPublishTarget::new(&hook2)
            .expect("cmd2")
            .publish(&bundle, &PublishRequest::default())
            .expect_err("must reject invalid bundle");
        assert!(matches!(err, PublishError::Verification(_)));
        assert!(!marker.exists(), "hook must not run on unverified bundle");
    }

    #[test]
    fn http_publish_rejects_userinfo_query_redirects_and_mismatched_digest() {
        assert!(matches!(
            HttpPublishTarget::new(
                "https://user:pass@example.com",
                None,
                HttpTargetFormat::Bundle
            ),
            Err(PublishError::InvalidTarget(_))
        ));
        assert!(matches!(
            HttpPublishTarget::new(
                "https://example.com?foo=bar",
                None,
                HttpTargetFormat::Bundle
            ),
            Err(PublishError::InvalidTarget(_))
        ));

        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());

        let (redir_url, _rec, handle) =
            spawn_mock_server("302 Found", r#"{"url":"http://evil.example/steal"}"#, 1);
        let redir_err = HttpPublishTarget::new(&redir_url, None, HttpTargetFormat::Bundle)
            .expect("target")
            .publish(&bundle, &PublishRequest::default())
            .expect_err("must reject redirect");
        handle.join().expect("server thread");
        assert!(matches!(
            redir_err,
            PublishError::HttpFailed { status: 302, .. }
        ));

        let (mismatch_url, _rec2, handle2) = spawn_mock_server(
            "200 OK",
            r#"{"url":"https://viewer.example/r/1","bundleDigest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#,
            1,
        );
        let mismatch_err = HttpPublishTarget::new(&mismatch_url, None, HttpTargetFormat::Bundle)
            .expect("target")
            .publish(&bundle, &PublishRequest::default())
            .expect_err("must reject mismatched server digest");
        handle2.join().expect("server thread");
        assert!(matches!(mismatch_err, PublishError::HttpClient(_)));

        let (userinfo_resp_url, _rec3, handle3) = spawn_mock_server(
            "200 OK",
            r#"{"url":"https://ok.example@evil.example/steal"}"#,
            1,
        );
        let userinfo_err =
            HttpPublishTarget::new(&userinfo_resp_url, None, HttpTargetFormat::Bundle)
                .expect("target")
                .publish(&bundle, &PublishRequest::default())
                .expect_err("must reject userinfo in server-returned publish URL");
        handle3.join().expect("server thread");
        assert!(matches!(userinfo_err, PublishError::HttpClient(_)));

        for bad_body in [
            r#"{"url":"https://ok.example\\@evil.example/"}"#,
            r#"{"url":"https://@evil.example/"}"#,
            r#"{"url":"https://viewer.example/path\\sub"}"#,
            r#"{"url":"https://v.example/tok\tsecret"}"#,
            r#"{"url":"https://v.example/tok\nsecret"}"#,
        ] {
            let (bad_url, _rec_b, handle_b) = spawn_mock_server("200 OK", bad_body, 1);
            let bad_err = HttpPublishTarget::new(
                &bad_url,
                Some("toksecret".into()),
                HttpTargetFormat::Bundle,
            )
            .expect("target")
            .publish(&bundle, &PublishRequest::default())
            .expect_err("must reject backslash/empty-userinfo/control-char URL");
            handle_b.join().expect("server thread");
            assert!(
                matches!(bad_err, PublishError::HttpClient(_)),
                "unexpected error for {bad_body}: {bad_err:?}"
            );
            assert!(!bad_err.to_string().contains("toksecret"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn command_publish_hook_enforces_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir().expect("tmp");
        let bundle = make_sample_bundle(tmp.path());
        let hook_path = tmp.path().join("slow_hook.sh");
        fs::write(&hook_path, "#!/bin/sh\nsleep 6; true\n").expect("write slow hook");
        let mut perms = fs::metadata(&hook_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).expect("chmod");

        let start = Instant::now();
        let err = CommandPublishTarget::new(&hook_path)
            .expect("cmd target")
            .with_timeout(Duration::from_millis(300))
            .publish(&bundle, &PublishRequest::default())
            .expect_err("must time out");
        let elapsed = start.elapsed();
        assert!(err.to_string().contains("timed out"));
        assert!(
            elapsed < Duration::from_secs(2),
            "process-group kill took too long: {elapsed:?}"
        );
    }
}
