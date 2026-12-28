use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use walkdir::WalkDir;

use crate::error::VerificationError;
use crate::manifest::{ArtifactKind, ArtifactManifest, ARTIFACT_MANIFEST_SCHEMA_VERSION};

/// Default maximum size for a `singlefile` artifact (10 MiB).
pub const MAX_SINGLEFILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MANIFEST_FILENAME: &str = "artifact-manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationLimits {
    pub max_singlefile_bytes: u64,
    pub max_total_bytes: u64,
    pub max_file_count: usize,
}

impl Default for VerificationLimits {
    fn default() -> Self {
        Self {
            max_singlefile_bytes: MAX_SINGLEFILE_BYTES,
            max_total_bytes: 64 * 1024 * 1024,
            max_file_count: 2048,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationFinding {
    pub rule: String,
    pub severity: FindingSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedFile {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub style_hashes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationReport {
    pub manifest: ArtifactManifest,
    pub entry: String,
    pub files: Vec<VerifiedFile>,
    pub total_bytes: u64,
    pub bundle_sha256: String,
    pub script_hashes: Vec<String>,
    pub style_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<VerificationFinding>,
}

/// Read-only context passed to custom bundle verification rules.
pub struct BundleContext<'a> {
    pub manifest: &'a ArtifactManifest,
    pub bundle_dir: &'a Path,
    pub files: &'a [VerifiedFile],
    pub total_bytes: u64,
}

/// Pluggable custom verification rule executed by [`ArtifactBundleVerifier`].
pub trait CustomBundleRule: Send + Sync {
    fn name(&self) -> &str;
    fn check(&self, ctx: &BundleContext<'_>) -> Vec<VerificationFinding>;
}

/// Verifies prebuilt static artifact bundles on disk.
#[derive(Default)]
pub struct ArtifactBundleVerifier {
    limits: VerificationLimits,
    rules: Vec<Box<dyn CustomBundleRule>>,
}

impl ArtifactBundleVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(mut self, limits: VerificationLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_rule(mut self, rule: Box<dyn CustomBundleRule>) -> Self {
        self.rules.push(rule);
        self
    }

    pub fn verify_dir(&self, bundle_dir: &Path) -> Result<VerificationReport, VerificationError> {
        if !bundle_dir.is_dir() {
            return Err(VerificationError::InvalidBundleDir(
                bundle_dir.display().to_string(),
            ));
        }

        let manifest_path = bundle_dir.join(MANIFEST_FILENAME);
        if !manifest_path.is_file() {
            return Err(VerificationError::MissingManifest(
                manifest_path.display().to_string(),
            ));
        }

        let manifest_raw = fs::read_to_string(&manifest_path)?;
        let manifest: ArtifactManifest = serde_json::from_str(&manifest_raw)
            .map_err(|e| VerificationError::InvalidManifest(e.to_string()))?;

        if manifest.schema_version != ARTIFACT_MANIFEST_SCHEMA_VERSION {
            return Err(VerificationError::UnsupportedManifestSchema {
                expected: ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
                actual: manifest.schema_version,
            });
        }

        let entry = validate_and_normalize_posix_path(&manifest.entry)?;

        let mut folded_seen: BTreeMap<String, String> = BTreeMap::new();
        let mut files: Vec<VerifiedFile> = Vec::new();
        let mut all_script_hashes: BTreeSet<String> = BTreeSet::new();
        let mut all_style_hashes: BTreeSet<String> = BTreeSet::new();
        let mut total_bytes: u64 = 0;

        for entry_res in WalkDir::new(bundle_dir).follow_links(false).min_depth(1) {
            let dir_entry = entry_res.map_err(|e| {
                VerificationError::Io(std::io::Error::other(format!("walkdir error: {e}")))
            })?;

            let file_type = dir_entry.file_type();
            let rel_path = dir_entry.path().strip_prefix(bundle_dir).map_err(|_| {
                VerificationError::InvalidPath(dir_entry.path().display().to_string())
            })?;

            let raw_rel = rel_path.to_string_lossy().to_string();

            if file_type.is_symlink() {
                return Err(VerificationError::SymlinkRejected(raw_rel));
            }

            if !file_type.is_file() {
                continue;
            }

            let normalized_path = validate_and_normalize_posix_path(&raw_rel)?;
            let folded = normalized_path.to_lowercase();
            if let Some(previous) = folded_seen.insert(folded, normalized_path.clone()) {
                return Err(VerificationError::PathCollision {
                    first: previous,
                    second: normalized_path,
                });
            }

            let bytes = fs::read(dir_entry.path())?;
            let size_bytes = bytes.len() as u64;
            total_bytes = total_bytes.saturating_add(size_bytes);

            if total_bytes > self.limits.max_total_bytes {
                return Err(VerificationError::BundleTooLarge {
                    actual: total_bytes,
                    limit: self.limits.max_total_bytes,
                });
            }

            let sha256 = sha256_hex(&bytes);
            let media_type = mime_guess::from_path(&normalized_path)
                .first_or_octet_stream()
                .essence_str()
                .to_string();

            let (script_hashes, style_hashes) =
                if is_html_path(&normalized_path) || media_type == "text/html" {
                    let text = String::from_utf8_lossy(&bytes);
                    let scripts = extract_inline_tag_hashes(&text, "script", true);
                    let styles = extract_inline_tag_hashes(&text, "style", false);
                    for h in &scripts {
                        all_script_hashes.insert(h.clone());
                    }
                    for h in &styles {
                        all_style_hashes.insert(h.clone());
                    }
                    (scripts, styles)
                } else {
                    (Vec::new(), Vec::new())
                };

            files.push(VerifiedFile {
                path: normalized_path,
                size_bytes,
                sha256,
                media_type,
                script_hashes,
                style_hashes,
            });

            if files.len() > self.limits.max_file_count {
                return Err(VerificationError::TooManyFiles {
                    actual: files.len(),
                    limit: self.limits.max_file_count,
                });
            }
        }

        files.sort_by(|a, b| a.path.cmp(&b.path));

        let Some(entry_file) = files.iter().find(|f| f.path == entry) else {
            return Err(VerificationError::MissingEntry(entry));
        };

        if manifest.kind == ArtifactKind::SingleFile {
            let payload_count = files.iter().filter(|f| f.path != MANIFEST_FILENAME).count();
            if payload_count != 1 {
                return Err(VerificationError::SingleFileExtraAssets(payload_count));
            }
            if entry_file.size_bytes > self.limits.max_singlefile_bytes {
                return Err(VerificationError::SingleFileTooLarge {
                    actual: entry_file.size_bytes,
                    limit: self.limits.max_singlefile_bytes,
                });
            }
        }

        let bundle_sha256 = compute_bundle_digest(&files);
        let ctx = BundleContext {
            manifest: &manifest,
            bundle_dir,
            files: &files,
            total_bytes,
        };

        let mut findings = Vec::new();
        for rule in &self.rules {
            findings.extend(rule.check(&ctx));
        }

        let error_count = findings
            .iter()
            .filter(|f| f.severity == FindingSeverity::Error)
            .count();
        if error_count > 0 {
            return Err(VerificationError::CustomRuleFailed(error_count));
        }

        Ok(VerificationReport {
            manifest,
            entry,
            files,
            total_bytes,
            bundle_sha256,
            script_hashes: all_script_hashes.into_iter().collect(),
            style_hashes: all_style_hashes.into_iter().collect(),
            findings,
        })
    }
}

/// Validates that `raw` is a safe relative POSIX path in Unicode NFC form.
pub fn validate_and_normalize_posix_path(raw: &str) -> Result<String, VerificationError> {
    if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(VerificationError::InvalidPath(raw.to_string()));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(VerificationError::InvalidPath(raw.to_string()));
        }
    }
    let normalized: String = raw.nfc().collect();
    if normalized != raw {
        return Err(VerificationError::NonNfcPath {
            path: raw.to_string(),
            normalized,
        });
    }
    Ok(normalized)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha256_csp_hash(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    format!("'sha256-{}'", BASE64_STANDARD.encode(digest))
}

fn compute_bundle_digest(files: &[VerifiedFile]) -> String {
    let mut hasher = Sha256::new();
    for file in files {
        hasher.update(file.path.as_bytes());
        hasher.update([0u8]);
        hasher.update(file.sha256.as_bytes());
        hasher.update([0u8]);
        hasher.update(file.size_bytes.to_le_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_html_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".html") || lower.ends_with(".htm")
}

/// Extracts CSP `'sha256-...'` hashes for inline `<script>` or `<style>` elements.
fn extract_inline_tag_hashes(html: &str, tag: &str, skip_with_src: bool) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let open_prefix = format!("<{tag}");
    let close_needle = format!("</{tag}>");
    let mut hashes = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = lower[cursor..].find(&open_prefix) {
        let start = cursor + rel_start;
        let after_name = start + open_prefix.len();
        if let Some(next_byte) = lower.as_bytes().get(after_name) {
            if !matches!(next_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
                cursor = after_name;
                continue;
            }
        }
        let Some(rel_gt) = lower[after_name..].find('>') else {
            break;
        };
        let open_end = after_name + rel_gt;
        let attrs = &lower[after_name..open_end];
        let content_start = open_end + 1;

        let Some(rel_close) = lower[content_start..].find(&close_needle) else {
            break;
        };
        let content_end = content_start + rel_close;
        let has_src = skip_with_src && contains_src_attr(attrs);

        if !has_src {
            let body = &html[content_start..content_end];
            let hash = sha256_csp_hash(body);
            if !hashes.contains(&hash) {
                hashes.push(hash);
            }
        }

        cursor = content_end + close_needle.len();
    }

    hashes
}

fn contains_src_attr(attrs: &str) -> bool {
    attrs
        .split_whitespace()
        .any(|token| token.starts_with("src="))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ArtifactId;
    use tempfile::tempdir;

    fn write_manifest(dir: &Path, kind: ArtifactKind, entry: &str) {
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
            id: ArtifactId::new("test-artifact").expect("id"),
            title: "Test Artifact".to_string(),
            description: None,
            kind,
            entry: entry.to_string(),
            created_at: None,
            required_capabilities: vec![],
            required_catalogue_ids: vec![],
            files: vec![],
            metadata: BTreeMap::new(),
        };
        fs::write(
            dir.join(MANIFEST_FILENAME),
            serde_json::to_string_pretty(&manifest).expect("json"),
        )
        .expect("write manifest");
    }

    #[test]
    fn verifies_valid_bundle_and_extracts_csp_hashes() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html");
        fs::write(
            tmp.path().join("index.html"),
            r#"<!doctype html><html><head><style>body { color: black; }</style></head><body><script>console.log("ok")</script></body></html>"#,
        )
        .expect("write html");
        fs::write(tmp.path().join("data.json"), r#"{"ok":true}"#).expect("write json");

        let verifier = ArtifactBundleVerifier::new();
        let report = verifier.verify_dir(tmp.path()).expect("verify");
        assert_eq!(report.entry, "index.html");
        assert_eq!(report.script_hashes.len(), 1);
        assert_eq!(report.style_hashes.len(), 1);
        assert!(report.script_hashes[0].starts_with("'sha256-"));
        assert!(report.style_hashes[0].starts_with("'sha256-"));
        assert_eq!(report.bundle_sha256.len(), 64);
    }

    #[test]
    fn rejects_traversal_and_non_nfc_paths() {
        assert!(validate_and_normalize_posix_path("../evil.js").is_err());
        assert!(validate_and_normalize_posix_path("/etc/passwd").is_err());
        assert!(validate_and_normalize_posix_path("a\\b.js").is_err());

        // "e\u{0301}" is NFD for "é"
        let nfd = "cafe\u{0301}.html";
        let err = validate_and_normalize_posix_path(nfd).expect_err("must reject NFD");
        assert!(matches!(err, VerificationError::NonNfcPath { .. }));
    }

    #[test]
    fn rejects_case_folded_collision() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html");
        fs::write(tmp.path().join("index.html"), "<html></html>").expect("write");
        fs::write(tmp.path().join("Index.HTML"), "<html></html>").expect("write");

        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("collision");
        assert!(matches!(err, VerificationError::PathCollision { .. }));
    }

    #[test]
    fn enforces_singlefile_limit() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::SingleFile, "index.html");
        fs::write(tmp.path().join("index.html"), "0123456789abcdef").expect("write");

        let verifier = ArtifactBundleVerifier::new().with_limits(VerificationLimits {
            max_singlefile_bytes: 8,
            ..VerificationLimits::default()
        });
        let err = verifier.verify_dir(tmp.path()).expect_err("too large");
        assert!(matches!(err, VerificationError::SingleFileTooLarge { .. }));
    }

    struct RejectJsonRule;
    impl CustomBundleRule for RejectJsonRule {
        fn name(&self) -> &str {
            "reject-json"
        }

        fn check(&self, ctx: &BundleContext<'_>) -> Vec<VerificationFinding> {
            ctx.files
                .iter()
                .filter(|f| f.path.ends_with(".json") && f.path != MANIFEST_FILENAME)
                .map(|f| VerificationFinding {
                    rule: self.name().to_string(),
                    severity: FindingSeverity::Error,
                    path: Some(f.path.clone()),
                    message: "extra json rejected".to_string(),
                })
                .collect()
        }
    }

    #[test]
    fn executes_custom_bundle_rule() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html");
        fs::write(tmp.path().join("index.html"), "<html></html>").expect("write");
        fs::write(tmp.path().join("extra.json"), "{}").expect("write");

        let verifier = ArtifactBundleVerifier::new().with_rule(Box::new(RejectJsonRule));
        let err = verifier
            .verify_dir(tmp.path())
            .expect_err("custom rule error");
        assert!(matches!(err, VerificationError::CustomRuleFailed(1)));
    }
}
