use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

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
/// Default maximum size for `artifact-manifest.json` (2 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
pub const MANIFEST_FILENAME: &str = "artifact-manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationLimits {
    pub max_singlefile_bytes: u64,
    pub max_total_bytes: u64,
    pub max_file_count: usize,
    pub max_depth: usize,
    pub max_manifest_bytes: u64,
}

impl Default for VerificationLimits {
    fn default() -> Self {
        Self {
            max_singlefile_bytes: MAX_SINGLEFILE_BYTES,
            max_total_bytes: 64 * 1024 * 1024,
            max_file_count: 1024,
            max_depth: 16,
            max_manifest_bytes: MAX_MANIFEST_BYTES,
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
        let bundle_dir_buf = strip_trailing_slashes(bundle_dir);
        let bundle_dir = bundle_dir_buf.as_path();
        let root_meta = fs::symlink_metadata(bundle_dir)
            .map_err(|_| VerificationError::InvalidBundleDir(bundle_dir.display().to_string()))?;
        if root_meta.file_type().is_symlink() {
            return Err(VerificationError::SymlinkRejected(
                bundle_dir.display().to_string(),
            ));
        }
        if !root_meta.is_dir() {
            return Err(VerificationError::InvalidBundleDir(
                bundle_dir.display().to_string(),
            ));
        }

        let manifest_path = bundle_dir.join(MANIFEST_FILENAME);
        let manifest_meta = fs::symlink_metadata(&manifest_path)
            .map_err(|_| VerificationError::MissingManifest(MANIFEST_FILENAME.to_string()))?;
        if manifest_meta.file_type().is_symlink() {
            return Err(VerificationError::SymlinkRejected(
                MANIFEST_FILENAME.to_string(),
            ));
        }
        if !manifest_meta.is_file() {
            return Err(VerificationError::MissingManifest(
                MANIFEST_FILENAME.to_string(),
            ));
        }

        let manifest_file = open_no_follow(&manifest_path)?;
        let manifest_bytes =
            read_bounded(manifest_file, self.limits.max_manifest_bytes).map_err(|_| {
                VerificationError::ManifestTooLarge {
                    limit: self.limits.max_manifest_bytes,
                }
            })?;
        // Never echo raw manifest contents in parse error messages.
        let manifest: ArtifactManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
            VerificationError::InvalidManifest(format!(
                "JSON error at line {} column {}",
                e.line(),
                e.column()
            ))
        })?;

        if manifest.schema_version != ARTIFACT_MANIFEST_SCHEMA_VERSION {
            return Err(VerificationError::UnsupportedManifestSchema {
                expected: ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
                actual: manifest.schema_version,
            });
        }

        let entry = validate_and_normalize_posix_path(&manifest.entry)?;

        let mut folded_files: BTreeMap<String, String> = BTreeMap::new();
        let mut folded_dirs: BTreeMap<String, String> = BTreeMap::new();
        let mut files: Vec<VerifiedFile> = Vec::new();
        let mut all_script_hashes: BTreeSet<String> = BTreeSet::new();
        let mut all_style_hashes: BTreeSet<String> = BTreeSet::new();
        let mut total_bytes: u64 = 0;
        let mut entry_count: usize = 0;

        for entry_res in WalkDir::new(bundle_dir)
            .follow_links(false)
            .min_depth(1)
            .max_depth(self.limits.max_depth + 1)
        {
            let dir_entry = entry_res.map_err(|e| {
                VerificationError::Io(std::io::Error::other(format!("walkdir error: {e}")))
            })?;

            if dir_entry.depth() > self.limits.max_depth {
                return Err(VerificationError::MaxDepthExceeded {
                    actual: dir_entry.depth(),
                    limit: self.limits.max_depth,
                });
            }

            let file_type = dir_entry.file_type();
            let rel_path = dir_entry.path().strip_prefix(bundle_dir).map_err(|_| {
                VerificationError::InvalidPath(dir_entry.path().display().to_string())
            })?;

            let raw_rel = rel_path.to_string_lossy().to_string();

            if file_type.is_symlink() {
                return Err(VerificationError::SymlinkRejected(raw_rel));
            }

            entry_count = entry_count.saturating_add(1);
            if entry_count > self.limits.max_file_count {
                return Err(VerificationError::TooManyFiles {
                    actual: entry_count,
                    limit: self.limits.max_file_count,
                });
            }

            let normalized_path = validate_and_normalize_posix_path(&raw_rel)?;
            let folded = unicode_case_fold(&normalized_path);

            if file_type.is_dir() {
                if let Some(previous) = folded_dirs.insert(folded, normalized_path.clone()) {
                    return Err(VerificationError::PathCollision {
                        first: previous,
                        second: normalized_path,
                    });
                }
                continue;
            }

            if !file_type.is_file() {
                return Err(VerificationError::UnsupportedFileType(normalized_path));
            }

            // Also record all intermediate directory prefixes for collision detection.
            let mut prefix = String::new();
            let segments: Vec<&str> = normalized_path.split('/').collect();
            for seg in &segments[..segments.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                let dir_folded = unicode_case_fold(&prefix);
                if let Some(previous) = folded_dirs.get(&dir_folded) {
                    if previous != &prefix {
                        return Err(VerificationError::PathCollision {
                            first: previous.clone(),
                            second: prefix,
                        });
                    }
                } else {
                    folded_dirs.insert(dir_folded, prefix.clone());
                }
            }

            if let Some(previous) = folded_files.insert(folded, normalized_path.clone()) {
                return Err(VerificationError::PathCollision {
                    first: previous,
                    second: normalized_path,
                });
            }

            let remaining = self.limits.max_total_bytes.saturating_sub(total_bytes);
            let file_cap = if normalized_path == MANIFEST_FILENAME {
                remaining.min(self.limits.max_manifest_bytes)
            } else {
                remaining
            };

            let file = open_no_follow(dir_entry.path())?;
            let bytes =
                read_bounded(file, file_cap).map_err(|_| VerificationError::BundleTooLarge {
                    actual: total_bytes.saturating_add(file_cap).saturating_add(1),
                    limit: self.limits.max_total_bytes,
                })?;
            let size_bytes = bytes.len() as u64;
            total_bytes = total_bytes.saturating_add(size_bytes);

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

        verify_declared_manifest_files(&manifest, &files)?;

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

fn verify_declared_manifest_files(
    manifest: &ArtifactManifest,
    actual_files: &[VerifiedFile],
) -> Result<(), VerificationError> {
    if manifest.files.is_empty() {
        return Ok(());
    }
    let actual_map: BTreeMap<&str, &VerifiedFile> = actual_files
        .iter()
        .filter(|f| f.path != MANIFEST_FILENAME)
        .map(|f| (f.path.as_str(), f))
        .collect();
    let mut declared_paths: BTreeSet<String> = BTreeSet::new();

    for declared in &manifest.files {
        let norm = validate_and_normalize_posix_path(&declared.path)?;
        if norm == MANIFEST_FILENAME {
            continue;
        }
        if !declared_paths.insert(norm.clone()) {
            return Err(VerificationError::ManifestFileMismatch(format!(
                "duplicate declared entry '{norm}'"
            )));
        }
        let Some(actual) = actual_map.get(norm.as_str()) else {
            return Err(VerificationError::ManifestFileMismatch(format!(
                "declared file missing on disk: '{norm}'"
            )));
        };
        if actual.size_bytes != declared.size_bytes {
            return Err(VerificationError::ManifestFileMismatch(format!(
                "size mismatch for '{norm}': declared {}, actual {}",
                declared.size_bytes, actual.size_bytes
            )));
        }
        if !actual.sha256.eq_ignore_ascii_case(&declared.sha256) {
            return Err(VerificationError::ManifestFileMismatch(format!(
                "sha256 mismatch for '{norm}'"
            )));
        }
    }

    for actual_path in actual_map.keys() {
        if !declared_paths.contains(*actual_path) {
            return Err(VerificationError::ManifestFileMismatch(format!(
                "undeclared file present on disk: '{actual_path}'"
            )));
        }
    }
    Ok(())
}

/// Validates that `raw` is a safe relative POSIX path in Unicode NFC form,
/// rejecting traversal, absolute paths, backslashes, NUL bytes, and colons/drive letters.
pub fn validate_and_normalize_posix_path(raw: &str) -> Result<String, VerificationError> {
    if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(VerificationError::InvalidPath(raw.to_string()));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(':') {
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

/// Full Unicode-aware case-folding helper for path collision checks (handles sharp-s `ß` -> `ss`
/// and standard Unicode lowercase/uppercase expansions).
pub fn unicode_case_fold(input: &str) -> String {
    let mut folded = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == 'ß' || ch == 'ẞ' {
            folded.push_str("ss");
        } else {
            for lower in ch.to_lowercase() {
                folded.push(lower);
            }
        }
    }
    folded.nfc().collect()
}

/// Strips trailing path separators and `.` segments so `symlink_metadata` inspects
/// the symlink itself rather than resolving through `link/` or `link/.` on Unix.
pub(crate) fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let raw = path.as_os_str().to_string_lossy();
    let mut trimmed = raw.as_ref();
    loop {
        let next = trimmed.trim_end_matches('/');
        if let Some(without_dot) = next.strip_suffix("/.") {
            trimmed = without_dot;
            continue;
        }
        trimmed = next;
        break;
    }
    if trimmed.is_empty() && !raw.is_empty() {
        PathBuf::from("/")
    } else {
        PathBuf::from(trimmed)
    }
}

/// Opens a file without following symlinks and in non-blocking mode on Unix platforms.
pub(crate) fn open_no_follow(path: &Path) -> Result<File, std::io::Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

fn read_bounded(file: File, max_bytes: u64) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeded maximum allowed size",
        ));
    }
    Ok(buf)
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

/// Normalizes CRLF (`\r\n`) to LF (`\n`) before computing CSP SHA-256 hash so hashes match
/// browser HTML parsing semantics.
fn sha256_csp_hash(content: &str) -> String {
    let normalized = content.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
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
    let mut seen: HashSet<String> = HashSet::new();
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
            if seen.insert(hash.clone()) {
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
    use crate::manifest::{ArtifactId, ManifestFile};
    use tempfile::tempdir;

    fn write_manifest(dir: &Path, kind: ArtifactKind, entry: &str, files: Vec<ManifestFile>) {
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
            files,
            metadata: BTreeMap::new(),
        };
        fs::write(
            dir.join(MANIFEST_FILENAME),
            serde_json::to_string_pretty(&manifest).expect("json"),
        )
        .expect("write manifest");
    }

    #[test]
    fn verifies_valid_bundle_and_normalizes_crlf_csp_hashes() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        let crlf_html = "<!doctype html><html><head><style>body {\r\n color: black;\r\n}</style></head><body><script>const x = 1;\r\nconsole.log(x);</script></body></html>";
        let lf_html = crlf_html.replace("\r\n", "\n");
        fs::write(tmp.path().join("index.html"), crlf_html).expect("write crlf");

        let report_crlf = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect("verify crlf");

        fs::write(tmp.path().join("index.html"), lf_html).expect("write lf");
        let report_lf = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect("verify lf");

        assert_eq!(report_crlf.script_hashes, report_lf.script_hashes);
        assert_eq!(report_crlf.style_hashes, report_lf.style_hashes);
    }

    #[test]
    fn rejects_traversal_drive_letters_and_non_nfc_paths() {
        assert!(validate_and_normalize_posix_path("../evil.js").is_err());
        assert!(validate_and_normalize_posix_path("/etc/passwd").is_err());
        assert!(validate_and_normalize_posix_path("a\\b.js").is_err());
        assert!(validate_and_normalize_posix_path("C:/Windows/win.ini").is_err());
        assert!(validate_and_normalize_posix_path("dir:stream/file.txt").is_err());

        let nfd = "cafe\u{0301}.html";
        let err = validate_and_normalize_posix_path(nfd).expect_err("must reject NFD");
        assert!(matches!(err, VerificationError::NonNfcPath { .. }));
    }

    #[test]
    fn rejects_case_folded_file_and_directory_collisions() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(tmp.path().join("index.html"), "<html></html>").expect("write");
        fs::write(tmp.path().join("straße.js"), "1").expect("write");
        fs::write(tmp.path().join("STRASSE.js"), "2").expect("write");

        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("sharp-s collision");
        assert!(matches!(err, VerificationError::PathCollision { .. }));

        let tmp2 = tempdir().expect("tempdir2");
        write_manifest(tmp2.path(), ArtifactKind::Bundle, "A/index.html", vec![]);
        fs::create_dir_all(tmp2.path().join("A")).expect("mkdir A");
        fs::create_dir_all(tmp2.path().join("a")).expect("mkdir a");
        fs::write(tmp2.path().join("A/index.html"), "<html></html>").expect("write");

        let err2 = ArtifactBundleVerifier::new()
            .verify_dir(tmp2.path())
            .expect_err("dir collision");
        assert!(matches!(err2, VerificationError::PathCollision { .. }));
    }

    #[test]
    fn enforces_declared_manifest_files_exact_match() {
        let tmp = tempdir().expect("tempdir");
        let content = b"<html>ok</html>";
        let sha = sha256_hex(content);
        fs::write(tmp.path().join("index.html"), content).expect("write");

        write_manifest(
            tmp.path(),
            ArtifactKind::Bundle,
            "index.html",
            vec![ManifestFile {
                path: "index.html".to_string(),
                size_bytes: content.len() as u64,
                sha256: sha.clone(),
                media_type: "text/html".to_string(),
            }],
        );
        assert!(ArtifactBundleVerifier::new().verify_dir(tmp.path()).is_ok());

        // Tamper with file content -> SHA mismatch.
        fs::write(tmp.path().join("index.html"), b"<html>NO</html>").expect("tamper");
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("sha mismatch");
        assert!(matches!(err, VerificationError::ManifestFileMismatch(_)));
    }

    #[test]
    fn enforces_max_depth_and_no_raw_manifest_leak() {
        let tmp = tempdir().expect("tempdir");
        fs::write(
            tmp.path().join(MANIFEST_FILENAME),
            "{SECRET_PAYLOAD_DO_NOT_ECHO",
        )
        .expect("write bad manifest");
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("invalid json");
        assert!(!err.to_string().contains("SECRET_PAYLOAD_DO_NOT_ECHO"));

        let tmp2 = tempdir().expect("tempdir2");
        write_manifest(tmp2.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(tmp2.path().join("index.html"), "<html></html>").expect("write");
        let deep = tmp2.path().join("a/b/c");
        fs::create_dir_all(&deep).expect("mkdir");
        fs::write(deep.join("x.txt"), "x").expect("write");

        let verifier = ArtifactBundleVerifier::new().with_limits(VerificationLimits {
            max_depth: 2,
            ..VerificationLimits::default()
        });
        let err2 = verifier.verify_dir(tmp2.path()).expect_err("too deep");
        assert!(matches!(err2, VerificationError::MaxDepthExceeded { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_manifest_before_reading() {
        let tmp = tempdir().expect("tempdir");
        let outside = tempdir().expect("outside");
        let target = outside.path().join("manifest.json");
        fs::write(&target, "{}").expect("write outside");
        std::os::unix::fs::symlink(&target, tmp.path().join(MANIFEST_FILENAME)).expect("symlink");

        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("symlink manifest");
        assert!(matches!(err, VerificationError::SymlinkRejected(_)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_root_with_trailing_slash() {
        let real = tempdir().expect("real");
        let holder = tempdir().expect("holder");
        let link = holder.path().join("linkdir");
        std::os::unix::fs::symlink(real.path(), &link).expect("symlink");
        let with_slash = PathBuf::from(format!("{}/", link.display()));
        let err = ArtifactBundleVerifier::new()
            .verify_dir(&with_slash)
            .expect_err("trailing slash symlink root");
        assert!(matches!(err, VerificationError::SymlinkRejected(_)));

        let with_dot = PathBuf::from(format!("{}/.", link.display()));
        let err_dot = ArtifactBundleVerifier::new()
            .verify_dir(&with_dot)
            .expect_err("trailing dot symlink root");
        assert!(matches!(err_dot, VerificationError::SymlinkRejected(_)));
    }

    #[test]
    fn counts_directories_toward_entry_cap_and_dedups_inline_hashes() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(tmp.path().join("index.html"), "<html></html>").expect("write");
        fs::create_dir_all(tmp.path().join("d1")).expect("d1");
        fs::create_dir_all(tmp.path().join("d2")).expect("d2");

        let verifier = ArtifactBundleVerifier::new().with_limits(VerificationLimits {
            max_file_count: 3,
            ..VerificationLimits::default()
        });
        let err = verifier.verify_dir(tmp.path()).expect_err("entry cap");
        assert!(matches!(err, VerificationError::TooManyFiles { .. }));

        let mut html = String::from("<html><body>");
        for i in 0..200 {
            html.push_str(&format!("<script>const v={};</script>", i % 20));
        }
        html.push_str("</body></html>");
        let hashes = extract_inline_tag_hashes(&html, "script", true);
        assert_eq!(hashes.len(), 20);
    }

    #[test]
    fn enforces_singlefile_limit() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::SingleFile, "index.html", vec![]);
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
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(tmp.path().join("index.html"), "<html></html>").expect("write");
        fs::write(tmp.path().join("extra.json"), "{}").expect("write");

        let verifier = ArtifactBundleVerifier::new().with_rule(Box::new(RejectJsonRule));
        let err = verifier
            .verify_dir(tmp.path())
            .expect_err("custom rule error");
        assert!(matches!(err, VerificationError::CustomRuleFailed(1)));
    }
}
