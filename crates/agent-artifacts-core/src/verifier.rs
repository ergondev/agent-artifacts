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

    pub fn verify_directory(
        &self,
        bundle_dir: &Path,
    ) -> Result<VerificationReport, VerificationError> {
        self.verify_dir(bundle_dir)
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
        let mut html_texts: Vec<(String, String)> = Vec::new();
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
            // M3: reject hidden dotfiles/dotdirs unconditionally so publish/MCP cannot leak .env or .git.
            if normalized_path.split('/').any(|seg| seg.starts_with('.')) {
                return Err(VerificationError::InvalidPath(normalized_path));
            }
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
            let media_type = detect_media_type(&normalized_path);

            let (script_hashes, style_hashes) = if is_html_path(&normalized_path)
                || media_type == "text/html"
            {
                if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
                    return Err(VerificationError::UnsafeHtmlReference {
                        file: normalized_path,
                        reference: "encoding".to_string(),
                        reason: "UTF-16 BOM HTML files are not permitted; use UTF-8".to_string(),
                    });
                }
                if bytes.contains(&0x00) || bytes.contains(&0x1B) {
                    return Err(VerificationError::UnsafeHtmlReference {
                        file: normalized_path,
                        reference: "encoding".to_string(),
                        reason: "HTML file contains disallowed NUL or ESC bytes; use plain UTF-8"
                            .to_string(),
                    });
                }
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| VerificationError::UnsafeHtmlReference {
                        file: normalized_path.clone(),
                        reference: "encoding".to_string(),
                        reason: "HTML file is not valid UTF-8".to_string(),
                    })?
                    .to_owned();
                let scripts = extract_inline_tag_hashes(&text, "script", true);
                let styles = extract_inline_tag_hashes(&text, "style", false);
                for h in &scripts {
                    all_script_hashes.insert(h.clone());
                }
                for h in &styles {
                    all_style_hashes.insert(h.clone());
                }
                html_texts.push((normalized_path.clone(), text));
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

        let file_set: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
        let mut html_budget = BundleHtmlBudget::new();
        for (html_path, html_content) in &html_texts {
            verify_html_references(html_path, html_content, &file_set, &mut html_budget)?;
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

/// Resolves `rel_path` beneath `root` verifying that no ancestor or leaf component is a symlink.
pub(crate) fn resolve_no_symlink_components(
    root: &Path,
    rel_path: &str,
) -> Result<PathBuf, VerificationError> {
    let mut current = root.to_path_buf();
    for segment in rel_path.split('/') {
        current.push(segment);
        let meta = fs::symlink_metadata(&current)?;
        if meta.file_type().is_symlink() {
            return Err(VerificationError::SymlinkRejected(rel_path.to_string()));
        }
    }
    Ok(current)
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

/// Detects an accurate MIME media type for a bundle asset path.
pub fn detect_media_type(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") || lower.ends_with(".htm") {
        return "text/html".to_string();
    }
    if lower.ends_with(".css") {
        return "text/css".to_string();
    }
    if lower.ends_with(".js") || lower.ends_with(".mjs") {
        return "text/javascript".to_string();
    }
    if lower.ends_with(".json") || lower.ends_with(".map") {
        return "application/json".to_string();
    }
    if lower.ends_with(".svg") {
        return "image/svg+xml".to_string();
    }
    if lower.ends_with(".wasm") {
        return "application/wasm".to_string();
    }
    if lower.ends_with(".woff2") {
        return "font/woff2".to_string();
    }
    if lower.ends_with(".woff") {
        return "font/woff".to_string();
    }
    if lower.ends_with(".md") {
        return "text/markdown".to_string();
    }
    mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_string()
}

const HTML_PARSE_CHUNK_BYTES: usize = 512;
const MAX_HTML_NODES: usize = 20_000;
const MAX_BUNDLE_HTML_NODES: usize = 50_000;
const MAX_HTML_DEPTH: usize = 512;
const MAX_HTML_ATTRS_PER_TAG: usize = 128;
const MAX_HTML_TOTAL_ATTRS: usize = 50_000;
const MAX_BUNDLE_HTML_TOTAL_ATTRS: usize = 100_000;
const MAX_HTML_PARSE_DURATION: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_BUNDLE_HTML_PARSE_DURATION: std::time::Duration = std::time::Duration::from_secs(5);

struct BundleHtmlBudget {
    deadline: std::time::Instant,
    nodes_used: usize,
    attrs_used: usize,
}

impl BundleHtmlBudget {
    fn new() -> Self {
        Self {
            deadline: std::time::Instant::now() + MAX_BUNDLE_HTML_PARSE_DURATION,
            nodes_used: 0,
            attrs_used: 0,
        }
    }
}

/// Spec-compliant HTML5 document parser (`html5ever::parse_document`) with a lightweight
/// `TreeSink` that validates URL-bearing attributes, `<base>`, `<meta http-equiv="refresh">`,
/// `<meta charset>`, `<meta http-equiv="content-type">`, and `<iframe srcdoc>` across all
/// HTML5/SVG/MathML contexts (including after `<script>`, `<style>`, `<foreignObject>`, CDATA,
/// and foster parenting), feeding input in small chunks with strict per-file and bundle-wide
/// node-count, relink-proof nesting-depth, attribute-count, and wall-clock deadline caps.
fn verify_html_references(
    html_path: &str,
    html: &str,
    bundle_files: &BTreeSet<&str>,
    budget: &mut BundleHtmlBudget,
) -> Result<(), VerificationError> {
    use html5ever::interface::tree_builder::{
        ElemName, ElementFlags, NodeOrText, QuirksMode, TreeSink,
    };
    use html5ever::tendril::{StrTendril, TendrilSink};
    use html5ever::{parse_document, Attribute, LocalName, Namespace, ParseOpts, QualName};
    use std::borrow::Cow;
    use std::cell::RefCell;
    use std::rc::Rc;

    const DOC_NODE: usize = 0;

    struct NodeEntry {
        name: Option<QualName>,
        parent: Option<usize>,
        template_contents: Option<usize>,
        mathml_annotation_xml_integration_point: bool,
    }

    #[derive(Debug)]
    struct ElemNameOwned(QualName);

    impl ElemName for ElemNameOwned {
        fn ns(&self) -> &Namespace {
            &self.0.ns
        }
        fn local_name(&self) -> &LocalName {
            &self.0.local
        }
    }

    struct HtmlRefTreeSink<'a> {
        html_path: &'a str,
        bundle_files: &'a BTreeSet<&'a str>,
        nodes: RefCell<Vec<NodeEntry>>,
        bundle_nodes_used: RefCell<usize>,
        total_attrs: RefCell<usize>,
        bundle_attrs_used: RefCell<usize>,
        error: Rc<RefCell<Option<VerificationError>>>,
    }

    impl<'a> HtmlRefTreeSink<'a> {
        fn new(
            html_path: &'a str,
            bundle_files: &'a BTreeSet<&'a str>,
            bundle_nodes_used: usize,
            bundle_attrs_used: usize,
            error: Rc<RefCell<Option<VerificationError>>>,
        ) -> Self {
            // Node 0 is always the Document node.
            let doc = NodeEntry {
                name: None,
                parent: None,
                template_contents: None,
                mathml_annotation_xml_integration_point: false,
            };
            Self {
                html_path,
                bundle_files,
                nodes: RefCell::new(vec![doc]),
                bundle_nodes_used: RefCell::new(bundle_nodes_used.saturating_add(1)),
                total_attrs: RefCell::new(0),
                bundle_attrs_used: RefCell::new(bundle_attrs_used),
                error,
            }
        }

        fn has_error(&self) -> bool {
            self.error.borrow().is_some()
        }

        fn set_error(&self, err: VerificationError) {
            let mut slot = self.error.borrow_mut();
            if slot.is_none() {
                *slot = Some(err);
            }
        }

        fn push_node(&self, entry: NodeEntry) -> usize {
            let mut nodes = self.nodes.borrow_mut();
            let mut bundle_nodes = self.bundle_nodes_used.borrow_mut();
            let next_bundle_nodes = bundle_nodes.saturating_add(1);
            if !self.has_error()
                && (nodes.len() >= MAX_HTML_NODES || next_bundle_nodes > MAX_BUNDLE_HTML_NODES)
            {
                let reason = if nodes.len() >= MAX_HTML_NODES {
                    format!("HTML document exceeds maximum node count ({MAX_HTML_NODES})")
                } else {
                    format!(
                        "bundle HTML exceeds maximum total node count ({MAX_BUNDLE_HTML_NODES})"
                    )
                };
                drop(bundle_nodes);
                drop(nodes);
                self.set_error(VerificationError::UnsafeHtmlReference {
                    file: self.html_path.to_string(),
                    reference: "dom".to_string(),
                    reason,
                });
                nodes = self.nodes.borrow_mut();
            } else {
                *bundle_nodes = next_bundle_nodes;
            }
            let id = nodes.len();
            nodes.push(entry);
            id
        }

        fn link_child(&self, parent_id: usize, child_id: usize) {
            if self.has_error() || child_id == DOC_NODE {
                return;
            }
            let mut nodes = self.nodes.borrow_mut();
            // Relink-proof depth check: walk parent pointers directly up to MAX_HTML_DEPTH + 1
            // steps so adoption-agency reparenting cannot reset or spoof cached depth.
            let mut depth = 1usize;
            let mut cur = Some(parent_id);
            while let Some(id) = cur {
                if id == child_id {
                    drop(nodes);
                    self.set_error(VerificationError::UnsafeHtmlReference {
                        file: self.html_path.to_string(),
                        reference: "dom".to_string(),
                        reason: "HTML document contains a DOM parent cycle".to_string(),
                    });
                    return;
                }
                depth += 1;
                if depth > MAX_HTML_DEPTH {
                    drop(nodes);
                    self.set_error(VerificationError::UnsafeHtmlReference {
                        file: self.html_path.to_string(),
                        reference: "dom".to_string(),
                        reason: format!(
                            "HTML document exceeds maximum nesting depth ({MAX_HTML_DEPTH})"
                        ),
                    });
                    return;
                }
                cur = nodes.get(id).and_then(|n| n.parent);
            }
            if let Some(node) = nodes.get_mut(child_id) {
                node.parent = Some(parent_id);
            }
        }

        fn validate_attrs(&self, tag_name: &str, attrs: &[Attribute]) {
            if self.has_error() {
                return;
            }
            if attrs.len() > MAX_HTML_ATTRS_PER_TAG {
                self.set_error(VerificationError::UnsafeHtmlReference {
                    file: self.html_path.to_string(),
                    reference: "dom".to_string(),
                    reason: format!(
                        "HTML element exceeds maximum attribute count ({MAX_HTML_ATTRS_PER_TAG})"
                    ),
                });
                return;
            }
            {
                let mut total = self.total_attrs.borrow_mut();
                let mut bundle_total = self.bundle_attrs_used.borrow_mut();
                *total = total.saturating_add(attrs.len());
                *bundle_total = bundle_total.saturating_add(attrs.len());
                if *total > MAX_HTML_TOTAL_ATTRS || *bundle_total > MAX_BUNDLE_HTML_TOTAL_ATTRS {
                    let reason = if *total > MAX_HTML_TOTAL_ATTRS {
                        format!(
                            "HTML document exceeds maximum total attribute count ({MAX_HTML_TOTAL_ATTRS})"
                        )
                    } else {
                        format!(
                            "bundle HTML exceeds maximum total attribute count ({MAX_BUNDLE_HTML_TOTAL_ATTRS})"
                        )
                    };
                    drop(bundle_total);
                    drop(total);
                    self.set_error(VerificationError::UnsafeHtmlReference {
                        file: self.html_path.to_string(),
                        reference: "dom".to_string(),
                        reason,
                    });
                    return;
                }
            }
            let tag_lower = str::to_ascii_lowercase(tag_name);
            let reject_svg_data = tag_lower != "img";
            let mut is_meta_refresh = false;
            let mut is_meta_content_type = false;
            let mut meta_content: Option<String> = None;

            for attr in attrs {
                let attr_name = str::to_ascii_lowercase(&attr.name.local);
                let value = attr.value.as_ref();

                if tag_lower == "iframe" && attr_name == "srcdoc" {
                    self.set_error(VerificationError::UnsafeHtmlReference {
                        file: self.html_path.to_string(),
                        reference: "srcdoc".to_string(),
                        reason: "iframe srcdoc is not permitted".to_string(),
                    });
                    return;
                }

                let res = if tag_lower == "base" && attr_name == "href" {
                    validate_base_href(self.html_path, value)
                } else if tag_lower == "meta" && attr_name == "charset" {
                    validate_meta_charset(self.html_path, value)
                } else if tag_lower == "meta" && attr_name == "http-equiv" {
                    if value.trim().eq_ignore_ascii_case("refresh") {
                        is_meta_refresh = true;
                    } else if value.trim().eq_ignore_ascii_case("content-type") {
                        is_meta_content_type = true;
                    }
                    Ok(())
                } else if tag_lower == "meta" && attr_name == "content" {
                    // LOW-6: browsers honour the FIRST `content` attribute on a <meta> tag.
                    if meta_content.is_none() {
                        meta_content = Some(value.to_string());
                    }
                    Ok(())
                } else if attr_name == "srcset" {
                    validate_srcset(self.html_path, value, self.bundle_files, reject_svg_data)
                } else if matches!(
                    attr_name.as_str(),
                    "src" | "href" | "action" | "formaction" | "xlink:href"
                ) || (tag_lower == "object" && attr_name == "data")
                {
                    validate_single_html_ref(
                        self.html_path,
                        value,
                        self.bundle_files,
                        reject_svg_data,
                    )
                } else {
                    Ok(())
                };

                if let Err(err) = res {
                    self.set_error(err);
                    return;
                }
            }

            if tag_lower == "meta" && is_meta_refresh {
                if let Some(content) = meta_content.as_deref() {
                    if let Err(err) =
                        validate_meta_refresh(self.html_path, content, self.bundle_files)
                    {
                        self.set_error(err);
                        return;
                    }
                }
            }
            if tag_lower == "meta" && is_meta_content_type {
                if let Some(content) = meta_content.as_deref() {
                    if let Err(err) = validate_meta_content_type_charset(self.html_path, content) {
                        self.set_error(err);
                    }
                }
            }
        }
    }

    impl<'a> TreeSink for HtmlRefTreeSink<'a> {
        type Handle = usize;
        type Output = Result<(usize, usize), VerificationError>;
        type ElemName<'b>
            = ElemNameOwned
        where
            Self: 'b;

        fn finish(self) -> Self::Output {
            match self.error.borrow_mut().take() {
                Some(err) => Err(err),
                None => Ok((
                    *self.bundle_nodes_used.borrow(),
                    *self.bundle_attrs_used.borrow(),
                )),
            }
        }

        fn parse_error(&self, _msg: Cow<'static, str>) {}

        fn get_document(&self) -> Self::Handle {
            DOC_NODE
        }

        fn elem_name<'b>(&'b self, target: &'b Self::Handle) -> Self::ElemName<'b> {
            let nodes = self.nodes.borrow();
            let qn = nodes
                .get(*target)
                .and_then(|n| n.name.clone())
                .expect("elem_name called on non-element node");
            ElemNameOwned(qn)
        }

        fn create_element(
            &self,
            name: QualName,
            attrs: Vec<Attribute>,
            flags: ElementFlags,
        ) -> Self::Handle {
            if !self.has_error() {
                self.validate_attrs(&name.local, &attrs);
            }
            let template_contents = if flags.template {
                Some(self.push_node(NodeEntry {
                    name: None,
                    parent: None,
                    template_contents: None,
                    mathml_annotation_xml_integration_point: false,
                }))
            } else {
                None
            };
            self.push_node(NodeEntry {
                name: Some(name),
                parent: None,
                template_contents,
                mathml_annotation_xml_integration_point: flags
                    .mathml_annotation_xml_integration_point,
            })
        }

        fn create_comment(&self, _text: StrTendril) -> Self::Handle {
            self.push_node(NodeEntry {
                name: None,
                parent: None,
                template_contents: None,
                mathml_annotation_xml_integration_point: false,
            })
        }

        fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Self::Handle {
            self.push_node(NodeEntry {
                name: None,
                parent: None,
                template_contents: None,
                mathml_annotation_xml_integration_point: false,
            })
        }

        fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
            if let NodeOrText::AppendNode(child_id) = child {
                self.link_child(*parent, child_id);
            }
        }

        fn append_based_on_parent_node(
            &self,
            element: &Self::Handle,
            prev_element: &Self::Handle,
            child: NodeOrText<Self::Handle>,
        ) {
            if self.has_error() {
                return;
            }
            let has_parent = self
                .nodes
                .borrow()
                .get(*element)
                .and_then(|n| n.parent)
                .is_some();
            if has_parent {
                self.append_before_sibling(element, child);
            } else {
                self.append(prev_element, child);
            }
        }

        fn append_doctype_to_document(
            &self,
            _name: StrTendril,
            _public_id: StrTendril,
            _system_id: StrTendril,
        ) {
        }

        fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
            self.nodes
                .borrow()
                .get(*target)
                .and_then(|n| n.template_contents)
                .unwrap_or(DOC_NODE)
        }

        fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
            x == y
        }

        fn set_quirks_mode(&self, _mode: QuirksMode) {}

        fn append_before_sibling(
            &self,
            sibling: &Self::Handle,
            new_node: NodeOrText<Self::Handle>,
        ) {
            if self.has_error() {
                return;
            }
            if let NodeOrText::AppendNode(child_id) = new_node {
                let parent = self
                    .nodes
                    .borrow()
                    .get(*sibling)
                    .and_then(|n| n.parent)
                    .unwrap_or(DOC_NODE);
                self.link_child(parent, child_id);
            }
        }

        fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
            if self.has_error() {
                return;
            }
            let tag_local = self
                .nodes
                .borrow()
                .get(*target)
                .and_then(|n| n.name.as_ref().map(|q| q.local.clone()));
            if let Some(local) = tag_local {
                self.validate_attrs(&local, &attrs);
            }
        }

        fn remove_from_parent(&self, target: &Self::Handle) {
            if let Some(node) = self.nodes.borrow_mut().get_mut(*target) {
                node.parent = None;
            }
        }

        fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
            if self.has_error() {
                return;
            }
            let children: Vec<usize> = self
                .nodes
                .borrow()
                .iter()
                .enumerate()
                .filter_map(|(idx, entry)| (entry.parent == Some(*node)).then_some(idx))
                .collect();
            for child_id in children {
                self.link_child(*new_parent, child_id);
                if self.has_error() {
                    return;
                }
            }
        }

        fn is_mathml_annotation_xml_integration_point(&self, handle: &Self::Handle) -> bool {
            self.nodes
                .borrow()
                .get(*handle)
                .map(|n| n.mathml_annotation_xml_integration_point)
                .unwrap_or(false)
        }
    }

    let file_deadline = (std::time::Instant::now() + MAX_HTML_PARSE_DURATION).min(budget.deadline);
    if std::time::Instant::now() > file_deadline {
        return Err(VerificationError::UnsafeHtmlReference {
            file: html_path.to_string(),
            reference: "dom".to_string(),
            reason: "bundle HTML exceeded maximum parse duration".to_string(),
        });
    }
    let error = Rc::new(RefCell::new(None));
    let sink = HtmlRefTreeSink::new(
        html_path,
        bundle_files,
        budget.nodes_used,
        budget.attrs_used,
        Rc::clone(&error),
    );
    let mut parser = parse_document(sink, ParseOpts::default());
    let mut offset = 0usize;
    while offset < html.len() {
        let mut end = (offset + HTML_PARSE_CHUNK_BYTES).min(html.len());
        while end < html.len() && !html.is_char_boundary(end) {
            end -= 1;
        }
        parser.process(html[offset..end].into());
        if let Some(err) = error.borrow_mut().take() {
            return Err(err);
        }
        if std::time::Instant::now() > file_deadline {
            return Err(VerificationError::UnsafeHtmlReference {
                file: html_path.to_string(),
                reference: "dom".to_string(),
                reason: "HTML document exceeded maximum parse duration".to_string(),
            });
        }
        offset = end;
    }
    let (nodes_used, attrs_used) = parser.finish()?;
    budget.nodes_used = nodes_used;
    budget.attrs_used = attrs_used;
    Ok(())
}

fn validate_meta_charset(html_path: &str, value: &str) -> Result<(), VerificationError> {
    let normalized = value.trim().trim_matches(|c| c == '"' || c == '\'');
    if normalized.eq_ignore_ascii_case("utf-8") || normalized.eq_ignore_ascii_case("utf8") {
        Ok(())
    } else {
        Err(VerificationError::UnsafeHtmlReference {
            file: html_path.to_string(),
            reference: "encoding".to_string(),
            reason: format!(
                "non-UTF-8 <meta charset=\"{}\"> is not permitted",
                normalized
            ),
        })
    }
}

fn validate_meta_content_type_charset(
    html_path: &str,
    content: &str,
) -> Result<(), VerificationError> {
    let lower = content.to_ascii_lowercase();
    for part in lower.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix("charset") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                return validate_meta_charset(html_path, val);
            }
        }
    }
    Ok(())
}

fn validate_base_href(html_path: &str, value: &str) -> Result<(), VerificationError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let compact_lower: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if compact_lower.contains(':') || compact_lower.starts_with("//") {
        return Err(VerificationError::UnsafeHtmlReference {
            file: html_path.to_string(),
            reference: trimmed.to_string(),
            reason: "external or scheme-bearing <base href> is not permitted".to_string(),
        });
    }
    Ok(())
}

fn validate_srcset(
    html_path: &str,
    value: &str,
    bundle_files: &BTreeSet<&str>,
    reject_svg_data: bool,
) -> Result<(), VerificationError> {
    for candidate in value.split(',') {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let url_part = trimmed.split_ascii_whitespace().next().unwrap_or("");
        if !url_part.is_empty() {
            validate_single_html_ref(html_path, url_part, bundle_files, reject_svg_data)?;
        }
    }
    Ok(())
}

fn validate_meta_refresh(
    html_path: &str,
    content: &str,
    bundle_files: &BTreeSet<&str>,
) -> Result<(), VerificationError> {
    for part in content.split(';') {
        let trimmed = part.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("url=") {
            let offset = trimmed.len() - rest.len();
            let raw_url = trimmed[offset..]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            if !raw_url.is_empty() {
                validate_single_html_ref(html_path, raw_url, bundle_files, true)?;
            }
        }
    }
    Ok(())
}

fn validate_single_html_ref(
    html_path: &str,
    value: &str,
    bundle_files: &BTreeSet<&str>,
    reject_svg_data: bool,
) -> Result<(), VerificationError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('?') {
        return Ok(());
    }

    // Browser scheme normalization strips ASCII whitespace and control characters.
    let compact_lower: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if compact_lower.starts_with("javascript:") || compact_lower.starts_with("vbscript:") {
        return Err(VerificationError::UnsafeHtmlReference {
            file: html_path.to_string(),
            reference: trimmed.to_string(),
            reason: "executable script URL scheme is not permitted".to_string(),
        });
    }

    if let Some(rest) = compact_lower.strip_prefix("data:") {
        let media = rest.split([';', ',']).next().unwrap_or("");
        let is_unsafe_svg = reject_svg_data && media == "image/svg+xml";
        if is_unsafe_svg
            || matches!(
                media,
                "" | "text/html"
                    | "application/xhtml+xml"
                    | "text/javascript"
                    | "application/javascript"
            )
        {
            return Err(VerificationError::UnsafeHtmlReference {
                file: html_path.to_string(),
                reference: trimmed.to_string(),
                reason: format!("unsafe data: media type '{media}' is not permitted"),
            });
        }
        return Ok(());
    }

    // Ignore external and non-bundle schemes.
    for prefix in ["http://", "https://", "mailto:", "tel:", "blob:", "//"] {
        if compact_lower.starts_with(prefix) {
            return Ok(());
        }
    }

    // Strip #fragment and ?query before path resolution.
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let path_part = without_frag.split('?').next().unwrap_or(without_frag);
    if path_part.is_empty() {
        return Ok(());
    }

    // Percent-decode BEFORE traversal and path validation so %2e%2e and %5c cannot bypass checks.
    let decoded_path = percent_decode_utf8(path_part);
    if decoded_path.contains('\\') || decoded_path.contains('\0') {
        return Err(VerificationError::BrokenHtmlReference {
            file: html_path.to_string(),
            reference: trimmed.to_string(),
            reason: "invalid path characters in reference".to_string(),
        });
    }

    let resolved = resolve_html_relative_path(html_path, &decoded_path).ok_or_else(|| {
        VerificationError::BrokenHtmlReference {
            file: html_path.to_string(),
            reference: trimmed.to_string(),
            reason: "reference escapes bundle root".to_string(),
        }
    })?;

    if resolved.is_empty() {
        return Ok(());
    }

    if bundle_files.contains(resolved.as_str()) {
        return Ok(());
    }

    // Also accept directory links that resolve to `<dir>/index.html`.
    if decoded_path.ends_with('/') {
        let index_candidate = format!("{resolved}/index.html");
        if bundle_files.contains(index_candidate.as_str()) {
            return Ok(());
        }
    }

    Err(VerificationError::BrokenHtmlReference {
        file: html_path.to_string(),
        reference: trimmed.to_string(),
        reason: format!("resolved path '{resolved}' does not exist in bundle"),
    })
}

fn resolve_html_relative_path(html_path: &str, ref_path: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    let rel_input = if let Some(rooted) = ref_path.strip_prefix('/') {
        rooted
    } else {
        if let Some((parent, _)) = html_path.rsplit_once('/') {
            for seg in parent.split('/') {
                if !seg.is_empty() {
                    stack.push(seg);
                }
            }
        }
        ref_path
    };

    for seg in rel_input.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }
    Some(stack.join("/"))
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

    #[test]
    fn verifies_valid_html_references_and_ignores_external_and_script_text() {
        let tmp = tempdir().expect("tempdir");
        fs::create_dir_all(tmp.path().join("assets")).expect("mkdir assets");
        fs::create_dir_all(tmp.path().join("pages")).expect("mkdir pages");
        fs::write(tmp.path().join("assets/theme.css"), "body{}").expect("css");
        fs::write(tmp.path().join("assets/app.js"), "console.log(1);").expect("js");
        fs::write(
            tmp.path().join("pages/about.html"),
            r#"<!doctype html><html><head><link rel="stylesheet" href="../assets/theme.css"></head><body><a href="/index.html#top">Home</a></body></html>"#,
        )
        .expect("about");
        fs::write(
            tmp.path().join("index.html"),
            r##"<!doctype html><html><head>
            <link rel="stylesheet" href="/assets/theme.css?v=1">
            <link rel="stylesheet" href="./assets/theme.css">
            </head><body>
            <!-- <img src="./nonexistent-comment.png"> -->
            <a href="https://example.org/docs">Ext</a>
            <a href="http://example.org">Http</a>
            <a href="mailto:test@example.org">Mail</a>
            <a href="tel:+123456">Tel</a>
            <a href="#section">Frag</a>
            <img src="data:image/png;base64,AA==">
            <a href="pages/about.html">About</a>
            <script src="./assets/app.js"></script>
            <script>const html = '<a href="./fake-in-js.html">x</a>';</script>
            </body></html>"##,
        )
        .expect("index");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        let report = ArtifactBundleVerifier::new()
            .verify_directory(tmp.path())
            .expect("valid refs");
        assert_eq!(report.entry, "index.html");
    }

    #[test]
    fn rejects_broken_and_escaping_html_references() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(
            tmp.path().join("index.html"),
            r#"<html><head><link rel="stylesheet" href="./missing.css"></head></html>"#,
        )
        .expect("write");
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("broken ref");
        assert!(matches!(err, VerificationError::BrokenHtmlReference { .. }));

        fs::write(
            tmp.path().join("index.html"),
            r#"<html><body><img src="../outside.png"></body></html>"#,
        )
        .expect("write escaping");
        let err2 = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("escaping ref");
        assert!(matches!(
            err2,
            VerificationError::BrokenHtmlReference { .. }
        ));
    }

    #[test]
    fn rejects_javascript_href_in_html() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(
            tmp.path().join("index.html"),
            r#"<html><body><a href="JaVaScRiPt:alert(1)">Bad</a></body></html>"#,
        )
        .expect("write");
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("javascript url");
        assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));

        // Also catch obfuscated whitespace/control characters.
        fs::write(
            tmp.path().join("index.html"),
            "<html><body><a href=\"java\tscript:alert(1)\">Bad</a></body></html>",
        )
        .expect("write obfuscated");
        let err2 = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("obfuscated javascript url");
        assert!(matches!(
            err2,
            VerificationError::UnsafeHtmlReference { .. }
        ));
    }

    #[test]
    fn html_verifier_blocks_entities_data_html_formaction_srcdoc_comments_and_pct_traversal() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        let bad_cases = [
            // HTML entity encoded javascript:
            r#"<html><body><a href="&#106;avascript:alert(1)">x</a></body></html>"#,
            r#"<html><body><a href="java&#x09;script&colon;alert(1)">x</a></body></html>"#,
            // vbscript: and data:text/html
            r#"<html><body><a href="vbscript:msgbox(1)">x</a></body></html>"#,
            r#"<html><body><iframe src="data:text/html,<script>alert(1)</script>"></iframe></body></html>"#,
            // formaction / action / object data / iframe srcdoc
            r#"<html><body><button formaction="javascript:alert(1)">go</button></body></html>"#,
            r#"<html><body><iframe srcdoc="<script>alert(1)</script>"></iframe></body></html>"#,
            r#"<html><body><object data="javascript:alert(1)"></object></body></html>"#,
            // HTML5 abrupt comment endings exposing dangerous link
            r#"<html><body><!--><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><body><!--comment--!><a href="javascript:alert(1)">x</a></body></html>"#,
            // External base href and meta refresh
            r#"<html><head><base href="https://evil.example/"></head></html>"#,
            r#"<html><head><meta http-equiv="refresh" content="0;url=javascript:alert(1)"></head></html>"#,
            // Percent-encoded traversal
            r#"<html><body><img src="%2e%2e/outside.png"></body></html>"#,
        ];

        for html in bad_cases {
            fs::write(tmp.path().join("index.html"), html).expect("write bad html");
            let err = ArtifactBundleVerifier::new()
                .verify_dir(tmp.path())
                .expect_err(&format!("must reject: {html}"));
            assert!(
                matches!(
                    err,
                    VerificationError::UnsafeHtmlReference { .. }
                        | VerificationError::BrokenHtmlReference { .. }
                ),
                "unexpected error for {html}: {err:?}"
            );
        }

        // Decoy file containing '&' must not allow encoded javascript: bypass.
        fs::write(tmp.path().join("decoy&file.html"), "<html></html>").expect("decoy");
        fs::write(
            tmp.path().join("index.html"),
            r#"<html><body><a href="&#106;avascript:alert(1)">decoy</a></body></html>"#,
        )
        .expect("write decoy bypass");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));
    }

    #[test]
    fn html_verifier_is_linear_on_1mib_script_tags() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        let mut html = String::with_capacity(1_100_000);
        html.push_str("<!doctype html><html><body>");
        let chunk = "<script>/* padding */ const x = 1;</script>\n";
        while html.len() < 1_024 * 1024 {
            html.push_str(chunk);
        }
        html.push_str("</body></html>");
        fs::write(tmp.path().join("index.html"), &html).expect("write 1mb html");

        let start = std::time::Instant::now();
        let res = ArtifactBundleVerifier::new().verify_dir(tmp.path());
        let elapsed = start.elapsed();
        assert!(
            matches!(res, Err(VerificationError::UnsafeHtmlReference { .. })),
            "expected node-cap rejection for >20k <script> elements, got {res:?}"
        );
        assert!(
            elapsed.as_millis() < 2500,
            "1 MiB script HTML verification took too long: {elapsed:?}"
        );
    }

    #[test]
    fn html_verifier_blocks_round2_html5_bypasses_and_unclosed_script_dos() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        let bad_cases = [
            // Round 2 parser-confusion payloads
            r#"<html><body></p x="<!--"><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><head><title><!--</title></head><body><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><body><textarea><!--</textarea><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><body><script:x><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><body><svg><style><a href="javascript:alert(1)">x</a></style></svg></body></html>"#,
            r#"<html><body><!x <!-- ><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><body><a =" href="javascript:alert(1)">x</a></body></html>"#,
            // LOW-6: duplicate <meta content> (first content wins per browser rules)
            r#"<html><head><meta http-equiv="refresh" content="0;url=javascript:alert(1)" content="0;url=https://safe.example/"></head></html>"#,
            // LOW-5: data:image/svg+xml inside <iframe>
            r#"<html><body><iframe src="data:image/svg+xml,<svg onload=alert(1)>"></iframe></body></html>"#,
        ];

        for html in bad_cases {
            fs::write(tmp.path().join("index.html"), html).expect("write bad html");
            let err = ArtifactBundleVerifier::new()
                .verify_dir(tmp.path())
                .expect_err(&format!("must reject: {html}"));
            assert!(
                matches!(
                    err,
                    VerificationError::UnsafeHtmlReference { .. }
                        | VerificationError::BrokenHtmlReference { .. }
                ),
                "unexpected error for {html}: {err:?}"
            );
        }

        // Unclosed <script> followed by 256 KiB of repeated `</script ` must stay linear O(n).
        let mut dos_html = String::with_capacity(270_000);
        dos_html.push_str("<!doctype html><html><body><script>");
        while dos_html.len() < 256 * 1024 {
            dos_html.push_str("</script ");
        }
        fs::write(tmp.path().join("index.html"), &dos_html).expect("write dos html");
        let start = std::time::Instant::now();
        let _ = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect("unclosed script must verify linearly");
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < 500,
            "unclosed <script> with 256 KiB `</script ` took too long: {elapsed:?}"
        );
    }

    #[test]
    fn html_verifier_blocks_payloads_after_script_and_svg_mathml_bypasses() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        let bad_cases = [
            // H-1: payloads AFTER <script>1</script> must still be checked!
            r#"<html><body><script>1</script><a href="javascript:alert(1)">x</a></body></html>"#,
            r#"<html><head><script>1</script><base href="https://evil.example/"></head></html>"#,
            r#"<html><body><script>1</script><iframe src="data:text/html,x"></iframe></body></html>"#,
            r#"<html><body><script>1</script><img src="../../x.png"></body></html>"#,
            // M-2: SVG/MathML tree-construction bypasses
            r#"<html><body><svg><p><title><!--</title><a href="javascript:alert(1)">x</a><!-- --></body></html>"#,
            r#"<html><body><svg><foreignObject><title><!--</title><a href="javascript:alert(1)">x</a><!-- --></body></html>"#,
            r#"<html><body><svg><![CDATA[><!--]]></svg><a href="javascript:alert(1)">x</a><!-- --></body></html>"#,
            r#"<html><body><svg></math><style><a href="javascript:alert(1)">x</a></style></svg></body></html>"#,
        ];

        for html in bad_cases {
            fs::write(tmp.path().join("index.html"), html).expect("write bad html");
            let err = ArtifactBundleVerifier::new()
                .verify_dir(tmp.path())
                .expect_err(&format!("must reject: {html}"));
            assert!(
                matches!(
                    err,
                    VerificationError::UnsafeHtmlReference { .. }
                        | VerificationError::BrokenHtmlReference { .. }
                ),
                "unexpected error for {html}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_hidden_dotfiles_in_bundle_dir() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        fs::write(tmp.path().join("index.html"), "<html></html>").expect("html");
        fs::write(tmp.path().join(".env"), "SECRET=123").expect(".env");

        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("must reject .env");
        assert!(matches!(err, VerificationError::InvalidPath(_)));

        fs::remove_file(tmp.path().join(".env")).expect("rm .env");
        fs::create_dir_all(tmp.path().join(".git")).expect("mkdir .git");
        fs::write(tmp.path().join(".git/config"), "[core]").expect(".git/config");
        let err2 = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("must reject .git/config");
        assert!(matches!(err2, VerificationError::InvalidPath(_)));
    }

    #[test]
    fn html_verifier_caps_adoption_agency_and_deep_nesting_dos() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        // Adoption agency DoS: 110 KiB and 256 KiB of repeated `<b aN>` followed by `<p>x</p>`.
        for target_len in [110 * 1024, 256 * 1024] {
            let mut html = String::with_capacity(target_len + 64);
            html.push_str("<!doctype html><html><body>");
            let mut n = 0usize;
            while html.len() < target_len {
                html.push_str(&format!("<b a{n}>"));
                n += 1;
            }
            html.push_str("<p>x</p></body></html>");
            fs::write(tmp.path().join("index.html"), &html).expect("write adoption agency dos");
            let start = std::time::Instant::now();
            let err = ArtifactBundleVerifier::new()
                .verify_dir(tmp.path())
                .expect_err("adoption agency DoS must be rejected by depth/node cap");
            let elapsed = start.elapsed();
            assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));
            assert!(
                elapsed.as_secs() < 1,
                "adoption agency DoS ({target_len}B) took too long: {elapsed:?}"
            );
        }

        // Deep nesting DoS: 256 KiB of nested `<div>` tags.
        let mut nested = String::with_capacity(264 * 1024);
        nested.push_str("<!doctype html><html><body>");
        while nested.len() < 256 * 1024 {
            nested.push_str("<div>");
        }
        fs::write(tmp.path().join("index.html"), &nested).expect("write deep nesting dos");
        let start = std::time::Instant::now();
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("deep nesting DoS must be rejected");
        let elapsed = start.elapsed();
        assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));
        assert!(
            elapsed.as_secs() < 1,
            "deep nesting DoS took too long: {elapsed:?}"
        );
    }

    #[test]
    fn rejects_utf16_bom_html_files() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);
        let payload = r#"<html><body><a href="javascript:alert(1)">x</a></body></html>"#;

        // UTF-16 LE BOM
        let mut utf16_le = vec![0xFF, 0xFE];
        for unit in payload.encode_utf16() {
            utf16_le.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(tmp.path().join("index.html"), &utf16_le).expect("write utf16le");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));

        // UTF-16 BE BOM
        let mut utf16_be = vec![0xFE, 0xFF];
        for unit in payload.encode_utf16() {
            utf16_be.extend_from_slice(&unit.to_be_bytes());
        }
        fs::write(tmp.path().join("index.html"), &utf16_be).expect("write utf16be");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));
    }

    #[test]
    fn html_verifier_caps_round5_dos_payloads() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        // 1. Adoption-agency depth reset + formatting element explosion (~160 KB) + </article><p>x
        let mut p1 = String::with_capacity(170 * 1024);
        p1.push_str("<!doctype html><html><body>");
        let mut n = 0usize;
        while p1.len() < 160 * 1024 {
            p1.push_str(&format!("<b><i a{n}><u a{n}><s a{n}><div></b>"));
            n += 1;
        }
        p1.push_str("</article><p>x");
        fs::write(tmp.path().join("index.html"), &p1).expect("write p1");
        let start = std::time::Instant::now();
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("payload 1 must be rejected");
        assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(2500),
            "payload 1 took too long: {:?}",
            start.elapsed()
        );

        // 2. Depth reset + repeated </ul> (392 KB)
        let mut p2 = String::with_capacity(400 * 1024);
        p2.push_str("<!doctype html><html><body>");
        let mut n = 0usize;
        while p2.len() < 200 * 1024 {
            p2.push_str(&format!("<b><i a{n}><div></b>"));
            n += 1;
        }
        while p2.len() < 392 * 1024 {
            p2.push_str("</ul>");
        }
        fs::write(tmp.path().join("index.html"), &p2).expect("write p2");
        let start = std::time::Instant::now();
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("payload 2 must be rejected");
        assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(2500),
            "payload 2 took too long: {:?}",
            start.elapsed()
        );

        // 3. One <b> with 8,000 attributes followed by repeated <p>x
        let mut p3 = String::with_capacity(128 * 1024);
        p3.push_str("<!doctype html><html><body><b");
        for i in 0..8_000 {
            p3.push_str(&format!(" a{i}"));
        }
        p3.push('>');
        for _ in 0..500 {
            p3.push_str("<p>x");
        }
        fs::write(tmp.path().join("index.html"), &p3).expect("write p3");
        let start = std::time::Instant::now();
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("payload 3 must be rejected");
        assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(2500),
            "payload 3 took too long: {:?}",
            start.elapsed()
        );

        // 4. One tag with 160,000 attributes
        let mut p4 = String::with_capacity(1_280 * 1024);
        p4.push_str("<!doctype html><html><body><b");
        for i in 0..160_000 {
            p4.push_str(&format!(" a{i}"));
        }
        p4.push('>');
        fs::write(tmp.path().join("index.html"), &p4).expect("write p4");
        let start = std::time::Instant::now();
        let err = ArtifactBundleVerifier::new()
            .verify_dir(tmp.path())
            .expect_err("payload 4 must be rejected");
        assert!(matches!(err, VerificationError::UnsafeHtmlReference { .. }));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(2500),
            "payload 4 took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn rejects_non_utf8_declared_charset_and_nul_or_esc_bytes() {
        let tmp = tempdir().expect("tempdir");
        write_manifest(tmp.path(), ArtifactKind::Bundle, "index.html", vec![]);

        // ISO-2022-JP with ESC byte and meta charset
        let iso_bytes =
            b"<html><head><meta charset=\"iso-2022-jp\"></head><body>\x1b$B</body></html>";
        fs::write(tmp.path().join("index.html"), iso_bytes).expect("write iso");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));

        // BOM-less UTF-16 (`<?x` with NUL bytes)
        let bomless_utf16 = b"<\x00?\x00x\x00m\x00l\x00";
        fs::write(tmp.path().join("index.html"), bomless_utf16).expect("write bomless utf16");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));

        // <meta charset="latin1">
        fs::write(
            tmp.path().join("index.html"),
            r#"<html><head><meta charset="latin1"></head><body>ok</body></html>"#,
        )
        .expect("write latin1");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));

        // <meta http-equiv="content-type" content="text/html; charset=shift_jis">
        fs::write(
            tmp.path().join("index.html"),
            r#"<html><head><meta http-equiv="content-type" content="text/html; charset=shift_jis"></head><body>ok</body></html>"#,
        )
        .expect("write http-equiv content-type");
        assert!(matches!(
            ArtifactBundleVerifier::new().verify_dir(tmp.path()),
            Err(VerificationError::UnsafeHtmlReference { .. })
        ));

        // Valid UTF-8 <meta charset="utf-8"> passes
        fs::write(
            tmp.path().join("index.html"),
            r#"<html><head><meta charset="utf-8"></head><body>ok</body></html>"#,
        )
        .expect("write utf8");
        assert!(ArtifactBundleVerifier::new().verify_dir(tmp.path()).is_ok());
    }
}
