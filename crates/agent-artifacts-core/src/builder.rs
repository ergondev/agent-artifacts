use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::error::{BuilderError, VerificationError};
use crate::manifest::{
    ArtifactId, ArtifactKind, ArtifactManifest, ManifestFile, ARTIFACT_MANIFEST_SCHEMA_VERSION,
};
use crate::verifier::{
    detect_media_type, open_no_follow, resolve_no_symlink_components, sha256_hex,
    strip_trailing_slashes, unicode_case_fold, validate_and_normalize_posix_path,
    ArtifactBundleVerifier, VerificationLimits, VerificationReport, MANIFEST_FILENAME,
};

const DEFAULT_ARTIFACT_THEME_CSS: &str = include_str!("../assets/artifact-theme.css");
const DEFAULT_ARTIFACT_REPORT_CSS: &str = include_str!("../assets/artifact-report.css");

/// Built-in generic theme assets injected under `assets/` by [`BundleBuilder`] when
/// `include_default_theme` is enabled.
const DEFAULT_THEME_ASSETS: &[(&str, &str)] = &[
    ("assets/artifact-theme.css", DEFAULT_ARTIFACT_THEME_CSS),
    ("assets/artifact-report.css", DEFAULT_ARTIFACT_REPORT_CSS),
];

/// Returns the bundled generic theme assets as `(relative_bundle_path, css_content)` pairs.
pub fn default_theme_assets() -> &'static [(&'static str, &'static str)] {
    DEFAULT_THEME_ASSETS
}

/// Options controlling how [`BundleBuilder`] packages a source directory into a verified bundle.
#[derive(Debug, Clone)]
pub struct BundleBuildOptions {
    pub src_dir: PathBuf,
    pub out_dir: PathBuf,
    pub id: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub entry: Option<String>,
    pub kind: Option<ArtifactKind>,
    pub include_default_theme: bool,
    pub overwrite_theme_files: bool,
    pub theme_dir: Option<PathBuf>,
    pub required_capabilities: Vec<String>,
    pub required_catalogue_ids: Vec<String>,
    pub limits: VerificationLimits,
}

impl BundleBuildOptions {
    pub fn new(src_dir: impl Into<PathBuf>, out_dir: impl Into<PathBuf>) -> Self {
        Self {
            src_dir: src_dir.into(),
            out_dir: out_dir.into(),
            id: None,
            title: None,
            summary: None,
            entry: None,
            kind: None,
            include_default_theme: true,
            overwrite_theme_files: false,
            theme_dir: None,
            required_capabilities: Vec::new(),
            required_catalogue_ids: Vec::new(),
            limits: VerificationLimits::default(),
        }
    }
}

/// Output produced by [`BundleBuilder::build`].
#[derive(Debug, Clone)]
pub struct BundleBuildResult {
    pub out_dir: PathBuf,
    pub manifest: ArtifactManifest,
    pub report: VerificationReport,
    pub injected_assets: Vec<String>,
}

/// Packages a static HTML/CSS/JS source directory into a self-contained, verified
/// `agent-artifacts` bundle with optional generic theme assets and `artifact-manifest.json`.
#[derive(Debug, Default, Clone)]
pub struct BundleBuilder;

impl BundleBuilder {
    pub fn new() -> Self {
        Self
    }

    pub fn build(&self, opts: &BundleBuildOptions) -> Result<BundleBuildResult, BuilderError> {
        let src_dir_buf = strip_trailing_slashes(&opts.src_dir);
        let src_dir = src_dir_buf.as_path();
        let src_meta = fs::symlink_metadata(src_dir)
            .map_err(|_| BuilderError::InvalidSourceDir(src_dir.display().to_string()))?;
        if src_meta.file_type().is_symlink() {
            return Err(BuilderError::SymlinkRejected(src_dir.display().to_string()));
        }
        if !src_meta.is_dir() {
            return Err(BuilderError::InvalidSourceDir(
                src_dir.display().to_string(),
            ));
        }

        let out_dir_buf = strip_trailing_slashes(&opts.out_dir);
        let out_dir = out_dir_buf.as_path();
        if let Ok(out_meta) = fs::symlink_metadata(out_dir) {
            if out_meta.file_type().is_symlink() {
                return Err(BuilderError::SymlinkRejected(out_dir.display().to_string()));
            }
            if !out_meta.is_dir() {
                return Err(BuilderError::InvalidOutputDir(format!(
                    "{} exists and is not a directory",
                    out_dir.display()
                )));
            }
        }

        let canonical_src = fs::canonicalize(src_dir)?;
        let candidate_out = resolve_candidate_out_path(out_dir)
            .map_err(|e| BuilderError::InvalidOutputDir(e.to_string()))?;

        // H2 + LOW-4: reject overlapping src_dir <-> out_dir BEFORE creating any parent directories.
        if candidate_out.starts_with(&canonical_src) || canonical_src.starts_with(&candidate_out) {
            return Err(BuilderError::OutputInsideSource(
                out_dir.display().to_string(),
            ));
        }

        // H2 + LOW-4: also reject overlapping theme_dir <-> out_dir in BOTH directions.
        if let Some(ref theme_dir_raw) = opts.theme_dir {
            let theme_dir_buf = strip_trailing_slashes(theme_dir_raw);
            if let Ok(canon_theme) = fs::canonicalize(&theme_dir_buf) {
                if candidate_out.starts_with(&canon_theme)
                    || canon_theme.starts_with(&candidate_out)
                {
                    return Err(BuilderError::InvalidOutputDir(format!(
                        "output directory {} overlaps with theme directory",
                        out_dir.display()
                    )));
                }
            }
        }

        if let Some(parent) = out_dir.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        // H2: if candidate_out exists and is non-empty, ONLY allow replacing a recognised previous
        // artifact bundle (containing a regular non-symlink artifact-manifest.json).
        if candidate_out.exists() {
            let mut entries = fs::read_dir(&candidate_out)?;
            let is_non_empty = entries.next().is_some();
            if is_non_empty {
                let manifest_path = candidate_out.join(MANIFEST_FILENAME);
                let is_bundle = fs::symlink_metadata(&manifest_path)
                    .map(|m| !m.file_type().is_symlink() && m.is_file())
                    .unwrap_or(false);
                if !is_bundle {
                    return Err(BuilderError::InvalidOutputDir(format!(
                        "refusing to replace non-empty directory {} without a regular {MANIFEST_FILENAME}",
                        out_dir.display()
                    )));
                }
            }
        }

        // Load optional existing manifest for default metadata fields.
        let existing_manifest = load_existing_manifest(src_dir, &opts.limits)?;

        // Prepare sibling staging directory adjacent to candidate_out with mode 0700 on Unix (M8).
        let stage_parent = candidate_out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(stage_parent)?;
        let stage_dir = stage_parent.join(format!(".tmp-artifact-build-{}", Uuid::now_v7()));
        create_private_dir(&stage_dir)?;

        let result = self.build_into_stage(src_dir, &stage_dir, opts, existing_manifest.as_ref());
        let (manifest, injected_assets, report) = match result {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
        };

        // Replace candidate_out (same canonical path checked above) with the verified staging directory.
        if candidate_out.exists() {
            let backup_dir = stage_parent.join(format!(".tmp-artifact-old-{}", Uuid::now_v7()));
            if fs::rename(&candidate_out, &backup_dir).is_ok() {
                if let Err(e) = fs::rename(&stage_dir, &candidate_out) {
                    let _ = fs::rename(&backup_dir, &candidate_out);
                    let _ = fs::remove_dir_all(&stage_dir);
                    return Err(BuilderError::Io(e));
                }
                let _ = fs::remove_dir_all(&backup_dir);
            } else {
                // Fallback if cross-device or busy directory.
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(BuilderError::InvalidOutputDir(format!(
                    "failed to replace existing output directory {}",
                    out_dir.display()
                )));
            }
        } else if let Err(e) = fs::rename(&stage_dir, &candidate_out) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(BuilderError::Io(e));
        }

        Ok(BundleBuildResult {
            out_dir: candidate_out,
            manifest,
            report,
            injected_assets,
        })
    }

    fn build_into_stage(
        &self,
        src_dir: &Path,
        stage_dir: &Path,
        opts: &BundleBuildOptions,
        existing: Option<&ArtifactManifest>,
    ) -> Result<(ArtifactManifest, Vec<String>, VerificationReport), BuilderError> {
        let mut folded_files: BTreeMap<String, String> = BTreeMap::new();
        let mut folded_dirs: BTreeMap<String, String> = BTreeMap::new();
        let mut staged_files: BTreeMap<String, ManifestFile> = BTreeMap::new();
        let mut injected_assets: Vec<String> = Vec::new();
        let mut total_bytes: u64 = 0;

        // 1. Copy all regular files from src_dir safely.
        copy_tree_safe(
            src_dir,
            "",
            stage_dir,
            true,
            false,
            &opts.limits,
            &mut folded_files,
            &mut folded_dirs,
            &mut staged_files,
            &mut total_bytes,
            None,
        )?;

        // 2. Optionally copy external read-only theme directory into assets/.
        if let Some(theme_dir_raw) = opts.theme_dir.as_deref() {
            let theme_dir_buf = strip_trailing_slashes(theme_dir_raw);
            let theme_dir = theme_dir_buf.as_path();
            let theme_meta = fs::symlink_metadata(theme_dir)
                .map_err(|_| BuilderError::InvalidThemeDir(theme_dir.display().to_string()))?;
            if theme_meta.file_type().is_symlink() {
                return Err(BuilderError::SymlinkRejected(
                    theme_dir.display().to_string(),
                ));
            }
            if !theme_meta.is_dir() {
                return Err(BuilderError::InvalidThemeDir(
                    theme_dir.display().to_string(),
                ));
            }

            copy_tree_safe(
                theme_dir,
                "assets",
                stage_dir,
                false,
                opts.overwrite_theme_files,
                &opts.limits,
                &mut folded_files,
                &mut folded_dirs,
                &mut staged_files,
                &mut total_bytes,
                Some(&mut injected_assets),
            )?;
        }

        // 3. Optionally inject bundled generic theme assets under assets/.
        if opts.include_default_theme {
            for (rel_path, content) in DEFAULT_THEME_ASSETS {
                let norm = validate_path_for_builder(rel_path)?;
                let folded = unicode_case_fold(&norm);
                if staged_files.contains_key(&norm) || folded_files.contains_key(&folded) {
                    if !opts.overwrite_theme_files {
                        continue;
                    }
                } else {
                    register_dir_prefixes(&norm, &mut folded_dirs)?;
                    folded_files.insert(folded, norm.clone());
                }

                let dst = stage_dir.join(&norm);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                let bytes = content.as_bytes();
                let size_bytes = bytes.len() as u64;
                total_bytes = total_bytes.saturating_add(size_bytes);
                let mut f = File::create(&dst)?;
                f.write_all(bytes)?;
                f.sync_all()?;

                staged_files.insert(
                    norm.clone(),
                    ManifestFile {
                        path: norm.clone(),
                        size_bytes,
                        sha256: sha256_hex(bytes),
                        media_type: detect_media_type(&norm),
                    },
                );
                if !injected_assets.contains(&norm) {
                    injected_assets.push(norm);
                }
            }
        }

        injected_assets.sort();

        // 4. Resolve manifest metadata.
        let raw_entry = opts
            .entry
            .clone()
            .or_else(|| existing.map(|m| m.entry.clone()))
            .unwrap_or_else(|| "index.html".to_string());
        let entry = validate_path_for_builder(&raw_entry)?;
        if !staged_files.contains_key(&entry) {
            return Err(BuilderError::MissingEntry(entry));
        }

        let id = if let Some(ref raw_id) = opts.id {
            ArtifactId::new(raw_id.clone()).map_err(BuilderError::InvalidId)?
        } else if let Some(existing_m) = existing {
            existing_m.id.clone()
        } else {
            derive_artifact_id(src_dir)?
        };

        let title = opts
            .title
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing.map(|m| m.title.clone()))
            .unwrap_or_else(|| id.to_string());

        let description = opts
            .summary
            .clone()
            .or_else(|| existing.and_then(|m| m.description.clone()));

        let kind = opts
            .kind
            .or_else(|| existing.map(|m| m.kind))
            .unwrap_or(ArtifactKind::Bundle);

        let mut required_capabilities = if !opts.required_capabilities.is_empty() {
            opts.required_capabilities.clone()
        } else {
            existing
                .map(|m| m.required_capabilities.clone())
                .unwrap_or_default()
        };
        required_capabilities.sort();
        required_capabilities.dedup();

        let mut required_catalogue_ids = if !opts.required_catalogue_ids.is_empty() {
            opts.required_catalogue_ids.clone()
        } else {
            existing
                .map(|m| m.required_catalogue_ids.clone())
                .unwrap_or_default()
        };
        required_catalogue_ids.sort();
        required_catalogue_ids.dedup();

        let files: Vec<ManifestFile> = staged_files.into_values().collect();
        let metadata = existing.map(|m| m.metadata.clone()).unwrap_or_default();

        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
            id,
            title,
            description,
            kind,
            entry,
            created_at: existing.and_then(|m| m.created_at.clone()),
            required_capabilities,
            required_catalogue_ids,
            files,
            metadata,
        };

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let mut mf = File::create(stage_dir.join(MANIFEST_FILENAME))?;
        mf.write_all(&manifest_bytes)?;
        mf.sync_all()?;
        drop(mf);

        // 5. Verify staged output before returning.
        let report = ArtifactBundleVerifier::new()
            .with_limits(opts.limits.clone())
            .verify_dir(stage_dir)?;

        Ok((manifest, injected_assets, report))
    }
}

fn load_existing_manifest(
    src_dir: &Path,
    limits: &VerificationLimits,
) -> Result<Option<ArtifactManifest>, BuilderError> {
    let manifest_path = src_dir.join(MANIFEST_FILENAME);
    let Ok(meta) = fs::symlink_metadata(&manifest_path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Err(BuilderError::SymlinkRejected(MANIFEST_FILENAME.to_string()));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    let file = open_no_follow(&manifest_path)?;
    let mut bytes = Vec::new();
    file.take(limits.max_manifest_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limits.max_manifest_bytes {
        return Err(BuilderError::Verification(
            VerificationError::ManifestTooLarge {
                limit: limits.max_manifest_bytes,
            },
        ));
    }
    // L4: never echo raw manifest contents in parse error messages.
    let parsed: ArtifactManifest = serde_json::from_slice(&bytes).map_err(|e| {
        BuilderError::Verification(VerificationError::InvalidManifest(format!(
            "JSON error at line {} column {}",
            e.line(),
            e.column()
        )))
    })?;
    Ok(Some(parsed))
}

fn create_private_dir(path: &Path) -> Result<(), BuilderError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

/// Resolves `out_dir` against the deepest existing ancestor without creating any directories.
/// Rejects `..` (`Component::ParentDir`) so symlinks cannot bypass overlap checks via traversal.
fn resolve_candidate_out_path(out_dir: &Path) -> std::io::Result<PathBuf> {
    if out_dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output directory must not contain '..' path components",
        ));
    }
    let abs = if out_dir.is_absolute() {
        out_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(out_dir)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        if !matches!(comp, std::path::Component::CurDir) {
            normalized.push(comp.as_os_str());
        }
    }
    let mut existing = normalized.as_path();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            suffix.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(parent) => existing = parent,
            None => break,
        }
    }
    let mut resolved = if existing.exists() {
        fs::canonicalize(existing)?
    } else {
        existing.to_path_buf()
    };
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn is_hidden_rel_path(rel_path: &str) -> bool {
    rel_path.split('/').any(|seg| seg.starts_with('.'))
}

#[allow(clippy::too_many_arguments)]
fn copy_tree_safe(
    root: &Path,
    prefix: &str,
    stage_dir: &Path,
    skip_manifest: bool,
    overwrite: bool,
    limits: &VerificationLimits,
    folded_files: &mut BTreeMap<String, String>,
    folded_dirs: &mut BTreeMap<String, String>,
    staged_files: &mut BTreeMap<String, ManifestFile>,
    total_bytes: &mut u64,
    mut injected: Option<&mut Vec<String>>,
) -> Result<(), BuilderError> {
    let mut entries = Vec::new();
    let max_entries = limits
        .max_file_count
        .saturating_mul(4)
        .max(limits.max_file_count);
    for entry_res in WalkDir::new(root)
        .follow_links(false)
        .min_depth(1)
        .max_depth(limits.max_depth + 1)
        .into_iter()
        // M3 + LOW-3: prune hidden dotfiles/dotdirs BEFORE enforcing the traversal entry cap.
        .filter_entry(|e| e.depth() == 0 || !e.file_name().to_string_lossy().starts_with('.'))
    {
        let dir_entry = entry_res
            .map_err(|e| BuilderError::Io(std::io::Error::other(format!("walkdir error: {e}"))))?;
        if dir_entry.depth() > limits.max_depth {
            return Err(BuilderError::Verification(
                VerificationError::MaxDepthExceeded {
                    actual: dir_entry.depth(),
                    limit: limits.max_depth,
                },
            ));
        }
        // L6: enforce traversal cap during WalkDir before buffering unbounded entries.
        if entries.len() >= max_entries {
            return Err(BuilderError::Verification(
                VerificationError::TooManyFiles {
                    actual: entries.len() + 1,
                    limit: limits.max_file_count,
                },
            ));
        }
        entries.push(dir_entry);
    }
    entries.sort_by(|a, b| a.path().cmp(b.path()));

    for dir_entry in entries {
        let file_type = dir_entry.file_type();
        let rel = dir_entry
            .path()
            .strip_prefix(root)
            .map_err(|_| BuilderError::InvalidPath(dir_entry.path().display().to_string()))?;
        let raw_rel = rel.to_string_lossy().to_string();

        // M3: always skip hidden dotfiles/dotdirs (verifier rejects them unconditionally).
        if is_hidden_rel_path(&raw_rel) {
            continue;
        }

        if file_type.is_symlink() {
            return Err(BuilderError::SymlinkRejected(raw_rel));
        }

        let rel_norm = validate_path_for_builder(&raw_rel)?;
        let target_rel = if prefix.is_empty() {
            rel_norm.clone()
        } else {
            format!("{prefix}/{rel_norm}")
        };
        let target_norm = validate_path_for_builder(&target_rel)?;

        if file_type.is_dir() {
            let folded = unicode_case_fold(&target_norm);
            if let Some(prev) = folded_dirs.get(&folded) {
                if prev != &target_norm {
                    return Err(BuilderError::PathCollision {
                        first: prev.clone(),
                        second: target_norm,
                    });
                }
            } else {
                folded_dirs.insert(folded, target_norm.clone());
            }
            continue;
        }

        if !file_type.is_file() {
            return Err(BuilderError::UnsupportedFileType(target_norm));
        }

        if skip_manifest && target_norm == MANIFEST_FILENAME {
            continue;
        }

        let folded = unicode_case_fold(&target_norm);
        if let Some(prev) = folded_files.get(&folded) {
            if prev != &target_norm {
                return Err(BuilderError::PathCollision {
                    first: prev.clone(),
                    second: target_norm,
                });
            }
            if !overwrite {
                continue;
            }
        } else {
            if staged_files.len() + 1 > limits.max_file_count {
                return Err(BuilderError::Verification(
                    VerificationError::TooManyFiles {
                        actual: staged_files.len() + 1,
                        limit: limits.max_file_count,
                    },
                ));
            }
            register_dir_prefixes(&target_norm, folded_dirs)?;
            folded_files.insert(folded, target_norm.clone());
        }

        let remaining = limits.max_total_bytes.saturating_sub(*total_bytes);
        // L6: check every ancestor component for symlinks before opening.
        let safe_src_path = resolve_no_symlink_components(root, &rel_norm)?;
        let src_file = open_no_follow(&safe_src_path)?;
        if !src_file.metadata()?.is_file() {
            return Err(BuilderError::UnsupportedFileType(target_norm));
        }
        let mut buf = Vec::new();
        src_file
            .take(remaining.saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > remaining {
            return Err(BuilderError::Verification(
                VerificationError::BundleTooLarge {
                    actual: total_bytes.saturating_add(buf.len() as u64),
                    limit: limits.max_total_bytes,
                },
            ));
        }

        let dst_path = stage_dir.join(&target_norm);
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut dst = File::create(&dst_path)?;
        dst.write_all(&buf)?;
        dst.sync_all()?;

        let size_bytes = buf.len() as u64;
        *total_bytes = total_bytes.saturating_add(size_bytes);
        let sha256 = sha256_hex(&buf);
        let media_type = detect_media_type(&target_norm);

        staged_files.insert(
            target_norm.clone(),
            ManifestFile {
                path: target_norm.clone(),
                size_bytes,
                sha256,
                media_type,
            },
        );
        if let Some(ref mut list) = injected {
            if !list.contains(&target_norm) {
                list.push(target_norm);
            }
        }
    }

    Ok(())
}

fn validate_path_for_builder(raw: &str) -> Result<String, BuilderError> {
    match validate_and_normalize_posix_path(raw) {
        Ok(p) => Ok(p),
        Err(VerificationError::NonNfcPath { path, normalized }) => {
            Err(BuilderError::NonNfcPath { path, normalized })
        }
        Err(_) => Err(BuilderError::InvalidPath(raw.to_string())),
    }
}

fn register_dir_prefixes(
    rel_path: &str,
    folded_dirs: &mut BTreeMap<String, String>,
) -> Result<(), BuilderError> {
    let mut prefix = String::new();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let folded = unicode_case_fold(&prefix);
        if let Some(prev) = folded_dirs.get(&folded) {
            if prev != &prefix {
                return Err(BuilderError::PathCollision {
                    first: prev.clone(),
                    second: prefix,
                });
            }
        } else {
            folded_dirs.insert(folded, prefix.clone());
        }
    }
    Ok(())
}

fn derive_artifact_id(src_dir: &Path) -> Result<ArtifactId, BuilderError> {
    let raw_name = src_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact")
        .nfc()
        .collect::<String>();

    let mut sanitized = String::with_capacity(raw_name.len().min(128));
    for ch in raw_name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            sanitized.push(ch);
        } else if !sanitized.ends_with('-') {
            sanitized.push('-');
        }
        if sanitized.len() >= 128 {
            break;
        }
    }
    let trimmed = sanitized.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let candidate = if trimmed.is_empty() {
        "artifact".to_string()
    } else {
        trimmed.to_string()
    };
    ArtifactId::new(candidate).map_err(BuilderError::InvalidId)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn builds_bundle_with_default_theme_and_verifies() {
        let src = tempdir().expect("src");
        let out_parent = tempdir().expect("out parent");
        let out = out_parent.path().join("dist");

        fs::write(
            src.path().join("index.html"),
            r#"<!doctype html><html><head>
            <link rel="stylesheet" href="./assets/artifact-theme.css">
            <link rel="stylesheet" href="/assets/artifact-report.css">
            </head><body><main class="aa-page"><h1>Hello</h1></main></body></html>"#,
        )
        .expect("write html");

        let mut opts = BundleBuildOptions::new(src.path(), &out);
        opts.id = Some("demo-report".to_string());
        opts.title = Some("Demo Report".to_string());
        opts.summary = Some("Self-contained test report".to_string());

        let result = BundleBuilder::new().build(&opts).expect("build");
        assert_eq!(result.manifest.id.as_str(), "demo-report");
        assert_eq!(result.manifest.title, "Demo Report");
        assert_eq!(
            result.manifest.description.as_deref(),
            Some("Self-contained test report")
        );
        assert!(out.join(MANIFEST_FILENAME).is_file());
        assert!(out.join("assets/artifact-theme.css").is_file());
        assert!(out.join("assets/artifact-report.css").is_file());
        assert_eq!(
            result.injected_assets,
            vec!["assets/artifact-report.css", "assets/artifact-theme.css"]
        );

        let verified = ArtifactBundleVerifier::new()
            .verify_dir(&out)
            .expect("verify built bundle");
        assert_eq!(verified.bundle_sha256, result.report.bundle_sha256);
    }

    #[test]
    fn theme_dir_copies_into_assets_without_overwriting_project_files() {
        let src = tempdir().expect("src");
        let theme = tempdir().expect("theme");
        let out_parent = tempdir().expect("out parent");
        let out = out_parent.path().join("dist");

        fs::create_dir_all(src.path().join("assets")).expect("mkdir assets");
        fs::write(
            src.path().join("assets/custom.css"),
            "/* project override */",
        )
        .expect("write project css");
        fs::write(
            src.path().join("index.html"),
            r#"<html><head><link rel="stylesheet" href="./assets/custom.css"><link rel="stylesheet" href="./assets/extra.css"></head></html>"#,
        )
        .expect("write html");

        fs::write(theme.path().join("custom.css"), "/* theme default */").expect("theme custom");
        fs::write(theme.path().join("extra.css"), "/* theme extra */").expect("theme extra");

        let mut opts = BundleBuildOptions::new(src.path(), &out);
        opts.include_default_theme = false;
        opts.theme_dir = Some(theme.path().to_path_buf());

        let result = BundleBuilder::new().build(&opts).expect("build");
        let custom_out = fs::read_to_string(out.join("assets/custom.css")).expect("read custom");
        assert_eq!(custom_out, "/* project override */");
        let extra_out = fs::read_to_string(out.join("assets/extra.css")).expect("read extra");
        assert_eq!(extra_out, "/* theme extra */");
        assert_eq!(result.injected_assets, vec!["assets/extra.css"]);
    }

    #[cfg(unix)]
    #[test]
    fn builder_rejects_symlinks_in_source_and_theme_dirs() {
        let src = tempdir().expect("src");
        let outside = tempdir().expect("outside");
        let out_parent = tempdir().expect("out parent");
        let out = out_parent.path().join("dist");

        fs::write(src.path().join("index.html"), "<html></html>").expect("html");
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "secret").expect("secret");
        std::os::unix::fs::symlink(&secret, src.path().join("leak.txt")).expect("symlink");

        let opts = BundleBuildOptions::new(src.path(), &out);
        let err = BundleBuilder::new()
            .build(&opts)
            .expect_err("symlink in src");
        assert!(matches!(err, BuilderError::SymlinkRejected(_)));

        // Now symlink inside theme_dir.
        fs::remove_file(src.path().join("leak.txt")).expect("rm");
        let theme = tempdir().expect("theme");
        std::os::unix::fs::symlink(&secret, theme.path().join("theme.css")).expect("theme symlink");
        let mut opts2 = BundleBuildOptions::new(src.path(), &out);
        opts2.theme_dir = Some(theme.path().to_path_buf());
        let err2 = BundleBuilder::new()
            .build(&opts2)
            .expect_err("symlink in theme");
        assert!(matches!(err2, BuilderError::SymlinkRejected(_)));
    }

    #[test]
    fn builder_rejects_output_inside_source() {
        let src = tempdir().expect("src");
        fs::write(src.path().join("index.html"), "<html></html>").expect("html");
        let nested_out = src.path().join("dist");
        let opts = BundleBuildOptions::new(src.path(), &nested_out);
        let err = BundleBuilder::new()
            .build(&opts)
            .expect_err("nested output");
        assert!(matches!(err, BuilderError::OutputInsideSource(_)));
    }

    #[test]
    fn builder_rejects_output_ancestor_of_source_and_non_bundle_existing_dir() {
        let parent = tempdir().expect("parent");
        let src = parent.path().join("src");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("index.html"), "<html></html>").expect("html");

        // out_dir is an ancestor of src_dir -> must refuse!
        let opts = BundleBuildOptions::new(&src, parent.path());
        let err = BundleBuilder::new()
            .build(&opts)
            .expect_err("out_dir ancestor of src");
        assert!(matches!(err, BuilderError::OutputInsideSource(_)));

        // out_dir overlaps theme_dir -> must refuse!
        let theme_parent = tempdir().expect("theme_parent");
        let theme = theme_parent.path().join("theme");
        fs::create_dir_all(&theme).expect("mkdir theme");
        let mut opts_theme = BundleBuildOptions::new(&src, theme_parent.path());
        opts_theme.theme_dir = Some(theme);
        let err_theme = BundleBuilder::new()
            .build(&opts_theme)
            .expect_err("out_dir overlaps theme_dir");
        assert!(matches!(err_theme, BuilderError::InvalidOutputDir(_)));

        // out_dir exists, is non-empty, and has NO artifact-manifest.json -> must refuse!
        let unrelated = tempdir().expect("unrelated");
        fs::write(unrelated.path().join("important.txt"), "do not wipe").expect("important");
        let opts_unrel = BundleBuildOptions::new(&src, unrelated.path());
        let err_unrel = BundleBuilder::new()
            .build(&opts_unrel)
            .expect_err("unrelated existing out_dir");
        assert!(matches!(err_unrel, BuilderError::InvalidOutputDir(_)));
        assert!(unrelated.path().join("important.txt").exists());
    }

    #[test]
    fn builder_skips_hidden_dotfiles_by_default() {
        let src = tempdir().expect("src");
        let out_parent = tempdir().expect("out_parent");
        let out = out_parent.path().join("dist");

        fs::write(src.path().join("index.html"), "<html></html>").expect("html");
        fs::write(src.path().join(".env"), "SECRET=123").expect("env");
        fs::create_dir_all(src.path().join(".git")).expect("mkdir .git");
        fs::write(src.path().join(".git/config"), "[core]").expect("git config");

        let opts = BundleBuildOptions::new(src.path(), &out);
        let res = BundleBuilder::new().build(&opts).expect("build");
        assert!(!out.join(".env").exists());
        assert!(!out.join(".git").exists());
        assert!(!res.report.files.iter().any(|f| f.path.starts_with('.')));
    }

    #[test]
    fn builder_large_hidden_dir_does_not_hit_file_limit() {
        let src = tempdir().expect("src");
        let out_parent = tempdir().expect("out_parent");
        let out = out_parent.path().join("dist");

        fs::write(src.path().join("index.html"), "<html></html>").expect("html");
        let git_dir = src.path().join(".git/objects");
        fs::create_dir_all(&git_dir).expect("mkdir .git/objects");
        for i in 0..50 {
            fs::write(git_dir.join(format!("obj{i}")), "x").expect("write obj");
        }

        let mut opts = BundleBuildOptions::new(src.path(), &out);
        opts.limits = VerificationLimits {
            max_file_count: 10,
            ..VerificationLimits::default()
        };
        let res = BundleBuilder::new()
            .build(&opts)
            .expect("hidden files must not exhaust max_file_count");
        assert!(!out.join(".git").exists());
        assert!(!res.report.files.iter().any(|f| f.path.starts_with('.')));
    }

    #[test]
    fn builder_rejects_nested_out_without_creating_parent_dirs() {
        let src = tempdir().expect("src");
        fs::write(src.path().join("index.html"), "<html></html>").expect("html");

        let nested_out = src.path().join("a/b/out");
        let opts = BundleBuildOptions::new(src.path(), &nested_out);
        let err = BundleBuilder::new()
            .build(&opts)
            .expect_err("nested output inside src must fail");
        assert!(matches!(err, BuilderError::OutputInsideSource(_)));
        assert!(
            !src.path().join("a").exists(),
            "rejected --out must not create parent directories inside src"
        );
    }

    #[cfg(unix)]
    #[test]
    fn builder_rejects_symlink_dotdot_overlap_bypass() {
        let base = tempdir().expect("base");
        let src = base.path().join("src");
        let other = base.path().join("other/d");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::create_dir_all(&other).expect("mkdir other/d");
        fs::write(src.join("index.html"), "<html></html>").expect("write index");
        fs::write(src.join("keep.txt"), "safe").expect("write keep");

        let link = base.path().join("ln");
        std::os::unix::fs::symlink(&other, &link).expect("symlink");

        // `ln/../../src` resolves lexically to `other/src` or through symlink to `base/src`.
        let tricky_out = link.join("../../src");
        let opts = BundleBuildOptions::new(&src, &tricky_out);
        let err = BundleBuilder::new()
            .build(&opts)
            .expect_err("symlink + '..' out_dir must be rejected");
        assert!(matches!(err, BuilderError::InvalidOutputDir(_)));
        assert!(src.join("keep.txt").exists());
    }
}
