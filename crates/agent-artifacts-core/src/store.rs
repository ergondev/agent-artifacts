use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::{Uuid, Version};

use crate::error::StoreError;
use crate::verifier::{
    open_no_follow, strip_trailing_slashes, validate_and_normalize_posix_path, VerificationReport,
    VerifiedFile,
};

const METADATA_FILENAME: &str = ".stored-bundle.json";
const FILES_DIRNAME: &str = "files";
pub const DEFAULT_GC_GRACE_PERIOD: Duration = Duration::from_secs(3600);

/// Validated UUIDv7 key identifying an immutable stored bundle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BlobKey(String);

impl BlobKey {
    pub fn generate() -> Self {
        Self(Uuid::now_v7().to_string())
    }

    pub fn parse(raw: impl Into<String>) -> Result<Self, StoreError> {
        let s = raw.into();
        let parsed = Uuid::parse_str(&s).map_err(|_| StoreError::InvalidBlobKey(s.clone()))?;
        if parsed.get_version() != Some(Version::SortRand) {
            return Err(StoreError::InvalidBlobKey(s));
        }
        Ok(Self(parsed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BlobKey {
    type Error = StoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<BlobKey> for String {
    fn from(value: BlobKey) -> Self {
        value.0
    }
}

impl fmt::Display for BlobKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredBundle {
    pub key: BlobKey,
    pub artifact_id: String,
    pub bundle_sha256: String,
    pub entry: String,
    pub total_bytes: u64,
    pub files: Vec<VerifiedFile>,
}

/// Immutable static bundle byte store.
pub trait ArtifactBlobStore: Send + Sync {
    fn put_verified(
        &self,
        report: &VerificationReport,
        bundle_dir: &Path,
        max_bytes: u64,
    ) -> Result<StoredBundle, StoreError>;

    fn read_range(
        &self,
        key: &BlobKey,
        rel_path: &str,
        start: u64,
        len: Option<u64>,
    ) -> Result<Vec<u8>, StoreError>;

    fn delete_unreferenced(
        &self,
        referenced: &BTreeSet<BlobKey>,
    ) -> Result<Vec<BlobKey>, StoreError>;

    fn delete_unreferenced_with_grace(
        &self,
        referenced: &BTreeSet<BlobKey>,
        grace_period: Duration,
    ) -> Result<Vec<BlobKey>, StoreError>;
}

/// Local filesystem implementation of [`ArtifactBlobStore`] using UUIDv7 keys,
/// sibling staging directories, symlink-safe streaming hash verification, and atomic renames.
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    root: PathBuf,
}

impl LocalFsBlobStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load_metadata(&self, key: &BlobKey) -> Result<StoredBundle, StoreError> {
        let meta_path = self.root.join(key.as_str()).join(METADATA_FILENAME);
        if !meta_path.is_file() {
            return Err(StoreError::NotFound(key.to_string()));
        }
        let raw = fs::read_to_string(meta_path)?;
        let bundle = serde_json::from_str(&raw)?;
        Ok(bundle)
    }

    pub fn list_bundles(&self) -> Result<Vec<StoredBundle>, StoreError> {
        let mut bundles = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Ok(key) = BlobKey::parse(&name) {
                if let Ok(meta) = self.load_metadata(&key) {
                    bundles.push(meta);
                }
            }
        }
        bundles.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(bundles)
    }
}

impl ArtifactBlobStore for LocalFsBlobStore {
    fn put_verified(
        &self,
        report: &VerificationReport,
        bundle_dir: &Path,
        max_bytes: u64,
    ) -> Result<StoredBundle, StoreError> {
        let bundle_dir_buf = strip_trailing_slashes(bundle_dir);
        let bundle_dir = bundle_dir_buf.as_path();
        let root_meta = fs::symlink_metadata(bundle_dir)?;
        if root_meta.file_type().is_symlink() {
            return Err(StoreError::SymlinkRejected(
                bundle_dir.display().to_string(),
            ));
        }

        let key = BlobKey::generate();
        let staging_dir = self.root.join(format!(".tmp-{key}"));
        let final_dir = self.root.join(key.as_str());

        if let Err(err) = (|| -> Result<StoredBundle, StoreError> {
            fs::create_dir_all(staging_dir.join(FILES_DIRNAME))?;
            let mut copied_total: u64 = 0;

            for file in &report.files {
                let safe_rel = validate_and_normalize_posix_path(&file.path)
                    .map_err(|e| StoreError::InvalidPath(e.to_string()))?;

                let src_path = resolve_no_symlink_components(bundle_dir, &safe_rel)?;
                let dst_path = staging_dir.join(FILES_DIRNAME).join(&safe_rel);
                if let Some(parent) = dst_path.parent() {
                    fs::create_dir_all(parent)?;
                }

                let copied = copy_verified_streaming(
                    &src_path,
                    &dst_path,
                    &safe_rel,
                    file.size_bytes,
                    &file.sha256,
                    max_bytes,
                    copied_total,
                )?;
                copied_total = copied_total.saturating_add(copied);
            }

            let stored = StoredBundle {
                key: key.clone(),
                artifact_id: report.manifest.id.to_string(),
                bundle_sha256: report.bundle_sha256.clone(),
                entry: report.entry.clone(),
                total_bytes: copied_total,
                files: report.files.clone(),
            };

            let meta_tmp = staging_dir.join("metadata.tmp");
            let meta_final = staging_dir.join(METADATA_FILENAME);
            let mut f = File::create(&meta_tmp)?;
            let serialized = serde_json::to_vec_pretty(&stored)?;
            f.write_all(&serialized)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&meta_tmp, &meta_final)?;

            fs::rename(&staging_dir, &final_dir)?;
            Ok(stored)
        })() {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        self.load_metadata(&key)
    }

    fn read_range(
        &self,
        key: &BlobKey,
        rel_path: &str,
        start: u64,
        len: Option<u64>,
    ) -> Result<Vec<u8>, StoreError> {
        let safe_path = validate_and_normalize_posix_path(rel_path)
            .map_err(|e| StoreError::InvalidPath(e.to_string()))?;
        let base_dir = self.root.join(key.as_str()).join(FILES_DIRNAME);
        let full_path = resolve_no_symlink_components(&base_dir, &safe_path)?;
        let mut file = open_no_follow(&full_path)?;
        if !file.metadata()?.is_file() {
            return Err(StoreError::NotFound(format!("{key}/{rel_path}")));
        }

        file.seek(SeekFrom::Start(start))?;
        match len {
            Some(max_len) => {
                let mut buf = Vec::new();
                file.take(max_len).read_to_end(&mut buf)?;
                Ok(buf)
            }
            None => {
                let mut buf = Vec::new();
                file.read_to_end(&mut buf)?;
                Ok(buf)
            }
        }
    }

    fn delete_unreferenced(
        &self,
        referenced: &BTreeSet<BlobKey>,
    ) -> Result<Vec<BlobKey>, StoreError> {
        self.delete_unreferenced_with_grace(referenced, DEFAULT_GC_GRACE_PERIOD)
    }

    fn delete_unreferenced_with_grace(
        &self,
        referenced: &BTreeSet<BlobKey>,
        grace_period: Duration,
    ) -> Result<Vec<BlobKey>, StoreError> {
        let now = SystemTime::now();
        let mut deleted = Vec::new();

        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();

            if !is_past_grace(&path, now, grace_period) {
                continue;
            }

            if name.starts_with(".tmp-") && path.is_dir() {
                let _ = fs::remove_dir_all(&path);
                continue;
            }

            let Ok(key) = BlobKey::parse(&name) else {
                continue;
            };
            if !referenced.contains(&key) && path.is_dir() {
                fs::remove_dir_all(&path)?;
                deleted.push(key);
            }
        }
        deleted.sort();
        Ok(deleted)
    }
}

fn is_past_grace(path: &Path, now: SystemTime, grace_period: Duration) -> bool {
    if grace_period.is_zero() {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(age) = now.duration_since(modified) else {
        return false;
    };
    age >= grace_period
}

fn resolve_no_symlink_components(root: &Path, rel_path: &str) -> Result<PathBuf, StoreError> {
    let mut current = root.to_path_buf();
    for segment in rel_path.split('/') {
        current.push(segment);
        let meta = fs::symlink_metadata(&current)?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::SymlinkRejected(rel_path.to_string()));
        }
    }
    Ok(current)
}

fn copy_verified_streaming(
    src_path: &Path,
    dst_path: &Path,
    rel_path: &str,
    expected_size: u64,
    expected_sha256: &str,
    max_total_bytes: u64,
    already_copied: u64,
) -> Result<u64, StoreError> {
    let mut src = open_no_follow(src_path)?;
    if !src.metadata()?.is_file() {
        return Err(StoreError::IntegrityMismatch {
            path: rel_path.to_string(),
            reason: "source path is not a regular file".to_string(),
        });
    }
    let mut dst = File::create(dst_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut written: u64 = 0;

    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let next_total = already_copied
            .saturating_add(written)
            .saturating_add(n as u64);
        if next_total > max_total_bytes {
            return Err(StoreError::ByteLimitExceeded {
                actual: next_total,
                limit: max_total_bytes,
            });
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        written = written.saturating_add(n as u64);
    }

    if written != expected_size {
        return Err(StoreError::IntegrityMismatch {
            path: rel_path.to_string(),
            reason: format!("expected {expected_size} bytes, got {written} bytes"),
        });
    }

    let digest = hasher.finalize();
    let mut actual_sha = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut actual_sha, "{byte:02x}");
    }
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(StoreError::IntegrityMismatch {
            path: rel_path.to_string(),
            reason: "sha256 digest changed after verification".to_string(),
        });
    }

    dst.sync_all()?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        ArtifactId, ArtifactKind, ArtifactManifest, ARTIFACT_MANIFEST_SCHEMA_VERSION,
    };
    use crate::verifier::{ArtifactBundleVerifier, MANIFEST_FILENAME};
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn make_bundle(dir: &Path) -> VerificationReport {
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
            id: ArtifactId::new("store-demo").expect("id"),
            title: "Store Demo".to_string(),
            description: None,
            kind: ArtifactKind::Bundle,
            entry: "index.html".to_string(),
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
        fs::write(dir.join("index.html"), b"hello static world").expect("write html");
        ArtifactBundleVerifier::new()
            .verify_dir(dir)
            .expect("verify")
    }

    #[test]
    fn put_read_range_and_gc_grace_period() {
        let bundle_dir = tempdir().expect("bundle dir");
        let store_dir = tempdir().expect("store dir");
        let report = make_bundle(bundle_dir.path());
        let store = LocalFsBlobStore::open(store_dir.path()).expect("open store");

        let stored = store
            .put_verified(&report, bundle_dir.path(), 1024 * 1024)
            .expect("put");
        let slice = store
            .read_range(&stored.key, "index.html", 6, Some(6))
            .expect("read range");
        assert_eq!(slice, b"static");

        let stored2 = store
            .put_verified(&report, bundle_dir.path(), 1024 * 1024)
            .expect("put second");

        let mut keep = BTreeSet::new();
        keep.insert(stored.key.clone());

        // Within grace period: nothing deleted.
        let skipped = store
            .delete_unreferenced_with_grace(&keep, Duration::from_secs(3600))
            .expect("gc grace");
        assert!(skipped.is_empty());

        // Past grace period: unreferenced deleted + stale .tmp-* removed.
        let stale_tmp = store_dir.path().join(".tmp-stale-dir");
        fs::create_dir_all(&stale_tmp).expect("mkdir stale tmp");
        let deleted = store
            .delete_unreferenced_with_grace(&keep, Duration::ZERO)
            .expect("gc zero");
        assert_eq!(deleted, vec![stored2.key]);
        assert!(!stale_tmp.exists());
        assert!(store.load_metadata(&stored.key).is_ok());
    }

    #[test]
    fn put_enforces_hard_byte_limit_and_detects_tampering() {
        let bundle_dir = tempdir().expect("bundle dir");
        let store_dir = tempdir().expect("store dir");
        let report = make_bundle(bundle_dir.path());
        let store = LocalFsBlobStore::open(store_dir.path()).expect("open store");

        let err = store
            .put_verified(&report, bundle_dir.path(), 10)
            .expect_err("limit exceeded");
        assert!(matches!(err, StoreError::ByteLimitExceeded { .. }));

        // Tamper with file after verification -> SHA mismatch rejected.
        fs::write(bundle_dir.path().join("index.html"), b"HELLO static world").expect("tamper");
        let err2 = store
            .put_verified(&report, bundle_dir.path(), 1024 * 1024)
            .expect_err("tamper detected");
        assert!(matches!(err2, StoreError::IntegrityMismatch { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn put_rejects_symlink_swap_after_verification() {
        let bundle_dir = tempdir().expect("bundle dir");
        let outside = tempdir().expect("outside");
        let store_dir = tempdir().expect("store dir");
        let report = make_bundle(bundle_dir.path());
        let store = LocalFsBlobStore::open(store_dir.path()).expect("open store");

        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"hello static world").expect("write secret");
        fs::remove_file(bundle_dir.path().join("index.html")).expect("rm");
        std::os::unix::fs::symlink(&secret, bundle_dir.path().join("index.html")).expect("symlink");

        let err = store
            .put_verified(&report, bundle_dir.path(), 1024 * 1024)
            .expect_err("symlink swap rejected");
        assert!(matches!(err, StoreError::SymlinkRejected(_)));
    }
}
