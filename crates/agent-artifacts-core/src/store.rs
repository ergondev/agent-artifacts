use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::{Uuid, Version};

use crate::error::StoreError;
use crate::verifier::{validate_and_normalize_posix_path, VerificationReport, VerifiedFile};

const METADATA_FILENAME: &str = ".stored-bundle.json";
const FILES_DIRNAME: &str = "files";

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
}

/// Local filesystem implementation of [`ArtifactBlobStore`] using UUIDv7 keys
/// and atomic temp-file renames.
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
        let key = BlobKey::generate();
        let staging_name = format!(".tmp-{key}");
        let staging_dir = self.root.join(staging_name);
        let final_dir = self.root.join(key.as_str());

        if let Err(err) = (|| -> Result<StoredBundle, StoreError> {
            fs::create_dir_all(staging_dir.join(FILES_DIRNAME))?;
            let mut copied_total: u64 = 0;

            for file in &report.files {
                validate_and_normalize_posix_path(&file.path)
                    .map_err(|e| StoreError::InvalidPath(e.to_string()))?;

                let src_path = bundle_dir.join(&file.path);
                let dst_path = staging_dir.join(FILES_DIRNAME).join(&file.path);
                if let Some(parent) = dst_path.parent() {
                    fs::create_dir_all(parent)?;
                }

                let copied = copy_with_hard_limit(&src_path, &dst_path, max_bytes, copied_total)?;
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

            let meta_tmp = staging_dir.join(format!("{METADATA_FILENAME}.tmp"));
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
        let full_path = self
            .root
            .join(key.as_str())
            .join(FILES_DIRNAME)
            .join(safe_path);
        if !full_path.is_file() {
            return Err(StoreError::NotFound(format!("{key}/{rel_path}")));
        }

        let mut file = File::open(full_path)?;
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
        let mut deleted = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(key) = BlobKey::parse(&name) else {
                continue;
            };
            if !referenced.contains(&key) && entry.path().is_dir() {
                fs::remove_dir_all(entry.path())?;
                deleted.push(key);
            }
        }
        deleted.sort();
        Ok(deleted)
    }
}

fn copy_with_hard_limit(
    src_path: &Path,
    dst_path: &Path,
    max_total_bytes: u64,
    already_copied: u64,
) -> Result<u64, StoreError> {
    let mut src = File::open(src_path)?;
    let tmp_dst = dst_path.with_extension("part");
    let mut dst = File::create(&tmp_dst)?;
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
            drop(dst);
            let _ = fs::remove_file(&tmp_dst);
            return Err(StoreError::ByteLimitExceeded {
                actual: next_total,
                limit: max_total_bytes,
            });
        }
        dst.write_all(&buf[..n])?;
        written = written.saturating_add(n as u64);
    }

    dst.sync_all()?;
    drop(dst);
    fs::rename(&tmp_dst, dst_path)?;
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
    fn put_read_range_and_delete_unreferenced() {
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
        let deleted = store.delete_unreferenced(&keep).expect("gc");
        assert_eq!(deleted, vec![stored2.key]);
        assert!(store.load_metadata(&stored.key).is_ok());
    }

    #[test]
    fn put_enforces_hard_byte_limit() {
        let bundle_dir = tempdir().expect("bundle dir");
        let store_dir = tempdir().expect("store dir");
        let report = make_bundle(bundle_dir.path());
        let store = LocalFsBlobStore::open(store_dir.path()).expect("open store");

        let err = store
            .put_verified(&report, bundle_dir.path(), 10)
            .expect_err("limit exceeded");
        assert!(matches!(err, StoreError::ByteLimitExceeded { .. }));
    }
}
