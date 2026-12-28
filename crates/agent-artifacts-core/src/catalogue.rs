use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CatalogueError;
use crate::manifest::ArtifactManifest;

/// Maximum catalogue JSON file size (2 MiB).
pub const MAX_CATALOGUE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CatalogueKind {
    Library,
    Sdk,
    Api,
    Tool,
}

/// Describes a host-embedded library, SDK, API, or tool available to artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogueEntry {
    pub id: String,
    pub kind: CatalogueKind,
    pub version: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_specifier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
}

/// Result of checking a manifest's required catalogue IDs against a registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogueCheckResult {
    pub satisfied: Vec<String>,
    pub missing: Vec<String>,
}

impl CatalogueCheckResult {
    pub fn is_satisfied(&self) -> bool {
        self.missing.is_empty()
    }
}

/// Registry of supported and embedded libraries, SDKs, APIs, and tools.
///
/// Host platforms populate this registry at runtime (for example, registering a host SDK
/// that mediates state mutations) without coupling `agent-artifacts` to any proprietary backend.
#[derive(Debug, Default, Clone)]
pub struct ArtifactCatalogueRegistry {
    entries: BTreeMap<String, CatalogueEntry>,
}

impl ArtifactCatalogueRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, entry: CatalogueEntry) -> Result<(), CatalogueError> {
        validate_entry_id(&entry.id)?;
        if self.entries.contains_key(&entry.id) {
            return Err(CatalogueError::AlreadyExists(entry.id));
        }
        self.entries.insert(entry.id.clone(), entry);
        Ok(())
    }

    pub fn unregister(&mut self, id: &str) -> Result<CatalogueEntry, CatalogueError> {
        self.entries
            .remove(id)
            .ok_or_else(|| CatalogueError::NotFound(id.to_string()))
    }

    pub fn get(&self, id: &str) -> Option<&CatalogueEntry> {
        self.entries.get(id)
    }

    pub fn list(&self, kind_filter: Option<CatalogueKind>) -> Vec<CatalogueEntry> {
        self.entries
            .values()
            .filter(|entry| kind_filter.is_none_or(|k| entry.kind == k))
            .cloned()
            .collect()
    }

    pub fn load_from_json_file(&mut self, path: &Path) -> Result<usize, CatalogueError> {
        let file = File::open(path)?;
        let mut buf = Vec::new();
        file.take(MAX_CATALOGUE_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_CATALOGUE_BYTES {
            return Err(CatalogueError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("catalogue file exceeds maximum size of {MAX_CATALOGUE_BYTES} bytes"),
            )));
        }
        let entries: Vec<CatalogueEntry> = serde_json::from_slice(&buf)?;
        let mut loaded = 0usize;
        for entry in entries {
            self.register(entry)?;
            loaded += 1;
        }
        Ok(loaded)
    }

    pub fn check_manifest_requirements(&self, manifest: &ArtifactManifest) -> CatalogueCheckResult {
        let mut satisfied = Vec::new();
        let mut missing = Vec::new();
        for id in &manifest.required_catalogue_ids {
            if self.entries.contains_key(id) {
                satisfied.push(id.clone());
            } else {
                missing.push(id.clone());
            }
        }
        CatalogueCheckResult { satisfied, missing }
    }
}

fn validate_entry_id(id: &str) -> Result<(), CatalogueError> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'@'))
    {
        return Err(CatalogueError::InvalidId(id.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ArtifactId, ArtifactKind, ARTIFACT_MANIFEST_SCHEMA_VERSION};

    #[test]
    fn register_list_filter_and_check_manifest() {
        let mut registry = ArtifactCatalogueRegistry::new();
        registry
            .register(CatalogueEntry {
                id: "host-state-sdk".to_string(),
                kind: CatalogueKind::Sdk,
                version: "1.0.0".to_string(),
                title: "Host State SDK".to_string(),
                description: "Mediates host-specific state mutations.".to_string(),
                import_specifier: Some("@host/state-sdk".to_string()),
                capabilities: vec!["state:read".to_string(), "state:write".to_string()],
                docs_url: Some("https://example.org/docs/state-sdk".to_string()),
            })
            .expect("register");

        assert_eq!(registry.list(None).len(), 1);
        assert_eq!(registry.list(Some(CatalogueKind::Sdk)).len(), 1);
        assert_eq!(registry.list(Some(CatalogueKind::Library)).len(), 0);
        assert!(registry.get("host-state-sdk").is_some());

        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION.to_string(),
            id: ArtifactId::new("widget-1").expect("id"),
            title: "Widget".to_string(),
            description: None,
            kind: ArtifactKind::Bundle,
            entry: "index.html".to_string(),
            created_at: None,
            required_capabilities: vec![],
            required_catalogue_ids: vec!["host-state-sdk".to_string(), "missing-lib".to_string()],
            files: vec![],
            metadata: BTreeMap::new(),
        };

        let check = registry.check_manifest_requirements(&manifest);
        assert_eq!(check.satisfied, vec!["host-state-sdk".to_string()]);
        assert_eq!(check.missing, vec!["missing-lib".to_string()]);
        assert!(!check.is_satisfied());

        registry.unregister("host-state-sdk").expect("unregister");
        assert!(registry.list(None).is_empty());
    }
}
