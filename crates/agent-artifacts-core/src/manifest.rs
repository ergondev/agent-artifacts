use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::viewer::redact_capability_fragment;

pub const ARTIFACT_MANIFEST_SCHEMA_VERSION: &str = "agent-artifacts.manifest.v1";
pub const ARTIFACT_REFERENCE_SCHEMA_VERSION: &str = "agent-artifacts.reference.v1";

/// Validated artifact identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ArtifactId(String);

impl ArtifactId {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if s.is_empty() || s.len() > 128 {
            return Err("artifact id must be between 1 and 128 characters".to_string());
        }
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err("artifact id cannot be empty".to_string());
        };
        if !first.is_ascii_alphanumeric() {
            return Err("artifact id must start with an ASCII alphanumeric character".to_string());
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Err(
                "artifact id may only contain ASCII alphanumerics, '.', '_', or '-'".to_string(),
            );
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ArtifactId {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ArtifactId> for String {
    fn from(value: ArtifactId) -> Self {
        value.0
    }
}

impl fmt::Display for ArtifactId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    SingleFile,
    Bundle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFile {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub media_type: String,
}

/// Static artifact manifest conforming to `artifact-manifest-v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactManifest {
    pub schema_version: String,
    pub id: ArtifactId,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub kind: ArtifactKind,
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_catalogue_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ManifestFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
}

/// Immutable reference to a verified static artifact conforming to `artifact-reference-v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactReference {
    pub schema_version: String,
    pub id: ArtifactId,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_key: Option<String>,
    pub entry: String,
    pub title: String,
    pub kind: ArtifactKind,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl ArtifactReference {
    /// Returns a copy with any capability secret fragment (`#k=...`) stripped from `url`.
    pub fn sanitized(&self) -> Self {
        let mut cloned = self.clone();
        cloned.url = cloned.url.as_deref().map(redact_capability_fragment);
        cloned
    }
}
