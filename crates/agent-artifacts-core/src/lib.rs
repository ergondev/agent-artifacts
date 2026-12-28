//! Core library for static artifact verification, policy hooks, immutable blob storage,
//! host catalogue registration, and strict CSP/sandboxed viewer construction.
//!
//! This crate intentionally excludes user management and proprietary storage backends.
//! Host platforms integrate authorization and sandboxing through [`ArtifactPolicyHook`]
//! and expose embedded libraries, SDKs, APIs, and tools via [`ArtifactCatalogueRegistry`].

pub mod builder;
pub mod catalogue;
pub mod error;
pub mod manifest;
pub mod policy;
pub mod publisher;
pub mod store;
pub mod verifier;
pub mod viewer;

pub use builder::{default_theme_assets, BundleBuildOptions, BundleBuildResult, BundleBuilder};
pub use catalogue::{
    ArtifactCatalogueRegistry, CatalogueCheckResult, CatalogueEntry, CatalogueKind,
};
pub use error::{
    BuilderError, CatalogueError, HookError, PublishError, StoreError, VerificationError,
};
pub use manifest::{
    ArtifactId, ArtifactKind, ArtifactManifest, ArtifactReference, ManifestFile,
    ARTIFACT_MANIFEST_SCHEMA_VERSION, ARTIFACT_REFERENCE_SCHEMA_VERSION,
};
pub use policy::{
    ArtifactPolicyHook, LocalOnlyPolicyHook, PolicyAction, PolicyCheckRequest, PolicyDecision,
    SandboxPolicy,
};
pub use publisher::{
    pack_deterministic_tar_gz, redact_publish_text, url_origin_key, validate_http_endpoint,
    validate_slug, ArtifactPublishTarget, CommandPublishTarget, HttpPublishTarget,
    HttpTargetFormat, LocalStorePublishTarget, PublishReceipt, PublishRequest,
    HEADER_ARTIFACT_DIGEST, HEADER_ARTIFACT_SLUG, HEADER_S3_META_SHA256,
};
pub use store::{ArtifactBlobStore, BlobKey, LocalFsBlobStore, StoredBundle};
pub use verifier::{
    detect_media_type, ArtifactBundleVerifier, BundleContext, CustomBundleRule, FindingSeverity,
    VerificationFinding, VerificationLimits, VerificationReport, VerifiedFile, MANIFEST_FILENAME,
    MAX_SINGLEFILE_BYTES,
};
pub use viewer::{
    build_sandbox_iframe_html, build_sandbox_iframe_shell, build_strict_csp,
    encode_url_path_segments, redact_capability_fragment, redact_json_value,
    sanitize_terminal_text, AssetChannelRequest, AssetChannelResponse, ViewerShellConfig,
    ViewerShellResponse, ASSET_PROTOCOL_VERSION, MAX_ASSET_RANGE_BYTES,
};
