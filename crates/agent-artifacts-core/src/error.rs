use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerificationError {
    #[error("bundle directory does not exist or is not a directory: {0}")]
    InvalidBundleDir(String),

    #[error("missing required manifest file: {0}")]
    MissingManifest(String),

    #[error("failed to parse manifest JSON: {0}")]
    InvalidManifest(String),

    #[error("invalid artifact manifest schemaVersion: expected {expected}, got {actual}")]
    UnsupportedManifestSchema { expected: String, actual: String },

    #[error("unsafe or non-POSIX relative path: {0}")]
    InvalidPath(String),

    #[error("non-NFC Unicode path rejected: {path} (normalized: {normalized})")]
    NonNfcPath { path: String, normalized: String },

    #[error("case-folded path collision between {first} and {second}")]
    PathCollision { first: String, second: String },

    #[error("symlinks are not permitted inside static artifact bundles: {0}")]
    SymlinkRejected(String),

    #[error("non-regular file type (FIFO, socket, or device) is not permitted: {0}")]
    UnsupportedFileType(String),

    #[error("manifest entry file does not exist in bundle: {0}")]
    MissingEntry(String),

    #[error("singlefile artifact exceeds maximum allowed size ({actual} bytes > {limit} bytes)")]
    SingleFileTooLarge { actual: u64, limit: u64 },

    #[error("bundle exceeds maximum allowed total size ({actual} bytes > {limit} bytes)")]
    BundleTooLarge { actual: u64, limit: u64 },

    #[error("bundle exceeds maximum allowed file count ({actual} > {limit})")]
    TooManyFiles { actual: usize, limit: usize },

    #[error("bundle exceeds maximum allowed directory depth ({actual} > {limit})")]
    MaxDepthExceeded { actual: usize, limit: usize },

    #[error("manifest file exceeds maximum allowed size ({limit} bytes)")]
    ManifestTooLarge { limit: u64 },

    #[error("declared manifest file list mismatch: {0}")]
    ManifestFileMismatch(String),

    #[error("singlefile artifact must contain exactly one entry payload file, found {0}")]
    SingleFileExtraAssets(usize),

    #[error("custom bundle rule failed with {0} error finding(s)")]
    CustomRuleFailed(usize),

    #[error("I/O error during verification: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Error)]
pub enum HookError {
    #[error("policy hook denied or failed: {0}")]
    Denied(String),

    #[error("policy hook unavailable: {0}")]
    Unavailable(String),

    #[error("invalid policy hook configuration: {0}")]
    Configuration(String),
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid blob key (expected UUIDv7): {0}")]
    InvalidBlobKey(String),

    #[error("invalid relative asset path: {0}")]
    InvalidPath(String),

    #[error("blob not found: {0}")]
    NotFound(String),

    #[error("byte limit exceeded while storing bundle ({actual} bytes > {limit} bytes)")]
    ByteLimitExceeded { actual: u64, limit: u64 },

    #[error("integrity mismatch while storing '{path}': {reason}")]
    IntegrityMismatch { path: String, reason: String },

    #[error("symlinks are not permitted when reading bundle files: {0}")]
    SymlinkRejected(String),

    #[error("I/O error in blob store: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error in blob store: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Error)]
pub enum CatalogueError {
    #[error("invalid catalogue entry id: {0}")]
    InvalidId(String),

    #[error("catalogue entry already exists: {0}")]
    AlreadyExists(String),

    #[error("catalogue entry not found: {0}")]
    NotFound(String),

    #[error("failed to read catalogue file: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to parse catalogue JSON: {0}")]
    Json(#[from] serde_json::Error),
}
