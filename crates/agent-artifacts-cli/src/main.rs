use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use clap::{Parser, Subcommand, ValueEnum};

use agent_artifacts_core::{
    build_sandbox_iframe_html, build_strict_csp, ArtifactBlobStore, ArtifactBundleVerifier,
    ArtifactCatalogueRegistry, ArtifactId, ArtifactPolicyHook, BlobKey, CatalogueKind,
    LocalFsBlobStore, LocalOnlyPolicyHook, PolicyAction, PolicyCheckRequest,
};

#[derive(Debug, Parser)]
#[command(
    name = "agent-artifacts",
    version,
    about = "Verify static artifact bundles, query embedded SDK/API/tool catalogues, and serve local sandboxed previews."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Verify a prebuilt static artifact bundle directory and print a JSON report.
    Verify {
        /// Path to the artifact bundle directory containing artifact-manifest.json.
        bundle_dir: PathBuf,
    },

    /// Inspect registered supported/embedded libraries, SDKs, APIs, and tools.
    Catalogue {
        #[command(subcommand)]
        command: CatalogueCommands,
    },

    /// Serve immutable bundles from a local store directory with strict CSP and sandbox headers.
    Serve {
        /// Path to the LocalFsBlobStore directory.
        store_dir: PathBuf,
        /// Loopback address and port to bind.
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
    },
}

#[derive(Debug, Subcommand)]
enum CatalogueCommands {
    /// List registered catalogue entries.
    List {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// Optional path to a JSON file containing host-registered catalogue entries.
        #[arg(long)]
        catalogue: Option<PathBuf>,
        /// Optional filter by entry kind.
        #[arg(long)]
        kind: Option<KindArg>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KindArg {
    Library,
    Sdk,
    Api,
    Tool,
}

impl From<KindArg> for CatalogueKind {
    fn from(value: KindArg) -> Self {
        match value {
            KindArg::Library => Self::Library,
            KindArg::Sdk => Self::Sdk,
            KindArg::Api => Self::Api,
            KindArg::Tool => Self::Tool,
        }
    }
}

#[derive(Clone)]
struct ServerState {
    store: Arc<LocalFsBlobStore>,
    policy: Arc<dyn ArtifactPolicyHook>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Verify { bundle_dir } => {
            let verifier = ArtifactBundleVerifier::new();
            let report = verifier
                .verify_dir(&bundle_dir)
                .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
        Commands::Catalogue { command } => match command {
            CatalogueCommands::List {
                json,
                catalogue,
                kind,
            } => {
                let mut registry = ArtifactCatalogueRegistry::new();
                if let Some(path) = catalogue {
                    registry
                        .load_from_json_file(&path)
                        .map_err(|e| e.to_string())?;
                }
                let entries = registry.list(kind.map(Into::into));
                if json {
                    let out = serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?;
                    println!("{out}");
                } else if entries.is_empty() {
                    println!("No catalogue entries registered.");
                } else {
                    for entry in entries {
                        let import = entry.import_specifier.as_deref().unwrap_or("-");
                        println!(
                            "{} [{:?} v{}] {} (import: {})",
                            entry.id, entry.kind, entry.version, entry.title, import
                        );
                    }
                }
                Ok(())
            }
        },
        Commands::Serve { store_dir, bind } => {
            let store = Arc::new(LocalFsBlobStore::open(&store_dir).map_err(|e| e.to_string())?);
            let policy: Arc<dyn ArtifactPolicyHook> = Arc::new(LocalOnlyPolicyHook::new());
            let state = ServerState { store, policy };

            let app = Router::new()
                .route("/", get(index_handler))
                .route("/view/{blob_key}", get(viewer_handler))
                .route("/bundles/{blob_key}/{*asset_path}", get(asset_handler))
                .with_state(state);

            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|e| format!("failed to bind {bind}: {e}"))?;
            println!("agent-artifacts local viewer listening on http://{bind}");
            axum::serve(listener, app)
                .await
                .map_err(|e| format!("server error: {e}"))?;
            Ok(())
        }
    }
}

async fn index_handler(State(state): State<ServerState>) -> Response {
    let bundles = match state.store.list_bundles() {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let mut response = axum::Json(bundles).into_response();
    apply_base_security_headers(response.headers_mut());
    response
}

async fn viewer_handler(
    State(state): State<ServerState>,
    AxumPath(raw_key): AxumPath<String>,
) -> Response {
    let key = match BlobKey::parse(&raw_key) {
        Ok(k) => k,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let bundle = match state.store.load_metadata(&key) {
        Ok(b) => b,
        Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    };
    let artifact_id = match ArtifactId::new(&bundle.artifact_id) {
        Ok(id) => id,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    let req = PolicyCheckRequest {
        artifact_id: artifact_id.clone(),
        action: PolicyAction::Serve,
        requester_context: BTreeMap::new(),
    };
    match state.policy.authorize(&req) {
        Ok(decision) if decision.is_allowed() => {}
        Ok(decision) => return (StatusCode::FORBIDDEN, format!("{decision:?}")).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
    let sandbox = match state.policy.sandbox_profile(&artifact_id) {
        Ok(p) => p,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let entry_url = format!("/bundles/{key}/{}", bundle.entry);
    let html = build_sandbox_iframe_html(
        &bundle.artifact_id,
        &entry_url,
        &bundle.artifact_id,
        &sandbox,
    );
    let mut response = Html(html).into_response();
    apply_base_security_headers(response.headers_mut());
    response
}

async fn asset_handler(
    State(state): State<ServerState>,
    AxumPath((raw_key, asset_path)): AxumPath<(String, String)>,
) -> Response {
    let key = match BlobKey::parse(&raw_key) {
        Ok(k) => k,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let bundle = match state.store.load_metadata(&key) {
        Ok(b) => b,
        Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    };
    let artifact_id = match ArtifactId::new(&bundle.artifact_id) {
        Ok(id) => id,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    let req = PolicyCheckRequest {
        artifact_id,
        action: PolicyAction::Read,
        requester_context: BTreeMap::new(),
    };
    match state.policy.authorize(&req) {
        Ok(decision) if decision.is_allowed() => {}
        Ok(decision) => return (StatusCode::FORBIDDEN, format!("{decision:?}")).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }

    let Some(file_meta) = bundle.files.iter().find(|f| f.path == asset_path) else {
        return (StatusCode::NOT_FOUND, "asset not found").into_response();
    };
    let bytes = match state.store.read_range(&key, &asset_path, 0, None) {
        Ok(b) => b,
        Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    };

    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&file_meta.media_type) {
        headers.insert(header::CONTENT_TYPE, val);
    }
    let csp = build_strict_csp(&file_meta.script_hashes, &file_meta.style_hashes);
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    apply_base_security_headers(headers);
    response
}

fn apply_base_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("SAMEORIGIN"),
    );
}
