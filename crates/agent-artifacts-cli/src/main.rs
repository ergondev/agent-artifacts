use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use clap::{Parser, Subcommand, ValueEnum};

use agent_artifacts_core::{
    build_sandbox_iframe_shell, encode_url_path_segments, redact_capability_fragment,
    redact_json_value, redact_publish_text, sanitize_terminal_text, ArtifactBlobStore,
    ArtifactBundleVerifier, ArtifactCatalogueRegistry, ArtifactId, ArtifactPolicyHook,
    ArtifactPublishTarget, BlobKey, BundleBuildOptions, BundleBuilder, CatalogueKind,
    CommandPublishTarget, HttpPublishTarget, HttpTargetFormat, LocalFsBlobStore,
    LocalOnlyPolicyHook, LocalStorePublishTarget, PolicyAction, PolicyCheckRequest, PublishRequest,
    ViewerShellConfig, MANIFEST_FILENAME, MAX_ASSET_RANGE_BYTES,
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
    /// Build and verify a self-contained static artifact bundle from a source directory.
    #[command(visible_alias = "pack")]
    Build {
        /// Path to the source directory containing HTML/CSS/JS assets.
        src_dir: PathBuf,
        /// Output directory for the verified static bundle.
        #[arg(long)]
        out: PathBuf,
        /// Optional artifact identifier (defaults to existing manifest id or folder name).
        #[arg(long)]
        id: Option<String>,
        /// Optional human-readable artifact title.
        #[arg(long)]
        title: Option<String>,
        /// Optional summary/description for the artifact manifest.
        #[arg(long)]
        summary: Option<String>,
        /// Relative entry HTML path inside the bundle (default: index.html).
        #[arg(long)]
        entry: Option<String>,
        /// Disable injecting the built-in generic theme CSS assets under assets/.
        #[arg(long)]
        no_theme: bool,
        /// Optional read-only theme directory copied into assets/ (fallback: AGENT_ARTIFACTS_THEME_DIR).
        #[arg(long)]
        theme_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Preview a verified bundle or raw source directory on loopback with strict CSP and sandbox headers.
    Preview {
        /// Path to a verified bundle directory or raw HTML/project directory.
        dir: PathBuf,
        /// Loopback address and port to bind (non-loopback addresses are rejected).
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
        /// Disable injecting the built-in generic theme CSS assets when auto-building.
        #[arg(long)]
        no_theme: bool,
        /// Optional read-only theme directory copied into assets/ (fallback: AGENT_ARTIFACTS_THEME_DIR).
        #[arg(long)]
        theme_dir: Option<PathBuf>,
    },

    /// Verify a prebuilt static artifact bundle directory and print a JSON report.
    Verify {
        /// Path to the artifact bundle directory containing artifact-manifest.json.
        bundle_dir: PathBuf,
    },

    /// Verify and publish a static artifact bundle to a local store, HTTP/HTTPS endpoint, or command hook.
    Publish {
        /// Path to the verified bundle directory (or raw source dir with --build-if-needed).
        dir: PathBuf,
        /// Target URL (https://, loopback http://, or file://) (fallback: AGENT_ARTIFACTS_PUBLISH_URL).
        #[arg(long)]
        target: Option<String>,
        /// Upload format for HTTP/HTTPS targets: bundle (tar.gz) or files (per-file PUT).
        #[arg(long, value_enum, default_value_t = TargetFormatArg::Bundle)]
        target_format: TargetFormatArg,
        /// Optional relative slug/path on the publish target.
        #[arg(long, visible_alias = "path")]
        slug: Option<String>,
        /// LocalFsBlobStore directory for local publishing.
        #[arg(long)]
        store_dir: Option<PathBuf>,
        /// Host publish command executable invoked directly without shell (fallback: AGENT_ARTIFACTS_PUBLISH_CMD).
        #[arg(long)]
        publish_cmd: Option<PathBuf>,
        /// Automatically build a temporary verified bundle if artifact-manifest.json is missing.
        #[arg(long)]
        build_if_needed: bool,
        /// Disable injecting the built-in generic theme CSS assets when auto-building.
        #[arg(long)]
        no_theme: bool,
        /// Optional read-only theme directory copied into assets/ (fallback: AGENT_ARTIFACTS_THEME_DIR).
        #[arg(long)]
        theme_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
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
        /// Loopback address and port to bind (non-loopback addresses are rejected).
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TargetFormatArg {
    Bundle,
    Files,
}

impl From<TargetFormatArg> for HttpTargetFormat {
    fn from(value: TargetFormatArg) -> Self {
        match value {
            TargetFormatArg::Bundle => Self::Bundle,
            TargetFormatArg::Files => Self::Files,
        }
    }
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
    bound_port: u16,
    shell_config: ViewerShellConfig,
}

fn format_cli_text(input: &str) -> String {
    redact_capability_fragment(&sanitize_terminal_text(input))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let rendered = format_cli_text(&err.to_string());
            if err.use_stderr() {
                eprint!("{rendered}");
            } else {
                print!("{rendered}");
            }
            return ExitCode::from(err.exit_code().min(u8::MAX as i32) as u8);
        }
    };
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {}", format_cli_text(&msg));
            ExitCode::FAILURE
        }
    }
}

fn create_private_tempdir(label: &str) -> Result<tempfile::TempDir, String> {
    let dir = tempfile::Builder::new()
        .prefix("agent-artifacts-")
        .tempdir()
        .map_err(|e| format!("failed to create temporary {label} dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(dir.path(), perms)
            .map_err(|e| format!("failed to restrict temporary {label} dir permissions: {e}"))?;
    }
    Ok(dir)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn short_digest(digest: &str) -> String {
    digest.chars().take(12).collect()
}

fn resolve_theme_dir(cli_theme_dir: Option<PathBuf>) -> Option<PathBuf> {
    if cli_theme_dir.is_some() {
        return cli_theme_dir;
    }
    std::env::var_os("AGENT_ARTIFACTS_THEME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Build {
            src_dir,
            out,
            id,
            title,
            summary,
            entry,
            no_theme,
            theme_dir,
            json,
        } => {
            let mut opts = BundleBuildOptions::new(&src_dir, &out);
            opts.id = id;
            opts.title = title;
            opts.summary = summary;
            opts.entry = entry;
            opts.include_default_theme = !no_theme;
            opts.theme_dir = resolve_theme_dir(theme_dir);

            let result = BundleBuilder::new()
                .build(&opts)
                .map_err(|e| e.to_string())?;

            if json {
                let mut value = serde_json::json!({
                    "outDir": result.out_dir,
                    "artifactId": result.manifest.id.as_str(),
                    "title": result.manifest.title,
                    "entry": result.manifest.entry,
                    "bundleSha256": result.report.bundle_sha256,
                    "totalBytes": result.report.total_bytes,
                    "fileCount": result.report.files.len(),
                    "injectedAssets": result.injected_assets,
                });
                redact_json_value(&mut value);
                let out_json = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
                println!("{out_json}");
            } else {
                println!(
                    "built {} ({}) -> {} ({} files, {} bytes, sha256:{})",
                    format_cli_text(result.manifest.id.as_str()),
                    format_cli_text(&result.manifest.entry),
                    format_cli_text(&result.out_dir.display().to_string()),
                    result.report.files.len(),
                    result.report.total_bytes,
                    &result.report.bundle_sha256[..12.min(result.report.bundle_sha256.len())]
                );
            }
            Ok(())
        }
        Commands::Preview {
            dir,
            bind,
            no_theme,
            theme_dir,
        } => {
            if !bind.ip().is_loopback() {
                return Err(format!(
                    "refusing to bind non-loopback address {bind}: preview requires loopback"
                ));
            }
            let temp_root = create_private_tempdir("preview")?;
            let store_dir = temp_root.path().join("store");
            let store = Arc::new(LocalFsBlobStore::open(&store_dir).map_err(|e| e.to_string())?);

            let (bundle_dir, report) = if dir.join(MANIFEST_FILENAME).exists() {
                let verifier = ArtifactBundleVerifier::new();
                let r = verifier.verify_dir(&dir).map_err(|e| e.to_string())?;
                (dir.clone(), r)
            } else {
                let staged_bundle = temp_root.path().join("bundle");
                let mut opts = BundleBuildOptions::new(&dir, &staged_bundle);
                opts.include_default_theme = !no_theme;
                opts.theme_dir = resolve_theme_dir(theme_dir);
                let built = BundleBuilder::new()
                    .build(&opts)
                    .map_err(|e| e.to_string())?;
                (built.out_dir, built.report)
            };

            let stored = store
                .put_verified(
                    &report,
                    &bundle_dir,
                    report.total_bytes.saturating_add(1024),
                )
                .map_err(|e| e.to_string())?;

            let policy: Arc<dyn ArtifactPolicyHook> = Arc::new(LocalOnlyPolicyHook::new());
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|e| format!("failed to bind {bind}: {e}"))?;
            let actual_addr = listener
                .local_addr()
                .map_err(|e| format!("failed to read local address: {e}"))?;
            let state = ServerState {
                store,
                policy,
                bound_port: actual_addr.port(),
                shell_config: ViewerShellConfig::default(),
            };

            let app = build_router(state);
            println!(
                "agent-artifacts preview listening on http://{actual_addr}/view/{}",
                stored.key
            );
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| format!("server error: {e}"))?;
            drop(temp_root);
            Ok(())
        }
        Commands::Publish {
            dir,
            target,
            target_format,
            slug,
            store_dir,
            publish_cmd,
            build_if_needed,
            no_theme,
            theme_dir,
            json,
        } => {
            let env_token = std::env::var("AGENT_ARTIFACTS_PUBLISH_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty());
            let resolved_target = target.or_else(|| {
                std::env::var("AGENT_ARTIFACTS_PUBLISH_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
            let resolved_cmd = publish_cmd.or_else(|| {
                std::env::var_os("AGENT_ARTIFACTS_PUBLISH_CMD")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });

            let temp_build = if build_if_needed && !dir.join(MANIFEST_FILENAME).exists() {
                let tmp = create_private_tempdir("build")?;
                let staged = tmp.path().join("bundle");
                let mut opts = BundleBuildOptions::new(&dir, &staged);
                opts.include_default_theme = !no_theme;
                opts.theme_dir = resolve_theme_dir(theme_dir);
                BundleBuilder::new()
                    .build(&opts)
                    .map_err(|e| e.to_string())?;
                Some((tmp, staged))
            } else {
                None
            };

            let publish_dir = temp_build
                .as_ref()
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| dir.clone());

            let format: HttpTargetFormat = target_format.into();
            let req = PublishRequest { slug };

            if resolved_cmd.is_none() && store_dir.is_none() && resolved_target.is_none() {
                return Err(
                    "no publish target configured: pass --target, --store-dir, or --publish-cmd (or set AGENT_ARTIFACTS_PUBLISH_URL / AGENT_ARTIFACTS_PUBLISH_CMD)"
                        .to_string(),
                );
            }

            // Construct AND drop HttpPublishTarget (reqwest::blocking::Client) strictly inside
            // spawn_blocking so debug builds never panic inside #[tokio::main].
            let token_for_task = env_token.clone();
            let receipt = tokio::task::spawn_blocking(move || -> Result<_, String> {
                let publisher: Box<dyn ArtifactPublishTarget> = if let Some(cmd) = resolved_cmd {
                    Box::new(CommandPublishTarget::new(cmd).map_err(|e| e.to_string())?)
                } else if let Some(sd) = store_dir {
                    Box::new(LocalStorePublishTarget::new(sd))
                } else if let Some(url) = resolved_target {
                    if url.starts_with("file://") {
                        Box::new(
                            LocalStorePublishTarget::from_file_uri(&url)
                                .map_err(|e| e.to_string())?,
                        )
                    } else {
                        Box::new(
                            HttpPublishTarget::new(&url, token_for_task.clone(), format).map_err(
                                |e| redact_publish_text(&e.to_string(), token_for_task.as_deref()),
                            )?,
                        )
                    }
                } else {
                    unreachable!("checked above")
                };

                publisher
                    .publish(&publish_dir, &req)
                    .map_err(|e| redact_publish_text(&e.to_string(), token_for_task.as_deref()))
            })
            .await
            .map_err(|e| format!("publish task failed: {e}"))??;

            drop(temp_build);

            if json {
                let mut value = serde_json::to_value(&receipt).map_err(|e| e.to_string())?;
                redact_json_value(&mut value);
                let out_json = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
                println!("{}", redact_publish_text(&out_json, env_token.as_deref()));
            } else {
                println!(
                    "published {} (sha256:{}) -> {}",
                    format_cli_text(&receipt.artifact_id),
                    short_digest(&receipt.bundle_digest),
                    format_cli_text(&redact_publish_text(
                        &receipt.location,
                        env_token.as_deref()
                    ))
                );
            }
            Ok(())
        }
        Commands::Verify { bundle_dir } => {
            let verifier = ArtifactBundleVerifier::new();
            let report = verifier
                .verify_dir(&bundle_dir)
                .map_err(|e| e.to_string())?;
            let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            redact_json_value(&mut value);
            let json = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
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
                    let mut value = serde_json::to_value(&entries).map_err(|e| e.to_string())?;
                    redact_json_value(&mut value);
                    let out = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
                    println!("{out}");
                } else if entries.is_empty() {
                    println!("No catalogue entries registered.");
                } else {
                    for entry in entries {
                        let import = entry.import_specifier.as_deref().unwrap_or("-");
                        println!(
                            "{} [{:?} v{}] {} (import: {})",
                            format_cli_text(&entry.id),
                            entry.kind,
                            format_cli_text(&entry.version),
                            format_cli_text(&entry.title),
                            format_cli_text(import)
                        );
                    }
                }
                Ok(())
            }
        },
        Commands::Serve { store_dir, bind } => {
            if !bind.ip().is_loopback() {
                return Err(format!(
                    "refusing to bind non-loopback address {bind}: LocalOnlyPolicyHook requires loopback"
                ));
            }
            let store = Arc::new(LocalFsBlobStore::open(&store_dir).map_err(|e| e.to_string())?);
            let policy: Arc<dyn ArtifactPolicyHook> = Arc::new(LocalOnlyPolicyHook::new());
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .map_err(|e| format!("failed to bind {bind}: {e}"))?;
            let actual_addr = listener
                .local_addr()
                .map_err(|e| format!("failed to read local address: {e}"))?;
            let state = ServerState {
                store,
                policy,
                bound_port: actual_addr.port(),
                shell_config: ViewerShellConfig::default(),
            };

            let app = build_router(state);
            println!("agent-artifacts local viewer listening on http://{actual_addr}");
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| format!("server error: {e}"))?;
            Ok(())
        }
    }
}

fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/view/{blob_key}", get(viewer_handler))
        .route("/bundles/{blob_key}/{*asset_path}", get(asset_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_allowlist_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

fn is_allowed_host_header(host: &str, bound_port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{bound_port}")
        || lower == format!("localhost:{bound_port}")
        || lower == format!("[::1]:{bound_port}")
}

async fn host_allowlist_middleware(
    State(state): State<ServerState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(host_val) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    else {
        return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
    };
    if !is_allowed_host_header(host_val, state.bound_port) {
        return (StatusCode::FORBIDDEN, "disallowed Host header").into_response();
    }
    next.run(req).await
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    apply_base_security_headers(response.headers_mut());
    response
}

fn peer_context(peer: SocketAddr) -> BTreeMap<String, String> {
    let mut ctx = BTreeMap::new();
    ctx.insert("peer_ip".to_string(), peer.ip().to_string());
    ctx
}

async fn index_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    let Ok(list_id) = ArtifactId::new("store-index") else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "invalid index id").into_response();
    };
    let req = PolicyCheckRequest {
        artifact_id: list_id,
        action: PolicyAction::List,
        requester_context: peer_context(peer),
    };
    match state.policy.authorize(&req) {
        Ok(decision) if decision.is_allowed() => {}
        Ok(decision) => return (StatusCode::FORBIDDEN, format!("{decision:?}")).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }

    let bundles = match state.store.list_bundles() {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    axum::Json(bundles).into_response()
}

async fn viewer_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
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
        requester_context: peer_context(peer),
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
    let encoded_entry = encode_url_path_segments(&bundle.entry);
    let entry_url = format!("/bundles/{key}/{encoded_entry}");
    let shell = build_sandbox_iframe_shell(
        &bundle.artifact_id,
        &entry_url,
        &bundle.artifact_id,
        &sandbox,
        &state.shell_config,
    );
    let mut response = Html(shell.html).into_response();
    if let Ok(val) = HeaderValue::from_str(&shell.csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, val);
    }
    response
}

async fn asset_handler(
    State(state): State<ServerState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers_in: HeaderMap,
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
        artifact_id: artifact_id.clone(),
        action: PolicyAction::Read,
        requester_context: peer_context(peer),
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

    let Some(file_meta) = bundle.files.iter().find(|f| f.path == asset_path) else {
        return (StatusCode::NOT_FOUND, "asset not found").into_response();
    };
    let total_size = file_meta.size_bytes;

    let (status, content_range, bytes) =
        if let Some(raw_range) = headers_in.get(header::RANGE).and_then(|v| v.to_str().ok()) {
            match parse_range_header(raw_range, total_size, MAX_ASSET_RANGE_BYTES) {
                Ok((start, end)) => {
                    let len = end.saturating_sub(start).saturating_add(1);
                    let data = match state.store.read_range(&key, &asset_path, start, Some(len)) {
                        Ok(b) => b,
                        Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
                    };
                    if data.len() as u64 != len {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "range read length mismatch",
                        )
                            .into_response();
                    }
                    (
                        StatusCode::PARTIAL_CONTENT,
                        Some(format!("bytes {start}-{end}/{total_size}")),
                        data,
                    )
                }
                Err(()) => {
                    let mut resp = (StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable")
                        .into_response();
                    if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                        resp.headers_mut().insert(header::CONTENT_RANGE, val);
                    }
                    return resp;
                }
            }
        } else {
            let data = match state.store.read_range(&key, &asset_path, 0, None) {
                Ok(b) => b,
                Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
            };
            (StatusCode::OK, None, data)
        };

    let mut response = (status, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(cr) = content_range {
        if let Ok(val) = HeaderValue::from_str(&cr) {
            headers.insert(header::CONTENT_RANGE, val);
        }
    }
    let content_type = if file_meta.media_type == "text/html" {
        "text/html; charset=utf-8"
    } else {
        file_meta.media_type.as_str()
    };
    if let Ok(val) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, val);
    }
    let csp = compose_artifact_csp(
        &sandbox.csp,
        &file_meta.script_hashes,
        &file_meta.style_hashes,
    );
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    response
}

/// Parses a single bounded HTTP `Range: bytes=<start>-<end>` header.
fn parse_range_header(raw: &str, total_size: u64, max_range_bytes: u64) -> Result<(u64, u64), ()> {
    let spec = raw.trim().strip_prefix("bytes=").ok_or(())?;
    if spec.contains(',') {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    if start_s.is_empty() || end_s.is_empty() {
        return Err(());
    }
    let start: u64 = start_s.trim().parse().map_err(|_| ())?;
    let end: u64 = end_s.trim().parse().map_err(|_| ())?;
    if total_size == 0 || start >= total_size || end < start || end >= total_size {
        return Err(());
    }
    let len = end
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .ok_or(())?;
    if len > max_range_bytes {
        return Err(());
    }
    Ok((start, end))
}

/// Composes inline script/style hashes into `policy_csp` without dropping any directive
/// enforced by `SandboxPolicy.csp` (including `sandbox allow-scripts`).
fn compose_artifact_csp(
    policy_csp: &str,
    script_hashes: &[String],
    style_hashes: &[String],
) -> String {
    if script_hashes.is_empty() && style_hashes.is_empty() {
        return policy_csp.to_string();
    }
    let merge_directive = |directive: &str, hashes: &[String]| -> String {
        if hashes.is_empty() {
            return directive.to_string();
        }
        let Some((name, val)) = directive.split_once(' ') else {
            return directive.to_string();
        };
        let joined = hashes.join(" ");
        if val.trim() == "'none'" {
            format!("{name} {joined}")
        } else {
            format!("{name} {val} {joined}")
        }
    };
    policy_csp
        .split(';')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(|d| {
            if d.starts_with("script-src ") {
                merge_directive(d, script_hashes)
            } else if d.starts_with("style-src ") {
                merge_directive(d, style_hashes)
            } else {
                d.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn apply_base_security_headers(headers: &mut axum::http::HeaderMap) {
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_allowlist_enforces_exact_loopback_and_port() {
        assert!(is_allowed_host_header("127.0.0.1:8787", 8787));
        assert!(is_allowed_host_header("localhost:8787", 8787));
        assert!(is_allowed_host_header("LOCALHOST:8787", 8787));
        assert!(is_allowed_host_header("[::1]:8787", 8787));
        assert!(!is_allowed_host_header("127.0.0.1:9999", 8787));
        assert!(!is_allowed_host_header("evil.example:8787", 8787));
        assert!(!is_allowed_host_header("localhost.evil.example:8787", 8787));
    }

    #[test]
    fn compose_artifact_csp_preserves_policy_directives() {
        let policy_csp =
            "sandbox allow-scripts; default-src 'none'; script-src 'none'; style-src 'none'; img-src 'none'; frame-ancestors 'none'";
        let merged = compose_artifact_csp(
            policy_csp,
            &["'sha256-aaa=='".to_string()],
            &["'sha256-bbb=='".to_string()],
        );
        assert!(merged.contains("sandbox allow-scripts"));
        assert!(merged.contains("img-src 'none'"));
        assert!(merged.contains("frame-ancestors 'none'"));
        assert!(merged.contains("script-src 'sha256-aaa=='"));
        assert!(merged.contains("style-src 'sha256-bbb=='"));
    }

    #[test]
    fn format_cli_text_redacts_secrets_and_ansi() {
        let out = format_cli_text("ok \x1b[31mhttps://a.example/x#k=secret\x1b[0m");
        assert_eq!(out, "ok https://a.example/x");

        let ctrl = format_cli_text("bad https://a.example/x#k\x07=SECRET");
        assert_eq!(ctrl, "bad https://a.example/x");

        let tab = format_cli_text("bad https://a.example/x#k\t=SECRET");
        assert_eq!(tab, "bad https://a.example/x");

        let nl = format_cli_text("bad https://a.example/x#\nk=SECRET");
        assert_eq!(nl, "bad https://a.example/x");
    }

    #[test]
    fn parse_range_header_enforces_bounds_and_cap() {
        assert_eq!(parse_range_header("bytes=10-14", 26, 100), Ok((10, 14)));
        assert_eq!(parse_range_header("bytes=0-4", 5, 5), Ok((0, 4)));
        assert_eq!(parse_range_header("bytes=0-5", 10, 5), Err(())); // inclusive len 6 > 5
        assert_eq!(parse_range_header("bytes=10-30", 26, 100), Err(())); // out of bounds
        assert_eq!(parse_range_header("bytes=10-", 26, 100), Err(())); // open-ended
        assert_eq!(parse_range_header("bytes=0-1,2-3", 26, 100), Err(())); // multi-range
    }

    #[test]
    fn cli_parses_build_pack_preview_and_publish_flags() {
        let pack_cli = Cli::try_parse_from([
            "agent-artifacts",
            "pack",
            "./src",
            "--out",
            "./dist",
            "--id",
            "my-report",
            "--title",
            "My Report",
            "--no-theme",
            "--json",
        ])
        .expect("parse pack alias");
        assert!(matches!(pack_cli.command, Commands::Build { .. }));

        let preview_cli = Cli::try_parse_from([
            "agent-artifacts",
            "preview",
            "./src",
            "--bind",
            "127.0.0.1:0",
        ])
        .expect("parse preview");
        assert!(matches!(preview_cli.command, Commands::Preview { .. }));

        let publish_cli = Cli::try_parse_from([
            "agent-artifacts",
            "publish",
            "./dist",
            "--target",
            "https://example.org",
            "--target-format",
            "files",
            "--slug",
            "team/report",
            "--build-if-needed",
            "--json",
        ])
        .expect("parse publish");
        assert!(matches!(publish_cli.command, Commands::Publish { .. }));
    }

    #[tokio::test]
    async fn cli_publish_http_loopback_does_not_panic_in_tokio_runtime() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).expect("mkdir src");
        std::fs::write(
            src.join("index.html"),
            r#"<!doctype html><html><head><link rel="stylesheet" href="./assets/artifact-theme.css"></head><body>ok</body></html>"#,
        )
        .expect("write html");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let app = Router::new().route(
            "/v1/publish",
            axum::routing::post(|| async {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"url":"https://viewer.example/r/cli-test"}"#,
                )
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cli = Cli::try_parse_from([
            "agent-artifacts",
            "publish",
            src.to_str().expect("utf8 src"),
            "--target",
            &format!("http://{addr}"),
            "--build-if-needed",
            "--json",
        ])
        .expect("parse publish");

        run(cli)
            .await
            .expect("cli publish inside tokio runtime must succeed");
        server.abort();
    }
}
