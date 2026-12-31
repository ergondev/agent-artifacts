<p align="center">
  <img src="./favicon.svg" alt="agent-artifacts icon" width="96" height="96" />
</p>

# agent-artifacts

Static artifact builder, verifier, loopback preview server, pluggable publisher, sandboxed viewer shell, policy hooks, immutable local blob store, and embedded SDK/library/API/tool catalogue for the Agent Ecosystem.

## Scope

`agent-artifacts` provides a static-only open-source core with **zero user management**:

- **Bundle Builder (`BundleBuilder`)**: packages raw HTML/CSS/JS source directories into self-contained verified bundles with embedded generic dark/light theme assets (`assets/artifact-theme.css`, `assets/artifact-report.css`), optional safe `--theme-dir` / `AGENT_ARTIFACTS_THEME_DIR` copy into `assets/` (never overwriting project-authored files), accurate MIME detection, SHA-256 digests, and `artifact-manifest.json` (`agent-artifacts.manifest.v1`). Projects use `agent-artifacts` directly and never symlink external theme or infrastructure directories.
- **Bundle Verification (`ArtifactBundleVerifier`)**: validates prebuilt static bundles on disk, enforces relative POSIX paths and Unicode NFC normalization, rejects traversal/symlinks/case-folded collisions, verifies local relative HTML `src`/`href` references and rejects `javascript:` URLs, enforces size caps (`singlefile` <= 10 MiB), computes SHA-256 digests and inline CSP hashes, and supports pluggable `CustomBundleRule` hooks.
- **Pluggable Publisher (`ArtifactPublishTarget`)**: always verifies bundles before publishing. Includes:
  - `LocalStorePublishTarget` (`file://<dir>` or `--store-dir <dir>`)
  - `HttpPublishTarget` (`https://` or loopback-only `http://`, with `--target-format bundle` deterministic `.tar.gz` upload or `--target-format files` per-file `PUT` with `x-amz-meta-sha256` and `Content-Type`)
  - `CommandPublishTarget` (`--publish-cmd <executable>` / `AGENT_ARTIFACTS_PUBLISH_CMD`, direct `Command::new` execution without a shell)
- **Policy Hooks (`ArtifactPolicyHook`)**: lets host platforms supply external authorization and sandbox profiles. Includes `LocalOnlyPolicyHook` for self-hosted local usage.
- **Immutable Blob Store (`ArtifactBlobStore` / `LocalFsBlobStore`)**: stores verified static bundles under UUIDv7 keys with hard byte-limit enforcement, atomic temp-file renames, range reads, and unreferenced garbage collection.
- **Catalogue Registry (`ArtifactCatalogueRegistry`)**: structured registry of supported/embedded libraries, SDKs, APIs, and tools (`Library | Sdk | Api | Tool`).
- **Viewer Shell & CSP Builder**: builds strict `Content-Security-Policy` headers, opaque-origin iframe wrappers (`sandbox="allow-scripts"`, never `allow-same-origin`, never `srcdoc`), and typed `MessageChannel` asset-transfer protocol types.

## Workspace Layout

- `crates/agent-artifacts-core`: core Rust library (`builder`, `verifier`, `publisher`, `store`, `catalogue`, `policy`, `viewer`, `manifest`, `error`).
- `crates/agent-artifacts-cli`: `agent-artifacts` CLI (`build`/`pack`, `preview`, `verify`, `publish`, `catalogue list`, `serve`).
- `crates/agent-artifacts-mcp`: `agent-artifacts-mcp` stdio JSON-RPC MCP server (`artifacts_catalogue_list`, `artifacts_build`, `artifacts_verify_bundle`, `artifacts_publish`, `artifacts_describe_sandbox_policy`).
- `schemas/`: JSON Schemas for `artifact-manifest-v1`, `artifact-reference-v1`, and `compatibility-v1`.
- `skills/agent-artifacts/SKILL.md`: agent authoring skill instructions.

## Usage

```bash
# Build and verify a self-contained bundle (alias: pack)
agent-artifacts build ./src --out ./dist --id my-report --title "My Report" --json

# Build with a custom read-only theme directory copied into assets/
agent-artifacts build ./src --out ./dist --theme-dir ./theme

# Preview a verified bundle or raw source directory on loopback
agent-artifacts preview ./src --bind 127.0.0.1:8787

# Verify a prebuilt static artifact bundle (including HTML relative links)
agent-artifacts verify ./dist

# Publish to a local blob store
agent-artifacts publish ./dist --store-dir ./store --json

# Publish a deterministic .tar.gz bundle to an HTTPS endpoint (token from env)
AGENT_ARTIFACTS_PUBLISH_TOKEN=... agent-artifacts publish ./dist \
  --target https://artifacts.example --slug team/report --json

# Publish individual files (S3-compatible PUT with x-amz-meta-sha256)
AGENT_ARTIFACTS_PUBLISH_TOKEN=... agent-artifacts publish ./dist \
  --target https://storage.example --target-format files --slug team/report --json

# Publish via a host command hook (invoked directly without a shell)
AGENT_ARTIFACTS_PUBLISH_CMD=/path/to/publish-hook \
  agent-artifacts publish ./dist --slug team/report --json

# List registered catalogue entries from a host JSON file
agent-artifacts catalogue list --json --catalogue ./catalogue.json

# Serve verified bundles locally with strict CSP and opaque sandbox headers
agent-artifacts serve ./store-dir --bind 127.0.0.1:8787
```

## Development

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## License

MIT. See [LICENSE](LICENSE).
