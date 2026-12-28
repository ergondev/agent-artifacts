# agent-artifacts

Static artifact verifier, sandboxed viewer shell, policy hooks, immutable local blob store, and embedded SDK/library/API/tool catalogue for the Agent Ecosystem.

## Scope

`agent-artifacts` provides a static-only open-source core with **zero user management**:

- **Bundle Verification (`ArtifactBundleVerifier`)**: validates prebuilt static bundles on disk, enforces relative POSIX paths and Unicode NFC normalization, rejects traversal/symlinks/case-folded collisions, enforces size caps (`singlefile` <= 10 MiB), computes SHA-256 digests and inline CSP hashes, and supports pluggable `CustomBundleRule` hooks.
- **Policy Hooks (`ArtifactPolicyHook`)**: lets host platforms supply external authorization and sandbox profiles. Includes `LocalOnlyPolicyHook` for self-hosted local usage.
- **Immutable Blob Store (`ArtifactBlobStore` / `LocalFsBlobStore`)**: stores verified static bundles under UUIDv7 keys with hard byte-limit enforcement, atomic temp-file renames, range reads, and unreferenced garbage collection.
- **Catalogue Registry (`ArtifactCatalogueRegistry`)**: structured registry of supported/embedded libraries, SDKs, APIs, and tools (`Library | Sdk | Api | Tool`). Host platforms register their own embedded SDKs (for example, SDKs mediating host-specific state mutations) so agents can discover them before authoring artifacts.
- **Viewer Shell & CSP Builder**: builds strict `Content-Security-Policy` headers, opaque-origin iframe wrappers (`sandbox="allow-scripts"`, never `allow-same-origin`, never `srcdoc`), and typed `MessageChannel` asset-transfer protocol types.

## Workspace Layout

- `crates/agent-artifacts-core`: core Rust library.
- `crates/agent-artifacts-cli`: `agent-artifacts` CLI (`verify`, `catalogue list`, `serve`).
- `crates/agent-artifacts-mcp`: `agent-artifacts-mcp` stdio JSON-RPC MCP server (`artifacts_catalogue_list`, `artifacts_verify_bundle`, `artifacts_describe_sandbox_policy`).
- `schemas/`: JSON Schemas for `artifact-manifest-v1`, `artifact-reference-v1`, and `compatibility-v1`.
- `skills/agent-artifacts/SKILL.md`: agent authoring skill instructions.

## Usage

```bash
# Verify a prebuilt static artifact bundle
cargo run -p agent-artifacts-cli -- verify ./path/to/bundle

# List registered catalogue entries from a host JSON file
cargo run -p agent-artifacts-cli -- catalogue list --json --catalogue ./catalogue.json

# Serve verified bundles locally with strict CSP and opaque sandbox headers
cargo run -p agent-artifacts-cli -- serve ./store-dir --bind 127.0.0.1:8787
```

## Development

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## License

MIT. See [LICENSE](LICENSE).
