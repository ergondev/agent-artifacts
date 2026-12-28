---
name: agent-artifacts
description: Build, preview, verify, and publish static HTML/JS/CSS artifact bundles using agent-artifacts and host-registered SDK/library/API/tool catalogues.
---

# agent-artifacts Skill

Use this skill when authoring static artifacts for a host that runs `agent-artifacts`.

## Workflow

1. **Query the live host catalogue first.**
   Inspect which libraries, SDKs, APIs, and tools the host embeds or supports before writing code:
   - MCP tool: `artifacts_catalogue_list` (optional `kind`: `library`, `sdk`, `api`, or `tool`)
   - CLI: `agent-artifacts catalogue list --json` (pass `--catalogue <path>` when using a local JSON catalogue file)

   When the host exposes an embedded SDK (for example, to perform host-specific state mutations), use that SDK instead of ad-hoc network calls. Static artifacts run under `connect-src 'none'`.

2. **Build a self-contained static bundle.**
   Use `agent-artifacts build` (alias `pack`) to copy regular files safely, inject the bundled generic dark/light theme (`assets/artifact-theme.css` and `assets/artifact-report.css`), compute SHA-256 digests and MIME types, write `artifact-manifest.json` (`agent-artifacts.manifest.v1`), and verify the staged output:

   - CLI: `agent-artifacts build <src-dir> --out <out-dir> --id my-artifact --title "My Artifact" --json`
   - MCP tool: `artifacts_build` with `srcDir`, `outDir`, and optional `id`, `title`, `summary`, `entry`, `includeDefaultTheme`, `themeDir`

   Never symlink external theme or infrastructure directories into your project. To apply a custom read-only theme directory, pass `--theme-dir <dir>` or set `AGENT_ARTIFACTS_THEME_DIR`; files are copied safely into `assets/` without overwriting project-authored files.

   Follow these constraints:
   - Use relative POSIX paths in Unicode NFC form only.
   - Avoid `..`, absolute paths, backslashes, symlinks, and case-folded filename collisions.
   - Keep `singlefile` artifacts at or below 10 MiB.
   - Keep all local HTML `src` and `href` references inside the bundle root, and never use `javascript:` URLs.
   - Declare any required host SDKs, libraries, APIs, or tools in `requiredCatalogueIds`.
   - Do not assume `allow-same-origin` or `srcdoc`; artifacts render in an opaque-origin iframe (`sandbox="allow-scripts"`).

3. **Preview locally on loopback.**
   Serve either a verified bundle or a raw source directory (auto-built into a temporary bundle cleaned up on exit) with strict CSP and opaque sandbox headers:

   - CLI: `agent-artifacts preview <dir> --bind 127.0.0.1:8787`

4. **Verify before publishing.**
   Run verification to check manifest integrity, SHA-256 digests, CSP `'sha256-...'` hashes, and relative HTML asset/link references:
   - MCP tool: `artifacts_verify_bundle` with `bundle_dir`
   - CLI: `agent-artifacts verify <bundle-dir>`

   Check sandbox expectations with `artifacts_describe_sandbox_policy` when needed. Never log or emit raw capability secret fragments (`#k=...`).

5. **Publish through a pluggable target.**
   `publish` always verifies the bundle before uploading or invoking a hook:
   - Local store: `agent-artifacts publish <dir> --store-dir ./store --json` (or `--target file:///path/to/store`)
   - HTTP/HTTPS archive (`bundle`, default): `agent-artifacts publish <dir> --target https://artifacts.example --slug team/report --json`
   - Per-file HTTP/S3-compatible (`files`): `agent-artifacts publish <dir> --target https://storage.example --target-format files --slug team/report --json`
   - Host command hook (no shell): `agent-artifacts publish <dir> --publish-cmd /path/to/hook --slug team/report` (or `AGENT_ARTIFACTS_PUBLISH_CMD`)
   - MCP tool: `artifacts_publish` (credentials and `AGENT_ARTIFACTS_PUBLISH_CMD` are read strictly from server environment variables; never pass tokens or commands as tool arguments)

   Plain `http://` targets are restricted to loopback hosts. Never print or return bearer tokens or `#k=` fragments.
