---
name: agent-artifacts
description: Build, verify, and inspect static HTML/JS/CSS artifact bundles using agent-artifacts and host-registered SDK/library/API/tool catalogues.
---

# agent-artifacts Skill

Use this skill when authoring static artifacts for a host that runs `agent-artifacts`.

## Workflow

1. **Query the live host catalogue first.**
   Inspect which libraries, SDKs, APIs, and tools the host embeds or supports before writing code:
   - MCP tool: `artifacts_catalogue_list` (optional `kind`: `library`, `sdk`, `api`, or `tool`)
   - CLI: `agent-artifacts catalogue list --json` (pass `--catalogue <path>` when using a local JSON catalogue file)

   When the host exposes an embedded SDK (for example, to perform host-specific state mutations), use that SDK instead of ad-hoc network calls. Static artifacts run under `connect-src 'none'`.

2. **Build a static bundle inside your sandbox.**
   Produce prebuilt HTML, CSS, JS, and media assets with a valid `artifact-manifest.json` at the bundle root:

   ```json
   {
     "schemaVersion": "agent-artifacts.manifest.v1",
     "id": "my-artifact",
     "title": "My Artifact",
     "kind": "bundle",
     "entry": "index.html",
     "requiredCapabilities": [],
     "requiredCatalogueIds": []
   }
   ```

   Follow these constraints:
   - Use relative POSIX paths in Unicode NFC form only.
   - Avoid `..`, absolute paths, backslashes, symlinks, and case-folded filename collisions.
   - Keep `singlefile` artifacts at or below 10 MiB.
   - Declare any required host SDKs, libraries, APIs, or tools in `requiredCatalogueIds`.
   - Do not assume `allow-same-origin` or `srcdoc`; artifacts render in an opaque-origin iframe (`sandbox="allow-scripts"`).

3. **Verify before publishing.**
   Run verification to compute SHA-256 digests, CSP `'sha256-...'` hashes, and policy checks:
   - MCP tool: `artifacts_verify_bundle` with `bundle_dir`
   - CLI: `agent-artifacts verify <bundle-dir>`

   Check sandbox expectations with `artifacts_describe_sandbox_policy` when needed. Never log or emit raw capability secret fragments (`#k=...`).
