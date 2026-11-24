# Migration Guide

This guide covers version compatibility, protocol stability, and upgrade guidance for Pactium.

## Version Policy

Pactium follows [Semantic Versioning](https://semver.org/):

- **Major** -- breaking changes to public API or protocol format
- **Minor** -- new features and backward-compatible API additions
- **Patch** -- bug fixes with no API or protocol changes

During the `0.x` series, minor versions may include breaking changes. The protocol profile is locked per minor version.

## Protocol Stability

| Component | Stability | Change policy |
| --- | --- | --- |
| Protocol Hash (`sha256`) | Locked per protocol version | Requires new `PACTIUM_PROTOCOL` value |
| Canonical Value encoding | Locked per protocol version | Requires new protocol version |
| Proof vector outputs | Locked per protocol version | Changing expected vectors requires explicit protocol revision |
| Ledger leaf/node hash format | Locked per protocol version | Part of protocol constants |
| Content-Defined Chunking params | Locked per protocol version | Protocol constants, not configuration |
| Public API shape | Stable within minor | Additions in minor, removals in next minor/major |
| TypeScript declarations | Stable within minor | New types in minor, type changes in next minor/major |

## Data Directory Compatibility

### Current protocol/data format: v0.3

Pactium 0.8.x uses the `pactium.v0.3` protocol, normalized runtime-state layout, and `pactium.sqlite.v2.br1` SQLite format. Key constraints:

- **Fresh current directories only** -- Pactium does not read, dual-write, or migrate non-current formats
- **Latest schema only** -- there is no support for loading older schema versions
- **No in-place upgrade** -- export required Proof Bundles before replacing an older data directory
- **No retired-product discovery** -- Pactium does not search for, import, rename, or translate state owned by removed host integrations

### Upgrading between minor versions

When upgrading from one minor version to the next:

1. Check the [CHANGELOG](../CHANGELOG.md) for breaking changes
2. Create a fresh data directory for the new version if the protocol version changes
3. Use Proof Bundles to preserve portable verification material from the old version

Pactium intentionally does not include automatic migration. Data directories are protocol-versioned, and mixing protocol versions in one directory is not supported.

## Node.js Compatibility

| Pactium version | Node.js requirement |
| --- | --- |
| 0.8.x | `^22.0.0 \|\| ^24.0.0 \|\| ^26.0.0` |

Pactium is pure ESM. It cannot be loaded via `require()`. If your project uses CommonJS, use dynamic `import()`:

```js
// CommonJS interop
const { createPactium } = await import("pactium");
```

## ESM-Only Package

Pactium ships as a pure ES module. There is no CommonJS build and no dual-package export.

**If you see `ERR_REQUIRE_ESM`:**

- Ensure your `package.json` has `"type": "module"`
- Or rename your files to `.mjs`
- Or use dynamic `import()` from CommonJS

**If you see `ERR_MODULE_NOT_FOUND`:**

- Ensure you're importing from the correct path (`pactium` or `pactium/http`)
- Deep imports into `src/` are not part of the public API and may change without notice

## API Stability Tiers

| Tier | Surface | Guarantee |
| --- | --- | --- |
| **Public** | Exports from `pactium` and `pactium/http` | Semver-governed; no removals in patch |
| **Protocol Constants** | `PACTIUM_PROTOCOL`, `PACTIUM_PROTOCOL_PROFILE`, `HASH_DOMAINS` | Locked per protocol version |
| **Type Declarations** | `.d.ts` exports | Stable within minor version |
| **CLI** | `pactium` commands | Stable within minor; new subcommands in minor |
| **Internal** | Files under `src/` not exported from entry points | No stability guarantee |

## Proof Portability

Proof Bundles exported from any Pactium version remain independently verifiable as long as:

1. The protocol version is known to the verifier
2. The bundle contains all required content-addressed blocks
3. Critical extensions in the bundle are supported by the verifier

Proof Bundles are the recommended way to preserve verification material across Pactium version upgrades.

## Host Adoption Of New Helpers

New host-neutral helpers (canonical-safe projection, data-directory preflight, content-addressed store helpers, append-only event logs, and configurable state-commit stores) are additive public APIs. Hosts should:

1. Depend on the published Pactium version that introduces the helper.
2. Call the Pactium export as the authoritative implementation.
3. Keep any superseded host-local wrapper only as a Deprecated delegate until the host's next major release removes it.

Pactium itself does not retain host-specific compatibility shims. See [Contributing: Host Capability Intake Workflow](https://github.com/Meshrix-Platform/Pactium/blob/stable/CONTRIBUTING.md#host-capability-intake-workflow).

## Breaking Change Announcements

Breaking changes will be:

1. Documented in the [CHANGELOG](../CHANGELOG.md) under a `### Breaking Changes` section
2. Accompanied by current-version migration instructions in this document

Pactium complete migrations remove superseded entry points, aliases, readers, fixtures, and retired state discovery in the same release unless coexistence is explicitly approved as a current product requirement.
