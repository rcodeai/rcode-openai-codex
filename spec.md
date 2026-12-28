- **Status**: `Approved`
- **Tier**: `Component`
- **ID Prefix**: `UCOD`

# Local OpenAI Codex extension

## Purpose

Provide a loadable, local user extension based on the starter template (`UEXT-INV-01..06`).

## Responsibilities and public contract

- `UCOD-API-01`: Cargo package `rcode-openai-codex` exposes the `create_extension` factory through `[package.metadata.rcode]` (`BLD-API-01`). Its unique runtime name is `openai_codex`. It declares `Stateless` participation and no hard dependencies. It follows the starter lifecycle and soft ordering (`USTR-API-01`).
- `UCOD-API-02`: Use the starter's validated hot configuration and blank-turn guard with the private namespace `openai_codex` and defaults from `USTR-API-02`. Register `HOOK_CONFIG_VALIDATE` and `session.before_turn`, without publishing events. Register the template note tool as `openai_codex_echo_note` through the shared `ToolRegistry` in `post_init`, honoring `WorkspacePolicy` and avoiding collisions with the starter.

## Exclusions

- `UCOD-EXC-01`: Do not register an LLM provider, perform authentication, contact a network service, read credentials or change an authored preset. Do not depend on a sibling implementation.

## Dependencies and configuration

Use the starter dependency set with explicit versions in an independent Cargo workspace and lockfile (`UEXT-INV-01`). This local crate is discovered by `cargo rcode-preset` under `BLD-INV-05`. It stays outside the user-extension version-control allowlist.

## Acceptance / Verification

- `UCOD-ACC-01`: Verify factory identity, lifecycle, unique tool registration and isolated configuration, including rejection of invalid reloads and guard behavior. Run without network or credentials.

## Decisions

| ID | Choice | Rejected alternatives | Rationale |
|---|---|---|---|
| `UCOD-DEC-01` | Private copy with distinct runtime and tool names | Shared starter dependency | Keeps the template independent and both extensions composable. |
