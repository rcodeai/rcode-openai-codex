# Local OpenAI Codex extension

This local extension demonstrates the starter's stateless lifecycle, validated hot-reloadable `openai_codex` configuration, blank-turn guard, and `openai_codex_echo_note` tool. It does not provide an LLM, authenticate, access credentials, or contact a network service.

`cargo rcode-preset` discovers this extension as a local user crate. Configuration defaults match the starter: `echo_prefix` is `[echo] `, `max_note_chars` is 500, and `block_empty_turns` is true. The tool respects the caller's output limit.

This crate is a standalone workspace with explicit dependency versions and path dependencies to `rcode-core` and `rcode-protocol`. Its `Cargo.lock` is independent of the root workspace, authored presets, and generated local compositions. Update this lockfile when its dependencies change. From the repository root, test it directly:

```sh
cargo test --locked --manifest-path rcode/user_extensions/rcode-openai-codex/Cargo.toml
```

Workspace aliases do not test this crate. A preset that consumes it resolves the path dependency using the preset's own lockfile.
