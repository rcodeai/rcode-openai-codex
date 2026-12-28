# Local OpenAI Codex extension

This local extension demonstrates the starter's stateless lifecycle, validated hot-reloadable `openai_codex` configuration, blank-turn guard, and `openai_codex_echo_note` tool. It does not provide an LLM, authenticate, access credentials, or contact a network service.

`cargo rcode-preset` discovers this extension as a local user crate. Configuration defaults match the starter: `echo_prefix` is `[echo] `, `max_note_chars` is 500, and `block_empty_turns` is true. The tool respects the caller's output limit.
