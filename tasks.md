# Local OpenAI Codex extension

- [x] Native browser and device login with private command feedback (`UCOD-API-03`).
- [x] Verified identity, Vault-backed accounts and serialized refresh (`UCOD-API-04`, `UCOD-ACC-02`).
- [x] Physical provider registration, model discovery and Responses streaming (`UCOD-API-05`, `UCOD-ACC-03`).
- [x] Prompt caching affinity (`complete_with_cache`/`stream_with_cache`, `prompt_cache_key`, Codex `session-id`/`x-codex-turn-state`, EOF tail validation) and SIWC encrypted reasoning include (`UCOD-API-05`, `UCOD-ACC-03`).
- [x] Advertise `ModelDiscoveryCapability::AutoDiscover` from `CodexProvider::model_discovery()` for automatic catalog discovery (`UCOD-API-05`, `UCOD-ACC-03`).
