- **Status**: `Approved`
- **Tier**: `Component`
- **ID Prefix**: `UCOD`

# Local OpenAI Codex extension

## Purpose and responsibilities

Connect independently authorized ChatGPT accounts to local rcode model inference. Own authorization, refresh, account persistence, shared account handlers and physical registrations. Keep the standalone `rcode-openai-codex` package, `openai_codex` runtime name and `create_extension` factory (`UEXT-INV-01..06`). The starter contracts `UCOD-API-01..02`, `UCOD-EXC-01`, `UCOD-ACC-01` and `UCOD-DEC-01` are retired.

## Public contract

### UCOD-API-03: Login

Register the `codex` family through `PAU-API-01`, never an extension-specific command. Implement `PCM-API-01` for `browser` (SIWC, default), `oauth` (Codex browser), `device`, reauthorization, listing, cancellation, logout and reconciliation. One bounded attempt per root. Return admission immediately, publish the challenge and outcome per `CTR-EVT-03`, and expose pending instructions only until termination. Cancel and drain pending work at shutdown. Do not retain the root scope in a service.

- Browser: use OpenAI Sign in with ChatGPT for local clients. Identify the application as rcode, use dynamic registration for new accounts and reuse the issued client ID on reauthorization. Persist the opaque host UUID. Use the system browser via a user-facing authorization URL and a bounded `127.0.0.1` callback. Require fresh state, nonce and S256 PKCE, exact callback and client binding, verified OpenID identity and direct inference authorization. Never substitute an unverified token identity.
- Codex OAuth and device use the public Codex client ID `app_EMoamEEZ73f0CkXaXp7hrann` by default. Identify the application as `rcode` in the OAuth `originator` parameter and Codex request headers. Reuse the registration's client ID for renewal and reauthorization. Report unsupported clients or server denial explicitly without echoing secrets or switching profiles.
- OAuth: use the OpenAI `/oauth/authorize` and `/oauth/token` code flow with fresh state, nonce and S256 PKCE. Bind only to loopback, with `http://localhost:1455/auth/callback` or port 1457 if occupied. Validate the exact callback authority, path, state and identity before admission to the account store.
- Device: allow `[openai_codex].device_client_id` to override the public default for new device logins. Request a device challenge, display the verification URL and user code, honor bounded poll intervals, cancellation and expiry, then exchange the returned authorization code and verifier with the device callback.
- Use fixed OpenAI HTTPS authorities, no credential-bearing redirects. Verify ID tokens against issuer keys and allowed algorithm, issuer, audience, expiry, nonempty subject, browser nonce and selected registration. Keep SIWC and Codex authorization profiles separate. Reject mixed credentials and account changes on renewal.

### UCOD-API-04: Accounts

Store the versioned account index, issued client IDs, stable host ID and renewable credentials in the existing Vault (`VLT-API-01..02`) under `openai_codex/accounts_v1`. No plaintext fallback. Serialize read-modify-write and refresh operations, including between local processes sharing a store. Read back uncertain mutations. Maintain logout and refresh ordering, retaining replacement refresh tokens before further dispatch. Attempt remote revocation on logout; remove local credentials even when remote revocation cannot be confirmed. Keep nonsecret registration identity for reauthorization.

Use verified issuer, client and subject for SIWC; bind the verified user and selected workspace for Codex. Compare full identities, not email or display names. Derive `codex-` plus eight lowercase hexadecimal SHA-256 digits over an unambiguous encoding. On a different identity colliding, use a deterministic alternative digest with an incrementing counter and persist the assignment. Never overwrite a conflicting foreign provider. Reauthorization and refresh preserve the ID.
Keep each login profile distinct, including in the identity digest and continuation binding. Preserve existing SIWC and Device registrations and IDs. An account-targeted login defaults to its saved method and rejects a different method.

Support `PAU-API-02` removal. Under the account writer lock, clear the selected account's active and pending credentials and forget its registration in one durable mutation. Advance the generation even for the last account, discard quarantined copies and fence pending writers. Attempt revocation as for logout. Refresh the account snapshot and reconcile active registrations after either operation. Never delete the upstream OpenAI account.

Show full profile details (display name or preferred username, email, plan and workspace name) only in active account list entries. For completion descriptions use a short recognizable account label, compact workspace or plan and login method, including for retained registrations. Prefer a name or abbreviated email over an opaque ID. Use verified ID token claims only. Match organization names to the selected workspace by exact ID, never by position, default flag, plan or email; omit unavailable or ambiguous fields. Preserve old Vault records and identity digests. Profile labels are not identity inputs.

### UCOD-API-05: Registration and inference

Claim a physical owner in `init` (`PROTO-API-05`); declare nonsecret IDs from the exact candidate, never from credentials. Publish the active ID list via the owner-bound config extension layer (`CQC-API-04`) after Vault is available and after mutations. Restore on restart. Validate generation and identity at activation and dispatch; an ID supplied in config alone grants no access. Keep registry and Vault failure paths explicit and allow reconciliation without repeating authentication. Owns no lifecycle checkpoint state; order softly after config_loader and vault, stop ingress and drain login tasks before shutdown. Without required services, expose an actionable unavailable state instead of failing unrelated compositions.

Provide `complete`, `stream`, `complete_with_cache`, `stream_with_cache` and model listing. Advertise `ModelDiscoveryCapability::AutoDiscover` from `LlmProvider::model_discovery()` (`PROTO-API-05`) so active accounts participate in runtime startup, activation and periodic catalog discovery when a catalog producer is composed, while keeping login and discovery non-blocking and optional at startup. Use the account's authorized Responses transport, with full history, instructions, reasoning, tool calls and results, final token usage when available, cancellation and typed failover feedback. SIWC uses the public OpenAI Responses and models API; Codex OAuth and device credentials use the Codex service only. Request stateless streaming (`store: false`, `stream: true`) with `include: ["reasoning.encrypted_content"]` across all authorized profiles; `complete` and `complete_with_cache` consume the same stream. Drain SSE responses through HTTP EOF, allowing at most one optional exact `data: [DONE]` sentinel after `response.completed` and rejecting pre-terminal or duplicate sentinels, post-terminal events and malformed or partial tails. Tool execution remains exclusively in rcode. Do not invent model availability or quota.

For `complete_with_cache` and `stream_with_cache` (`PROTO-API-05`), use only the out-of-band `PromptCacheContext`, `PromptCacheCandidate` and `PromptCacheStreamCandidate` contract without adding cache fields to ordinary request, response, event or continuation DTOs or persisting credentials, raw labels or remote identifiers. Compute a version-1 domain-separated length-prefixed SHA-256 `PromptCacheBinding` over provider ID, model, closed profile dialect, exact resolved endpoint, continuation scope and closed policy. Reuse a matching valid `PromptCacheStrategy::OpenaiResponses { affinity }` (64 lowercase hex digits) from `PromptCacheContext::records()`, or derive a fresh 64-character lowercase hex affinity from `cache.opaque_seed()` and a model-independent affinity binding over provider ID, closed profile dialect, exact resolved endpoint, continuation scope and closed policy. Send `prompt_cache_key: <affinity>` in the JSON body for all profiles when cache context is supplied. For Codex OAuth and device inference requests, also send HTTP header `session-id: <affinity>` and maintain a bounded, process-local, non-persisted map keyed by `(continuation_scope, cache.opaque_seed())` that records the first valid bounded nonempty `x-codex-turn-state` header from a successful exact-endpoint response and echoes it on subsequent inference requests of that same turn; never log, persist or share turn state across turns, profiles or accounts. Approve deferred stream candidates only after a valid exact-endpoint EOF-validated completion with `FinishReason::Stop` or `FinishReason::ToolCalls`.

### UCOD-API-06: Account quota

Use the shared provider usage service (`PROTO-API-05`) independently of response token counts. For Codex OAuth and device credentials, query `GET https://chatgpt.com/backend-api/wham/usage` with the bound account and bearer token, using the same activation, revision, cancellation and single conditional 401 refresh safeguards as inference. Fail safely on upstream failures or mismatched account data. SIWC has no supported active endpoint: return unsupported without sending its token to the Codex service.

For all profiles, observe actual inference response limit headers through the service's identity and observation epoch per attempt. Preserve primary, secondary and additional metered windows, their durations, validated used and remaining ratios, and reset times when available. Only unambiguous account or model limits may drive balancing. Keep unknown scopes informational. Do not infer quota from HTTP status, treat missing limits as zero, or conflate API request limits with plan usage.

## Exclusions

- `UCOD-EXC-02`: No Codex CLI dependency, sibling extension imports, generated credential files, CLI credential reuse, automatic real login or token disclosure in config, diagnostics, checkpoint, request history or provider IDs. No starter guard or sample tool.

## Dependencies and configuration

Standalone Cargo workspace. Use existing Core, Protocol, config, provider auth and Vault contracts, `async-trait`, `serde`, `serde_json`, `tokio`, `reqwest` with rustls and bundled WebPKI roots, `ring`, `base64`, `uuid`, `futures` family and zeroizing storage. No native TLS. `device_client_id` is optional, nonempty when supplied, applied at next login; `active_providers` is the extension-generated list of public IDs, default empty. Login and discovery are not startup requirements.

## Acceptance / Verification

- `UCOD-ACC-02`: Offline fixtures cover OAuth callback rejection, device polling and cancellation, verified identity, token expiry, account collisions, isolation and refresh rotation. Never contact real auth or inference services in tests.
- `UCOD-ACC-05`: Exercise active and signed-out removal, delayed writers, legacy profile data, exact workspace matching and omission of private details from snapshots.
- `UCOD-ACC-03`: Exercise registration, restore, removal, unavailable services, `ModelDiscoveryCapability::AutoDiscover`, streaming text, tools, malformed and interrupted events, tail validation (optional single `[DONE]`, pre-terminal/duplicate sentinels, post-terminal events and partial tails), final usage, `include: ["reasoning.encrypted_content"]` across all profiles, prompt-cache binding/affinity reuse, `prompt_cache_key`, Codex `session-id` and per-turn `x-codex-turn-state` capture/echo/isolation, and deferred candidate approval/withholding using offline loopback fixtures. Check direct command output and credential redaction.
- `UCOD-ACC-04`: Offline fixtures cover profile routing, active and passive multi-window quota, invalid or missing values, reset units, stable scope and stale observation rejection.

## Decisions

| ID | Choice | Rejected alternatives | Rationale |
|---|---|---|---|
| `UCOD-DEC-02` | Independent native clients and Vault-backed profiles | Spawning another agent or reading its login cache | Preserve rcode tool ownership and isolate client credentials. |
