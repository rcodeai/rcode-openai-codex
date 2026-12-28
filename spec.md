- **Status**: `Approved`
- **Tier**: `Component`
- **ID Prefix**: `UCOD`

# Local OpenAI Codex extension

## Purpose and responsibilities

Connect independently authorized ChatGPT accounts to local rcode model inference. Own authorization, refresh, account persistence, shared account handlers and physical registrations. Keep the standalone `rcode-openai-codex` package, `openai_codex` runtime name and `create_extension` factory (`UEXT-INV-01..06`). The starter contracts `UCOD-API-01..02`, `UCOD-EXC-01`, `UCOD-ACC-01` and `UCOD-DEC-01` are retired.

## Public contract

### UCOD-API-03: Login

Register the `codex` family through `PAU-API-01`, never an extension-specific command. Implement `PCM-API-01` for browser (default), device, reauthorization, listing, cancellation, logout and reconciliation. One bounded attempt per root. Return admission immediately, publish the challenge and outcome per `CTR-EVT-03`, and expose pending instructions only until termination. Cancel and drain pending work at shutdown. Do not retain the root scope in a service.

- Browser: use OpenAI Sign in with ChatGPT for local clients. Identify the application as rcode, use dynamic registration for new accounts and reuse the issued client ID on reauthorization. Persist the opaque host UUID. Use the system browser via a user-facing authorization URL and a bounded `127.0.0.1` callback. Require fresh state, nonce and S256 PKCE, exact callback and client binding, verified OpenID identity and direct inference authorization. Never substitute an unverified token identity.
- Device: require a separately authorized public Codex client ID from `[openai_codex].device_client_id`. Request a device challenge, display verification URL and user code privately, honor bounded poll intervals, cancellation and expiry, then exchange the returned authorization code and verifier with the device callback. No implicit fallback or borrowed application ID. Report unsupported clients or server denial explicitly without echoing secrets.
- Use fixed OpenAI HTTPS authorities, no credential-bearing redirects. Verify ID tokens against issuer keys and allowed algorithm, issuer, audience, expiry, nonempty subject, browser nonce and selected registration. Keep SIWC and Codex authorization profiles separate. Reject mixed credentials and account changes on renewal.

### UCOD-API-04: Accounts

Store the versioned account index, issued client IDs, stable host ID and renewable credentials in the existing Vault (`VLT-API-01..02`) under `openai_codex/accounts_v1`. No plaintext fallback. Serialize read-modify-write and refresh operations, including between local processes sharing a store. Read back uncertain mutations. Maintain logout and refresh ordering, retaining replacement refresh tokens before further dispatch. Attempt remote revocation on logout; remove local credentials even when remote revocation cannot be confirmed. Keep nonsecret registration identity for reauthorization.

Use verified issuer, client and subject for SIWC; bind the verified user and selected workspace for Codex. Compare full identities, not email or display names. Derive `codex-` plus eight lowercase hexadecimal SHA-256 digits over an unambiguous encoding. On a different identity colliding, use a deterministic alternative digest with an incrementing counter and persist the assignment. Never overwrite a conflicting foreign provider. Reauthorization and refresh preserve the ID.

### UCOD-API-05: Registration and inference

Claim a physical owner in `init` (`PROTO-API-05`); declare nonsecret IDs from the exact candidate, never from credentials. Publish the active ID list via the owner-bound config extension layer (`CQC-API-04`) after Vault is available and after mutations. Restore on restart. Validate generation and identity at activation and dispatch; an ID supplied in config alone grants no access. Keep registry and Vault failure paths explicit and allow reconciliation without repeating authentication. No owned checkpoint state. Declare `Stateless`, order softly after config_loader and vault, stop ingress and drain login tasks before shutdown. Without required services, expose an actionable unavailable state instead of failing unrelated compositions.

Provide `complete`, `stream` and model listing. Use the account's authorized Responses transport, with full history, instructions, reasoning, tool calls and results, final token usage when available, cancellation and typed failover feedback. SIWC uses the public OpenAI Responses and models API; Codex device credentials use the Codex service only. Request streaming without server persistence; `complete` consumes the same stream. Only a valid terminal completion succeeds. Tool execution remains exclusively in rcode. Do not invent model availability or quota.

## Exclusions

- `UCOD-EXC-02`: No Codex CLI dependency, sibling extension imports, generated credential files, CLI credential reuse, automatic real login or token disclosure in config, diagnostics, checkpoint, request history or provider IDs. No starter guard or sample tool.

## Dependencies and configuration

Standalone Cargo workspace. Use existing Core, Protocol, config, provider auth and Vault contracts, `async-trait`, `serde`, `serde_json`, `tokio`, `reqwest` with rustls and bundled WebPKI roots, `ring`, `base64`, `uuid`, `futures` family and zeroizing storage. No native TLS. `device_client_id` is optional, nonempty when supplied, applied at next login; `active_providers` is the extension-generated list of public IDs, default empty. Login and discovery are not startup requirements.

## Acceptance / Verification

- `UCOD-ACC-02`: Offline fixtures cover OAuth callback rejection, device polling and cancellation, verified identity, token expiry, account collisions, isolation and refresh rotation. Never contact real auth or inference services in tests.
- `UCOD-ACC-03`: Exercise registration, restore, removal, unavailable services, streaming text, tools, malformed and interrupted events, and final usage. Check direct command output and credential redaction.

## Decisions

| ID | Choice | Rejected alternatives | Rationale |
|---|---|---|---|
| `UCOD-DEC-02` | Independent native clients and Vault-backed profiles | Spawning another agent or reading its login cache | Preserve rcode tool ownership and isolate client credentials. |
