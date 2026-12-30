<div align="center">

# OpenAI Codex for rcode

Native ChatGPT account authorization and model inference, packaged as an independent rcode extension.

![Accounts](https://img.shields.io/badge/accounts-DataStore%20%2B%20Vault-6f42c1) ![OAuth](https://img.shields.io/badge/auth-browser%20%7C%20device-0969da) ![Lifecycle](https://img.shields.io/badge/accounts-shared%20%2Fprovider-2da44e)

[Setup](#setup) · [Sign in](#sign-in) · [Commands](#accounts-and-commands) · [Choose a model](#choose-a-model) · [Usage](#usage-and-limits) · [Troubleshooting](#privacy-and-troubleshooting)

</div>

## Highlights

- Browser sign-in via SIWC, browser OAuth following the official Codex implementation, or device flow following the official Codex implementation.
- Independent accounts with nonsecret metadata in Local `DataStore`, renewable secret credentials in Vault, revision-fenced dynamic provider registration, and stable per-account physical provider IDs.
- Shared `/provider` account lifecycle across provider families; no extension-specific command.
- Model discovery and Responses streaming, including tool calls. Tools execute in rcode.
- No Codex CLI installation, CLI credential reuse, or plaintext credential fallback.

> Availability depends on OpenAI authorization, account access, model support, and service limits. Neither login nor a subscription automatically establishes inference eligibility.

## Setup

Place this standalone crate at `rcode/user_extensions/rcode-openai-codex/` in an rcode checkout, preserving its path dependencies on rcode Core, Protocol, and the shared contracts. From the repository root:

```sh
cargo rcode-preset run chatbot
```

`cargo rcode-preset` discovers this local extension and composes it into `chatbot` or `daemon` without preset edits. It writes a generated composition with its own lockfile. This crate also keeps an independent `Cargo.lock`; a consuming preset resolves its path dependency under that preset's lockfile.

A custom preset must depend on this crate directly and compose `rcode-provider-command` to expose `/provider`. It also needs configuration loading, a root `DataStore` implementation (such as `rcode-data-store`), Vault, and the protocol provider service. The `chatbot` and `daemon` presets include these capabilities; `minimal` does not.

Accounts store their nonsecret account index in the Local `DataStore` scope under the bootstrap-selected `DataRoot` (`--data-dir` > `RCODE_DATA_DIR` > injected `DataRoot` > `<home>/.rcode`) and store only secret token payloads in Vault. Vault defaults to `<DataRoot>/local/vault.db` (`~/.rcode/local/vault.db` under the default root). Use system credential storage where supported, authorizing platform access when prompted. Linux requires an already-unlocked Secret Service collection.

Automatic Vault mode may use a private key file only when system credential storage is unsupported. A backup containing both database and key file defeats at-rest protection. Locked, denied, or damaged storage fails explicitly rather than switching custody. See the [rcode documentation](https://rcodeai.github.io/rcode/).

## Sign in

The extension registers the `codex` authorization family. Use `/provider` to list, sign in, reauthorize, cancel, log out, or reconcile. The default `browser` method uses Sign in with ChatGPT (SIWC):

```text
/provider ls
/provider login codex
```

Follow the authorization URL, complete the OpenAI flow in your browser, and leave rcode running while its bounded `127.0.0.1` callback completes. Use `/provider ls codex` to check progress and retrieve pending instructions if a notification was missed.

For browser OAuth following the official Codex implementation, select `oauth` explicitly:

```text
/provider login codex oauth
```

OAuth listens only on loopback at `http://localhost:1455/auth/callback`, or port `1457` if 1455 is occupied. Make a callback port available on the machine running rcode.

For device flow following the official Codex implementation:

```text
/provider login codex device
```

Codex OAuth and device use the upstream public client ID `app_EMoamEEZ73f0CkXaXp7hrann` by default. OAuth's `originator` parameter and Codex request headers identify the application as `rcode`. Availability and server acceptance may change; use of this public ID does not imply official support for third-party clients.

Optionally override the client ID for **new device logins** in `<DataRoot>/shared/config.toml` (`~/.rcode/shared/config.toml` under the default data root):

```toml
[openai_codex]
device_client_id = "YOUR_AUTHORIZED_PUBLIC_CLIENT_ID"
```

Replace the placeholder with an authorized public client ID. The setting applies to the next new device login, not OAuth; reload configuration before starting it. Existing registrations reuse their saved client ID. `[openai_codex]` accepts only optional nonempty `device_client_id`; the retired `active_providers` key and any other unknown field are rejected as invalid configuration.

Follow the verification URL and user code. Unsupported clients and server denial are reported explicitly, without automatically switching profiles.

```text
/provider login codex
   │
   ▼
provider.auth.challenge ──▶ global notification; otherwise /provider ls codex
   │
   ▼
SIWC, Codex OAuth, or device authorization
   │
   ▼
provider.auth.result ──▶ success, failure, or cancellation
```

Login returns after admission; the challenge and terminal result arrive separately as live global operation notifications. Delivery is best effort with no replay. Daemon clients must explicitly subscribe to global `operation.message`. Direct queries publish nothing. Use `/provider ls codex` for current status and pending instructions; instructions disappear when an attempt terminates.

## Accounts and commands

Only one login attempt can run per root. Account-targeted reauthorization defaults to that account's saved method and rejects a different method or identity. SIWC, OAuth, and device registrations remain distinct. Logout removes local credentials even if remote revocation cannot be confirmed, while retaining nonsecret registration identity for reauthorization.

Removal forgets an active or signed-out local registration and its credentials, including pending recovery data. It attempts remote revocation but does not delete the upstream OpenAI account. A local removal can succeed even when remote revocation is unconfirmed.

The nonsecret account index is a versioned JSON record in the Local `DataStore` namespace `openai_codex.accounts` under `<DataRoot>/local`, committed with revision/CAS checks. Credentials and tokens live only in Vault under the `openai_codex` namespace, each in a fresh immutable write-once slot; Vault holds no account metadata or recovery markers, and there is no plaintext fallback. Unknown or old index records fail closed: no legacy credential format is read, and nothing is migrated automatically.

If Vault is unavailable, registered accounts are shown as logged out, no credentials are dispatched, and no account or index record is deleted. Recovery is reversible: the next reconcile revalidates the stored secret slots and restores active status automatically once Vault is available again. Explicit logout and removal remain effective across Vault unavailability and reconcile and are never undone. A confirmed missing secret slot blocks dispatch and shows the account logged out without deleting its registration. If required `DataStore` or account services are unavailable, the family reports an actionable unavailable state instead of failing unrelated compositions.

| Command | Purpose |
| --- | --- |
| `/provider` or `/provider ls` | List families, methods, accounts, status, progress, and pending instructions. |
| `/provider ls codex` | Inspect the `codex` family only. |
| `/provider login codex [browser\|oauth\|device]` | Sign in a new account; `browser` is the SIWC default. |
| `/provider login codex-1234abcd [browser\|oauth\|device]` | Reauthorize the selected account; omission uses its saved method. |
| `/provider cancel codex` | Request cancellation of the family's pending login; too late once persistence starts. |
| `/provider logout codex-1234abcd` | Sign out exactly that account and attempt remote revocation. |
| `/provider rm codex-1234abcd` | Remove the active or signed-out local registration and attempt remote revocation. |
| `/provider reconcile codex` | Revalidate account storage, republish active registrations after a provider publication failure or Vault recovery, and recover pending status without repeating login. |

Account targets above are examples; use the IDs shown by `/provider ls codex`. Targets resolve exactly and never fall back silently to another account.

Lists distinguish active, signed-out, and pending recovery states. Active accounts may show verified profile details such as name, email, plan, or workspace when available and unambiguous. Completion descriptions use short identifying labels; they insert only the stable account ID, not full profile details. Names and emails do not determine account identity.

## Choose a model

Each account receives a stable physical provider ID such as `codex-1234abcd`; this differs from the `openai_codex` configuration namespace. Discover its models and select one in a session:

```text
/model refresh codex-1234abcd
/model ls codex-1234abcd
/model codex-1234abcd/YOUR_MODEL:default
```

Replace the example account ID and `YOUR_MODEL` with discovered values. Model targets require `provider/model:level`. Discovery does not guarantee access, quota, or availability. SIWC accounts use the public OpenAI Responses and models APIs; Codex OAuth and device accounts use the Codex service.

Accounts are registered live through the shared `DynamicProviderOwner` capability; there is no configured provider list. Each publication is a revision-fenced complete set of active handles, so login, refresh, reauthorization, logout, and removal take effect without restarting. Unrelated configuration reloads and credential rotations preserve unchanged provider handles and model-catalog identity. Logged-out or removed accounts lose dispatch immediately, and provider ID collisions with static declarations (including disabled entries) or other dynamic owners are rejected without mutation; first committed ownership wins. `openai_codex.active_providers` is retired: setting it is rejected as an unknown configuration field and never authorizes access.

New sessions can inherit configured defaults:

```toml
[agent_runtime]
default_provider = "codex-1234abcd"
default_model = "YOUR_MODEL"
default_thinking_level = "default"
```

Defaults are captured when a session is created; `/model` changes the current session.

## Usage and limits

Inspect physical provider quota reports with the shared command. Replace the example ID with an active account ID from `/provider ls codex`:

```text
/usage
/usage codex-1234abcd
/usage codex-1234abcd --refresh
```

Omitting the ID queries enabled physical providers; `--refresh` requests fresh information instead of reusing a ready cached report. The shared global usage service and `/usage` command are supplied by `rcode-llm-providers`, included in `chatbot` and `daemon`. Custom presets must compose it to use quota reporting.

| Login profile | Quota source |
| --- | --- |
| Browser (SIWC) | Passive observations of supported inference response headers when present; no supported active quota endpoint. See [ChatGPT Settings → Usage](https://chatgpt.com/settings/usage). |
| Codex OAuth or device | Active WHAM usage query for the bound account, subject to service availability, plus passive inference response-header observations when present. |

Credentials stay within their authorized profile: an SIWC token is never sent to the Codex service. Quota reports can include primary, secondary, and additional metered windows, with ratios, durations, and reset times when available. Response token counts are not quota estimates; API request limits are not necessarily plan usage.

Unsupported, failed, stale, or missing information does not mean zero remaining quota. Only unambiguous account or model limits can inform balancing; unknown scopes are informational. `/balance` manages virtual-provider routing, not an independent quota source.

## Privacy and troubleshooting

The challenge notification may disclose the short-lived authorization URL and user code to global subscribers of this rcode instance. Treat those subscribers as trusted, and do not share the instructions. Pending instructions are also visible through `/provider ls codex`.

Polling codes, authorization codes, verifiers, and tokens are not included in those notifications. Secret token payloads live only in Vault; the nonsecret account index lives in the Local `DataStore` under `<DataRoot>/local`. Neither is stored in configuration or generated credential files, and no legacy format or plaintext credential fallback is supported. Requests still send conversation content and tool results to the authorized OpenAI service; review its policies before sending sensitive data.

| Symptom | What to check |
| --- | --- |
| Accounts unavailable | Compose a `DataStore` implementation, Vault, configuration loading, and `rcode-provider-command`; check storage permissions and platform credential access. |
| Account shows logged out after Vault trouble | Restore Vault access and run `/provider reconcile codex`; intact secret slots recover without re-login. Explicit logout remains effective. |
| `/provider` missing | Compose `rcode-provider-command`; `minimal` does not include it. |
| OAuth callback unavailable | Free loopback port 1455 or 1457 on the machine running rcode. |
| Device login rejected | Check service access and, if configured, the authorized `device_client_id`; no profile fallback occurs. |
| Login pending or missed notice | Run `/provider ls codex`; complete authorization, cancel, or retry after expiry. |
| Saved account but unavailable provider | Run `/provider reconcile codex`; check Vault token slot availability, storage errors, and provider ID conflicts. |
| Model unavailable | Refresh the account catalog and check authorization, model access, service limits, and connectivity. |

Vault protects data at rest, not a compromised local account or process; file custody also cannot protect a copy of both the database and its key. Login attempts are bounded and expire. Reconcile does not force a new login. Provider access and service behavior can change.

## Official resources

- [OpenAI API documentation](https://platform.openai.com/docs/)
- [OpenAI Codex documentation](https://developers.openai.com/codex/)
- [rcode documentation](https://rcodeai.github.io/rcode/)
