<div align="center">

# OpenAI Codex for rcode

Native ChatGPT account authorization and model inference, packaged as an independent rcode extension.

![Accounts](https://img.shields.io/badge/accounts-Vault%20backed-6f42c1) ![OAuth](https://img.shields.io/badge/auth-browser%20%7C%20device-0969da) ![Lifecycle](https://img.shields.io/badge/accounts-shared%20%2Fprovider-2da44e)

[Setup](#setup) · [Sign in](#sign-in) · [Commands](#accounts-and-commands) · [Choose a model](#choose-a-model) · [Troubleshooting](#privacy-and-troubleshooting)

</div>

## Highlights

- Browser authorization with Sign in with ChatGPT, or device authorization with your own separately authorized public client ID.
- Independent accounts, renewable credentials in Vault, and stable per-account physical provider IDs.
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

A custom preset must depend on this crate directly and compose `rcode-provider-command` to expose `/provider`. It also needs configuration loading, Vault, and the protocol provider service. The `chatbot` and `daemon` presets include these capabilities; `minimal` does not.

Vault is required for accounts and backed by `~/.rcode/local/vault.db` by default. Use system credential storage where supported, authorizing platform access when prompted. Linux requires an already-unlocked Secret Service collection.

Automatic Vault mode may use a private key file only when system credential storage is unsupported. A backup containing both database and key file defeats at-rest protection. Locked, denied, or damaged storage fails explicitly rather than switching custody. See the [rcode documentation](https://rcodeai.github.io/rcode/).

## Sign in

The extension registers the `codex` authorization family. Use `/provider` to list, sign in, reauthorize, cancel, log out, or reconcile. Browser login is the default:

```text
/provider ls
/provider login codex
```

Follow the authorization URL, complete the OpenAI flow in your browser, and leave rcode running while the bounded `127.0.0.1` callback completes. Use `/provider ls codex` to check progress and retrieve pending instructions if a notification was missed.

For device login, first configure a public Codex client ID separately authorized for that flow. In `~/.rcode/shared/config.toml`:

```toml
[openai_codex]
device_client_id = "YOUR_AUTHORIZED_PUBLIC_CLIENT_ID"
```

Replace the placeholder with your own authorized ID; this extension supplies no client ID and does not borrow one. The setting applies to the next login. Reload configuration or restart, then:

```text
/provider login codex device
```

Follow the verification URL and user code. Unsupported clients and server denial are reported explicitly, with no automatic browser fallback.

```text
/provider login codex
   │
   ▼
provider.auth.challenge ──▶ global notification; otherwise /provider ls codex
   │
   ▼
browser or device authorization
   │
   ▼
provider.auth.result ──▶ success, failure, or cancellation
```

Login returns after admission; the challenge and terminal result arrive separately as live global operation notifications. Delivery is best effort with no replay. Daemon clients must explicitly subscribe to global `operation.message`. Direct queries publish nothing. Use `/provider ls codex` for current status and pending instructions; instructions disappear when an attempt terminates.

## Accounts and commands

Only one login attempt can run per root. Reauthorization preserves the selected account identity and must use its original method profile. Logout removes local credentials even if remote revocation cannot be confirmed, while retaining nonsecret registration identity for reauthorization.

| Command | Purpose |
| --- | --- |
| `/provider` or `/provider ls` | List families, methods, accounts, activation, progress, and pending instructions. |
| `/provider ls codex` | Inspect the `codex` family only. |
| `/provider login codex [browser\|device]` | Sign in a new account; `browser` is the default method. |
| `/provider login codex-1234abcd [browser\|device]` | Reauthorize the selected existing account. |
| `/provider cancel codex` | Request cancellation of the family's pending login; too late once persistence starts. |
| `/provider logout codex-1234abcd` | Sign out exactly that account and attempt remote revocation. |
| `/provider reconcile codex` | Republish registrations after a provider publication failure without repeating login. |

Account targets above are examples; use the IDs shown by `/provider ls codex`. Targets resolve exactly and never fall back silently to another account.

## Choose a model

Each account receives a stable physical provider ID such as `codex-1234abcd`; this differs from the `openai_codex` configuration namespace. Discover its models and select one in a session:

```text
/model refresh codex-1234abcd
/model ls codex-1234abcd
/model codex-1234abcd/YOUR_MODEL:default
```

Replace the example account ID and `YOUR_MODEL` with discovered values. Model targets require `provider/model:level`. Discovery does not guarantee access, quota, or availability. Browser accounts use the public OpenAI Responses and models APIs; device accounts use the Codex service.

New sessions can inherit configured defaults:

```toml
[agent_runtime]
default_provider = "codex-1234abcd"
default_model = "YOUR_MODEL"
default_thinking_level = "default"
```

Defaults are captured when a session is created; `/model` changes the current session. `openai_codex.active_providers` is extension-generated, and placing an ID there does not authorize access.

## Privacy and troubleshooting

The challenge notification may disclose the short-lived authorization URL and user code to global subscribers of this rcode instance. Treat those subscribers as trusted, and do not share the instructions. Pending instructions are also visible through `/provider ls codex`.

Polling codes, authorization codes, verifiers, and tokens are not included in those notifications. Credentials and account records live in Vault, not configuration or generated credential files. Requests still send conversation content and tool results to the authorized OpenAI service; review its policies before sending sensitive data.

| Symptom | What to check |
| --- | --- |
| Accounts unavailable | Compose Vault and configuration loading; check storage permissions and platform credential access. |
| `/provider` missing | Compose `rcode-provider-command`; `minimal` does not include it. |
| Device login rejected | Configure an authorized public `device_client_id`; fallback to browser is intentionally absent. |
| Login pending or missed notice | Run `/provider ls codex`; complete authorization, cancel, or retry after expiry. |
| Saved account but unavailable provider | Run `/provider reconcile codex` and check Vault errors and provider ID conflicts. |
| Model unavailable | Refresh the account catalog and check authorization, model access, service limits, and connectivity. |

Vault protects data at rest, not a compromised local account or process; file custody also cannot protect a copy of both the database and its key. Login attempts are bounded and expire. Reconcile does not force a new login. Provider access and service behavior can change.

## Official resources

- [OpenAI API documentation](https://platform.openai.com/docs/)
- [OpenAI Codex documentation](https://developers.openai.com/codex/)
- [rcode documentation](https://rcodeai.github.io/rcode/)
