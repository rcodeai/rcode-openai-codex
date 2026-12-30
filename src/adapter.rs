use std::sync::{Arc, Mutex};
use std::time::Duration;
use rcode_provider_auth_contract::{Account, AuthFuture, AuthReporter, Family, Method, ProviderAuth};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use crate::{accounts::CommitGate, auth, config, Profile, Registration, Result, State};

#[derive(Default)]
pub(crate) struct LoginState {
    stopped: bool,
    cancel: Option<CancellationToken>,
    gate: Option<Arc<Mutex<CommitGate>>>,
    task: Option<JoinHandle<()>>,
}

pub(crate) fn initial_snapshot() -> Family {
    Family {
        id: "codex".into(),
        description: "OpenAI Codex accounts".into(),
        methods: vec![
            Method { id: "browser".into(), description: "Browser sign-in via SIWC".into() },
            Method { id: "oauth".into(), description: "Browser OAuth following the official Codex implementation".into() },
            Method { id: "device".into(), description: "Device flow following the official Codex implementation; optional client ID override".into() },
        ],
        accounts: Vec::new(),
        status: "No login in progress.".into(),
        challenge: None,
        can_reconcile: true,
    }
}

pub(crate) struct CodexAuth(pub(crate) Arc<State>);

fn clean(value: &str) -> String {
    value.split_whitespace().map(|part| part.chars().filter(|ch| !ch.is_control()).collect::<String>()).filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
}

fn compact(value: &str, limit: usize) -> String {
    let mut chars = value.chars();
    let mut result: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() { result.push('…'); }
    result
}

fn abbreviated_email(value: &str) -> String {
    let (local, domain) = value.split_once('@').unwrap_or((value, ""));
    let prefix: String = local.chars().take(2).collect();
    if domain.is_empty() { format!("{prefix}…") } else { format!("{prefix}…@{}", compact(domain, 18)) }
}

fn account_view(id: String, registration: &Registration, active: bool, pending_recovery: bool, include_details: bool) -> Account {
    let identity = &registration.identity;
    let name = identity.display_name.as_deref().map(clean).filter(|value| !value.is_empty());
    let email = identity.email.as_deref().map(clean).filter(|value| !value.is_empty());
    let plan = identity.plan.as_deref().map(clean).filter(|value| !value.is_empty());
    let workspace = identity.workspace_name.as_deref().map(clean).filter(|value| !value.is_empty());
    let label = name.as_deref().map(|value| {
        if value.contains('@') { abbreviated_email(value) } else { compact(value, 24) }
    }).or_else(|| email.as_deref().map(abbreviated_email)).unwrap_or_else(|| "Account".into());
    let scope = workspace.as_deref().or(plan.as_deref()).map(|value| compact(value, 16));
    let method = match registration.profile { Profile::Siwc => "SIWC", Profile::Oauth => "OAuth", Profile::Device => "Device" };
    let description = match scope {
        Some(scope) => format!("{label} · {scope} · {method}"),
        None => format!("{label} · {method}"),
    };
    let mut details = Vec::new();
    if include_details && active {
        for (key, value) in [("Name", name), ("Email", email), ("Plan", plan), ("Workspace", workspace)] {
            if let Some(value) = value { details.push((key.to_string(), value)); }
        }
    }
    Account { id, description, active, pending_recovery, details }
}

impl State {
    async fn read_accounts(&self, include_details: bool) -> Result<Vec<Account>> {
        let _guard = self.snapshot_refresh.lock().await;
        let entries = match self.accounts.as_ref() {
            Some(accounts) => accounts.list_entries().await?,
            None => {
                self.snapshot.lock().unwrap_or_else(|e| e.into_inner()).accounts.clear();
                return Ok(Vec::new());
            }
        };
        let listed: Vec<_> = entries.into_iter().map(|entry| {
            let active = entry.status == crate::accounts::AccountStatus::Active && !entry.pending;
            let pending = entry.pending || entry.status == crate::accounts::AccountStatus::Pending;
            account_view(entry.id, &entry.registration, active, pending, include_details)
        }).collect();
        let snapshot = listed.iter().map(|account| Account {
            id: account.id.clone(), description: account.description.clone(), active: account.active,
            pending_recovery: account.pending_recovery, details: Vec::new(),
        }).collect();
        self.snapshot.lock().unwrap_or_else(|e| e.into_inner()).accounts = snapshot;
        Ok(listed)
    }

    pub(crate) async fn refresh_accounts(&self) -> Result<()> {
        self.read_accounts(false).await.map(|_| ())
    }
}

fn status(state: &State, text: String, challenge: Option<String>) {
    let mut snapshot = state.snapshot.lock().unwrap_or_else(|e| e.into_inner());
    snapshot.status = text;
    snapshot.challenge = challenge;
}

fn parse_method(method: Option<&str>) -> Result<Option<Profile>> {
    match method {
        None => Ok(None),
        Some("browser") => Ok(Some(Profile::Siwc)),
        Some("oauth") => Ok(Some(Profile::Oauth)),
        Some("device") => Ok(Some(Profile::Device)),
        _ => Err("Unknown Codex login method.".into()),
    }
}

fn select_profile(requested: Option<Profile>, saved: Option<Profile>) -> Result<Profile> {
    if requested.zip(saved).is_some_and(|(requested, saved)| requested != saved) {
        return Err("The selected account uses a different login profile.".into());
    }
    Ok(requested.or(saved).unwrap_or(Profile::Siwc))
}

pub(crate) async fn finish_login(state: &Arc<State>, id: &str) -> Result<()> {
    state.invalidate(id);
    state.refresh_accounts().await.map_err(|_| "Account saved, but account status could not be refreshed.".to_string())?;
    state.reconcile().await.map_err(|error| format!("Account saved. {error}"))?;
    Ok(())
}

async fn authorize(state: &Arc<State>, selected_profile: Option<Profile>, provider: Option<&str>, device_client_id: Option<&str>, cancel: &CancellationToken, gate: Arc<Mutex<CommitGate>>, reporter: &dyn AuthReporter) -> Result<String> {
    if let Some(message) = state.unavailable_reason() {
        return Err(message.to_string());
    }
    let accounts = state.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
    let generation = accounts.capture_generation().await?;
    let prior = if let Some(id) = provider {
        match accounts.list().await?.into_iter().find(|(candidate, _, _)| candidate == id) {
            Some((_, registration, _)) => Some(registration),
            None => return Err("Unknown provider ID.".into()),
        }
    } else { None };
    let profile = select_profile(selected_profile, prior.as_ref().map(|registration| registration.profile))?;
    let host_id = accounts.host_id().await?;
    let prepare = auth::start(&state.client, profile, &host_id, prior.as_ref(), device_client_id);
    let challenge = tokio::select! {
        _ = cancel.cancelled() => return Err("Login cancelled.".into()),
        result = tokio::time::timeout(Duration::from_secs(60), prepare) => result.map_err(|_| "Login preparation timed out.".to_string())??,
    };
    if cancel.is_cancelled() { return Err("Login cancelled.".into()); }
    status(state, "Waiting for authorization.".into(), Some(challenge.instructions.clone()));
    reporter.challenge(challenge.instructions.clone());
    let finish = challenge.finish(&state.client);
    let credential = tokio::select! {
        _ = cancel.cancelled() => return Err("Login cancelled.".into()),
        result = tokio::time::timeout(Duration::from_secs(600), finish) => result.map_err(|_| "Login expired.".to_string())??,
    };
    let id = accounts.upsert_fenced(credential, provider, generation, gate).await?;
    finish_login(state, &id).await?;
    Ok(format!("Login completed: {id}."))
}

impl ProviderAuth for CodexAuth {
    fn snapshot(&self) -> Family {
        let mut snapshot = self.0.snapshot.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(error) = self.0.registration_error() {
            snapshot.status.push(' ');
            snapshot.status.push_str(&error);
        }
        snapshot
    }

    fn list(&self) -> AuthFuture<'_, Family> {
        Box::pin(async move {
            let accounts = self.0.read_accounts(true).await?;
            let mut family = self.snapshot();
            family.accounts = accounts;
            Ok(family)
        })
    }

    fn login(&self, account: Option<String>, method: Option<String>, reporter: Arc<dyn AuthReporter>) -> AuthFuture<'_, ()> {
        Box::pin(async move {
            let profile = parse_method(method.as_deref())?;
            let device_client_id = config::parse(&self.0.store.current()).map_err(|_| "Codex configuration is invalid.".to_string())?.device_client_id;
            let mut login = self.0.login.lock().unwrap_or_else(|e| e.into_inner());
            if login.stopped { return Err("Codex login is shutting down.".into()); }
            if login.task.as_ref().is_some_and(|task| !task.is_finished()) { return Err("A login is already in progress.".into()); }
            let cancel = CancellationToken::new();
            let gate = Arc::new(Mutex::new(CommitGate::Pending));
            let state = self.0.clone();
            let task_cancel = cancel.clone();
            let task_gate = gate.clone();
            status(&state, "Preparing login.".into(), None);
            login.cancel = Some(cancel);
            login.gate = Some(gate);
            login.task = Some(tokio::spawn(async move {
                let result = authorize(&state, profile, account.as_deref(), device_client_id.as_deref(), &task_cancel, task_gate.clone(), reporter.as_ref()).await;
                let _ = state.refresh_accounts().await;
                let cancelled = {
                    let mut login = state.login.lock().unwrap_or_else(|e| e.into_inner());
                    let cancelled = result.is_err() && matches!(*task_gate.lock().unwrap_or_else(|e| e.into_inner()), CommitGate::Cancelled);
                    let text = if cancelled { "Login cancelled.".to_string() } else { match &result { Ok(message) | Err(message) => message.clone() } };
                    status(&state, text, None);
                    login.cancel = None;
                    login.gate = None;
                    cancelled
                };
                if cancelled { reporter.cancelled(); } else { reporter.finished(result); }
            }));
            Ok(())
        })
    }

    fn cancel(&self) -> AuthFuture<'_, ()> {
        Box::pin(async move { cancel(&self.0) })
    }

    fn logout(&self, account: String) -> AuthFuture<'_, String> {
        Box::pin(async move {
            self.0.invalidate(&account);
            cancel_pending(&self.0);
            let accounts = self.0.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
            let result = accounts.logout(&account).await;
            let snapshot_result = self.0.refresh_accounts().await;
            if result.is_err() { self.0.activation_wake.notify_one(); }
            let confirmed = result?;
            let reconcile = self.0.reconcile().await;
            snapshot_result.map_err(|_| "Account signed out, but account status could not be refreshed.".to_string())?;
            reconcile.map_err(|error| format!("Account signed out. {error}"))?;
            Ok(if confirmed { "Account signed out; remote revocation confirmed." } else { "Account signed out; remote revocation could not be confirmed." }.into())
        })
    }

    fn can_remove(&self) -> bool { true }

    fn remove(&self, account: String) -> AuthFuture<'_, String> {
        Box::pin(async move {
            self.0.invalidate(&account);
            cancel_pending(&self.0);
            let accounts = self.0.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
            let result = accounts.remove(&account).await;
            let snapshot_result = self.0.refresh_accounts().await;
            if result.is_err() { self.0.activation_wake.notify_one(); }
            let confirmed = result?;
            let reconcile = self.0.reconcile().await;
            snapshot_result.map_err(|_| "Account removed locally, but account status could not be refreshed.".to_string())?;
            reconcile.map_err(|error| format!("Account removed locally. {error}"))?;
            Ok(if confirmed { "Account removed locally; remote revocation confirmed or not needed." } else { "Account removed locally; remote revocation could not be confirmed." }.into())
        })
    }

    fn reconcile(&self) -> AuthFuture<'_, ()> {
        Box::pin(async move { self.0.refresh_accounts().await?; self.0.reconcile().await })
    }
}

fn cancel_pending(state: &State) {
    let login = state.login.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(gate) = &login.gate {
        let mut gate = gate.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*gate, CommitGate::Pending) {
            *gate = CommitGate::Cancelled;
            if let Some(cancel) = &login.cancel { cancel.cancel(); }
        }
    }
}

fn cancel(state: &State) -> Result<()> {
    let login = state.login.lock().unwrap_or_else(|e| e.into_inner());
    let gate = login.gate.as_ref().ok_or_else(|| "No login in progress.".to_string())?;
    let mut gate = gate.lock().unwrap_or_else(|e| e.into_inner());
    match *gate {
        CommitGate::Pending => { *gate = CommitGate::Cancelled; if let Some(cancel) = &login.cancel { cancel.cancel(); } Ok(()) }
        CommitGate::Cancelled => Ok(()),
        CommitGate::Committing => Err("Login persistence has started; cancellation is too late.".into()),
    }
}

pub(crate) fn stop(state: &State) {
    {
        let mut login = state.login.lock().unwrap_or_else(|e| e.into_inner());
        login.stopped = true;
    }
    cancel_pending(state);
}

pub(crate) async fn drain(state: &State) {
    let task = state.login.lock().unwrap_or_else(|e| e.into_inner()).task.take();
    if let Some(task) = task { let _ = task.await; }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_preserve_default_and_targeted_reauthorization() {
        let family = initial_snapshot();
        assert_eq!(family.methods.iter().map(|method| method.id.as_str()).collect::<Vec<_>>(), ["browser", "oauth", "device"]);
        assert!(matches!(select_profile(parse_method(None).unwrap(), None), Ok(Profile::Siwc)));
        for (method, profile) in [("browser", Profile::Siwc), ("oauth", Profile::Oauth), ("device", Profile::Device)] {
            assert!(matches!(parse_method(Some(method)), Ok(Some(selected)) if selected == profile));
            assert!(matches!(select_profile(None, Some(profile)), Ok(selected) if selected == profile));
            assert!(matches!(select_profile(Some(profile), Some(profile)), Ok(selected) if selected == profile));
        }
        assert!(select_profile(Some(Profile::Oauth), Some(Profile::Device)).is_err());
        assert!(select_profile(Some(Profile::Device), Some(Profile::Oauth)).is_err());
        assert!(select_profile(Some(Profile::Siwc), Some(Profile::Oauth)).is_err());
        assert!(parse_method(Some("unknown")).is_err());
    }

    #[test]
    fn account_details_are_only_exposed_for_active_list_entries() {
        let mut registration = Registration {
            profile: Profile::Oauth,
            client_id: "client".into(),
            identity: crate::Identity {
                issuer: "issuer".into(), subject: "subject".into(), workspace: Some("workspace-id".into()),
                email: Some("alice@example.test".into()), plan: Some("plus".into()),
                display_name: Some("Alice Example".into()), workspace_name: Some("Engineering".into()),
            },
        };
        let snapshot = account_view("codex-12345678".into(), &registration, true, false, false);
        assert!(snapshot.details.is_empty());
        assert!(snapshot.description.contains("Alice"));
        assert!(snapshot.description.contains("Engineering"));
        assert!(snapshot.description.contains("OAuth"));
        assert!(!snapshot.description.contains("12345678"));
        assert!(!snapshot.description.contains("alice@example.test"));
        let listed = account_view("codex-12345678".into(), &registration, true, false, true);
        assert!(listed.details.contains(&("Email".into(), "alice@example.test".into())));
        assert!(listed.details.contains(&("Workspace".into(), "Engineering".into())));
        let pending = account_view("codex-12345678".into(), &registration, false, true, true);
        assert!(pending.pending_recovery);
        assert!(pending.details.is_empty());
        registration.identity.display_name = None;
        let retained = account_view("codex-12345678".into(), &registration, false, false, false);
        assert!(retained.description.contains("al…@example.test"));
        assert!(!retained.description.contains("alice@example.test"));
        assert!(retained.details.is_empty());
        registration.identity.display_name = Some("alice@example.test".into());
        let email_name = account_view("codex-12345678".into(), &registration, false, false, false);
        assert!(!email_name.description.contains("alice@example.test"));
    }
}
