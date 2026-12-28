use std::sync::{Arc, Mutex};
use std::time::Duration;
use rcode_provider_auth_contract::{Account, AuthFuture, AuthReporter, Family, Method, ProviderAuth};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use crate::{accounts::CommitGate, auth, config, Profile, Result, State};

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
            Method { id: "browser".into(), description: "Sign in with ChatGPT in a browser".into() },
            Method { id: "device".into(), description: "Sign in using an authorized device client".into() },
        ],
        accounts: Vec::new(),
        status: "No login in progress.".into(),
        challenge: None,
        can_reconcile: true,
    }
}

pub(crate) struct CodexAuth(pub(crate) Arc<State>);

impl State {
    pub(crate) async fn refresh_accounts(&self) -> Result<()> {
        let _guard = self.snapshot_refresh.lock().await;
        let accounts = self.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
        let entries = accounts.list().await?;
        self.snapshot.lock().unwrap_or_else(|e| e.into_inner()).accounts = entries.into_iter().map(|(id, registration, active)| Account {
            id,
            description: match registration.profile { Profile::Siwc => "Browser account", Profile::Device => "Device account" }.into(),
            active,
        }).collect();
        Ok(())
    }
}

fn status(state: &State, text: String, challenge: Option<String>) {
    let mut snapshot = state.snapshot.lock().unwrap_or_else(|e| e.into_inner());
    snapshot.status = text;
    snapshot.challenge = challenge;
}

async fn authorize(state: &Arc<State>, selected_profile: Option<Profile>, provider: Option<&str>, device_client_id: Option<&str>, cancel: &CancellationToken, gate: Arc<Mutex<CommitGate>>, reporter: &dyn AuthReporter) -> Result<String> {
    let accounts = state.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
    let generation = accounts.capture_generation().await?;
    let prior = if let Some(id) = provider {
        match accounts.list().await?.into_iter().find(|(candidate, _, _)| candidate == id) {
            Some((_, registration, _)) if selected_profile.is_none_or(|profile| registration.profile == profile) => Some(registration),
            Some(_) => return Err("The selected account uses a different login profile.".into()),
            None => return Err("Unknown provider ID.".into()),
        }
    } else { None };
    let profile = selected_profile.or_else(|| prior.as_ref().map(|registration| registration.profile)).unwrap_or(Profile::Siwc);
    if profile == Profile::Device && device_client_id.is_none() {
        return Err("Set openai_codex.device_client_id to an authorized public client ID before device login.".into());
    }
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
    state.invalidate(&id);
    state.refresh_accounts().await.map_err(|_| "Account saved, but account status could not be refreshed.".to_string())?;
    state.reconcile().await.map_err(|error| format!("Account saved. {error}"))?;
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
            self.0.refresh_accounts().await?;
            Ok(self.snapshot())
        })
    }

    fn login(&self, account: Option<String>, method: Option<String>, reporter: Arc<dyn AuthReporter>) -> AuthFuture<'_, ()> {
        Box::pin(async move {
            let profile = match method.as_deref() {
                None => None,
                Some("browser") => Some(Profile::Siwc),
                Some("device") => Some(Profile::Device),
                _ => return Err("Unknown Codex login method.".into()),
            };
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
            snapshot_result?;
            self.0.reconcile().await.map_err(|error| format!("Account signed out. {error}"))?;
            Ok(if confirmed { "Account signed out; remote revocation confirmed." } else { "Account signed out; remote revocation could not be confirmed." }.into())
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
