#![forbid(unsafe_code)]

mod accounts;
mod auth;
mod adapter;
mod config;
mod events;
mod provider;
mod request;
mod identity;
mod types;

pub(crate) use types::*;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use async_trait::async_trait;
use rcode_core::{CheckpointParticipation, ConfigPath, ConfigStore, CoreError, CoreResult, Extension, QuiescePhase, Scope, SourceContext};
use rcode_protocol::{LlmProvider, ProviderDeclaration, ProviderOwner, ProviderRegistry};
use rcode_config_contract::ConfigOverrides;
use rcode_provider_auth_contract::{Family, ProviderAuthRegistry};
use rcode_vault_contract::Vault;

pub const NAMESPACE: &str = "openai_codex";

pub(crate) fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

pub(crate) fn http() -> Result<reqwest::Client> {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30))
        .build().map_err(|_| "Unable to initialize the HTTP client.".to_string())
}

fn inference_http() -> Result<reqwest::Client> {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build().map_err(|_| "Unable to initialize the inference HTTP client.".to_string())
}

struct Activation {
    registration: Registration,
    provider: Arc<dyn LlmProvider>,
    marker: Arc<()>,
    generation: u64,
}

pub(crate) struct State {
    pub(crate) client: reqwest::Client,
    inference_client: reqwest::Client,
    pub(crate) accounts: Option<Arc<accounts::Accounts>>,
    pub(crate) owner: ProviderOwner,
    pub(crate) login: Mutex<adapter::LoginState>,
    pub(crate) overrides: Option<ConfigOverrides>,
    pub(crate) reconcile_lock: tokio::sync::Mutex<()>,
    pub(crate) snapshot: Mutex<Family>,
    pub(crate) snapshot_refresh: tokio::sync::Mutex<()>,
    registration_error: Mutex<Option<String>>,
    store: ConfigStore,
    registry: Arc<ProviderRegistry>,
    providers: Mutex<std::collections::HashMap<String, Activation>>,
    activation_wake: Arc<tokio::sync::Notify>,
    activation_stop: tokio_util::sync::CancellationToken,
    activation_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

pub fn create_extension() -> CoreResult<Arc<dyn Extension>> {
    Ok(Arc::new(OpenaiCodexExtension { overrides: Mutex::new(None) }))
}

pub struct OpenaiCodexExtension { overrides: Mutex<Option<ConfigOverrides>> }

#[async_trait]
impl Extension for OpenaiCodexExtension {
    fn name(&self) -> &str { NAMESPACE }
    fn after(&self) -> &[&str] { &["config_loader", "vault"] }
    fn checkpoint_participation(&self) -> CheckpointParticipation { CheckpointParticipation::Stateless }

    async fn prepare_sources(&self, ctx: &mut SourceContext<'_>) -> CoreResult<()> {
        *self.overrides.lock().unwrap_or_else(|e| e.into_inner()) = Some(ConfigOverrides::for_source(ctx)?);
        Ok(())
    }

    async fn init(&self, scope: &Scope) -> CoreResult<()> {
        config::register(scope)?;
        let registry = scope.get_or_init_service(|| Arc::new(ProviderRegistry::new(scope)));
        let owner = registry.claim_owner(NAMESPACE, ProviderDeclaration::physical(|snapshot| {
            Ok(config::parse(snapshot)?.active_providers.into_iter().map(|id| (id.clone(), id)).collect())
        }))?;
        let client = http().map_err(CoreError::Config)?;
        let inference_client = inference_http().map_err(CoreError::Config)?;
        let accounts = scope.service::<dyn Vault>().map(|vault| Arc::new(accounts::Accounts::new(vault, client.clone())));
        let overrides = self.overrides.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let activation_wake = Arc::new(tokio::sync::Notify::new());
        let wake = activation_wake.clone();
        scope.config_store().register_observer("openai_codex.activation", move |_, _| wake.notify_one())?;
        if let Some(accounts) = &accounts {
            let wake = activation_wake.clone();
            accounts.set_mutation_notifier(Arc::new(move || wake.notify_one()));
        }
        let mut snapshot = adapter::initial_snapshot();
        if accounts.is_none() { snapshot.status = "Codex accounts are unavailable: enable the Vault service.".into(); }
        let state = Arc::new(State { client, inference_client, accounts, owner, login: Mutex::new(adapter::LoginState::default()), overrides, reconcile_lock: tokio::sync::Mutex::new(()), snapshot: Mutex::new(snapshot), snapshot_refresh: tokio::sync::Mutex::new(()), registration_error: Mutex::new(None), store: scope.config_store().clone(), registry, providers: Mutex::new(std::collections::HashMap::new()), activation_wake, activation_stop: tokio_util::sync::CancellationToken::new(), activation_task: tokio::sync::Mutex::new(None) });
        let auth_registry = scope.get_or_init_service(|| Arc::new(ProviderAuthRegistry::default()));
        auth_registry.register(Arc::new(adapter::CodexAuth(state.clone()))).map_err(CoreError::Config)?;
        scope.register_service(state)?;
        Ok(())
    }

    async fn post_init(&self, scope: &Scope) -> CoreResult<()> {
        if let Some(registry) = scope.service::<ProviderRegistry>() { registry.publish_initial()?; }
        if let Some(state) = scope.service::<State>() {
            let weak = Arc::downgrade(&state);
            let wake = state.activation_wake.clone();
            let stop = state.activation_stop.clone();
            *state.activation_task.lock().await = Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = wake.notified() => {
                            let Some(state) = weak.upgrade() else { break };
                            if let Err(error) = state.refresh_accounts().await {
                                *state.registration_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error);
                            }
                            if let Err(error) = state.reconcile_current().await {
                                *state.registration_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error);
                            }
                        }
                    }
                }
            }));
            if let Err(error) = state.refresh_accounts().await {
                *state.registration_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error.clone());
                state.snapshot.lock().unwrap_or_else(|e| e.into_inner()).status = error;
            }
            if let Err(error) = state.reconcile().await {
                *state.registration_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(error);
            }
        }
        Ok(())
    }

    async fn quiesce(&self, scope: &Scope, phase: QuiescePhase) -> CoreResult<()> {
        if let Some(state) = scope.service::<State>() {
            match phase {
                QuiescePhase::StopIngress => {
                    adapter::stop(&state);
                    state.activation_stop.cancel();
                    state.invalidate_all();
                    if let Some(accounts) = &state.accounts { accounts.seal(); }
                }
                QuiescePhase::DrainProducers => {
                    adapter::drain(&state).await;
                    if let Some(task) = state.activation_task.lock().await.take() { let _ = task.await; }
                    if let Some(accounts) = &state.accounts { accounts.drain().await; }
                }
                QuiescePhase::DrainObservers => (),
            }
        }
        Ok(())
    }

    async fn shutdown(&self, scope: &Scope) -> CoreResult<()> {
        if let Some(state) = scope.service::<State>() {
            adapter::stop(&state);
            state.activation_stop.cancel();
            state.invalidate_all();
            if let Some(accounts) = &state.accounts { accounts.seal(); }
            adapter::drain(&state).await;
            if let Some(task) = state.activation_task.lock().await.take() { let _ = task.await; }
            if let Some(accounts) = &state.accounts { accounts.drain().await; }
        }
        Ok(())
    }
}

impl State {
    pub(crate) fn registration_error(&self) -> Option<String> { self.registration_error.lock().unwrap_or_else(|e| e.into_inner()).clone() }

    pub(crate) async fn reconcile(self: &Arc<Self>) -> Result<()> {
        let recovery = match &self.accounts {
            Some(accounts) => accounts.recover_pending().await,
            None => Err("Codex accounts are unavailable: enable the Vault service.".into()),
        };
        let refresh = self.refresh_accounts().await;
        let publication = self.reconcile_current().await;
        let result = publication.and(refresh).and(recovery);
        *self.registration_error.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().cloned();
        result
    }

    async fn reconcile_current(self: &Arc<Self>) -> Result<()> {
        let result = async {
            let _guard = self.reconcile_lock.lock().await;
            let accounts = self.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
            let overrides = self.overrides.as_ref().ok_or_else(|| "Codex registration is unavailable: enable the config_loader service.".to_string())?;
            let ids: Vec<String> = accounts.list().await?.into_iter().filter_map(|(id, _, active)| active.then_some(id)).collect();
            let path = ConfigPath::new([NAMESPACE, "active_providers"]).map_err(|_| "Codex configuration is unavailable.".to_string())?;
            overrides.set(path, serde_json::json!(ids)).await.map_err(|_| "Codex registration could not be reconciled; check config_loader and provider ownership.".to_string())?;
            self.activate().await
        }.await;
        result
    }

    async fn activate(self: &Arc<Self>) -> Result<()> {
        let accounts = self.accounts.as_ref().ok_or_else(|| "Codex accounts are unavailable: enable the Vault service.".to_string())?;
        let snapshot = self.store.current();
        let generation = snapshot.version();
        let declared = config::parse(&snapshot).map_err(|_| "Codex configuration is invalid.".to_string())?.active_providers;
        let active: std::collections::HashMap<_, _> = accounts.list().await?.into_iter().filter_map(|(id, registration, active)| active.then_some((id, registration))).collect();
        let providers: Vec<Arc<dyn LlmProvider>> = {
            let mut cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|id, activation| activation.generation == generation && declared.contains(id) && active.get(id).is_some_and(|registration| identity::same_account(&activation.registration, registration)));
            declared.into_iter().filter_map(|id| {
                let registration = active.get(&id)?.clone();
                let activation = cache.entry(id.clone()).or_insert_with(|| {
                    let marker = Arc::new(());
                    let weak_marker = Arc::downgrade(&marker);
                    let weak_state = Arc::downgrade(self);
                    let guard_id = id.clone();
                    let guard = Arc::new(move || weak_state.upgrade().is_some_and(|state| state.is_active(&guard_id, &weak_marker)));
                    let provider: Arc<dyn LlmProvider> = Arc::new(provider::CodexProvider::new(id, accounts.clone(), self.inference_client.clone(), registration.clone(), guard));
                    Activation { registration, provider, marker, generation }
                });
                Some(activation.provider.clone())
            }).collect()
        };
        if self.registry.generation() != generation {
            return Err("Codex registration changed during activation; reconcile again.".into());
        }
        self.owner.replace_all(generation, providers).map_err(|_| "Codex registration changed during activation; reconcile again.".to_string())
    }

    fn is_active(&self, id: &str, marker: &std::sync::Weak<()>) -> bool {
        if self.activation_stop.is_cancelled() { return false; }
        let cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = cache.get(id) else { return false };
        if !std::sync::Weak::ptr_eq(marker, &Arc::downgrade(&entry.marker)) { return false; }
        self.registry.with_generation_provider(entry.generation, id, &entry.provider, || ()).is_some()
    }

    pub(crate) fn invalidate(&self, id: &str) {
        self.providers.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }

    fn invalidate_all(&self) {
        self.providers.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use rcode_vault_contract::{VaultFuture, VaultKey, VaultValue};
    use rcode_provider_auth_contract::AuthReporter;

    #[derive(Default)]
    struct Reporter {
        challenges: Mutex<Vec<String>>,
        results: Mutex<Vec<Result<String>>>,
        cancellations: std::sync::atomic::AtomicUsize,
    }
    impl AuthReporter for Reporter {
        fn challenge(&self, instructions: String) { self.challenges.lock().unwrap().push(instructions); }
        fn finished(&self, result: Result<String>) { self.results.lock().unwrap().push(result); }
        fn cancelled(&self) { self.cancellations.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
    }

    #[derive(Default)]
    struct MemoryVault(Mutex<Option<Vec<u8>>>);

    impl Vault for MemoryVault {
        fn get<'a>(&'a self, _: &'a VaultKey) -> VaultFuture<'a, Option<VaultValue>> {
            Box::pin(async move {
                self.0.lock().unwrap().as_ref().map(|value| VaultValue::new(value.clone())).transpose()
            })
        }
        fn put<'a>(&'a self, _: &'a VaultKey, value: VaultValue) -> VaultFuture<'a, ()> {
            Box::pin(async move { *self.0.lock().unwrap() = Some(value.expose().to_vec()); Ok(()) })
        }
        fn delete<'a>(&'a self, _: &'a VaultKey) -> VaultFuture<'a, bool> {
            Box::pin(async move { Ok(self.0.lock().unwrap().take().is_some()) })
        }
        fn get_or_create<'a>(&'a self, _: &'a VaultKey, value: VaultValue) -> VaultFuture<'a, VaultValue> {
            Box::pin(async move {
                let mut stored = self.0.lock().unwrap();
                if let Some(bytes) = stored.as_ref() { VaultValue::new(bytes.clone()) }
                else { *stored = Some(value.expose().to_vec()); Ok(value) }
            })
        }
    }

    fn fixture() -> Credential {
        Credential {
            registration: Registration {
                profile: Profile::Siwc,
                client_id: "fixture-client".into(),
                identity: Identity { issuer: "fixture-issuer".into(), subject: "fixture-subject".into(), workspace: None, email: None, plan: None, display_name: None, workspace_name: None },
            },
            tokens: Tokens { access_token: "fixture-token".into(), refresh_token: None, id_token: None, expires_at: i64::MAX },
        }
    }

    #[tokio::test]
    async fn activation_requires_both_declaration_and_vault_account() {
        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let document = serde_json::json!({"openai_codex": {"active_providers": [id.clone()]}}).as_object().unwrap().clone();
        let (scope, authority) = Scope::new_root_with_config_source(document);
        let vault: Arc<dyn Vault> = Arc::new(MemoryVault::default());
        scope.register_service::<dyn Vault>(vault).unwrap();
        let extension = OpenaiCodexExtension { overrides: Mutex::new(None) };
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderRegistry>().unwrap();
        registry.publish_initial().unwrap();
        let state = scope.require_service::<State>().unwrap();
        state.activate().await.unwrap();
        assert!(registry.get(&id).is_none());
        let accounts = state.accounts.as_ref().unwrap();
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        assert_eq!(accounts.upsert_fenced(credential, None, generation, gate).await.unwrap(), id);
        state.activate().await.unwrap();
        assert!(registry.get(&id).is_some());
        let marker = Arc::downgrade(&state.providers.lock().unwrap().get(&id).unwrap().marker);
        assert!(state.is_active(&id, &marker));
        let old_generation = registry.generation();
        scope.config_store().freeze_startup().unwrap();
        let changed = serde_json::json!({"openai_codex": {"active_providers": []}}).as_object().unwrap().clone();
        authority.propose_reload(&scope, changed).await.unwrap();
        assert!(registry.get(&id).is_none());
        assert!(!state.is_active(&id, &marker));
        assert!(state.owner.replace_all(old_generation, Vec::new()).is_err());
        let restored = serde_json::json!({"openai_codex": {"active_providers": [id.clone()]}}).as_object().unwrap().clone();
        authority.propose_reload(&scope, restored).await.unwrap();
        state.activate().await.unwrap();
        assert!(!state.is_active(&id, &marker));
        let current = Arc::downgrade(&state.providers.lock().unwrap().get(&id).unwrap().marker);
        assert!(state.is_active(&id, &current));
        extension.shutdown(&scope).await.unwrap();
        assert!(!state.is_active(&id, &current));
        assert!(accounts.capture_generation().await.is_err());
    }

    #[tokio::test]
    async fn missing_vault_reports_one_terminal_failure_without_challenge() {
        let scope = Scope::new_root(Default::default());
        let extension = OpenaiCodexExtension { overrides: Mutex::new(None) };
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, target) = registry.resolve("codex").unwrap();
        assert!(target.is_none());
        let reporter = Arc::new(Reporter::default());
        handler.login(None, Some("browser".into()), reporter.clone()).await.unwrap();
        let state = scope.require_service::<State>().unwrap();
        adapter::drain(&state).await;
        assert!(reporter.challenges.lock().unwrap().is_empty());
        let results = reporter.results.lock().unwrap();
        assert_eq!(results.len(), 1);
        assert!(results[0].is_err());
        assert_eq!(reporter.cancellations.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(handler.snapshot().challenge.is_none());
        assert!(handler.snapshot().status.contains("Vault"));
    }

    #[tokio::test]
    async fn accepted_cancellation_reports_cancelled_once() {
        let scope = Scope::new_root(Default::default());
        let extension = OpenaiCodexExtension { overrides: Mutex::new(None) };
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, _) = registry.resolve("codex").unwrap();
        let reporter = Arc::new(Reporter::default());
        handler.login(None, Some("browser".into()), reporter.clone()).await.unwrap();
        handler.cancel().await.unwrap();
        let state = scope.require_service::<State>().unwrap();
        adapter::drain(&state).await;
        assert!(reporter.challenges.lock().unwrap().is_empty());
        assert!(reporter.results.lock().unwrap().is_empty());
        assert_eq!(reporter.cancellations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(handler.snapshot().status, "Login cancelled.");
    }

    #[tokio::test]
    async fn removing_signed_out_account_forgets_it_even_without_config_loader() {
        let scope = Scope::new_root(Default::default());
        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let mut entries = serde_json::Map::new();
        entries.insert(id.clone(), serde_json::json!({ "registration": credential.registration, "credential": null }));
        let index = serde_json::json!({ "version": 1, "host_id": "urn:uuid:fixture", "generation": 0, "accounts": entries });
        let vault: Arc<dyn Vault> = Arc::new(MemoryVault(Mutex::new(Some(serde_json::to_vec(&index).unwrap()))));
        scope.register_service::<dyn Vault>(vault).unwrap();
        let extension = OpenaiCodexExtension { overrides: Mutex::new(None) };
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, _) = registry.resolve("codex").unwrap();
        let listed = handler.list().await.unwrap();
        assert_eq!(listed.accounts.len(), 1);
        assert!(!listed.accounts[0].active);
        assert!(handler.can_remove());
        let error = handler.remove(id.clone()).await.unwrap_err();
        assert!(error.contains("Account removed locally"));
        assert!(handler.snapshot().accounts.is_empty());
        assert!(handler.list().await.unwrap().accounts.is_empty());
        assert!(registry.resolve(&id).is_err());
    }
}
