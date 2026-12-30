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
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use async_trait::async_trait;
use rcode_core::{ConfigStore, CoreError, CoreResult, Extension, QuiescePhase, Scope};
use rcode_protocol::{DataStore, DynamicProviderOwner, LlmProvider, ProviderRegistry};
use rcode_provider_auth_contract::{Family, ProviderAuthRegistry};
use rcode_vault_contract::{Vault, VaultError, VaultFuture, VaultKey, VaultValue};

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

#[derive(Clone)]
struct Activation {
    registration: Registration,
    provider: Arc<dyn LlmProvider>,
    marker: Arc<()>,
}

struct UnavailableVault;

impl Vault for UnavailableVault {
    fn get<'a>(&'a self, _: &'a VaultKey) -> VaultFuture<'a, Option<VaultValue>> {
        Box::pin(async { Err(VaultError::Unavailable) })
    }

    fn put<'a>(&'a self, _: &'a VaultKey, _: VaultValue) -> VaultFuture<'a, ()> {
        Box::pin(async { Err(VaultError::Unavailable) })
    }

    fn delete<'a>(&'a self, _: &'a VaultKey) -> VaultFuture<'a, bool> {
        Box::pin(async { Err(VaultError::Unavailable) })
    }

    fn get_or_create<'a>(&'a self, _: &'a VaultKey, _: VaultValue) -> VaultFuture<'a, VaultValue> {
        Box::pin(async { Err(VaultError::Unavailable) })
    }
}

pub(crate) struct State {
    pub(crate) client: reqwest::Client,
    inference_client: reqwest::Client,
    pub(crate) accounts: Option<Arc<accounts::Accounts>>,
    unavailable_message: Option<&'static str>,
    owner: DynamicProviderOwner,
    pub(crate) login: Mutex<adapter::LoginState>,
    pub(crate) reconcile_lock: tokio::sync::Mutex<()>,
    pub(crate) snapshot: Mutex<Family>,
    pub(crate) snapshot_refresh: tokio::sync::Mutex<()>,
    registration_error: Mutex<Option<String>>,
    store: ConfigStore,
    registry: Arc<ProviderRegistry>,
    providers: Mutex<HashMap<String, Activation>>,
    invalidation_epoch: AtomicU64,
    activation_wake: Arc<tokio::sync::Notify>,
    activation_stop: tokio_util::sync::CancellationToken,
    activation_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

pub fn create_extension() -> CoreResult<Arc<dyn Extension>> {
    Ok(Arc::new(OpenaiCodexExtension))
}

pub struct OpenaiCodexExtension;

#[async_trait]
impl Extension for OpenaiCodexExtension {
    fn name(&self) -> &str { NAMESPACE }
    fn after(&self) -> &[&str] { &["config_loader", "data_store", "vault"] }

    async fn init(&self, scope: &Scope) -> CoreResult<()> {
        config::register(scope)?;
        let registry = scope.get_or_init_service(|| Arc::new(ProviderRegistry::new(scope)));
        let owner = registry.claim_dynamic_owner(NAMESPACE)?;
        let client = http().map_err(CoreError::Config)?;
        let inference_client = inference_http().map_err(CoreError::Config)?;
        let data_store = scope.service::<dyn DataStore>();
        let vault = scope.service::<dyn Vault>();
        let unavailable_message = if vault.is_none() {
            Some("Codex accounts are unavailable: enable the Vault service.")
        } else if data_store.is_none() {
            Some("Codex accounts are unavailable: enable the data_store service.")
        } else {
            None
        };
        let vault: Arc<dyn Vault> = vault.unwrap_or_else(|| Arc::new(UnavailableVault));
        let accounts = data_store.map(|data_store| Arc::new(accounts::Accounts::new(vault, client.clone(), Some(data_store))));
        let activation_wake = Arc::new(tokio::sync::Notify::new());
        if let Some(accounts) = &accounts {
            let wake = activation_wake.clone();
            accounts.set_mutation_notifier(Arc::new(move || wake.notify_one()));
        }
        let mut snapshot = adapter::initial_snapshot();
        if let Some(message) = unavailable_message {
            snapshot.status = message.into();
        }
        let state = Arc::new(State { client, inference_client, accounts, unavailable_message, owner, login: Mutex::new(adapter::LoginState::default()), reconcile_lock: tokio::sync::Mutex::new(()), snapshot: Mutex::new(snapshot), snapshot_refresh: tokio::sync::Mutex::new(()), registration_error: Mutex::new(None), store: scope.config_store().clone(), registry, providers: Mutex::new(HashMap::new()), invalidation_epoch: AtomicU64::new(0), activation_wake, activation_stop: tokio_util::sync::CancellationToken::new(), activation_task: tokio::sync::Mutex::new(None) });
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
            let _ = state.retire_all().await;
        }
        Ok(())
    }
}

impl State {
    pub(crate) fn registration_error(&self) -> Option<String> { self.registration_error.lock().unwrap_or_else(|e| e.into_inner()).clone() }

    pub(crate) fn unavailable_reason(&self) -> Option<&'static str> { self.unavailable_message }

    pub(crate) async fn reconcile(self: &Arc<Self>) -> Result<()> {
        let recovery = match &self.accounts {
            Some(accounts) => accounts.recover_pending().await,
            None => Ok(()),
        };
        let refresh = self.refresh_accounts().await;
        let publication = self.reconcile_current().await;
        let result = publication.and(refresh).and(recovery);
        *self.registration_error.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().cloned();
        result
    }

    async fn reconcile_current(self: &Arc<Self>) -> Result<()> {
        let _guard = self.reconcile_lock.lock().await;
        self.activate_locked().await
    }

    #[cfg(test)]
    pub(crate) async fn activate(self: &Arc<Self>) -> Result<()> {
        let _guard = self.reconcile_lock.lock().await;
        self.activate_locked().await
    }

    async fn activate_locked(self: &Arc<Self>) -> Result<()> {
        let Some(accounts) = self.accounts.as_ref() else {
            self.publish_locked(HashMap::new()).await?;
            return Ok(());
        };
        let entries = match accounts.list_entries().await {
            Ok(entries) => entries,
            Err(error) => {
                self.publish_locked(HashMap::new()).await?;
                return Err(error);
            }
        };
        let active: HashMap<String, Registration> = entries.into_iter()
            .filter(|entry| entry.status == accounts::AccountStatus::Active && !entry.pending)
            .map(|entry| (entry.id, entry.registration))
            .collect();
        self.publish_locked(active).await
    }

    async fn publish_locked(self: &Arc<Self>, active: HashMap<String, Registration>) -> Result<()> {
        let (previous, providers, start_epoch) = {
            let mut cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
            let previous = cache.clone();
            let mut next = HashMap::with_capacity(active.len());
            for (id, registration) in active {
                let unchanged = previous.get(&id).is_some_and(|activation| {
                    identity::same_account(&activation.registration, &registration)
                        && activation.registration.identity.workspace == registration.identity.workspace
                });
                if unchanged {
                    let activation = previous[&id].clone();
                    next.insert(id, activation);
                    continue;
                }
                let marker = Arc::new(());
                let weak_marker = Arc::downgrade(&marker);
                let weak_state = Arc::downgrade(self);
                let guard_id = id.clone();
                let guard = Arc::new(move || weak_state.upgrade().is_some_and(|state| state.is_active(&guard_id, &weak_marker)));
                let accounts = self.accounts.as_ref().expect("active accounts require the Vault service").clone();
                let provider: Arc<dyn LlmProvider> = Arc::new(provider::CodexProvider::new(id.clone(), accounts, self.inference_client.clone(), registration.clone(), guard));
                next.insert(id, Activation { registration, provider, marker });
            }
            let mut providers: Vec<Arc<dyn LlmProvider>> = next.values().map(|activation| activation.provider.clone()).collect();
            providers.sort_by(|a, b| a.id().cmp(b.id()));
            *cache = next;
            let start_epoch = self.invalidation_epoch.load(Ordering::SeqCst);
            (previous, providers, start_epoch)
        };
        let expected = self.owner.revision();
        if self.owner.replace_all(expected, providers).await.is_err() {
            let mut cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
            if self.invalidation_epoch.load(Ordering::SeqCst) == start_epoch {
                *cache = previous;
            }
            return Err("Codex registration could not be reconciled; check provider ownership.".to_string());
        }
        Ok(())
    }

    async fn retire_all(self: &Arc<Self>) -> Result<()> {
        let _guard = self.reconcile_lock.lock().await;
        self.publish_locked(HashMap::new()).await
    }

    fn is_active(&self, id: &str, marker: &Weak<()>) -> bool {
        if self.activation_stop.is_cancelled() { return false; }
        let provider = {
            let cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = cache.get(id) else { return false };
            if !Weak::ptr_eq(marker, &Arc::downgrade(&entry.marker)) { return false; }
            entry.provider.clone()
        };
        self.registry.with_current_provider(id, &provider, || ()).is_some()
    }

    pub(crate) fn invalidate(&self, id: &str) {
        let mut cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        cache.remove(id);
        self.invalidation_epoch.fetch_add(1, Ordering::SeqCst);
    }

    fn invalidate_all(&self) {
        let mut cache = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        cache.clear();
        self.invalidation_epoch.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use rcode_vault_contract::{VaultError, VaultFuture, VaultKey, VaultValue};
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
    struct MemoryVault {
        entries: Mutex<HashMap<(String, String), Vec<u8>>>,
        unavailable: std::sync::atomic::AtomicBool,
    }

    impl MemoryVault {
        fn set_unavailable(&self, unavailable: bool) {
            self.unavailable.store(unavailable, std::sync::atomic::Ordering::SeqCst);
        }

        fn check(&self) -> std::result::Result<(), VaultError> {
            if self.unavailable.load(std::sync::atomic::Ordering::SeqCst) { Err(VaultError::Unavailable) } else { Ok(()) }
        }
    }

    impl Vault for MemoryVault {
        fn get<'a>(&'a self, key: &'a VaultKey) -> VaultFuture<'a, Option<VaultValue>> {
            Box::pin(async move {
                self.check()?;
                self.entries.lock().unwrap().get(&(key.namespace().to_owned(), key.name().to_owned()))
                    .map(|value| VaultValue::new(value.clone())).transpose()
            })
        }
        fn put<'a>(&'a self, key: &'a VaultKey, value: VaultValue) -> VaultFuture<'a, ()> {
            Box::pin(async move {
                self.check()?;
                self.entries.lock().unwrap().insert((key.namespace().to_owned(), key.name().to_owned()), value.expose().to_vec());
                Ok(())
            })
        }
        fn delete<'a>(&'a self, key: &'a VaultKey) -> VaultFuture<'a, bool> {
            Box::pin(async move {
                self.check()?;
                Ok(self.entries.lock().unwrap().remove(&(key.namespace().to_owned(), key.name().to_owned())).is_some())
            })
        }
        fn get_or_create<'a>(&'a self, key: &'a VaultKey, candidate: VaultValue) -> VaultFuture<'a, VaultValue> {
            Box::pin(async move {
                self.check()?;
                let mut stored = self.entries.lock().unwrap();
                let id = (key.namespace().to_owned(), key.name().to_owned());
                if let Some(bytes) = stored.get(&id) { VaultValue::new(bytes.clone()) }
                else { stored.insert(id, candidate.expose().to_vec()); Ok(candidate) }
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

    fn scope_with_services() -> (Scope, rcode_core::ConfigSourceAuthority, Arc<MemoryVault>) {
        let (scope, authority) = Scope::new_root_with_config_source(Default::default());
        let vault = Arc::new(MemoryVault::default());
        let service: Arc<dyn Vault> = vault.clone();
        scope.register_service::<dyn Vault>(service).unwrap();
        let store: Arc<dyn DataStore> = accounts::test_data_store();
        scope.register_service::<dyn DataStore>(store).unwrap();
        (scope, authority, vault)
    }

    #[tokio::test]
    async fn dynamic_owner_activation_retirement_and_shutdown() {
        let (scope, authority, _) = scope_with_services();
        let extension = OpenaiCodexExtension;
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderRegistry>().unwrap();
        registry.publish_initial().unwrap();
        scope.config_store().freeze_startup().unwrap();
        let state = scope.require_service::<State>().unwrap();
        state.activate().await.unwrap();
        assert!(registry.list().is_empty());
        let initial_revision = state.owner.revision();

        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let accounts = state.accounts.as_ref().unwrap();
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        assert_eq!(accounts.upsert_fenced(credential.clone(), None, generation, gate).await.unwrap(), id);
        state.activate().await.unwrap();
        let current = registry.get(&id).unwrap();
        assert!(state.owner.revision() > initial_revision);
        let marker = Arc::downgrade(&state.providers.lock().unwrap().get(&id).unwrap().marker);
        assert!(state.is_active(&id, &marker));

        let revised = serde_json::json!({ "openai_codex": { "device_client_id": "custom-device-client" } }).as_object().unwrap().clone();
        authority.propose_reload(&scope, revised).await.unwrap();
        assert!(Arc::ptr_eq(&current, &registry.get(&id).unwrap()));
        assert!(state.is_active(&id, &marker));
        let legacy = serde_json::json!({ "openai_codex": { "active_providers": [id.clone()] } }).as_object().unwrap().clone();
        assert!(authority.propose_reload(&scope, legacy).await.is_err());
        assert!(Arc::ptr_eq(&current, &registry.get(&id).unwrap()));
        assert!(state.is_active(&id, &marker));

        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        assert_eq!(accounts.upsert_fenced(credential.clone(), Some(&id), generation, gate).await.unwrap(), id);
        state.reconcile().await.unwrap();
        assert!(Arc::ptr_eq(&current, &registry.get(&id).unwrap()));
        assert!(state.is_active(&id, &marker));

        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        assert_eq!(accounts.upsert_fenced(credential.clone(), Some(&id), generation, gate).await.unwrap(), id);
        adapter::finish_login(&state, &id).await.unwrap();
        let reauthorized = registry.get(&id).unwrap();
        assert!(!Arc::ptr_eq(&current, &reauthorized));
        assert!(!state.is_active(&id, &marker));
        let marker = Arc::downgrade(&state.providers.lock().unwrap().get(&id).unwrap().marker);
        assert!(state.is_active(&id, &marker));

        assert!(accounts.remove(&id).await.unwrap());
        state.reconcile().await.unwrap();
        assert!(registry.get(&id).is_none());
        assert!(!state.is_active(&id, &marker));

        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        let readded = accounts.upsert_fenced(credential, None, generation, gate).await.unwrap();
        state.activate().await.unwrap();
        assert!(registry.get(&readded).is_some());
        extension.shutdown(&scope).await.unwrap();
        assert!(registry.get(&readded).is_none());
        assert!(!state.is_active(&id, &marker));
    }

    #[tokio::test]
    async fn publication_installs_handles_before_watch_and_fences_invalidation() {
        let (scope, _, _) = scope_with_services();
        let extension = OpenaiCodexExtension;
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderRegistry>().unwrap();
        registry.publish_initial().unwrap();
        scope.config_store().freeze_startup().unwrap();
        let state = scope.require_service::<State>().unwrap();
        state.activate().await.unwrap();
        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let accounts = state.accounts.as_ref().unwrap();
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        accounts.upsert_fenced(credential, None, generation, gate).await.unwrap();

        let observed: Arc<Mutex<Option<(bool, Weak<()>)>>> = Arc::new(Mutex::new(None));
        let weak_state = Arc::downgrade(&state);
        let watch_id = id.clone();
        let record = observed.clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let Some(state) = weak_state.upgrade() else { return };
            let marker = {
                let cache = state.providers.lock().unwrap_or_else(|e| e.into_inner());
                cache.get(&watch_id).map(|entry| Arc::downgrade(&entry.marker))
            };
            let ready = marker.as_ref().is_some_and(|marker| state.is_active(&watch_id, marker));
            let mut slot = record.lock().unwrap_or_else(|e| e.into_inner());
            let observe = slot.is_none() && marker.is_some();
            if observe {
                *slot = Some((ready, marker.unwrap()));
            }
            drop(slot);
            if observe {
                state.invalidate(&watch_id);
            }
        });
        registry.watch_model_catalog(&wake);
        state.activate().await.unwrap();

        let (ready, marker) = observed.lock().unwrap_or_else(|e| e.into_inner()).clone()
            .expect("registry watcher must observe the published handle");
        assert!(ready, "fresh handle must be callable before registry watchers run");
        assert!(registry.get(&id).is_some());
        assert!(state.providers.lock().unwrap_or_else(|e| e.into_inner()).get(&id).is_none());
        assert!(!state.is_active(&id, &marker), "publication must not overwrite a concurrent invalidation");
    }

    #[tokio::test]
    async fn missing_vault_preserves_restored_account_metadata() {
        let store: Arc<dyn DataStore> = accounts::test_data_store();
        let (scope, _) = Scope::new_root_with_config_source(Default::default());
        scope.register_service::<dyn DataStore>(store.clone()).unwrap();
        let vault: Arc<dyn Vault> = Arc::new(MemoryVault::default());
        scope.register_service::<dyn Vault>(vault).unwrap();
        let extension = OpenaiCodexExtension;
        extension.init(&scope).await.unwrap();
        let state = scope.require_service::<State>().unwrap();
        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let accounts = state.accounts.as_ref().unwrap();
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        accounts.upsert_fenced(credential, None, generation, gate).await.unwrap();

        let (restored_scope, _) = Scope::new_root_with_config_source(Default::default());
        restored_scope.register_service::<dyn DataStore>(store).unwrap();
        extension.init(&restored_scope).await.unwrap();
        let restored_auth = restored_scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, _) = restored_auth.resolve("codex").unwrap();
        let listed = handler.list().await.unwrap();
        assert_eq!(listed.accounts.len(), 1);
        assert_eq!(listed.accounts[0].id, id);
        assert!(!listed.accounts[0].active);
        assert!(listed.accounts[0].description.contains("SIWC"));
        assert!(handler.snapshot().status.contains("Vault"));
        let restored_state = restored_scope.require_service::<State>().unwrap();
        restored_scope.config_store().freeze_startup().unwrap();
        restored_state.activate().await.unwrap();
        assert!(restored_scope.require_service::<ProviderRegistry>().unwrap().list().is_empty());
        let reporter = Arc::new(Reporter::default());
        handler.login(None, Some("browser".into()), reporter.clone()).await.unwrap();
        adapter::drain(&restored_state).await;
        assert!(reporter.challenges.lock().unwrap().is_empty());
        let results = reporter.results.lock().unwrap();
        assert_eq!(results.len(), 1);
        assert!(results[0].is_err());
        assert!(handler.snapshot().status.contains("Vault"));
    }

    #[tokio::test]
    async fn missing_vault_is_logged_out_with_terminal_login_failure() {
        let scope = Scope::new_root(Default::default());
        let extension = OpenaiCodexExtension;
        extension.init(&scope).await.unwrap();
        let registry = scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, target) = registry.resolve("codex").unwrap();
        assert!(target.is_none());
        assert!(handler.list().await.unwrap().accounts.is_empty());
        assert!(handler.snapshot().status.contains("Vault"));
        let state = scope.require_service::<State>().unwrap();
        scope.config_store().freeze_startup().unwrap();
        state.activate().await.unwrap();
        assert!(scope.require_service::<ProviderRegistry>().unwrap().list().is_empty());
        let reporter = Arc::new(Reporter::default());
        handler.login(None, Some("browser".into()), reporter.clone()).await.unwrap();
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
        let extension = OpenaiCodexExtension;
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
    async fn vault_unavailable_is_logged_out_without_logout_and_recovers() {
        let (scope, _, vault) = scope_with_services();
        let extension = OpenaiCodexExtension;
        extension.init(&scope).await.unwrap();
        let provider_registry = scope.require_service::<ProviderRegistry>().unwrap();
        provider_registry.publish_initial().unwrap();
        scope.config_store().freeze_startup().unwrap();
        let state = scope.require_service::<State>().unwrap();
        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let accounts = state.accounts.as_ref().unwrap();
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        accounts.upsert_fenced(credential, None, generation, gate).await.unwrap();
        state.activate().await.unwrap();
        assert!(provider_registry.get(&id).is_some());
        let marker = Arc::downgrade(&state.providers.lock().unwrap().get(&id).unwrap().marker);

        vault.set_unavailable(true);
        state.reconcile().await.unwrap();
        assert!(provider_registry.get(&id).is_none());
        assert!(!state.is_active(&id, &marker));
        let entries = accounts.list_entries().await.unwrap();
        assert_eq!(entries.len(), 1);
        assert!(matches!(entries[0].status, accounts::AccountStatus::VaultUnavailable));
        let auth = scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, _) = auth.resolve("codex").unwrap();
        let listed = handler.list().await.unwrap();
        assert_eq!(listed.accounts.len(), 1);
        assert!(!listed.accounts[0].active);

        vault.set_unavailable(false);
        state.reconcile().await.unwrap();
        assert!(provider_registry.get(&id).is_some());
        let entries = accounts.list_entries().await.unwrap();
        assert!(matches!(entries[0].status, accounts::AccountStatus::Active));
    }

    #[tokio::test]
    async fn removing_account_forgets_it_even_without_config_loader() {
        let (scope, _, _) = scope_with_services();
        let extension = OpenaiCodexExtension;
        extension.init(&scope).await.unwrap();
        scope.config_store().freeze_startup().unwrap();
        let state = scope.require_service::<State>().unwrap();
        let credential = fixture();
        let id = identity::provider_id(&credential.registration, 0);
        let accounts = state.accounts.as_ref().unwrap();
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(accounts::CommitGate::Pending));
        accounts.upsert_fenced(credential, None, generation, gate).await.unwrap();
        let registry = scope.require_service::<ProviderAuthRegistry>().unwrap();
        let (handler, _) = registry.resolve("codex").unwrap();
        let listed = handler.list().await.unwrap();
        assert_eq!(listed.accounts.len(), 1);
        assert!(listed.accounts[0].active);
        assert!(handler.can_remove());
        let message = handler.remove(id.clone()).await.unwrap();
        assert!(message.contains("Account removed locally"));
        assert!(handler.snapshot().accounts.is_empty());
        assert!(handler.list().await.unwrap().accounts.is_empty());
        assert!(registry.resolve(&id).is_err());
    }
}
