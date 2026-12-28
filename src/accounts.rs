use crate::{auth, identity, Credential, Registration, Result, Tokens};
use rcode_vault_contract::{Vault, VaultError, VaultKey, VaultValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);
const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
const VAULT_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH_MARGIN: i64 = 60;

#[derive(Clone)]
pub(crate) struct Accounts {
    vault: Arc<dyn Vault>,
    client: reqwest::Client,
    lock_dir: Option<PathBuf>,
    workers: Arc<Workers>,
}


#[derive(Default)]
struct Workers {
    state: Mutex<WorkerState>,
    changed: tokio::sync::Notify,
    mutation_notifier: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[derive(Default)]
struct WorkerState {
    sealed: bool,
    active: usize,
    quarantine: BTreeMap<String, (u64, Entry)>,
}

struct WorkerGuard(Arc<Workers>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.active -= 1;
        self.0.changed.notify_waiters();
    }
}

pub(crate) enum CommitGate {
    Pending,
    Cancelled,
    Committing,
}

#[derive(Debug)]
pub(crate) enum AccountFailure {
    Reauthorization(String),
    Transient(String),
    Other(String),
}

impl std::fmt::Display for AccountFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reauthorization(message) | Self::Transient(message) | Self::Other(message) => f.write_str(message),
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Index {
    version: u32,
    host_id: String,
    #[serde(default)]
    generation: u64,
    accounts: BTreeMap<String, Entry>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    registration: Registration,
    credential: Option<Credential>,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    pending: Option<Tokens>,
}

impl Index {
    fn new() -> Self {
        Self {
            version: 1,
            host_id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            generation: 0,
            accounts: BTreeMap::new(),
        }
    }
}

impl Accounts {
    pub(crate) fn new(vault: Arc<dyn Vault>, client: reqwest::Client) -> Self {
        Self { vault, client, lock_dir: None, workers: Arc::new(Workers::default()) }
    }

    pub(crate) fn set_mutation_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        *self.workers.mutation_notifier.lock().unwrap() = Some(notifier);
    }

    pub(crate) fn seal(&self) {
        self.workers.state.lock().unwrap().sealed = true;
    }

    pub(crate) async fn drain(&self) {
        loop {
            let notified = self.workers.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.workers.state.lock().unwrap().active == 0 {
                return;
            }
            notified.await;
        }
    }

    // Operations own their lock and continue through a durable write even if the
    // requesting future is cancelled after a remote token rotation.
    async fn run<T, F, Fut>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        {
            let mut state = self.workers.state.lock().unwrap();
            if state.sealed {
                return Err("Account operations are shutting down".to_string());
            }
            state.active += 1;
        }
        let guard = WorkerGuard(self.workers.clone());
        let accounts = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let _lock = accounts.lock().await?;
            operation(accounts).await
        })
        .await
        .map_err(|_| "Account operation failed".to_string())?
    }

    async fn lock(&self) -> Result<File> {
        let (dir, owner) = match &self.lock_dir {
            Some(dir) => (dir.clone(), None),
            None => tokio::task::spawn_blocking(user_lock_directory).await
                .map_err(|_| "Account lock directory is unavailable".to_string())??,
        };
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).map_err(|_| "Account lock directory is unavailable".to_string())?;
        let metadata = std::fs::symlink_metadata(&dir)
            .map_err(|_| "Account lock directory is unavailable".to_string())?;
        if !metadata.file_type().is_dir() {
            return Err("Account lock directory is unavailable".to_string());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err("Account lock directory is not private".to_string());
            }
            if owner.is_some_and(|uid| metadata.uid() != uid) {
                return Err("Account lock directory has an unexpected owner".to_string());
            }
        }
        let path = dir.join("accounts.lock");
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            if !metadata.file_type().is_file() {
                return Err("Account lock is unavailable".to_string());
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(|_| "Account lock is unavailable".to_string())?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                _ => return Err("Account lock is unavailable or busy".to_string()),
            }
        }
    }

    fn key() -> Result<VaultKey> {
        VaultKey::new("openai_codex", "accounts_v1")
            .map_err(|_| "Account vault key is invalid".to_string())
    }

    async fn load(&self) -> Result<Option<Index>> {
        self.load_classified().await.map_err(|error| error.to_string())
    }

    async fn load_classified(&self) -> std::result::Result<Option<Index>, AccountFailure> {
        let key = Self::key().map_err(AccountFailure::Other)?;
        let value = tokio::time::timeout(VAULT_TIMEOUT, self.vault.get(&key)).await
            .map_err(|_| AccountFailure::Transient("Account vault read timed out".to_string()))?
            .map_err(classify_vault)?;
        let Some(value) = value else { return Ok(None) };
        let index: Index = serde_json::from_slice(value.expose())
            .map_err(|_| AccountFailure::Other("Account vault data is invalid".to_string()))?;
        if index.version != 1 {
            return Err(AccountFailure::Other("Account vault version is unsupported".to_string()));
        }
        Ok(Some(index))
    }

    async fn save(&self, index: &Index) -> Result<()> {
        let bytes = serde_json::to_vec(index).map_err(|_| "Account vault encoding failed".to_string())?;
        let value = VaultValue::new(bytes).map_err(vault_error)?;
        let key = Self::key()?;
        // Retain the intended bytes in a zeroizing VaultValue for outcome comparison.
        let comparison = VaultValue::new(value.expose().to_vec()).map_err(vault_error)?;
        let outcome = self.vault.put(&key, value).await;
        let notifier = self.workers.mutation_notifier.lock().unwrap().clone();
        if let Some(notifier) = notifier {
            notifier();
        }
        match outcome {
            Ok(()) => Ok(()),
            Err(VaultError::OutcomeUnknown) => {
                let observed = tokio::time::timeout(VAULT_TIMEOUT, self.vault.get(&key)).await
                    .map_err(|_| "Account vault write outcome is uncertain".to_string())?.map_err(vault_error)?;
                if observed.as_ref().is_some_and(|value| value.expose() == comparison.expose()) {
                    Ok(())
                } else {
                    Err("Account vault write outcome is uncertain".to_string())
                }
            }
            Err(error) => Err(vault_error(error)),
        }
    }

    async fn retain_until_saved(&self, index: &Index, id: &str) -> Result<()> {
        let entry = index.accounts.get(id).unwrap().clone();
        self.workers.state.lock().unwrap().quarantine.insert(id.to_owned(), (entry.revision, entry));
        self.save(index).await?;
        self.workers.state.lock().unwrap().quarantine.remove(id);
        Ok(())
    }

    async fn recover(&self, index: &mut Index, id: &str) -> Result<()> {
        let pending = self.workers.state.lock().unwrap().quarantine.get(id).cloned();
        let Some((revision, entry)) = pending else { return Ok(()) };
        if index.accounts.get(id).is_none_or(|current| current.revision != revision) {
            self.workers.state.lock().unwrap().quarantine.remove(id);
            return Ok(());
        }
        if index.accounts.get(id).is_some_and(|current| same_entry(current, &entry)) {
            self.workers.state.lock().unwrap().quarantine.remove(id);
            return Ok(());
        }
        index.accounts.insert(id.to_owned(), entry);
        self.retain_until_saved(index, id).await
    }

    pub(crate) async fn host_id(&self) -> Result<String> {
        self.run(|this| async move {
            match this.load().await? {
                Some(index) => Ok(index.host_id),
                None => {
                    let index = Index::new();
                    this.save(&index).await?;
                    Ok(index.host_id)
                }
            }
        }).await
    }

    pub(crate) async fn list(&self) -> Result<Vec<(String, Registration, bool)>> {
        Ok(self.list_with_status().await?.into_iter()
            .map(|(id, registration, active, _)| (id, registration, active))
            .collect())
    }

    pub(crate) async fn list_with_status(&self) -> Result<Vec<(String, Registration, bool, bool)>> {
        self.run(|this| async move {
            let index = this.load().await?;
            let state = this.workers.state.lock().unwrap();
            Ok(index.map(|index| index.accounts.into_iter()
                .map(|(id, entry)| {
                    let pending = entry.pending.is_some()
                        || state.quarantine.get(&id).is_some_and(|(revision, _)| *revision == entry.revision);
                    let active = entry.credential.is_some() && !pending;
                    (id, entry.registration, active, pending)
                }).collect()).unwrap_or_default())
        }).await
    }

    pub(crate) async fn capture_generation(&self) -> Result<u64> {
        self.run(|this| async move {
            match this.load().await? {
                Some(index) => Ok(index.generation),
                None => {
                    let index = Index::new();
                    this.save(&index).await?;
                    Ok(index.generation)
                }
            }
        }).await
    }

    pub(crate) async fn upsert_fenced(&self, credential: Credential, expected: Option<&str>, generation: u64, gate: Arc<Mutex<CommitGate>>) -> Result<String> {
        let expected = expected.map(str::to_owned);
        self.run(move |this| async move {
            let mut index = this.load().await?.unwrap_or_else(Index::new);
            if index.generation != generation {
                return Err("Account changed during authorization".to_string());
            }
            let registration = &credential.registration;
            let id = if let Some(id) = expected {
                let entry = index.accounts.get(&id).ok_or_else(|| "Account does not exist".to_string())?;
                if !same_registration(&entry.registration, registration) {
                    return Err("Authenticated account does not match registration".to_string());
                }
                id
            } else if let Some((id, _)) = index.accounts.iter()
                .find(|(_, entry)| same_registration(&entry.registration, registration)) {
                id.clone()
            } else {
                allocate_id(&index, registration)?
            };
            let revision = next_revision(index.accounts.get(&id).map_or(index.generation, |entry| entry.revision.max(index.generation)))?;
            index.accounts.insert(id.clone(), Entry {
                registration: credential.registration.clone(),
                credential: Some(credential),
                pending: None,
                revision,
            });
            index.generation = revision;
            {
                let mut gate = gate.lock().unwrap();
                if !matches!(*gate, CommitGate::Pending) {
                    return Err("Authorization was cancelled".to_string());
                }
                *gate = CommitGate::Committing;
            }
            this.save(&index).await?;
            this.workers.state.lock().unwrap().quarantine.remove(&id);
            Ok(id)
        }).await
    }

    pub(crate) async fn logout(&self, id: &str) -> Result<bool> {
        self.end_account_with(id, false, |client, credential| async move {
            auth::revoke(&client, &credential).await
        }).await
    }

    pub(crate) async fn remove(&self, id: &str) -> Result<bool> {
        self.end_account_with(id, true, |client, credential| async move {
            auth::revoke(&client, &credential).await
        }).await
    }

    async fn end_account_with<F, Fut>(&self, id: &str, remove: bool, revoke: F) -> Result<bool>
    where
        F: Fn(reqwest::Client, Credential) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let id = id.to_owned();
        self.run(move |this| async move {
            let mut index = this.load().await?.ok_or_else(|| "Account does not exist".to_string())?;
            let retained = this.workers.state.lock().unwrap().quarantine.get(&id).cloned();
            let entry = index.accounts.get_mut(&id).ok_or_else(|| "Account does not exist".to_string())?;
            let newest = retained.filter(|(revision, _)| *revision == entry.revision).map(|(_, entry)| entry);
            let stored = entry.credential.take().or_else(|| entry.pending.take().map(|tokens| Credential {
                registration: entry.registration.clone(),
                tokens,
            }));
            let credential = newest.and_then(|mut entry| entry.credential.take().or_else(|| entry.pending.take().map(|tokens| Credential {
                registration: entry.registration.clone(),
                tokens,
            }))).or(stored);
            let revision = next_revision(entry.revision.max(index.generation))?;
            entry.revision = revision;
            entry.pending = None;
            index.generation = revision;
            if remove {
                index.accounts.remove(&id);
            }
            this.save(&index).await?;
            this.workers.state.lock().unwrap().quarantine.remove(&id);
            let Some(credential) = credential else { return Ok(remove) };
            if remove && credential.tokens.refresh_token.as_deref().is_none_or(str::is_empty) {
                return Ok(true);
            }
            let revoke = async {
                for attempt in 0..3 {
                    if revoke(this.client.clone(), credential.clone()).await.is_ok() {
                        return true;
                    }
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
                false
            };
            Ok(tokio::time::timeout(AUTH_TIMEOUT, revoke).await.unwrap_or(false))
        }).await
    }

    #[cfg(test)]
    pub(crate) async fn credential(&self, id: &str, force_refresh: bool) -> Result<Credential> {
        self.credential_with(id, force_refresh, |client, old| async move {
            auth::refresh(&client, &old).await
        }).await
    }

    pub(crate) async fn credential_snapshot(&self, id: &str) -> std::result::Result<(Credential, u64), AccountFailure> {
        self.snapshot_with_verifier(id, false, None, |client, old| async move {
            auth::refresh(&client, &old).await
        }, |client, registration, tokens| async move {
            auth::verify_pending(&client, &registration, tokens).await
        }).await
    }

    pub(crate) async fn refresh_if_revision(&self, id: &str, revision: u64, previous: &Credential) -> std::result::Result<(Credential, u64), AccountFailure> {
        self.snapshot_with_verifier(id, true, Some((revision, previous.clone())), |client, old| async move {
            auth::refresh(&client, &old).await
        }, |client, registration, tokens| async move {
            auth::verify_pending(&client, &registration, tokens).await
        }).await
    }

    pub(crate) async fn check_revision(&self, id: &str, revision: u64, registration: &Registration) -> std::result::Result<bool, AccountFailure> {
        let id = id.to_owned();
        let registration = registration.clone();
        self.run(move |this| async move {
            let result = async {
                let index = this.load_classified().await?;
                Ok(index.and_then(|index| index.accounts.get(&id).map(|entry| {
                    entry.revision == revision && entry.credential.is_some()
                        && same_registration(&entry.registration, &registration)
                })).unwrap_or(false))
            }.await;
            Ok(result)
        }).await.map_err(AccountFailure::Transient)?
    }

    pub(crate) async fn recover_pending(&self) -> Result<()> {
        self.recover_pending_with(|client, registration, tokens| async move {
            auth::verify_pending(&client, &registration, tokens).await
        }).await
    }

    async fn recover_pending_with<V, Verification>(&self, verify: V) -> Result<()>
    where
        V: Fn(reqwest::Client, Registration, Tokens) -> Verification + Clone + Send + 'static,
        Verification: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        let ids: Vec<String> = self.list().await?.into_iter().map(|(id, _, _)| id).collect();
        let mut failed = false;
        for id in ids {
            let verify = verify.clone();
            let outcome = self.run(move |this| async move {
                let mut index = this.load().await?.ok_or_else(|| "Account does not exist".to_string())?;
                this.recover(&mut index, &id).await?;
                if index.accounts.get(&id).is_some_and(|entry| entry.pending.is_some()) {
                    this.verify_saved(&mut index, &id, verify).await.map_err(|error| error.to_string())?;
                }
                Ok(())
            }).await;
            failed |= outcome.is_err();
        }
        if failed { Err("Some accounts require recovery or reauthorization".to_string()) } else { Ok(()) }
    }

    #[cfg(test)]
    async fn credential_with<F, Fut>(&self, id: &str, force_refresh: bool, refresh: F) -> Result<Credential>
    where
        F: FnOnce(reqwest::Client, Credential) -> Fut + Send + 'static,
        Fut: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        self.credential_with_verifier(id, force_refresh, refresh, |client, registration, tokens| async move {
            auth::verify_pending(&client, &registration, tokens).await
        }).await
    }

    #[cfg(test)]
    async fn credential_with_verifier<F, Fut, V, Verification>(&self, id: &str, force_refresh: bool, refresh: F, verify: V) -> Result<Credential>
    where
        F: FnOnce(reqwest::Client, Credential) -> Fut + Send + 'static,
        Fut: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
        V: FnOnce(reqwest::Client, Registration, Tokens) -> Verification + Send + 'static,
        Verification: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        self.snapshot_with_verifier(id, force_refresh, None, refresh, verify).await
            .map(|(credential, _)| credential).map_err(|error| error.to_string())
    }

    async fn snapshot_with_verifier<F, Fut, V, Verification>(&self, id: &str, force_refresh: bool, expected: Option<(u64, Credential)>, refresh: F, verify: V) -> std::result::Result<(Credential, u64), AccountFailure>
    where
        F: FnOnce(reqwest::Client, Credential) -> Fut + Send + 'static,
        Fut: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
        V: FnOnce(reqwest::Client, Registration, Tokens) -> Verification + Send + 'static,
        Verification: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        let id = id.to_owned();
        self.run(move |this| async move {
            let result = async {
                let mut index = this.load_classified().await?.ok_or_else(|| AccountFailure::Reauthorization("Account does not exist".to_string()))?;
                this.recover(&mut index, &id).await.map_err(AccountFailure::Transient)?;
                let entry = index.accounts.get_mut(&id).ok_or_else(|| AccountFailure::Reauthorization("Account does not exist".to_string()))?;
                if entry.pending.is_some() {
                    let credential = this.verify_saved(&mut index, &id, verify).await?;
                    return Ok((credential, index.accounts[&id].revision));
                }
                let old = entry.credential.as_ref().ok_or_else(|| AccountFailure::Reauthorization("Account requires authorization".to_string()))?;
                if expected.as_ref().is_some_and(|(revision, prior)| *revision != entry.revision && !same_tokens(&old.tokens, &prior.tokens))
                    || (!force_refresh && old.tokens.expires_at > crate::now().saturating_add(REFRESH_MARGIN)) {
                    return Ok((old.clone(), entry.revision));
                }
                if old.tokens.refresh_token.as_deref().is_none_or(str::is_empty) {
                    return Err(AccountFailure::Reauthorization("Account requires authorization".to_string()));
                }
                let old = old.clone();
                entry.credential = None;
                entry.revision = next_revision(entry.revision).map_err(AccountFailure::Other)?;
                let revision = entry.revision;
                this.save(&index).await.map_err(AccountFailure::Transient)?;
                let result = tokio::time::timeout(AUTH_TIMEOUT, refresh(this.client.clone(), old.clone())).await;
                match result {
                    Ok(Ok(replacement)) if same_registration(&old.registration, &replacement.registration) => {
                        let entry = index.accounts.get_mut(&id).unwrap();
                        entry.registration = replacement.registration.clone();
                        entry.credential = Some(replacement.clone());
                        this.retain_until_saved(&index, &id).await.map_err(AccountFailure::Transient)?;
                        Ok((replacement, revision))
                    }
                    Ok(Err(auth::RefreshError::Unchanged(message))) => {
                        index.accounts.get_mut(&id).unwrap().credential = Some(old);
                        this.retain_until_saved(&index, &id).await.map_err(AccountFailure::Transient)?;
                        Err(AccountFailure::Transient(message))
                    }
                    Ok(Err(auth::RefreshError::Pending(tokens, _))) => {
                        index.accounts.get_mut(&id).unwrap().pending = Some(tokens);
                        this.retain_until_saved(&index, &id).await.map_err(AccountFailure::Transient)?;
                        let replacement = this.verify_saved(&mut index, &id, verify).await?;
                        Ok((replacement, revision))
                    }
                    Ok(Err(auth::RefreshError::Rejected(message) | auth::RefreshError::Uncertain(message))) => Err(AccountFailure::Reauthorization(message)),
                    Ok(Ok(replacement)) => {
                        index.accounts.get_mut(&id).unwrap().pending = Some(replacement.tokens.clone());
                        this.retain_until_saved(&index, &id).await.map_err(AccountFailure::Transient)?;
                        Err(AccountFailure::Reauthorization("Refreshed account does not match registration".to_string()))
                    }
                    Err(_) => Err(AccountFailure::Reauthorization("Account refresh outcome is uncertain; reauthorization is required".to_string())),
                }
            }.await;
            Ok(result)
        }).await.map_err(AccountFailure::Transient)?
    }

    async fn verify_saved<V, Verification>(&self, index: &mut Index, id: &str, verify: V) -> std::result::Result<Credential, AccountFailure>
    where
        V: FnOnce(reqwest::Client, Registration, Tokens) -> Verification,
        Verification: Future<Output = std::result::Result<Credential, auth::RefreshError>>,
    {
        let entry = index.accounts.get(id).unwrap();
        let registration = entry.registration.clone();
        let tokens = entry.pending.as_ref().unwrap().clone();
        if tokens.expires_at == i64::MIN {
            return Err(AccountFailure::Reauthorization("Account requires authorization".to_string()));
        }
        let result = tokio::time::timeout(AUTH_TIMEOUT, verify(self.client.clone(), registration.clone(), tokens)).await;
        match result {
            Ok(Ok(replacement)) if same_registration(&registration, &replacement.registration) => {
                let entry = index.accounts.get_mut(id).unwrap();
                entry.pending = None;
                entry.registration = replacement.registration.clone();
                entry.credential = Some(replacement.clone());
                self.retain_until_saved(index, id).await.map_err(AccountFailure::Transient)?;
                Ok(replacement)
            }
            Ok(Err(auth::RefreshError::Pending(tokens, message))) => {
                let permanent = tokens.expires_at == i64::MIN;
                let changed = !same_tokens(index.accounts[id].pending.as_ref().unwrap(), &tokens);
                if changed {
                    index.accounts.get_mut(id).unwrap().pending = Some(tokens);
                    self.retain_until_saved(index, id).await.map_err(AccountFailure::Transient)?;
                }
                if permanent { Err(AccountFailure::Reauthorization(message)) } else { Err(AccountFailure::Transient(message)) }
            }
            Ok(Err(auth::RefreshError::Rejected(message) | auth::RefreshError::Uncertain(message))) => Err(AccountFailure::Reauthorization(message)),
            Ok(Err(auth::RefreshError::Unchanged(message))) => Err(AccountFailure::Transient(message)),
            Ok(Ok(_)) => Err(AccountFailure::Reauthorization("Refreshed account does not match registration".to_string())),
            Err(_) => Err(AccountFailure::Transient("Pending account verification is unavailable".to_string())),
        }
    }
}

fn same_registration(a: &Registration, b: &Registration) -> bool {
    identity::same_account(a, b) && a.client_id == b.client_id
}


fn next_revision(revision: u64) -> Result<u64> {
    revision.checked_add(1).ok_or_else(|| "Account revision is exhausted".to_string())
}

#[cfg(unix)]
fn user_lock_directory() -> Result<(PathBuf, Option<u32>)> {
    let output = std::process::Command::new("/usr/bin/id").arg("-u").output()
        .map_err(|_| "Account lock user is unavailable".to_string())?;
    if !output.status.success() {
        return Err("Account lock user is unavailable".to_string());
    }
    let uid: u32 = std::str::from_utf8(&output.stdout).ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| "Account lock user is unavailable".to_string())?;
    Ok((PathBuf::from(format!("/tmp/rcode-openai-codex-{uid}")), Some(uid)))
}

#[cfg(windows)]
fn user_lock_directory() -> Result<(PathBuf, Option<u32>)> {
    let output = std::process::Command::new(r"C:\Windows\System32\whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"]).output()
        .map_err(|_| "Account lock user is unavailable".to_string())?;
    let sid = output.stdout.split(|byte| *byte == b',').nth(1)
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(|value| value.trim().trim_matches('"'))
        .filter(|value| value.starts_with("S-1-") && value.bytes().all(|byte| byte.is_ascii_digit() || byte == b'S' || byte == b'-'))
        .filter(|_| output.status.success())
        .ok_or_else(|| "Account lock user is unavailable".to_string())?;
    Ok((PathBuf::from(format!(r"C:\Users\Public\rcode-openai-codex-{sid}")), None))
}

#[cfg(not(any(unix, windows)))]
fn user_lock_directory() -> Result<(PathBuf, Option<u32>)> {
    Err("Account lock user is unavailable".to_string())
}
fn allocate_id(index: &Index, registration: &Registration) -> Result<String> {
    for counter in 0..=u32::MAX {
        let id = identity::provider_id(registration, counter);
        if !index.accounts.contains_key(&id) {
            return Ok(id);
        }
    }
    Err("Account identifier space is exhausted".to_string())
}

fn vault_error(error: VaultError) -> String {
    format!("Account vault error: {error}")
}

fn classify_vault(error: VaultError) -> AccountFailure {
    let message = vault_error(error);
    match error {
        VaultError::Unavailable | VaultError::Locked | VaultError::Busy | VaultError::Io | VaultError::OutcomeUnknown => AccountFailure::Transient(message),
        _ => AccountFailure::Other(message),
    }
}

fn same_tokens(a: &Tokens, b: &Tokens) -> bool {
    a.access_token == b.access_token && a.refresh_token == b.refresh_token
        && a.id_token == b.id_token && a.expires_at == b.expires_at
}

fn same_entry(a: &Entry, b: &Entry) -> bool {
    same_registration(&a.registration, &b.registration)
        && a.registration.identity.email == b.registration.identity.email
        && a.registration.identity.plan == b.registration.identity.plan
        && a.registration.identity.display_name == b.registration.identity.display_name
        && a.registration.identity.workspace_name == b.registration.identity.workspace_name
        && a.revision == b.revision
        && (match (&a.credential, &b.credential) {
            (Some(a), Some(b)) => same_tokens(&a.tokens, &b.tokens) && same_registration(&a.registration, &b.registration),
            (None, None) => true,
            _ => false,
        })
        && (match (&a.pending, &b.pending) {
            (Some(a), Some(b)) => same_tokens(a, b),
            (None, None) => true,
            _ => false,
        })
}

#[cfg(test)]
#[path = "accounts/tests.rs"]
mod tests;
