use crate::{auth, identity, Credential, Registration, Result, Tokens};
use rcode_protocol::{
    DataApplied, DataExpectation, DataMutationOutcome, DataNamespace, DataScope, DataStore,
};
use rcode_vault_contract::{Vault, VaultError, VaultKey, VaultValue};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);
const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
const VAULT_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH_MARGIN: i64 = 60;
const INDEX_VERSION: u32 = 2;
const INDEX_NAMESPACE: &str = "openai_codex.accounts";
const INDEX_KEY: &str = "index";
const VAULT_NAMESPACE: &str = "openai_codex";
const BINDING_KEY_NAME: &str = "binding_key_v1";
const SLOT_VERSION: u32 = 1;
const SLOT_PREFIX: &str = "slot-";
const SLOT_BINDING_DOMAIN: &[u8] = b"rcode-openai-codex-slot-binding-v1";
const JOURNAL_BINDING_DOMAIN: &[u8] = b"rcode-openai-codex-journal-slot-v1";

#[derive(Clone)]
pub(crate) struct Accounts {
    vault: Arc<dyn Vault>,
    client: reqwest::Client,
    data_store: Option<Arc<dyn DataStore>>,
    lock_dir: Option<PathBuf>,
    workers: Arc<Workers>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountStatus {
    Active,
    Pending,
    SignedOut,
    MissingSecret,
    VaultUnavailable,
}

#[derive(Clone)]
pub(crate) struct AccountEntry {
    pub(crate) id: String,
    pub(crate) registration: Registration,
    pub(crate) status: AccountStatus,
    pub(crate) pending: bool,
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
            Self::Reauthorization(message) | Self::Transient(message) | Self::Other(message) => {
                f.write_str(message)
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotRef {
    version: u32,
    slot: String,
    binding: String,
    expires_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalSlot {
    slot: String,
    binding: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelayedCleanup {
    account_id: String,
    registration: Registration,
    revision: u64,
    purpose: String,
    slot_ref: SlotRef,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    registration: Registration,
    counter: u32,
    revision: u64,
    #[serde(default)]
    active: Option<SlotRef>,
    #[serde(default)]
    pending: Option<SlotRef>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    #[serde(default)]
    reserved: Option<JournalSlot>,
    #[serde(default)]
    held: Option<JournalSlot>,
    #[serde(default)]
    cleanup: Vec<JournalSlot>,
    #[serde(default)]
    delayed: Vec<DelayedCleanup>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u32,
    host_id: String,
    #[serde(default)]
    generation: u64,
    accounts: BTreeMap<String, Entry>,
    #[serde(default)]
    journal: Journal,
}

impl Index {
    fn new() -> Self {
        Self {
            version: INDEX_VERSION,
            host_id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            generation: 0,
            accounts: BTreeMap::new(),
            journal: Journal::default(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotSecrets {
    access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
}

#[derive(Serialize)]
struct SlotSecretsRef<'a> {
    access_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<&'a str>,
}

struct LoadedSlot {
    tokens: Tokens,
    value: VaultValue,
}

struct BindingKey([u8; 32]);

impl BindingKey {
    fn from_bytes(bytes: &[u8]) -> std::result::Result<Self, AccountFailure> {
        if bytes.len() != 32 {
            return Err(AccountFailure::Other("Account binding key is invalid".to_string()));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        Ok(Self(key))
    }

    fn slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for BindingKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Accounts {
    pub(crate) fn new(
        vault: Arc<dyn Vault>,
        client: reqwest::Client,
        data_store: Option<Arc<dyn DataStore>>,
    ) -> Self {
        Self {
            vault,
            client,
            data_store,
            lock_dir: None,
            workers: Arc::new(Workers::default()),
        }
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

    // Operations own their lock and continue through durable work even if the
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
            None => tokio::task::spawn_blocking(user_lock_directory)
                .await
                .map_err(|_| "Account lock directory is unavailable".to_string())??,
        };
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|_| "Account lock directory is unavailable".to_string())?;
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
        let file = options
            .open(path)
            .map_err(|_| "Account lock is unavailable".to_string())?;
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

    fn notify_mutation(&self) {
        let notifier = self.workers.mutation_notifier.lock().unwrap().clone();
        if let Some(notifier) = notifier {
            notifier();
        }
    }

    fn store(&self) -> std::result::Result<&Arc<dyn DataStore>, AccountFailure> {
        self.data_store.as_ref().ok_or_else(|| {
            AccountFailure::Other(
                "Account index is unavailable: enable the DataStore service.".to_string(),
            )
        })
    }

    fn namespace() -> std::result::Result<DataNamespace, AccountFailure> {
        DataNamespace::parse(INDEX_NAMESPACE)
            .map_err(|_| AccountFailure::Other("Account index namespace is invalid".to_string()))
    }

    async fn load_index_classified(
        &self,
    ) -> std::result::Result<Option<(Index, u64)>, AccountFailure> {
        let store = self.store()?;
        let namespace = Self::namespace()?;
        let entry = store
            .get(DataScope::Local, &namespace, INDEX_KEY)
            .await
            .map_err(|_| AccountFailure::Transient("Account index is unavailable".to_string()))?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        if entry.revision == 0 {
            return Err(AccountFailure::Other("Account index is invalid".to_string()));
        }
        if entry.value.get("version").and_then(Value::as_u64) != Some(INDEX_VERSION as u64) {
            return Err(AccountFailure::Other(
                "Account index version is unsupported".to_string(),
            ));
        }
        let index: Index = serde_json::from_value(entry.value)
            .map_err(|_| AccountFailure::Other("Account index is invalid".to_string()))?;
        validate_index(&index)?;
        Ok(Some((index, entry.revision)))
    }

    async fn load_index(&self) -> Result<Option<(Index, u64)>> {
        self.load_index_classified()
            .await
            .map_err(|error| error.to_string())
    }

    async fn read_back_revision(
        &self,
        expected: &Value,
    ) -> std::result::Result<Option<u64>, AccountFailure> {
        let store = self.store()?;
        let namespace = Self::namespace()?;
        let current = store
            .get(DataScope::Local, &namespace, INDEX_KEY)
            .await
            .map_err(|_| AccountFailure::Transient("Account index is unavailable".to_string()))?;
        Ok(current
            .filter(|entry| entry.value == *expected)
            .map(|entry| entry.revision))
    }

    async fn save_index(
        &self,
        index: &Index,
        expected: Option<u64>,
    ) -> std::result::Result<u64, AccountFailure> {
        validate_index(index)?;
        let store = self.store()?;
        let namespace = Self::namespace()?;
        let value = serde_json::to_value(index)
            .map_err(|_| AccountFailure::Other("Account index encoding failed".to_string()))?;
        let expectation = match expected {
            Some(revision) => DataExpectation::Revision(revision),
            None => DataExpectation::Absent,
        };
        let outcome = store
            .set(DataScope::Local, &namespace, INDEX_KEY, expectation, value.clone())
            .await;
        let revision = match outcome {
            Ok(DataMutationOutcome::Applied(commit)) => match commit.applied {
                DataApplied::Set(entry) => Some(entry.revision),
                _ => None,
            },
            Ok(DataMutationOutcome::Unchanged) => self.read_back_revision(&value).await?,
            Ok(DataMutationOutcome::Conflict { .. }) => self.read_back_revision(&value).await?,
            Ok(DataMutationOutcome::CommittedDurabilityFailure { .. }) => {
                return Err(AccountFailure::Transient(
                    "Account index write durability is uncertain".to_string(),
                ));
            }
            Err(_) => self.read_back_revision(&value).await?,
        };
        let Some(revision) = revision else {
            return Err(AccountFailure::Transient(
                "Account index write outcome is uncertain".to_string(),
            ));
        };
        self.notify_mutation();
        Ok(revision)
    }

    fn vault_key(name: &str) -> std::result::Result<VaultKey, AccountFailure> {
        VaultKey::new(VAULT_NAMESPACE, name)
            .map_err(|_| AccountFailure::Other("Account vault key is invalid".to_string()))
    }

    async fn vault_get(
        &self,
        name: &str,
    ) -> std::result::Result<Option<VaultValue>, AccountFailure> {
        let key = Self::vault_key(name)?;
        let result = tokio::time::timeout(VAULT_TIMEOUT, self.vault.get(&key))
            .await
            .map_err(|_| AccountFailure::Transient("Account vault read timed out".to_string()))?;
        result.map_err(classify_vault)
    }

    async fn vault_get_or_create(
        &self,
        name: &str,
        value: VaultValue,
    ) -> std::result::Result<VaultValue, AccountFailure> {
        let key = Self::vault_key(name)?;
        match tokio::time::timeout(VAULT_TIMEOUT, self.vault.get_or_create(&key, value))
            .await
            .map_err(|_| AccountFailure::Transient("Account vault write timed out".to_string()))?
        {
            Ok(value) => Ok(value),
            Err(VaultError::OutcomeUnknown) => self.vault_get(name).await?.ok_or_else(|| {
                AccountFailure::Transient("Account vault write outcome is uncertain".to_string())
            }),
            Err(error) => Err(classify_vault(error)),
        }
    }

    async fn delete_slot_best_effort(&self, slot: &str) -> bool {
        let Ok(key) = VaultKey::new(VAULT_NAMESPACE, slot) else {
            return false;
        };
        match tokio::time::timeout(VAULT_TIMEOUT, self.vault.delete(&key)).await {
            Ok(Ok(_)) => true,
            Ok(Err(VaultError::OutcomeUnknown)) => {
                matches!(tokio::time::timeout(VAULT_TIMEOUT, self.vault.get(&key)).await, Ok(Ok(None)))
            }
            _ => false,
        }
    }

    async fn load_binding_key(
        &self,
        create: bool,
    ) -> std::result::Result<BindingKey, AccountFailure> {
        if let Some(value) = self.vault_get(BINDING_KEY_NAME).await? {
            return BindingKey::from_bytes(value.expose());
        }
        if !create {
            return Err(AccountFailure::Reauthorization(
                "Account binding key is missing".to_string(),
            ));
        }
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| AccountFailure::Other("Account binding key generation failed".to_string()))?;
        let candidate = VaultValue::new(bytes.to_vec())
            .map_err(|_| AccountFailure::Other("Account binding key is invalid".to_string()))?;
        bytes.zeroize();
        let _ = self.vault_get_or_create(BINDING_KEY_NAME, candidate).await?;
        let stored = self.vault_get(BINDING_KEY_NAME).await?.ok_or_else(|| {
            AccountFailure::Transient("Account binding key write outcome is uncertain".to_string())
        })?;
        BindingKey::from_bytes(stored.expose())
    }

    async fn write_fresh_slot(
        &self,
        name: &str,
        payload: &[u8],
    ) -> std::result::Result<(), AccountFailure> {
        let value = VaultValue::new(payload.to_vec())
            .map_err(|_| AccountFailure::Other("Account slot payload is invalid".to_string()))?;
        let stored = self.vault_get_or_create(name, value).await?;
        if stored.expose() != payload {
            return Err(AccountFailure::Other("Account slot already exists".to_string()));
        }
        match self.vault_get(name).await? {
            Some(value) if value.expose() == payload => Ok(()),
            Some(_) => Err(AccountFailure::Other(
                "Account slot verification failed".to_string(),
            )),
            None => Err(AccountFailure::Transient(
                "Account slot write outcome is uncertain".to_string(),
            )),
        }
    }

    async fn read_verified_slot(
        &self,
        key: &BindingKey,
        purpose: &str,
        account_id: &str,
        registration: &Registration,
        revision: u64,
        slot_ref: &SlotRef,
    ) -> std::result::Result<LoadedSlot, AccountFailure> {
        let value = self.vault_get(&slot_ref.slot).await?.ok_or_else(|| {
            AccountFailure::Reauthorization("Account credential is missing".to_string())
        })?;
        if slot_ref.version != SLOT_VERSION {
            return Err(AccountFailure::Reauthorization(
                "Account credential version is unsupported".to_string(),
            ));
        }
        if !verify_slot_tag(
            key,
            slot_ref.version,
            purpose,
            account_id,
            registration,
            revision,
            slot_ref.expires_at,
            &slot_ref.slot,
            value.expose(),
            &slot_ref.binding,
        ) {
            return Err(AccountFailure::Reauthorization(
                "Account credential binding is invalid".to_string(),
            ));
        }
        let payload: SlotSecrets = serde_json::from_slice(value.expose()).map_err(|_| {
            AccountFailure::Reauthorization("Account credential is invalid".to_string())
        })?;
        Ok(LoadedSlot {
            tokens: Tokens {
                access_token: payload.access_token,
                refresh_token: payload.refresh_token,
                id_token: payload.id_token,
                expires_at: slot_ref.expires_at,
            },
            value,
        })
    }

    async fn verified_cleanup_entry(
        &self,
        key: &BindingKey,
        id: &str,
        entry: &Entry,
        purpose: &str,
    ) -> Option<JournalSlot> {
        let slot_ref = if purpose == "active" {
            entry.active.as_ref()
        } else {
            entry.pending.as_ref()
        }?;
        self.read_verified_slot(
            key,
            purpose,
            id,
            &entry.registration,
            entry.revision,
            slot_ref,
        )
        .await
        .ok()?;
        Some(journal_slot(key, &slot_ref.slot))
    }

    async fn prepare_slot(
        &self,
        index: &mut Index,
        store_rev: &mut Option<u64>,
        key: &BindingKey,
        account_id: &str,
        purpose: &str,
        registration: &Registration,
        revision: u64,
        tokens: &Tokens,
    ) -> std::result::Result<SlotRef, AccountFailure> {
        let used = used_slot_names(index);
        let slot_name = loop {
            let mut bytes = [0u8; 16];
            SystemRandom::new().fill(&mut bytes).map_err(|_| {
                AccountFailure::Other("Account slot identifier generation failed".to_string())
            })?;
            let name = format!(
                "{SLOT_PREFIX}{}",
                bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
            );
            if !used.contains(&name) {
                break name;
            }
        };
        index.journal.reserved = Some(journal_slot(key, &slot_name));
        *store_rev = Some(self.save_index(index, *store_rev).await?);
        let payload = Zeroizing::new(
            serde_json::to_vec(&SlotSecretsRef {
                access_token: tokens.access_token.as_str(),
                refresh_token: tokens.refresh_token.as_deref(),
                id_token: tokens.id_token.as_deref(),
            })
            .map_err(|_| AccountFailure::Other("Account slot encoding failed".to_string()))?,
        );
        self.write_fresh_slot(&slot_name, payload.as_slice()).await?;
        Ok(make_slot_ref(
            key,
            SLOT_VERSION,
            purpose,
            account_id,
            registration,
            revision,
            tokens.expires_at,
            &slot_name,
            payload.as_slice(),
        ))
    }

    async fn recover_journal(
        &self,
        index: &mut Index,
        store_rev: &mut Option<u64>,
    ) -> std::result::Result<(), AccountFailure> {
        if index.journal.reserved.is_none()
            && index.journal.held.is_none()
            && index.journal.cleanup.is_empty()
            && index.journal.delayed.is_empty()
        {
            return Ok(());
        }
        let Ok(key) = self.load_binding_key(false).await else {
            return Ok(());
        };
        let referenced = referenced_slots(index);
        let mut candidate = index.clone();
        let mut changed = false;
        if let Some(entry) = candidate.journal.reserved.clone() {
            if !verify_journal_tag(&key, &entry.slot, &entry.binding)
                || referenced.contains(&entry.slot)
            {
                candidate.journal.reserved = None;
                changed = true;
            } else if self.delete_slot_best_effort(&entry.slot).await {
                candidate.journal.reserved = None;
                changed = true;
            }
        }
        if let Some(entry) = candidate.journal.held.clone() {
            if !verify_journal_tag(&key, &entry.slot, &entry.binding)
                || referenced.contains(&entry.slot)
            {
                candidate.journal.held = None;
                changed = true;
            } else if self.delete_slot_best_effort(&entry.slot).await {
                candidate.journal.held = None;
                changed = true;
            }
        }
        let mut remaining = Vec::new();
        for entry in std::mem::take(&mut candidate.journal.cleanup) {
            if !verify_journal_tag(&key, &entry.slot, &entry.binding)
                || referenced.contains(&entry.slot)
            {
                changed = true;
                continue;
            }
            if self.delete_slot_best_effort(&entry.slot).await {
                changed = true;
            } else {
                remaining.push(entry);
            }
        }
        candidate.journal.cleanup = remaining;
        let mut remaining_delayed = Vec::new();
        for job in std::mem::take(&mut candidate.journal.delayed) {
            if !valid_delayed_cleanup_shape(&job) || referenced.contains(&job.slot_ref.slot) {
                changed = true;
                continue;
            }
            match self.vault_get(&job.slot_ref.slot).await {
                Ok(Some(value)) => {
                    if !verify_delayed_cleanup(&key, &job, value.expose()) {
                        changed = true;
                        continue;
                    }
                    if self.delete_slot_best_effort(&job.slot_ref.slot).await {
                        changed = true;
                    } else {
                        remaining_delayed.push(job);
                    }
                }
                Ok(None) => {
                    changed = true;
                }
                Err(_) => remaining_delayed.push(job),
            }
        }
        candidate.journal.delayed = remaining_delayed;
        if changed {
            *store_rev = Some(self.save_index(&candidate, *store_rev).await?);
            *index = candidate;
        }
        Ok(())
    }

    async fn entries_inner(&self) -> Result<Vec<AccountEntry>> {
        let Some((index, _)) = self.load_index().await? else {
            return Ok(Vec::new());
        };
        let has_slots = index
            .accounts
            .values()
            .any(|entry| entry.active.is_some() || entry.pending.is_some());
        let key = if has_slots {
            Some(self.load_binding_key(false).await)
        } else {
            None
        };
        let mut entries = Vec::new();
        for (id, entry) in index.accounts {
            let pending_flag = entry.pending.is_some();
            let status = if let Some(slot_ref) = &entry.active {
                self.slot_status(
                    &key,
                    "active",
                    &id,
                    &entry.registration,
                    entry.revision,
                    slot_ref,
                )
                .await
            } else if let Some(slot_ref) = &entry.pending {
                match self
                    .slot_status(
                        &key,
                        "pending",
                        &id,
                        &entry.registration,
                        entry.revision,
                        slot_ref,
                    )
                    .await
                {
                    AccountStatus::Active => AccountStatus::Pending,
                    other => other,
                }
            } else {
                AccountStatus::SignedOut
            };
            entries.push(AccountEntry {
                id,
                registration: entry.registration,
                status,
                pending: pending_flag,
            });
        }
        Ok(entries)
    }

    async fn slot_status(
        &self,
        key: &Option<std::result::Result<BindingKey, AccountFailure>>,
        purpose: &str,
        id: &str,
        registration: &Registration,
        revision: u64,
        slot_ref: &SlotRef,
    ) -> AccountStatus {
        match key {
            Some(Ok(key)) => match self
                .read_verified_slot(key, purpose, id, registration, revision, slot_ref)
                .await
            {
                Ok(_) => AccountStatus::Active,
                Err(AccountFailure::Transient(_)) => AccountStatus::VaultUnavailable,
                Err(_) => AccountStatus::MissingSecret,
            },
            Some(Err(AccountFailure::Transient(_))) => AccountStatus::VaultUnavailable,
            _ => AccountStatus::MissingSecret,
        }
    }

    pub(crate) async fn list_entries(&self) -> Result<Vec<AccountEntry>> {
        self.run(|this| async move { this.entries_inner().await }).await
    }

    pub(crate) async fn list_with_status(&self) -> Result<Vec<(String, Registration, bool, bool)>> {
        Ok(self
            .list_entries()
            .await?
            .into_iter()
            .map(|entry| {
                let active = entry.status == AccountStatus::Active && !entry.pending;
                (entry.id, entry.registration, active, entry.pending)
            })
            .collect())
    }

    pub(crate) async fn list(&self) -> Result<Vec<(String, Registration, bool)>> {
        Ok(self
            .list_with_status()
            .await?
            .into_iter()
            .map(|(id, registration, active, _)| (id, registration, active))
            .collect())
    }

    pub(crate) async fn host_id(&self) -> Result<String> {
        self.run(|this| async move {
            if let Some((index, _)) = this.load_index().await? {
                return Ok(index.host_id);
            }
            let index = Index::new();
            this.save_index(&index, None)
                .await
                .map_err(|error| error.to_string())?;
            Ok(index.host_id)
        })
        .await
    }

    pub(crate) async fn capture_generation(&self) -> Result<u64> {
        self.run(|this| async move {
            if let Some((index, _)) = this.load_index().await? {
                return Ok(index.generation);
            }
            let index = Index::new();
            this.save_index(&index, None)
                .await
                .map_err(|error| error.to_string())?;
            Ok(index.generation)
        })
        .await
    }

    pub(crate) async fn upsert_fenced(
        &self,
        credential: Credential,
        expected: Option<&str>,
        generation: u64,
        gate: Arc<Mutex<CommitGate>>,
    ) -> Result<String> {
        let expected = expected.map(str::to_owned);
        self.run(move |this| async move {
            let (mut index, mut store_rev) = match this.load_index().await? {
                Some((index, revision)) => (index, Some(revision)),
                None => (Index::new(), None),
            };
            if index.generation != generation {
                return Err("Account changed during authorization".to_string());
            }
            this.recover_journal(&mut index, &mut store_rev)
                .await
                .map_err(|error| error.to_string())?;
            let registration = credential.registration.clone();
            let (id, counter, old_entry) = if let Some(id) = expected {
                let entry = index
                    .accounts
                    .get(&id)
                    .ok_or_else(|| "Account does not exist".to_string())?;
                if !same_registration(&entry.registration, &registration) {
                    return Err("Authenticated account does not match registration".to_string());
                }
                (id, entry.counter, Some(entry.clone()))
            } else if let Some((id, entry)) = index
                .accounts
                .iter()
                .find(|(_, entry)| same_registration(&entry.registration, &registration))
            {
                (id.clone(), entry.counter, Some(entry.clone()))
            } else {
                let (id, counter) = allocate_id(&index, &registration)?;
                (id, counter, None)
            };
            let previous_revision = old_entry
                .as_ref()
                .map_or(index.generation, |entry| entry.revision.max(index.generation));
            let revision = next_revision(previous_revision)?;
            let create_key = !has_slot_refs(&index);
            let key = this
                .load_binding_key(create_key)
                .await
                .map_err(|error| error.to_string())?;
            {
                let mut gate = gate.lock().unwrap();
                if !matches!(*gate, CommitGate::Pending) {
                    return Err("Authorization was cancelled".to_string());
                }
                *gate = CommitGate::Committing;
            }
            let mut delayed_cleanup = Vec::new();
            let mut old_active = None;
            let mut old_pending = None;
            if let Some(entry) = old_entry.as_ref() {
                if let Some(slot_ref) = &entry.active {
                    match this
                        .verified_cleanup_entry(&key, &id, entry, "active")
                        .await
                    {
                        Some(job) => old_active = Some(job),
                        None => delayed_cleanup.push(delayed_cleanup_job(
                            &id, entry, "active", slot_ref,
                        )),
                    }
                }
                if let Some(slot_ref) = &entry.pending {
                    match this
                        .verified_cleanup_entry(&key, &id, entry, "pending")
                        .await
                    {
                        Some(job) => old_pending = Some(job),
                        None => delayed_cleanup.push(delayed_cleanup_job(
                            &id, entry, "pending", slot_ref,
                        )),
                    }
                }
            }
            let slot_ref = this
                .prepare_slot(
                    &mut index,
                    &mut store_rev,
                    &key,
                    &id,
                    "active",
                    &registration,
                    revision,
                    &credential.tokens,
                )
                .await
                .map_err(|error| error.to_string())?;
            index.accounts.insert(
                id.clone(),
                Entry {
                    registration: credential.registration.clone(),
                    counter,
                    revision,
                    active: Some(slot_ref),
                    pending: None,
                },
            );
            index.generation = revision;
            index.journal.reserved = None;
            add_cleanup(&mut index.journal, old_active);
            add_cleanup(&mut index.journal, old_pending);
            for job in delayed_cleanup {
                add_delayed_cleanup(&mut index.journal, job);
            }
            store_rev = Some(
                this.save_index(&index, store_rev)
                    .await
                    .map_err(|error| error.to_string())?,
            );
            let _ = this.recover_journal(&mut index, &mut store_rev).await;
            Ok(id)
        })
        .await
    }

    pub(crate) async fn logout(&self, id: &str) -> Result<bool> {
        self.end_account_with(id, false, |client, credential| async move {
            auth::revoke(&client, &credential).await
        })
        .await
    }

    pub(crate) async fn remove(&self, id: &str) -> Result<bool> {
        self.end_account_with(id, true, |client, credential| async move {
            auth::revoke(&client, &credential).await
        })
        .await
    }

    async fn end_account_with<F, Fut>(&self, id: &str, remove: bool, revoke: F) -> Result<bool>
    where
        F: Fn(reqwest::Client, Credential) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let id = id.to_owned();
        self.run(move |this| async move {
            let (mut index, mut store_rev) = match this.load_index().await? {
                Some((index, revision)) => (index, Some(revision)),
                None => return Err("Account does not exist".to_string()),
            };
            let _ = this.recover_journal(&mut index, &mut store_rev).await;
            let entry = index
                .accounts
                .get(&id)
                .ok_or_else(|| "Account does not exist".to_string())?
                .clone();
            let mut credential = None;
            let mut verified_cleanup = Vec::new();
            let mut delayed_cleanup = Vec::new();
            match this.load_binding_key(false).await {
                Ok(key) => {
                    if let Some(slot_ref) = &entry.active {
                        match this
                            .read_verified_slot(
                                &key,
                                "active",
                                &id,
                                &entry.registration,
                                entry.revision,
                                slot_ref,
                            )
                            .await
                        {
                            Ok(loaded) => {
                                verified_cleanup.push(journal_slot(&key, &slot_ref.slot));
                                credential = Some(Credential {
                                    registration: entry.registration.clone(),
                                    tokens: loaded.tokens,
                                });
                            }
                            Err(_) => delayed_cleanup.push(delayed_cleanup_job(
                                &id, &entry, "active", slot_ref,
                            )),
                        }
                    }
                    if let Some(slot_ref) = &entry.pending {
                        match this
                            .read_verified_slot(
                                &key,
                                "pending",
                                &id,
                                &entry.registration,
                                entry.revision,
                                slot_ref,
                            )
                            .await
                        {
                            Ok(loaded) => {
                                verified_cleanup.push(journal_slot(&key, &slot_ref.slot));
                                if credential.is_none() {
                                    credential = Some(Credential {
                                        registration: entry.registration.clone(),
                                        tokens: loaded.tokens,
                                    });
                                }
                            }
                            Err(_) => delayed_cleanup.push(delayed_cleanup_job(
                                &id, &entry, "pending", slot_ref,
                            )),
                        }
                    }
                }
                Err(_) => {
                    if let Some(slot_ref) = &entry.active {
                        delayed_cleanup.push(delayed_cleanup_job(
                            &id, &entry, "active", slot_ref,
                        ));
                    }
                    if let Some(slot_ref) = &entry.pending {
                        delayed_cleanup.push(delayed_cleanup_job(
                            &id, &entry, "pending", slot_ref,
                        ));
                    }
                }
            }
            let revision = next_revision(entry.revision.max(index.generation))?;
            index.generation = revision;
            for slot in verified_cleanup {
                add_cleanup(&mut index.journal, Some(slot));
            }
            for job in delayed_cleanup {
                add_delayed_cleanup(&mut index.journal, job);
            }
            if let Some(held) = index.journal.held.take() {
                add_cleanup(&mut index.journal, Some(held));
            }
            if remove {
                index.accounts.remove(&id);
            } else if let Some(entry) = index.accounts.get_mut(&id) {
                entry.revision = revision;
                entry.active = None;
                entry.pending = None;
            }
            store_rev = Some(
                this.save_index(&index, store_rev)
                    .await
                    .map_err(|error| error.to_string())?,
            );
            let _ = this.recover_journal(&mut index, &mut store_rev).await;
            let Some(credential) = credential else {
                return Ok(remove);
            };
            if remove
                && credential
                    .tokens
                    .refresh_token
                    .as_deref()
                    .is_none_or(str::is_empty)
            {
                return Ok(true);
            }
            let attempt_revocation = async {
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
            Ok(tokio::time::timeout(AUTH_TIMEOUT, attempt_revocation)
                .await
                .unwrap_or(false))
        })
        .await
    }

    pub(crate) async fn credential_snapshot(
        &self,
        id: &str,
    ) -> std::result::Result<(Credential, u64), AccountFailure> {
        self.snapshot_with_verifier(
            id,
            false,
            None,
            |client, old| async move { auth::refresh(&client, &old).await },
            |client, registration, tokens| async move {
                auth::verify_pending(&client, &registration, tokens).await
            },
        )
        .await
    }

    pub(crate) async fn refresh_if_revision(
        &self,
        id: &str,
        revision: u64,
        previous: &Credential,
    ) -> std::result::Result<(Credential, u64), AccountFailure> {
        self.snapshot_with_verifier(
            id,
            true,
            Some((revision, previous.clone())),
            |client, old| async move { auth::refresh(&client, &old).await },
            |client, registration, tokens| async move {
                auth::verify_pending(&client, &registration, tokens).await
            },
        )
        .await
    }

    pub(crate) async fn check_revision(
        &self,
        id: &str,
        revision: u64,
        registration: &Registration,
    ) -> std::result::Result<bool, AccountFailure> {
        let id = id.to_owned();
        let registration = registration.clone();
        self.run(move |this| async move {
            let result: std::result::Result<bool, AccountFailure> = async {
                let Some((index, _)) = this.load_index_classified().await? else {
                    return Ok(false);
                };
                let Some(entry) = index.accounts.get(&id) else {
                    return Ok(false);
                };
                if entry.revision != revision
                    || entry.pending.is_some()
                    || !same_registration(&entry.registration, &registration)
                {
                    return Ok(false);
                }
                let Some(slot_ref) = &entry.active else {
                    return Ok(false);
                };
                let key = this.load_binding_key(false).await?;
                match this
                    .read_verified_slot(
                        &key,
                        "active",
                        &id,
                        &entry.registration,
                        revision,
                        slot_ref,
                    )
                    .await
                {
                    Ok(_) => Ok(true),
                    Err(AccountFailure::Transient(message)) => {
                        Err(AccountFailure::Transient(message))
                    }
                    Err(_) => Ok(false),
                }
            }
            .await;
            Ok(result)
        })
        .await
        .map_err(AccountFailure::Transient)?
    }

    pub(crate) async fn recover_pending(&self) -> Result<()> {
        self.recover_pending_with(|client, registration, tokens| async move {
            auth::verify_pending(&client, &registration, tokens).await
        })
        .await
    }

    async fn recover_pending_with<V, Verification>(&self, verify: V) -> Result<()>
    where
        V: Fn(reqwest::Client, Registration, Tokens) -> Verification + Clone + Send + 'static,
        Verification:
            Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        self.run(|this| async move {
            if let Some((mut index, revision)) = this.load_index().await? {
                let mut store_rev = Some(revision);
                this.recover_journal(&mut index, &mut store_rev)
                    .await
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        })
        .await?;
        let ids: Vec<String> = self
            .list()
            .await?
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        let mut failed = false;
        for id in ids {
            let verify = verify.clone();
            let outcome = self
                .run(move |this| async move {
                    let (mut index, mut store_rev) = match this.load_index().await? {
                        Some((index, revision)) => (index, Some(revision)),
                        None => return Err("Account does not exist".to_string()),
                    };
                    this.recover_journal(&mut index, &mut store_rev)
                        .await
                        .map_err(|error| error.to_string())?;
                    if index
                        .accounts
                        .get(&id)
                        .is_some_and(|entry| entry.pending.is_some())
                    {
                        this.verify_saved(&mut index, &mut store_rev, &id, verify)
                            .await
                            .map_err(|error| error.to_string())?;
                    }
                    Ok(())
                })
                .await;
            failed |= outcome.is_err();
        }
        if failed {
            Err("Some accounts require recovery or reauthorization".to_string())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    async fn credential(&self, id: &str, force_refresh: bool) -> Result<Credential> {
        self.credential_with(id, force_refresh, |client, old| async move {
            auth::refresh(&client, &old).await
        })
        .await
    }

    #[cfg(test)]
    async fn credential_with<F, Fut>(
        &self,
        id: &str,
        force_refresh: bool,
        refresh: F,
    ) -> Result<Credential>
    where
        F: FnOnce(reqwest::Client, Credential) -> Fut + Send + 'static,
        Fut: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        self.credential_with_verifier(id, force_refresh, refresh, |client, registration, tokens| {
            async move { auth::verify_pending(&client, &registration, tokens).await }
        })
        .await
    }

    #[cfg(test)]
    async fn credential_with_verifier<F, Fut, V, Verification>(
        &self,
        id: &str,
        force_refresh: bool,
        refresh: F,
        verify: V,
    ) -> Result<Credential>
    where
        F: FnOnce(reqwest::Client, Credential) -> Fut + Send + 'static,
        Fut: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
        V: FnOnce(reqwest::Client, Registration, Tokens) -> Verification + Send + 'static,
        Verification:
            Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        self.snapshot_with_verifier(id, force_refresh, None, refresh, verify)
            .await
            .map(|(credential, _)| credential)
            .map_err(|error| error.to_string())
    }

    async fn snapshot_with_verifier<F, Fut, V, Verification>(
        &self,
        id: &str,
        force_refresh: bool,
        expected: Option<(u64, Credential)>,
        refresh: F,
        verify: V,
    ) -> std::result::Result<(Credential, u64), AccountFailure>
    where
        F: FnOnce(reqwest::Client, Credential) -> Fut + Send + 'static,
        Fut: Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
        V: FnOnce(reqwest::Client, Registration, Tokens) -> Verification + Send + 'static,
        Verification:
            Future<Output = std::result::Result<Credential, auth::RefreshError>> + Send + 'static,
    {
        let id = id.to_owned();
        self.run(move |this| async move {
            let result: std::result::Result<(Credential, u64), AccountFailure> = async {
                let (mut index, mut store_rev) = match this.load_index_classified().await? {
                    Some((index, revision)) => (index, Some(revision)),
                    None => {
                        return Err(AccountFailure::Reauthorization(
                            "Account does not exist".to_string(),
                        ));
                    }
                };
                this.recover_journal(&mut index, &mut store_rev).await?;
                let entry = index
                    .accounts
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| AccountFailure::Reauthorization("Account does not exist".to_string()))?;
                if entry.pending.is_some() {
                    let credential = this
                        .verify_saved(&mut index, &mut store_rev, &id, verify)
                        .await?;
                    return Ok((credential, index.accounts[&id].revision));
                }
                let slot_ref = entry
                    .active
                    .as_ref()
                    .ok_or_else(|| AccountFailure::Reauthorization("Account requires authorization".to_string()))?
                    .clone();
                let key = this.load_binding_key(false).await?;
                let loaded = this
                    .read_verified_slot(
                        &key,
                        "active",
                        &id,
                        &entry.registration,
                        entry.revision,
                        &slot_ref,
                    )
                    .await?;
                let LoadedSlot {
                    tokens,
                    value: old_value,
                } = loaded;
                let old = Credential {
                    registration: entry.registration.clone(),
                    tokens,
                };
                if expected.as_ref().is_some_and(|(revision, prior)| {
                    *revision != entry.revision && !same_tokens(&old.tokens, &prior.tokens)
                }) || (!force_refresh
                    && old.tokens.expires_at > crate::now().saturating_add(REFRESH_MARGIN))
                {
                    return Ok((old, entry.revision));
                }
                if old
                    .tokens
                    .refresh_token
                    .as_deref()
                    .is_none_or(str::is_empty)
                {
                    return Err(AccountFailure::Reauthorization(
                        "Account requires authorization".to_string(),
                    ));
                }
                let revision = next_revision(entry.revision.max(index.generation))
                    .map_err(AccountFailure::Other)?;
                {
                    let entry_mut = index.accounts.get_mut(&id).unwrap();
                    entry_mut.revision = revision;
                    entry_mut.active = None;
                }
                index.generation = revision;
                index.journal.held = Some(journal_slot(&key, &slot_ref.slot));
                store_rev = Some(this.save_index(&index, store_rev).await?);
                let result =
                    tokio::time::timeout(AUTH_TIMEOUT, refresh(this.client.clone(), old.clone()))
                        .await;
                match result {
                    Ok(Ok(replacement))
                        if same_registration(&old.registration, &replacement.registration) =>
                    {
                        let pending = this
                            .write_pending_slot(
                                &mut index,
                                &mut store_rev,
                                &key,
                                &id,
                                &entry.registration,
                                &replacement.registration,
                                replacement.tokens.clone(),
                            )
                            .await?;
                        let (credential, revision) = this
                            .promote_pending_slot(
                                &mut index,
                                &mut store_rev,
                                &key,
                                &id,
                                &replacement.registration,
                                &pending,
                            )
                            .await?;
                        Ok((credential, revision))
                    }
                    Ok(Ok(replacement)) => {
                        this.write_pending_slot(
                            &mut index,
                            &mut store_rev,
                            &key,
                            &id,
                            &entry.registration,
                            &entry.registration,
                            replacement.tokens.clone(),
                        )
                        .await?;
                        Err(AccountFailure::Reauthorization(
                            "Refreshed account does not match registration".to_string(),
                        ))
                    }
                    Ok(Err(auth::RefreshError::Unchanged(message))) => {
                        let restored = make_slot_ref(
                            &key,
                            SLOT_VERSION,
                            "active",
                            &id,
                            &old.registration,
                            revision,
                            old.tokens.expires_at,
                            &slot_ref.slot,
                            old_value.expose(),
                        );
                        {
                            let entry_mut = index.accounts.get_mut(&id).unwrap();
                            entry_mut.active = Some(restored);
                            entry_mut.pending = None;
                            entry_mut.revision = revision;
                        }
                        index.journal.held = None;
                        store_rev = Some(this.save_index(&index, store_rev).await?);
                        let _ = this.recover_journal(&mut index, &mut store_rev).await;
                        Err(AccountFailure::Transient(message))
                    }
                    Ok(Err(auth::RefreshError::Pending(tokens, _message))) => {
                        this.write_pending_slot(
                            &mut index,
                            &mut store_rev,
                            &key,
                            &id,
                            &entry.registration,
                            &entry.registration,
                            tokens,
                        )
                        .await?;
                        let replacement = this
                            .verify_saved(&mut index, &mut store_rev, &id, verify)
                            .await?;
                        Ok((replacement, index.accounts[&id].revision))
                    }
                    Ok(Err(
                        auth::RefreshError::Rejected(message)
                        | auth::RefreshError::Uncertain(message),
                    )) => {
                        if let Some(held) = index.journal.held.take() {
                            add_cleanup(&mut index.journal, Some(held));
                        }
                        store_rev = Some(this.save_index(&index, store_rev).await?);
                        let _ = this.recover_journal(&mut index, &mut store_rev).await;
                        Err(AccountFailure::Reauthorization(message))
                    }
                    Err(_) => {
                        if let Some(held) = index.journal.held.take() {
                            add_cleanup(&mut index.journal, Some(held));
                        }
                        store_rev = Some(this.save_index(&index, store_rev).await?);
                        let _ = this.recover_journal(&mut index, &mut store_rev).await;
                        Err(AccountFailure::Reauthorization(
                            "Account refresh outcome is uncertain; reauthorization is required"
                                .to_string(),
                        ))
                    }
                }
            }
            .await;
            Ok(result)
        })
        .await
        .map_err(AccountFailure::Transient)?
    }

    async fn write_pending_slot(
        &self,
        index: &mut Index,
        store_rev: &mut Option<u64>,
        key: &BindingKey,
        id: &str,
        tag_registration: &Registration,
        registration: &Registration,
        tokens: Tokens,
    ) -> std::result::Result<SlotRef, AccountFailure> {
        let old_revision = index
            .accounts
            .get(id)
            .ok_or_else(|| AccountFailure::Reauthorization("Account does not exist".to_string()))?
            .revision;
        let old_pending = index
            .accounts
            .get(id)
            .and_then(|entry| entry.pending.as_ref())
            .map(|slot| journal_slot(key, &slot.slot));
        let revision = next_revision(old_revision.max(index.generation))
            .map_err(AccountFailure::Other)?;
        if let Some(held) = index.journal.held.take() {
            add_cleanup(&mut index.journal, Some(held));
        }
        let slot_ref = self
            .prepare_slot(
                index,
                store_rev,
                key,
                id,
                "pending",
                tag_registration,
                revision,
                &tokens,
            )
            .await?;
        {
            let entry = index
                .accounts
                .get_mut(id)
                .ok_or_else(|| AccountFailure::Other("Account index changed".to_string()))?;
            entry.registration = registration.clone();
            entry.revision = revision;
            entry.active = None;
            entry.pending = Some(slot_ref.clone());
        }
        index.generation = revision;
        index.journal.reserved = None;
        add_cleanup(&mut index.journal, old_pending);
        *store_rev = Some(self.save_index(index, *store_rev).await?);
        Ok(slot_ref)
    }

    async fn promote_pending_slot(
        &self,
        index: &mut Index,
        store_rev: &mut Option<u64>,
        key: &BindingKey,
        id: &str,
        registration: &Registration,
        pending: &SlotRef,
    ) -> std::result::Result<(Credential, u64), AccountFailure> {
        let entry = index
            .accounts
            .get(id)
            .cloned()
            .ok_or_else(|| AccountFailure::Reauthorization("Account does not exist".to_string()))?;
        let loaded = self
            .read_verified_slot(
                key,
                "pending",
                id,
                &entry.registration,
                entry.revision,
                pending,
            )
            .await?;
        let LoadedSlot { tokens, value } = loaded;
        let revision = next_revision(entry.revision.max(index.generation))
            .map_err(AccountFailure::Other)?;
        let active = make_slot_ref(
            key,
            SLOT_VERSION,
            "active",
            id,
            registration,
            revision,
            tokens.expires_at,
            &pending.slot,
            value.expose(),
        );
        {
            let entry_mut = index.accounts.get_mut(id).unwrap();
            entry_mut.registration = registration.clone();
            entry_mut.revision = revision;
            entry_mut.active = Some(active);
            entry_mut.pending = None;
        }
        index.generation = revision;
        if let Some(held) = index.journal.held.take() {
            add_cleanup(&mut index.journal, Some(held));
        }
        *store_rev = Some(self.save_index(index, *store_rev).await?);
        let _ = self.recover_journal(index, store_rev).await;
        Ok((
            Credential {
                registration: registration.clone(),
                tokens,
            },
            revision,
        ))
    }

    async fn verify_saved<V, Verification>(
        &self,
        index: &mut Index,
        store_rev: &mut Option<u64>,
        id: &str,
        verify: V,
    ) -> std::result::Result<Credential, AccountFailure>
    where
        V: FnOnce(reqwest::Client, Registration, Tokens) -> Verification,
        Verification: Future<Output = std::result::Result<Credential, auth::RefreshError>>,
    {
        let entry = index
            .accounts
            .get(id)
            .cloned()
            .ok_or_else(|| AccountFailure::Reauthorization("Account does not exist".to_string()))?;
        let registration = entry.registration.clone();
        let pending_ref = entry
            .pending
            .clone()
            .ok_or_else(|| AccountFailure::Reauthorization("Account requires authorization".to_string()))?;
        let key = self.load_binding_key(false).await?;
        let loaded = self
            .read_verified_slot(
                &key,
                "pending",
                id,
                &registration,
                entry.revision,
                &pending_ref,
            )
            .await?;
        let LoadedSlot { tokens, value } = loaded;
        if tokens.expires_at == i64::MIN {
            return Err(AccountFailure::Reauthorization(
                "Account requires authorization".to_string(),
            ));
        }
        let result = tokio::time::timeout(
            AUTH_TIMEOUT,
            verify(self.client.clone(), registration.clone(), tokens.clone()),
        )
        .await;
        match result {
            Ok(Ok(replacement))
                if same_registration(&registration, &replacement.registration) =>
            {
                let revision = next_revision(entry.revision.max(index.generation))
                    .map_err(AccountFailure::Other)?;
                let active = make_slot_ref(
                    &key,
                    SLOT_VERSION,
                    "active",
                    id,
                    &replacement.registration,
                    revision,
                    tokens.expires_at,
                    &pending_ref.slot,
                    value.expose(),
                );
                {
                    let entry_mut = index.accounts.get_mut(id).unwrap();
                    entry_mut.registration = replacement.registration.clone();
                    entry_mut.revision = revision;
                    entry_mut.active = Some(active);
                    entry_mut.pending = None;
                }
                index.generation = revision;
                if let Some(held) = index.journal.held.take() {
                    add_cleanup(&mut index.journal, Some(held));
                }
                *store_rev = Some(self.save_index(index, *store_rev).await?);
                let _ = self.recover_journal(index, store_rev).await;
                Ok(Credential {
                    registration: replacement.registration,
                    tokens,
                })
            }
            Ok(Err(auth::RefreshError::Pending(updated, message))) => {
                let permanent = updated.expires_at == i64::MIN;
                if !same_tokens(&tokens, &updated) {
                    self.write_pending_slot(
                        index,
                        store_rev,
                        &key,
                        id,
                        &registration,
                        &registration,
                        updated,
                    )
                    .await?;
                }
                if permanent {
                    Err(AccountFailure::Reauthorization(message))
                } else {
                    Err(AccountFailure::Transient(message))
                }
            }
            Ok(Err(
                auth::RefreshError::Rejected(message) | auth::RefreshError::Uncertain(message),
            )) => Err(AccountFailure::Reauthorization(message)),
            Ok(Err(auth::RefreshError::Unchanged(message))) => {
                Err(AccountFailure::Transient(message))
            }
            Ok(Ok(_)) => Err(AccountFailure::Reauthorization(
                "Refreshed account does not match registration".to_string(),
            )),
            Err(_) => Err(AccountFailure::Transient(
                "Pending account verification is unavailable".to_string(),
            )),
        }
    }
}

fn same_registration(a: &Registration, b: &Registration) -> bool {
    identity::same_account(a, b) && a.client_id == b.client_id
}

fn profile_tag(profile: crate::Profile) -> &'static str {
    match profile {
        crate::Profile::Siwc => "siwc",
        crate::Profile::Device => "device",
        crate::Profile::Oauth => "oauth",
    }
}

fn canonical_field(message: &mut Vec<u8>, value: &[u8]) {
    message.extend_from_slice(&(value.len() as u64).to_be_bytes());
    message.extend_from_slice(value);
}

fn binding_message(
    version: u32,
    purpose: &str,
    account_id: &str,
    registration: &Registration,
    revision: u64,
    expires_at: i64,
    slot: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(SLOT_BINDING_DOMAIN);
    message.extend_from_slice(&version.to_be_bytes());
    canonical_field(&mut message, purpose.as_bytes());
    canonical_field(&mut message, account_id.as_bytes());
    canonical_field(&mut message, profile_tag(registration.profile).as_bytes());
    canonical_field(&mut message, registration.client_id.as_bytes());
    canonical_field(&mut message, registration.identity.issuer.as_bytes());
    canonical_field(&mut message, registration.identity.subject.as_bytes());
    match &registration.identity.workspace {
        Some(workspace) => {
            message.push(1);
            canonical_field(&mut message, workspace.as_bytes());
        }
        None => message.push(0),
    }
    message.extend_from_slice(&revision.to_be_bytes());
    message.extend_from_slice(&expires_at.to_be_bytes());
    canonical_field(&mut message, slot.as_bytes());
    canonical_field(&mut message, payload);
    message
}

fn journal_message(slot: &str) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(JOURNAL_BINDING_DOMAIN);
    canonical_field(&mut message, slot.as_bytes());
    message
}

fn hmac_key(key: &BindingKey) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, key.slice())
}

fn hex_tag(tag: hmac::Tag) -> String {
    tag.as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn slot_tag(
    key: &BindingKey,
    version: u32,
    purpose: &str,
    account_id: &str,
    registration: &Registration,
    revision: u64,
    expires_at: i64,
    slot: &str,
    payload: &[u8],
) -> String {
    let secret = hmac_key(key);
    let message = binding_message(
        version,
        purpose,
        account_id,
        registration,
        revision,
        expires_at,
        slot,
        payload,
    );
    hex_tag(hmac::sign(&secret, &message))
}

fn make_slot_ref(
    key: &BindingKey,
    version: u32,
    purpose: &str,
    account_id: &str,
    registration: &Registration,
    revision: u64,
    expires_at: i64,
    slot: &str,
    payload: &[u8],
) -> SlotRef {
    SlotRef {
        version,
        slot: slot.to_owned(),
        binding: slot_tag(
            key,
            version,
            purpose,
            account_id,
            registration,
            revision,
            expires_at,
            slot,
            payload,
        ),
        expires_at,
    }
}

fn verify_slot_tag(
    key: &BindingKey,
    version: u32,
    purpose: &str,
    account_id: &str,
    registration: &Registration,
    revision: u64,
    expires_at: i64,
    slot: &str,
    payload: &[u8],
    expected: &str,
) -> bool {
    let Some(expected) = decode_tag(expected) else {
        return false;
    };
    let secret = hmac_key(key);
    let message = binding_message(
        version,
        purpose,
        account_id,
        registration,
        revision,
        expires_at,
        slot,
        payload,
    );
    hmac::verify(&secret, &message, &expected).is_ok()
}

fn verify_delayed_cleanup(key: &BindingKey, job: &DelayedCleanup, payload: &[u8]) -> bool {
    valid_delayed_cleanup_shape(job)
        && verify_slot_tag(
            key,
            job.slot_ref.version,
            &job.purpose,
            &job.account_id,
            &job.registration,
            job.revision,
            job.slot_ref.expires_at,
            &job.slot_ref.slot,
            payload,
            &job.slot_ref.binding,
        )
}

fn journal_tag(key: &BindingKey, slot: &str) -> String {
    let secret = hmac_key(key);
    hex_tag(hmac::sign(&secret, &journal_message(slot)))
}

fn verify_journal_tag(key: &BindingKey, slot: &str, expected: &str) -> bool {
    let Some(expected) = decode_tag(expected) else {
        return false;
    };
    let secret = hmac_key(key);
    hmac::verify(&secret, &journal_message(slot), &expected).is_ok()
}

fn decode_tag(tag: &str) -> Option<[u8; 32]> {
    if !valid_tag(tag) {
        return None;
    }
    let mut output = [0u8; 32];
    for index in 0..32 {
        output[index] = u8::from_str_radix(&tag[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}

fn valid_tag(tag: &str) -> bool {
    tag.len() == 64
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_slot_name(slot: &str) -> bool {
    slot.strip_prefix(SLOT_PREFIX).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn validate_slot_ref(
    slot: &SlotRef,
    referenced: &mut BTreeSet<String>,
) -> std::result::Result<(), AccountFailure> {
    if slot.version != SLOT_VERSION
        || !valid_slot_name(&slot.slot)
        || !valid_tag(&slot.binding)
        || !referenced.insert(slot.slot.clone())
    {
        return Err(AccountFailure::Other("Account index is invalid".to_string()));
    }
    Ok(())
}

fn validate_journal_slot(slot: &JournalSlot) -> bool {
    valid_slot_name(&slot.slot) && valid_tag(&slot.binding)
}

fn valid_purpose(purpose: &str) -> bool {
    matches!(purpose, "active" | "pending")
}

fn valid_delayed_cleanup_shape(job: &DelayedCleanup) -> bool {
    !job.account_id.is_empty()
        && valid_purpose(&job.purpose)
        && job.slot_ref.version == SLOT_VERSION
        && valid_slot_name(&job.slot_ref.slot)
        && valid_tag(&job.slot_ref.binding)
}

fn validate_delayed_cleanup(
    job: &DelayedCleanup,
    referenced: &BTreeSet<String>,
    seen: &mut BTreeSet<String>,
) -> bool {
    valid_delayed_cleanup_shape(job)
        && !referenced.contains(&job.slot_ref.slot)
        && seen.insert(job.slot_ref.slot.clone())
}

fn validate_index(index: &Index) -> std::result::Result<(), AccountFailure> {
    if index.version != INDEX_VERSION {
        return Err(AccountFailure::Other(
            "Account index version is unsupported".to_string(),
        ));
    }
    if index.host_id.is_empty() {
        return Err(AccountFailure::Other("Account index is invalid".to_string()));
    }
    let mut referenced = BTreeSet::new();
    for (id, entry) in &index.accounts {
        if id.is_empty() || (entry.active.is_some() && entry.pending.is_some()) {
            return Err(AccountFailure::Other("Account index is invalid".to_string()));
        }
        if let Some(slot) = &entry.active {
            validate_slot_ref(slot, &mut referenced)?;
        }
        if let Some(slot) = &entry.pending {
            validate_slot_ref(slot, &mut referenced)?;
        }
    }
    let mut journal_slots = BTreeSet::new();
    for entry in index
        .journal
        .reserved
        .iter()
        .chain(index.journal.held.iter())
        .chain(index.journal.cleanup.iter())
    {
        if !validate_journal_slot(entry)
            || referenced.contains(&entry.slot)
            || !journal_slots.insert(entry.slot.clone())
        {
            return Err(AccountFailure::Other("Account index is invalid".to_string()));
        }
    }
    for job in &index.journal.delayed {
        if !validate_delayed_cleanup(job, &referenced, &mut journal_slots) {
            return Err(AccountFailure::Other("Account index is invalid".to_string()));
        }
    }
    Ok(())
}

fn referenced_slots(index: &Index) -> BTreeSet<String> {
    let mut slots = BTreeSet::new();
    for entry in index.accounts.values() {
        if let Some(slot) = &entry.active {
            slots.insert(slot.slot.clone());
        }
        if let Some(slot) = &entry.pending {
            slots.insert(slot.slot.clone());
        }
    }
    slots
}

fn used_slot_names(index: &Index) -> BTreeSet<String> {
    let mut slots = referenced_slots(index);
    slots.extend(index.journal.reserved.iter().map(|entry| entry.slot.clone()));
    slots.extend(index.journal.held.iter().map(|entry| entry.slot.clone()));
    slots.extend(index.journal.cleanup.iter().map(|entry| entry.slot.clone()));
    slots.extend(
        index
            .journal
            .delayed
            .iter()
            .map(|job| job.slot_ref.slot.clone()),
    );
    slots
}

fn has_slot_refs(index: &Index) -> bool {
    index
        .accounts
        .values()
        .any(|entry| entry.active.is_some() || entry.pending.is_some())
        || index.journal.reserved.is_some()
        || index.journal.held.is_some()
        || !index.journal.cleanup.is_empty()
        || !index.journal.delayed.is_empty()
}

fn journal_has_slot(journal: &Journal, slot: &str) -> bool {
    journal.cleanup.iter().any(|entry| entry.slot == slot)
        || journal
            .delayed
            .iter()
            .any(|job| job.slot_ref.slot == slot)
        || journal
            .reserved
            .as_ref()
            .is_some_and(|entry| entry.slot == slot)
        || journal
            .held
            .as_ref()
            .is_some_and(|entry| entry.slot == slot)
}

fn add_cleanup(journal: &mut Journal, entry: Option<JournalSlot>) {
    let Some(entry) = entry else {
        return;
    };
    if !journal_has_slot(journal, &entry.slot) {
        journal.cleanup.push(entry);
    }
}

fn delayed_cleanup_job(
    account_id: &str,
    entry: &Entry,
    purpose: &str,
    slot_ref: &SlotRef,
) -> DelayedCleanup {
    DelayedCleanup {
        account_id: account_id.to_owned(),
        registration: entry.registration.clone(),
        revision: entry.revision,
        purpose: purpose.to_owned(),
        slot_ref: slot_ref.clone(),
    }
}

fn add_delayed_cleanup(journal: &mut Journal, job: DelayedCleanup) {
    if !journal_has_slot(journal, &job.slot_ref.slot) {
        journal.delayed.push(job);
    }
}

fn journal_slot(key: &BindingKey, slot: &str) -> JournalSlot {
    JournalSlot {
        slot: slot.to_owned(),
        binding: journal_tag(key, slot),
    }
}

fn next_revision(revision: u64) -> Result<u64> {
    revision
        .checked_add(1)
        .ok_or_else(|| "Account revision is exhausted".to_string())
}

#[cfg(unix)]
fn user_lock_directory() -> Result<(PathBuf, Option<u32>)> {
    let output = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .map_err(|_| "Account lock user is unavailable".to_string())?;
    if !output.status.success() {
        return Err("Account lock user is unavailable".to_string());
    }
    let uid: u32 = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| "Account lock user is unavailable".to_string())?;
    Ok((
        PathBuf::from(format!("/tmp/rcode-openai-codex-{uid}")),
        Some(uid),
    ))
}

#[cfg(windows)]
fn user_lock_directory() -> Result<(PathBuf, Option<u32>)> {
    let output = std::process::Command::new(r"C:\Windows\System32\whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|_| "Account lock user is unavailable".to_string())?;
    let sid = output
        .stdout
        .split(|byte| *byte == b',')
        .nth(1)
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(|value| value.trim().trim_matches('"'))
        .filter(|value| {
            value.starts_with("S-1-")
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'S' || byte == b'-')
        })
        .filter(|_| output.status.success())
        .ok_or_else(|| "Account lock user is unavailable".to_string())?;
    Ok((
        PathBuf::from(format!(r"C:\Users\Public\rcode-openai-codex-{sid}")),
        None,
    ))
}

#[cfg(not(any(unix, windows)))]
fn user_lock_directory() -> Result<(PathBuf, Option<u32>)> {
    Err("Account lock user is unavailable".to_string())
}

fn allocate_id(index: &Index, registration: &Registration) -> Result<(String, u32)> {
    for counter in 0..=u32::MAX {
        let id = identity::provider_id(registration, counter);
        if !index.accounts.contains_key(&id) {
            return Ok((id, counter));
        }
    }
    Err("Account identifier space is exhausted".to_string())
}

fn classify_vault(error: VaultError) -> AccountFailure {
    let message = format!("Account vault error: {error}");
    match error {
        VaultError::Unavailable
        | VaultError::Locked
        | VaultError::Denied
        | VaultError::Busy
        | VaultError::Io
        | VaultError::OutcomeUnknown => AccountFailure::Transient(message),
        _ => AccountFailure::Other(message),
    }
}

fn same_tokens(a: &Tokens, b: &Tokens) -> bool {
    a.access_token == b.access_token
        && a.refresh_token == b.refresh_token
        && a.id_token == b.id_token
        && a.expires_at == b.expires_at
}

#[cfg(test)]
#[path = "accounts/test_store.rs"]
pub(crate) mod test_store;

#[cfg(test)]
pub(crate) fn test_data_store() -> Arc<dyn DataStore> {
    Arc::new(test_store::MemoryDataStore::new())
}

#[cfg(test)]
#[path = "accounts/tests.rs"]
mod tests;
