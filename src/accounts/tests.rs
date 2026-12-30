use super::*;
use crate::{Identity, Profile, Tokens};
use rcode_vault_contract::VaultFuture;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Default)]
struct MemoryVault {
    state: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    values: BTreeMap<(String, String), Vec<u8>>,
    unknown_after_commit: bool,
    unknown_before_commit: bool,
    fail_writes: usize,
    fail_gets: bool,
    unavailable: bool,
    block_next: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
}

impl MemoryVault {
    fn key(key: &VaultKey) -> (String, String) {
        (key.namespace().to_string(), key.name().to_string())
    }

    fn set_value(&self, namespace: &str, name: &str, bytes: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .values
            .insert((namespace.to_string(), name.to_string()), bytes);
    }

    fn remove_value(&self, namespace: &str, name: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .values
            .remove(&(namespace.to_string(), name.to_string()))
    }

    fn value(&self, namespace: &str, name: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .values
            .get(&(namespace.to_string(), name.to_string()))
            .cloned()
    }

    fn keys(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().values.keys().cloned().collect()
    }

    fn set_unavailable(&self, unavailable: bool) {
        self.state.lock().unwrap().unavailable = unavailable;
    }
}

impl Vault for MemoryVault {
    fn get<'a>(&'a self, key: &'a VaultKey) -> VaultFuture<'a, Option<VaultValue>> {
        Box::pin(async move {
            let state = self.state.lock().unwrap();
            if state.unavailable || state.fail_gets {
                return Err(VaultError::Unavailable);
            }
            state
                .values
                .get(&Self::key(key))
                .map(|bytes| VaultValue::new(bytes.clone()))
                .transpose()
        })
    }

    fn put<'a>(&'a self, key: &'a VaultKey, value: VaultValue) -> VaultFuture<'a, ()> {
        Box::pin(async move {
            let gate = self.state.lock().unwrap().block_next.take();
            if let Some((entered, release)) = gate {
                let _ = entered.send(());
                let _ = release.await;
            }
            let mut state = self.state.lock().unwrap();
            if state.unavailable {
                return Err(VaultError::Unavailable);
            }
            if state.fail_writes > 0 {
                state.fail_writes -= 1;
                return Err(VaultError::Unavailable);
            }
            if std::mem::take(&mut state.unknown_before_commit) {
                return Err(VaultError::OutcomeUnknown);
            }
            state
                .values
                .insert(Self::key(key), value.expose().to_vec());
            if std::mem::take(&mut state.unknown_after_commit) {
                Err(VaultError::OutcomeUnknown)
            } else {
                Ok(())
            }
        })
    }

    fn delete<'a>(&'a self, key: &'a VaultKey) -> VaultFuture<'a, bool> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            if state.unavailable {
                return Err(VaultError::Unavailable);
            }
            Ok(state.values.remove(&Self::key(key)).is_some())
        })
    }

    fn get_or_create<'a>(
        &'a self,
        key: &'a VaultKey,
        candidate: VaultValue,
    ) -> VaultFuture<'a, VaultValue> {
        Box::pin(async move {
            let gate = self.state.lock().unwrap().block_next.take();
            if let Some((entered, release)) = gate {
                let _ = entered.send(());
                let _ = release.await;
            }
            let mut state = self.state.lock().unwrap();
            if state.unavailable {
                return Err(VaultError::Unavailable);
            }
            if state.fail_writes > 0 {
                state.fail_writes -= 1;
                return Err(VaultError::Unavailable);
            }
            if std::mem::take(&mut state.unknown_before_commit) {
                return Err(VaultError::OutcomeUnknown);
            }
            if let Some(bytes) = state.values.get(&Self::key(key)) {
                return VaultValue::new(bytes.clone());
            }
            let bytes = candidate.expose().to_vec();
            state.values.insert(Self::key(key), bytes.clone());
            let stored = VaultValue::new(bytes)?;
            if std::mem::take(&mut state.unknown_after_commit) {
                Err(VaultError::OutcomeUnknown)
            } else {
                Ok(stored)
            }
        })
    }
}

fn fixture(subject: &str) -> Credential {
    Credential {
        registration: Registration {
            profile: Profile::Siwc,
            client_id: "client".into(),
            identity: Identity {
                issuer: "issuer".into(),
                subject: subject.into(),
                workspace: None,
                email: None,
                plan: None,
                display_name: None,
                workspace_name: None,
            },
        },
        tokens: Tokens {
            access_token: "fixture-access".into(),
            refresh_token: Some("fixture-refresh".into()),
            id_token: None,
            expires_at: i64::MAX,
        },
    }
}

fn lock_dir() -> PathBuf {
    std::env::temp_dir().join(format!("rcode-codex-test-{}", uuid::Uuid::new_v4()))
}

fn accounts_with_store(vault: Arc<MemoryVault>) -> (Accounts, Arc<test_store::MemoryDataStore>) {
    let store = Arc::new(test_store::MemoryDataStore::new());
    let mut accounts = Accounts::new(vault, reqwest::Client::new(), Some(store.clone()));
    accounts.lock_dir = Some(lock_dir());
    (accounts, store)
}

fn accounts(vault: Arc<MemoryVault>) -> Accounts {
    accounts_with_store(vault).0
}

fn restored(vault: Arc<MemoryVault>, store: Arc<test_store::MemoryDataStore>, dir: PathBuf) -> Accounts {
    let mut accounts = Accounts::new(vault, reqwest::Client::new(), Some(store));
    accounts.lock_dir = Some(dir);
    accounts
}

fn cleanup(accounts: &Accounts) {
    if let Some(dir) = &accounts.lock_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
}

impl Accounts {
    async fn upsert(&self, credential: Credential, expected: Option<&str>) -> Result<String> {
        let generation = self.capture_generation().await?;
        self.upsert_fenced(
            credential,
            expected,
            generation,
            Arc::new(Mutex::new(CommitGate::Pending)),
        )
        .await
    }
}

async fn index(accounts: &Accounts) -> Index {
    accounts
        .load_index()
        .await
        .unwrap()
        .expect("account index")
        .0
}

async fn update_index(accounts: &Accounts, mutate: impl FnOnce(&mut Index)) {
    let (mut index, revision) = accounts.load_index().await.unwrap().unwrap();
    mutate(&mut index);
    accounts.save_index(&index, Some(revision)).await.unwrap();
}

async fn active_slot(accounts: &Accounts, id: &str) -> SlotRef {
    index(accounts)
        .await
        .accounts
        .get(id)
        .unwrap()
        .active
        .clone()
        .unwrap()
}

fn index_entry(store: &test_store::MemoryDataStore) -> Option<rcode_protocol::DataEntry> {
    store.entry(DataScope::Local, INDEX_NAMESPACE, INDEX_KEY)
}

#[tokio::test]
async fn persistence_reauthorization_and_collision() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let host = accounts.host_id().await.unwrap();
    let first = fixture("first");
    let second = fixture("second");
    let occupied = identity::provider_id(&second.registration, 0);
    update_index(&accounts, |index| {
        index.accounts.insert(
            occupied.clone(),
            Entry {
                registration: first.registration.clone(),
                counter: 0,
                revision: 0,
                active: None,
                pending: None,
            },
        );
    })
    .await;
    let second_id = accounts.upsert(second.clone(), None).await.unwrap();
    assert_ne!(second_id, occupied);
    assert_eq!(second_id, identity::provider_id(&second.registration, 1));
    assert_eq!(
        accounts.upsert(second.clone(), Some(&second_id)).await.unwrap(),
        second_id
    );
    assert!(accounts.upsert(first, Some(&second_id)).await.is_err());
    let restored = restored(vault, store, accounts.lock_dir.clone().unwrap());
    assert_eq!(restored.host_id().await.unwrap(), host);
    assert_eq!(restored.list().await.unwrap().len(), 2);
    assert_eq!(
        restored
            .credential(&second_id, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    cleanup(&accounts);
}

#[tokio::test]
async fn durability_failure_is_not_reported_as_success_and_preserves_state() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    store.set_durability_fail_next(true);
    assert!(accounts.host_id().await.is_err());
    let host = accounts.host_id().await.unwrap();
    assert_eq!(accounts.host_id().await.unwrap(), host);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await.slot;
    let old_revision = index(&accounts).await.accounts[&id].revision;
    store.set_durability_fail_next(true);
    assert!(accounts.upsert(fixture("first"), Some(&id)).await.is_err());
    let current = index(&accounts).await;
    assert_eq!(current.accounts[&id].revision, old_revision);
    assert_eq!(current.accounts[&id].active.as_ref().unwrap().slot, old_slot);
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_some());
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    store.set_durability_fail_next(true);
    assert!(accounts.logout(&id).await.is_err());
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_some());
    let current = index(&accounts).await;
    assert!(current.accounts[&id].active.is_none());
    assert!(current
        .journal
        .cleanup
        .iter()
        .any(|entry| entry.slot == old_slot));
    accounts.recover_pending().await.unwrap();
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_none());
    assert!(index(&accounts).await.journal.cleanup.is_empty());
    let a = accounts.clone();
    let b = accounts.clone();
    let (first, second) = tokio::join!(
        a.upsert(fixture("another"), None),
        b.upsert(fixture("second"), None),
    );
    let first = match first {
        Ok(id) => id,
        Err(_) => accounts.upsert(fixture("another"), None).await.unwrap(),
    };
    let second = match second {
        Ok(id) => id,
        Err(_) => accounts.upsert(fixture("second"), None).await.unwrap(),
    };
    assert_ne!(first, second);
    cleanup(&accounts);
}

#[tokio::test]
async fn uncertain_uncommitted_write_is_not_reported_as_success() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let host = accounts.host_id().await.unwrap();
    store.set_fail_set(true);
    assert!(accounts.upsert(fixture("first"), None).await.is_err());
    store.set_fail_set(false);
    assert_eq!(accounts.host_id().await.unwrap(), host);
    assert!(accounts.list().await.unwrap().is_empty());
    cleanup(&accounts);
}

#[tokio::test]
async fn rotation_is_persisted_before_another_refresh() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let first = accounts.clone();
    let second = accounts.clone();
    let rotate = |_: reqwest::Client, mut old: Credential| async move {
        let previous = old.tokens.refresh_token.as_ref().unwrap().clone();
        old.tokens.refresh_token = Some(format!("{previous}-rotated"));
        Ok(old)
    };
    let (a, b) = tokio::join!(
        first.credential_with(&id, true, rotate),
        second.credential_with(&id, true, rotate),
    );
    let a = a.unwrap().tokens.refresh_token.clone().unwrap();
    let b = b.unwrap().tokens.refresh_token.clone().unwrap();
    assert_ne!(a, b);
    let current = accounts.credential(&id, false).await.unwrap();
    assert_eq!(
        current.tokens.refresh_token.as_deref(),
        Some("fixture-refresh-rotated-rotated")
    );
    cleanup(&accounts);
}

#[tokio::test]
async fn failed_rotation_cannot_reuse_old_refresh_token() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await.slot;
    let result = accounts
        .credential_with(&id, true, |_, _| async {
            Err(auth::RefreshError::Uncertain(
                "Rotation outcome is unknown".to_string(),
            ))
        })
        .await;
    assert!(result.is_err());
    assert!(accounts.credential(&id, false).await.is_err());
    assert!(!accounts.list().await.unwrap()[0].2);
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_none());
    assert!(index(&accounts).await.accounts[&id].active.is_none());
    cleanup(&accounts);
}

#[tokio::test]
async fn unchanged_refresh_preserves_old_credential() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await.slot;
    let result = accounts
        .credential_with(&id, true, |_, _| async {
            Err(auth::RefreshError::Unchanged("Not sent".to_string()))
        })
        .await;
    assert!(result.is_err());
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .refresh_token
            .as_deref(),
        Some("fixture-refresh")
    );
    assert_eq!(active_slot(&accounts, &id).await.slot, old_slot);
    cleanup(&accounts);
}

#[tokio::test]
async fn logout_fences_delayed_authorization_and_cancel_gate() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let generation = accounts.capture_generation().await.unwrap();
    update_index(&accounts, |index| {
        let entry = index.accounts.get_mut(&id).unwrap();
        entry.active = None;
        entry.pending = None;
    })
    .await;
    assert!(!accounts.logout(&id).await.unwrap());
    let gate = Arc::new(Mutex::new(CommitGate::Pending));
    assert!(accounts
        .upsert_fenced(fixture("first"), Some(&id), generation, gate)
        .await
        .is_err());
    let generation = accounts.capture_generation().await.unwrap();
    let gate = Arc::new(Mutex::new(CommitGate::Cancelled));
    assert!(accounts
        .upsert_fenced(fixture("first"), Some(&id), generation, gate)
        .await
        .is_err());
    assert!(!accounts.list().await.unwrap()[0].2);
    cleanup(&accounts);
}

#[tokio::test]
async fn different_device_clients_do_not_share_registration() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let mut first = fixture("user");
    first.registration.profile = Profile::Device;
    first.registration.identity.workspace = Some("workspace".into());
    let mut second = first.clone();
    second.registration.client_id = "other-client".into();
    let a = accounts.upsert(first, None).await.unwrap();
    let b = accounts.upsert(second, None).await.unwrap();
    assert_ne!(a, b);
    assert_eq!(accounts.list().await.unwrap().len(), 2);
    cleanup(&accounts);
}

#[tokio::test]
async fn seal_rejects_new_workers() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    accounts.seal();
    accounts.drain().await;
    assert!(accounts.host_id().await.is_err());
    cleanup(&accounts);
}

#[tokio::test]
async fn pending_rotated_tokens_are_quarantined_in_vault() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let result = accounts
        .credential_with_verifier(
            &id,
            true,
            |_, mut old| async move {
                old.tokens.refresh_token = Some("rotated-pending".into());
                Err(auth::RefreshError::Pending(
                    old.tokens.clone(),
                    "Verification unavailable".into(),
                ))
            },
            |_, _, tokens| async move {
                Err(auth::RefreshError::Pending(
                    tokens,
                    "Verification unavailable".into(),
                ))
            },
        )
        .await;
    assert!(result.is_err());
    let current = index(&accounts).await;
    let entry = &current.accounts[&id];
    assert!(entry.active.is_none());
    let pending = entry.pending.as_ref().unwrap();
    assert_eq!(pending.version, SLOT_VERSION);
    assert_eq!(pending.expires_at, i64::MAX);
    let pending_value = vault.value(VAULT_NAMESPACE, &pending.slot).unwrap();
    let pending_json: serde_json::Value = serde_json::from_slice(&pending_value).unwrap();
    assert_eq!(pending_json["access_token"], "fixture-access");
    assert_eq!(pending_json["refresh_token"], "rotated-pending");
    assert!(pending_json.get("version").is_none());
    assert!(pending_json.get("expires_at").is_none());
    let stored = index_entry(&store).unwrap().value.to_string();
    assert!(!stored.contains("rotated-pending"));
    assert!(!stored.contains("fixture-access"));
    let listed = accounts.list_entries().await.unwrap();
    assert_eq!(listed[0].status, AccountStatus::Pending);
    assert!(listed[0].pending);
    cleanup(&accounts);
}

#[tokio::test]
async fn drain_waits_for_cancelled_callers_worker() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let worker_accounts = accounts.clone();
    let task = tokio::spawn(async move {
        worker_accounts
            .credential_with(&id, true, |_, old| async move {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
                Ok(old)
            })
            .await
    });
    entered_rx.await.unwrap();
    task.abort();
    accounts.seal();
    let _ = release_tx.send(());
    accounts.drain().await;
    assert!(accounts.host_id().await.is_err());
    cleanup(&accounts);
}

#[tokio::test]
async fn failed_replacement_slot_write_invalidates_old_credential() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let failing_vault = vault.clone();
    let result = accounts
        .credential_with(&id, true, move |_, mut old| async move {
            old.tokens.refresh_token = Some("new-refresh".into());
            failing_vault.state.lock().unwrap().fail_writes = 1;
            Ok(old)
        })
        .await;
    assert!(result.is_err());
    assert!(!accounts.list().await.unwrap()[0].2);
    assert!(accounts.credential(&id, false).await.is_err());
    let current = index(&accounts).await;
    assert!(current.accounts[&id].active.is_none());
    assert!(current.accounts[&id].pending.is_none());
    cleanup(&accounts);
}

#[tokio::test]
async fn mutation_notifier_signals_refresh_and_not_reads() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let notifications = Arc::new(AtomicUsize::new(0));
    let signal = notifications.clone();
    accounts.set_mutation_notifier(Arc::new(move || {
        signal.fetch_add(1, Ordering::SeqCst);
    }));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let before = notifications.load(Ordering::SeqCst);
    assert!(before >= 2);
    accounts.list().await.unwrap();
    assert_eq!(notifications.load(Ordering::SeqCst), before);
    accounts
        .credential_with(&id, true, |_, old| async move { Ok(old) })
        .await
        .unwrap();
    assert!(notifications.load(Ordering::SeqCst) >= before + 2);
    cleanup(&accounts);
}

#[tokio::test]
async fn cancelled_caller_cannot_release_lock_before_index_write_settles() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    update_index(&accounts, |index| {
        let entry = index.accounts.get_mut(&id).unwrap();
        entry.active = None;
        entry.pending = None;
    })
    .await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    store.block_next_set(entered_tx, release_rx);
    let first_accounts = accounts.clone();
    let first_id = id.clone();
    let mut first = tokio::spawn(async move { first_accounts.logout(&first_id).await });
    entered_rx.await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut first).await.is_err());
    first.abort();
    let second_accounts = accounts.clone();
    let mut second = tokio::spawn(async move { second_accounts.upsert(fixture("second"), None).await });
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut second).await.is_err());
    release_tx.send(()).unwrap();
    let second_id = second.await.unwrap().unwrap();
    let entries = accounts.list().await.unwrap();
    assert!(entries.iter().any(|(entry_id, _, active)| entry_id == &id && !active));
    assert!(entries
        .iter()
        .any(|(entry_id, _, active)| entry_id == &second_id && *active));
    cleanup(&accounts);
}

#[tokio::test]
async fn independent_account_mutation_does_not_discard_pending_rotation() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let first = accounts.upsert(fixture("first"), None).await.unwrap();
    let other = accounts.upsert(fixture("second"), None).await.unwrap();
    let result = accounts
        .credential_with_verifier(
            &first,
            true,
            |_, mut old| async move {
                old.tokens.refresh_token = Some("retained-rotation".into());
                Err(auth::RefreshError::Pending(
                    old.tokens,
                    "Verification unavailable".into(),
                ))
            },
            |_, _, tokens| async move {
                Err(auth::RefreshError::Pending(
                    tokens,
                    "Verification unavailable".into(),
                ))
            },
        )
        .await;
    assert!(result.is_err());
    accounts
        .upsert(fixture("second"), Some(&other))
        .await
        .unwrap();
    accounts
        .recover_pending_with(|_, registration, tokens| async move {
            Ok(Credential {
                registration,
                tokens,
            })
        })
        .await
        .unwrap();
    let recovered = accounts.credential(&first, false).await.unwrap();
    assert_eq!(
        recovered.tokens.refresh_token.as_deref(),
        Some("retained-rotation")
    );
    cleanup(&accounts);
}

#[tokio::test]
async fn concurrent_forced_refresh_reuses_newer_revision() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (previous, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let rotate = |calls: Arc<AtomicUsize>| {
        move |_: reqwest::Client, mut old: Credential| async move {
            calls.fetch_add(1, Ordering::SeqCst);
            old.tokens.refresh_token = Some("rotated".into());
            Ok(old)
        }
    };
    let verify = |_: reqwest::Client, _: Registration, _: Tokens| async move {
        Err(auth::RefreshError::Uncertain(
            "Unexpected verification".into(),
        ))
    };
    let (a, b) = tokio::join!(
        accounts.snapshot_with_verifier(
            &id,
            true,
            Some((revision, previous.clone())),
            rotate(calls.clone()),
            verify
        ),
        accounts.snapshot_with_verifier(
            &id,
            true,
            Some((revision, previous.clone())),
            rotate(calls.clone()),
            verify
        ),
    );
    let (_, revision_a) = a.unwrap();
    let (_, revision_b) = b.unwrap();
    assert_eq!(revision_a, revision_b);
    assert_ne!(revision_a, revision);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    cleanup(&accounts);
}

#[tokio::test]
async fn reconciliation_recovers_persisted_pending_accounts_independently() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let good = accounts.upsert(fixture("good"), None).await.unwrap();
    let bad = accounts.upsert(fixture("bad"), None).await.unwrap();
    for id in [&good, &bad] {
        let result = accounts
            .credential_with_verifier(
                id,
                true,
                |_, mut old| async move {
                    old.tokens.refresh_token = Some(format!(
                        "{}-pending",
                        old.tokens.refresh_token.as_deref().unwrap_or("")
                    ));
                    Err(auth::RefreshError::Pending(
                        old.tokens,
                        "Verification unavailable".into(),
                    ))
                },
                |_, _, tokens| async move {
                    Err(auth::RefreshError::Pending(
                        tokens,
                        "Verification unavailable".into(),
                    ))
                },
            )
            .await;
        assert!(result.is_err());
    }
    let restored = restored(vault, store, accounts.lock_dir.clone().unwrap());
    let result = restored
        .recover_pending_with(|_, registration, tokens| async move {
            if registration.identity.subject == "bad" {
                Err(auth::RefreshError::Pending(
                    tokens,
                    "Keys unavailable".to_string(),
                ))
            } else {
                Ok(Credential {
                    registration,
                    tokens,
                })
            }
        })
        .await;
    assert!(result.is_err());
    let list = restored.list().await.unwrap();
    assert!(list.iter().any(|(id, _, active)| id == &good && *active));
    assert!(list.iter().any(|(id, _, active)| id == &bad && !active));
    let entries = restored.list_entries().await.unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry.id == bad && entry.status == AccountStatus::Pending));
    drop(accounts);
    cleanup(&restored);
}

#[tokio::test]
async fn unchanged_refresh_revision_does_not_masquerade_as_replacement() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (previous, revision) = accounts.credential_snapshot(&id).await.unwrap();
    assert!(accounts
        .credential_with(&id, true, |_, _| async {
            Err(auth::RefreshError::Unchanged("Not sent".into()))
        })
        .await
        .is_err());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let result = accounts
        .snapshot_with_verifier(
            &id,
            true,
            Some((revision, previous)),
            move |_, mut old| async move {
                count.fetch_add(1, Ordering::SeqCst);
                old.tokens.access_token = "new-access".into();
                Ok(old)
            },
            |_, _, _| async {
                Err(auth::RefreshError::Uncertain(
                    "Unexpected verification".into(),
                ))
            },
        )
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(result.0.tokens.access_token.as_str(), "new-access");
    cleanup(&accounts);
}

#[tokio::test]
async fn missing_refresh_token_is_classified_as_reauthorization() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let mut credential = fixture("first");
    credential.tokens.refresh_token = None;
    let id = accounts.upsert(credential, None).await.unwrap();
    let (previous, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let result = accounts.refresh_if_revision(&id, revision, &previous).await;
    assert!(matches!(result, Err(AccountFailure::Reauthorization(_))));
    cleanup(&accounts);
}

#[tokio::test]
async fn removing_active_account_revokes_and_fences_prior_writers_and_snapshots() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let first = fixture("first");
    let id = accounts.upsert(first.clone(), None).await.unwrap();
    let other = accounts.upsert(fixture("second"), None).await.unwrap();
    for _ in 0..3 {
        accounts
            .credential_with(&id, true, |_, old| async move { Ok(old) })
            .await
            .unwrap();
    }
    let (prior, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let generation = accounts.capture_generation().await.unwrap();
    let revoked = Arc::new(Mutex::new(Vec::new()));
    let captured = revoked.clone();
    assert!(accounts
        .end_account_with(&id, true, move |_, credential| {
            let captured = captured.clone();
            async move {
                captured
                    .lock()
                    .unwrap()
                    .push(credential.tokens.refresh_token.clone());
                Ok(())
            }
        })
        .await
        .unwrap());
    assert_eq!(
        revoked.lock().unwrap().as_slice(),
        &[Some("fixture-refresh".to_string())]
    );
    assert!(accounts.list().await.unwrap().iter().all(|(entry, _, _)| entry != &id));
    assert!(accounts
        .list()
        .await
        .unwrap()
        .iter()
        .any(|(entry, _, active)| entry == &other && *active));
    assert!(accounts
        .upsert_fenced(
            first.clone(),
            Some(&id),
            generation,
            Arc::new(Mutex::new(CommitGate::Pending))
        )
        .await
        .is_err());
    let recreated = accounts.upsert(first, None).await.unwrap();
    assert_eq!(recreated, id);
    assert!(!accounts
        .check_revision(&id, revision, &prior.registration)
        .await
        .unwrap());
    cleanup(&accounts);
}

#[tokio::test]
async fn removing_signed_out_last_account_advances_generation() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    update_index(&accounts, |index| {
        let entry = index.accounts.get_mut(&id).unwrap();
        entry.active = None;
        entry.pending = None;
    })
    .await;
    let before = accounts.capture_generation().await.unwrap();
    let host = accounts.host_id().await.unwrap();
    assert!(accounts.remove(&id).await.unwrap());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    assert!(accounts.capture_generation().await.unwrap() > before);
    assert_eq!(accounts.host_id().await.unwrap(), host);
    assert!(accounts.remove(&id).await.is_err());
    cleanup(&accounts);
}

#[tokio::test]
async fn remove_prefers_pending_rotation_and_clears_local_state_when_revoke_fails() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let result = accounts
        .credential_with_verifier(
            &id,
            true,
            |_, mut old| async move {
                old.tokens.refresh_token = Some("replacement".into());
                Err(auth::RefreshError::Pending(
                    old.tokens,
                    "Verification unavailable".into(),
                ))
            },
            |_, _, tokens| async move {
                Err(auth::RefreshError::Pending(
                    tokens,
                    "Verification unavailable".into(),
                ))
            },
        )
        .await;
    assert!(result.is_err());
    let status = accounts.list_entries().await.unwrap();
    assert_eq!(status[0].status, AccountStatus::Pending);
    let attempted = Arc::new(Mutex::new(Vec::new()));
    let captured = attempted.clone();
    assert!(!accounts
        .end_account_with(&id, true, move |_, credential| {
            let captured = captured.clone();
            async move {
                captured
                    .lock()
                    .unwrap()
                    .push(credential.tokens.refresh_token.clone());
                Err("Revocation unavailable".into())
            }
        })
        .await
        .unwrap());
    assert!(attempted
        .lock()
        .unwrap()
        .iter()
        .all(|token| token.as_deref() == Some("replacement")));
    assert!(!attempted.lock().unwrap().is_empty());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    let current = index(&accounts).await;
    assert!(!current.accounts.contains_key(&id));
    assert!(current.journal.cleanup.is_empty());
    cleanup(&accounts);
}

#[tokio::test]
async fn removal_waits_for_refresh_and_blocks_late_credential_writers() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let generation = accounts.capture_generation().await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let refresh_accounts = accounts.clone();
    let refresh_id = id.clone();
    let refresh = tokio::spawn(async move {
        refresh_accounts
            .credential_with(&refresh_id, true, |_, mut old| async move {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
                old.tokens.refresh_token = Some("rotated".into());
                Ok(old)
            })
            .await
    });
    entered_rx.await.unwrap();
    let remove_accounts = accounts.clone();
    let remove_id = id.clone();
    let mut removal = tokio::spawn(async move {
        remove_accounts
            .end_account_with(&remove_id, true, |_, credential| async move {
                assert_eq!(credential.tokens.refresh_token.as_deref(), Some("rotated"));
                Ok(())
            })
            .await
    });
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut removal).await.is_err());
    release_tx.send(()).unwrap();
    assert!(refresh.await.unwrap().is_ok());
    assert!(removal.await.unwrap().unwrap());
    assert!(accounts
        .upsert_fenced(
            fixture("first"),
            Some(&id),
            generation,
            Arc::new(Mutex::new(CommitGate::Pending))
        )
        .await
        .is_err());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    cleanup(&accounts);
}

#[tokio::test]
async fn verified_refresh_updates_profile_metadata_without_changing_identity() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let updated = accounts
        .credential_with(&id, true, |_, mut old| async move {
            old.registration.identity.display_name = Some("New name".into());
            old.registration.identity.workspace_name = Some("New workspace".into());
            old.registration.identity.email = Some("new@example.invalid".into());
            Ok(old)
        })
        .await
        .unwrap();
    let listed = accounts.list_with_status().await.unwrap();
    assert_eq!(listed[0].0, id);
    assert_eq!(listed[0].1.identity.display_name.as_deref(), Some("New name"));
    assert_eq!(
        listed[0].1.identity.workspace_name.as_deref(),
        Some("New workspace")
    );
    assert_eq!(
        updated.registration.identity.email.as_deref(),
        Some("new@example.invalid")
    );
    cleanup(&accounts);
}

#[tokio::test]
async fn legacy_account_identity_without_profile_labels_remains_readable() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let entry = index_entry(&store).unwrap();
    let mut document = entry.value;
    let account = &mut document["accounts"][&id];
    let object = account
        .pointer_mut("/registration/identity")
        .unwrap()
        .as_object_mut()
        .unwrap();
    object.remove("display_name");
    object.remove("workspace_name");
    store.seed(
        DataScope::Local,
        INDEX_NAMESPACE,
        INDEX_KEY,
        document,
        entry.revision,
    );
    let listed = accounts.list_with_status().await.unwrap();
    assert_eq!(listed[0].0, id);
    assert!(listed[0].2 && !listed[0].3);
    assert!(listed[0].1.identity.display_name.is_none());
    assert!(listed[0].1.identity.workspace_name.is_none());
    cleanup(&accounts);
}

#[tokio::test]
async fn removing_active_account_without_revocable_token_succeeds() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let mut credential = fixture("first");
    credential.tokens.refresh_token = None;
    let id = accounts.upsert(credential, None).await.unwrap();
    assert!(accounts.remove(&id).await.unwrap());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    cleanup(&accounts);
}

#[tokio::test]
async fn removal_reads_back_an_uncertain_committed_write() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let mut credential = fixture("first");
    credential.tokens.refresh_token = None;
    let id = accounts.upsert(credential, None).await.unwrap();
    store.set_fail_set_after_commit(true);
    assert!(accounts.remove(&id).await.unwrap());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    cleanup(&accounts);
}

#[tokio::test]
async fn index_is_nonsecret_local_datastore_and_vault_holds_only_token_slots() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let entry = index_entry(&store).expect("local data store index");
    assert_eq!(
        entry.value.get("version").and_then(Value::as_u64),
        Some(INDEX_VERSION as u64)
    );
    let index_text = entry.value.to_string();
    assert!(!index_text.contains(INDEX_NAMESPACE));
    assert!(index_text.contains(&id));
    assert!(!index_text.contains("fixture-access"));
    assert!(!index_text.contains("fixture-refresh"));
    let account = &entry.value["accounts"][&id];
    assert_eq!(account["registration"]["client_id"], "client");
    assert_eq!(account["counter"], 0);
    assert_eq!(account["active"]["version"], SLOT_VERSION);
    assert_eq!(account["active"]["expires_at"], i64::MAX);
    assert!(index_text.contains("\"expires_at\":"));
    let old_slot = account["active"]["slot"].as_str().unwrap().to_string();
    let mut slot_keys: Vec<String> = vault
        .keys()
        .into_iter()
        .filter(|(namespace, _)| namespace == VAULT_NAMESPACE)
        .map(|(_, name)| name)
        .collect();
    slot_keys.sort();
    assert!(slot_keys.contains(&BINDING_KEY_NAME.to_string()));
    assert!(slot_keys.contains(&old_slot));
    let binding_key = vault.value(VAULT_NAMESPACE, BINDING_KEY_NAME).unwrap();
    assert_eq!(binding_key.len(), 32);
    for (_, name) in vault.keys() {
        let value = vault.value(VAULT_NAMESPACE, &name).unwrap();
        if name == BINDING_KEY_NAME {
            continue;
        }
        let parsed: serde_json::Value = serde_json::from_slice(&value).unwrap();
        assert!(parsed.get("access_token").is_some());
        assert!(parsed.get("refresh_token").is_some());
        assert!(parsed.get("version").is_none());
        assert!(parsed.get("expires_at").is_none());
        assert!(parsed.get("tokens").is_none());
        assert!(parsed.get("registration").is_none());
        assert!(parsed.get("identity").is_none());
        assert!(parsed.get("account").is_none());
        let text = String::from_utf8_lossy(&value);
        assert!(!text.contains("fixture-issuer"));
        assert!(!text.contains("client"));
        assert!(!text.contains("expires_at"));
        assert!(!text.contains("version"));
    }
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    let new_id = accounts
        .credential_with(&id, true, |_, mut old| async move {
            old.tokens.access_token = "fresh-access".into();
            old.tokens.refresh_token = Some("fresh-refresh".into());
            Ok(old)
        })
        .await
        .unwrap();
    assert_eq!(new_id.tokens.access_token, "fresh-access");
    let current = index(&accounts).await;
    let new_slot = current.accounts[&id].active.as_ref().unwrap().slot.clone();
    assert_ne!(new_slot, old_slot);
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &new_slot).is_some());
    cleanup(&accounts);
}

#[tokio::test]
async fn unknown_and_old_index_versions_fail_closed() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let _ = accounts.upsert(fixture("first"), None).await.unwrap();
    let entry = index_entry(&store).unwrap();
    let mut old = entry.value;
    old["version"] = Value::from(1u64);
    store.seed(
        DataScope::Local,
        INDEX_NAMESPACE,
        INDEX_KEY,
        old.clone(),
        entry.revision + 1,
    );
    assert!(accounts.list().await.is_err());
    assert!(accounts.credential_snapshot("codex-00000000").await.is_err());
    assert_eq!(index_entry(&store).unwrap().value, old);
    let mut newer = old;
    newer["version"] = Value::from(INDEX_VERSION + 1);
    store.seed(
        DataScope::Local,
        INDEX_NAMESPACE,
        INDEX_KEY,
        newer.clone(),
        entry.revision + 2,
    );
    assert!(accounts.list().await.is_err());
    assert_eq!(index_entry(&store).unwrap().value, newer);
    cleanup(&accounts);
}

#[tokio::test]
async fn binding_tampering_and_missing_slot_block_dispatch_without_mutation() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let slot = active_slot(&accounts, &id).await;
    update_index(&accounts, |index| {
        let binding = &mut index.accounts.get_mut(&id).unwrap().active.as_mut().unwrap().binding;
        *binding = "0".repeat(64);
    })
    .await;
    let tampered = index(&accounts).await;
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::MissingSecret
    );
    assert!(!accounts.list().await.unwrap()[0].2);
    assert!(matches!(
        accounts.credential_snapshot(&id).await,
        Err(AccountFailure::Reauthorization(_))
    ));
    assert!(!accounts
        .check_revision(&id, tampered.accounts[&id].revision, &tampered.accounts[&id].registration)
        .await
        .unwrap());
    assert!(vault.value(VAULT_NAMESPACE, &slot.slot).is_some());
    assert_eq!(index(&accounts).await.accounts[&id].registration.identity.subject, "first");
    vault.remove_value(VAULT_NAMESPACE, &slot.slot);
    update_index(&accounts, |index| {
        let binding = &mut index.accounts.get_mut(&id).unwrap().active.as_mut().unwrap().binding;
        *binding = slot.binding.clone();
    })
    .await;
    let pinned = index(&accounts).await;
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::MissingSecret
    );
    assert!(matches!(
        accounts.credential_snapshot(&id).await,
        Err(AccountFailure::Reauthorization(_))
    ));
    assert!(index(&accounts).await.accounts[&id].active.is_some());
    assert_eq!(index(&accounts).await.accounts[&id].revision, pinned.accounts[&id].revision);
    cleanup(&accounts);
}

#[tokio::test]
async fn public_slot_metadata_is_authenticated_and_version_checked() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let original = active_slot(&accounts, &id).await;
    assert_eq!(original.version, SLOT_VERSION);
    assert_eq!(original.expires_at, i64::MAX);
    update_index(&accounts, |index| {
        index
            .accounts
            .get_mut(&id)
            .unwrap()
            .active
            .as_mut()
            .unwrap()
            .expires_at = original.expires_at - 1;
    })
    .await;
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::MissingSecret
    );
    assert!(matches!(
        accounts.credential_snapshot(&id).await,
        Err(AccountFailure::Reauthorization(_))
    ));
    assert!(index(&accounts).await.accounts[&id].active.is_some());
    update_index(&accounts, |index| {
        let active = index.accounts.get_mut(&id).unwrap().active.as_mut().unwrap();
        active.expires_at = original.expires_at;
    })
    .await;
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    let (mut bad, revision) = accounts.load_index().await.unwrap().unwrap();
    bad.accounts.get_mut(&id).unwrap().active.as_mut().unwrap().version = SLOT_VERSION + 1;
    assert!(accounts.save_index(&bad, Some(revision)).await.is_err());
    let entry = index_entry(&store).unwrap();
    let mut document = entry.value;
    document["accounts"][&id]["active"]["version"] = Value::from(SLOT_VERSION + 1);
    store.seed(
        DataScope::Local,
        INDEX_NAMESPACE,
        INDEX_KEY,
        document,
        entry.revision + 1,
    );
    assert!(accounts.list().await.is_err());
    cleanup(&accounts);
}

#[tokio::test]
async fn unverified_journal_and_unverified_slot_ref_never_delete_slots() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let orphan = "slot-00000000000000000000000000000003";
    let victim = "slot-00000000000000000000000000000004";
    let payload = serde_json::to_vec(&serde_json::json!({"access_token": "secret"})).unwrap();
    vault.set_value(VAULT_NAMESPACE, orphan, payload.clone());
    vault.set_value(VAULT_NAMESPACE, victim, payload.clone());
    let key = accounts.load_binding_key(false).await.unwrap();
    let orphan_entry = journal_slot(&key, orphan);
    let (mut draft, revision) = accounts.load_index().await.unwrap().unwrap();
    draft.accounts.get_mut(&id).unwrap().active = None;
    draft.journal.cleanup.push(orphan_entry.clone());
    draft.journal.cleanup.push(JournalSlot {
        slot: victim.to_string(),
        binding: orphan_entry.binding,
    });
    let _ = accounts.save_index(&draft, Some(revision)).await.unwrap();
    accounts.recover_pending().await.unwrap();
    assert!(vault.value(VAULT_NAMESPACE, orphan).is_none());
    assert!(vault.value(VAULT_NAMESPACE, victim).is_some());
    assert!(index(&accounts).await.journal.cleanup.is_empty());

    let same = accounts
        .upsert(fixture("first"), Some(&id))
        .await
        .unwrap();
    assert_eq!(same, id);
    let victim2 = "slot-00000000000000000000000000000005";
    vault.set_value(VAULT_NAMESPACE, victim2, payload);
    update_index(&accounts, |index| {
        index.accounts.get_mut(&id).unwrap().active.as_mut().unwrap().slot =
            victim2.to_string();
    })
    .await;
    assert!(!accounts.logout(&id).await.unwrap());
    let current = index(&accounts).await;
    assert!(current.accounts[&id].active.is_none());
    assert!(current
        .journal
        .cleanup
        .iter()
        .all(|entry| entry.slot.as_str() != victim2));
    assert!(vault.value(VAULT_NAMESPACE, victim2).is_some());
    cleanup(&accounts);
}

#[tokio::test]
async fn missing_binding_key_fails_closed_without_overwrite() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    vault.remove_value(VAULT_NAMESPACE, BINDING_KEY_NAME);
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::MissingSecret
    );
    assert!(matches!(
        accounts.credential_snapshot(&id).await,
        Err(AccountFailure::Reauthorization(_))
    ));
    assert!(accounts
        .upsert(fixture("second"), None)
        .await
        .is_err());
    assert!(vault.value(VAULT_NAMESPACE, BINDING_KEY_NAME).is_none());
    assert!(index(&accounts).await.accounts[&id].active.is_some());
    cleanup(&accounts);
}

#[tokio::test]
async fn vault_unavailable_shows_logged_out_and_recovers_without_logout() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let before = index_entry(&store).unwrap().value;
    vault.set_unavailable(true);
    let entries = accounts.list_entries().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, AccountStatus::VaultUnavailable);
    assert!(!entries[0].pending);
    assert!(!accounts.list().await.unwrap()[0].2);
    assert!(matches!(
        accounts.credential_snapshot(&id).await,
        Err(AccountFailure::Transient(_))
    ));
    assert_eq!(index_entry(&store).unwrap().value, before);
    vault.set_unavailable(false);
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::Active
    );
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    vault.set_unavailable(true);
    assert!(!accounts.logout(&id).await.unwrap());
    let after = index(&accounts).await;
    assert!(after.accounts[&id].active.is_none());
    assert!(after.accounts[&id].pending.is_none());
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::SignedOut
    );
    vault.set_unavailable(false);
    accounts
        .recover_pending_with(|_, registration, tokens| async move {
            Ok(Credential {
                registration,
                tokens,
            })
        })
        .await
        .unwrap();
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::SignedOut
    );
    assert!(accounts.credential(&id, false).await.is_err());
    cleanup(&accounts);
}

#[tokio::test]
async fn vault_unavailable_logout_and_remove_defer_authenticated_slot_cleanup() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let first = accounts.upsert(fixture("first"), None).await.unwrap();
    let second = accounts.upsert(fixture("second"), None).await.unwrap();
    let first_slot = active_slot(&accounts, &first).await.slot;
    let second_result = accounts
        .credential_with_verifier(
            &second,
            true,
            |_, mut old| async move {
                old.tokens.refresh_token = Some("pending-refresh".into());
                Err(auth::RefreshError::Pending(
                    old.tokens,
                    "Verification required".into(),
                ))
            },
            |_, _, tokens| async move {
                Err(auth::RefreshError::Pending(
                    tokens,
                    "Verification unavailable".into(),
                ))
            },
        )
        .await;
    assert!(second_result.is_err());
    let pending_second = index(&accounts).await.accounts[&second]
        .pending
        .as_ref()
        .unwrap()
        .slot
        .clone();
    let old_second_slot = index(&accounts)
        .await
        .journal
        .cleanup
        .first()
        .unwrap()
        .slot
        .clone();

    vault.set_unavailable(true);
    assert!(!accounts.logout(&first).await.unwrap());
    assert!(accounts.remove(&second).await.unwrap());
    let locked = index(&accounts).await;
    assert!(locked.accounts.get(&first).is_some_and(|entry| entry.active.is_none()));
    assert!(!locked.accounts.contains_key(&second));
    let first_job = locked
        .journal
        .delayed
        .iter()
        .find(|job| job.slot_ref.slot == first_slot)
        .expect("delayed active cleanup");
    assert_eq!(first_job.purpose, "active");
    let second_job = locked
        .journal
        .delayed
        .iter()
        .find(|job| job.slot_ref.slot == pending_second)
        .expect("delayed pending cleanup");
    assert_eq!(second_job.purpose, "pending");
    assert!(locked
        .journal
        .cleanup
        .iter()
        .any(|entry| entry.slot == old_second_slot));
    assert!(vault.value(VAULT_NAMESPACE, &first_slot).is_some());
    assert!(vault.value(VAULT_NAMESPACE, &pending_second).is_some());
    assert!(vault.value(VAULT_NAMESPACE, &old_second_slot).is_some());

    accounts.recover_pending().await.unwrap();
    assert!(vault.value(VAULT_NAMESPACE, &first_slot).is_some());
    assert!(vault.value(VAULT_NAMESPACE, &pending_second).is_some());
    assert_eq!(index(&accounts).await.journal.delayed.len(), 2);

    vault.set_unavailable(false);
    accounts.recover_pending().await.unwrap();
    let unlocked = index(&accounts).await;
    assert!(unlocked.journal.delayed.is_empty());
    assert!(unlocked.journal.cleanup.is_empty());
    assert!(vault.value(VAULT_NAMESPACE, &first_slot).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &pending_second).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &old_second_slot).is_none());
    assert!(!unlocked.accounts.contains_key(&second));
    let entries = accounts.list_entries().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, first);
    assert_eq!(entries[0].status, AccountStatus::SignedOut);
    let relogin = accounts.upsert(fixture("first"), None).await.unwrap();
    assert_eq!(relogin, first);
    cleanup(&accounts);
}

#[tokio::test]
async fn tampered_delayed_cleanup_record_never_deletes_slot() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let slot = active_slot(&accounts, &id).await.slot;
    vault.set_unavailable(true);
    assert!(!accounts.logout(&id).await.unwrap());
    assert_eq!(index(&accounts).await.journal.delayed.len(), 1);
    update_index(&accounts, |index| {
        let job = &mut index.journal.delayed[0];
        job.registration.identity.subject = "other".into();
    })
    .await;
    vault.set_unavailable(false);
    accounts.recover_pending().await.unwrap();
    assert!(vault.value(VAULT_NAMESPACE, &slot).is_some());
    assert!(index(&accounts).await.journal.delayed.is_empty());
    cleanup(&accounts);
}

#[tokio::test]
async fn journal_recovery_removes_unreferenced_slots_and_clears_markers() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let active = active_slot(&accounts, &id).await.slot;
    let orphan = "slot-00000000000000000000000000000001";
    let cleanup_slot = "slot-00000000000000000000000000000002";
    let payload = serde_json::to_vec(&serde_json::json!({"access_token": "orphan"})).unwrap();
    vault.set_value(VAULT_NAMESPACE, orphan, payload.clone());
    vault.set_value(VAULT_NAMESPACE, cleanup_slot, payload);
    let key = accounts.load_binding_key(false).await.unwrap();
    let (mut draft, revision) = accounts.load_index().await.unwrap().unwrap();
    draft.journal.reserved = Some(journal_slot(&key, orphan));
    draft.journal.cleanup.push(journal_slot(&key, cleanup_slot));
    accounts.save_index(&draft, Some(revision)).await.unwrap();
    accounts.recover_pending().await.unwrap();
    let current = index(&accounts).await;
    assert!(current.journal.reserved.is_none());
    assert!(current.journal.cleanup.is_empty());
    assert!(vault.value(VAULT_NAMESPACE, orphan).is_none());
    assert!(vault.value(VAULT_NAMESPACE, cleanup_slot).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &active).is_some());

    let (mut draft, revision) = accounts.load_index().await.unwrap().unwrap();
    draft.accounts.get_mut(&id).unwrap().active = None;
    draft.journal.held = Some(journal_slot(&key, &active));
    let _ = accounts.save_index(&draft, Some(revision)).await.unwrap();
    accounts.recover_pending().await.unwrap();
    let current = index(&accounts).await;
    assert!(current.journal.held.is_none());
    assert!(vault.value(VAULT_NAMESPACE, &active).is_none());
    assert!(current.accounts[&id].active.is_none());
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::SignedOut
    );
    assert!(accounts.credential(&id, false).await.is_err());
    cleanup(&accounts);
}

#[tokio::test]
async fn failed_slot_write_preserves_active_binding_and_reclaims_orphan() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await;
    let old_revision = index(&accounts).await.accounts[&id].revision;
    vault.state.lock().unwrap().fail_writes = 1;
    let result = accounts.upsert(fixture("first"), Some(&id)).await;
    assert!(result.is_err());
    let current = index(&accounts).await;
    assert_eq!(current.accounts[&id].revision, old_revision);
    assert_eq!(current.accounts[&id].active.as_ref().unwrap().slot, old_slot.slot);
    assert!(current.journal.reserved.is_some());
    assert!(accounts
        .credential(&id, false)
        .await
        .unwrap()
        .tokens
        .access_token
        .as_str()
        == "fixture-access");
    assert!(accounts
        .check_revision(&id, old_revision, &current.accounts[&id].registration)
        .await
        .unwrap());
    let reserved = current.journal.reserved.unwrap().slot;
    accounts
        .recover_pending_with(|_, registration, tokens| async move {
            Ok(Credential {
                registration,
                tokens,
            })
        })
        .await
        .unwrap();
    assert!(index(&accounts).await.journal.reserved.is_none());
    assert!(vault.value(VAULT_NAMESPACE, &reserved).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &old_slot.slot).is_some());
    cleanup(&accounts);
}

#[tokio::test]
async fn pending_promotion_requires_identity_binding_and_keeps_pending_on_mismatch() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let result = accounts
        .credential_with_verifier(
            &id,
            true,
            |_, mut old| async move {
                old.tokens.refresh_token = Some("rotated-pending".into());
                Err(auth::RefreshError::Pending(
                    old.tokens,
                    "Verification required".into(),
                ))
            },
            |_, _, tokens| async move {
                Err(auth::RefreshError::Pending(
                    tokens,
                    "Verification unavailable".into(),
                ))
            },
        )
        .await;
    assert!(result.is_err());
    let pending = index(&accounts).await.accounts[&id].pending.clone().unwrap();
    assert!(index(&accounts).await.accounts[&id].active.is_none());
    let mismatch = accounts
        .credential_with_verifier(
            &id,
            false,
            |_, old| async move { Ok(old) },
            |_, registration, tokens| async move {
                let mut other = registration;
                other.identity.subject = "different".into();
                Ok(Credential {
                    registration: other,
                    tokens,
                })
            },
        )
        .await;
    let Err(message) = mismatch else {
        panic!("mismatched pending identity must be rejected");
    };
    assert!(message.contains("does not match registration"));
    let current = index(&accounts).await;
    assert!(current.accounts[&id].active.is_none());
    assert_eq!(
        current.accounts[&id].pending.as_ref().unwrap().slot,
        pending.slot
    );
    assert_eq!(
        accounts.list_entries().await.unwrap()[0].status,
        AccountStatus::Pending
    );
    let recovered = accounts
        .recover_pending_with(|_, registration, tokens| async move {
            Ok(Credential {
                registration,
                tokens,
            })
        })
        .await;
    assert!(recovered.is_ok());
    let current = index(&accounts).await;
    assert!(current.accounts[&id].active.is_some());
    assert!(current.accounts[&id].pending.is_none());
    assert_eq!(
        current.accounts[&id].active.as_ref().unwrap().slot,
        pending.slot
    );
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .refresh_token
            .as_deref(),
        Some("rotated-pending")
    );
    cleanup(&accounts);
}

#[tokio::test]
async fn refresh_rotation_uses_fresh_slot_and_fences_old_revision() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (prior, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await.slot;
    let new_credential = accounts
        .credential_with(&id, true, |_, mut old| async move {
            old.tokens.access_token = "refreshed-access".into();
            old.tokens.refresh_token = Some("refreshed-refresh".into());
            Ok(old)
        })
        .await
        .unwrap();
    assert_eq!(new_credential.tokens.access_token, "refreshed-access");
    let current = index(&accounts).await;
    let new_revision = current.accounts[&id].revision;
    let new_slot = current.accounts[&id].active.as_ref().unwrap().slot.clone();
    assert_ne!(new_slot, old_slot);
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &new_slot).is_some());
    assert!(accounts
        .check_revision(&id, new_revision, &prior.registration)
        .await
        .unwrap());
    assert!(!accounts
        .check_revision(&id, revision, &prior.registration)
        .await
        .unwrap());
    cleanup(&accounts);
}

#[tokio::test]
async fn failed_switch_commit_preserves_active_binding_and_reclaims_orphan() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, store) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await.slot;
    let old_revision = index(&accounts).await.accounts[&id].revision;
    store.set_fail_set_after(1);
    let result = accounts.upsert(fixture("first"), Some(&id)).await;
    assert!(result.is_err());
    let current = index(&accounts).await;
    let reserved = current.journal.reserved.clone().unwrap().slot;
    assert_eq!(current.accounts[&id].revision, old_revision);
    assert_eq!(current.accounts[&id].active.as_ref().unwrap().slot, old_slot);
    assert!(vault.value(VAULT_NAMESPACE, &reserved).is_some());
    assert_eq!(
        accounts
            .credential(&id, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    let current = index(&accounts).await;
    assert!(current.journal.reserved.is_none());
    assert!(vault.value(VAULT_NAMESPACE, &reserved).is_none());
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_some());
    cleanup(&accounts);
}

#[tokio::test]
async fn uncertain_vault_slot_outcomes_are_read_back_and_fail_closed() {
    let vault = Arc::new(MemoryVault::default());
    let (accounts, _) = accounts_with_store(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let old_slot = active_slot(&accounts, &id).await.slot;
    vault.state.lock().unwrap().unknown_after_commit = true;
    let rotated = accounts
        .credential_with(&id, true, |_, mut old| async move {
            old.tokens.access_token = "uncertain-access".into();
            old.tokens.refresh_token = Some("uncertain-refresh".into());
            Ok(old)
        })
        .await
        .unwrap();
    assert_eq!(rotated.tokens.access_token, "uncertain-access");
    assert!(vault.value(VAULT_NAMESPACE, &old_slot).is_none());
    let id2 = accounts
        .upsert(fixture("second"), None)
        .await
        .unwrap();
    let second_slot = active_slot(&accounts, &id2).await.slot;
    let second_revision = index(&accounts).await.accounts[&id2].revision;
    let second_value = vault.value(VAULT_NAMESPACE, &second_slot).unwrap();
    vault.state.lock().unwrap().unknown_before_commit = true;
    assert!(accounts.upsert(fixture("second"), Some(&id2)).await.is_err());
    assert_eq!(
        index(&accounts).await.accounts[&id2].revision,
        second_revision
    );
    assert_eq!(
        index(&accounts).await.accounts[&id2].active.as_ref().unwrap().slot,
        second_slot
    );
    assert_eq!(
        vault.value(VAULT_NAMESPACE, &second_slot).unwrap(),
        second_value
    );
    assert_eq!(
        accounts
            .credential(&id2, false)
            .await
            .unwrap()
            .tokens
            .access_token,
        "fixture-access"
    );
    cleanup(&accounts);
}

#[tokio::test]
async fn test_data_store_fixture_works_with_accounts() {
    let vault = Arc::new(MemoryVault::default());
    let mut accounts = Accounts::new(vault, reqwest::Client::new(), Some(test_data_store()));
    accounts.lock_dir = Some(lock_dir());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    assert_eq!(accounts.list().await.unwrap().len(), 1);
    assert_eq!(accounts.list().await.unwrap()[0].0, id);
    cleanup(&accounts);
}
