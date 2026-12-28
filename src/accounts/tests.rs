use super::*;
use crate::{Identity, Profile, Tokens};
use rcode_vault_contract::VaultFuture;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct MemoryVault {
    state: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    value: Option<Vec<u8>>,
    unknown_after_commit: bool,
    unknown_without_commit: bool,
    fail_writes: usize,
    block_next: Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>,
}

impl Vault for MemoryVault {
    fn get<'a>(&'a self, _key: &'a VaultKey) -> VaultFuture<'a, Option<VaultValue>> {
        Box::pin(async move {
            self.state.lock().unwrap().value.as_ref()
                .map(|bytes| VaultValue::new(bytes.clone())).transpose()
        })
    }

    fn put<'a>(&'a self, _key: &'a VaultKey, value: VaultValue) -> VaultFuture<'a, ()> {
        Box::pin(async move {
            let gate = self.state.lock().unwrap().block_next.take();
            if let Some((entered, release)) = gate {
                let _ = entered.send(());
                let _ = release.await;
            }
            let mut state = self.state.lock().unwrap();
            if state.fail_writes > 0 {
                state.fail_writes -= 1;
                return Err(VaultError::Unavailable);
            }
            if std::mem::take(&mut state.unknown_without_commit) {
                return Err(VaultError::OutcomeUnknown);
            }
            state.value = Some(value.expose().to_vec());
            if std::mem::take(&mut state.unknown_after_commit) {
                Err(VaultError::OutcomeUnknown)
            } else {
                Ok(())
            }
        })
    }

    fn delete<'a>(&'a self, _key: &'a VaultKey) -> VaultFuture<'a, bool> {
        Box::pin(async move { Ok(self.state.lock().unwrap().value.take().is_some()) })
    }

    fn get_or_create<'a>(&'a self, _key: &'a VaultKey, candidate: VaultValue) -> VaultFuture<'a, VaultValue> {
        Box::pin(async move {
            let mut state = self.state.lock().unwrap();
            match &state.value {
                Some(bytes) => VaultValue::new(bytes.clone()),
                None => {
                    state.value = Some(candidate.expose().to_vec());
                    Ok(candidate)
                }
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

fn accounts(vault: Arc<MemoryVault>) -> Accounts {
    let mut accounts = Accounts::new(vault, reqwest::Client::new());
    accounts.lock_dir = Some(std::env::temp_dir().join(format!("rcode-codex-test-{}", uuid::Uuid::new_v4())));
    accounts
}

impl Accounts {
    async fn upsert(&self, credential: Credential, expected: Option<&str>) -> Result<String> {
        let generation = self.capture_generation().await?;
        self.upsert_fenced(credential, expected, generation, Arc::new(Mutex::new(CommitGate::Pending))).await
    }
}

#[tokio::test]
async fn persistence_reauthorization_and_collision() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let host = accounts.host_id().await.unwrap();
    let first = fixture("first");
    let second = fixture("second");
    let occupied = identity::provider_id(&second.registration, 0);
    let mut index = accounts.load().await.unwrap().unwrap();
    index.accounts.insert(occupied.clone(), Entry {
        registration: first.registration.clone(),
        credential: Some(first.clone()),
        pending: None,
        revision: 0,
    });
    accounts.save(&index).await.unwrap();
    let second_id = accounts.upsert(second.clone(), None).await.unwrap();
    assert_ne!(second_id, occupied);
    assert_eq!(second_id, identity::provider_id(&second.registration, 1));
    assert_eq!(accounts.upsert(second.clone(), Some(&second_id)).await.unwrap(), second_id);
    assert!(accounts.upsert(first, Some(&second_id)).await.is_err());
    let restored = Accounts { lock_dir: accounts.lock_dir.clone(), ..Accounts::new(vault, reqwest::Client::new()) };
    assert_eq!(restored.host_id().await.unwrap(), host);
    assert_eq!(restored.list().await.unwrap().len(), 2);
    assert_eq!(restored.credential(&second_id, false).await.unwrap().tokens.access_token.as_str(), "fixture-access");
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn uncertain_commit_is_read_back_and_concurrent_updates_are_serialized() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    vault.state.lock().unwrap().unknown_after_commit = true;
    let host = accounts.host_id().await.unwrap();
    assert_eq!(accounts.host_id().await.unwrap(), host);
    let a = accounts.clone();
    let b = accounts.clone();
    let (first, second) = tokio::join!(
        a.upsert(fixture("first"), None),
        b.upsert(fixture("second"), None),
    );
    let first = match first { Ok(id) => id, Err(_) => accounts.upsert(fixture("first"), None).await.unwrap() };
    let second = match second { Ok(id) => id, Err(_) => accounts.upsert(fixture("second"), None).await.unwrap() };
    assert_ne!(first, second);
    assert_eq!(accounts.list().await.unwrap().len(), 2);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn uncertain_uncommitted_write_is_not_reported_as_success() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let host = accounts.host_id().await.unwrap();
    vault.state.lock().unwrap().unknown_without_commit = true;
    assert!(accounts.upsert(fixture("first"), None).await.is_err());
    assert_eq!(accounts.host_id().await.unwrap(), host);
    assert!(accounts.list().await.unwrap().is_empty());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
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
    assert_eq!(current.tokens.refresh_token.as_deref(), Some("fixture-refresh-rotated-rotated"));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn failed_rotation_cannot_reuse_old_refresh_token() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let result = accounts.credential_with(&id, true, |_, _| async {
        Err(auth::RefreshError::Uncertain("Rotation outcome is unknown".to_string()))
    }).await;
    assert!(result.is_err());
    assert!(accounts.credential(&id, false).await.is_err());
    assert!(!accounts.list().await.unwrap()[0].2);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn unchanged_refresh_preserves_old_credential() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let result = accounts.credential_with(&id, true, |_, _| async {
        Err(auth::RefreshError::Unchanged("Not sent".to_string()))
    }).await;
    assert!(result.is_err());
    assert_eq!(accounts.credential(&id, false).await.unwrap().tokens.refresh_token.as_deref(), Some("fixture-refresh"));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn logout_fences_delayed_authorization_and_cancel_gate() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let generation = accounts.capture_generation().await.unwrap();
    {
        let mut index = accounts.load().await.unwrap().unwrap();
        index.accounts.get_mut(&id).unwrap().credential = None;
        accounts.save(&index).await.unwrap();
    }
    assert!(!accounts.logout(&id).await.unwrap());
    let gate = Arc::new(Mutex::new(CommitGate::Pending));
    assert!(accounts.upsert_fenced(fixture("first"), Some(&id), generation, gate).await.is_err());
    let generation = accounts.capture_generation().await.unwrap();
    let gate = Arc::new(Mutex::new(CommitGate::Cancelled));
    assert!(accounts.upsert_fenced(fixture("first"), Some(&id), generation, gate).await.is_err());
    assert!(!accounts.list().await.unwrap()[0].2);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn different_device_clients_do_not_share_registration() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let mut first = fixture("user");
    first.registration.profile = Profile::Device;
    first.registration.identity.workspace = Some("workspace".into());
    let mut second = first.clone();
    second.registration.client_id = "other-client".into();
    let a = accounts.upsert(first, None).await.unwrap();
    let b = accounts.upsert(second, None).await.unwrap();
    assert_ne!(a, b);
    assert_eq!(accounts.list().await.unwrap().len(), 2);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn seal_rejects_new_workers() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    accounts.seal();
    accounts.drain().await;
    assert!(accounts.host_id().await.is_err());
}

#[tokio::test]
async fn pending_rotated_tokens_are_quarantined_in_vault() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault);
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let result = accounts.credential_with_verifier(&id, true, |_, mut old| async move {
        old.tokens.refresh_token = Some("rotated-pending".into());
        Err(auth::RefreshError::Pending(old.tokens.clone(), "Verification unavailable".into()))
    }, |_, _, tokens| async move {
        Err(auth::RefreshError::Pending(tokens, "Verification unavailable".into()))
    }).await;
    assert!(result.is_err());
    let index = accounts.load().await.unwrap().unwrap();
    let entry = &index.accounts[&id];
    assert!(entry.credential.is_none());
    assert_eq!(entry.pending.as_ref().unwrap().refresh_token.as_deref(), Some("rotated-pending"));
    let listed = accounts.list_with_status().await.unwrap();
    assert!(!listed[0].2 && listed[0].3);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn drain_waits_for_cancelled_callers_worker() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let worker_accounts = accounts.clone();
    let task = tokio::spawn(async move {
        worker_accounts.credential_with(&id, true, |_, old| async move {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
            Ok(old)
        }).await
    });
    entered_rx.await.unwrap();
    task.abort();
    accounts.seal();
    let _ = release_tx.send(());
    accounts.drain().await;
    assert!(accounts.host_id().await.is_err());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn replacement_survives_bounded_vault_failure_in_memory() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let failing_vault = vault.clone();
    let result = accounts.credential_with(&id, true, move |_, mut old| async move {
        old.tokens.refresh_token = Some("new-refresh".into());
        failing_vault.state.lock().unwrap().fail_writes = 1;
        Ok(old)
    }).await;
    assert!(result.is_err());
    assert!(!accounts.list().await.unwrap()[0].2);
    let recovered = accounts.credential(&id, false).await.unwrap();
    assert_eq!(recovered.tokens.refresh_token.as_deref(), Some("new-refresh"));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn mutation_notifier_signals_refresh_and_not_reads() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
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
    accounts.credential_with(&id, true, |_, old| async move { Ok(old) }).await.unwrap();
    assert!(notifications.load(Ordering::SeqCst) >= before + 2);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn cancelled_caller_cannot_release_lock_before_vault_write_settles() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let mut index = accounts.load().await.unwrap().unwrap();
    index.accounts.get_mut(&id).unwrap().credential = None;
    accounts.save(&index).await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    vault.state.lock().unwrap().block_next = Some((entered_tx, release_rx));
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
    assert!(entries.iter().any(|(entry_id, _, active)| entry_id == &second_id && *active));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn independent_account_mutation_does_not_discard_quarantined_rotation() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let first = accounts.upsert(fixture("first"), None).await.unwrap();
    let other = accounts.upsert(fixture("second"), None).await.unwrap();
    let failing_vault = vault.clone();
    assert!(accounts.credential_with(&first, true, move |_, mut old| async move {
        old.tokens.refresh_token = Some("retained-rotation".into());
        failing_vault.state.lock().unwrap().fail_writes = 1;
        Ok(old)
    }).await.is_err());
    accounts.upsert(fixture("second"), Some(&other)).await.unwrap();
    accounts.recover_pending().await.unwrap();
    let recovered = accounts.credential(&first, false).await.unwrap();
    assert_eq!(recovered.tokens.refresh_token.as_deref(), Some("retained-rotation"));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn concurrent_forced_refresh_reuses_newer_revision() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (previous, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let rotate = |calls: Arc<AtomicUsize>| move |_: reqwest::Client, mut old: Credential| async move {
        calls.fetch_add(1, Ordering::SeqCst);
        old.tokens.refresh_token = Some("rotated".into());
        Ok(old)
    };
    let verify = |_: reqwest::Client, _: Registration, _: Tokens| async move {
        Err(auth::RefreshError::Uncertain("Unexpected verification".into()))
    };
    let (a, b) = tokio::join!(
        accounts.snapshot_with_verifier(&id, true, Some((revision, previous.clone())), rotate(calls.clone()), verify),
        accounts.snapshot_with_verifier(&id, true, Some((revision, previous.clone())), rotate(calls.clone()), verify),
    );
    let (_, revision_a) = a.unwrap();
    let (_, revision_b) = b.unwrap();
    assert_eq!(revision_a, revision_b);
    assert_ne!(revision_a, revision);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn reconciliation_recovers_persisted_pending_accounts_independently() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let good = accounts.upsert(fixture("good"), None).await.unwrap();
    let bad = accounts.upsert(fixture("bad"), None).await.unwrap();
    let mut index = accounts.load().await.unwrap().unwrap();
    for id in [&good, &bad] {
        let entry = index.accounts.get_mut(id).unwrap();
        entry.pending = Some(entry.credential.take().unwrap().tokens.clone());
    }
    accounts.save(&index).await.unwrap();
    let restored = Accounts { lock_dir: accounts.lock_dir.clone(), ..Accounts::new(vault, reqwest::Client::new()) };
    let result = restored.recover_pending_with(|_, registration, tokens| async move {
        if registration.identity.subject == "bad" {
            Err(auth::RefreshError::Pending(tokens, "Keys unavailable".to_string()))
        } else {
            Ok(Credential { registration, tokens })
        }
    }).await;
    assert!(result.is_err());
    let list = restored.list().await.unwrap();
    assert!(list.iter().any(|(id, _, active)| id == &good && *active));
    assert!(list.iter().any(|(id, _, active)| id == &bad && !active));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn unchanged_refresh_revision_does_not_masquerade_as_replacement() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let (previous, revision) = accounts.credential_snapshot(&id).await.unwrap();
    assert!(accounts.credential_with(&id, true, |_, _| async {
        Err(auth::RefreshError::Unchanged("Not sent".into()))
    }).await.is_err());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let result = accounts.snapshot_with_verifier(&id, true, Some((revision, previous)), move |_, mut old| async move {
        count.fetch_add(1, Ordering::SeqCst);
        old.tokens.access_token = "new-access".into();
        Ok(old)
    }, |_, _, _| async { Err(auth::RefreshError::Uncertain("Unexpected verification".into())) }).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(result.0.tokens.access_token.as_str(), "new-access");
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn missing_refresh_token_is_classified_as_reauthorization() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let mut credential = fixture("first");
    credential.tokens.refresh_token = None;
    let id = accounts.upsert(credential, None).await.unwrap();
    let (previous, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let result = accounts.refresh_if_revision(&id, revision, &previous).await;
    assert!(matches!(result, Err(AccountFailure::Reauthorization(_))));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn removing_active_account_revokes_and_fences_prior_writers_and_snapshots() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let first = fixture("first");
    let id = accounts.upsert(first.clone(), None).await.unwrap();
    let other = accounts.upsert(fixture("second"), None).await.unwrap();
    for _ in 0..3 {
        accounts.credential_with(&id, true, |_, old| async move { Ok(old) }).await.unwrap();
    }
    let (prior, revision) = accounts.credential_snapshot(&id).await.unwrap();
    let generation = accounts.capture_generation().await.unwrap();
    let revoked = Arc::new(Mutex::new(Vec::new()));
    let captured = revoked.clone();
    assert!(accounts.end_account_with(&id, true, move |_, credential| {
        let captured = captured.clone();
        async move {
            captured.lock().unwrap().push(credential.tokens.refresh_token.clone());
            Ok(())
        }
    }).await.unwrap());
    assert_eq!(revoked.lock().unwrap().as_slice(), &[Some("fixture-refresh".to_string())]);
    assert!(accounts.list().await.unwrap().iter().all(|(entry, _, _)| entry != &id));
    assert!(accounts.list().await.unwrap().iter().any(|(entry, _, active)| entry == &other && *active));
    assert!(accounts.upsert_fenced(first.clone(), Some(&id), generation, Arc::new(Mutex::new(CommitGate::Pending))).await.is_err());
    let recreated = accounts.upsert(first, None).await.unwrap();
    assert_eq!(recreated, id);
    assert!(!accounts.check_revision(&id, revision, &prior.registration).await.unwrap());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn removing_signed_out_last_account_advances_generation() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let mut index = accounts.load().await.unwrap().unwrap();
    index.accounts.get_mut(&id).unwrap().credential = None;
    accounts.save(&index).await.unwrap();
    let before = accounts.capture_generation().await.unwrap();
    let host = accounts.host_id().await.unwrap();
    assert!(accounts.remove(&id).await.unwrap());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    assert!(accounts.capture_generation().await.unwrap() > before);
    assert_eq!(accounts.host_id().await.unwrap(), host);
    assert!(accounts.remove(&id).await.is_err());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn remove_prefers_quarantined_rotation_and_clears_local_state_when_revoke_fails() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let failing_vault = vault.clone();
    assert!(accounts.credential_with(&id, true, move |_, mut old| async move {
        old.tokens.refresh_token = Some("replacement".into());
        failing_vault.state.lock().unwrap().fail_writes = 1;
        Ok(old)
    }).await.is_err());
    let status = accounts.list_with_status().await.unwrap();
    assert!(!status[0].2 && status[0].3);
    let attempted = Arc::new(Mutex::new(Vec::new()));
    let captured = attempted.clone();
    assert!(!accounts.end_account_with(&id, true, move |_, credential| {
        let captured = captured.clone();
        async move {
            captured.lock().unwrap().push(credential.tokens.refresh_token.clone());
            Err("Revocation unavailable".into())
        }
    }).await.unwrap());
    assert!(attempted.lock().unwrap().iter().all(|token| token.as_deref() == Some("replacement")));
    assert!(!attempted.lock().unwrap().is_empty());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    assert!(accounts.workers.state.lock().unwrap().quarantine.is_empty());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn removal_waits_for_refresh_and_blocks_late_credential_writers() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let generation = accounts.capture_generation().await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let refresh_accounts = accounts.clone();
    let refresh_id = id.clone();
    let refresh = tokio::spawn(async move {
        refresh_accounts.credential_with(&refresh_id, true, |_, mut old| async move {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
            old.tokens.refresh_token = Some("rotated".into());
            Ok(old)
        }).await
    });
    entered_rx.await.unwrap();
    let remove_accounts = accounts.clone();
    let remove_id = id.clone();
    let mut removal = tokio::spawn(async move {
        remove_accounts.end_account_with(&remove_id, true, |_, credential| async move {
            assert_eq!(credential.tokens.refresh_token.as_deref(), Some("rotated"));
            Ok(())
        }).await
    });
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut removal).await.is_err());
    release_tx.send(()).unwrap();
    assert!(refresh.await.unwrap().is_ok());
    assert!(removal.await.unwrap().unwrap());
    assert!(accounts.upsert_fenced(fixture("first"), Some(&id), generation, Arc::new(Mutex::new(CommitGate::Pending))).await.is_err());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn verified_refresh_updates_profile_metadata_without_changing_identity() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let updated = accounts.credential_with(&id, true, |_, mut old| async move {
        old.registration.identity.display_name = Some("New name".into());
        old.registration.identity.workspace_name = Some("New workspace".into());
        old.registration.identity.email = Some("new@example.invalid".into());
        Ok(old)
    }).await.unwrap();
    let listed = accounts.list_with_status().await.unwrap();
    assert_eq!(listed[0].0, id);
    assert_eq!(listed[0].1.identity.display_name.as_deref(), Some("New name"));
    assert_eq!(listed[0].1.identity.workspace_name.as_deref(), Some("New workspace"));
    assert_eq!(updated.registration.identity.email.as_deref(), Some("new@example.invalid"));
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn legacy_account_identity_without_profile_labels_remains_readable() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let id = accounts.upsert(fixture("first"), None).await.unwrap();
    let index = accounts.load().await.unwrap().unwrap();
    let mut document = serde_json::to_value(index).unwrap();
    let entry = &mut document["accounts"][&id];
    for path in ["/registration/identity", "/credential/registration/identity"] {
        let object = entry.pointer_mut(path).unwrap().as_object_mut().unwrap();
        object.remove("display_name");
        object.remove("workspace_name");
    }
    vault.state.lock().unwrap().value = Some(serde_json::to_vec(&document).unwrap());
    let listed = accounts.list_with_status().await.unwrap();
    assert_eq!(listed[0].0, id);
    assert!(listed[0].2 && !listed[0].3);
    assert!(listed[0].1.identity.display_name.is_none());
    assert!(listed[0].1.identity.workspace_name.is_none());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn removing_active_account_without_revocable_token_succeeds() {
    let accounts = accounts(Arc::new(MemoryVault::default()));
    let mut credential = fixture("first");
    credential.tokens.refresh_token = None;
    let id = accounts.upsert(credential, None).await.unwrap();
    assert!(accounts.remove(&id).await.unwrap());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}

#[tokio::test]
async fn removal_reads_back_an_uncertain_committed_write() {
    let vault = Arc::new(MemoryVault::default());
    let accounts = accounts(vault.clone());
    let mut credential = fixture("first");
    credential.tokens.refresh_token = None;
    let id = accounts.upsert(credential, None).await.unwrap();
    vault.state.lock().unwrap().unknown_after_commit = true;
    assert!(accounts.remove(&id).await.unwrap());
    assert!(accounts.list_with_status().await.unwrap().is_empty());
    std::fs::remove_dir_all(accounts.lock_dir.unwrap()).unwrap();
}
