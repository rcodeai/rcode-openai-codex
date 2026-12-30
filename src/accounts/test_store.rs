use super::*;
use rcode_core::{CoreError, CoreResult, Scope};
use rcode_protocol::{
    DataCommit, DataEntry, DataRoot, SessionDataAccess, SessionDataCapability, SessionId,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

type StoreKey = (String, String, String);

#[derive(Default)]
struct MemoryState {
    entries: BTreeMap<StoreKey, DataEntry>,
    fail_set: bool,
    fail_set_after: Option<usize>,
    fail_set_after_commit: bool,
    durability_fail_next: bool,
    block_set: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    )>,
}

pub(crate) struct MemoryDataStore {
    state: Mutex<MemoryState>,
}

impl MemoryDataStore {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(MemoryState::default()),
        }
    }

    fn scope_owner(scope: DataScope) -> &'static str {
        match scope {
            DataScope::Shared => "shared",
            DataScope::Local => "local",
        }
    }

    fn store_key(scope: DataScope, namespace: &DataNamespace, key: &str) -> StoreKey {
        (
            Self::scope_owner(scope).to_string(),
            namespace.as_str().to_string(),
            key.to_string(),
        )
    }

    pub(crate) fn entry(
        &self,
        scope: DataScope,
        namespace: &str,
        key: &str,
    ) -> Option<DataEntry> {
        let state = self.state.lock().unwrap();
        state
            .entries
            .get(&(
                Self::scope_owner(scope).to_string(),
                namespace.to_string(),
                key.to_string(),
            ))
            .cloned()
    }

    pub(crate) fn seed(
        &self,
        scope: DataScope,
        namespace: &str,
        key: &str,
        value: Value,
        revision: u64,
    ) {
        let mut state = self.state.lock().unwrap();
        state.entries.insert(
            (
                Self::scope_owner(scope).to_string(),
                namespace.to_string(),
                key.to_string(),
            ),
            DataEntry { value, revision },
        );
    }

    pub(crate) fn set_fail_set(&self, fail: bool) {
        self.state.lock().unwrap().fail_set = fail;
    }

    pub(crate) fn set_fail_set_after_commit(&self, fail: bool) {
        self.state.lock().unwrap().fail_set_after_commit = fail;
    }

    pub(crate) fn set_fail_set_after(&self, successes: usize) {
        self.state.lock().unwrap().fail_set_after = Some(successes);
    }

    pub(crate) fn set_durability_fail_next(&self, fail: bool) {
        self.state.lock().unwrap().durability_fail_next = fail;
    }

    pub(crate) fn block_next_set(
        &self,
        entered: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.state.lock().unwrap().block_set = Some((entered, release));
    }
}

fn store_error(message: &str) -> CoreError {
    CoreError::External {
        extension: "data_store".to_string(),
        message: message.to_string(),
    }
}

#[async_trait::async_trait]
impl DataStore for MemoryDataStore {
    fn data_root(&self) -> CoreResult<DataRoot> {
        DataRoot::new(std::env::temp_dir().join("rcode-codex-test-data-root"))
    }

    async fn extension_dir(&self, _scope: DataScope, extension: &str) -> CoreResult<PathBuf> {
        Ok(self.data_root()?.path().join(extension))
    }

    async fn get(
        &self,
        scope: DataScope,
        namespace: &DataNamespace,
        key: &str,
    ) -> CoreResult<Option<DataEntry>> {
        let state = self.state.lock().unwrap();
        Ok(state
            .entries
            .get(&Self::store_key(scope, namespace, key))
            .cloned())
    }

    async fn contains(
        &self,
        scope: DataScope,
        namespace: &DataNamespace,
        key: &str,
    ) -> CoreResult<bool> {
        let state = self.state.lock().unwrap();
        Ok(state
            .entries
            .contains_key(&Self::store_key(scope, namespace, key)))
    }

    async fn keys(&self, scope: DataScope, namespace: &DataNamespace) -> CoreResult<Vec<String>> {
        let state = self.state.lock().unwrap();
        let scope_name = Self::scope_owner(scope).to_string();
        let namespace_name = namespace.as_str().to_string();
        let mut keys: Vec<String> = state
            .entries
            .keys()
            .filter(|(entry_scope, entry_namespace, _)| {
                *entry_scope == scope_name && *entry_namespace == namespace_name
            })
            .map(|(_, _, key)| key.clone())
            .collect();
        keys.sort();
        Ok(keys)
    }

    async fn set(
        &self,
        scope: DataScope,
        namespace: &DataNamespace,
        key: &str,
        expectation: DataExpectation,
        value: Value,
    ) -> CoreResult<DataMutationOutcome> {
        let gate = self.state.lock().unwrap().block_set.take();
        if let Some((entered, release)) = gate {
            let _ = entered.send(());
            let _ = release.await;
        }
        let mut state = self.state.lock().unwrap();
        if state.fail_set {
            return Err(store_error("injected set failure"));
        }
        let store_key = Self::store_key(scope, namespace, key);
        let current = state.entries.get(&store_key).cloned();
        let allowed = match expectation {
            DataExpectation::Any => true,
            DataExpectation::Absent => current.is_none(),
            DataExpectation::Revision(revision) => {
                current.as_ref().map(|entry| entry.revision) == Some(revision)
            }
        };
        if !allowed {
            return Ok(DataMutationOutcome::Conflict { current });
        }
        if let Some(remaining) = state.fail_set_after {
            if remaining == 0 {
                state.fail_set_after = None;
                return Err(store_error("injected set failure after successes"));
            }
            state.fail_set_after = Some(remaining - 1);
        }
        let revision = match &current {
            Some(entry) => entry.revision.checked_add(1).ok_or_else(|| {
                CoreError::LimitExceeded {
                    resource: "data revision".to_string(),
                    limit: usize::MAX,
                }
            })?,
            None => 1,
        };
        let entry = DataEntry { value, revision };
        state.entries.insert(store_key, entry.clone());
        let commit = DataCommit {
            applied: DataApplied::Set(entry),
        };
        if std::mem::take(&mut state.durability_fail_next) {
            return Ok(DataMutationOutcome::CommittedDurabilityFailure {
                commit,
                source: store_error("injected durability failure"),
            });
        }
        if std::mem::take(&mut state.fail_set_after_commit) {
            return Err(store_error("injected post-commit failure"));
        }
        Ok(DataMutationOutcome::Applied(commit))
    }

    async fn remove(
        &self,
        scope: DataScope,
        namespace: &DataNamespace,
        key: &str,
        expectation: DataExpectation,
    ) -> CoreResult<DataMutationOutcome> {
        let mut state = self.state.lock().unwrap();
        if state.fail_set {
            return Err(store_error("injected set failure"));
        }
        let store_key = Self::store_key(scope, namespace, key);
        let current = state.entries.get(&store_key).cloned();
        let allowed = match expectation {
            DataExpectation::Any => current.is_some(),
            DataExpectation::Absent => current.is_none(),
            DataExpectation::Revision(revision) => {
                current.as_ref().map(|entry| entry.revision) == Some(revision)
            }
        };
        if !allowed {
            return Ok(if expectation == DataExpectation::Any && current.is_none() {
                DataMutationOutcome::Unchanged
            } else {
                DataMutationOutcome::Conflict { current }
            });
        }
        let Some(_) = current else {
            return Ok(DataMutationOutcome::Unchanged);
        };
        state.entries.remove(&store_key);
        Ok(DataMutationOutcome::Applied(DataCommit {
            applied: DataApplied::Removed,
        }))
    }

    async fn clear(
        &self,
        scope: DataScope,
        namespace: &DataNamespace,
    ) -> CoreResult<DataMutationOutcome> {
        let mut state = self.state.lock().unwrap();
        if state.fail_set {
            return Err(store_error("injected set failure"));
        }
        let scope_name = Self::scope_owner(scope).to_string();
        let namespace_name = namespace.as_str().to_string();
        let before = state.entries.len();
        state.entries.retain(|(entry_scope, entry_namespace, _), _| {
            !(*entry_scope == scope_name && *entry_namespace == namespace_name)
        });
        let removed = before - state.entries.len();
        if removed == 0 {
            Ok(DataMutationOutcome::Unchanged)
        } else {
            Ok(DataMutationOutcome::Applied(DataCommit {
                applied: DataApplied::Cleared { removed },
            }))
        }
    }

    fn current_session_data(&self, _scope: &Scope) -> CoreResult<Arc<dyn SessionDataCapability>> {
        Err(store_error("session data is unsupported by the test store"))
    }

    async fn open_session_data(
        &self,
        _scope: &Scope,
        _session_id: &SessionId,
    ) -> CoreResult<Box<dyn SessionDataAccess>> {
        Err(store_error("session data is unsupported by the test store"))
    }
}
