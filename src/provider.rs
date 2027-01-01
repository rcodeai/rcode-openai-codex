use std::collections::{HashSet, VecDeque};
mod quota;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{stream, StreamExt};
use rcode_core::{CoreError, CoreResult, Scope};
use rcode_protocol::{
    FinishReason, InvocationFailureFeedback, LlmEventStream, LlmPromptCacheResponse,
    LlmPromptCacheStream, LlmProvider, LlmRequest, LlmResponse, LlmStreamEvent,
    ModelDiscoveryCapability, NativeContinuationCapability, NativeContinuationDialect,
    PromptCacheBinding, PromptCacheCandidate, PromptCacheContext, PromptCacheStrategy,
    PromptCacheStreamApproval, PromptCacheStreamCandidate, ProviderFailure, ProviderModelInfo,
    ProviderRegistry, ProviderUsageService, ThinkingLevel, UsageLimit, PROVIDER_CONTINUATION_KEY,
};
use serde_json::Value;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{accounts::Accounts, events::Events, request, Credential, Profile, Registration};

const SIWC_RESPONSES: &str = "https://api.openai.com/v1/responses";
const SIWC_MODELS: &str = "https://api.openai.com/v1/models";
const DEVICE_RESPONSES: &str = "https://chatgpt.com/backend-api/codex/responses";
const DEVICE_MODELS: &str = "https://chatgpt.com/backend-api/codex/models";
// ChatGPT's `/backend-api/codex/models` gates models by `minimal_client_version`;
// sending crate version `0.1.0` causes the backend to return an empty `models: []` list.
const CODEX_MODELS_CLIENT_VERSION: &str = "1.0.0";
const DEVICE_USAGE: &str = "https://chatgpt.com/backend-api/wham/usage";
const MAX_USAGE: usize = 1024 * 1024;
const MAX_MODELS: usize = 4 * 1024 * 1024;
const MAX_STREAM: usize = 64 * 1024 * 1024;
const PROMPT_CACHE_VERSION: u32 = 1;
const PROMPT_CACHE_BINDING_DOMAIN: &[u8] = b"rcode-openai-codex\0prompt-cache-binding\0v1";
const PROMPT_CACHE_AFFINITY_BINDING_DOMAIN: &[u8] = b"rcode-openai-codex\0prompt-cache-affinity-binding\0v1";
const PROMPT_CACHE_AFFINITY_DOMAIN: &[u8] = b"rcode-openai-codex\0prompt-cache-affinity\0v1";
const MAX_TURN_STATES: usize = 64;
const MAX_TURN_STATE_BYTES: usize = 4096;

#[derive(Clone, Copy)]
enum Operation<'a> {
    Inference(&'a LlmRequest),
    Models,
    Usage,
}

fn endpoint(profile: Profile, operation: Operation<'_>) -> Option<&'static str> {
    match (profile, operation) {
        (Profile::Siwc, Operation::Inference(_)) => Some(SIWC_RESPONSES),
        (Profile::Siwc, Operation::Models) => Some(SIWC_MODELS),
        (Profile::Siwc, Operation::Usage) => None,
        (Profile::Device | Profile::Oauth, Operation::Inference(_)) => Some(DEVICE_RESPONSES),
        (Profile::Device | Profile::Oauth, Operation::Models) => Some(DEVICE_MODELS),
        (Profile::Device | Profile::Oauth, Operation::Usage) => Some(DEVICE_USAGE),
    }
}

struct Observation {
    service: Arc<dyn ProviderUsageService>,
    epoch: u64,
}

impl Observation {
    fn begin(scope: &Scope, id: &str, identity: &str) -> Option<Self> {
        let service = scope.service::<ProviderRegistry>()?.usage()?;
        let epoch = service.begin_observation(id, identity)?;
        Some(Self { service, epoch })
    }

    fn finish(self, id: &str, identity: &str, active: bool, current: bool, limits: Vec<UsageLimit>, observed_at: std::time::Instant, observed_at_ms: u64) {
        if active && current && !limits.is_empty() {
            self.service.observe(id, identity, self.epoch, observed_at_ms, observed_at, limits);
        }
    }
}

#[derive(Default)]
struct TurnStates {
    entries: VecDeque<([u8; 32], String)>,
}

impl TurnStates {
    fn get(&self, seed: &[u8; 32]) -> Option<String> {
        self.entries.iter().find(|(entry_seed, _)| entry_seed == seed).map(|(_, value)| value.clone())
    }

    fn record_first(&mut self, seed: [u8; 32], value: String) {
        if self.entries.iter().any(|(entry_seed, _)| entry_seed == &seed) {
            return;
        }
        if self.entries.len() >= MAX_TURN_STATES {
            self.entries.pop_front();
        }
        self.entries.push_back((seed, value));
    }
}

fn extract_turn_state(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let mut values = headers.get_all("x-codex-turn-state").iter();
    let raw = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let trimmed = raw.to_str().ok()?.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_TURN_STATE_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    reqwest::header::HeaderValue::from_str(trimmed).ok()?;
    Some(trimmed.to_owned())
}

#[derive(Clone, Copy, Default)]
struct RoutingHeaders<'a> {
    session_id: Option<&'a str>,
    turn_state: Option<&'a str>,
}

struct CachePlan {
    affinity: String,
    candidate: PromptCacheCandidate,
    turn_seed: [u8; 32],
}

fn dialect_tag(profile: Profile) -> &'static str {
    match profile {
        Profile::Siwc => "openai_codex_siwc_responses",
        Profile::Oauth => "openai_codex_oauth_responses",
        Profile::Device => "openai_codex_device_responses",
    }
}

fn hash_field(ctx: &mut ring::digest::Context, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u64).to_be_bytes());
    ctx.update(bytes);
}

fn hex_sha256(digest: ring::digest::Digest) -> String {
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn is_lowercase_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) struct CodexProvider {
    id: String,
    accounts: Arc<Accounts>,
    client: reqwest::Client,
    registration: Registration,
    active: Arc<dyn Fn() -> bool + Send + Sync>,
    continuation_scope: String,
    turn_states: Mutex<TurnStates>,
    #[cfg(test)]
    endpoint_override: Option<String>,
}

fn error(message: &str) -> CoreError {
    CoreError::External { extension: "openai_codex".into(), message: message.into() }
}

fn record(feedback: &Option<Arc<InvocationFailureFeedback>>, failure: ProviderFailure) {
    if let Some(feedback) = feedback { feedback.record(failure); }
}

fn account_error(feedback: &Option<Arc<InvocationFailureFeedback>>, failure: crate::accounts::AccountFailure) -> CoreError {
    use crate::accounts::AccountFailure;
    let (class, message) = match failure {
        AccountFailure::Reauthorization(_) => (ProviderFailure::Other, "Account requires reauthorization"),
        AccountFailure::Transient(_) => (ProviderFailure::Network, "Account service temporarily unavailable"),
        AccountFailure::Other(_) => (ProviderFailure::Other, "Account credential unavailable"),
    };
    record(feedback, class);
    error(message)
}

fn timeout_error(ms: u64) -> CoreError {
    CoreError::Timeout { operation: "OpenAI Codex request".into(), timeout_ms: ms }
}

fn status_failure(response: &reqwest::Response) -> ProviderFailure {
    let retry_after = response.headers().get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()).map(Duration::from_secs);
    ProviderFailure::Http { status: response.status().as_u16(), retry_after }
}

fn valid_model_label(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn row_visible(row: &Value, profile: Profile) -> bool {
    match profile {
        Profile::Siwc => row.get("visibility").and_then(Value::as_str) == Some("list"),
        Profile::Device | Profile::Oauth => row
            .get("visibility")
            .and_then(Value::as_str)
            .is_none_or(|v| v == "list"),
    }
}

fn parse_thinking_levels(value: Option<&Value>) -> Option<Vec<ThinkingLevel>> {
    let entries = value?.as_array()?;
    let mut levels = Vec::new();
    for entry in entries {
        let Some(token) = entry
            .get("effort")
            .and_then(Value::as_str)
            .or_else(|| entry.as_str())
        else {
            continue;
        };
        let Some(level) = ThinkingLevel::parse(token) else {
            continue;
        };
        if !levels.contains(&level) {
            levels.push(level);
        }
    }
    (!levels.is_empty()).then_some(levels)
}

fn parse_vision(value: Option<&Value>) -> Option<bool> {
    let entries = value?.as_array()?;
    let mut saw_string = false;
    let mut has_image = false;
    for entry in entries {
        if let Some(modality) = entry.as_str() {
            saw_string = true;
            if modality == "image" {
                has_image = true;
            }
        }
    }
    saw_string.then_some(has_image)
}

fn model_rows(value: &Value, profile: Profile) -> CoreResult<Vec<ProviderModelInfo>> {
    let rows = value
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(|| error("Malformed model list"))?;
    let mut seen = HashSet::new();
    let mut models = Vec::new();
    for row in rows.iter().filter(|row| row_visible(row, profile)) {
        let id = row
            .get("slug")
            .and_then(Value::as_str)
            .filter(|s| valid_model_label(s))
            .ok_or_else(|| error("Malformed model list"))?;
        if !seen.insert(id.to_owned()) {
            continue;
        }
        models.push(ProviderModelInfo {
            id: id.to_owned(),
            display_name: row
                .get("display_name")
                .and_then(Value::as_str)
                .filter(|s| valid_model_label(s))
                .map(str::to_owned),
            context_window: row
                .get("context_window")
                .and_then(Value::as_u64)
                .filter(|v| *v > 0),
            max_output_tokens: row
                .get("max_output_tokens")
                .and_then(Value::as_u64)
                .filter(|v| *v > 0),
            thinking_levels: parse_thinking_levels(row.get("supported_reasoning_levels")),
            vision: parse_vision(row.get("input_modalities")),
            tool_calling: None,
        });
    }
    Ok(models)
}

fn registration_matches(a: &Registration, b: &Registration) -> bool {
    crate::identity::same_account(a, b) && a.identity.workspace == b.identity.workspace
}

fn binding(id: &str, registration: &Registration) -> String {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [
        "rcode-openai-codex-responses-v1", id,
        match registration.profile { Profile::Siwc => "siwc", Profile::Device => "device", Profile::Oauth => "oauth" },
        &registration.client_id, &registration.identity.issuer, &registration.identity.subject,
    ] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    match &registration.identity.workspace {
        Some(workspace) => { hash.update(&[1]); hash.update(&(workspace.len() as u64).to_be_bytes()); hash.update(workspace.as_bytes()); }
        None => hash.update(&[0]),
    }
    format!("openai-codex-responses:{}", hash.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn admitted(active: &dyn Fn() -> bool, expected: &Registration, actual: &Registration) -> bool {
    active() && registration_matches(expected, actual)
}

impl CodexProvider {
    pub(crate) fn new(id: String, accounts: Arc<Accounts>, client: reqwest::Client, registration: Registration, active: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        let continuation_scope = binding(&id, &registration);
        Self {
            id,
            accounts,
            client,
            registration,
            active,
            continuation_scope,
            turn_states: Mutex::new(TurnStates::default()),
            #[cfg(test)]
            endpoint_override: None,
        }
    }

    #[cfg(test)]
    fn new_with_endpoint(id: String, accounts: Arc<Accounts>, client: reqwest::Client, registration: Registration, active: Arc<dyn Fn() -> bool + Send + Sync>, endpoint_override: String) -> Self {
        let mut provider = Self::new(id, accounts, client, registration, active);
        provider.endpoint_override = Some(endpoint_override);
        provider
    }

    fn resolve_endpoint(&self, profile: Profile, operation: Operation<'_>) -> Option<&str> {
        #[cfg(test)]
        if matches!(operation, Operation::Inference(_) | Operation::Models) {
            if let Some(url) = self.endpoint_override.as_deref() {
                return Some(url);
            }
        }
        endpoint(profile, operation)
    }

    // Spec: UCOD-API-05, PROTO-API-05
    fn plan_prompt_cache(&self, profile: Profile, url: &str, model: &str, cache: &PromptCacheContext) -> CachePlan {
        let mut binding_hash = ring::digest::Context::new(&ring::digest::SHA256);
        binding_hash.update(PROMPT_CACHE_BINDING_DOMAIN);
        for part in [self.id.as_str(), model, dialect_tag(profile), url, self.continuation_scope.as_str(), "policy-v1"] {
            hash_field(&mut binding_hash, part.as_bytes());
        }
        let binding = PromptCacheBinding {
            version: PROMPT_CACHE_VERSION,
            digest: hex_sha256(binding_hash.finish()),
        };

        let mut affinity_binding_hash = ring::digest::Context::new(&ring::digest::SHA256);
        affinity_binding_hash.update(PROMPT_CACHE_AFFINITY_BINDING_DOMAIN);
        for part in [self.id.as_str(), dialect_tag(profile), url, self.continuation_scope.as_str(), "policy-v1"] {
            hash_field(&mut affinity_binding_hash, part.as_bytes());
        }
        let affinity_binding_digest = hex_sha256(affinity_binding_hash.finish());

        let reused = cache.records().iter().find_map(|record| {
            (record.version == PROMPT_CACHE_VERSION && record.binding == binding)
                .then_some(&record.strategy)
                .and_then(|strategy| match strategy {
                    PromptCacheStrategy::OpenaiResponses { affinity } if is_lowercase_sha256(affinity) => Some(affinity.clone()),
                    _ => None,
                })
        });
        let affinity = reused.unwrap_or_else(|| {
            let mut affinity_hash = ring::digest::Context::new(&ring::digest::SHA256);
            affinity_hash.update(PROMPT_CACHE_AFFINITY_DOMAIN);
            affinity_hash.update(cache.opaque_seed());
            affinity_hash.update(&PROMPT_CACHE_VERSION.to_be_bytes());
            affinity_hash.update(affinity_binding_digest.as_bytes());
            hex_sha256(affinity_hash.finish())
        });
        CachePlan {
            affinity: affinity.clone(),
            candidate: PromptCacheCandidate {
                version: PROMPT_CACHE_VERSION,
                binding,
                strategy: PromptCacheStrategy::OpenaiResponses { affinity },
            },
            turn_seed: *cache.opaque_seed(),
        }
    }

    fn builder(url: &str, client: &reqwest::Client, credential: &Credential, operation: Operation<'_>, body: Option<&Value>, routing: RoutingHeaders<'_>) -> CoreResult<reqwest::RequestBuilder> {
        let profile = credential.registration.profile;
        let mut builder = if matches!(operation, Operation::Inference(_)) { client.post(url) } else { client.get(url).timeout(Duration::from_secs(30)) };
        builder = builder.bearer_auth(&credential.tokens.access_token);
        if matches!(operation, Operation::Models) {
            builder = builder.header(reqwest::header::ACCEPT, "application/json");
        }
        if profile.is_codex() {
            let workspace = credential.registration.identity.workspace.as_deref().filter(|s| !s.is_empty())
                .ok_or_else(|| error("Account has no selected workspace"))?;
            builder = builder.header("ChatGPT-Account-Id", workspace).header("originator", "rcode");
            if matches!(operation, Operation::Models) { builder = builder.query(&[("client_version", CODEX_MODELS_CLIENT_VERSION)]); }
            if matches!(operation, Operation::Inference(_)) {
                if let Some(session_id) = routing.session_id {
                    builder = builder.header("session-id", session_id);
                }
                if let Some(turn_state) = routing.turn_state {
                    builder = builder.header("x-codex-turn-state", turn_state);
                }
            }
        }
        if let Some(body) = body { builder = builder.header(reqwest::header::ACCEPT, "text/event-stream").json(body); }
        Ok(builder)
    }

    async fn dispatch(&self, scope: &Scope, operation: Operation<'_>, cache: Option<&PromptCacheContext>) -> CoreResult<(reqwest::Response, u64, Option<PromptCacheCandidate>)> {
        let feedback = scope.service::<InvocationFailureFeedback>();
        let cancellation = scope.cancellation();
        if !(self.active)() {
            record(&feedback, ProviderFailure::Other);
            return Err(error("Account activation is no longer current"));
        }
        let (mut credential, mut revision) = tokio::select! {
            _ = cancellation.cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
            result = self.accounts.credential_snapshot(&self.id) => result.map_err(|e| account_error(&feedback, e))?,
        };
        for attempt in 0..2 {
            if !registration_matches(&self.registration, &credential.registration) {
                record(&feedback, ProviderFailure::Other);
                return Err(error("Account registration changed"));
            }
            let expected_url = self.resolve_endpoint(credential.registration.profile, operation)
                .ok_or_else(|| error("Account quota is unsupported"))?.to_owned();
            let (mut body, cache_plan, turn_state) = if let Operation::Inference(req) = operation {
                if req.provider != self.id { record(&feedback, ProviderFailure::Other); return Err(error("Provider does not match request")); }
                if req.temperature.is_some() || req.max_tokens.is_some() {
                    record(&feedback, ProviderFailure::Other);
                    return Err(error("The account transport does not support temperature or max output token overrides"));
                }
                let plan = cache.map(|cache| self.plan_prompt_cache(credential.registration.profile, &expected_url, &req.model, cache));
                let cache_key = plan.as_ref().map(|plan| plan.affinity.as_str());
                let value = request::encode(req, credential.registration.profile, &self.continuation_scope, cache_key)
                    .map_err(|_| { record(&feedback, ProviderFailure::Other); error("Invalid Responses request") })?;
                let turn_state = if credential.registration.profile.is_codex() {
                    plan.as_ref().and_then(|plan| self.turn_states.lock().unwrap_or_else(|e| e.into_inner()).get(&plan.turn_seed))
                } else {
                    None
                };
                (Some(value), plan, turn_state)
            } else { (None, None, None) };
            let current = tokio::select! {
                _ = cancellation.cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                result = self.accounts.check_revision(&self.id, revision, &self.registration) => result.map_err(|e| account_error(&feedback, e))?,
            };
            if !current || !admitted(self.active.as_ref(), &self.registration, &credential.registration) {
                record(&feedback, ProviderFailure::Other);
                return Err(error("Account activation is no longer current"));
            }
            let routing = RoutingHeaders {
                session_id: if credential.registration.profile.is_codex() { cache_plan.as_ref().map(|plan| plan.affinity.as_str()) } else { None },
                turn_state: turn_state.as_deref(),
            };
            let builder = Self::builder(&expected_url, &self.client, &credential, operation, body.take().as_ref(), routing)?;
            if let Some(feedback) = &feedback { feedback.record_dispatch_identity(Some(self.continuation_scope.clone())); }
            let observation = if matches!(operation, Operation::Inference(_)) {
                Observation::begin(scope, &self.id, &self.continuation_scope)
            } else { None };
            if !(self.active)() {
                record(&feedback, ProviderFailure::Other);
                return Err(error("Account activation is no longer current"));
            }
            let send = builder.send();
            let response = tokio::select! {
                _ = cancellation.cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                result = send => result.map_err(|e| {
                    let failure = if e.is_timeout() { ProviderFailure::Timeout } else if e.is_connect() || e.is_request() { ProviderFailure::Network } else { ProviderFailure::Other };
                    record(&feedback, failure);
                    error("OpenAI request failed")
                })?,
            };
            let correct_endpoint = response.url().as_str() == expected_url;
            if let Some(observation) = observation {
                let observed_at = std::time::Instant::now();
                let observed_at_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default().as_millis().min(u64::MAX as u128) as u64;
                let limits = if correct_endpoint { quota::headers(response.headers()) } else { Vec::new() };
                let current = if !limits.is_empty() && (self.active)() {
                    tokio::select! {
                        _ = cancellation.cancelled() => false,
                        result = self.accounts.check_revision(&self.id, revision, &self.registration) => result.unwrap_or(false),
                    }
                } else { false };
                observation.finish(&self.id, &self.continuation_scope, correct_endpoint && (self.active)(), current, limits, observed_at, observed_at_ms);
            }
            if response.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                if !(self.active)() {
                    record(&feedback, ProviderFailure::Other);
                    return Err(error("Account activation is no longer current"));
                }
                (credential, revision) = tokio::select! {
                    _ = cancellation.cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                    result = self.accounts.refresh_if_revision(&self.id, revision, &credential) => result.map_err(|e| account_error(&feedback, e))?,
                };
                continue;
            }
            if !response.status().is_success() {
                let failure = status_failure(&response);
                let status = response.status().as_u16();
                record(&feedback, failure);
                return Err(error(&format!("OpenAI request returned HTTP {status}")));
            }
            if credential.registration.profile.is_codex() && correct_endpoint && (self.active)() {
                if let Some(plan) = &cache_plan {
                    if let Some(value) = extract_turn_state(response.headers()) {
                        self.turn_states.lock().unwrap_or_else(|e| e.into_inner()).record_first(plan.turn_seed, value);
                    }
                }
            }
            let candidate = cache_plan.filter(|_| correct_endpoint).map(|plan| plan.candidate);
            return Ok((response, revision, candidate));
        }
        Err(error("Account authorization failed"))
    }

    async fn complete_request(&self, scope: &Scope, req: &LlmRequest, cache: Option<&PromptCacheContext>) -> CoreResult<LlmPromptCacheResponse> {
        let LlmPromptCacheStream { mut stream, candidate } = self.stream_request(scope, req, cache).await?;
        while let Some(item) = stream.next().await {
            if let LlmStreamEvent::Completed(response) = item? {
                return Ok(LlmPromptCacheResponse {
                    response,
                    candidate: candidate.and_then(PromptCacheStreamCandidate::into_approved),
                });
            }
        }
        Err(error("Response stream ended before completion"))
    }

    async fn stream_request(&self, scope: &Scope, req: &LlmRequest, cache: Option<&PromptCacheContext>) -> CoreResult<LlmPromptCacheStream> {
        // Spec: PROTO-API-05
        if !req.native_tool_appends.is_empty() {
            return Err(error("Native tool appends are not supported"));
        }
        let started = Instant::now();
        let deadline = req.timeout_ms.filter(|ms| *ms > 0).map(|ms| started + Duration::from_millis(ms));
        let feedback = scope.service::<InvocationFailureFeedback>();
        let (response, _, candidate) = if let Some(deadline) = deadline {
            match tokio::time::timeout_at(deadline, self.dispatch(scope, Operation::Inference(req), cache)).await {
                Ok(result) => result?,
                Err(_) => { record(&feedback, ProviderFailure::Timeout); return Err(timeout_error(req.timeout_ms.unwrap())); }
            }
        } else { self.dispatch(scope, Operation::Inference(req), cache).await? };
        let (candidate, approval) = match candidate {
            Some(candidate) => {
                let (candidate, approval) = PromptCacheStreamCandidate::deferred(candidate);
                (Some(candidate), Some(approval))
            }
            None => (None, None),
        };
        let state = StreamState {
            response, events: Events::new(), pending: VecDeque::new(), request: req.clone(),
            native_scope: self.continuation_scope.clone(), cancellation: scope.cancellation().clone(), feedback,
            deadline, idle_deadline: None, first_nonempty: false,
            idle_ms: req.streaming_timeout_ms.or(req.timeout_ms).filter(|ms| *ms > 0), total: 0,
            approval,
        };
        let stream = Box::pin(stream::unfold(Some(state), |state| async move {
            let mut state = state?;
            loop {
                if let Some(event) = state.pending.pop_front() { return Some((Ok(event), Some(state))); }
                // The request deadline ends at the first nonempty body bytes; afterwards only
                // the idle deadline applies, reset by every nonempty chunk (partial frames and
                // heartbeats included). Spec: PROTO-API-05, UCOD-ACC-03.
                let deadline = if state.first_nonempty {
                    state.idle_deadline.zip(state.idle_ms).map(|(at, ms)| (at, "OpenAI Codex stream idle", ms))
                } else {
                    state.deadline.zip(state.request.timeout_ms).map(|(at, ms)| (at, "OpenAI Codex request", ms))
                };
                let read = async {
                    if let Some((at, operation, ms)) = deadline {
                        tokio::time::timeout_at(at, state.response.chunk()).await.map_err(|_| (operation, ms))
                    } else { Ok(state.response.chunk().await) }
                };
                let result = tokio::select! {
                    _ = state.cancellation.cancelled() => { record(&state.feedback, ProviderFailure::Cancelled); return Some((Err(CoreError::Cancelled), None)); },
                    result = read => result,
                };
                match result {
                    Err((operation, timeout_ms)) => {
                        record(&state.feedback, ProviderFailure::Timeout);
                        return Some((Err(CoreError::Timeout { operation: operation.into(), timeout_ms }), None));
                    }
                    Ok(Err(e)) => { record(&state.feedback, if e.is_timeout() { ProviderFailure::Timeout } else { ProviderFailure::Network }); return Some((Err(error("Response stream failed")), None)); }
                    Ok(Ok(Some(chunk))) => {
                        if !chunk.is_empty() {
                            state.first_nonempty = true;
                            state.idle_deadline = state.idle_ms.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
                        }
                        state.total = state.total.saturating_add(chunk.len());
                        if state.total > MAX_STREAM { record(&state.feedback, ProviderFailure::Other); return Some((Err(error("Response stream too large")), None)); }
                        match state.events.push(&chunk) {
                            Ok(events) => state.pending.extend(events),
                            Err(_) => {
                                let message = if state.events.is_upstream_failure() { "Upstream response failed" } else { "Malformed response stream" };
                                let failure = state.events.upstream_status().map_or(ProviderFailure::Other, |status| ProviderFailure::Http { status, retry_after: None });
                                record(&state.feedback, failure);
                                return Some((Err(error(message)), None));
                            }
                        }
                    }
                    Ok(Ok(None)) => {
                        if state.events.is_completed() {
                            let result = state.events.finish().and_then(|(mut response, items)| {
                                let continuation = request::continuation(&state.request, &state.native_scope, items)?;
                                response.message.extra.insert(PROVIDER_CONTINUATION_KEY.into(), continuation);
                                Ok(response)
                            });
                            return Some((match result {
                                Ok(response) => {
                                    if matches!(response.finish_reason, FinishReason::Stop | FinishReason::ToolCalls) {
                                        if let Some(approval) = state.approval.take() { approval.approve(); }
                                    }
                                    Ok(LlmStreamEvent::Completed(response))
                                }
                                Err(_) => {
                                    record(&state.feedback, ProviderFailure::Other);
                                    Err(error("Incomplete response stream"))
                                }
                            }, None));
                        }
                        record(&state.feedback, ProviderFailure::Other);
                        return Some((Err(error("Response stream ended before completion")), None));
                    }
                }
            }
        }));
        Ok(LlmPromptCacheStream { stream, candidate })
    }
}

struct StreamState {
    response: reqwest::Response,
    events: Events,
    pending: VecDeque<LlmStreamEvent>,
    request: LlmRequest,
    native_scope: String,
    cancellation: CancellationToken,
    feedback: Option<Arc<InvocationFailureFeedback>>,
    deadline: Option<Instant>,
    idle_deadline: Option<Instant>,
    first_nonempty: bool,
    idle_ms: Option<u64>,
    total: usize,
    approval: Option<PromptCacheStreamApproval>,
}


#[async_trait]
impl LlmProvider for CodexProvider {
    fn id(&self) -> &str { &self.id }

    fn native_continuation(&self) -> Option<NativeContinuationCapability> {
        Some(NativeContinuationCapability { dialect: NativeContinuationDialect::OpenaiResponses, scope: self.continuation_scope.clone() })
    }

    fn positional_system_injection(&self) -> bool { true }

    fn usage_identity(&self) -> Option<String> { Some(self.continuation_scope.clone()) }

    async fn complete(&self, scope: &Scope, req: &LlmRequest) -> CoreResult<LlmResponse> {
        self.complete_request(scope, req, None).await.map(|r| r.response)
    }

    async fn stream(&self, scope: &Scope, req: &LlmRequest) -> CoreResult<LlmEventStream> {
        self.stream_request(scope, req, None).await.map(|s| s.stream)
    }

    // Spec: UCOD-API-05, PROTO-API-05
    async fn complete_with_cache(&self, scope: &Scope, req: &LlmRequest, cache: &PromptCacheContext) -> CoreResult<LlmPromptCacheResponse> {
        self.complete_request(scope, req, Some(cache)).await
    }

    // Spec: UCOD-API-05, PROTO-API-05
    async fn stream_with_cache(&self, scope: &Scope, req: &LlmRequest, cache: &PromptCacheContext) -> CoreResult<LlmPromptCacheStream> {
        self.stream_request(scope, req, Some(cache)).await
    }

    // Spec: UCOD-API-05, PROTO-API-05
    fn model_discovery(&self) -> ModelDiscoveryCapability {
        ModelDiscoveryCapability::AutoDiscover
    }

    async fn list_models(&self, scope: &Scope) -> CoreResult<Option<Vec<ProviderModelInfo>>> {
        let feedback = scope.service::<InvocationFailureFeedback>();
        let (mut response, _, _) = self.dispatch(scope, Operation::Models, None).await?;
        let profile = self.registration.profile;
        let mut bytes = Vec::new();
        loop {
            let chunk = tokio::select! {
                _ = scope.cancellation().cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                result = response.chunk() => result.map_err(|e| { record(&feedback, if e.is_timeout() { ProviderFailure::Timeout } else { ProviderFailure::Network }); error("Model list read failed") })?,
            };
            let Some(chunk) = chunk else { break };
            if bytes.len().saturating_add(chunk.len()) > MAX_MODELS { record(&feedback, ProviderFailure::Other); return Err(error("Model list too large")); }
            bytes.extend_from_slice(&chunk);
        }
        let value = serde_json::from_slice(&bytes).map_err(|_| { record(&feedback, ProviderFailure::Other); error("Malformed model list") })?;
        Ok(Some(model_rows(&value, profile).map_err(|e| { record(&feedback, ProviderFailure::Other); e })?))
    }

    async fn query_usage(&self, scope: &Scope) -> CoreResult<Option<Vec<UsageLimit>>> {
        if endpoint(self.registration.profile, Operation::Usage).is_none() { return Ok(None); }
        let workspace = self.registration.identity.workspace.as_deref().filter(|value| !value.is_empty())
            .ok_or_else(|| error("Account has no selected workspace"))?;
        let feedback = scope.service::<InvocationFailureFeedback>();
        let query = async {
            let (mut response, revision, _) = self.dispatch(scope, Operation::Usage, None).await?;
            let mut bytes = Vec::new();
            loop {
                let chunk = tokio::select! {
                    _ = scope.cancellation().cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                    result = response.chunk() => result.map_err(|e| {
                        record(&feedback, if e.is_timeout() { ProviderFailure::Timeout } else { ProviderFailure::Network });
                        error("Account usage read failed")
                    })?,
                };
                let Some(chunk) = chunk else { break };
                if bytes.len().saturating_add(chunk.len()) > MAX_USAGE {
                    record(&feedback, ProviderFailure::Other);
                    return Err(error("Account usage response too large"));
                }
                bytes.extend_from_slice(&chunk);
            }
            let value = serde_json::from_slice(&bytes).map_err(|_| {
                record(&feedback, ProviderFailure::Other);
                error("Malformed account usage response")
            })?;
            let current = tokio::select! {
                _ = scope.cancellation().cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                result = self.accounts.check_revision(&self.id, revision, &self.registration) => result.map_err(|e| account_error(&feedback, e))?,
            };
            if !current || !(self.active)() {
                record(&feedback, ProviderFailure::Other);
                return Err(error("Account activation is no longer current"));
            }
            quota::parse(&value, workspace).map(Some).map_err(|_| {
                record(&feedback, ProviderFailure::Other);
                error("Invalid account usage response")
            })
        };
        tokio::time::timeout(Duration::from_secs(30), query).await.map_err(|_| {
            record(&feedback, ProviderFailure::Timeout);
            timeout_error(30_000)
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn model_lists_are_profile_specific_and_not_invented() {
        let siwc = model_rows(&json!({"models":[{"slug":"actual","visibility":"list"},{"slug":"hidden","visibility":"hide"}]}), Profile::Siwc).unwrap();
        assert_eq!(siwc.len(), 1);
        assert_eq!(siwc[0].id, "actual");
        let device = model_rows(&json!({"models":[{"slug":"device","display_name":"Device"}]}), Profile::Device).unwrap();
        assert_eq!(device[0].id, "device");
        assert!(model_rows(&json!({"data":[]}), Profile::Siwc).is_err());
        assert!(model_rows(&json!({"models":[{"visibility":"list"}]}), Profile::Siwc).is_err());
    }

    #[test]
    fn activation_and_native_scope_bind_registration() {
        use crate::Identity;
        let registration = Registration {
            profile: Profile::Device,
            client_id: "client".into(),
            identity: Identity { issuer: "issuer".into(), subject: "subject".into(), workspace: Some("workspace".into()), email: None, plan: None, display_name: None, workspace_name: None },
        };
        assert!(admitted(&|| true, &registration, &registration));
        assert!(!admitted(&|| false, &registration, &registration));
        let mut replacement = registration.clone();
        replacement.identity.workspace = Some("other".into());
        assert!(!admitted(&|| true, &registration, &replacement));
        assert_ne!(binding("codex-12345678", &registration), binding("codex-12345678", &replacement));
        replacement = registration.clone();
        replacement.client_id = "other".into();
        assert_ne!(binding("codex-12345678", &registration), binding("codex-12345678", &replacement));
        replacement = registration.clone();
        replacement.profile = Profile::Oauth;
        assert_ne!(binding("codex-12345678", &registration), binding("codex-12345678", &replacement));
        assert!(!admitted(&|| true, &registration, &replacement));
    }

    #[test]
    fn quota_route_is_profile_specific() {
        assert_eq!(endpoint(Profile::Device, Operation::Usage), Some(DEVICE_USAGE));
        assert_eq!(endpoint(Profile::Oauth, Operation::Usage), Some(DEVICE_USAGE));
        assert_eq!(endpoint(Profile::Oauth, Operation::Models), Some(DEVICE_MODELS));
        assert_eq!(endpoint(Profile::Siwc, Operation::Usage), None);
    }

    #[test]
    fn oauth_codex_requests_use_account_headers_and_endpoints() {
        use crate::{Identity, Tokens};
        let client = reqwest::Client::new();
        let request: LlmRequest = serde_json::from_value(json!({
            "provider":"codex-test","model":"model","messages":[],"tools":[],
            "temperature":null,"max_tokens":null,"timeout_ms":null,"max_retries":null
        })).unwrap();
        for profile in [Profile::Oauth, Profile::Device] {
            let credential = Credential {
                registration: Registration {
                    profile, client_id: "client".into(),
                    identity: Identity { issuer: "issuer".into(), subject: "subject".into(), workspace: Some("workspace".into()), email: None, plan: None, display_name: None, workspace_name: None },
                },
                tokens: Tokens { access_token: "fixture".into(), refresh_token: None, id_token: None, expires_at: 100 },
            };
            for (operation, expected) in [
                (Operation::Inference(&request), DEVICE_RESPONSES),
                (Operation::Models, DEVICE_MODELS),
                (Operation::Usage, DEVICE_USAGE),
            ] {
                let url = endpoint(profile, operation).unwrap();
                let wire = CodexProvider::builder(url, &client, &credential, operation, None, RoutingHeaders::default()).unwrap().build().unwrap();
                assert_eq!(wire.url().as_str().split('?').next().unwrap(), expected);
                assert_eq!(wire.headers()["originator"], "rcode");
                assert_eq!(wire.headers()["chatgpt-account-id"], "workspace");
                assert!(wire.headers().get("session-id").is_none());
                assert!(wire.headers().get("x-codex-turn-state").is_none());
                if matches!(operation, Operation::Models) {
                    assert_eq!(wire.url().query(), Some("client_version=1.0.0"));
                    assert_eq!(wire.headers()[reqwest::header::ACCEPT], "application/json");
                }
            }
        }
        let siwc_credential = Credential {
            registration: Registration {
                profile: Profile::Siwc, client_id: "client".into(),
                identity: Identity { issuer: "issuer".into(), subject: "subject".into(), workspace: None, email: None, plan: None, display_name: None, workspace_name: None },
            },
            tokens: Tokens { access_token: "fixture".into(), refresh_token: None, id_token: None, expires_at: 100 },
        };
        let siwc_wire = CodexProvider::builder(SIWC_MODELS, &client, &siwc_credential, Operation::Models, None, RoutingHeaders::default()).unwrap().build().unwrap();
        assert_eq!(siwc_wire.url().as_str(), SIWC_MODELS);
        assert!(siwc_wire.url().query().is_none());
        assert_eq!(siwc_wire.headers()[reqwest::header::ACCEPT], "application/json");
        assert!(siwc_wire.headers().get("originator").is_none());
        assert!(siwc_wire.headers().get("chatgpt-account-id").is_none());
        let models = model_rows(&json!({"models":[{"slug":"model"}]}), Profile::Oauth).unwrap();
        assert_eq!(models[0].id, "model");
    }

    #[test]
    fn model_rows_projects_metadata_filters_hidden_and_deduplicates() {
        let payload = json!({
            "models": [
                {
                    "slug": "listed-model",
                    "display_name": "Listed Model",
                    "visibility": "list",
                    "context_window": 272000,
                    "max_output_tokens": 32768,
                    "supported_reasoning_levels": [
                        {"effort": "low", "description": "fast"},
                        {"effort": "xhigh"},
                        {"effort": "low"},
                        {"effort": "default"},
                        {"effort": "auto"},
                        {"effort": "bad value"},
                        {"effort": "persistent"}
                    ],
                    "input_modalities": ["text", "image"]
                },
                {
                    "slug": "listed-model",
                    "display_name": "Duplicate Ignored",
                    "visibility": "list",
                    "context_window": 100
                },
                {
                    "slug": "omitted-vis",
                    "display_name": "   ",
                    "context_window": 0,
                    "max_output_tokens": 0,
                    "input_modalities": ["text"]
                },
                {
                    "slug": "empty-modalities",
                    "display_name": "Bad\nName",
                    "input_modalities": []
                },
                {
                    "slug": "hidden-model",
                    "visibility": "hide"
                },
                {
                    "slug": "none-model",
                    "visibility": "none"
                }
            ]
        });

        for profile in [Profile::Oauth, Profile::Device] {
            let models = model_rows(&payload, profile).unwrap();
            let ids: Vec<&str> = models.iter().map(|m| m.id.as_str()).collect();
            assert_eq!(ids, vec!["listed-model", "omitted-vis", "empty-modalities"]);
            assert_eq!(models[0].display_name.as_deref(), Some("Listed Model"));
            assert_eq!(models[0].context_window, Some(272000));
            assert_eq!(models[0].max_output_tokens, Some(32768));
            assert_eq!(
                models[0].thinking_levels,
                Some(vec![
                    ThinkingLevel::Low,
                    ThinkingLevel::Xhigh,
                    ThinkingLevel::Custom("persistent".into()),
                ])
            );
            assert_eq!(models[0].vision, Some(true));
            assert_eq!(models[0].tool_calling, None);
            assert_eq!(models[1].display_name, None);
            assert_eq!(models[1].context_window, None);
            assert_eq!(models[1].max_output_tokens, None);
            assert_eq!(models[1].thinking_levels, None);
            assert_eq!(models[1].vision, Some(false));
            assert_eq!(models[2].display_name, None);
            assert_eq!(models[2].vision, None);
        }

        let siwc = model_rows(&payload, Profile::Siwc).unwrap();
        assert_eq!(siwc.len(), 1);
        assert_eq!(siwc[0].id, "listed-model");

        assert!(model_rows(&json!({"models": [{"slug": "bad\nslug", "visibility": "list"}]}), Profile::Oauth).is_err());
        assert!(model_rows(&json!({"models": [{"slug": "   ", "visibility": "list"}]}), Profile::Device).is_err());
    }

    struct TestVault(Mutex<std::collections::HashMap<(String, String), Vec<u8>>>);

    impl rcode_vault_contract::Vault for TestVault {
        fn get<'a>(&'a self, key: &'a rcode_vault_contract::VaultKey) -> rcode_vault_contract::VaultFuture<'a, Option<rcode_vault_contract::VaultValue>> {
            Box::pin(async move {
                self.0.lock().unwrap().get(&(key.namespace().to_owned(), key.name().to_owned()))
                    .map(|value| rcode_vault_contract::VaultValue::new(value.clone())).transpose()
            })
        }
        fn put<'a>(&'a self, key: &'a rcode_vault_contract::VaultKey, value: rcode_vault_contract::VaultValue) -> rcode_vault_contract::VaultFuture<'a, ()> {
            Box::pin(async move {
                self.0.lock().unwrap().insert((key.namespace().to_owned(), key.name().to_owned()), value.expose().to_vec());
                Ok(())
            })
        }
        fn delete<'a>(&'a self, key: &'a rcode_vault_contract::VaultKey) -> rcode_vault_contract::VaultFuture<'a, bool> {
            Box::pin(async move {
                Ok(self.0.lock().unwrap().remove(&(key.namespace().to_owned(), key.name().to_owned())).is_some())
            })
        }
        fn get_or_create<'a>(&'a self, key: &'a rcode_vault_contract::VaultKey, candidate: rcode_vault_contract::VaultValue) -> rcode_vault_contract::VaultFuture<'a, rcode_vault_contract::VaultValue> {
            Box::pin(async move {
                let mut stored = self.0.lock().unwrap();
                let id = (key.namespace().to_owned(), key.name().to_owned());
                if let Some(bytes) = stored.get(&id) { rcode_vault_contract::VaultValue::new(bytes.clone()) }
                else { stored.insert(id, candidate.expose().to_vec()); Ok(candidate) }
            })
        }
    }

    struct RecordedRequest {
        headers: Vec<(String, String)>,
        body: Value,
    }

    struct MockReply {
        status: u16,
        headers: Vec<(&'static str, &'static str)>,
        body: String,
    }

    fn completed_sse(text: &str, cached_tokens: u64) -> String {
        format!(
            "data: {{\"type\":\"response.output_text.delta\",\"delta\":\"{text}\"}}\n\n\
             data: {{\"type\":\"response.completed\",\"response\":{{\"status\":\"completed\",\"output\":[{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"{text}\"}}]}}],\"usage\":{{\"input_tokens\":1000,\"output_tokens\":8,\"input_tokens_details\":{{\"cached_tokens\":{cached_tokens}}}}}}}}}\n\n\
             data: [DONE]\n\n"
        )
    }

    async fn spawn_mock_server(replies: Vec<MockReply>) -> (String, tokio::task::JoinHandle<Vec<RecordedRequest>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/responses");
        let task = tokio::spawn(async move {
            let mut recorded = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "unexpected EOF before headers");
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = std::str::from_utf8(&buf[..header_end]).unwrap();
                let mut content_length = 0usize;
                let mut headers = Vec::new();
                for line in head.split("\r\n").skip(1) {
                    if line.is_empty() { break; }
                    if let Some((name, value)) = line.split_once(':') {
                        let name = name.trim().to_ascii_lowercase();
                        let value = value.trim().to_owned();
                        if name == "content-length" {
                            content_length = value.parse().unwrap();
                        }
                        headers.push((name, value));
                    }
                }
                while buf.len() - header_end < content_length {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "unexpected EOF before body");
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body: Value = serde_json::from_slice(&buf[header_end..header_end + content_length]).unwrap();
                recorded.push(RecordedRequest { headers, body });

                let reason = match reply.status {
                    200 => "OK",
                    302 => "Found",
                    401 => "Unauthorized",
                    _ => "Status",
                };
                let mut response = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status,
                    reply.body.len()
                );
                for (k, v) in reply.headers {
                    response.push_str(&format!("{k}: {v}\r\n"));
                }
                response.push_str("\r\n");
                response.push_str(&reply.body);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
            recorded
        });
        (url, task)
    }

    fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    async fn test_provider(profile: Profile, endpoint_url: String) -> (String, CodexProvider) {
        use crate::Identity;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let registration = Registration {
            profile,
            client_id: "client".into(),
            identity: Identity {
                issuer: "https://auth.openai.com".into(),
                subject: "subject".into(),
                workspace: profile.is_codex().then(|| "workspace".into()),
                email: None,
                plan: None,
                display_name: None,
                workspace_name: None,
            },
        };
        let credential = Credential {
            registration: registration.clone(),
            tokens: crate::Tokens {
                access_token: "fixture-token".into(),
                refresh_token: None,
                id_token: None,
                expires_at: i64::MAX,
            },
        };
        let id = crate::identity::provider_id(&registration, 0);
        let vault: Arc<dyn rcode_vault_contract::Vault> = Arc::new(TestVault(Mutex::new(std::collections::HashMap::new())));
        let accounts = Arc::new(Accounts::new(vault, client.clone(), Some(crate::accounts::test_data_store())));
        let generation = accounts.capture_generation().await.unwrap();
        let gate = Arc::new(Mutex::new(crate::accounts::CommitGate::Pending));
        assert_eq!(accounts.upsert_fenced(credential, None, generation, gate).await.unwrap(), id);
        let provider = CodexProvider::new_with_endpoint(id.clone(), accounts, client, registration, Arc::new(|| true), endpoint_url);
        (id, provider)
    }

    fn test_request(provider_id: &str, model: &str) -> LlmRequest {
        serde_json::from_value(json!({
            "provider": provider_id, "model": model, "system_prompt": "instructions",
            "messages": [{"role": "user", "content": "hello", "timestamp_ms": 0}],
            "tools": [], "temperature": null, "max_tokens": null, "timeout_ms": null,
            "streaming_timeout_ms": null, "max_retries": null
        })).unwrap()
    }

    #[tokio::test]
    async fn native_tool_appends_rejected_before_http_dispatch() {
        // Spec: PROTO-API-05
        let (url, server) = spawn_mock_server(vec![]).await;
        let (id, provider) = test_provider(Profile::Oauth, url).await;
        let scope = Scope::new_root(Default::default());
        let mut req = test_request(&id, "model");
        req.native_tool_appends.push(rcode_protocol::NativeToolAppend {
            before_message: 1,
            add: Vec::new(),
            remove: Vec::new(),
        });
        assert!(matches!(provider.complete(&scope, &req).await, Err(CoreError::External { .. })));
        assert!(matches!(provider.stream(&scope, &req).await, Err(CoreError::External { .. })));
        assert!(server.await.unwrap().is_empty());
    }

    fn record_from(candidate: PromptCacheCandidate, usage: rcode_protocol::TokenMeasurements) -> rcode_protocol::SessionPromptCache {
        rcode_protocol::SessionPromptCache {
            version: candidate.version,
            binding: candidate.binding,
            strategy: candidate.strategy,
            usage: Some(usage),
        }
    }

    #[tokio::test]
    async fn codex_prompt_cache_reuses_affinity_and_pins_turn_state() {
        let (url, server) = spawn_mock_server(vec![
            MockReply { status: 200, headers: vec![("x-codex-turn-state", "state-1")], body: completed_sse("one", 0) },
            MockReply { status: 200, headers: vec![("x-codex-turn-state", "state-2")], body: completed_sse("two", 512) },
            MockReply { status: 200, headers: vec![], body: completed_sse("three", 768) },
            MockReply { status: 200, headers: vec![], body: completed_sse("four", 800) },
            MockReply { status: 200, headers: vec![], body: completed_sse("five", 0) },
            MockReply { status: 200, headers: vec![], body: completed_sse("plain", 0) },
        ]).await;
        let (id, provider) = test_provider(Profile::Oauth, url).await;
        let scope = Scope::new_root(Default::default());
        let req_a = test_request(&id, "model-a");
        let req_b = test_request(&id, "model-b");
        let seed_turn_1 = [1u8; 32];
        let seed_turn_2 = [2u8; 32];

        // Iteration 1: fresh turn derives affinity, sends prompt_cache_key and session-id, captures state-1.
        let ctx1 = PromptCacheContext::new(Vec::new(), seed_turn_1);
        let r1 = provider.complete_with_cache(&scope, &req_a, &ctx1).await.unwrap();
        let c1 = r1.candidate.expect("approved candidate");
        let affinity_1 = match &c1.strategy {
            PromptCacheStrategy::OpenaiResponses { affinity } => affinity.clone(),
            _ => panic!("expected OpenaiResponses strategy"),
        };
        assert!(is_lowercase_sha256(&affinity_1));
        assert_eq!(r1.response.usage.measured.cache_read_input_tokens, Some(0));

        // Iteration 2: same turn reuses affinity and echoes state-1; server sends state-2 which must not overwrite.
        let ctx2 = PromptCacheContext::new(vec![record_from(c1.clone(), r1.response.usage.measured)], seed_turn_1);
        let r2 = provider.complete_with_cache(&scope, &req_a, &ctx2).await.unwrap();
        assert_eq!(r2.response.usage.measured.cache_read_input_tokens, Some(512));
        let c2 = r2.candidate.expect("approved candidate");

        // Iteration 3: same turn still echoes state-1 (first-write-wins).
        let ctx3 = PromptCacheContext::new(vec![record_from(c2.clone(), r2.response.usage.measured)], seed_turn_1);
        let r3 = provider.complete_with_cache(&scope, &req_a, &ctx3).await.unwrap();
        assert_eq!(r3.response.usage.measured.cache_read_input_tokens, Some(768));

        // Turn 2: new seed reuses persisted affinity but omits turn-scoped x-codex-turn-state.
        let ctx4 = PromptCacheContext::new(vec![record_from(c2.clone(), r2.response.usage.measured)], seed_turn_2);
        let r4 = provider.complete_with_cache(&scope, &req_a, &ctx4).await.unwrap();
        assert_eq!(r4.response.usage.measured.cache_read_input_tokens, Some(800));

        // Turn 3: switching model misses binding and derives a fresh affinity.
        let ctx5 = PromptCacheContext::new(vec![record_from(c2, r2.response.usage.measured)], seed_turn_2);
        let r5 = provider.complete_with_cache(&scope, &req_b, &ctx5).await.unwrap();
        let affinity_b = match &r5.candidate.expect("approved candidate").strategy {
            PromptCacheStrategy::OpenaiResponses { affinity } => affinity.clone(),
            _ => panic!("expected OpenaiResponses strategy"),
        };
        assert_ne!(affinity_b, affinity_1);

        // Non-cache call omits prompt_cache_key, session-id, and x-codex-turn-state.
        let _ = provider.complete(&scope, &req_a).await.unwrap();

        let recorded = server.await.unwrap();
        assert_eq!(recorded.len(), 6);
        assert_eq!(recorded[0].body["prompt_cache_key"], affinity_1);
        assert_eq!(recorded[0].body["include"], json!(["reasoning.encrypted_content"]));
        assert_eq!(header_value(&recorded[0].headers, "session-id"), Some(affinity_1.as_str()));
        assert!(header_value(&recorded[0].headers, "x-codex-turn-state").is_none());

        assert_eq!(recorded[1].body["prompt_cache_key"], affinity_1);
        assert_eq!(header_value(&recorded[1].headers, "session-id"), Some(affinity_1.as_str()));
        assert_eq!(header_value(&recorded[1].headers, "x-codex-turn-state"), Some("state-1"));

        assert_eq!(header_value(&recorded[2].headers, "x-codex-turn-state"), Some("state-1"));

        assert_eq!(recorded[3].body["prompt_cache_key"], affinity_1);
        assert_eq!(header_value(&recorded[3].headers, "session-id"), Some(affinity_1.as_str()));
        assert!(header_value(&recorded[3].headers, "x-codex-turn-state").is_none());

        assert_eq!(recorded[4].body["prompt_cache_key"], affinity_b);
        assert_eq!(header_value(&recorded[4].headers, "session-id"), Some(affinity_b.as_str()));
        assert!(header_value(&recorded[4].headers, "x-codex-turn-state").is_none());

        assert!(recorded[5].body.get("prompt_cache_key").is_none());
        assert!(header_value(&recorded[5].headers, "session-id").is_none());
        assert!(header_value(&recorded[5].headers, "x-codex-turn-state").is_none());
    }

    #[tokio::test]
    async fn siwc_sends_prompt_cache_key_and_encrypted_include_without_codex_headers() {
        let (url, server) = spawn_mock_server(vec![
            MockReply { status: 200, headers: vec![("x-codex-turn-state", "ignored")], body: completed_sse("one", 0) },
            MockReply { status: 200, headers: vec![], body: completed_sse("two", 256) },
        ]).await;
        let (id, provider) = test_provider(Profile::Siwc, url).await;
        let scope = Scope::new_root(Default::default());
        let req = test_request(&id, "model");

        let r1 = provider.complete_with_cache(&scope, &req, &PromptCacheContext::new(Vec::new(), [3u8; 32])).await.unwrap();
        let c1 = r1.candidate.expect("approved candidate");
        let affinity = match &c1.strategy {
            PromptCacheStrategy::OpenaiResponses { affinity } => affinity.clone(),
            _ => panic!("expected OpenaiResponses strategy"),
        };
        let r2 = provider.complete_with_cache(&scope, &req, &PromptCacheContext::new(vec![record_from(c1, r1.response.usage.measured)], [4u8; 32])).await.unwrap();
        assert_eq!(r2.response.usage.measured.cache_read_input_tokens, Some(256));

        let recorded = server.await.unwrap();
        for entry in &recorded {
            assert_eq!(entry.body["prompt_cache_key"], affinity);
            assert_eq!(entry.body["include"], json!(["reasoning.encrypted_content"]));
            assert!(header_value(&entry.headers, "session-id").is_none());
            assert!(header_value(&entry.headers, "x-codex-turn-state").is_none());
            assert!(header_value(&entry.headers, "chatgpt-account-id").is_none());
            assert!(header_value(&entry.headers, "originator").is_none());
        }
    }

    #[tokio::test]
    async fn cache_candidate_and_turn_state_are_withheld_on_tail_and_http_failures() {
        let base_completed = "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}],\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n\n";
        let (url, server) = spawn_mock_server(vec![
            MockReply { status: 200, headers: vec![], body: format!("{base_completed}data: [DONE]\n\ndata: [DONE]\n\n") },
            MockReply { status: 200, headers: vec![], body: format!("{base_completed}data: {{\"type\":\"response.created\"}}\n\n") },
            MockReply { status: 200, headers: vec![], body: format!("{base_completed}data: [DONE") },
            MockReply { status: 200, headers: vec![], body: "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n".into() },
            MockReply { status: 302, headers: vec![("location", "https://example.test/elsewhere"), ("x-codex-turn-state", "redirect-poison")], body: String::new() },
            MockReply { status: 401, headers: vec![("x-codex-turn-state", "unauth-poison")], body: String::new() },
            MockReply { status: 200, headers: vec![], body: completed_sse("clean", 0) },
        ]).await;
        let (id, provider) = test_provider(Profile::Device, url).await;
        let scope = Scope::new_root(Default::default());
        let req = test_request(&id, "model");

        for i in 0..4u8 {
            let ctx = PromptCacheContext::new(Vec::new(), [10 + i; 32]);
            let LlmPromptCacheStream { mut stream, candidate } = provider.stream_with_cache(&scope, &req, &ctx).await.unwrap();
            let mut saw_err = false;
            while let Some(item) = stream.next().await {
                if item.is_err() { saw_err = true; break; }
            }
            assert!(saw_err, "case {i} must fail");
            assert!(candidate.unwrap().into_approved().is_none(), "case {i} must withhold approval");
        }

        // 302 fails without following or storing turn state.
        let poison_seed = [99u8; 32];
        let ctx_poison = PromptCacheContext::new(Vec::new(), poison_seed);
        assert!(provider.complete_with_cache(&scope, &req, &ctx_poison).await.is_err());
        // 401 without refresh token fails without storing turn state.
        assert!(provider.complete_with_cache(&scope, &req, &ctx_poison).await.is_err());
        // Subsequent success on the same seed must not echo either poisoned state.
        assert!(provider.complete_with_cache(&scope, &req, &ctx_poison).await.is_ok());

        let recorded = server.await.unwrap();
        assert!(header_value(&recorded[5].headers, "x-codex-turn-state").is_none());
        assert!(header_value(&recorded[6].headers, "x-codex-turn-state").is_none());
    }

    #[test]
    fn turn_states_are_bounded_and_headers_are_sanitized() {
        let mut states = TurnStates::default();
        for i in 0..=MAX_TURN_STATES as u8 {
            states.record_first([i; 32], format!("state-{i}"));
        }
        assert_eq!(states.entries.len(), MAX_TURN_STATES);
        assert!(states.get(&[0u8; 32]).is_none());
        assert_eq!(states.get(&[1u8; 32]).as_deref(), Some("state-1"));
        states.record_first([1u8; 32], "overwrite".into());
        assert_eq!(states.get(&[1u8; 32]).as_deref(), Some("state-1"));

        let mut map = reqwest::header::HeaderMap::new();
        assert!(extract_turn_state(&map).is_none());
        map.insert("x-codex-turn-state", "   ".parse().unwrap());
        assert!(extract_turn_state(&map).is_none());
        map.insert("x-codex-turn-state", "a".repeat(MAX_TURN_STATE_BYTES + 1).parse().unwrap());
        assert!(extract_turn_state(&map).is_none());
        map.insert("x-codex-turn-state", "valid".parse().unwrap());
        map.append("x-codex-turn-state", "duplicate".parse().unwrap());
        assert!(extract_turn_state(&map).is_none());
        let mut bad_ctrl = reqwest::header::HeaderMap::new();
        bad_ctrl.insert("x-codex-turn-state", reqwest::header::HeaderValue::from_bytes(b"ok\tbad").unwrap());
        assert!(extract_turn_state(&bad_ctrl).is_none());
        let mut valid = reqwest::header::HeaderMap::new();
        valid.insert("x-codex-turn-state", "  state-ok  ".parse().unwrap());
        assert_eq!(extract_turn_state(&valid).as_deref(), Some("state-ok"));
    }

    #[tokio::test]
    async fn model_discovery_reports_auto_discover_for_all_profiles() {
        for profile in [Profile::Siwc, Profile::Oauth, Profile::Device] {
            let (_, provider) = test_provider(profile, "https://example.test/responses".into()).await;
            assert_eq!(provider.model_discovery(), ModelDiscoveryCapability::AutoDiscover);
        }
    }

    async fn spawn_models_mock_server(body: String) -> (String, tokio::task::JoinHandle<(String, Vec<(String, String)>)>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/models");
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0, "unexpected EOF before headers");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = std::str::from_utf8(&buf[..header_end]).unwrap();
            let mut lines = head.split("\r\n");
            let target = lines.next().unwrap().split_whitespace().nth(1).unwrap().to_owned();
            let mut headers = Vec::new();
            for line in lines {
                if line.is_empty() { break; }
                if let Some((name, value)) = line.split_once(':') {
                    headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            (target, headers)
        });
        (url, task)
    }

    #[tokio::test]
    async fn list_models_sends_codex_client_version_and_parses_catalog() {
        let body = json!({
            "models": [
                {
                    "slug": "gpt-test-codex",
                    "display_name": "GPT Test Codex",
                    "visibility": "list",
                    "context_window": 272000,
                    "supported_reasoning_levels": [{"effort": "low"}, {"effort": "high"}],
                    "input_modalities": ["text", "image"]
                },
                {
                    "slug": "no-visibility",
                    "display_name": "No Visibility",
                    "context_window": 128000,
                    "input_modalities": ["text"]
                },
                {
                    "slug": "hidden",
                    "visibility": "hide"
                }
            ]
        })
        .to_string();
        let scope = Scope::new_root(Default::default());

        for profile in [Profile::Oauth, Profile::Device, Profile::Siwc] {
            let (url, server) = spawn_models_mock_server(body.clone()).await;
            let (_, provider) = test_provider(profile, url).await;
            let models = provider.list_models(&scope).await.unwrap().expect("models supported");
            let (target, headers) = server.await.unwrap();

            assert_eq!(header_value(&headers, "accept"), Some("application/json"));
            if profile.is_codex() {
                assert_eq!(target, "/models?client_version=1.0.0");
                assert_eq!(header_value(&headers, "originator"), Some("rcode"));
                assert_eq!(header_value(&headers, "chatgpt-account-id"), Some("workspace"));
                assert_eq!(models.len(), 2);
                assert_eq!(models[1].id, "no-visibility");
                assert_eq!(models[1].vision, Some(false));
            } else {
                assert_eq!(target, "/models");
                assert!(header_value(&headers, "originator").is_none());
                assert!(header_value(&headers, "chatgpt-account-id").is_none());
                assert_eq!(models.len(), 1);
            }
            assert_eq!(models[0].id, "gpt-test-codex");
            assert_eq!(models[0].display_name.as_deref(), Some("GPT Test Codex"));
            assert_eq!(models[0].context_window, Some(272000));
            assert_eq!(
                models[0].thinking_levels,
                Some(vec![ThinkingLevel::Low, ThinkingLevel::High])
            );
            assert_eq!(models[0].vision, Some(true));
        }
    }

    #[tokio::test]
    async fn prompt_cache_binding_isolates_provider_model_profile_endpoint_and_scope() {
        let (_, provider) = test_provider(Profile::Oauth, "https://one.test/responses".into()).await;
        let ctx = PromptCacheContext::new(Vec::new(), [7u8; 32]);
        let base = provider.plan_prompt_cache(Profile::Oauth, "https://one.test/responses", "m1", &ctx).candidate.binding;
        assert_ne!(base, provider.plan_prompt_cache(Profile::Oauth, "https://one.test/responses", "m2", &ctx).candidate.binding);
        assert_ne!(base, provider.plan_prompt_cache(Profile::Device, "https://one.test/responses", "m1", &ctx).candidate.binding);
        assert_ne!(base, provider.plan_prompt_cache(Profile::Oauth, "https://two.test/responses", "m1", &ctx).candidate.binding);

        let mut other_id = CodexProvider::new("other".into(), provider.accounts.clone(), provider.client.clone(), provider.registration.clone(), Arc::new(|| true));
        assert_ne!(base, other_id.plan_prompt_cache(Profile::Oauth, "https://one.test/responses", "m1", &ctx).candidate.binding);
        other_id.id = provider.id.clone();
        other_id.continuation_scope = "different-scope".into();
        assert_ne!(base, other_id.plan_prompt_cache(Profile::Oauth, "https://one.test/responses", "m1", &ctx).candidate.binding);
    }

    struct TestUsage {
        epoch: std::sync::atomic::AtomicU64,
        accepted: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl ProviderUsageService for TestUsage {
        fn snapshot(&self) -> rcode_protocol::ProviderUsageSnapshot { Default::default() }
        fn evidence(&self, _: &Arc<dyn LlmProvider>, _: &str, _: &[String]) -> Option<rcode_protocol::UsageEvidence> { None }
        fn evidence_current(&self, _: &rcode_protocol::UsageEvidence) -> bool { false }
        fn begin_observation(&self, _: &str, _: &str) -> Option<u64> {
            Some(self.epoch.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn observe(&self, _: &str, _: &str, epoch: u64, _: u64, _: std::time::Instant, _: Vec<UsageLimit>) {
            if epoch == self.epoch.load(std::sync::atomic::Ordering::SeqCst) {
                self.accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        async fn query(&self, _: &Scope, _: Option<&str>, _: bool) -> CoreResult<rcode_protocol::ProviderUsageSnapshot> {
            Ok(Default::default())
        }
    }

    #[test]
    fn observations_reject_stale_activation_revision_and_epoch() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        let service = Arc::new(TestUsage { epoch: AtomicU64::new(2), accepted: AtomicUsize::new(0) });
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-codex-primary-used-percent", "20".parse().unwrap());
        let limits = quota::headers(&headers);
        let now = std::time::Instant::now();
        for (epoch, active, current) in [(2, false, true), (2, true, false), (1, true, true)] {
            Observation { service: service.clone(), epoch }.finish("id", "identity", active, current, limits.clone(), now, 1);
        }
        assert_eq!(service.accepted.load(Ordering::SeqCst), 0);
        Observation { service: service.clone(), epoch: 2 }.finish("id", "identity", true, true, limits, now, 1);
        assert_eq!(service.accepted.load(Ordering::SeqCst), 1);
    }

    /// Close-delimited HTTP/1.1 loopback server writing timed body chunks on one connection.
    async fn spawn_timed_server(
        header_delay: Duration,
        chunks: Vec<(Duration, String)>,
        hold_open: Duration,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/responses", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 { return; }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") { break; }
            }
            tokio::time::sleep(header_delay).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            if stream.write_all(head.as_bytes()).await.is_err() { return; }
            for (delay, body) in chunks {
                if !delay.is_zero() { tokio::time::sleep(delay).await; }
                if stream.write_all(body.as_bytes()).await.is_err() { return; }
            }
            tokio::time::sleep(hold_open).await;
            let _ = stream.shutdown().await;
        });
        (url, task)
    }

    fn completion_sse(text: &str) -> String {
        format!(
            "data: {{\"type\":\"response.completed\",\"response\":{{\"status\":\"completed\",\"output\":[{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"{text}\"}}]}}],\"usage\":{{\"input_tokens\":10,\"output_tokens\":2}}}}}}\n\ndata: [DONE]\n\n"
        )
    }

    fn assert_timeout_kind(err: &CoreError, expected_op: &str, expected_ms: u64) {
        match err {
            CoreError::Timeout { operation, timeout_ms } => {
                assert_eq!(operation, expected_op);
                assert_eq!(*timeout_ms, expected_ms);
            }
            other => panic!("expected CoreError::Timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_deadline_ends_at_first_nonempty_bytes_and_idle_resets() {
        // Spec: UCOD-ACC-03, PROTO-API-05
        let tail = completion_sse("ab");
        let chunks = || vec![
            (Duration::ZERO, "data: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"thi".to_string()),
            (Duration::from_millis(90), "nk\"}\n\n".to_string()),
            (Duration::from_millis(100), ": heartbeat\n\n".to_string()),
            (Duration::from_millis(100), "data: {\"type\":\"response.output_text.delta\",\"delta\":\"a\"}\n\n".to_string()),
            (Duration::from_millis(100), "data: {\"type\":\"response.output_text.delta\",\"delta\":\"b\"}\n\n".to_string() + &tail),
        ];
        for use_complete in [false, true] {
            // Total stream (~390 ms) outlives the 200 ms request timeout; every nonempty gap is < 500 ms idle.
            let (url, server) = spawn_timed_server(Duration::ZERO, chunks(), Duration::from_millis(200)).await;
            let (id, provider) = test_provider(Profile::Oauth, url).await;
            let scope = Scope::new_root(Default::default());
            let mut req = test_request(&id, "model");
            req.timeout_ms = Some(200);
            req.streaming_timeout_ms = Some(500);

            if use_complete {
                let response = tokio::time::timeout(Duration::from_secs(5), provider.complete(&scope, &req))
                    .await.expect("complete resolves").expect("complete succeeds");
                assert_eq!(response.message.content, "ab");
            } else {
                let mut stream = provider.stream(&scope, &req).await.unwrap();
                let mut saw_thinking = false;
                let mut text = String::new();
                let mut completed = false;
                while let Some(item) = tokio::time::timeout(Duration::from_secs(5), stream.next()).await.expect("event resolves") {
                    match item.expect("valid stream item") {
                        LlmStreamEvent::ThinkingDelta(delta) => { saw_thinking |= delta == "think"; }
                        LlmStreamEvent::TextDelta(delta) => text.push_str(&delta),
                        LlmStreamEvent::Completed(response) => { completed = true; assert_eq!(response.message.content, "ab"); }
                    }
                }
                assert!(saw_thinking && completed);
                assert_eq!(text, "ab");
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn pre_first_byte_stalls_fail_with_request_timeout_label() {
        // Spec: UCOD-ACC-03
        // Headers-only stall: a generous idle budget must not extend the 200 ms request deadline.
        for use_complete in [false, true] {
            let (url, server) = spawn_timed_server(Duration::ZERO, vec![], Duration::from_millis(1200)).await;
            let (id, provider) = test_provider(Profile::Oauth, url).await;
            let scope = Scope::new_root(Default::default());
            let mut req = test_request(&id, "model");
            req.timeout_ms = Some(200);
            req.streaming_timeout_ms = Some(4_000);
            if use_complete {
                let err = tokio::time::timeout(Duration::from_secs(3), provider.complete(&scope, &req))
                    .await.expect("complete resolves").expect_err("headers-only stall must time out");
                assert_timeout_kind(&err, "OpenAI Codex request", 200);
            } else {
                let mut stream = provider.stream(&scope, &req).await.expect("headers arrive before deadline");
                let item = tokio::time::timeout(Duration::from_secs(3), stream.next()).await.expect("stall resolves").expect("stream error item");
                assert_timeout_kind(&item.expect_err("expected timeout"), "OpenAI Codex request", 200);
                assert!(stream.next().await.is_none());
            }
            server.abort();
        }

        // Header delay itself beyond timeout_ms fails before a stream is returned.
        let (url, server) = spawn_timed_server(Duration::from_millis(800), vec![(Duration::ZERO, completed_sse("late", 0))], Duration::ZERO).await;
        let (id, provider) = test_provider(Profile::Oauth, url).await;
        let scope = Scope::new_root(Default::default());
        let mut req = test_request(&id, "model");
        req.timeout_ms = Some(200);
        let err = match provider.stream(&scope, &req).await {
            Ok(_) => panic!("header stall must fail stream open"),
            Err(err) => err,
        };
        assert_timeout_kind(&err, "OpenAI Codex request", 200);
        server.abort();
    }

    #[tokio::test]
    async fn post_first_byte_idle_stalls_use_idle_label_and_duration() {
        // Spec: UCOD-ACC-03
        let first_delta = || "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n".to_string();
        for (idle, timeout_ms, expected_ms) in [(Some(200), Some(3_000), 200), (None, Some(250), 250)] {
            for use_complete in [false, true] {
                let (url, server) = spawn_timed_server(Duration::ZERO, vec![(Duration::ZERO, first_delta())], Duration::from_millis(1500)).await;
                let (id, provider) = test_provider(Profile::Oauth, url).await;
                let scope = Scope::new_root(Default::default());
                let mut req = test_request(&id, "model");
                req.timeout_ms = timeout_ms;
                req.streaming_timeout_ms = idle;

                if use_complete {
                    let err = tokio::time::timeout(Duration::from_secs(3), provider.complete(&scope, &req))
                        .await.expect("complete resolves").expect_err("idle stall must fail complete");
                    assert_timeout_kind(&err, "OpenAI Codex stream idle", expected_ms);
                } else {
                    let mut stream = provider.stream(&scope, &req).await.unwrap();
                    let first = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.unwrap().unwrap().unwrap();
                    assert_eq!(first, LlmStreamEvent::TextDelta("x".into()));
                    let item = tokio::time::timeout(Duration::from_secs(3), stream.next()).await.expect("idle timeout resolves").expect("timeout item");
                    assert_timeout_kind(&item.expect_err("expected idle timeout"), "OpenAI Codex stream idle", expected_ms);
                    assert!(stream.next().await.is_none());
                }
                server.abort();
            }
        }
    }

    #[tokio::test]
    async fn zero_timeouts_disable_idle_and_request_deadlines_and_cancel_still_works() {
        // Spec: UCOD-ACC-03, PROTO-API-05
        let tail = completion_sse("x");
        for use_complete in [false, true] {
            // streaming_timeout_ms = 0 disables idle (400 ms gap), while timeout_ms = 120 only bounds first bytes.
            let (url, server) = spawn_timed_server(Duration::ZERO, vec![
                (Duration::ZERO, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n".to_string()),
                (Duration::from_millis(400), tail.clone()),
            ], Duration::ZERO).await;
            let (id, provider) = test_provider(Profile::Oauth, url).await;
            let scope = Scope::new_root(Default::default());
            let mut req = test_request(&id, "model");
            req.timeout_ms = Some(120);
            req.streaming_timeout_ms = Some(0);
            if use_complete {
                assert!(provider.complete(&scope, &req).await.is_ok());
            } else {
                let mut stream = provider.stream(&scope, &req).await.unwrap();
                let mut completed = false;
                while let Some(item) = stream.next().await {
                    if matches!(item.unwrap(), LlmStreamEvent::Completed(_)) { completed = true; }
                }
                assert!(completed);
            }
            server.abort();
        }

        // timeout_ms = Some(0) disables the request deadline for delayed headers.
        let (url, server) = spawn_timed_server(Duration::from_millis(300), vec![(Duration::ZERO, completed_sse("ok", 0))], Duration::ZERO).await;
        let (id, provider) = test_provider(Profile::Oauth, url).await;
        let scope = Scope::new_root(Default::default());
        let mut req = test_request(&id, "model");
        req.timeout_ms = Some(0);
        req.streaming_timeout_ms = Some(1_000);
        assert!(provider.complete(&scope, &req).await.is_ok());
        server.abort();

        // Cancellation during a post-first-byte idle wait still returns CoreError::Cancelled.
        let (url, server) = spawn_timed_server(Duration::ZERO, vec![(Duration::ZERO, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n".to_string())], Duration::from_millis(1_500)).await;
        let (id, provider) = test_provider(Profile::Oauth, url).await;
        let scope = Scope::new_root(Default::default());
        let mut stream = provider.stream(&scope, &test_request(&id, "model")).await.unwrap();
        assert!(stream.next().await.unwrap().is_ok());
        scope.cancellation().cancel();
        let item = tokio::time::timeout(Duration::from_secs(1), stream.next()).await.unwrap().unwrap();
        assert!(matches!(item, Err(CoreError::Cancelled)));
        server.abort();
    }

    #[tokio::test]
    async fn non_stream_model_read_failure_keeps_its_error_label() {
        // Spec: UCOD-ACC-03 — model-listing body failures are not relabeled as inference timeouts.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/models", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = b"{\"models\":[";
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len() + 50);
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            let _ = stream.shutdown().await;
        });
        let (_, provider) = test_provider(Profile::Oauth, "http://127.0.0.1:1/unused".into()).await;
        let provider = CodexProvider::new_with_endpoint(provider.id.clone(), provider.accounts.clone(), provider.client.clone(), provider.registration.clone(), Arc::new(|| true), url);
        let scope = Scope::new_root(Default::default());
        let err = provider.list_models(&scope).await.expect_err("truncated model list fails");
        assert!(matches!(&err, CoreError::External { message, .. } if message == "Model list read failed"));
        server.await.unwrap();
    }

}
