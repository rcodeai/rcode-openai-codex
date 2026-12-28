use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{stream, StreamExt};
use rcode_core::{CoreError, CoreResult, Scope};
use rcode_protocol::{InvocationFailureFeedback, LlmEventStream, LlmProvider, LlmRequest, LlmResponse, LlmStreamEvent, NativeContinuationCapability, NativeContinuationDialect, ProviderFailure, ProviderModelInfo, PROVIDER_CONTINUATION_KEY};
use serde_json::Value;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{accounts::Accounts, events::Events, request, Credential, Profile, Registration};

const SIWC_RESPONSES: &str = "https://api.openai.com/v1/responses";
const SIWC_MODELS: &str = "https://api.openai.com/v1/models";
const DEVICE_RESPONSES: &str = "https://chatgpt.com/backend-api/codex/responses";
const DEVICE_MODELS: &str = "https://chatgpt.com/backend-api/codex/models";
const MAX_MODELS: usize = 4 * 1024 * 1024;
const MAX_STREAM: usize = 64 * 1024 * 1024;

pub(crate) struct CodexProvider {
    id: String,
    accounts: Arc<Accounts>,
    client: reqwest::Client,
    registration: Registration,
    active: Arc<dyn Fn() -> bool + Send + Sync>,
    continuation_scope: String,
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

fn model_rows(value: &Value, profile: Profile) -> CoreResult<Vec<ProviderModelInfo>> {
    let rows = value.get("models").and_then(Value::as_array).ok_or_else(|| error("Malformed model list"))?;
    rows.iter().filter(|row| profile != Profile::Siwc || row.get("visibility").and_then(Value::as_str) == Some("list")).map(|row| {
        let id = row.get("slug").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| error("Malformed model list"))?;
        Ok(ProviderModelInfo {
            id: id.to_owned(),
            display_name: row.get("display_name").and_then(Value::as_str).map(str::to_owned),
            context_window: row.get("context_window").and_then(Value::as_u64),
            max_output_tokens: row.get("max_output_tokens").and_then(Value::as_u64),
            thinking_levels: None, vision: None, tool_calling: None,
        })
    }).collect()
}

fn registration_matches(a: &Registration, b: &Registration) -> bool {
    crate::identity::same_account(a, b) && a.identity.workspace == b.identity.workspace
}

fn binding(id: &str, registration: &Registration) -> String {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [
        "rcode-openai-codex-responses-v1", id,
        match registration.profile { Profile::Siwc => "siwc", Profile::Device => "device" },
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
        Self { id, accounts, client, registration, active, continuation_scope }
    }

    fn builder(&self, credential: &Credential, models: bool, body: Option<&Value>) -> CoreResult<reqwest::RequestBuilder> {
        let profile = credential.registration.profile;
        let url = match (profile, models) {
            (Profile::Siwc, false) => SIWC_RESPONSES,
            (Profile::Siwc, true) => SIWC_MODELS,
            (Profile::Device, false) => DEVICE_RESPONSES,
            (Profile::Device, true) => DEVICE_MODELS,
        };
        let mut builder = if models { self.client.get(url) } else { self.client.post(url) };
        if models { builder = builder.timeout(Duration::from_secs(30)); }
        builder = builder.bearer_auth(&credential.tokens.access_token);
        if profile == Profile::Device {
            let workspace = credential.registration.identity.workspace.as_deref().filter(|s| !s.is_empty())
                .ok_or_else(|| error("Account has no selected workspace"))?;
            builder = builder.header("ChatGPT-Account-Id", workspace).header("originator", "rcode");
            if models { builder = builder.query(&[("client_version", env!("CARGO_PKG_VERSION"))]); }
        }
        if let Some(body) = body { builder = builder.header(reqwest::header::ACCEPT, "text/event-stream").json(body); }
        Ok(builder)
    }

    async fn dispatch(&self, scope: &Scope, req: Option<&LlmRequest>) -> CoreResult<reqwest::Response> {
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
            let mut body = if let Some(req) = req {
                if req.provider != self.id { record(&feedback, ProviderFailure::Other); return Err(error("Provider does not match request")); }
                if req.temperature.is_some() || req.max_tokens.is_some() {
                    record(&feedback, ProviderFailure::Other);
                    return Err(error("The account transport does not support temperature or max output token overrides"));
                }
                let value = request::encode(req, credential.registration.profile, &self.continuation_scope)
                    .map_err(|_| { record(&feedback, ProviderFailure::Other); error("Invalid Responses request") })?;
                Some(value)
            } else { None };
            if !registration_matches(&self.registration, &credential.registration) {
                record(&feedback, ProviderFailure::Other);
                return Err(error("Account registration changed"));
            }
            let current = tokio::select! {
                _ = cancellation.cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                result = self.accounts.check_revision(&self.id, revision, &self.registration) => result.map_err(|e| account_error(&feedback, e))?,
            };
            if !current || !admitted(self.active.as_ref(), &self.registration, &credential.registration) {
                record(&feedback, ProviderFailure::Other);
                return Err(error("Account activation is no longer current"));
            }
            let builder = self.builder(&credential, req.is_none(), body.take().as_ref())?;
            if let Some(feedback) = &feedback { feedback.record_dispatch_identity(Some(self.continuation_scope.clone())); }
            let send = builder.send();
            let response = tokio::select! {
                _ = cancellation.cancelled() => { record(&feedback, ProviderFailure::Cancelled); return Err(CoreError::Cancelled); },
                result = send => result.map_err(|e| {
                    let failure = if e.is_timeout() { ProviderFailure::Timeout } else if e.is_connect() || e.is_request() { ProviderFailure::Network } else { ProviderFailure::Other };
                    record(&feedback, failure);
                    error("OpenAI request failed")
                })?,
            };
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
            return Ok(response);
        }
        Err(error("Account authorization failed"))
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
    idle_ms: Option<u64>,
    total: usize,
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
        let mut stream = self.stream(scope, req).await?;
        while let Some(item) = stream.next().await {
            if let LlmStreamEvent::Completed(response) = item? { return Ok(response); }
        }
        Err(error("Response stream ended before completion"))
    }

    async fn stream(&self, scope: &Scope, req: &LlmRequest) -> CoreResult<LlmEventStream> {
        let started = Instant::now();
        let deadline = req.timeout_ms.filter(|ms| *ms > 0).map(|ms| started + Duration::from_millis(ms));
        let feedback = scope.service::<InvocationFailureFeedback>();
        let response = if let Some(deadline) = deadline {
            match tokio::time::timeout_at(deadline, self.dispatch(scope, Some(req))).await {
                Ok(result) => result?,
                Err(_) => { record(&feedback, ProviderFailure::Timeout); return Err(timeout_error(req.timeout_ms.unwrap())); }
            }
        } else { self.dispatch(scope, Some(req)).await? };
        let state = StreamState {
            response, events: Events::new(), pending: VecDeque::new(), request: req.clone(),
            native_scope: self.continuation_scope.clone(), cancellation: scope.cancellation().clone(), feedback,
            deadline, idle_ms: req.streaming_timeout_ms.or(req.timeout_ms).filter(|ms| *ms > 0), total: 0,
        };
        Ok(Box::pin(stream::unfold(Some(state), |state| async move {
            let mut state = state?;
            loop {
                if let Some(event) = state.pending.pop_front() { return Some((Ok(event), Some(state))); }
                if state.events.is_completed() {
                    let result = state.events.finish().and_then(|(mut response, items)| {
                        let continuation = request::continuation(&state.request, &state.native_scope, items)?;
                        response.message.extra.insert(PROVIDER_CONTINUATION_KEY.into(), continuation);
                        Ok(LlmStreamEvent::Completed(response))
                    });
                    return Some((result.map_err(|_| { record(&state.feedback, ProviderFailure::Other); error("Incomplete response stream") }), None));
                }
                let idle = state.idle_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
                let deadline = match (state.deadline, idle) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) };
                let read = async {
                    if let Some(deadline) = deadline {
                        tokio::time::timeout_at(deadline, state.response.chunk()).await.map_err(|_| ())
                    } else { Ok(state.response.chunk().await) }
                };
                let result = tokio::select! {
                    _ = state.cancellation.cancelled() => { record(&state.feedback, ProviderFailure::Cancelled); return Some((Err(CoreError::Cancelled), None)); },
                    result = read => result,
                };
                match result {
                    Err(()) => { record(&state.feedback, ProviderFailure::Timeout); return Some((Err(timeout_error(state.idle_ms.or(state.request.timeout_ms).unwrap_or(0))), None)); }
                    Ok(Err(e)) => { record(&state.feedback, if e.is_timeout() { ProviderFailure::Timeout } else { ProviderFailure::Network }); return Some((Err(error("Response stream failed")), None)); }
                    Ok(Ok(Some(chunk))) => {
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
                        record(&state.feedback, ProviderFailure::Other);
                        return Some((Err(error("Response stream ended before completion")), None));
                    }
                }
            }
        })))
    }

    async fn list_models(&self, scope: &Scope) -> CoreResult<Option<Vec<ProviderModelInfo>>> {
        let feedback = scope.service::<InvocationFailureFeedback>();
        let mut response = self.dispatch(scope, None).await?;
        let profile = if response.url().path().starts_with("/backend-api/") { Profile::Device } else { Profile::Siwc };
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
            identity: Identity { issuer: "issuer".into(), subject: "subject".into(), workspace: Some("workspace".into()), email: None, plan: None },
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
    }

}
