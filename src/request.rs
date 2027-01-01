use std::collections::HashSet;

use rcode_protocol::{
    native_continuation_prefix_bytes, tool_json_schema,
    DialogMessage, LlmRequest, NativeContinuationDialect, ProviderContinuation, Role,
    ToolCallRequest, PROVIDER_CONTINUATION_KEY, TOOL_RESULT_IS_ERROR_KEY,
};
use ring::digest::{digest, SHA256};
use serde_json::{json, Map, Value};

use crate::{Profile, Result};

const NAMESPACE: &str = "rcode";

fn prefix(req: &LlmRequest, len: usize) -> Result<String> {
    let bytes = native_continuation_prefix_bytes(req, len)
        .map_err(|_| "Cannot fingerprint request history".to_string())?;
    let hash = digest(&SHA256, &bytes);
    Ok(hash.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// Wrap the complete output array from a successfully completed Responses stream.
pub(crate) fn continuation(req: &LlmRequest, scope: &str, items: Value) -> Result<Value> {
    if scope.is_empty() || !items.is_array() {
        return Err("Invalid native continuation".into());
    }
    serde_json::to_value(ProviderContinuation {
        version: 1,
        provider: req.provider.clone(),
        model: req.model.clone(),
        dialect: NativeContinuationDialect::OpenaiResponses,
        scope: scope.to_owned(),
        payload: items,
        prefix: prefix(req, req.messages.len())?,
    }).map_err(|_| "Cannot encode native continuation".into())
}

fn replay(req: &LlmRequest, scope: &str, index: usize, message: &DialogMessage) -> Result<Vec<Value>> {
    let envelope: ProviderContinuation = serde_json::from_value(
        message.extra.get(PROVIDER_CONTINUATION_KEY).cloned().ok_or("Missing native continuation")?
    ).map_err(|_| "Malformed native continuation")?;
    if envelope.version != 1 || envelope.provider != req.provider || envelope.model != req.model
        || envelope.dialect != NativeContinuationDialect::OpenaiResponses || envelope.scope != scope
        || scope.is_empty() || envelope.prefix != prefix(req, index)? {
        return Err("Native continuation does not match request context".into());
    }
    let items = envelope.payload.as_array().ok_or("Malformed native continuation items")?;
    let (text, calls) = project_output(items)?;
    if text != message.content || calls != message.tool_calls {
        return Err("Native continuation does not match assistant message".into());
    }
    Ok(items.clone())
}

/// Project and validate completed output identically for completion and replay.
pub(crate) fn project_output(items: &[Value]) -> Result<(String, Vec<ToolCallRequest>)> {
    let mut text = String::new();
    let mut calls = Vec::new();
    let mut call_ids = HashSet::new();
    for item in items {
        match item.get("type").and_then(Value::as_str) {
            Some("reasoning") => {
                if item.get("encrypted_content").is_some_and(|v| !v.is_null() && !v.as_str().is_some_and(|s| !s.is_empty()))
                    || item.get("summary").is_some_and(|v| !v.is_array()) {
                    return Err("Invalid native reasoning".into());
                }
            },
            Some("message") => {
                if item.get("role").and_then(Value::as_str) != Some("assistant") {
                    return Err("Invalid native message role".into());
                }
                let content = item.get("content").and_then(Value::as_array).ok_or("Invalid native message content")?;
                for part in content {
                    match part.get("type").and_then(Value::as_str) {
                        Some("output_text") => text.push_str(part.get("text").and_then(Value::as_str).ok_or("Invalid native text")?),
                        Some("refusal") => text.push_str(part.get("refusal").and_then(Value::as_str).ok_or("Invalid native refusal")?),
                        _ => return Err("Unsupported native message content".into()),
                    }
                }
            },
            Some("function_call") => {
                let id = item.get("call_id").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("Invalid native call ID")?;
                if !call_ids.insert(id) { return Err("Duplicate native call ID".into()); }
                let name = item.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("Invalid native call name")?;
                let args = item.get("arguments").and_then(Value::as_str).ok_or("Invalid native call arguments")?;
                let arguments: Map<String, Value> = serde_json::from_str(args).map_err(|_| "Invalid native call arguments")?;
                calls.push(ToolCallRequest { id: id.into(), name: name.into(), arguments });
            },
            _ => return Err("Unsupported native continuation item".into()),
        }
    }
    Ok((text, calls))
}

/// Encode a stateless streaming Responses request. `scope` identifies the active account and route.
/// User message `extra.images`, when present, is an array of image URLs or data URLs.
// Spec: UCOD-API-05, PROTO-API-05
pub(crate) fn encode(req: &LlmRequest, profile: Profile, scope: &str, prompt_cache_key: Option<&str>) -> Result<Value> {
    // Spec: PROTO-API-05
    if !req.native_tool_appends.is_empty() { return Err("Native tool appends are not supported".into()); }
    if scope.is_empty() { return Err("Missing native continuation scope".into()); }
    let mut input = Vec::new();
    let mut pending = HashSet::new();
    let mut seen = HashSet::new();
    for (index, message) in req.messages.iter().enumerate() {
        if !pending.is_empty() && message.role != Role::Tool {
            return Err("Tool calls must be followed by their results".into());
        }
        if message.role != Role::Assistant && message.extra.contains_key(PROVIDER_CONTINUATION_KEY) {
            return Err("Native continuation on non-assistant message".into());
        }
        if message.role != Role::Tool && message.extra.contains_key(TOOL_RESULT_IS_ERROR_KEY) {
            return Err("Tool result flag on non-tool message".into());
        }
        match message.role {
            Role::System | Role::User => {
                if !message.tool_calls.is_empty() || message.tool_call_id.is_some() { return Err("Invalid user or system message".into()); }
                let system = message.role == Role::System;
                let content = &message.content;
                if let Some(images) = message.extra.get("images") {
                    if system { return Err("Images are only supported in user messages".into()); }
                    let images = images.as_array().ok_or("Invalid image list")?;
                    let mut parts = vec![json!({"type":"input_text","text":content})];
                    for image in images {
                        let url = image.as_str().filter(|s| !s.is_empty()).ok_or("Invalid image URL")?;
                        parts.push(json!({"type":"input_image","image_url":url}));
                    }
                    input.push(json!({"role":"user","content":parts}));
                } else {
                    input.push(json!({"role":if system {"developer"} else {"user"},"content":content}));
                }
            },
            Role::Assistant => {
                if message.tool_call_id.is_some() { return Err("Invalid assistant tool result ID".into()); }
                for call in &message.tool_calls {
                    if call.id.is_empty() || call.name.is_empty() || !seen.insert(call.id.clone()) {
                        return Err("Invalid or duplicate tool call".into());
                    }
                    pending.insert(call.id.clone());
                }
                if message.extra.contains_key(PROVIDER_CONTINUATION_KEY) {
                    input.extend(replay(req, scope, index, message)?);
                } else {
                    if !message.content.is_empty() || message.tool_calls.is_empty() {
                        input.push(json!({"role":"assistant","content":message.content}));
                    }
                    for call in &message.tool_calls {
                        let mut item = json!({"type":"function_call","call_id":call.id,"name":call.name,"arguments":serde_json::to_string(&call.arguments).map_err(|_| "Cannot encode tool arguments")?});
                        if profile == Profile::Siwc { item["namespace"] = json!(NAMESPACE); }
                        input.push(item);
                    }
                }
            },
            Role::Tool => {
                if !message.tool_calls.is_empty() { return Err("Invalid tool result".into()); }
                let id = message.tool_call_id.as_deref().filter(|s| !s.is_empty()).ok_or("Missing tool result ID")?;
                if !pending.remove(id) { return Err("Unmatched tool result".into()); }
                if message.extra.get(TOOL_RESULT_IS_ERROR_KEY).is_some_and(|v| !v.is_boolean()) { return Err("Invalid tool result flag".into()); }
                input.push(json!({"type":"function_call_output","call_id":id,"output":message.content}));
            },
        }
    }
    if !pending.is_empty() { return Err("Missing tool results".into()); }
    let mut body = json!({"model":req.model,"input":input,"stream":true,"store":false,"include":["reasoning.encrypted_content"]});
    if let Some(key) = prompt_cache_key {
        if key.is_empty() || key.len() > 64 {
            return Err("Invalid prompt cache key".into());
        }
        body["prompt_cache_key"] = json!(key);
    }
    if let Some(instructions) = &req.system_prompt { body["instructions"] = json!(instructions); }
    else if profile.is_codex() { body["instructions"] = json!(""); }
    if let Some(level) = &req.thinking_level {
        body["reasoning"] = if level.as_str() == "none" { json!({"effort":level.as_str()}) } else { json!({"effort":level.as_str(),"summary":"auto"}) };
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req.tools.iter().map(|tool| json!({"type":"function","name":tool.name,"description":tool.description,"parameters":tool_json_schema(tool),"strict":false})).collect();
        body["tools"] = if profile == Profile::Siwc { json!([{"type":"namespace","name":NAMESPACE,"description":"rcode tools","tools":tools}]) } else { json!(tools) };
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> LlmRequest {
        serde_json::from_value(json!({
            "provider":"codex-test", "model":"model", "system_prompt":"instructions",
            "messages":[{"role":"user","content":"hello","timestamp_ms":0}],
            "tools":[], "temperature":null, "max_tokens":null, "timeout_ms":null,
            "streaming_timeout_ms":null, "max_retries":null
        })).unwrap()
    }

    #[test]
    fn rejects_nonempty_native_tool_appends() {
        // Spec: PROTO-API-05
        let mut req = request();
        req.native_tool_appends.push(rcode_protocol::NativeToolAppend {
            before_message: 1,
            add: Vec::new(),
            remove: Vec::new(),
        });
        assert!(encode(&req, Profile::Siwc, "account", None).is_err());
    }

    #[test]
    fn stateless_request_and_images() {
        let mut req = request();
        req.messages[0].extra.insert("images".into(), json!(["data:image/png;base64,AA=="]));
        let body = encode(&req, Profile::Siwc, "account", None).unwrap();
        assert_eq!(body["store"], false);
        assert_eq!(body["stream"], true);
        assert_eq!(body["include"], json!(["reasoning.encrypted_content"]));
        assert!(body.get("prompt_cache_key").is_none());
        assert_eq!(body["input"][0]["content"][1]["image_url"], "data:image/png;base64,AA==");
        assert!(body.get("previous_response_id").is_none());
        assert!(body.get("temperature").is_none());
    }

    #[test]
    fn continuation_is_bound_to_scope_prefix_and_projection() {
        let mut req = request();
        let items = json!([{"type":"reasoning","id":"r","encrypted_content":"opaque"},
            {"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}]);
        let envelope = continuation(&req, "account", items.clone()).unwrap();
        let mut message: DialogMessage = serde_json::from_value(json!({
            "role":"assistant","content":"answer","timestamp_ms":0
        })).unwrap();
        message.extra.insert(PROVIDER_CONTINUATION_KEY.into(), envelope);
        req.messages.push(message);
        assert_eq!(encode(&req, Profile::Siwc, "account", None).unwrap()["input"][1], items[0]);
        assert!(encode(&req, Profile::Siwc, "other", None).is_err());
        req.messages[0].content = "changed".into();
        assert!(encode(&req, Profile::Siwc, "account", None).is_err());
    }

    #[test]
    fn second_turn_replays_reasoning_and_parallel_tool_results() {
        let mut req = request();
        let items = json!([
            {"type":"reasoning","id":"r","encrypted_content":"opaque","summary":[]},
            {"type":"function_call","id":"f1","call_id":"c1","name":"first","arguments":"{\"x\":1}"},
            {"type":"function_call","id":"f2","call_id":"c2","name":"second","arguments":"{}"}
        ]);
        let envelope = continuation(&req, "device-account", items.clone()).unwrap();
        let mut assistant: DialogMessage = serde_json::from_value(json!({
            "role":"assistant","content":"","timestamp_ms":0,
            "tool_calls":[{"id":"c1","name":"first","arguments":{"x":1}},
                          {"id":"c2","name":"second","arguments":{}}]
        })).unwrap();
        assistant.extra.insert(PROVIDER_CONTINUATION_KEY.into(), envelope);
        req.messages.push(assistant);
        for id in ["c2", "c1"] {
            req.messages.push(serde_json::from_value(json!({
                "role":"tool","content":"result","tool_call_id":id,"timestamp_ms":0
            })).unwrap());
        }
        let body = encode(&req, Profile::Device, "device-account", None).unwrap();
        assert_eq!(body["include"], json!(["reasoning.encrypted_content"]));
        assert_eq!(&body["input"].as_array().unwrap()[1..4], items.as_array().unwrap());
        assert_eq!(body["input"][4]["call_id"], "c2");
        assert_eq!(body["input"][5]["call_id"], "c1");
        let oauth = encode(&req, Profile::Oauth, "device-account", None).unwrap();
        assert_eq!(oauth, body);
    }

    #[test]
    fn oauth_uses_codex_tool_and_reasoning_format() {
        let mut req = request();
        req.system_prompt = None;
        req.tools.push(rcode_protocol::ToolDefinition {
            name: "search".into(), description: "Search".into(), parameters: Vec::new(), raw_json_schema: None,
        });
        let oauth = encode(&req, Profile::Oauth, "account", None).unwrap();
        let device = encode(&req, Profile::Device, "account", None).unwrap();
        let siwc = encode(&req, Profile::Siwc, "account", None).unwrap();
        assert_eq!(oauth, device);
        assert_eq!(oauth["instructions"], "");
        assert_eq!(oauth["include"], json!(["reasoning.encrypted_content"]));
        assert_eq!(oauth["tools"][0]["type"], "function");
        assert_eq!(siwc["include"], json!(["reasoning.encrypted_content"]));
        assert_eq!(siwc["tools"][0]["type"], "namespace");
    }

    #[test]
    fn prompt_cache_key_is_validated_and_independent_of_continuation_prefix() {
        let req = request();
        let key = "a".repeat(64);
        for profile in [Profile::Siwc, Profile::Oauth, Profile::Device] {
            let without = encode(&req, profile, "account", None).unwrap();
            assert!(without.get("prompt_cache_key").is_none());
            let with = encode(&req, profile, "account", Some(&key)).unwrap();
            assert_eq!(with["prompt_cache_key"], key);
            assert_eq!(with["include"], json!(["reasoning.encrypted_content"]));
            assert!(encode(&req, profile, "account", Some("")).is_err());
            let too_long = "a".repeat(65);
            assert!(encode(&req, profile, "account", Some(&too_long)).is_err());
        }
        let items = json!([{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"}]}]);
        let before = prefix(&req, req.messages.len()).unwrap();
        let env_without = continuation(&req, "account", items).unwrap();
        let mut req_with_key = req.clone();
        let mut message: DialogMessage = serde_json::from_value(json!({
            "role":"assistant","content":"answer","timestamp_ms":0
        })).unwrap();
        message.extra.insert(PROVIDER_CONTINUATION_KEY.into(), env_without);
        req_with_key.messages.push(message);
        assert_eq!(prefix(&req, req.messages.len()).unwrap(), before);
        assert!(encode(&req_with_key, Profile::Oauth, "account", Some(&key)).is_ok());
    }

    #[test]
    fn projection_preserves_refusals_and_rejects_duplicate_calls() {
        let refusal = json!([{"type":"message","role":"assistant","content":[
            {"type":"output_text","text":"No. "},{"type":"refusal","refusal":"Cannot help."}
        ]}]);
        assert_eq!(project_output(refusal.as_array().unwrap()).unwrap().0, "No. Cannot help.");
        let duplicate = json!([
            {"type":"function_call","call_id":"same","name":"first","arguments":"{}"},
            {"type":"function_call","call_id":"same","name":"second","arguments":"{}"}
        ]);
        assert!(project_output(duplicate.as_array().unwrap()).is_err());
    }
}
