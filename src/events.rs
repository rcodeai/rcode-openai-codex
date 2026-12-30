use rcode_protocol::{DialogMessage, FinishReason, LlmResponse, LlmStreamEvent, Role, TokenMeasurements, TokenUsage};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MAX_LINE: usize = 1024 * 1024;
const MAX_EVENT: usize = 4 * 1024 * 1024;
const MAX_OUTPUT: usize = 16 * 1024 * 1024;

/// Incrementally decodes Responses SSE bytes through EOF, validating the terminal tail.
// Spec: UCOD-API-05, PROTO-API-05
#[derive(Default)]
pub(crate) struct Events {
    line: Vec<u8>,
    data: Vec<u8>,
    has_data: bool,
    text: String,
    arguments: BTreeMap<u64, String>,
    items: BTreeMap<u64, Value>,
    items_size: usize,
    terminal: Option<Value>,
    sentinel_seen: bool,
    failed: bool,
    upstream_failure: bool,
    upstream_status: Option<u16>,
    pending_cr: bool,
}

impl Events {
    pub(crate) fn new() -> Self { Self::default() }

    pub(crate) fn is_completed(&self) -> bool { self.terminal.is_some() && !self.failed }

    pub(crate) fn is_upstream_failure(&self) -> bool { self.upstream_failure }

    pub(crate) fn upstream_status(&self) -> Option<u16> { self.upstream_status }

    pub(crate) fn push(&mut self, chunk: &[u8]) -> Result<Vec<LlmStreamEvent>, String> {
        if self.failed { return Err("Invalid response stream".into()); }
        let result = self.push_inner(chunk);
        if result.is_err() { self.failed = true; }
        result
    }

    fn push_inner(&mut self, chunk: &[u8]) -> Result<Vec<LlmStreamEvent>, String> {
        let mut events = Vec::new();
        for &byte in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if byte == b'\n' { continue; }
            }
            if byte == b'\r' || byte == b'\n' {
                self.line(&mut events)?;
                self.pending_cr = byte == b'\r';
            } else {
                if self.line.len() >= MAX_LINE { return Err("Response stream line too large".into()); }
                self.line.push(byte);
            }
        }
        Ok(events)
    }

    fn line(&mut self, events: &mut Vec<LlmStreamEvent>) -> Result<(), String> {
        if self.line.is_empty() {
            if self.has_data {
                self.has_data = false;
                let data = std::mem::take(&mut self.data);
                if data == b"[DONE]" {
                    if self.terminal.is_none() || self.sentinel_seen {
                        return Err("Unexpected stream sentinel".into());
                    }
                    self.sentinel_seen = true;
                    return Ok(());
                }
                let value: Value = serde_json::from_slice(&data).map_err(|_| "Malformed response event")?;
                self.event(value, events)?;
            }
            return Ok(());
        }
        let line = std::str::from_utf8(&self.line).map_err(|_| "Invalid response stream encoding")?;
        if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            let added = rest.len() + usize::from(self.has_data);
            if self.data.len().saturating_add(added) > MAX_EVENT { return Err("Response event too large".into()); }
            if self.has_data { self.data.push(b'\n'); }
            self.has_data = true;
            self.data.extend_from_slice(rest.as_bytes());
        } else if line == "data" {
            if self.has_data {
                if self.data.len().saturating_add(1) > MAX_EVENT { return Err("Response event too large".into()); }
                self.data.push(b'\n');
            }
            self.has_data = true;
        }
        self.line.clear();
        Ok(())
    }

    fn event(&mut self, event: Value, events: &mut Vec<LlmStreamEvent>) -> Result<(), String> {
        let kind = event.get("type").and_then(Value::as_str).ok_or("Malformed response event")?;
        if self.terminal.is_some() { return Err("Events after response completion".into()); }
        match kind {
            "response.output_text.delta" | "response.refusal.delta" | "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                let delta = event.get("delta").and_then(Value::as_str).ok_or("Malformed response delta")?;
                if kind == "response.output_text.delta" || kind == "response.refusal.delta" {
                    if self.text.len().saturating_add(delta.len()) > MAX_OUTPUT { return Err("Response output too large".into()); }
                    self.text.push_str(delta);
                    events.push(LlmStreamEvent::TextDelta(delta.to_owned()));
                } else {
                    events.push(LlmStreamEvent::ThinkingDelta(delta.to_owned()));
                }
            }
            "response.function_call_arguments.delta" => {
                let index = event.get("output_index").and_then(Value::as_u64).ok_or("Malformed function arguments")?;
                let delta = event.get("delta").and_then(Value::as_str).ok_or("Malformed function arguments")?;
                if !self.arguments.contains_key(&index) && self.arguments.len() >= 4096 { return Err("Too many function calls".into()); }
                let args = self.arguments.entry(index).or_default();
                if args.len().saturating_add(delta.len()) > MAX_EVENT { return Err("Function arguments too large".into()); }
                args.push_str(delta);
                if self.arguments.values().map(String::len).sum::<usize>() > MAX_OUTPUT { return Err("Response output too large".into()); }
            }
            "response.function_call_arguments.done" => {
                let index = event.get("output_index").and_then(Value::as_u64).ok_or("Malformed function arguments")?;
                let args = event.get("arguments").and_then(Value::as_str).ok_or("Malformed function arguments")?;
                if args.len() > MAX_EVENT { return Err("Function arguments too large".into()); }
                if let Some(previous) = self.arguments.get(&index) {
                    if previous != args { return Err("Inconsistent function arguments".into()); }
                }
                if !self.arguments.contains_key(&index) {
                    if self.arguments.len() >= 4096 { return Err("Too many function calls".into()); }
                    if self.arguments.values().map(String::len).sum::<usize>().saturating_add(args.len()) > MAX_OUTPUT { return Err("Response output too large".into()); }
                }
                self.arguments.insert(index, args.to_owned());
            }
            "response.output_item.done" => {
                let index = event.get("output_index").and_then(Value::as_u64).ok_or("Malformed output item")?;
                let item = event.get("item").filter(|item| item.is_object()).ok_or("Malformed output item")?;
                if self.items.contains_key(&index) { return Err("Duplicate output item".into()); }
                if self.items.len() >= 4096 { return Err("Too many output items".into()); }
                let size = serde_json::to_vec(item).map_err(|_| "Malformed output item")?.len();
                self.items_size = self.items_size.saturating_add(size);
                if self.items_size > MAX_OUTPUT { return Err("Response output too large".into()); }
                self.items.insert(index, item.clone());
            }
            "response.completed" => {
                let response = event.get("response").filter(|v| v.is_object()).ok_or("Malformed response completion")?;
                if response.get("status").is_some_and(|status| status.as_str() != Some("completed"))
                    || (response.get("status").is_none() && !response.get("id").and_then(Value::as_str).is_some_and(|id| !id.is_empty()))
                    || response.get("output").is_some_and(|output| !output.is_array()) {
                    return Err("Malformed response completion".into());
                }
                self.terminal = Some(response.clone());
            }
            "response.failed" | "response.incomplete" | "error" => {
                self.upstream_failure = true;
                self.upstream_status = match event.pointer("/error/code").or_else(|| event.pointer("/response/error/code")).and_then(Value::as_str) {
                    Some("rate_limit_exceeded") => Some(429),
                    Some("server_error") => Some(500),
                    _ => None,
                };
                return Err("Upstream response failed or was incomplete".into());
            }
            _ => {}
        }
        Ok(())
    }

    /// Returns the final response and the complete native output array for continuation.
    pub(crate) fn finish(mut self) -> Result<(LlmResponse, Value), String> {
        if self.failed || !self.line.is_empty() || self.has_data || !self.data.is_empty() { return Err("Interrupted response stream".into()); }
        let response = self.terminal.take().ok_or("Response stream ended before completion")?;
        let output = if let Some(output) = response.get("output").and_then(Value::as_array) {
            for (&index, item) in &self.items {
                if output.get(index as usize) != Some(item) { return Err("Inconsistent output item".into()); }
            }
            output.clone()
        } else {
            let mut output = Vec::with_capacity(self.items.len());
            for (index, item) in self.items {
                if index != output.len() as u64 { return Err("Missing output item".into()); }
                output.push(item);
            }
            output
        };
        for (&index, args) in &self.arguments {
            let item = output.get(index as usize).ok_or("Missing function call")?;
            if item.get("type").and_then(Value::as_str) != Some("function_call")
                || item.get("arguments").and_then(Value::as_str) != Some(args.as_str()) {
                return Err("Inconsistent function arguments".into());
            }
        }
        let (final_text, calls) = crate::request::project_output(&output)?;
        if !self.text.is_empty() && self.text != final_text { return Err("Inconsistent response text".into()); }
        let usage = response.get("usage").filter(|v| !v.is_null());
        let input = usage.and_then(|v| v.get("input_tokens")).and_then(Value::as_u64);
        let output_tokens = usage.and_then(|v| v.get("output_tokens")).and_then(Value::as_u64);
        let cached = usage.and_then(|v| v.pointer("/input_tokens_details/cached_tokens")).and_then(Value::as_u64);
        let usage = TokenUsage { input_tokens: input.unwrap_or(0), output_tokens: output_tokens.unwrap_or(0), measured: TokenMeasurements { input_tokens: input, output_tokens, cache_read_input_tokens: cached, cache_write_input_tokens: None } };
        let finish_reason = if calls.is_empty() { FinishReason::Stop } else { FinishReason::ToolCalls };
        let message = DialogMessage { id: None, role: Role::Assistant, content: final_text, tool_calls: calls, tool_call_id: None, timestamp_ms: 0, extra: Map::new() };
        Ok((LlmResponse { message, finish_reason, usage, request_output_duration_ns: None, extra: Map::new() }, Value::Array(output)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_stream_and_parallel_tools() {
        let wire = concat!(
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\r\n\r\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"a\\\":1}\"}\n\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":2,\"delta\":\"{\\\"b\\\":2}\"}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hi\"}]},{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"one\",\"arguments\":\"{\\\"a\\\":1}\"},{\"type\":\"function_call\",\"call_id\":\"c2\",\"name\":\"two\",\"arguments\":\"{\\\"b\\\":2}\"}],\"usage\":{\"input_tokens\":3,\"output_tokens\":4}}}\n\n"
        );
        let mut decoder = Events::new();
        let mut events = Vec::new();
        for chunk in wire.as_bytes().chunks(3) { events.extend(decoder.push(chunk).unwrap()); }
        assert!(matches!(&events[0], LlmStreamEvent::TextDelta(text) if text == "hi"));
        let (response, native) = decoder.finish().unwrap();
        assert_eq!(response.message.tool_calls.len(), 2);
        assert_eq!(response.message.tool_calls[1].arguments["b"], 2);
        assert_eq!(response.usage.measured.input_tokens, Some(3));
        assert_eq!(native.as_array().unwrap().len(), 3);
    }

    #[test]
    fn sparse_completion_and_trailing_marker() {
        let wire = concat!(
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"rs_1\",\"type\":\"reasoning\",\"summary\":[],\"encrypted_content\":\"opaque\"}}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"refusal\",\"refusal\":\"Cannot help.\"}]}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"usage\":{\"input_tokens\":7,\"output_tokens\":4}}}\n\n",
            "data: [DONE]\n\n"
        );
        let mut decoder = Events::new();
        decoder.push(wire.as_bytes()).unwrap();
        assert!(decoder.is_completed());
        let (response, items) = decoder.finish().unwrap();
        assert_eq!(response.message.content, "Cannot help.");
        assert_eq!(response.usage.measured.input_tokens, Some(7));
        assert_eq!(items[0]["encrypted_content"], "opaque");
    }

    #[test]
    fn output_snapshots_must_agree() {
        let mut decoder = Events::new();
        decoder.push(concat!(
            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"output\":[]}}\n\n"
        ).as_bytes()).unwrap();
        assert!(decoder.finish().is_err());
    }

    #[test]
    fn upstream_failure_is_distinct_from_malformed_stream() {
        let mut decoder = Events::new();
        assert!(decoder.push(b"data: {\"type\":\"error\",\"error\":{\"code\":\"rate_limit_exceeded\"}}\n\n").is_err());
        assert!(decoder.is_upstream_failure());
        assert_eq!(decoder.upstream_status(), Some(429));
        let mut malformed = Events::new();
        assert!(malformed.push(b"data: invalid\n\n").is_err());
        assert!(!malformed.is_upstream_failure());
        assert_eq!(malformed.upstream_status(), None);
    }

    #[test]
    fn rejects_interrupted_and_failed_streams() {
        let mut interrupted = Events::new();
        interrupted.push(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n").unwrap();
        assert!(interrupted.finish().is_err());
        let mut failed = Events::new();
        assert!(failed.push(b"data: {\"type\":\"response.failed\"}\n\n").is_err());
        assert!(failed.finish().is_err());
        let mut malformed = Events::new();
        assert!(malformed.push(b"data: not-json\n\n").is_err());
    }

    #[test]
    fn parses_cached_tokens_and_validates_terminal_tail() {
        let completed = "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}],\"usage\":{\"input_tokens\":1000,\"output_tokens\":12,\"input_tokens_details\":{\"cached_tokens\":768}}}}\n\n";
        let mut valid = Events::new();
        valid.push(completed.as_bytes()).unwrap();
        valid.push(b"data: [DONE]\n\n").unwrap();
        let (response, _) = valid.finish().unwrap();
        assert_eq!(response.usage.measured.cache_read_input_tokens, Some(768));

        let mut pre_sentinel = Events::new();
        assert!(pre_sentinel.push(b"data: [DONE]\n\n").is_err());
        assert!(pre_sentinel.finish().is_err());

        let mut dup_sentinel = Events::new();
        dup_sentinel.push(completed.as_bytes()).unwrap();
        dup_sentinel.push(b"data: [DONE]\n\n").unwrap();
        assert!(dup_sentinel.push(b"data: [DONE]\n\n").is_err());
        assert!(dup_sentinel.finish().is_err());

        let mut extra_event = Events::new();
        extra_event.push(completed.as_bytes()).unwrap();
        assert!(extra_event.push(b"data: {\"type\":\"response.created\"}\n\n").is_err());
        assert!(extra_event.finish().is_err());

        let mut empty_data = Events::new();
        empty_data.push(completed.as_bytes()).unwrap();
        assert!(empty_data.push(b"data:\n\n").is_err());
        assert!(empty_data.finish().is_err());

        let mut partial_line = Events::new();
        partial_line.push(completed.as_bytes()).unwrap();
        partial_line.push(b"data: [DONE").unwrap();
        assert!(partial_line.finish().is_err());

        let mut partial_frame = Events::new();
        partial_frame.push(completed.as_bytes()).unwrap();
        partial_frame.push(b"data: [DONE]\n").unwrap();
        assert!(partial_frame.finish().is_err());

        let mut bad_utf8 = Events::new();
        bad_utf8.push(completed.as_bytes()).unwrap();
        assert!(bad_utf8.push(b":\xff\n").is_err());
        assert!(bad_utf8.finish().is_err());
    }
}
