use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use rcode_protocol::{UsageLimit, UsageScope, UsageUnit};
use reqwest::header::HeaderMap;
use serde_json::Value;

fn percent(value: f64) -> Option<f64> {
    (value.is_finite() && (0.0..=100.0).contains(&value)).then_some(value / 100.0)
}

fn milliseconds(value: Option<u64>, multiplier: u64) -> Option<u64> {
    value.and_then(|value| value.checked_mul(multiplier))
}

fn window(id: &str, name: &str, part: &str, scope: UsageScope, used: f64, duration: Option<u64>, reset: Option<u64>) -> Option<UsageLimit> {
    let used = percent(used)?;
    Some(UsageLimit {
        id: format!("{id}-{part}"),
        label: format!("{name} {part}"),
        scope,
        unit: UsageUnit::Percentage,
        total: None,
        used: None,
        remaining: None,
        remaining_ratio: Some(1.0 - used),
        used_ratio: Some(used),
        window_ms: duration,
        reset_at_ms: reset,
    })
}

fn scope(id: &str) -> UsageScope {
    if id == "codex" { UsageScope::Account } else { UsageScope::Custom(id.to_owned()) }
}

fn body_windows(out: &mut Vec<UsageLimit>, id: &str, name: &str, rate: &Value) {
    for part in ["primary", "secondary"] {
        let Some(item) = rate.get(format!("{part}_window")) else { continue };
        let Some(used) = item.get("used_percent").and_then(Value::as_f64) else { continue };
        if let Some(limit) = window(id, name, part, scope(id), used,
            milliseconds(item.get("limit_window_seconds").and_then(Value::as_u64), 1_000),
            milliseconds(item.get("reset_at").and_then(Value::as_u64), 1_000)) {
            out.push(limit);
        }
    }
}

pub(super) fn parse(body: &Value, expected_account: &str) -> Result<Vec<UsageLimit>, String> {
    let object = body.as_object().ok_or_else(|| "Invalid quota response".to_owned())?;
    if let Some(account) = object.get("account_id") {
        if account.as_str() != Some(expected_account) {
            return Err("Quota account mismatch".into());
        }
    }
    let mut limits = Vec::new();
    if let Some(rate) = object.get("rate_limit") {
        body_windows(&mut limits, "codex", "Codex", rate);
    }
    if let Some(additional) = object.get("additional_rate_limits").and_then(Value::as_array) {
        for item in additional {
            let Some(id) = item.get("metered_feature").and_then(Value::as_str).filter(|id| !id.is_empty()) else { continue };
            let name = item.get("limit_name").and_then(Value::as_str).filter(|name| !name.is_empty()).unwrap_or(id);
            let id = id.replace('-', "_");
            if let Some(rate) = item.get("rate_limit") { body_windows(&mut limits, &id, name, rate); }
        }
    }
    Ok(limits)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn number(headers: &HeaderMap, name: &str) -> Option<f64> {
    header(headers, name)?.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0)
}

fn duration_ms(value: &str) -> Option<u64> {
    if value.is_empty() { return None; }
    let mut rest = value;
    let mut total = 0u64;
    while !rest.is_empty() {
        let n = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if n == 0 { return None; }
        let amount = rest[..n].parse::<u64>().ok()?;
        rest = &rest[n..];
        let (unit, multiplier) = if rest.starts_with("ms") { (2, 1) }
            else if rest.starts_with('s') { (1, 1_000) }
            else if rest.starts_with('m') { (1, 60_000) }
            else if rest.starts_with('h') { (1, 3_600_000) }
            else if rest.starts_with('d') { (1, 86_400_000) }
            else { return None };
        total = total.checked_add(amount.checked_mul(multiplier)?)?;
        rest = &rest[unit..];
    }
    Some(total)
}

pub(super) fn headers(headers: &HeaderMap) -> Vec<UsageLimit> {
    let mut families = BTreeSet::new();
    for name in headers.keys() {
        let name = name.as_str();
        for suffix in ["-primary-used-percent", "-secondary-used-percent"] {
            if let Some(id) = name.strip_prefix("x-").and_then(|name| name.strip_suffix(suffix)).filter(|id| !id.is_empty() && *id != "ratelimit") {
                families.insert(id);
            }
        }
    }
    let mut limits = Vec::new();
    for family in families {
        let id = family.replace('-', "_");
        let name_key = format!("x-{family}-limit-name");
        let name = header(headers, &name_key).filter(|name| !name.is_empty()).unwrap_or(if family == "codex" { "Codex" } else { family });
        for part in ["primary", "secondary"] {
            let prefix = format!("x-{family}-{part}");
            let Some(used) = number(headers, &format!("{prefix}-used-percent")) else { continue };
            let duration = header(headers, &format!("{prefix}-window-minutes")).and_then(|s| s.parse::<u64>().ok());
            let reset = header(headers, &format!("{prefix}-reset-at")).and_then(|s| s.parse::<u64>().ok());
            if let Some(limit) = window(&id, name, part, scope(&id), used, milliseconds(duration, 60_000), milliseconds(reset, 1_000)) {
                limits.push(limit);
            }
        }
    }
    for (kind, unit) in [("requests", UsageUnit::Requests), ("tokens", UsageUnit::Tokens)] {
        let total = number(headers, &format!("x-ratelimit-limit-{kind}"));
        let remaining = number(headers, &format!("x-ratelimit-remaining-{kind}"));
        if total.is_none() && remaining.is_none() { continue; }
        let ratio = match (total, remaining) {
            (Some(total), Some(remaining)) if total > 0.0 && remaining <= total => Some(remaining / total),
            _ => None,
        };
        let reset_at_ms = header(headers, &format!("x-ratelimit-reset-{kind}"))
            .and_then(duration_ms)
            .and_then(|duration| SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis().try_into().ok().and_then(|now: u64| now.checked_add(duration)));
        limits.push(UsageLimit {
            id: format!("api-{kind}"), label: format!("API {kind}"),
            scope: UsageScope::Custom("api rate limit".into()), unit, total, used: None, remaining,
            remaining_ratio: ratio, used_ratio: ratio.map(|value| 1.0 - value), window_ms: None, reset_at_ms,
        });
    }
    limits
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn active_windows_and_account_binding() {
        let body = json!({"account_id":"account", "rate_limit": {
            "primary_window":{"used_percent":25,"limit_window_seconds":18000,"reset_at":123},
            "secondary_window":{"used_percent":80,"limit_window_seconds":604800,"reset_at":456}},
            "additional_rate_limits":[{"metered_feature":"code_review","limit_name":"Review", "rate_limit":{
                "primary_window":{"used_percent":50,"limit_window_seconds":3600}}}]});
        let limits = parse(&body, "account").unwrap();
        assert_eq!(limits.len(), 3);
        assert_eq!(limits[0].scope, UsageScope::Account);
        assert_eq!(limits[0].window_ms, Some(18_000_000));
        assert_eq!(limits[0].reset_at_ms, Some(123_000));
        assert_eq!(limits[0].remaining_ratio, Some(0.75));
        assert_eq!(limits[2].scope, UsageScope::Custom("code_review".into()));
        assert!(parse(&body, "other").is_err());
    }

    #[test]
    fn invalid_and_missing_windows_are_not_zero() {
        let body = json!({"rate_limit":{"primary_window":{"used_percent":101},"secondary_window":{"used_percent":-1}},
            "additional_rate_limits":[{"rate_limit":{"primary_window":{"used_percent":0}}}]});
        assert!(parse(&body, "account").unwrap().is_empty());
        assert!(parse(&json!([]), "account").is_err());
    }

    #[test]
    fn passive_windows_and_api_rates_are_separate() {
        let mut map = HeaderMap::new();
        for (key, value) in [("x-codex-primary-used-percent", "20"), ("x-codex-primary-window-minutes", "300"),
            ("x-codex-secondary-used-percent", "75"), ("x-codex-secondary-reset-at", "100"),
            ("x-codex-other-primary-used-percent", "10"), ("x-codex-other-limit-name", "Other"),
            ("x-ratelimit-limit-requests", "100"), ("x-ratelimit-remaining-requests", "25")] {
            map.insert(reqwest::header::HeaderName::from_bytes(key.as_bytes()).unwrap(), value.parse().unwrap());
        }
        let limits = headers(&map);
        assert_eq!(limits.len(), 4);
        assert_eq!(limits[0].window_ms, Some(18_000_000));
        assert_eq!(limits[1].reset_at_ms, Some(100_000));
        assert_eq!(limits[2].id, "codex_other-primary");
        assert_eq!(limits[2].scope, UsageScope::Custom("codex_other".into()));
        assert_eq!(limits[3].remaining_ratio, Some(0.25));
        assert_eq!(limits[3].scope, UsageScope::Custom("api rate limit".into()));
        assert_eq!(duration_ms("1h2m3s4ms"), Some(3_723_004));
        assert_eq!(duration_ms("3x"), None);
    }
}
