use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{digest, rand::{SecureRandom, SystemRandom}};
use serde::Deserialize;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, time::{self, Instant}};

use crate::{identity, Credential, Profile, Registration, Result, Tokens};

const AUTH: &str = "https://auth.openai.com";
const SIWC_TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
const DEVICE_TOKEN: &str = "https://auth.openai.com/oauth/token";
const RESOURCE: &str = "https://api.openai.com/v1";
const DYNAMIC: &str = "dynamic_agent_client";
const CODEX_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const MAX_BODY: usize = 64 * 1024;
const LIFETIME: Duration = Duration::from_secs(15 * 60);

pub(crate) struct Challenge {
    pub(crate) instructions: String,
    flow: Flow,
    deadline: Instant,
    prior: Option<Registration>,
}

enum Flow {
    Browser { profile: Profile, listener: TcpListener, redirect: String, state: String, nonce: String, verifier: String, client_id: Option<String> },
    Device { client_id: String, device_auth_id: String, user_code: String, interval: Duration },
}

fn random() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| "Unable to generate authorization randomness".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()).as_ref())
}

#[derive(Deserialize)]
struct DeviceResponse {
    device_auth_id: String,
    #[serde(alias = "usercode")]
    user_code: String,
    #[serde(default)]
    interval: Option<serde_json::Value>,
    #[serde(default)]
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct DeviceCode { authorization_code: String, code_challenge: String, code_verifier: String }

#[derive(Deserialize)]
struct Discovery { issuer: String, revocation_endpoint: String }

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<u64>,
    token_type: Option<String>,
    scope: Option<String>,
}

async fn body(mut response: reqwest::Response) -> Result<Vec<u8>> {
    time::timeout(Duration::from_secs(30), async move {
        if response.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            return Err("Authorization response too large".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "Authorization response failed".to_string())? {
            if bytes.len().saturating_add(chunk.len()) > MAX_BODY { return Err("Authorization response too large".into()); }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }).await.map_err(|_| "Authorization response timed out".to_string())?
}

async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    time::timeout(Duration::from_secs(30), request.send()).await
        .map_err(|_| "Authorization request timed out".to_string())?
        .map_err(|_| "Authorization request failed".to_string())
}

fn device_client(prior: Option<&Registration>, configured: Option<&str>) -> Result<String> {
    let client = prior.map(|p| p.client_id.as_str()).or(configured).unwrap_or(CODEX_CLIENT_ID);
    if client.trim().is_empty() { return Err("Invalid device client ID".into()); }
    Ok(client.to_owned())
}

fn authorize_url(profile: Profile, client_id: Option<&str>, host_id: &str, redirect: &str, state: &str, nonce: &str, verifier: &str) -> Result<reqwest::Url> {
    let endpoint = if profile == Profile::Siwc { "/api/accounts/authorize" } else { "/oauth/authorize" };
    let mut url = reqwest::Url::parse(&format!("{AUTH}{endpoint}")).map_err(|_| "Invalid authorization endpoint".to_string())?;
    {
        let mut q = url.query_pairs_mut();
        if profile == Profile::Siwc {
            q.append_pair("client_id", client_id.unwrap_or(DYNAMIC));
            if client_id.is_none() { q.append_pair("agent_name_hint", "rcode"); }
            q.append_pair("ext_agent_host_id", host_id)
                .append_pair("scope", "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct")
                .append_pair("resource", RESOURCE);
        } else {
            q.append_pair("client_id", client_id.unwrap_or(CODEX_CLIENT_ID))
                .append_pair("scope", "openid profile email offline_access api.connectors.read api.connectors.invoke")
                .append_pair("id_token_add_organizations", "true")
                .append_pair("codex_cli_simplified_flow", "true")
                .append_pair("originator", "rcode");
        }
        q.append_pair("response_type", "code").append_pair("redirect_uri", redirect)
            .append_pair("state", state).append_pair("nonce", nonce)
            .append_pair("code_challenge_method", "S256").append_pair("code_challenge", &challenge(verifier));
    }
    Ok(url)
}

async fn browser_listener(profile: Profile) -> Result<TcpListener> {
    if profile == Profile::Siwc {
        return TcpListener::bind("127.0.0.1:0").await.map_err(|_| "Unable to start authorization callback".to_string());
    }
    for port in [1455, 1457] {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await { return Ok(listener); }
    }
    Err("Unable to bind an authorized Codex callback port".into())
}

pub(crate) async fn start(client: &reqwest::Client, profile: Profile, host_id: &str, prior: Option<&Registration>, device_client_id: Option<&str>) -> Result<Challenge> {
    if prior.is_some_and(|p| p.profile != profile) { return Err("Authorization profile mismatch".into()); }
    let deadline = Instant::now() + LIFETIME;
    let prior = prior.cloned();
    match profile {
        Profile::Siwc | Profile::Oauth => {
            let listener = browser_listener(profile).await?;
            let port = listener.local_addr().map_err(|_| "Unable to start authorization callback".to_string())?.port();
            let host = if profile == Profile::Siwc { "127.0.0.1" } else { "localhost" };
            let redirect = format!("http://{host}:{port}/auth/callback");
            let state = random()?;
            let nonce = random()?;
            let verifier = random()?;
            let client_id = if profile == Profile::Siwc {
                prior.as_ref().map(|p| p.client_id.clone())
            } else {
                Some(prior.as_ref().map(|p| p.client_id.as_str()).unwrap_or(CODEX_CLIENT_ID).to_owned())
            };
            let url = authorize_url(profile, client_id.as_deref(), host_id, &redirect, &state, &nonce, &verifier)?;
            Ok(Challenge { instructions: format!("Continue with ChatGPT: {url}"), flow: Flow::Browser { profile, listener, redirect, state, nonce, verifier, client_id }, deadline, prior })
        }
        Profile::Device => {
            let client_id = device_client(prior.as_ref(), device_client_id)?;
            let response = send(client.post(format!("{AUTH}/api/accounts/deviceauth/usercode")).json(&serde_json::json!({"client_id": client_id}))).await?;
            if !response.status().is_success() { return Err("Device authorization is unavailable or the client is not supported".into()); }
            let data: DeviceResponse = serde_json::from_slice(&body(response).await?).map_err(|_| "Invalid device authorization response".to_string())?;
            if data.user_code.is_empty() || data.device_auth_id.is_empty() { return Err("Invalid device authorization response".into()); }
            let interval = match data.interval { Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(), Some(serde_json::Value::Number(n)) => n.as_u64(), None => Some(5), _ => None }.filter(|n| (1..=60).contains(n)).ok_or_else(|| "Invalid device polling interval".to_string())?;
            let deadline = deadline.min(Instant::now() + Duration::from_secs(data.expires_in.unwrap_or(900).min(900)));
            Ok(Challenge { instructions: format!("Open https://auth.openai.com/codex/device and enter code: {}", data.user_code), flow: Flow::Device { client_id, device_auth_id: data.device_auth_id, user_code: data.user_code, interval: Duration::from_secs(interval) }, deadline, prior })
        }
    }
}

struct Callback { code: String, client_id: String }

fn callback(target: &str, state: &str, selected: Option<&str>) -> Result<Option<Callback>> {
    let Some(query) = target.strip_prefix("/auth/callback?") else { return Ok(None); };
    if query.contains('#') { return Ok(None); }
    let url = reqwest::Url::parse(&format!("http://127.0.0.1/auth/callback?{query}")).map_err(|_| "Invalid authorization callback".to_string())?;
    let mut params = std::collections::HashMap::new();
    for (key, value) in url.query_pairs() {
        if params.insert(key.into_owned(), value.into_owned()).is_some() { return Ok(None); }
    }
    if params.get("state").map(String::as_str) != Some(state) { return Ok(None); }
    if params.contains_key("error") { return Err("Authorization was denied".into()); }
    let code = params.remove("code").filter(|s| !s.is_empty()).ok_or_else(|| "Authorization code missing".to_string())?;
    let supplied = params.remove("client_id").filter(|s| !s.is_empty());
    if selected.is_some() && supplied.as_deref().is_some_and(|id| Some(id) != selected) { return Err("Authorization client mismatch".into()); }
    let client_id = selected.map(str::to_owned).or(supplied).filter(|s| s != DYNAMIC).ok_or_else(|| "Issued client ID missing".to_string())?;
    Ok(Some(Callback { code, client_id }))
}

async fn receive(listener: TcpListener, redirect: &str, state: &str, selected: Option<&str>) -> Result<Callback> {
    let callback_url = reqwest::Url::parse(redirect).map_err(|_| "Invalid authorization callback".to_string())?;
    let authority = format!("{}:{}", callback_url.host_str().ok_or_else(|| "Invalid authorization callback".to_string())?, callback_url.port().ok_or_else(|| "Invalid authorization callback".to_string())?);
    loop {
        let (mut stream, peer) = listener.accept().await.map_err(|_| "Authorization callback failed".to_string())?;
        if !peer.ip().is_loopback() { continue; }
        let attempt = async {
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream.read(&mut chunk).await.ok()?;
                if n == 0 || request.len() + n > 8192 { return None; }
                request.extend_from_slice(&chunk[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") { break; }
            }
            let text = std::str::from_utf8(&request).ok()?;
            let mut lines = text.split("\r\n");
            let mut parts = lines.next()?.split_whitespace();
            let (Some("GET"), Some(target), Some("HTTP/1.1"), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return None; };
            let hosts: Vec<_> = lines.take_while(|line| !line.is_empty()).filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("host").then_some(value.trim())
            }).collect();
            if hosts.as_slice() != [authority.as_str()] { return None; }
            Some(callback(target, state, selected))
        };
        let result = match time::timeout(Duration::from_secs(5), attempt).await {
            Ok(Some(result)) => result,
            _ => continue,
        };
        if matches!(&result, Ok(None)) { continue; }
        let message = if result.is_ok() { "Authorization received. You may close this window." } else { "Authorization failed. You may close this window." };
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}", message.len());
        let _ = time::timeout(Duration::from_secs(1), stream.write_all(response.as_bytes())).await;
        return result.and_then(|value| value.ok_or_else(|| "Invalid authorization callback".to_string()));
    }
}

fn token_endpoint(profile: Profile) -> &'static str {
    match profile { Profile::Siwc => SIWC_TOKEN, Profile::Device | Profile::Oauth => DEVICE_TOKEN }
}

fn exchange_request(client: &reqwest::Client, profile: Profile, client_id: &str, code: &str, verifier: &str, redirect: &str) -> reqwest::RequestBuilder {
    let mut form = vec![("grant_type", "authorization_code"), ("client_id", client_id), ("code", code), ("code_verifier", verifier), ("redirect_uri", redirect)];
    if profile == Profile::Siwc { form.push(("resource", RESOURCE)); }
    client.post(token_endpoint(profile)).form(&form)
}

async fn exchange(client: &reqwest::Client, profile: Profile, client_id: &str, code: &str, verifier: &str, redirect: &str) -> Result<TokenResponse> {
    let response = send(exchange_request(client, profile, client_id, code, verifier, redirect)).await?;
    if !response.status().is_success() { return Err("Token request was rejected".into()); }
    let data: TokenResponse = serde_json::from_slice(&body(response).await?).map_err(|_| "Invalid token response".to_string())?;
    validate_response(profile, &data, false)?;
    Ok(data)
}

fn validate_response(profile: Profile, data: &TokenResponse, refresh: bool) -> Result<()> {
    if data.access_token.as_ref().is_some_and(|s| s.is_empty())
        || (!refresh && data.access_token.is_none())
        || data.refresh_token.as_ref().is_some_and(|s| s.is_empty())
        || data.id_token.as_ref().is_some_and(|s| s.is_empty())
        || data.token_type.as_ref().is_some_and(|s| !s.eq_ignore_ascii_case("bearer"))
        || data.expires_in.is_some_and(|n| n == 0 || n > i64::MAX as u64 || crate::now().checked_add(n as i64).is_none())
        || (profile == Profile::Siwc && (data.token_type.is_none() || data.expires_in.is_none()))
        || (profile == Profile::Siwc && refresh && data.refresh_token.is_none())
    { return Err("Invalid token response".into()); }
    if profile == Profile::Siwc && (!refresh || data.scope.is_some())
        && !data.scope.as_deref().unwrap_or("").split_whitespace().any(|s| s == "chatgpt.tokens.use.direct")
    { return Err("ChatGPT plan access was not granted".into()); }
    Ok(())
}

fn tokens_from_response(data: TokenResponse, old: Option<&Tokens>) -> Result<Tokens> {
    let expires_at = if data.access_token.is_none() {
        old.map(|tokens| tokens.expires_at).ok_or_else(|| "Access token missing".to_string())?
    } else {
        match data.expires_in {
            Some(seconds) => crate::now().checked_add(seconds as i64).ok_or_else(|| "Invalid token expiry".to_string())?,
            // The device protocol may omit access-token lifetime; refresh on a 401 instead.
            None => i64::MAX,
        }
    };
    Ok(Tokens {
        access_token: data.access_token.or_else(|| old.map(|t| t.access_token.clone())).filter(|s| !s.is_empty()).ok_or_else(|| "Access token missing".to_string())?,
        refresh_token: data.refresh_token.or_else(|| old.and_then(|t| t.refresh_token.clone())),
        id_token: data.id_token.or_else(|| old.and_then(|t| t.id_token.clone())),
        expires_at,
    })
}

async fn verify_tokens(client: &reqwest::Client, profile: Profile, client_id: String, tokens: Tokens, nonce: Option<&str>, prior: Option<&Registration>) -> Result<Credential> {
    let identity = identity::verify(client, tokens.id_token.as_deref().ok_or_else(|| "Identity token missing".to_string())?, &client_id, nonce, profile).await?;
    let registration = Registration { profile, client_id, identity };
    if prior.is_some_and(|p| !identity::same_account(p, &registration)) { return Err("Authorized account does not match the selected registration".into()); }
    Ok(Credential { registration, tokens })
}

async fn credential(client: &reqwest::Client, profile: Profile, client_id: String, data: TokenResponse, nonce: Option<&str>, prior: Option<&Registration>, old: Option<&Tokens>) -> Result<Credential> {
    let tokens = tokens_from_response(data, old)?;
    verify_tokens(client, profile, client_id, tokens, nonce, prior).await
}

fn device_pending(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::NOT_FOUND
}

impl Challenge {
    pub(crate) async fn finish(self, client: &reqwest::Client) -> Result<Credential> {
        let deadline = self.deadline;
        time::timeout_at(deadline, async move {
            match self.flow {
                Flow::Browser { profile, listener, redirect, state, nonce, verifier, client_id } => {
                    let result = receive(listener, &redirect, &state, client_id.as_deref()).await?;
                    let data = exchange(client, profile, &result.client_id, &result.code, &verifier, &redirect).await?;
                    credential(client, profile, result.client_id, data, Some(&nonce), self.prior.as_ref(), None).await
                }
                Flow::Device { client_id, device_auth_id, user_code, interval } => {
                    loop {
                        let response = send(client.post(format!("{AUTH}/api/accounts/deviceauth/token")).json(&serde_json::json!({"device_auth_id": device_auth_id, "user_code": user_code}))).await?;
                        if response.status().is_success() {
                            let code: DeviceCode = serde_json::from_slice(&body(response).await?).map_err(|_| "Invalid device authorization response".to_string())?;
                            if code.authorization_code.is_empty() || code.code_verifier.is_empty() || challenge(&code.code_verifier) != code.code_challenge { return Err("Invalid device authorization response".into()); }
                            let redirect = format!("{AUTH}/deviceauth/callback");
                            let data = exchange(client, Profile::Device, &client_id, &code.authorization_code, &code.code_verifier, &redirect).await?;
                            return credential(client, Profile::Device, client_id, data, None, self.prior.as_ref(), None).await;
                        }
                        if !device_pending(response.status()) { return Err("Device authorization was denied".into()); }
                        time::sleep(interval).await;
                    }
                }
            }
        }).await.map_err(|_| "Authorization expired".to_string())?
    }
}

pub(crate) enum RefreshError {
    Unchanged(String),
    Rejected(String),
    Uncertain(String),
    Pending(Tokens, String),
}

pub(crate) async fn verify_pending(client: &reqwest::Client, registration: &Registration, tokens: Tokens) -> std::result::Result<Credential, RefreshError> {
    if tokens.expires_at == i64::MIN {
        return Err(RefreshError::Pending(tokens, "The refreshed grant cannot be validated; reauthorization is required".into()));
    }
    match verify_tokens(client, registration.profile, registration.client_id.clone(), tokens.clone(), None, Some(registration)).await {
        Ok(credential) => Ok(credential),
        Err(error) => Err(RefreshError::Pending(tokens, error)),
    }
}

fn refresh_request(client: &reqwest::Client, profile: Profile, client_id: &str, token: &str) -> std::result::Result<reqwest::Request, RefreshError> {
    match profile {
        Profile::Siwc => client.post(SIWC_TOKEN).form(&[("grant_type", "refresh_token"), ("client_id", client_id), ("refresh_token", token), ("resource", RESOURCE)]),
        Profile::Device | Profile::Oauth => client.post(DEVICE_TOKEN).json(&serde_json::json!({"grant_type": "refresh_token", "client_id": client_id, "refresh_token": token})),
    }.build().map_err(|_| RefreshError::Unchanged("Unable to prepare refresh request".into()))
}

fn quarantine_response(profile: Profile, data: TokenResponse, old: &Tokens) -> Tokens {
    Tokens {
        access_token: data.access_token.unwrap_or_else(|| old.access_token.clone()),
        refresh_token: if profile == Profile::Siwc { data.refresh_token } else { data.refresh_token.or_else(|| old.refresh_token.clone()) },
        id_token: data.id_token.or_else(|| old.id_token.clone()),
        expires_at: i64::MIN,
    }
}

pub(crate) async fn refresh(client: &reqwest::Client, old: &Credential) -> std::result::Result<Credential, RefreshError> {
    let token = old.tokens.refresh_token.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| RefreshError::Unchanged("Refresh token unavailable".into()))?;
    let profile = old.registration.profile;
    let client_id = old.registration.client_id.as_str();
    let request = refresh_request(client, profile, client_id, token)?;
    let response = match time::timeout(Duration::from_secs(30), client.execute(request)).await {
        Err(_) => return Err(RefreshError::Uncertain("Refresh outcome is unknown".into())),
        Ok(Err(error)) if error.is_connect() => return Err(RefreshError::Unchanged("Refresh connection failed".into())),
        Ok(Err(_)) => return Err(RefreshError::Uncertain("Refresh outcome is unknown".into())),
        Ok(Ok(response)) => response,
    };
    let status = response.status();
    let bytes = body(response).await.map_err(RefreshError::Uncertain)?;
    if !status.is_success() {
        let error = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
        let code = error.as_ref().and_then(|v| v.get("error")).and_then(|v| v.as_str().or_else(|| v.get("code").and_then(|c| c.as_str())));
        if status == reqwest::StatusCode::UNAUTHORIZED || code.is_some_and(|s| matches!(s, "invalid_grant" | "refresh_token_expired" | "refresh_token_reused" | "refresh_token_invalidated")) {
            return Err(RefreshError::Rejected("Refresh was rejected; reauthorization is required".into()));
        }
        return Err(if status.is_client_error() { RefreshError::Unchanged("Refresh request was rejected".into()) } else { RefreshError::Uncertain("Refresh outcome is unknown".into()) });
    }
    let data: TokenResponse = serde_json::from_slice(&bytes).map_err(|_| RefreshError::Uncertain("Invalid refresh response".into()))?;
    if let Err(error) = validate_response(profile, &data, true) {
        let tokens = quarantine_response(profile, data, &old.tokens);
        return Err(RefreshError::Pending(tokens, error));
    }
    let identity_unchanged = data.id_token.is_none();
    let tokens = tokens_from_response(data, Some(&old.tokens)).map_err(RefreshError::Uncertain)?;
    if identity_unchanged { return Ok(Credential { registration: old.registration.clone(), tokens }); }
    Err(RefreshError::Pending(tokens, "Refreshed identity requires verification".into()))
}

fn revocation_endpoint(discovery: &Discovery) -> Result<reqwest::Url> {
    let invalid = || "Remote revocation was not confirmed".to_string();
    if discovery.issuer != AUTH { return Err(invalid()); }
    let url = reqwest::Url::parse(&discovery.revocation_endpoint).map_err(|_| invalid())?;
    if url.scheme() != "https" || url.host_str() != Some("auth.openai.com")
        || url.port_or_known_default() != Some(443) || !url.username().is_empty()
        || url.password().is_some() || url.fragment().is_some()
    { return Err(invalid()); }
    Ok(url)
}

pub(crate) async fn revoke(client: &reqwest::Client, old: &Credential) -> Result<()> {
    let token = old.tokens.refresh_token.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| "Refresh token unavailable".to_string())?;
    let response = match old.registration.profile {
        Profile::Siwc => {
            let response = send(client.get(format!("{AUTH}/.well-known/openid-configuration"))).await?;
            if !response.status().is_success() { return Err("Remote revocation was not confirmed".into()); }
            let discovery: Discovery = serde_json::from_slice(&body(response).await?).map_err(|_| "Remote revocation was not confirmed".to_string())?;
            let endpoint = revocation_endpoint(&discovery)?;
            send(client.post(endpoint).form(&[("token", token), ("token_type_hint", "refresh_token"), ("client_id", old.registration.client_id.as_str())])).await?
        }
        Profile::Device | Profile::Oauth => send(client.post(format!("{AUTH}/oauth/revoke")).json(&serde_json::json!({"token": token, "token_type_hint": "refresh_token", "client_id": old.registration.client_id}))).await?,
    };
    if !response.status().is_success() { return Err("Remote revocation was not confirmed".into()); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn callback_checks_state_client_and_duplicates() {
        assert!(matches!(callback("/auth/callback?state=s&code=c&client_id=id", "s", None), Ok(Some(_))));
        assert!(matches!(callback("/auth/callback?state=x&code=c&client_id=id", "s", None), Ok(None)));
        assert!(callback("/auth/callback?state=s&code=c&client_id=other", "s", Some("id")).is_err());
        assert!(matches!(callback("/auth/callback?state=s&state=s&code=c", "s", Some("id")), Ok(None)));
        assert!(callback("/auth/callback?state=s&error=access_denied", "s", None).is_err());
        assert!(matches!(callback("/callback?state=s&code=c", "s", Some("id")), Ok(None)));
        assert!(callback("/auth/callback?state=s&code=c", "s", None).is_err());
    }

    #[test]
    fn oauth_authorization_parameters_and_profile_routing() {
        let redirect = "http://localhost:1455/auth/callback";
        let url = authorize_url(Profile::Oauth, Some(CODEX_CLIENT_ID), "host", redirect, "state", "nonce", "verifier").unwrap();
        assert_eq!(url.path(), "/oauth/authorize");
        let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(params.get("client_id").map(String::as_str), Some(CODEX_CLIENT_ID));
        assert_eq!(params.get("redirect_uri").map(String::as_str), Some(redirect));
        assert_eq!(params.get("originator").map(String::as_str), Some("rcode"));
        assert_eq!(params.get("nonce").map(String::as_str), Some("nonce"));
        assert_eq!(params.get("state").map(String::as_str), Some("state"));
        assert_eq!(params.get("code_challenge").map(String::as_str), Some(challenge("verifier").as_str()));
        assert_eq!(params.get("code_challenge_method").map(String::as_str), Some("S256"));
        assert_eq!(params.get("id_token_add_organizations").map(String::as_str), Some("true"));
        assert!(params["scope"].split_whitespace().any(|s| s == "api.connectors.invoke"));
        assert!(!params.contains_key("resource"));
        let siwc = authorize_url(Profile::Siwc, None, "host", "http://127.0.0.1:1234/auth/callback", "state", "nonce", "verifier").unwrap();
        assert_eq!(siwc.path(), "/api/accounts/authorize");
        let params: std::collections::HashMap<_, _> = siwc.query_pairs().into_owned().collect();
        assert_eq!(params.get("client_id").map(String::as_str), Some(DYNAMIC));
        assert_eq!(params.get("ext_agent_host_id").map(String::as_str), Some("host"));
        assert!(!params.contains_key("originator"));
        assert_eq!(token_endpoint(Profile::Oauth), DEVICE_TOKEN);
    }

    #[test]
    fn device_client_selection_preserves_saved_client() {
        let registration = Registration {
            profile: Profile::Device,
            client_id: "saved-client".into(),
            identity: crate::Identity { issuer: AUTH.into(), subject: "subject".into(), workspace: Some("workspace".into()), email: None, plan: None, display_name: None, workspace_name: None },
        };
        assert_eq!(device_client(None, None).unwrap(), CODEX_CLIENT_ID);
        assert_eq!(device_client(None, Some("configured-client")).unwrap(), "configured-client");
        assert_eq!(device_client(Some(&registration), Some("changed-client")).unwrap(), "saved-client");
        assert!(device_client(None, Some(" ")).is_err());
        assert!(matches!(callback("/auth/callback?state=s&code=c", "s", Some(CODEX_CLIENT_ID)), Ok(Some(_))));
        assert!(callback("/auth/callback?state=s&code=c&client_id=other", "s", Some(CODEX_CLIENT_ID)).is_err());
    }
    #[test]
    fn pkce_s256_matches_known_vector() {
        assert_eq!(challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn device_polling_only_retries_pending_responses() {
        assert!(device_pending(reqwest::StatusCode::FORBIDDEN));
        assert!(device_pending(reqwest::StatusCode::NOT_FOUND));
        assert!(!device_pending(reqwest::StatusCode::BAD_REQUEST));
        assert!(!device_pending(reqwest::StatusCode::TOO_MANY_REQUESTS));
    }

    #[test]
    fn profile_specific_refresh_fixtures() {
        let client = reqwest::Client::new();
        let siwc = match refresh_request(&client, Profile::Siwc, "client", "refresh") { Ok(r) => r, Err(_) => panic!("request") };
        assert_eq!(siwc.url().as_str(), SIWC_TOKEN);
        assert!(siwc.headers()["content-type"].to_str().unwrap().starts_with("application/x-www-form-urlencoded"));
        let form = std::str::from_utf8(siwc.body().unwrap().as_bytes().unwrap()).unwrap();
        assert!(form.contains("resource=https%3A%2F%2Fapi.openai.com%2Fv1"));
        let device = match refresh_request(&client, Profile::Device, "client", "refresh") { Ok(r) => r, Err(_) => panic!("request") };
        assert_eq!(device.url().as_str(), DEVICE_TOKEN);
        assert_eq!(device.headers()["content-type"], "application/json");
        let json: serde_json::Value = serde_json::from_slice(device.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(json["client_id"], "client");
        assert_eq!(json["refresh_token"], "refresh");
        assert!(json.get("resource").is_none());
        let oauth = match refresh_request(&client, Profile::Oauth, "client", "refresh") { Ok(r) => r, Err(_) => panic!("request") };
        assert_eq!(oauth.url().as_str(), DEVICE_TOKEN);
        assert_eq!(oauth.headers()["content-type"], "application/json");
        let redirect = "http://localhost:1455/auth/callback";
        let request = exchange_request(&client, Profile::Oauth, CODEX_CLIENT_ID, "code", "verifier", redirect).build().unwrap();
        assert_eq!(request.url().as_str(), DEVICE_TOKEN);
        let body = std::str::from_utf8(request.body().unwrap().as_bytes().unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = reqwest::Url::parse(&format!("http://localhost/?{body}")).unwrap().query_pairs().into_owned().collect();
        assert_eq!(params.get("client_id").map(String::as_str), Some(CODEX_CLIENT_ID));
        assert_eq!(params.get("redirect_uri").map(String::as_str), Some(redirect));
        assert_eq!(params.get("code_verifier").map(String::as_str), Some("verifier"));
        assert!(!params.contains_key("resource"));
    }

    #[test]
    fn device_token_response_needs_no_siwc_metadata() {
        let data: TokenResponse = serde_json::from_str(r#"{"access_token":"access","refresh_token":"refresh","id_token":"identity"}"#).unwrap();
        assert!(validate_response(Profile::Device, &data, false).is_ok());
        assert!(validate_response(Profile::Siwc, &data, false).is_err());
        let tokens = match tokens_from_response(data, None) { Ok(t) => t, Err(_) => panic!("tokens") };
        assert_eq!(tokens.expires_at, i64::MAX);
    }

    #[test]
    fn siwc_refresh_requires_replacement_and_quarantines_missing_token() {
        let old = Tokens { access_token: "old-access".into(), refresh_token: Some("spent".into()), id_token: None, expires_at: 1 };
        for replacement in [None, Some("")] {
            let data = TokenResponse {
                access_token: Some("new-access".into()),
                refresh_token: replacement.map(str::to_owned),
                id_token: None,
                expires_in: Some(3600),
                token_type: Some("Bearer".into()),
                scope: None,
            };
            assert!(validate_response(Profile::Siwc, &data, true).is_err());
            let quarantined = quarantine_response(Profile::Siwc, data, &old);
            assert_ne!(quarantined.refresh_token.as_deref(), Some("spent"));
            assert_eq!(quarantined.expires_at, i64::MIN);
        }
        let device: TokenResponse = serde_json::from_str(r#"{"access_token":"new-access"}"#).unwrap();
        assert!(validate_response(Profile::Device, &device, true).is_ok());
        assert_eq!(tokens_from_response(device, Some(&old)).unwrap().refresh_token.as_deref(), Some("spent"));
        let rotated: TokenResponse = serde_json::from_str(r#"{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}"#).unwrap();
        assert!(validate_response(Profile::Siwc, &rotated, true).is_ok());
    }

    #[test]
    fn discovery_revocation_accepts_only_trusted_https_authority() {
        let discovery = |issuer: &str, endpoint: &str| Discovery { issuer: issuer.into(), revocation_endpoint: endpoint.into() };
        assert!(revocation_endpoint(&discovery(AUTH, "https://auth.openai.com/changed/revoke?version=2")).is_ok());
        for endpoint in [
            "http://auth.openai.com/revoke",
            "https://auth.openai.com.evil.example/revoke",
            "https://auth.openai.com:444/revoke",
            "https://user@auth.openai.com/revoke",
            "https://auth.openai.com/revoke#fragment",
        ] {
            assert!(revocation_endpoint(&discovery(AUTH, endpoint)).is_err());
        }
        assert!(revocation_endpoint(&discovery("https://other.example", "https://auth.openai.com/revoke")).is_err());
    }

    #[tokio::test]
    async fn unrelated_callbacks_do_not_consume_attempt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let sender = async {
            for (host, state) in [("localhost".to_owned(), "s"), (address.to_string(), "wrong"), (address.to_string(), "s")] {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let request = format!("GET /auth/callback?state={state}&code=c&client_id=id HTTP/1.1\r\nHost: {host}\r\n\r\n");
                stream.write_all(request.as_bytes()).await.unwrap();
            }
        };
        let redirect = format!("http://{address}/auth/callback");
        let (_, result) = tokio::join!(sender, time::timeout(Duration::from_secs(2), receive(listener, &redirect, "s", None)));
        let callback = match result { Ok(Ok(c)) => c, _ => panic!("valid callback was not received") };
        assert_eq!(callback.client_id, "id");
    }

    #[tokio::test]
    async fn cancelled_callback_releases_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let redirect = format!("http://{address}/auth/callback");
        assert!(time::timeout(Duration::from_millis(1), receive(listener, &redirect, "state", None)).await.is_err());
        assert!(TcpListener::bind(address).await.is_ok());
    }

    #[tokio::test]
    async fn oauth_callback_requires_exact_localhost_authority() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let authority = format!("localhost:{}", address.port());
        let redirect = format!("http://{authority}/auth/callback");
        let sender = async {
            for (host, state) in [(address.to_string(), "s"), (authority.clone(), "wrong"), (authority.clone(), "s")] {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let request = format!("GET /auth/callback?state={state}&code=c HTTP/1.1\r\nHost: {host}\r\n\r\n");
                stream.write_all(request.as_bytes()).await.unwrap();
            }
        };
        let (_, result) = tokio::join!(sender, time::timeout(Duration::from_secs(2), receive(listener, &redirect, "s", Some(CODEX_CLIENT_ID))));
        let callback = match result { Ok(Ok(c)) => c, _ => panic!("valid callback was not received") };
        assert_eq!(callback.client_id, CODEX_CLIENT_ID);
    }
}
