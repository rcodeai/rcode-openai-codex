use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{digest, signature};
use serde::Deserialize;
use std::time::Duration;

use crate::{Identity, Profile, Registration, Result};

const ISSUER: &str = "https://auth.openai.com";
// The issuer's OpenID discovery document publishes this JWKS URI and RS256.
const JWKS_URL: &str = "https://auth.openai.com/.well-known/jwks.json";
const MAX_DOCUMENT: usize = 1024 * 1024;
const MAX_TOKEN: usize = 128 * 1024;

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    crit: Vec<String>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: i64,
    nbf: Option<i64>,
    azp: Option<String>,
    nonce: Option<String>,
    email: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    #[serde(rename = "https://api.openai.com/profile")]
    profile: Option<ProfileClaims>,
    #[serde(rename = "https://api.openai.com/auth")]
    auth: Option<AuthClaims>,
}

#[derive(Deserialize)]
struct ProfileClaims {
    email: Option<String>,
}

#[derive(Deserialize)]
struct AuthClaims {
    chatgpt_account_id: Option<String>,
    chatgpt_plan_type: Option<String>,
    #[serde(default)]
    organizations: Vec<Organization>,
}

#[derive(Deserialize)]
struct Organization {
    id: Option<String>,
    title: Option<String>,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty() && value.trim() == value
}

fn label(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let value = value.trim();
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            None
        } else {
            Some(value.to_owned())
        }
    })
}

fn validate_claims(claims: Claims, client_id: &str, nonce: Option<&str>, profile: Profile, now: i64) -> Result<Identity> {
    let audiences: Vec<&str> = match &claims.aud {
        Audience::One(aud) => vec![aud],
        Audience::Many(aud) => aud.iter().map(String::as_str).collect(),
    };
    if !valid_identifier(client_id)
        || claims.iss != ISSUER
        || !valid_identifier(&claims.sub)
        || claims.exp <= now
        || claims.nbf.is_some_and(|nbf| nbf > now)
        || !audiences.contains(&client_id)
        || (audiences.len() > 1 && claims.azp.as_deref() != Some(client_id))
        || claims.azp.as_deref().is_some_and(|azp| azp != client_id)
        || nonce.is_some_and(|expected| !valid_identifier(expected) || claims.nonce.as_deref() != Some(expected))
    {
        return Err("Invalid ID token claims".into());
    }
    let (workspace, plan, organizations) = match claims.auth {
        Some(auth) => (auth.chatgpt_account_id, auth.chatgpt_plan_type, auth.organizations),
        None => (None, None, Vec::new()),
    };
    if profile.is_codex() && !workspace.as_deref().is_some_and(valid_identifier) {
        return Err("ID token has no selected workspace".into());
    }
    let workspace_name = workspace.as_deref().and_then(|workspace| {
        let mut matches = organizations.into_iter().filter(|org| org.id.as_deref() == Some(workspace));
        let matched = matches.next()?;
        if matches.next().is_some() { None } else { label(matched.title) }
    });
    Ok(Identity {
        issuer: claims.iss,
        subject: claims.sub,
        workspace,
        email: label(claims.email).or_else(|| claims.profile.and_then(|p| label(p.email))),
        plan: label(plan),
        display_name: label(claims.name).or_else(|| label(claims.preferred_username)),
        workspace_name,
    })
}

fn verify_with_keys(token: &str, client_id: &str, nonce: Option<&str>, profile: Profile, keys: &Jwks, now: i64) -> Result<(Identity, i64)> {
    if token.len() > MAX_TOKEN {
        return Err("Invalid ID token".into());
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err("Invalid ID token".into());
    };
    let decode = |value: &str| URL_SAFE_NO_PAD.decode(value).map_err(|_| "Invalid ID token".to_string());
    let header_data: Header = serde_json::from_slice(&decode(header)?).map_err(|_| "Invalid ID token".to_string())?;
    if header_data.alg != "RS256" || !valid_identifier(&header_data.kid) || !header_data.crit.is_empty() {
        return Err("Unsupported ID token signature".into());
    }
    let mut matches = keys.keys.iter().filter(|key| key.kid.as_deref() == Some(&header_data.kid));
    let key = matches.next().ok_or_else(|| "ID token signing key unavailable".to_string())?;
    if matches.next().is_some() || key.kty != "RSA" || key.alg.as_deref().is_some_and(|alg| alg != "RS256")
        || key.usage.as_deref().is_some_and(|usage| usage != "sig")
        || key.key_ops.as_ref().is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return Err("Invalid ID token signing key".into());
    }
    let n = decode(key.n.as_deref().ok_or_else(|| "Invalid ID token signing key".to_string())?)?;
    let e = decode(key.e.as_deref().ok_or_else(|| "Invalid ID token signing key".to_string())?)?;
    let signature = decode(sig)?;
    let signed_len = header.len() + 1 + payload.len();
    signature::RsaPublicKeyComponents { n: &n, e: &e }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, &token.as_bytes()[..signed_len], &signature)
        .map_err(|_| "Invalid ID token signature".to_string())?;
    let claims: Claims = serde_json::from_slice(&decode(payload)?).map_err(|_| "Invalid ID token claims".to_string())?;
    let expires_at = claims.exp;
    Ok((validate_claims(claims, client_id, nonce, profile, now)?, expires_at))
}

pub(crate) async fn verify(client: &reqwest::Client, id_token: &str, client_id: &str, nonce: Option<&str>, profile: Profile) -> Result<Identity> {
    verify_with_expiry(client, id_token, client_id, nonce, profile).await.map(|(identity, _)| identity)
}

pub(crate) async fn verify_with_expiry(client: &reqwest::Client, id_token: &str, client_id: &str, nonce: Option<&str>, profile: Profile) -> Result<(Identity, i64)> {
    if id_token.len() > MAX_TOKEN {
        return Err("Invalid ID token".into());
    }
    let keys = tokio::time::timeout(Duration::from_secs(15), async {
        let mut response = client.get(JWKS_URL).send().await.map_err(|_| "Unable to fetch identity keys".to_string())?;
        if !response.status().is_success() || response.url().as_str() != JWKS_URL
            || response.content_length().is_some_and(|len| len > MAX_DOCUMENT as u64)
        {
            return Err("Unable to fetch identity keys".to_string());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "Unable to fetch identity keys".to_string())? {
            if chunk.len() > MAX_DOCUMENT - body.len() {
                return Err("Identity key response too large".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<Jwks>(&body).map_err(|_| "Invalid identity keys".to_string())
    }).await.map_err(|_| "Identity key request timed out".to_string())??;
    verify_with_keys(id_token, client_id, nonce, profile, &keys, crate::now())
}

pub(crate) fn same_account(a: &Registration, b: &Registration) -> bool {
    a.profile == b.profile
        && a.identity.issuer == b.identity.issuer
        && a.identity.subject == b.identity.subject
        && a.client_id == b.client_id
        && (!a.profile.is_codex() || a.identity.workspace == b.identity.workspace)
}

pub(crate) fn provider_id(reg: &Registration, counter: u32) -> String {
    let mut context = digest::Context::new(&digest::SHA256);
    fn field(context: &mut digest::Context, value: &str) {
        context.update(&(value.len() as u64).to_be_bytes());
        context.update(value.as_bytes());
    }
    field(&mut context, "rcode-openai-codex-v1");
    field(&mut context, match reg.profile { Profile::Siwc => "siwc", Profile::Device => "device", Profile::Oauth => "oauth" });
    field(&mut context, &reg.identity.issuer);
    field(&mut context, &reg.identity.subject);
    field(&mut context, match reg.profile {
        Profile::Siwc => &reg.client_id,
        Profile::Device | Profile::Oauth => reg.identity.workspace.as_deref().unwrap_or(""),
    });
    if reg.profile.is_codex() {
        field(&mut context, &reg.client_id);
    }
    context.update(&counter.to_be_bytes());
    let hash = context.finish();
    let bytes = hash.as_ref();
    format!("codex-{:02x}{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2], bytes[3])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claims() -> serde_json::Value {
        json!({"iss": ISSUER, "sub": "user", "aud": "client", "exp": 200, "nonce": "nonce", "https://api.openai.com/auth": {"chatgpt_account_id": "workspace", "chatgpt_plan_type": "plus"}})
    }

    fn validate(value: serde_json::Value, profile: Profile) -> Result<Identity> {
        validate_claims(serde_json::from_value(value).unwrap(), "client", Some("nonce"), profile, 100)
    }

    #[test]
    fn rejects_invalid_claims() {
        for (key, value) in [("iss", json!("https://other")), ("sub", json!("")), ("aud", json!("other")), ("exp", json!(100)), ("nbf", json!(101)), ("nonce", json!("wrong")), ("azp", json!("other"))] {
            let mut data = claims();
            data[key] = value;
            assert!(validate(data, Profile::Siwc).is_err(), "{key}");
        }
        let mut data = claims();
        data["aud"] = json!(["client", "other"]);
        assert!(validate(data, Profile::Siwc).is_err());
        let mut data = claims();
        data["https://api.openai.com/auth"]["chatgpt_account_id"] = json!("");
        assert!(validate(data, Profile::Device).is_err());
    }
    #[test]
    fn verifies_signed_identity_and_rejects_tampering() {
        let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2F1dGgub3BlbmFpLmNvbSIsInN1YiI6InVzZXIiLCJhdWQiOiJjbGllbnQiLCJleHAiOjIwMCwibm9uY2UiOiJub25jZSIsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJ3b3Jrc3BhY2UifX0.cHS3fG2yHEfWfSmALLvEFolalUsLYf-_3WnennLRrQJ7Co3DlTNaYvYm__pBTn4QsvG8DtK4X6wIuacczdxxL-I0cju94oPFl2DN6gzoH9AtQsvZbeJuj3TxHd7_YLUasoK-t47X5ftQeXRwQ_iJRf3gj5uORSRpWcsRt4tUsdB29bML9Cb1dLwZ1wCms-5C2K3dhSI8oXL83SmW6TvEiqrWyvplJ1YfSB5QMFy9JdzPw4HDadpgWsmPWlf4Nu1FejpPnQ1_8QmhFSfjqq1GMovhAdi4Dau2X4IFxlGGVinlw6xIQU89Er2fEFbNq9C65ybo38Gdsb_qoDkdwQF8Hg";
        let keys: Jwks = serde_json::from_value(json!({"keys": [{
            "kid": "fixture", "kty": "RSA", "alg": "RS256", "use": "sig",
            "n": "wVmc7CfKYqBHZFXiFi9ZB9GEIxubDzKzOWKxdaKrznKUJ5Y4VzqGGTwFeOTwjCT_yTBGKxgNiCP5VBKLjENT02wSTPfPFKb1GmXCPrj86U-v56DL3-Jz9ih0Oet6N8WM0m-mV1otgCuMthN4TaKiD5PX4RDhUIqqnVs4DpEvsv06wy9oQGWN5SHI5XQIh_lwHnfQk-s4Jk_W7CVeeCc0ZKYCNgSFulKBMkkIxSVyCbpAvMbz0sYjg7vFHzdp8XWSYDdThfgmnYcj_LDUwkaA9R4gWhAVYfz7XK9sf2-XG8m2RoNVjGUiUfaaDEyfVHxUadDAbEgGzToOn8x1oCuwsw",
            "e": "AQAB"
        }]})).unwrap();
        let (identity, expires_at) = verify_with_keys(token, "client", Some("nonce"), Profile::Device, &keys, 100).unwrap();
        assert_eq!(expires_at, 200);
        assert_eq!(identity.subject, "user");
        assert_eq!(identity.workspace.as_deref(), Some("workspace"));
        assert!(verify_with_keys(token, "client", Some("wrong"), Profile::Device, &keys, 100).is_err());
        let (header, rest) = token.split_once('.').unwrap();
        let (payload, signature) = rest.split_once('.').unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        claims["sub"] = json!("other");
        let tampered = format!("{header}.{}.{signature}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()));
        assert!(verify_with_keys(&tampered, "client", Some("nonce"), Profile::Device, &keys, 100).is_err());
    }


    #[test]
    fn identity_and_provider_ids_are_stable() {
        let identity = validate(claims(), Profile::Device).unwrap();
        let a = Registration { profile: Profile::Device, client_id: "client".into(), identity };
        let mut b = a.clone();
        b.identity.email = Some("changed@example.test".into());
        assert!(same_account(&a, &b));
        assert_eq!(provider_id(&a, 0), provider_id(&b, 0));
        assert_ne!(provider_id(&a, 0), provider_id(&a, 1));
        b.client_id = "another".into();
        assert!(!same_account(&a, &b));
        assert_ne!(provider_id(&a, 0), provider_id(&b, 0));
        b.client_id = a.client_id.clone();
        let id = provider_id(&a, 0);
        assert_eq!(id.len(), 14);
        assert!(id.starts_with("codex-") && id[6..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        b.identity.workspace = Some("other".into());
        assert!(!same_account(&a, &b));
        b = a.clone();
        b.profile = Profile::Siwc;
        let mut c = b.clone();
        c.client_id = "other".into();
        assert!(!same_account(&b, &c));
    }

    #[test]
    fn oauth_requires_workspace_and_has_distinct_client_bound_identity() {
        let identity = validate(claims(), Profile::Oauth).unwrap();
        let mut missing = claims();
        missing["https://api.openai.com/auth"]["chatgpt_account_id"] = json!("");
        assert!(validate(missing, Profile::Oauth).is_err());
        let oauth = Registration { profile: Profile::Oauth, client_id: "client".into(), identity };
        let mut other = oauth.clone();
        assert!(same_account(&oauth, &other));
        assert_eq!(provider_id(&oauth, 0), provider_id(&other, 0));
        other.profile = Profile::Device;
        assert!(!same_account(&oauth, &other));
        assert_ne!(provider_id(&oauth, 0), provider_id(&other, 0));
        other = oauth.clone();
        other.client_id = "another".into();
        assert!(!same_account(&oauth, &other));
        assert_ne!(provider_id(&oauth, 0), provider_id(&other, 0));
        other = oauth.clone();
        other.identity.workspace = Some("other".into());
        assert!(!same_account(&oauth, &other));
        assert_ne!(provider_id(&oauth, 0), provider_id(&other, 0));
    }

    #[test]
    fn verified_profile_labels_match_selected_workspace_only() {
        let mut data = claims();
        data["name"] = json!("  Alice  ");
        data["preferred_username"] = json!("fallback");
        data["https://api.openai.com/auth"]["organizations"] = json!([
            {"id": "other", "title": "Wrong", "is_default": true},
            {"id": "workspace", "title": "  Team  "}
        ]);
        let identity = validate(data.clone(), Profile::Device).unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("Alice"));
        assert_eq!(identity.workspace_name.as_deref(), Some("Team"));
        data["name"] = json!("bad\nname");
        data["https://api.openai.com/auth"]["organizations"] = json!([
            {"id": "workspace", "title": "First"},
            {"id": "workspace", "title": "Second"}
        ]);
        let identity = validate(data.clone(), Profile::Device).unwrap();
        assert_eq!(identity.display_name.as_deref(), Some("fallback"));
        assert!(identity.workspace_name.is_none());
        data["preferred_username"] = json!("x".repeat(257));
        data["https://api.openai.com/auth"]["organizations"] = json!([{"id": "other", "title": "Wrong", "is_default": true}]);
        let identity = validate(data, Profile::Device).unwrap();
        assert!(identity.display_name.is_none());
        assert!(identity.workspace_name.is_none());
    }

    #[test]
    fn legacy_identity_deserializes_without_profile_labels() {
        let identity: Identity = serde_json::from_value(json!({
            "issuer": ISSUER, "subject": "user", "workspace": null,
            "email": null, "plan": null
        })).unwrap();
        assert!(identity.display_name.is_none());
        assert!(identity.workspace_name.is_none());
    }

    #[test]
    fn rejects_unsigned_or_unknown_signatures() {
        let keys = Jwks { keys: Vec::new() };
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"unknown"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims()).unwrap());
        let token = format!("{header}.{payload}.AA");
        assert!(verify_with_keys(&token, "client", Some("nonce"), Profile::Siwc, &keys, 100).is_err());
        assert!(verify_with_keys("a.b.", "client", None, Profile::Siwc, &keys, 100).is_err());
    }
}
