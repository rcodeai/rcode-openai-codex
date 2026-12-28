use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub(crate) type Result<T, E = String> = std::result::Result<T, E>;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Profile { Siwc, Device, Oauth }

impl Profile {
    pub(crate) fn is_codex(self) -> bool {
        matches!(self, Self::Device | Self::Oauth)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Identity {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) workspace: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) plan: Option<String>,
    #[serde(default)]
    pub(crate) display_name: Option<String>,
    #[serde(default)]
    pub(crate) workspace_name: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Registration {
    pub(crate) profile: Profile,
    pub(crate) client_id: String,
    pub(crate) identity: Identity,
}

#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub(crate) struct Tokens {
    pub(crate) access_token: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) id_token: Option<String>,
    pub(crate) expires_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Credential {
    pub(crate) registration: Registration,
    pub(crate) tokens: Tokens,
}

#[cfg(test)]
mod tests {
    use super::Profile;

    #[test]
    fn profiles_preserve_serialized_names_and_codex_routing() {
        for (profile, serialized, codex) in [
            (Profile::Siwc, "\"Siwc\"", false),
            (Profile::Device, "\"Device\"", true),
            (Profile::Oauth, "\"Oauth\"", true),
        ] {
            assert_eq!(serde_json::to_string(&profile).unwrap(), serialized);
            assert!(serde_json::from_str::<Profile>(serialized).is_ok_and(|decoded| decoded == profile));
            assert_eq!(profile.is_codex(), codex);
        }
    }
}
