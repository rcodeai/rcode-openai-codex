use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub(crate) type Result<T, E = String> = std::result::Result<T, E>;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Profile { Siwc, Device }

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Identity {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) workspace: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) plan: Option<String>,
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
