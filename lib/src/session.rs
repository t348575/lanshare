use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
pub const STATE_TTL_SECS: i64 = 10 * 60;
const STATE_LEEWAY: TimeDelta = TimeDelta::seconds(60);

#[derive(Serialize, Deserialize)]
pub struct SessionKey {
    #[serde(with = "base64url")]
    pub key: [u8; 32],
    #[serde(rename = "key_version")]
    pub version: u32,
}

mod base64url {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(key: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(key))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        URL_SAFE_NO_PAD
            .decode(String::deserialize(deserializer)?)
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| D::Error::custom("session key must be 32 base64url bytes"))
    }
}

#[derive(PartialEq, Serialize, Deserialize)]
enum TokenKind {
    #[serde(rename = "s")]
    Session,
    #[serde(rename = "o")]
    OAuthState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub e: String,
    pub p: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateClaims {
    pub rd: String,
    pub p: String,
    pub n: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum SessionError {
    #[error("malformed")]
    Malformed,
    #[error("wrong key version")]
    KeyVersion,
    #[error("bad signature")]
    BadSignature,
    #[error("expired")]
    Expired,
    #[error("wrong token kind")]
    WrongKind,
}

pub fn sign(k: &SessionKey, claims: &Claims) -> String {
    sign_token(k, TokenKind::Session, claims)
}

pub fn verify(k: &SessionKey, cookie: &str, now: DateTime<Utc>) -> Result<Claims, SessionError> {
    verify_token(k, TokenKind::Session, cookie, now)
}

pub fn sign_state(k: &SessionKey, claims: &StateClaims) -> String {
    sign_token(k, TokenKind::OAuthState, claims)
}

pub fn verify_state(
    k: &SessionKey,
    token: &str,
    now: DateTime<Utc>,
) -> Result<StateClaims, SessionError> {
    verify_token(k, TokenKind::OAuthState, token, now - STATE_LEEWAY)
}

#[derive(Serialize)]
struct Envelope<'a, T> {
    t: TokenKind,
    #[serde(flatten)]
    claims: &'a T,
}

#[derive(Deserialize)]
struct Header {
    t: TokenKind,
    exp: i64,
}

fn sign_token<T: Serialize>(k: &SessionKey, t: TokenKind, claims: &T) -> String {
    let json = serde_json::to_vec(&Envelope { t, claims }).unwrap_or_default();
    let signed = format!("v{}.{}", k.version, URL_SAFE_NO_PAD.encode(json));
    format!("{signed}.{}", mac(k, &signed))
}

fn verify_token<T: DeserializeOwned>(
    k: &SessionKey,
    expected: TokenKind,
    token: &str,
    now: DateTime<Utc>,
) -> Result<T, SessionError> {
    let (signed, tag) = token.rsplit_once('.').ok_or(SessionError::Malformed)?;
    let (version, payload) = signed.split_once('.').ok_or(SessionError::Malformed)?;
    if version != format!("v{}", k.version) {
        return Err(SessionError::KeyVersion);
    }
    if !bool::from(mac(k, signed).as_bytes().ct_eq(tag.as_bytes())) {
        return Err(SessionError::BadSignature);
    }

    let json = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| SessionError::Malformed)?;
    let header: Header = serde_json::from_slice(&json).map_err(|_| SessionError::Malformed)?;
    if header.t != expected {
        return Err(SessionError::WrongKind);
    }
    if header.exp <= now.timestamp() {
        return Err(SessionError::Expired);
    }
    serde_json::from_slice(&json).map_err(|_| SessionError::Malformed)
}

fn mac(k: &SessionKey, signed: &str) -> String {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&k.key);
    let mut mac = Hmac::<Sha256>::new(&block.into());
    mac.update(signed.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_786_438_800;

    fn key() -> SessionKey {
        SessionKey {
            key: [7; 32],
            version: 1,
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(NOW, 0).unwrap()
    }

    fn claims() -> Claims {
        Claims {
            e: "a@example.com".to_owned(),
            p: "work".to_owned(),
            iat: NOW,
            exp: NOW + SESSION_TTL_SECS,
        }
    }

    fn flip_bit(token: &str, part: usize) -> String {
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut bytes = URL_SAFE_NO_PAD.decode(&parts[part]).unwrap();
        bytes[0] ^= 1;
        parts[part] = URL_SAFE_NO_PAD.encode(bytes);
        parts.join(".")
    }

    #[test]
    fn round_trip() {
        let cookie = sign(&key(), &claims());
        assert_eq!(verify(&key(), &cookie, now()), Ok(claims()));
    }

    #[test]
    fn flipped_payload_bit_is_bad_signature() {
        let cookie = flip_bit(&sign(&key(), &claims()), 1);
        assert_eq!(
            verify(&key(), &cookie, now()),
            Err(SessionError::BadSignature)
        );
    }

    #[test]
    fn truncated_is_malformed() {
        let cookie = sign(&key(), &claims());
        let truncated = &cookie[..cookie.rfind('.').unwrap()];
        assert_eq!(
            verify(&key(), truncated, now()),
            Err(SessionError::Malformed)
        );
        assert_eq!(verify(&key(), "", now()), Err(SessionError::Malformed));
    }

    #[test]
    fn expired() {
        let cookie = sign(&key(), &claims());
        let at_exp = DateTime::from_timestamp(NOW + SESSION_TTL_SECS, 0).unwrap();
        assert_eq!(verify(&key(), &cookie, at_exp), Err(SessionError::Expired));
    }

    #[test]
    fn bumped_key_version_is_rejected() {
        let cookie = sign(&key(), &claims());
        let bumped = SessionKey {
            key: [7; 32],
            version: 2,
        };
        assert_eq!(
            verify(&bumped, &cookie, now()),
            Err(SessionError::KeyVersion)
        );
    }

    #[test]
    fn relabelled_version_with_unchanged_key_is_bad_signature() {
        let cookie = sign(&key(), &claims());
        let bumped = SessionKey {
            key: [7; 32],
            version: 2,
        };
        let relabelled = cookie.replacen("v1.", "v2.", 1);
        assert_eq!(
            verify(&bumped, &relabelled, now()),
            Err(SessionError::BadSignature)
        );
    }

    #[test]
    fn session_presented_as_state_is_wrong_kind() {
        let cookie = sign(&key(), &claims());
        assert_eq!(
            verify_state(&key(), &cookie, now()),
            Err(SessionError::WrongKind)
        );
    }
}
