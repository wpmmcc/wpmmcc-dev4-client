//! Messages exchanged between the official portal and a self-hosted channel server.
//!
//! The two sides never share sessions or passwords. They trust each other only through the
//! signed messages below; `CHANNEL_CONTRACT.md` next to this crate describes the full flows.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use specta::Type;

use crate::{FadeOrgRole, SignedOrgInstanceLicense};

/// Fixed category list of the channel directory.
pub const CHANNEL_CATEGORIES: [&str; 8] = [
    "ai-engineering",
    "fullstack-web",
    "ecommerce-saas",
    "devops-cloud",
    "data-analytics",
    "creator-media",
    "open-community",
    "enterprise-internal",
];

/// Lifetime of a sign-in grant, in seconds.
pub const CHANNEL_SSO_TTL_SECS: i64 = 300;
/// Lifetime of a bind challenge and of the proof that answers it, in seconds.
pub const CHANNEL_BIND_TTL_SECS: i64 = 600;
/// Clock difference tolerated between the portal and a channel server, in seconds.
pub const CHANNEL_CLOCK_SKEW_SECS: i64 = 60;

const MAX_CHANNEL_MESSAGE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelMessageError {
    /// The configured public key is unusable. This is a local configuration problem.
    BadTrustedKey,
    /// Wrong key, wrong message kind, or modified content.
    BadSignature,
    /// Correctly signed, but the content is not a message this version understands.
    BadPayload,
    /// Outside its validity window, or the window is longer than the protocol allows.
    Expired,
}

impl std::fmt::Display for ChannelMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadTrustedKey => "可信公钥无效",
            Self::BadSignature => "签名无效",
            Self::BadPayload => "消息内容无法识别",
            Self::Expired => "消息已过期或有效期超出上限",
        })
    }
}

impl std::error::Error for ChannelMessageError {}

/// A message kind. `DOMAIN` is part of the signed bytes, so a signature made for one kind
/// (or for a licence or a template, which use the same issuer key) never verifies as another.
pub trait ChannelMessage: Serialize + DeserializeOwned {
    const DOMAIN: &'static str;
    /// Longest accepted `expires_at - issued_at`, in seconds.
    const MAX_TTL_SECS: i64;
    fn window(&self) -> (&str, &str);
}

/// Carries the exact signed text, so verification never depends on re-serialising JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedChannelMessage {
    pub payload: String,
    pub signature_b64: String,
}

fn signing_bytes(domain: &str, payload: &str) -> Vec<u8> {
    format!("{domain}\n{payload}").into_bytes()
}

impl SignedChannelMessage {
    pub fn sign<M: ChannelMessage>(message: &M, key: &Ed25519KeyPair) -> Result<Self, String> {
        let payload = serde_json::to_string(message).map_err(|e| e.to_string())?;
        let signature_b64 = B64.encode(key.sign(&signing_bytes(M::DOMAIN, &payload)).as_ref());
        Ok(Self { payload, signature_b64 })
    }

    /// The caller must supply the key it already trusts. The message never names its own key.
    pub fn verify<M: ChannelMessage>(
        &self,
        trusted_public_key_b64: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<M, ChannelMessageError> {
        let key = B64
            .decode(trusted_public_key_b64.trim())
            .ok()
            .filter(|k| k.len() == 32)
            .ok_or(ChannelMessageError::BadTrustedKey)?;
        if self.payload.len() > MAX_CHANNEL_MESSAGE_BYTES {
            return Err(ChannelMessageError::BadPayload);
        }
        let signature =
            B64.decode(&self.signature_b64).map_err(|_| ChannelMessageError::BadSignature)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_bytes(M::DOMAIN, &self.payload), &signature)
            .map_err(|_| ChannelMessageError::BadSignature)?;
        let message: M =
            serde_json::from_str(&self.payload).map_err(|_| ChannelMessageError::BadPayload)?;
        let (issued, expires) = message.window();
        let parse = |raw: &str| {
            chrono::DateTime::parse_from_rfc3339(raw).map_err(|_| ChannelMessageError::BadPayload)
        };
        let (issued, expires) = (parse(issued)?, parse(expires)?);
        let ttl = (expires - issued).num_seconds();
        if ttl <= 0
            || ttl > M::MAX_TTL_SECS
            || now >= expires
            || issued > now + chrono::Duration::seconds(CHANNEL_CLOCK_SKEW_SECS)
        {
            return Err(ChannelMessageError::Expired);
        }
        Ok(message)
    }
}

/// Why the portal lets this official account enter the channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum ChannelSsoSource {
    /// The channel owner approved a join application. The handle is only used to create a new
    /// member; it must never select an existing one.
    ApprovedApplication { login_handle: String, role: FadeOrgRole },
    /// The user bound an existing channel account.
    BoundAccount { member_id: String },
}

/// Portal -> channel, signed with the licence issuer key. Single use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSsoGrant {
    pub ticket_id: String,
    pub channel_id: String,
    pub instance_id: String,
    pub official_user_id: String,
    pub official_email: String,
    pub grant: ChannelSsoSource,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelSsoGrant {
    const DOMAIN: &'static str = "wpmmcc-channel/sso-grant/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_SSO_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Portal -> channel, signed with the licence issuer key: this official account asks to be bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindChallenge {
    pub challenge_id: String,
    pub channel_id: String,
    pub instance_id: String,
    pub official_user_id: String,
    pub official_email: String,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelBindChallenge {
    const DOMAIN: &'static str = "wpmmcc-channel/bind-challenge/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_BIND_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Channel -> portal, signed with the instance key: a member confirmed the challenge with the
/// channel password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindProof {
    pub challenge_id: String,
    pub instance_id: String,
    pub member_id: String,
    pub login_handle: String,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelBindProof {
    const DOMAIN: &'static str = "wpmmcc-channel/bind-proof/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_BIND_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

/// Body of `POST /v1/channels/bindings/complete`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelBindCompleteReq {
    /// Used to find the key that must verify `proof`; the signed value has to match.
    pub challenge_id: String,
    pub proof: SignedChannelMessage,
}

/// Body of `POST /v1/channels/profile-snapshot`. The instance licence identifies the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelProfileQuery {
    pub signed_license: SignedOrgInstanceLicense,
    pub nonce: String,
}

/// Portal -> channel, signed with the licence issuer key: the profile the owner configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelProfileSnapshot {
    pub instance_id: String,
    /// Echo of the query nonce, so an old response cannot be replayed.
    pub nonce: String,
    pub channel_id: Option<String>,
    pub revision: i64,
    /// `None` until the owner has configured the channel.
    pub profile: Option<ChannelProfile>,
    pub issued_at: String,
    pub expires_at: String,
}

impl ChannelMessage for ChannelProfileSnapshot {
    const DOMAIN: &'static str = "wpmmcc-channel/profile-snapshot/v1";
    const MAX_TTL_SECS: i64 = CHANNEL_SSO_TTL_SECS;
    fn window(&self) -> (&str, &str) {
        (&self.issued_at, &self.expires_at)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPricing {
    Free,
    Paid,
}

impl ChannelPricing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Paid => "paid",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelMediaAccounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_twitter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wechat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bilibili: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub youtube: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord: Option<String>,
}

/// Public description of a channel, edited by the channel owner on the portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelProfile {
    pub name: String,
    pub summary: String,
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub pricing: ChannelPricing,
    /// Free text such as `¥99/年`. The portal does not collect this money.
    #[serde(default)]
    pub price_label: String,
    #[serde(default)]
    pub media_accounts: ChannelMediaAccounts,
    /// Origin of the channel server, for example `https://channel.example.com`.
    pub homepage_url: String,
}

fn clean(field: &str, raw: &str, min: usize, max: usize) -> Result<String, String> {
    let value = raw.trim();
    let count = value.chars().count();
    if count < min || count > max {
        return Err(format!("{field}长度须为 {min} 到 {max} 个字符"));
    }
    if value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("{field}包含不可用的控制字符"));
    }
    Ok(value.to_string())
}

/// Accepts `https://host[:port]`, or plain `http` for a loopback host. Returns it without a
/// trailing slash.
pub fn normalize_channel_origin(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    let value = value.strip_suffix('/').unwrap_or(value);
    let (secure, authority) = if let Some(rest) = value.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("频道地址须以 https:// 开头".into());
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', '\\']) {
        return Err("频道地址只能包含域名和端口，不能带路径、账号或参数".into());
    }
    let (host, port, is_ipv6_literal) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, after)) = rest.split_once(']') else {
            return Err("频道地址只能包含域名和端口，不能带路径、账号或参数".into());
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("频道地址方括号内必须是合法的 IPv6 地址".into());
        }
        (ip, after, true)
    } else {
        match authority.split_once(':') {
            Some((h, _)) => (h, &authority[h.len()..], false),
            None => (authority, "", false),
        }
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
    let host_ok = if is_ipv6_literal {
        true
    } else {
        !host.is_empty()
            && host.len() <= 253
            && !host.starts_with('.')
            && !host.ends_with('.')
            && !host.contains("..")
            && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            && host.split('.').all(|label| {
                !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
            })
    };
    if !port_ok || !host_ok {
        return Err("频道地址只能包含域名和端口，不能带路径、账号或参数".into());
    }
    let is_loopback = if is_ipv6_literal {
        host.parse::<std::net::Ipv6Addr>().is_ok_and(|ip| ip.is_loopback())
    } else {
        matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost")
    };
    if !secure && !is_loopback {
        return Err("非本机的频道地址必须使用 https".into());
    }
    Ok(value.to_string())
}

/// Login handle rule shared by the application form, the review form and the channel server.
pub fn normalize_channel_handle(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    let ok = (2..=32).contains(&value.len())
        && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if ok { Ok(value) } else { Err("频道用户名须为 2 到 32 位字母、数字、点、下划线或短横线".into()) }
}

/// Roles a channel owner may hand out from the portal. Owner and admin are assigned only inside
/// the channel server.
pub fn channel_role_assignable_from_portal(role: FadeOrgRole) -> bool {
    !matches!(role, FadeOrgRole::Owner | FadeOrgRole::Admin)
}

impl ChannelProfile {
    pub fn normalized(self) -> Result<Self, String> {
        let category = self.category.trim().to_string();
        if !CHANNEL_CATEGORIES.contains(&category.as_str()) {
            return Err("频道分类不在可选范围内".into());
        }
        let mut tags: Vec<String> = Vec::new();
        for raw in &self.tags {
            if raw.trim().is_empty() {
                continue;
            }
            let tag = clean("标签", raw, 1, 24)?;
            if !tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
                tags.push(tag);
            }
        }
        if tags.len() > 10 {
            return Err("标签最多 10 个".into());
        }
        let price_label = clean("价格说明", &self.price_label, 0, 40)?;
        if self.pricing == ChannelPricing::Paid && price_label.is_empty() {
            return Err("收费频道须填写价格说明".into());
        }
        let media = |field: &str, raw: Option<String>| -> Result<Option<String>, String> {
            raw.map(|v| clean(field, &v, 0, 200)).transpose().map(|v| v.filter(|s| !s.is_empty()))
        };
        let m = self.media_accounts;
        let website = media("网站", m.website)?;
        if let Some(w) = website.as_deref() {
            let rest = w
                .strip_prefix("https://")
                .or_else(|| w.strip_prefix("http://"))
                .unwrap_or("");
            let host_part = rest.split(['/', '?', '#']).next().unwrap_or("");
            if rest.is_empty() || host_part.is_empty() || w.chars().any(char::is_whitespace) {
                return Err("网站须为合法的 http 或 https 地址".into());
            }
        }
        Ok(Self {
            name: clean("频道名称", &self.name, 2, 60)?,
            summary: clean("频道简介", &self.summary, 4, 600)?,
            category,
            tags,
            pricing: self.pricing,
            price_label,
            media_accounts: ChannelMediaAccounts {
                website,
                github: media("GitHub", m.github)?,
                x_twitter: media("X", m.x_twitter)?,
                wechat: media("微信", m.wechat)?,
                bilibili: media("哔哩哔哩", m.bilibili)?,
                youtube: media("YouTube", m.youtube)?,
                discord: media("Discord", m.discord)?,
            },
            homepage_url: normalize_channel_origin(&self.homepage_url)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone, Utc};
    use ring::{rand::SystemRandom, signature::KeyPair};

    fn key() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    fn public(k: &Ed25519KeyPair) -> String {
        B64.encode(k.public_key().as_ref())
    }

    fn now() -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 23, 8, 0, 0).unwrap()
    }

    fn challenge(ttl: i64) -> ChannelBindChallenge {
        ChannelBindChallenge {
            challenge_id: "cbc_1".into(),
            channel_id: "chn_1".into(),
            instance_id: "oinst_1".into(),
            official_user_id: "usr_1".into(),
            official_email: "a@example.com".into(),
            issued_at: now().to_rfc3339(),
            expires_at: (now() + Duration::seconds(ttl)).to_rfc3339(),
        }
    }

    #[test]
    fn channel_message_round_trip_and_rejections() {
        let k = key();
        let msg = challenge(CHANNEL_BIND_TTL_SECS);
        let signed = SignedChannelMessage::sign(&msg, &k).unwrap();
        assert_eq!(signed.verify::<ChannelBindChallenge>(&public(&k), now()).unwrap(), msg);

        assert_eq!(
            signed.verify::<ChannelBindChallenge>(&public(&key()), now()),
            Err(ChannelMessageError::BadSignature)
        );
        assert_eq!(
            signed.verify::<ChannelBindChallenge>("", now()),
            Err(ChannelMessageError::BadTrustedKey)
        );
        let mut forged = signed.clone();
        forged.payload = forged.payload.replace("usr_1", "usr_2");
        assert_eq!(
            forged.verify::<ChannelBindChallenge>(&public(&k), now()),
            Err(ChannelMessageError::BadSignature)
        );
        assert_eq!(
            signed.verify::<ChannelBindChallenge>(&public(&k), now() + Duration::seconds(CHANNEL_BIND_TTL_SECS)),
            Err(ChannelMessageError::Expired)
        );
        assert_eq!(
            signed.verify::<ChannelBindChallenge>(&public(&k), now() - Duration::seconds(CHANNEL_CLOCK_SKEW_SECS + 1)),
            Err(ChannelMessageError::Expired)
        );
        let long = SignedChannelMessage::sign(&challenge(CHANNEL_BIND_TTL_SECS + 1), &k).unwrap();
        assert_eq!(
            long.verify::<ChannelBindChallenge>(&public(&k), now()),
            Err(ChannelMessageError::Expired)
        );
    }

    #[test]
    fn channel_message_kinds_are_not_interchangeable() {
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct Other(ChannelBindChallenge);
        impl ChannelMessage for Other {
            const DOMAIN: &'static str = "wpmmcc-channel/other/v1";
            const MAX_TTL_SECS: i64 = 600;
            fn window(&self) -> (&str, &str) {
                self.0.window()
            }
        }
        let k = key();
        let signed = SignedChannelMessage::sign(&challenge(60), &k).unwrap();
        assert_eq!(signed.verify::<Other>(&public(&k), now()), Err(ChannelMessageError::BadSignature));
        // A bare JSON signature, as used by licences, is not a channel message either.
        let bare = SignedChannelMessage {
            signature_b64: B64.encode(k.sign(signed.payload.as_bytes()).as_ref()),
            payload: signed.payload,
        };
        assert_eq!(
            bare.verify::<ChannelBindChallenge>(&public(&k), now()),
            Err(ChannelMessageError::BadSignature)
        );
    }

    #[test]
    fn channel_origin_rules() {
        for ok in ["https://c.example.com", "https://c.example.com:8443/", "http://127.0.0.1:9890", "http://localhost:9890", "http://[::1]:9890"] {
            assert_eq!(normalize_channel_origin(ok).unwrap(), ok.trim_end_matches('/'), "{ok}");
        }
        for bad in [
            "", "c.example.com", "ftp://c.example.com", "http://c.example.com", "http://169.254.169.254",
            "https://u:p@c.example.com", "https://c.example.com/x", "https://c.example.com?q=1",
            "https://c.example.com#x", "https://", "https://c.example.com:0", "https://c.example.com:99999",
            "http://127.0.0.1@evil.com", "https://[::1", "https://a b",
            "http://[localhost]:9890", "http://[127.0.0.1]:9890", "https://[evil.com]",
            "https://example..com", "https://-bad.example.com", "https://bad-.example.com",
            "http://[fe80::1]:9890", "https://c.example.com\\x",
        ] {
            assert!(normalize_channel_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn channel_profile_is_validated() {
        let base = ChannelProfile {
            name: " 示例频道 ".into(),
            summary: "一个用于测试的频道".into(),
            category: "open-community".into(),
            tags: vec!["Rust".into(), "rust".into(), " ".into()],
            pricing: ChannelPricing::Free,
            price_label: String::new(),
            media_accounts: ChannelMediaAccounts::default(),
            homepage_url: "https://c.example.com/".into(),
        };
        let ok = base.clone().normalized().unwrap();
        assert_eq!((ok.name.as_str(), ok.tags.len()), ("示例频道", 1));
        assert_eq!(ok.homepage_url, "https://c.example.com");
        let fails = |f: fn(&mut ChannelProfile)| {
            let mut p = base.clone();
            f(&mut p);
            assert!(p.normalized().is_err());
        };
        fails(|p| p.name = "x".into());
        fails(|p| p.summary = "短".into());
        fails(|p| p.category = "other".into());
        fails(|p| p.tags = (0..11).map(|i| format!("t{i}")).collect());
        fails(|p| p.pricing = ChannelPricing::Paid);
        fails(|p| p.media_accounts.website = Some("javascript:alert(1)".into()));
        fails(|p| p.media_accounts.website = Some("https://".into()));
        fails(|p| p.media_accounts.website = Some("http://".into()));
        fails(|p| p.media_accounts.website = Some("https:///only-path".into()));
        fails(|p| p.homepage_url = "http://10.0.0.1".into());
    }

    #[test]
    fn portal_cannot_assign_owner_or_admin() {
        assert!(!channel_role_assignable_from_portal(FadeOrgRole::Owner));
        assert!(!channel_role_assignable_from_portal(FadeOrgRole::Admin));
        assert!(channel_role_assignable_from_portal(FadeOrgRole::Developer));
        assert!(normalize_channel_handle("Ann_1").is_ok());
        assert!(normalize_channel_handle("a b").is_err());
    }
}
