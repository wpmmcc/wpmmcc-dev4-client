//! T13 / H01–H04: third-party (community) template **one-click run** gate.
//!
//! Product rule ([10](../../../docs/modular-workspace-evolution/10-template-market-container-agent-security.md),
//! [08](../../../docs/modular-workspace-evolution/08-execution-backlog.md)):
//! until H01–H04 P0 trust gates are closed **and** deliberately enabled here,
//! public one-click run after importing untrusted / third-party / community
//! templates must fail closed. Official demo one-click stays on the
//! [`crate::demo_packages`] whitelist only ([`crate::demo_run`]).
//!
//! This module is the single place that answers "may we offer third-party
//! one-click?" so UI/CLI/docs and unit tests share one fail-closed answer.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{ED25519, UnparsedPublicKey};

use crate::PmError;

/// Evidence suite ids that must exist (and pass at least R0) before flipping
/// [`THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED`]. Names match
/// `docs/modular-workspace-evolution/evidence/*.json` (sans `.json`).
pub const REQUIRED_H0X_EVIDENCE_SUITES: &[&str] = &[
    "h01-cli-trust-gate",
    "h02-trust-root-binding",
    "h03-compose-security",
    "h04-archive-path-normalize",
];

/// Hard product switch. Keep `false` until H01–H04 P0 evidence is accepted
/// **and** a human deliberately opens third-party one-click (still subject to
/// B3 `exec_trusted_by_human` + compose policy). Never flip silently in CI.
pub const THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED: bool = false;

/// Project `origin` values that count as external / third-party for one-click.
pub const THIRD_PARTY_ORIGINS: &[&str] = &[
    "template_import",
    "p2p_sync",
    "opened_existing",
];

/// Whether public third-party one-click is currently allowed.
#[must_use]
pub fn third_party_one_click_allowed() -> bool {
    THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED
}

/// True when `origin` is an external/third-party ingress path (not created /
/// official_template).
#[must_use]
pub fn is_third_party_origin(origin: &str) -> bool {
    let o = origin.trim();
    THIRD_PARTY_ORIGINS.contains(&o)
}

/// True for template ids that are not the curated official demo whitelist.
/// Community / marketplace / unsigned imports use non-`official-*` or any id
/// outside [`crate::demo_packages::is_demo_eligible_official_template`].
#[must_use]
pub fn is_third_party_or_non_demo_template(template_id: &str) -> bool {
    let tid = template_id.trim();
    if tid.is_empty() {
        return true;
    }
    !crate::demo_packages::is_demo_eligible_official_template(tid)
}

/// Refuse third-party / community one-click when the public switch is off.
///
/// Call this before any path that would prepare/up or otherwise "one-click run"
/// a third-party template without a separate human trust + compose review step.
pub fn refuse_third_party_one_click(context: &str) -> Result<(), PmError> {
    if third_party_one_click_allowed() {
        return Ok(());
    }
    Err(PmError::SecurityBlocked(format!(
        "第三方/社区模板一键运行已拒绝（{context}）：H01–H04 P0 信任闸门未对外开放一键跑 \
         （需要证据套件 {}；当前 THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED=false）。\
         请使用官方演示白名单，或人工审阅 compose 后单独授信运行。",
        REQUIRED_H0X_EVIDENCE_SUITES.join(", ")
    )))
}

/// Signed attestation from the official Portal verifying that a marketplace template is active
/// and passed human/automated review (`status == "active" && review_status == "approved"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalApprovedTemplateAttestation<'a> {
    pub template_id: &'a str,
    pub status: &'a str,
    pub review_status: &'a str,
    pub signed_payload: &'a [u8],
    pub public_key_b64: &'a str,
    pub signature_b64: &'a str,
}

/// Verify a portal-approved template attestation (requires `status == "active"`,
/// `review_status == "approved"`, and a cryptographically valid Ed25519 signature).
pub fn verify_portal_approved_template_attestation(
    expected_template_id: &str,
    att: &PortalApprovedTemplateAttestation<'_>,
) -> Result<(), PmError> {
    let tid = expected_template_id.trim();
    if tid.is_empty() || att.template_id.trim() != tid {
        return Err(PmError::SecurityBlocked(format!(
            "门户审批凭据模板 ID 不匹配（期望 `{tid}`，实际 `{}`）",
            att.template_id.trim()
        )));
    }
    if !att.status.trim().eq_ignore_ascii_case("active")
        || !att.review_status.trim().eq_ignore_ascii_case("approved")
    {
        return Err(PmError::SecurityBlocked(format!(
            "模板 `{tid}` 未通过门户审核或未处于激活状态 (status=`{}`, review_status=`{}`)，拒绝一键运行",
            att.status.trim(),
            att.review_status.trim()
        )));
    }
    if att.signed_payload.is_empty()
        || att.public_key_b64.trim().is_empty()
        || att.signature_b64.trim().is_empty()
    {
        return Err(PmError::SecurityBlocked(format!(
            "模板 `{tid}` 缺少有效的门户 Ed25519 签名载荷，拒绝一键运行"
        )));
    }
    let pk_bytes = B64
        .decode(att.public_key_b64.trim().as_bytes())
        .map_err(|_| PmError::SecurityBlocked("门户签名公钥 Base64 格式无效".into()))?;
    let sig_bytes = B64
        .decode(att.signature_b64.trim().as_bytes())
        .map_err(|_| PmError::SecurityBlocked("门户 Ed25519 签名 Base64 格式无效".into()))?;
    UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(att.signed_payload, &sig_bytes)
        .map_err(|_| {
            PmError::SecurityBlocked(format!(
                "模板 `{tid}` 的门户 Ed25519 签名校验失败，拒绝一键运行"
            ))
        })
}

/// Gate used by demo / one-click entrypoints: official demo whitelist OR
/// explicitly passed portal-approved active template with valid Ed25519 signature OR
/// (future) third-party one-click when enabled.
pub fn assert_one_click_template_allowed_with_portal_approval(
    template_id: &str,
    portal_attestation: Option<&PortalApprovedTemplateAttestation<'_>>,
) -> Result<(), PmError> {
    let tid = template_id.trim();
    if tid.is_empty() {
        return Err(PmError::InvalidParam("template_id 不能为空".into()));
    }
    if crate::demo_packages::is_demo_eligible_official_template(tid) {
        return Ok(());
    }
    if let Some(att) = portal_attestation {
        return verify_portal_approved_template_attestation(tid, att);
    }
    // Non-demo / community / third-party without portal attestation: only if the public switch is on.
    refuse_third_party_one_click(&format!("template_id=`{tid}`"))
}

/// Gate used by demo / one-click entrypoints: official demo whitelist OR
/// (future) third-party one-click when enabled.
pub fn assert_one_click_template_allowed(template_id: &str) -> Result<(), PmError> {
    assert_one_click_template_allowed_with_portal_approval(template_id, None)
}

/// Gate used when a project origin is known (post-import one-click).
pub fn assert_one_click_origin_allowed(origin: &str) -> Result<(), PmError> {
    if !is_third_party_origin(origin) {
        return Ok(());
    }
    refuse_third_party_one_click(&format!("origin=`{}`", origin.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t13_third_party_one_click_disabled_by_default() {
        assert!(!third_party_one_click_allowed());
        // Compile-time public switch must stay off until H01–H04 evidence is accepted.
        const _: () = assert!(!THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED);
        assert_eq!(REQUIRED_H0X_EVIDENCE_SUITES.len(), 4);
        assert!(REQUIRED_H0X_EVIDENCE_SUITES.contains(&"h01-cli-trust-gate"));
        assert!(REQUIRED_H0X_EVIDENCE_SUITES.contains(&"h04-archive-path-normalize"));
    }

    #[test]
    fn t13_refuse_community_template_one_click() {
        let err = assert_one_click_template_allowed("community-coolify-stack").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("H01") && msg.contains("一键"),
            "unexpected: {msg}"
        );
        assert!(matches!(err, PmError::SecurityBlocked(_)));

        // Official but not demo-eligible is still blocked for one-click.
        let err = assert_one_click_template_allowed("official-web-astro-docs").unwrap_err();
        assert!(matches!(err, PmError::SecurityBlocked(_)));
    }

    #[test]
    fn t13_official_demo_whitelist_still_allowed() {
        assert_one_click_template_allowed("official-web-vite-api").unwrap();
        assert_one_click_template_allowed("official-web-wordpress-cms").unwrap();
        assert!(!is_third_party_or_non_demo_template("official-web-vite-api"));
        assert!(is_third_party_or_non_demo_template("community-foo"));
    }

    #[test]
    fn t13_third_party_origins_blocked_for_one_click() {
        for origin in THIRD_PARTY_ORIGINS {
            let err = assert_one_click_origin_allowed(origin).unwrap_err();
            assert!(matches!(err, PmError::SecurityBlocked(_)));
            assert!(is_third_party_origin(origin));
        }
        assert_one_click_origin_allowed("official_template").unwrap();
        assert_one_click_origin_allowed("created").unwrap();
        assert!(!is_third_party_origin("official_template"));
    }

    #[test]
    fn t13_portal_approved_active_ed25519_template_allowed_and_unreviewed_rejected() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let payload = b"wpmmcc-portal-template\nportal-saas-crm\nactive\napproved";
        let sig = kp.sign(payload);
        let pub_b64 = B64.encode(kp.public_key().as_ref());
        let sig_b64 = B64.encode(sig.as_ref());

        let valid_att = PortalApprovedTemplateAttestation {
            template_id: "portal-saas-crm",
            status: "active",
            review_status: "approved",
            signed_payload: payload,
            public_key_b64: &pub_b64,
            signature_b64: &sig_b64,
        };
        assert_one_click_template_allowed_with_portal_approval("portal-saas-crm", Some(&valid_att))
            .expect("signed portal-approved active template must be allowed");

        // Pending review MUST fail closed
        let mut unreviewed = valid_att.clone();
        unreviewed.review_status = "pending";
        assert!(matches!(
            assert_one_click_template_allowed_with_portal_approval("portal-saas-crm", Some(&unreviewed)),
            Err(PmError::SecurityBlocked(_))
        ));

        // Inactive status MUST fail closed
        let mut inactive = valid_att.clone();
        inactive.status = "disabled";
        assert!(matches!(
            assert_one_click_template_allowed_with_portal_approval("portal-saas-crm", Some(&inactive)),
            Err(PmError::SecurityBlocked(_))
        ));

        // Tampered payload MUST fail closed
        let mut tampered = valid_att.clone();
        tampered.signed_payload = b"tampered-payload";
        assert!(matches!(
            assert_one_click_template_allowed_with_portal_approval("portal-saas-crm", Some(&tampered)),
            Err(PmError::SecurityBlocked(_))
        ));
    }
}
