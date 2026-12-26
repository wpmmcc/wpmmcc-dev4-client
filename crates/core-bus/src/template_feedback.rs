//! Stage 7 Track B3: Official Portal (`cloud-api`) & Channel (`channel-server`)
//! Template Voting (`helpful` / `not_helpful` / `inaccurate` / `none`),
//! Feedback Submission (with local secret redaction & stable non-PII `client_voter_id`),
//! Channel Feedback Triage Queue, and Adjustable L1/L2 Reclassification.

use std::fs;
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use serde_json::{Map, Value, json};
use uuid::Uuid;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, atomic_write_bytes_with_options};
use wpmmcc_protocol::{CommandError, ErrorCode, FadeAction, PERSONAL_WORKSPACE_ID};

use crate::{CallerContext, CommandBus, OFFICIAL_CLOUD_API_BASE_URL, validate_cloud_api_url};

const VOTER_ID_HEADER: &str = "X-Wpmmcc-Client-Voter";
const VOTER_ID_FILENAME: &str = "catalog_voter_id.txt";

fn feedback_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
    CommandError {
        code,
        message: msg.into(),
        hint: hint.into(),
        retryable: matches!(code, ErrorCode::EnvUnavailable | ErrorCode::ResourceBusy),
    }
}

fn validate_scope(raw: &str) -> Result<&'static str, CommandError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "official" => Ok("official"),
        "channel" => Ok("channel"),
        other => Err(feedback_err(
            ErrorCode::InvalidParams,
            format!("不支持的模板反馈作用域 `{other}`（仅支持 official / channel）"),
            "请指定 scope 为 official 或 channel。",
        )),
    }
}

fn validate_vote(raw: &str) -> Result<&'static str, CommandError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "helpful" => Ok("helpful"),
        "not_helpful" => Ok("not_helpful"),
        "inaccurate" => Ok("inaccurate"),
        "none" => Ok("none"),
        other => Err(feedback_err(
            ErrorCode::InvalidParams,
            format!("不支持的模板投票值 `{other}`（仅支持 helpful / not_helpful / inaccurate / none）"),
            "请选择有效的投票选项。",
        )),
    }
}

fn validate_issue_type(raw: &str) -> Result<&'static str, CommandError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "install_or_run_failed" => Ok("install_or_run_failed"),
        "inaccurate_info" => Ok("inaccurate_info"),
        "wrong_category" => Ok("wrong_category"),
        "outdated_or_deprecated" => Ok("outdated_or_deprecated"),
        "security_or_license" => Ok("security_or_license"),
        "feature_suggestion" => Ok("feature_suggestion"),
        other => Err(feedback_err(
            ErrorCode::InvalidParams,
            format!(
                "不支持的反馈问题类型 `{other}`（仅支持 install_or_run_failed / inaccurate_info / wrong_category / outdated_or_deprecated / security_or_license / feature_suggestion）"
            ),
            "请选择标准反馈分类后重试。",
        )),
    }
}

fn validate_path_id(label: &str, raw: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(feedback_err(
            ErrorCode::InvalidParams,
            format!("非法的 {label}: `{raw}`"),
            "标识符不能为空且不能包含路径分隔符、空白或查询符号。",
        ));
    }
    Ok(trimmed.to_string())
}

/// Redact common secret/credential tokens before submitting user feedback upstream.
pub(crate) fn redact_feedback_secrets(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let rules = PATTERNS.get_or_init(|| {
        [
            (
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY]",
            ),
            (
                r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
                "Bearer [REDACTED]",
            ),
            (
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b",
                "[REDACTED_GITHUB_TOKEN]",
            ),
            (
                r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
                "[REDACTED_GITHUB_TOKEN]",
            ),
            (
                r"\bsk-(?:proj-|ant-[A-Za-z0-9_-]*|live-|test-)?[A-Za-z0-9_-]{16,}\b",
                "[REDACTED_API_KEY]",
            ),
            (
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                "[REDACTED_AWS_KEY]",
            ),
            (
                r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b",
                "[REDACTED_SLACK_TOKEN]",
            ),
            (
                r"\bglpat-[A-Za-z0-9_-]{16,}\b",
                "[REDACTED_GITLAB_TOKEN]",
            ),
            (
                r"\bAIza[0-9A-Za-z_-]{30,}\b",
                "[REDACTED_GOOGLE_KEY]",
            ),
        ]
        .into_iter()
        .filter_map(|(pat, rep)| Regex::new(pat).ok().map(|re| (re, rep)))
        .collect()
    });

    let mut out = input.to_string();
    for (re, rep) in rules {
        if re.is_match(&out) {
            out = re.replace_all(&out, *rep).into_owned();
        }
    }
    out
}

fn build_official_http_client(base_url: &str, timeout_secs: u64) -> Result<reqwest::Client, CommandError> {
    let lower = base_url.to_ascii_lowercase();
    let is_loopback = lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("https://[::1]");
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs));
    if is_loopback {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| feedback_err(ErrorCode::InternalError, format!("构建 HTTP 客户端失败: {e}"), ""))
}

fn map_upstream_http_error(status: reqwest::StatusCode, body: &Value, fallback_msg: &str) -> CommandError {
    let code = match status.as_u16() {
        400 | 422 => ErrorCode::ValidationFailed,
        401 | 403 => ErrorCode::AuthScopeViolation,
        404 => ErrorCode::InvalidParams,
        409 => ErrorCode::VersionConflict,
        429 => ErrorCode::ResourceBusy,
        _ => ErrorCode::EnvUnavailable,
    };
    let srv_code = body.get("code").and_then(Value::as_str).unwrap_or("").trim();
    let srv_err = body
        .get("error")
        .or_else(|| body.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_msg);
    let msg = if srv_code.is_empty() {
        format!("{srv_err} (HTTP {})", status.as_u16())
    } else {
        format!("{srv_code}: {srv_err}")
    };
    feedback_err(code, msg, "请检查请求参数、登录状态或服务端可达性后重试。")
}

fn default_vote_summary_json() -> Value {
    json!({
        "helpful": 0,
        "not_helpful": 0,
        "inaccurate": 0,
        "total": 0,
        "my_vote": Value::Null,
    })
}

fn client_os_string() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn client_version_string() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

impl CommandBus {
    /// Load or generate a stable 32-char lowercase hex non-PII voter ID stored in
    /// `<data_dir>/catalog_voter_id.txt`.
    pub(crate) fn get_or_create_catalog_voter_id(&self) -> Result<String, CommandError> {
        let path = self.profile.data_dir.join(VOTER_ID_FILENAME);
        if let Ok(raw) = fs::read_to_string(&path) {
            let clean = raw.trim().to_ascii_lowercase();
            if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                return Ok(clean);
            }
        }
        let generated = Uuid::new_v4().simple().to_string();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                feedback_err(
                    ErrorCode::InternalError,
                    format!("创建配置目录失败 ({}): {e}", parent.display()),
                    "",
                )
            })?;
        }
        atomic_write_bytes_with_options(
            &path,
            format!("{generated}\n").as_bytes(),
            &AtomicWriteOptions {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .map_err(|e| {
            feedback_err(
                ErrorCode::InternalError,
                format!("保存匿名投票标识失败 ({}): {e}", path.display()),
                "",
            )
        })?;
        Ok(generated)
    }

    fn resolve_official_feedback_api_base(
        &self,
        api_base_url: Option<&str>,
    ) -> Result<String, CommandError> {
        let raw_base = api_base_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("WPMMCC_OFFICIAL_CLOUD_API_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| OFFICIAL_CLOUD_API_BASE_URL.to_string());
        let allow_custom =
            std::env::var("WPMMCC_REGISTRY_SYNC_ALLOW_CUSTOM").ok().as_deref() == Some("1")
                || std::env::var("WPMMCC_ALLOW_LOCAL_API_URL").ok().as_deref() == Some("1");
        let validated = validate_cloud_api_url(&raw_base, allow_custom)?;
        Ok(validated.trim_end_matches('/').to_string())
    }

    fn resolve_channel_workspace_session(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        action: FadeAction,
    ) -> Result<(String, String, String), CommandError> {
        let reg = self.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&reg.active_workspace_id)
            .to_string();
        if ws_id == PERSONAL_WORKSPACE_ID {
            return Err(feedback_err(
                ErrorCode::AuthScopeViolation,
                "个人免费空间不支持频道模板反馈与分类治理接口",
                "请先切换或指定一个已加入的频道工作空间。",
            ));
        }
        let ws = self.check_workspace_auth(&reg, &ws_id, None, action, caller, false)?;
        let org_url = ws
            .org_server_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    "当前频道工作空间缺少频道服务地址 (org_server_url)",
                    "请重新连接该频道后重试。",
                )
            })?;
        let tok = reg
            .org_tokens
            .get(&ws.workspace_id)
            .cloned()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                feedback_err(
                    ErrorCode::AuthScopeViolation,
                    "未登录频道会话，缺少有效令牌",
                    "请先重新登录/绑定该频道。",
                )
            })?;
        Ok((ws.workspace_id, org_url, tok))
    }

    /// 1. `template.feedback.summary` (ReadOnly, `official` or `channel`)
    pub(crate) async fn handle_template_feedback_summary(
        &self,
        caller: &CallerContext,
        scope: &str,
        template_kind: &str,
        template_ids: &[String],
        api_base_url: Option<&str>,
        workspace_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_scope = validate_scope(scope)?;
        let clean_kind = template_kind.trim();
        let clean_ids: Vec<String> = template_ids
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if clean_scope == "official" {
            let base = self.resolve_official_feedback_api_base(api_base_url)?;
            let voter_id = self.get_or_create_catalog_voter_id()?;
            let client = build_official_http_client(&base, 20)?;
            let url = format!("{base}/v1/catalog/feedback/summary");
            let mut query_params: Vec<(&str, String)> =
                vec![("client_voter_id", voter_id.clone())];
            if !clean_kind.is_empty() {
                query_params.push(("template_kind", clean_kind.to_string()));
            }
            if !clean_ids.is_empty() {
                query_params.push(("template_ids", clean_ids.join(",")));
            }
            let mut req = client
                .get(&url)
                .query(&query_params)
                .header(VOTER_ID_HEADER, &voter_id);
            if let Some(tok) = self.optional_cloud_token(&base) {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("查询官方模板投票汇总失败 ({url}): {e}"),
                    "请检查网络连接或官网服务状态。",
                )
            })?;
            let st = resp.status();
            let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() {
                return Err(map_upstream_http_error(st, &val, "查询官方模板投票汇总失败"));
            }
            let items = val
                .get("items")
                .or_else(|| val.get("summaries"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            return Ok(json!({
                "ok": true,
                "scope": "official",
                "template_kind": clean_kind,
                "client_voter_id": voter_id,
                "items": items,
            }));
        }

        // scope == "channel"
        let (ws_id, org_url, tok) = self.resolve_channel_workspace_session(
            caller,
            workspace_id,
            FadeAction::TemplateUseOrgPrivate,
        )?;
        let client = Self::build_org_http_client(&org_url, 20)?;
        let url = format!("{org_url}/v1/channel/templates");
        let resp = client
            .get(&url)
            .bearer_auth(&tok)
            .send()
            .await
            .map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("查询频道模板投票汇总失败 ({url}): {e}"),
                    "请检查频道服务连通性。",
                )
            })?;
        let st = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(map_upstream_http_error(st, &val, "查询频道模板投票汇总失败"));
        }
        let mut items = Map::new();
        if let Some(arr) = val.get("templates").and_then(Value::as_array) {
            for tpl in arr {
                let Some(tid) = tpl
                    .get("template_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if !clean_ids.is_empty() && !clean_ids.iter().any(|wanted| wanted == tid) {
                    continue;
                }
                let summary = tpl
                    .get("vote_summary")
                    .filter(|v| v.is_object())
                    .cloned()
                    .unwrap_or_else(default_vote_summary_json);
                items.insert(tid.to_string(), summary);
            }
        }
        Ok(json!({
            "ok": true,
            "scope": "channel",
            "workspace_id": ws_id,
            "template_kind": clean_kind,
            "items": Value::Object(items),
        }))
    }

    /// 2. `template.vote.submit` (LocalMutate, `official` or `channel`)
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_template_vote_submit(
        &self,
        caller: &CallerContext,
        scope: &str,
        template_kind: &str,
        template_id: &str,
        vote: &str,
        api_base_url: Option<&str>,
        workspace_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_scope = validate_scope(scope)?;
        let clean_vote = validate_vote(vote)?;
        let clean_tid = template_id.trim();
        if clean_tid.is_empty() {
            return Err(feedback_err(
                ErrorCode::InvalidParams,
                "template_id 不能为空",
                "请指定要投票的模板 ID。",
            ));
        }

        if clean_scope == "official" {
            let clean_kind = template_kind.trim();
            if clean_kind.is_empty() {
                return Err(feedback_err(
                    ErrorCode::InvalidParams,
                    "官方模板投票缺少 template_kind",
                    "请提供模板类型（如 oss_project / skill / mcp / plugin / project_template / connector / workflow_template / industry_solution）。",
                ));
            }
            let base = self.resolve_official_feedback_api_base(api_base_url)?;
            let voter_id = self.get_or_create_catalog_voter_id()?;
            let client = build_official_http_client(&base, 20)?;
            let url = format!("{base}/v1/catalog/feedback/vote");
            let payload = json!({
                "template_kind": clean_kind,
                "template_id": clean_tid,
                "vote": clean_vote,
                "client_voter_id": voter_id,
            });
            let mut req = client
                .post(&url)
                .header(VOTER_ID_HEADER, &voter_id)
                .json(&payload);
            if let Some(tok) = self.optional_cloud_token(&base) {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("提交官方模板投票失败 ({url}): {e}"),
                    "请检查网络连接后重试。",
                )
            })?;
            let st = resp.status();
            let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() {
                return Err(map_upstream_http_error(st, &val, "提交官方模板投票失败"));
            }
            if let Some(obj) = val.as_object_mut() {
                obj.entry("ok".to_string()).or_insert(json!(true));
                obj.entry("scope".to_string()).or_insert(json!("official"));
                obj.entry("template_kind".to_string()).or_insert(json!(clean_kind));
                obj.entry("template_id".to_string()).or_insert(json!(clean_tid));
                obj.entry("vote".to_string()).or_insert(json!(clean_vote));
            }
            return Ok(val);
        }

        // scope == "channel"
        let safe_tid = validate_path_id("template_id", clean_tid)?;
        let (ws_id, org_url, tok) = self.resolve_channel_workspace_session(
            caller,
            workspace_id,
            FadeAction::TemplateUseOrgPrivate,
        )?;
        let client = Self::build_org_http_client(&org_url, 20)?;
        let url = format!("{org_url}/v1/channel/templates/{safe_tid}/vote");
        let resp = client
            .post(&url)
            .bearer_auth(&tok)
            .json(&json!({ "vote": clean_vote }))
            .send()
            .await
            .map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("提交频道模板投票失败 ({url}): {e}"),
                    "请检查频道服务连通性后重试。",
                )
            })?;
        let st = resp.status();
        let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(map_upstream_http_error(st, &val, "提交频道模板投票失败"));
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            obj.entry("scope".to_string()).or_insert(json!("channel"));
            obj.entry("workspace_id".to_string()).or_insert(json!(ws_id));
            obj.entry("template_id".to_string()).or_insert(json!(safe_tid));
            obj.entry("vote".to_string()).or_insert(json!(clean_vote));
        }
        Ok(val)
    }

    /// 3. `template.feedback.submit` (LocalMutate, `official` or `channel`)
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_template_feedback_submit(
        &self,
        caller: &CallerContext,
        scope: &str,
        template_kind: &str,
        template_id: &str,
        template_title: Option<&str>,
        template_version: Option<&str>,
        issue_type: &str,
        vote: Option<&str>,
        suggested_primary_category: Option<&str>,
        suggested_subcategory: Option<&str>,
        summary: &str,
        details: &str,
        api_base_url: Option<&str>,
        workspace_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let clean_scope = validate_scope(scope)?;
        let clean_issue_type = validate_issue_type(issue_type)?;
        let clean_vote = match vote.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => Some(validate_vote(v)?),
            None => None,
        };
        let clean_tid = template_id.trim();
        if clean_tid.is_empty() {
            return Err(feedback_err(
                ErrorCode::InvalidParams,
                "template_id 不能为空",
                "请指定要反馈的模板 ID。",
            ));
        }
        let clean_summary = redact_feedback_secrets(summary.trim());
        if clean_summary.is_empty() {
            return Err(feedback_err(
                ErrorCode::InvalidParams,
                "反馈摘要 summary 不能为空",
                "请简要描述遇到的问题或改进建议。",
            ));
        }
        let clean_details = redact_feedback_secrets(details.trim());
        let client_os = client_os_string();
        let client_version = client_version_string();

        if clean_scope == "official" {
            let clean_kind = template_kind.trim();
            if clean_kind.is_empty() {
                return Err(feedback_err(
                    ErrorCode::InvalidParams,
                    "官方模板反馈缺少 template_kind",
                    "请提供模板类型。",
                ));
            }
            let base = self.resolve_official_feedback_api_base(api_base_url)?;
            let voter_id = self.get_or_create_catalog_voter_id()?;
            let client = build_official_http_client(&base, 25)?;
            let url = format!("{base}/v1/catalog/feedback");

            let mut payload = Map::new();
            payload.insert("template_kind".into(), json!(clean_kind));
            payload.insert("template_id".into(), json!(clean_tid));
            if let Some(t) = template_title.map(str::trim).filter(|s| !s.is_empty()) {
                payload.insert("template_title".into(), json!(t));
            }
            if let Some(v) = template_version.map(str::trim).filter(|s| !s.is_empty()) {
                payload.insert("template_version".into(), json!(v));
            }
            payload.insert("issue_type".into(), json!(clean_issue_type));
            if let Some(v) = clean_vote {
                payload.insert("vote".into(), json!(v));
            }
            if let Some(pcat) = suggested_primary_category.map(str::trim).filter(|s| !s.is_empty()) {
                payload.insert("suggested_primary_category".into(), json!(pcat));
            }
            if let Some(scat) = suggested_subcategory.map(str::trim).filter(|s| !s.is_empty()) {
                payload.insert("suggested_subcategory".into(), json!(scat));
            }
            payload.insert("summary".into(), json!(clean_summary));
            if !clean_details.is_empty() {
                payload.insert("details".into(), json!(clean_details));
            }
            payload.insert("client_os".into(), json!(client_os));
            payload.insert("client_version".into(), json!(client_version));
            payload.insert("client_voter_id".into(), json!(voter_id));

            let mut req = client
                .post(&url)
                .header(VOTER_ID_HEADER, &voter_id)
                .json(&Value::Object(payload));
            if let Some(tok) = self.optional_cloud_token(&base) {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("提交官方模板反馈失败 ({url}): {e}"),
                    "请检查网络连接后重试。",
                )
            })?;
            let st = resp.status();
            let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
            if !st.is_success() {
                return Err(map_upstream_http_error(st, &val, "提交官方模板反馈失败"));
            }
            if let Some(obj) = val.as_object_mut() {
                obj.entry("ok".to_string()).or_insert(json!(true));
                obj.entry("scope".to_string()).or_insert(json!("official"));
            }
            return Ok(val);
        }

        // scope == "channel"
        let safe_tid = validate_path_id("template_id", clean_tid)?;
        let (ws_id, org_url, tok) = self.resolve_channel_workspace_session(
            caller,
            workspace_id,
            FadeAction::TemplateUseOrgPrivate,
        )?;
        let client = Self::build_org_http_client(&org_url, 25)?;
        let url = format!("{org_url}/v1/channel/templates/{safe_tid}/feedback");

        let mut payload = Map::new();
        payload.insert("issue_type".into(), json!(clean_issue_type));
        if let Some(v) = clean_vote {
            payload.insert("vote".into(), json!(v));
        }
        if let Some(v) = template_version.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("template_version".into(), json!(v));
        }
        if let Some(pcat) = suggested_primary_category.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("suggested_primary_category".into(), json!(pcat));
        }
        if let Some(scat) = suggested_subcategory.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("suggested_subcategory".into(), json!(scat));
        }
        payload.insert("summary".into(), json!(clean_summary));
        if !clean_details.is_empty() {
            payload.insert("details".into(), json!(clean_details));
        }
        payload.insert("client_os".into(), json!(client_os));

        let resp = client
            .post(&url)
            .bearer_auth(&tok)
            .json(&Value::Object(payload))
            .send()
            .await
            .map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("提交频道模板反馈失败 ({url}): {e}"),
                    "请检查频道服务连通性后重试。",
                )
            })?;
        let st = resp.status();
        let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(map_upstream_http_error(st, &val, "提交频道模板反馈失败"));
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            obj.entry("scope".to_string()).or_insert(json!("channel"));
            obj.entry("workspace_id".to_string()).or_insert(json!(ws_id));
            obj.entry("template_id".to_string()).or_insert(json!(safe_tid));
        }
        Ok(val)
    }

    /// 4. `org.template.feedback.list` (ReadOnly, channel admin/reviewer)
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_org_template_feedback_list(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        status: Option<&str>,
        template_id: Option<&str>,
        issue_type: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value, CommandError> {
        let (ws_id, org_url, tok) = self.resolve_channel_workspace_session(
            caller,
            workspace_id,
            FadeAction::TemplateApproveInternal,
        )?;
        let mut query_params: Vec<(&str, String)> = Vec::new();
        if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
            query_params.push(("status", st.to_string()));
        }
        if let Some(tid) = template_id.map(str::trim).filter(|s| !s.is_empty()) {
            query_params.push(("template_id", tid.to_string()));
        }
        if let Some(it) = issue_type.map(str::trim).filter(|s| !s.is_empty()) {
            let clean_it = validate_issue_type(it)?;
            query_params.push(("issue_type", clean_it.to_string()));
        }
        if let Some(lim) = limit.filter(|&l| l > 0) {
            query_params.push(("limit", lim.min(500).to_string()));
        }

        let client = Self::build_org_http_client(&org_url, 20)?;
        let url = format!("{org_url}/v1/channel/templates/feedback");
        let resp = client
            .get(&url)
            .bearer_auth(&tok)
            .query(&query_params)
            .send()
            .await
            .map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("查询频道模板反馈列表失败 ({url}): {e}"),
                    "请检查频道服务连通性。",
                )
            })?;
        let st = resp.status();
        let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(map_upstream_http_error(st, &val, "查询频道模板反馈列表失败"));
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            obj.entry("workspace_id".to_string()).or_insert(json!(ws_id));
        }
        Ok(val)
    }

    /// 5. `org.template.feedback.resolve` (LocalMutate, channel admin/reviewer)
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_org_template_feedback_resolve(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        feedback_id: &str,
        status: &str,
        admin_note: Option<&str>,
        apply_reclassify: Option<bool>,
        primary_category: Option<&str>,
        subcategory: Option<&str>,
    ) -> Result<Value, CommandError> {
        let safe_fid = validate_path_id("feedback_id", feedback_id)?;
        let clean_status = status.trim();
        if clean_status.is_empty() {
            return Err(feedback_err(
                ErrorCode::InvalidParams,
                "status 不能为空",
                "请指定反馈处理目标状态（如 resolved / dismissed / triaged）。",
            ));
        }
        let (ws_id, org_url, tok) = self.resolve_channel_workspace_session(
            caller,
            workspace_id,
            FadeAction::TemplateApproveInternal,
        )?;
        let client = Self::build_org_http_client(&org_url, 20)?;
        let url = format!("{org_url}/v1/channel/templates/feedback/{safe_fid}/resolve");

        let mut payload = Map::new();
        payload.insert("status".into(), json!(clean_status));
        if let Some(note) = admin_note.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("admin_note".into(), json!(note));
        }
        if let Some(apply) = apply_reclassify {
            payload.insert("apply_reclassify".into(), json!(apply));
        }
        if let Some(pcat) = primary_category.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("primary_category".into(), json!(pcat));
        }
        if let Some(scat) = subcategory.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("subcategory".into(), json!(scat));
        }

        let resp = client
            .post(&url)
            .bearer_auth(&tok)
            .json(&Value::Object(payload))
            .send()
            .await
            .map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("处理频道模板反馈失败 ({url}): {e}"),
                    "请检查频道服务连通性后重试。",
                )
            })?;
        let st = resp.status();
        let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(map_upstream_http_error(st, &val, "处理频道模板反馈失败"));
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            obj.entry("workspace_id".to_string()).or_insert(json!(ws_id));
            obj.entry("feedback_id".to_string()).or_insert(json!(safe_fid));
        }
        Ok(val)
    }

    /// 6. `org.template.reclassify` (LocalMutate, channel admin/reviewer)
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_org_template_reclassify(
        &self,
        caller: &CallerContext,
        workspace_id: Option<&str>,
        template_id: &str,
        primary_category: &str,
        subcategory: Option<&str>,
        tags: Option<&[String]>,
    ) -> Result<Value, CommandError> {
        let safe_tid = validate_path_id("template_id", template_id)?;
        let clean_pcat = primary_category.trim();
        if clean_pcat.is_empty() {
            return Err(feedback_err(
                ErrorCode::InvalidParams,
                "primary_category 不能为空",
                "请指定有效的一级分类 ID。",
            ));
        }
        let (ws_id, org_url, tok) = self.resolve_channel_workspace_session(
            caller,
            workspace_id,
            FadeAction::TemplateApproveInternal,
        )?;
        let client = Self::build_org_http_client(&org_url, 20)?;
        let url = format!("{org_url}/v1/channel/templates/{safe_tid}/reclassify");

        let mut payload = Map::new();
        payload.insert("primary_category".into(), json!(clean_pcat));
        if let Some(scat) = subcategory.map(str::trim).filter(|s| !s.is_empty()) {
            payload.insert("subcategory".into(), json!(scat));
        }
        if let Some(tag_slice) = tags {
            let cleaned: Vec<String> = tag_slice
                .iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect();
            payload.insert("tags".into(), json!(cleaned));
        }

        let resp = client
            .post(&url)
            .bearer_auth(&tok)
            .json(&Value::Object(payload))
            .send()
            .await
            .map_err(|e| {
                feedback_err(
                    ErrorCode::EnvUnavailable,
                    format!("更新频道模板分类失败 ({url}): {e}"),
                    "请检查频道服务连通性后重试。",
                )
            })?;
        let st = resp.status();
        let mut val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !st.is_success() {
            return Err(map_upstream_http_error(st, &val, "更新频道模板分类失败"));
        }
        if let Some(obj) = val.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            obj.entry("workspace_id".to_string()).or_insert(json!(ws_id));
            obj.entry("template_id".to_string()).or_insert(json!(safe_tid));
        }
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileConfig;
    use axum::{
        Json, Router,
        extract::{Path as AxPath, Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use chrono::Utc;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{
        CommandRequest, FadeConnectionState, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole,
        FadeWorkspace, FadeWorkspaceType,
    };

    #[derive(Default)]
    struct MockCapture {
        voter_headers: Vec<String>,
        auth_headers: Vec<Option<String>>,
        official_vote_bodies: Vec<Value>,
        official_feedback_bodies: Vec<Value>,
        official_summary_queries: Vec<HashMap<String, String>>,
        channel_vote_bodies: Vec<(String, Value)>,
        channel_feedback_bodies: Vec<(String, Value)>,
        channel_list_queries: Vec<HashMap<String, String>>,
        channel_resolve_bodies: Vec<(String, Value)>,
        channel_reclassify_bodies: Vec<(String, Value)>,
    }

    #[test]
    fn redact_feedback_secrets_scrubs_tokens_keys_and_preserves_normal_text() {
        let raw = "Deploy failed with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig \
                   and ghp_1234567890abcdef1234567890abcdef \
                   and sk-proj-abcdef1234567890abcdef123456 \
                   and AKIAIOSFODNN7EXAMPLE on port 8080";
        let scrubbed = redact_feedback_secrets(raw);
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"), "bearer leaked: {scrubbed}");
        assert!(!scrubbed.contains("ghp_1234567890"), "ghp leaked: {scrubbed}");
        assert!(!scrubbed.contains("sk-proj-abcdef"), "sk- key leaked: {scrubbed}");
        assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"), "AKIA leaked: {scrubbed}");
        assert!(scrubbed.contains("Bearer [REDACTED]"));
        assert!(scrubbed.contains("[REDACTED_GITHUB_TOKEN]"));
        assert!(scrubbed.contains("[REDACTED_API_KEY]"));
        assert!(scrubbed.contains("[REDACTED_AWS_KEY]"));
        assert!(scrubbed.contains("on port 8080"));
    }

    #[tokio::test]
    async fn official_template_vote_feedback_summary_persists_voter_id_and_redacts_secrets() {
        let cap = Arc::new(Mutex::new(MockCapture::default()));
        let app = Router::new()
            .route(
                "/v1/catalog/feedback/summary",
                get(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     headers: HeaderMap,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let mut g = c.lock().unwrap();
                        if let Some(v) = headers.get(VOTER_ID_HEADER).and_then(|h| h.to_str().ok()) {
                            g.voter_headers.push(v.to_string());
                        }
                        g.auth_headers.push(
                            headers
                                .get("authorization")
                                .and_then(|h| h.to_str().ok())
                                .map(str::to_string),
                        );
                        g.official_summary_queries.push(q);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "items": {
                                    "gatus": {
                                        "helpful": 12,
                                        "not_helpful": 1,
                                        "inaccurate": 0,
                                        "total": 13,
                                        "my_vote": "helpful"
                                    }
                                }
                            })),
                        )
                    },
                ),
            )
            .route(
                "/v1/catalog/feedback/vote",
                post(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut g = c.lock().unwrap();
                        if let Some(v) = headers.get(VOTER_ID_HEADER).and_then(|h| h.to_str().ok()) {
                            g.voter_headers.push(v.to_string());
                        }
                        g.official_vote_bodies.push(body);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "ok": true,
                                "vote_summary": {
                                    "helpful": 13,
                                    "not_helpful": 1,
                                    "inaccurate": 0,
                                    "total": 14,
                                    "my_vote": "helpful"
                                }
                            })),
                        )
                    },
                ),
            )
            .route(
                "/v1/catalog/feedback",
                post(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut g = c.lock().unwrap();
                        if let Some(v) = headers.get(VOTER_ID_HEADER).and_then(|h| h.to_str().ok()) {
                            g.voter_headers.push(v.to_string());
                        }
                        g.official_feedback_bodies.push(body);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "ok": true,
                                "feedback_id": "fb_off_101",
                                "status": "open"
                            })),
                        )
                    },
                ),
            )
            .with_state(cap.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        let tmp = std::env::temp_dir().join(format!("wpmmcc-b3-off-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("b3off"));
        let bus = CommandBus::new_test_unlocked(prof);

        // 1. Summary creates & persists stable 32-hex client_voter_id
        let sum_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateFeedbackSummary {
                    scope: "official".into(),
                    template_kind: "oss_project".into(),
                    template_ids: vec!["gatus".into(), "mailpit".into()],
                    api_base_url: Some(base_url.clone()),
                    workspace_id: None,
                },
            )
            .await;
        assert!(sum_res.ok, "{:?}", sum_res.error);
        let sum_data = sum_res.data.unwrap();
        let voter_1 = sum_data["client_voter_id"].as_str().unwrap().to_string();
        assert_eq!(voter_1.len(), 32);
        assert_eq!(sum_data["items"]["gatus"]["helpful"], 12);
        assert!(bus.profile.data_dir.join(VOTER_ID_FILENAME).is_file());

        // 2. Vote reuses identical client_voter_id
        let vote_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateVoteSubmit {
                    scope: "official".into(),
                    template_kind: "oss_project".into(),
                    template_id: "gatus".into(),
                    vote: "helpful".into(),
                    api_base_url: Some(base_url.clone()),
                    workspace_id: None,
                },
            )
            .await;
        assert!(vote_res.ok, "{:?}", vote_res.error);
        assert_eq!(vote_res.data.unwrap()["vote_summary"]["helpful"], 13);

        // 3. Feedback redacts secret tokens & populates client_os/client_version/client_voter_id
        let fb_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateFeedbackSubmit {
                    scope: "official".into(),
                    template_kind: "oss_project".into(),
                    template_id: "gatus".into(),
                    template_title: Some("Gatus".into()),
                    template_version: Some("v5.15.0".into()),
                    issue_type: "wrong_category".into(),
                    vote: Some("inaccurate".into()),
                    suggested_primary_category: Some("automation-ops".into()),
                    suggested_subcategory: Some("monitoring".into()),
                    summary: "Wrong category with ghp_secret1234567890abcdef".into(),
                    details: "Logs: Bearer top_secret_token_9999 and sk-ant-api03-secret1234567890abcdef and AKIAIOSFODNN7EXAMPLE".into(),
                    api_base_url: Some(base_url.clone()),
                    workspace_id: None,
                },
            )
            .await;
        assert!(fb_res.ok, "{:?}", fb_res.error);
        assert_eq!(fb_res.data.unwrap()["feedback_id"], "fb_off_101");

        // 4. Invalid vote/issue_type fails closed with InvalidParams
        let bad_vote = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateVoteSubmit {
                    scope: "official".into(),
                    template_kind: "oss_project".into(),
                    template_id: "gatus".into(),
                    vote: "bogus".into(),
                    api_base_url: Some(base_url),
                    workspace_id: None,
                },
            )
            .await;
        assert!(!bad_vote.ok);

        let guard = cap.lock().unwrap();
        assert_eq!(guard.voter_headers.len(), 3);
        assert!(guard.voter_headers.iter().all(|v| v == &voter_1));
        assert_eq!(guard.official_summary_queries[0]["template_ids"], "gatus,mailpit");
        assert_eq!(guard.official_vote_bodies[0]["client_voter_id"], voter_1);
        let sent_fb = &guard.official_feedback_bodies[0];
        let sent_summary = sent_fb["summary"].as_str().unwrap();
        let sent_details = sent_fb["details"].as_str().unwrap();
        assert!(!sent_summary.contains("ghp_secret1234567890abcdef"));
        assert!(!sent_details.contains("top_secret_token_9999"));
        assert!(!sent_details.contains("sk-ant-api03"));
        assert!(!sent_details.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!sent_fb["client_os"].as_str().unwrap().is_empty());
        assert!(!sent_fb["client_version"].as_str().unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn channel_template_vote_feedback_list_resolve_reclassify_and_catalog_fields() {
        let cap = Arc::new(Mutex::new(MockCapture::default()));
        let app = Router::new()
            .route(
                "/v1/channel/templates",
                get(|| async {
                    Json(json!({
                        "templates": [
                            {
                                "template_id": "otpl_crm_1",
                                "name": "Internal CRM",
                                "resource_kind": "app_template",
                                "latest_version": "1.2.0",
                                "approved_internal": true,
                                "review_status": "approved",
                                "primary_category": "collab-office",
                                "subcategory": "crm-erp",
                                "tags": ["crm", "internal"],
                                "vote_summary": {
                                    "helpful": 5,
                                    "not_helpful": 0,
                                    "inaccurate": 1,
                                    "total": 6,
                                    "my_vote": "helpful"
                                }
                            }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/channel/templates/{template_id}/vote",
                post(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     AxPath(tid): AxPath<String>,
                     Json(body): Json<Value>| async move {
                        c.lock().unwrap().channel_vote_bodies.push((tid.clone(), body));
                        Json(json!({
                            "ok": true,
                            "template_id": tid,
                            "vote_summary": {
                                "helpful": 6,
                                "not_helpful": 0,
                                "inaccurate": 1,
                                "total": 7,
                                "my_vote": "helpful"
                            }
                        }))
                    },
                ),
            )
            .route(
                "/v1/channel/templates/{template_id}/feedback",
                post(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     AxPath(tid): AxPath<String>,
                     Json(body): Json<Value>| async move {
                        c.lock().unwrap().channel_feedback_bodies.push((tid.clone(), body));
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "ok": true,
                                "feedback_id": "cfb_001",
                                "template_id": tid,
                                "status": "open"
                            })),
                        )
                    },
                ),
            )
            .route(
                "/v1/channel/templates/feedback",
                get(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        c.lock().unwrap().channel_list_queries.push(q);
                        Json(json!({
                            "ok": true,
                            "items": [
                                {
                                    "feedback_id": "cfb_001",
                                    "template_id": "otpl_crm_1",
                                    "issue_type": "wrong_category",
                                    "summary": "Should be crm-erp",
                                    "status": "open"
                                }
                            ]
                        }))
                    },
                ),
            )
            .route(
                "/v1/channel/templates/feedback/{feedback_id}/resolve",
                post(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     AxPath(fid): AxPath<String>,
                     Json(body): Json<Value>| async move {
                        c.lock().unwrap().channel_resolve_bodies.push((fid.clone(), body));
                        Json(json!({
                            "ok": true,
                            "feedback_id": fid,
                            "status": "resolved",
                            "reclassified": true
                        }))
                    },
                ),
            )
            .route(
                "/v1/channel/templates/{template_id}/reclassify",
                post(
                    |State(c): State<Arc<Mutex<MockCapture>>>,
                     AxPath(tid): AxPath<String>,
                     Json(body): Json<Value>| async move {
                        c.lock().unwrap().channel_reclassify_bodies.push((tid.clone(), body));
                        Json(json!({
                            "ok": true,
                            "template_id": tid,
                            "primary_category": "data-bi",
                            "subcategory": "bi-dashboard"
                        }))
                    },
                ),
            )
            .with_state(cap.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let org_url = format!("http://127.0.0.1:{}", addr.port());

        let tmp = std::env::temp_dir().join(format!("wpmmcc-b3-chn-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("b3chn"));
        let bus = CommandBus::new_test_unlocked(prof);

        let ws_id = "org_b3_inst_1".to_string();
        let mut reg = bus.load_fade_registry().unwrap();
        let dev_id = reg.device_id.clone();
        let now = Utc::now().to_rfc3339();
        reg.workspaces.push(FadeWorkspace {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "B3 Channel".into(),
            organization_id: Some("org_b3".into()),
            org_instance_id: Some("inst_b3".into()),
            org_server_url: Some(org_url),
            department_id: Some("dept_eng".into()),
            active_member_id: Some("mem_owner_1".into()),
            active_member_login: Some("owner@b3.test".into()),
            active_role: Some(FadeOrgRole::Owner),
            device_id: dev_id.clone(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: false,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: now.clone(),
        });
        reg.active_workspace_id = ws_id.clone();
        reg.org_tokens.insert(ws_id.clone(), "chn_tok_secret_1".into());
        reg.member_grants.insert(
            ws_id.clone(),
            FadeOrgMemberGrant {
                member_id: "mem_owner_1".into(),
                org_instance_id: "inst_b3".into(),
                organization_id: "org_b3".into(),
                login_handle: "owner@b3.test".into(),
                display_name: "Owner".into(),
                department_id: Some("dept_eng".into()),
                role: FadeOrgRole::Owner,
                status: "active".into(),
                extra_actions: vec![],
                denied_actions: vec![],
                granted_project_ids: vec![],
                export_authorized_project_ids: vec![],
                granted_host_ids: vec![],
                granted_app_ids: vec![],
                authorized_device_ids: vec![dev_id.clone()],
                policy_version: 1,
                updated_at: now.clone(),
            },
        );
        reg.device_records.insert(
            ws_id.clone(),
            wpmmcc_protocol::FadeDeviceRecord {
                device_id: dev_id,
                organization_id: "org_b3".into(),
                member_id: "mem_owner_1".into(),
                device_label: "b3-test-device".into(),
                platform_os: "macos".into(),
                status: "active".into(),
                local_exec_authorized: true,
                offline_lease_allowed: false,
                offline_lease_ttl_hours: 24,
                last_seen_at: now,
            },
        );
        bus.save_fade_registry(&reg).unwrap();

        // 0. FadeTemplateCatalogQuery preserves primary_category, subcategory & vote_summary on org_templates
        let cat_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeTemplateCatalogQuery {
                    workspace_id: ws_id.clone(),
                    resource_kind: None,
                    target_platform: None,
                    direct_template_id: None,
                },
            )
            .await;
        assert!(cat_res.ok, "{:?}", cat_res.error);
        let cat_data = cat_res.data.unwrap();
        let org_t = &cat_data["org_templates"][0];
        assert_eq!(org_t["primary_category"], "collab-office");
        assert_eq!(org_t["subcategory"], "crm-erp");
        assert_eq!(org_t["vote_summary"]["helpful"], 5);

        // 1. Channel summary returns `{ ok: true, items: { "<template_id>": vote_summary } }`
        let sum_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateFeedbackSummary {
                    scope: "channel".into(),
                    template_kind: "channel_template".into(),
                    template_ids: vec!["otpl_crm_1".into()],
                    api_base_url: None,
                    workspace_id: Some(ws_id.clone()),
                },
            )
            .await;
        assert!(sum_res.ok, "{:?}", sum_res.error);
        assert_eq!(sum_res.data.unwrap()["items"]["otpl_crm_1"]["helpful"], 5);

        // 2. Channel vote
        let vote_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateVoteSubmit {
                    scope: "channel".into(),
                    template_kind: "channel_template".into(),
                    template_id: "otpl_crm_1".into(),
                    vote: "helpful".into(),
                    api_base_url: None,
                    workspace_id: Some(ws_id.clone()),
                },
            )
            .await;
        assert!(vote_res.ok, "{:?}", vote_res.error);
        assert_eq!(vote_res.data.unwrap()["vote_summary"]["helpful"], 6);

        // 3. Channel feedback submit (with redaction)
        let fb_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateFeedbackSubmit {
                    scope: "channel".into(),
                    template_kind: "channel_template".into(),
                    template_id: "otpl_crm_1".into(),
                    template_title: None,
                    template_version: Some("1.2.0".into()),
                    issue_type: "wrong_category".into(),
                    vote: Some("inaccurate".into()),
                    suggested_primary_category: Some("data-bi".into()),
                    suggested_subcategory: Some("bi-dashboard".into()),
                    summary: "Move to data-bi".into(),
                    details: "Saw token sk-live-secret1234567890abcdef".into(),
                    api_base_url: None,
                    workspace_id: Some(ws_id.clone()),
                },
            )
            .await;
        assert!(fb_res.ok, "{:?}", fb_res.error);
        assert_eq!(fb_res.data.unwrap()["feedback_id"], "cfb_001");

        // 4. OrgTemplateFeedbackList
        let list_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplateFeedbackList {
                    workspace_id: Some(ws_id.clone()),
                    status: Some("open".into()),
                    template_id: Some("otpl_crm_1".into()),
                    issue_type: Some("wrong_category".into()),
                    limit: Some(25),
                },
            )
            .await;
        assert!(list_res.ok, "{:?}", list_res.error);
        assert_eq!(list_res.data.unwrap()["items"][0]["feedback_id"], "cfb_001");

        // 5. OrgTemplateFeedbackResolve (with apply_reclassify)
        let res_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplateFeedbackResolve {
                    workspace_id: Some(ws_id.clone()),
                    feedback_id: "cfb_001".into(),
                    status: "resolved".into(),
                    admin_note: Some("Applied category update".into()),
                    apply_reclassify: Some(true),
                    primary_category: Some("data-bi".into()),
                    subcategory: Some("bi-dashboard".into()),
                },
            )
            .await;
        assert!(res_res.ok, "{:?}", res_res.error);
        assert_eq!(res_res.data.unwrap()["reclassified"], true);

        // 6. OrgTemplateReclassify
        let rec_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::OrgTemplateReclassify {
                    workspace_id: Some(ws_id.clone()),
                    template_id: "otpl_crm_1".into(),
                    primary_category: "data-bi".into(),
                    subcategory: Some("bi-dashboard".into()),
                    tags: Some(vec!["bi".into(), "analytics".into()]),
                },
            )
            .await;
        assert!(rec_res.ok, "{:?}", rec_res.error);
        assert_eq!(rec_res.data.unwrap()["primary_category"], "data-bi");

        let guard = cap.lock().unwrap();
        assert_eq!(guard.channel_vote_bodies[0].0, "otpl_crm_1");
        assert_eq!(guard.channel_feedback_bodies[0].0, "otpl_crm_1");
        assert!(!guard.channel_feedback_bodies[0].1["details"]
            .as_str()
            .unwrap()
            .contains("sk-live-secret1234567890abcdef"));
        assert_eq!(guard.channel_list_queries[0]["status"], "open");
        assert_eq!(guard.channel_resolve_bodies[0].0, "cfb_001");
        assert_eq!(guard.channel_resolve_bodies[0].1["apply_reclassify"], true);
        assert_eq!(guard.channel_reclassify_bodies[0].0, "otpl_crm_1");
        assert_eq!(guard.channel_reclassify_bodies[0].1["tags"], json!(["bi", "analytics"]));

        let _ = fs::remove_dir_all(&tmp);
    }
}
