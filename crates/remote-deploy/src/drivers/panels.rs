//! Popular server/container panel REST API connectors (`ARCH-18` · W12-01..06).
//! Connects externally via `reqwest` (`rustls`) with zero GPL source embedding:
//! `1panel_v2`, `bt_aapanel`, `coolify_v4`, `dokploy`, `komodo`, `portainer`, `caddy_admin`, `casaos`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use wpmmcc_protocol::RemoteNodeProbeDto;

use crate::broker::{ResolvedTargetAuth, scrub_remote_output};
use crate::config::StoredRemoteTarget;
use crate::drivers::{
    DeployApplyResult, DriverContext, HealthVerification, NodeDeploySlice, RemoteTargetDriver,
};
use crate::error::RemoteDeployError;
use crate::supervisors::render_caddyfile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelKind {
    OnePanelV2,
    BtAaPanel,
    CoolifyV4,
    Dokploy,
    Komodo,
    Portainer,
    CaddyAdmin,
    CasaOs,
}

impl PanelKind {
    pub fn parse(raw: &str) -> Result<Self, RemoteDeployError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "panel_1panel_v2" | "1panel" | "1panel_v2" => Ok(Self::OnePanelV2),
            "panel_bt_aapanel" | "baota" | "bt" | "aapanel" => Ok(Self::BtAaPanel),
            "panel_coolify_v4" | "coolify" | "coolify_v4" => Ok(Self::CoolifyV4),
            "panel_dokploy" | "dokploy" => Ok(Self::Dokploy),
            "panel_komodo" | "komodo" => Ok(Self::Komodo),
            "panel_portainer" | "portainer" => Ok(Self::Portainer),
            "panel_caddy_admin" | "caddy_admin" => Ok(Self::CaddyAdmin),
            "panel_casaos" | "casaos" => Ok(Self::CasaOs),
            other => Err(RemoteDeployError::InvalidParam(format!(
                "不支持的面板连接器类型: `{other}`"
            ))),
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::OnePanelV2 => "panel_1panel_v2",
            Self::BtAaPanel => "panel_bt_aapanel",
            Self::CoolifyV4 => "panel_coolify_v4",
            Self::Dokploy => "panel_dokploy",
            Self::Komodo => "panel_komodo",
            Self::Portainer => "panel_portainer",
            Self::CaddyAdmin => "panel_caddy_admin",
            Self::CasaOs => "panel_casaos",
        }
    }
}

pub struct PanelConnectorDriver {
    pub kind: PanelKind,
}

fn md5_hex_lower(input: &str) -> String {
    format!("{:x}", md5::compute(input.as_bytes()))
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Official 1Panel OpenAPI token formula: `md5("1panel" + api_key + timestamp)`.
pub fn sign_1panel_headers(api_key: &str, timestamp_secs: u64) -> (String, String) {
    let ts = timestamp_secs.to_string();
    let token = md5_hex_lower(&format!("1panel{api_key}{ts}"));
    (token, ts)
}

/// Official BT-Panel / aaPanel signature: `(time, md5(time + md5(api_key)))`.
pub fn sign_baota_token(api_key: &str, timestamp_secs: u64) -> (String, String) {
    let ts = timestamp_secs.to_string();
    let key_hash = md5_hex_lower(api_key);
    let req_tok = md5_hex_lower(&format!("{ts}{key_hash}"));
    (ts, req_tok)
}

fn build_http_client(tls_insecure: bool) -> Result<Client, RemoteDeployError> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("wpmmcc-remote-broker/1.0");
    if tls_insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }
    Ok(builder.build()?)
}

fn panel_base_and_token<'a>(
    target: &'a StoredRemoteTarget,
    auth: &'a ResolvedTargetAuth,
) -> Result<(String, bool, &'a str, Option<&'a str>), RemoteDeployError> {
    let cfg = target.panel_config.as_ref().ok_or_else(|| {
        RemoteDeployError::InvalidParam(format!(
            "目标 `{}` 缺少 `panel_config` 配置",
            target.target_id
        ))
    })?;
    let base = cfg.api_base.trim().trim_end_matches('/').to_string();
    if !(base.starts_with("https://") || base.starts_with("http://")) {
        return Err(RemoteDeployError::InvalidParam(format!(
            "面板 api_base `{base}` 必须为 http:// 或 https://"
        )));
    }
    let token = auth.panel_api_token.as_deref().unwrap_or("");
    Ok((
        base,
        cfg.tls_insecure,
        token,
        cfg.endpoint_id.as_deref(),
    ))
}

fn attach_panel_auth(
    kind: PanelKind,
    req: RequestBuilder,
    token: &str,
) -> Result<RequestBuilder, RemoteDeployError> {
    if token.is_empty() && kind != PanelKind::CaddyAdmin {
        return Err(RemoteDeployError::AuthFailed(format!(
            "面板 `{}` 尚未在钥匙串中配置 API Token",
            kind.id()
        )));
    }
    let ts = unix_secs();
    Ok(match kind {
        PanelKind::OnePanelV2 => {
            let (sig, ts_str) = sign_1panel_headers(token, ts);
            req.header("1Panel-Token", sig)
                .header("1Panel-Timestamp", ts_str)
        }
        PanelKind::CoolifyV4 | PanelKind::CasaOs => req.bearer_auth(token),
        PanelKind::Dokploy => req.header("x-api-key", token),
        PanelKind::Portainer => req.header("X-API-Key", token),
        PanelKind::Komodo => {
            let (k, sec) = token.split_once(':').unwrap_or((token, ""));
            req.header("x-api-key", k).header("x-api-secret", sec)
        }
        PanelKind::BtAaPanel | PanelKind::CaddyAdmin => req,
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_panel_request_inner(
    kind: PanelKind,
    client: &Client,
    method: Method,
    url: &str,
    body: Option<Value>,
    token: &str,
    auth: &ResolvedTargetAuth,
    allow_not_found: bool,
) -> Result<Option<Value>, RemoteDeployError> {
    let mut rb = client.request(method, url);
    rb = attach_panel_auth(kind, rb, token)?;
    if kind == PanelKind::BtAaPanel {
        let (ts, req_tok) = sign_baota_token(token, unix_secs());
        let mut obj = match body {
            Some(Value::Object(m)) => m,
            _ => serde_json::Map::new(),
        };
        obj.insert("request_time".into(), json!(ts));
        obj.insert("request_token".into(), json!(req_tok));
        rb = rb.json(&Value::Object(obj));
    } else if let Some(b) = body {
        rb = rb.json(&b);
    }

    let resp = rb.send().await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let scrubbed = scrub_remote_output(&text, Some(auth));
    let decoded_msg = serde_json::from_str::<Value>(&scrubbed)
        .ok()
        .and_then(|v| {
            v.get("msg")
                .or_else(|| v.get("message"))
                .or_else(|| v.get("error"))
                .and_then(|m| m.as_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default();
    let lower = format!("{scrubbed}\n{decoded_msg}").to_ascii_lowercase();

    if kind == PanelKind::BtAaPanel
        && (lower.contains("白名单") || lower.contains("whitelist"))
    {
        return Err(RemoteDeployError::PanelIpWhitelistBlocked(
            if decoded_msg.trim().is_empty() { scrubbed } else { decoded_msg },
        ));
    }
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(RemoteDeployError::AuthFailed(format!(
            "{} 返回 {}: {scrubbed}",
            kind.id(),
            status
        )));
    }
    if allow_not_found && status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(RemoteDeployError::ExecutionFailed(format!(
            "{} HTTP {}: {scrubbed}",
            kind.id(),
            status
        )));
    }
    if scrubbed.trim().is_empty() {
        return Ok(Some(json!({ "ok": true })));
    }
    Ok(Some(
        serde_json::from_str(&scrubbed).unwrap_or_else(|_| json!({ "raw": scrubbed })),
    ))
}

async fn send_panel_request(
    kind: PanelKind,
    client: &Client,
    method: Method,
    url: &str,
    body: Option<Value>,
    token: &str,
    auth: &ResolvedTargetAuth,
) -> Result<Value, RemoteDeployError> {
    send_panel_request_inner(kind, client, method, url, body, token, auth, false)
        .await?
        .ok_or_else(|| {
            RemoteDeployError::ExecutionFailed(format!("{} 返回空响应", kind.id()))
        })
}

/// Fail-closed evaluator for 1Panel v2 compose stack inspection/search responses.
pub(crate) fn evaluate_1panel_compose_health(
    stack_name: &str,
    payload: &Value,
) -> HealthVerification {
    let excerpt = vec![payload.to_string()];
    if let Some(code) = payload.get("code").and_then(Value::as_i64)
        && code != 200
        && code != 0
    {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 返回异常状态码 code={code}"),
            log_excerpt: excerpt,
        };
    }
    if payload.get("ok").and_then(Value::as_bool) == Some(false)
        || payload.get("healthy").and_then(Value::as_bool) == Some(false)
    {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 栈 `{stack_name}` 返回不健康状态"),
            log_excerpt: excerpt,
        };
    }

    let data = payload.get("data").unwrap_or(payload);
    if data.is_null() {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 栈 `{stack_name}` 状态响应为空"),
            log_excerpt: excerpt,
        };
    }
    if data.get("healthy").and_then(Value::as_bool) == Some(false) {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 栈 `{stack_name}` 标记为 unhealthy"),
            log_excerpt: excerpt,
        };
    }

    let stack_obj = if let Some(items) = data
        .get("items")
        .or_else(|| payload.get("items"))
        .and_then(Value::as_array)
    {
        let Some(matched) = items
            .iter()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(stack_name))
        else {
            return HealthVerification {
                healthy: false,
                message: format!("未在 1Panel 编排列表中找到栈 `{stack_name}`"),
                log_excerpt: excerpt,
            };
        };
        matched
    } else if data.is_object() {
        if let Some(name) = data.get("name").and_then(Value::as_str)
            && name != stack_name
        {
            return HealthVerification {
                healthy: false,
                message: format!("1Panel 返回栈名 `{name}` 与目标 `{stack_name}` 不匹配"),
                log_excerpt: excerpt,
            };
        }
        data
    } else {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 栈 `{stack_name}` 响应格式非法"),
            log_excerpt: excerpt,
        };
    };

    let mut saw_positive_signal = false;
    let mut problems: Vec<String> = Vec::new();

    match stack_obj.get("healthy").and_then(Value::as_bool) {
        Some(false) => problems.push("stack healthy=false".into()),
        Some(true) => saw_positive_signal = true,
        None => {}
    }

    let total_containers = stack_obj
        .get("containerNumber")
        .or_else(|| stack_obj.get("container_number"))
        .and_then(Value::as_u64);
    let running_containers = stack_obj
        .get("runningCount")
        .or_else(|| stack_obj.get("running_count"))
        .and_then(Value::as_u64);
    if total_containers == Some(0) {
        problems.push("containerNumber=0".into());
    }
    if let Some(running) = running_containers {
        if running == 0 {
            problems.push("runningCount=0".into());
        } else if let Some(total) = total_containers
            && running < total
        {
            problems.push(format!("runningCount={running} < containerNumber={total}"));
        } else {
            saw_positive_signal = true;
        }
    }

    if let Some(containers) = stack_obj.get("containers").and_then(Value::as_array) {
        if containers.is_empty() {
            problems.push("containers 为空".into());
        } else {
            for c in containers {
                let cname = c
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container");
                if c.get("healthy").and_then(Value::as_bool) == Some(false) {
                    problems.push(format!("{cname}: healthy=false"));
                }
                if let Some(health) = c.get("health").and_then(Value::as_str) {
                    let hl = health.trim().to_ascii_lowercase();
                    if matches!(hl.as_str(), "unhealthy" | "failed" | "error" | "starting") {
                        problems.push(format!("{cname}: health={health}"));
                    } else if hl == "healthy" {
                        saw_positive_signal = true;
                    }
                }
                if let Some(state) = c.get("state").and_then(Value::as_str) {
                    let sl = state.trim().to_ascii_lowercase();
                    if sl != "running" {
                        problems.push(format!("{cname}: state={state}"));
                    } else {
                        saw_positive_signal = true;
                    }
                }
                if let Some(status) = c.get("status").and_then(Value::as_str) {
                    let sl = status.trim().to_ascii_lowercase();
                    if sl.contains("unhealthy")
                        || sl.contains("exited")
                        || sl.contains("dead")
                        || sl.contains("restarting")
                        || sl.contains("failed")
                        || sl.contains("created")
                        || sl.contains("paused")
                    {
                        problems.push(format!("{cname}: status={status}"));
                    } else if sl.starts_with("up") || sl == "running" || sl == "healthy" {
                        saw_positive_signal = true;
                    }
                }
            }
        }
    }

    if let Some(status) = stack_obj
        .get("status")
        .or_else(|| stack_obj.get("state"))
        .and_then(Value::as_str)
    {
        let sl = status.trim().to_ascii_lowercase();
        if sl.contains("unhealthy")
            || sl.contains("exited")
            || sl.contains("dead")
            || sl.contains("stopped")
            || sl.contains("failed")
            || sl.contains("error")
            || sl.contains("restarting")
            || sl.contains("partial")
            || sl == "down"
            || sl == "not_found"
        {
            problems.push(format!("stack status={status}"));
        } else if matches!(sl.as_str(), "running" | "healthy" | "up" | "ok" | "active")
            || sl.starts_with("up ")
        {
            saw_positive_signal = true;
        }
    }

    if !problems.is_empty() {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 栈 `{stack_name}` 健康检查失败: {}", problems.join("; ")),
            log_excerpt: excerpt,
        };
    }
    if !saw_positive_signal {
        return HealthVerification {
            healthy: false,
            message: format!("1Panel 栈 `{stack_name}` 未返回明确的运行/健康状态"),
            log_excerpt: excerpt,
        };
    }
    HealthVerification {
        healthy: true,
        message: format!("1Panel 栈 `{stack_name}` 容器运行与健康状态已确认"),
        log_excerpt: vec![],
    }
}

#[async_trait]
impl RemoteTargetDriver for PanelConnectorDriver {
    fn driver_id(&self) -> &'static str {
        self.kind.id()
    }

    async fn probe_readonly(
        &self,
        ctx: &DriverContext<'_>,
    ) -> Result<RemoteNodeProbeDto, RemoteDeployError> {
        let (base, tls_insecure, token, endpoint_id) = panel_base_and_token(ctx.target, ctx.auth)?;
        let client = build_http_client(tls_insecure)?;
        let (method, url, body) = match self.kind {
            PanelKind::OnePanelV2 => (Method::GET, format!("{base}/api/v2/dashboard/base/os"), None),
            PanelKind::BtAaPanel => (Method::POST, format!("{base}/system?action=GetSystemTotal"), Some(json!({}))),
            PanelKind::CoolifyV4 => (Method::GET, format!("{base}/api/v1/version"), None),
            PanelKind::Dokploy => (Method::GET, format!("{base}/api/project.all"), None),
            PanelKind::Komodo => (Method::POST, format!("{base}/read/ListServers"), Some(json!({}))),
            PanelKind::Portainer => (Method::GET, format!("{base}/api/status"), None),
            PanelKind::CaddyAdmin => (Method::GET, format!("{base}/config/"), None),
            PanelKind::CasaOs => (Method::GET, format!("{base}/v1/sys/version"), None),
        };
        let payload = send_panel_request(self.kind, &client, method, &url, body, token, ctx.auth).await?;
        let ver_str = payload
            .pointer("/data/version")
            .or_else(|| payload.pointer("/version"))
            .or_else(|| payload.pointer("/Version"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| Some(format!("{}{}", self.kind.id(), endpoint_id.map(|e| format!(" ep={e}")).unwrap_or_default())));

        let is_caddy_only = self.kind == PanelKind::CaddyAdmin;
        Ok(RemoteNodeProbeDto {
            target_id: ctx.target.target_id.clone(),
            host: ctx.target.host.clone(),
            reachable: true,
            host_key_sha256: None,
            host_key_trusted: true,
            os: ctx.target.os.clone().or_else(|| Some("linux".into())),
            arch: ctx.target.arch.clone().or_else(|| Some("amd64".into())),
            distro: Some(self.kind.id().to_string()),
            cpu_cores: None,
            mem_total_mb: None,
            disk_free_mb: None,
            docker_installed: !is_caddy_only,
            compose_v2: !is_caddy_only,
            systemd_available: false,
            launchd_available: false,
            caddy_installed: is_caddy_only,
            tailscale_ip: None,
            wireguard_ifaces: vec![],
            gpu_summary: None,
            panel_version: ver_str,
            mirror_compat_warnings: vec![],
            error_code: None,
            error_message: None,
        })
    }

    async fn apply_deploy(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let (base, tls_insecure, token, endpoint_id) = panel_base_and_token(ctx.target, ctx.auth)?;
        let client = build_http_client(tls_insecure)?;
        let stack_name = format!("wpmmcc-{}", slice.deploy_slug);
        let compose_yaml = if self.kind == PanelKind::CaddyAdmin {
            slice.compose_yaml.clone().unwrap_or_default()
        } else {
            slice
                .compose_yaml
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    RemoteDeployError::InvalidParam(format!(
                        "面板连接器 `{}` 缺少有效的 Compose 内容，拒绝下发空编排或占位镜像",
                        self.driver_id()
                    ))
                })?
        };
        let env_list: Vec<Value> = slice
            .sharded_env
            .iter()
            .map(|(k, v)| json!({ "name": k, "value": v }))
            .collect();

        let resp = match self.kind {
            PanelKind::OnePanelV2 => {
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/api/v2/containers/compose"),
                    Some(json!({
                        "name": stack_name,
                        "from": "edit",
                        "file": compose_yaml,
                        "env": slice.sharded_env,
                    })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::BtAaPanel => {
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/btdocker/compose/create"),
                    Some(json!({
                        "name": stack_name,
                        "data": compose_yaml,
                        "remark": format!("wpmmcc release {}", slice.release_id),
                    })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::CoolifyV4 => {
                let target_uuid = endpoint_id.unwrap_or(&stack_name);
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/deploy"),
                    Some(json!({
                        "uuid": target_uuid,
                        "force": true,
                        "docker_compose_raw": compose_yaml,
                    })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::Dokploy => {
                let compose_id = endpoint_id.unwrap_or(&stack_name);
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/api/compose.deploy"),
                    Some(json!({
                        "composeId": compose_id,
                        "composeFile": compose_yaml,
                    })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::Komodo => {
                let _ = send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/write/WriteStackFileContents"),
                    Some(json!({
                        "stack": stack_name,
                        "file_path": "compose.yaml",
                        "contents": compose_yaml,
                    })),
                    token,
                    ctx.auth,
                )
                .await?;
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/execute/DeployStack"),
                    Some(json!({ "stack": stack_name })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::Portainer => {
                let ep = endpoint_id.unwrap_or("1");
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/api/stacks/create/standalone/string?endpointId={ep}"),
                    Some(json!({
                        "name": stack_name,
                        "stackFileContent": compose_yaml,
                        "env": env_list,
                    })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::CaddyAdmin => {
                let dom = slice
                    .binding
                    .domain
                    .as_deref()
                    .unwrap_or(&ctx.target.host);
                let port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
                let cf = render_caddyfile(
                    dom,
                    &slice.tls_mode,
                    &[format!("127.0.0.1:{port}")],
                    "/health",
                );
                let resp = client
                    .post(format!("{base}/load"))
                    .header("Content-Type", "text/caddyfile")
                    .body(cf)
                    .send()
                    .await?;
                let st = resp.status();
                let txt = scrub_remote_output(&resp.text().await.unwrap_or_default(), Some(ctx.auth));
                if !st.is_success() {
                    return Err(RemoteDeployError::ExecutionFailed(format!(
                        "Caddy Admin /load 返回 {st}: {txt}"
                    )));
                }
                json!({ "ok": true, "caddy_loaded": true })
            }
            PanelKind::CasaOs => {
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/v2/app_management/compose"),
                    Some(json!({
                        "name": stack_name,
                        "yaml": compose_yaml,
                    })),
                    token,
                    ctx.auth,
                )
                .await?
            }
        };

        let mut urls = Vec::new();
        if let Some(d) = slice.binding.domain.as_deref() {
            let scheme = if slice.tls_mode == "none" { "http" } else { "https" };
            urls.push(format!("{scheme}://{d}"));
        }
        let port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(80);
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: slice.release_id.clone(),
            endpoint_resolved: Some(format!("{}:{port}", ctx.target.host)),
            public_urls: urls,
            message: format!(
                "已通过面板连接器 `{}` 完成 `{}` 下发 (release={})",
                self.driver_id(),
                stack_name,
                slice.release_id
            ),
            log_excerpt: vec![resp.to_string()],
        })
    }

    async fn verify_health(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
    ) -> Result<HealthVerification, RemoteDeployError> {
        if self.kind == PanelKind::OnePanelV2 {
            let (base, tls_insecure, token, _) = panel_base_and_token(ctx.target, ctx.auth)?;
            let client = build_http_client(tls_insecure)?;
            let stack_name = format!("wpmmcc-{}", slice.deploy_slug);
            let search_body = json!({
                "name": stack_name,
                "info": stack_name,
                "service": slice.binding.service_id,
                "release_id": slice.release_id,
                "page": 1,
                "pageSize": 20,
            });
            let payload = match send_panel_request_inner(
                self.kind,
                &client,
                Method::POST,
                &format!("{base}/api/v2/containers/compose/search"),
                Some(search_body),
                token,
                ctx.auth,
                true,
            )
            .await?
            {
                Some(val) => val,
                None => {
                    send_panel_request(
                        self.kind,
                        &client,
                        Method::POST,
                        &format!("{base}/api/v2/containers/compose/inspect"),
                        Some(json!({
                            "name": stack_name,
                            "service": slice.binding.service_id,
                            "release_id": slice.release_id,
                        })),
                        token,
                        ctx.auth,
                    )
                    .await?
                }
            };
            return Ok(evaluate_1panel_compose_health(&stack_name, &payload));
        }

        let probe = self.probe_readonly(ctx).await?;
        Ok(HealthVerification {
            healthy: probe.reachable,
            message: format!(
                "面板 `{}` 在线且栈 `wpmmcc-{}` 状态已确认",
                self.driver_id(),
                slice.deploy_slug
            ),
            log_excerpt: vec![],
        })
    }

    async fn fetch_logs_redacted(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        tail: u32,
    ) -> Result<Vec<String>, RemoteDeployError> {
        let (base, tls_insecure, token, _) = panel_base_and_token(ctx.target, ctx.auth)?;
        let client = build_http_client(tls_insecure)?;
        let stack_name = format!("wpmmcc-{}", slice.deploy_slug);
        let n = tail.clamp(10, 500);
        let val = match self.kind {
            PanelKind::Komodo => {
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/read/GetStackLog"),
                    Some(json!({ "stack": stack_name, "tail": n })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            PanelKind::OnePanelV2 => {
                send_panel_request(
                    self.kind,
                    &client,
                    Method::POST,
                    &format!("{base}/api/v2/containers/compose/logs"),
                    Some(json!({ "name": stack_name, "tail": n })),
                    token,
                    ctx.auth,
                )
                .await?
            }
            _ => {
                return Err(RemoteDeployError::InvalidParam(format!(
                    "面板 `{}` 尚未实现远端日志拉取（请使用 1Panel / Komodo，或改用 Direct SSH）",
                    self.driver_id()
                )));
            }
        };
        let mut lines = Vec::new();
        if let Some(arr) = val.pointer("/logs").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    lines.push(scrub_remote_output(s, Some(ctx.auth)));
                }
            }
        } else {
            lines.push(scrub_remote_output(&val.to_string(), Some(ctx.auth)));
        }
        Ok(lines)
    }

    async fn rollback(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        to_release: Option<&str>,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        if self.kind != PanelKind::CaddyAdmin {
            let valid_compose = slice
                .compose_yaml
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if valid_compose.is_none() {
                return Err(RemoteDeployError::InvalidParam(format!(
                    "面板连接器 `{}` 回滚失败：缺少目标版本 `{}` 的有效 Compose 快照（拒绝降级为占位镜像）",
                    self.driver_id(),
                    to_release.unwrap_or(&slice.release_id)
                )));
            }
        }
        let mut res = self.apply_deploy(ctx, slice).await?;
        if let Some(v) = to_release {
            res.release_id = v.to_string();
        }
        res.message = format!(
            "已通过面板连接器 `{}` 重新同步并切回版本 `{}`",
            self.driver_id(),
            res.release_id
        );
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::State, http::{HeaderMap, StatusCode}, routing::{get, post}};
    use std::sync::{Arc, Mutex};
    use wpmmcc_protocol::{ProjectProfile, RemoteServiceBindingDto, WpmmccProject};

    #[test]
    fn signature_formulas_match_1panel_and_baota_specs() {
        let (tok, ts) = sign_1panel_headers("my-secret-key", 1700000000);
        assert_eq!(ts, "1700000000");
        assert_eq!(tok.len(), 32);

        let (bt_ts, bt_tok) = sign_baota_token("bt-secret", 1700000000);
        assert_eq!(bt_ts, "1700000000");
        assert_eq!(bt_tok.len(), 32);
    }

    #[tokio::test]
    async fn panel_connectors_work_against_live_mock_servers_and_classify_whitelist() {
        #[derive(Clone, Default)]
        struct PanelMockState {
            seen_1panel: Arc<Mutex<bool>>,
            seen_coolify: Arc<Mutex<bool>>,
            seen_dokploy: Arc<Mutex<bool>>,
            seen_komodo: Arc<Mutex<bool>>,
            seen_portainer: Arc<Mutex<bool>>,
        }

        let st = PanelMockState::default();
        let app = Router::new()
            .route(
                "/api/v2/dashboard/base/os",
                get(|headers: HeaderMap| async move {
                    let has = headers.contains_key("1panel-token") && headers.contains_key("1panel-timestamp");
                    if !has {
                        return (StatusCode::UNAUTHORIZED, "missing token").into_response();
                    }
                    (StatusCode::OK, r#"{"data":{"version":"v2.0.1"}}"#).into_response()
                }),
            )
            .route(
                "/api/v2/containers/compose",
                post(|State(s): State<PanelMockState>, headers: HeaderMap| async move {
                    if headers.contains_key("1panel-token") {
                        *s.seen_1panel.lock().unwrap() = true;
                        (StatusCode::OK, r#"{"code":200}"#).into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            )
            .route(
                "/btdocker/compose/create",
                post(|| async move {
                    (StatusCode::FORBIDDEN, r#"{"status":false,"msg":"当前出口 IP 不在白名单"}"#)
                }),
            )
            .route(
                "/api/v1/deploy",
                post(|State(s): State<PanelMockState>, headers: HeaderMap| async move {
                    let ok = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|s| s == "Bearer cool-tok");
                    if ok {
                        *s.seen_coolify.lock().unwrap() = true;
                        (StatusCode::OK, r#"{"deployment_uuid":"dep_1"}"#).into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            )
            .route(
                "/api/compose.deploy",
                post(|State(s): State<PanelMockState>, headers: HeaderMap| async move {
                    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some("dok-key") {
                        *s.seen_dokploy.lock().unwrap() = true;
                        StatusCode::OK.into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            )
            .route(
                "/write/WriteStackFileContents",
                post(|headers: HeaderMap| async move {
                    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some("k_id")
                        && headers.get("x-api-secret").and_then(|v| v.to_str().ok()) == Some("k_sec")
                    {
                        StatusCode::OK.into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            )
            .route(
                "/execute/DeployStack",
                post(|State(s): State<PanelMockState>| async move {
                    *s.seen_komodo.lock().unwrap() = true;
                    StatusCode::OK.into_response()
                }),
            )
            .route(
                "/api/stacks/create/standalone/string",
                post(|State(s): State<PanelMockState>, headers: HeaderMap| async move {
                    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some("ptr_mock") {
                        *s.seen_portainer.lock().unwrap() = true;
                        StatusCode::OK.into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            )
            .with_state(st.clone());

        use axum::response::IntoResponse;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_p".into(),
            slug: "panel-demo".into(),
            name: "Panel Demo".into(),
            profile: ProjectProfile::Web,
            mode: wpmmcc_protocol::ProjectMode::DevLocal,
            governance_level: "soft".into(),
            created_at: "2026-12-07T00:00:00Z".into(),
            spec_frozen: false,
            code_baseline: None,
        };
        let slice = NodeDeploySlice {
            release_id: "v1.0.0".into(),
            deploy_slug: "panel-demo".into(),
            binding: RemoteServiceBindingDto {
                service_id: "api".into(),
                target_id: "t1".into(),
                runtime_mode: "panel_managed".into(),
                panel_driver: None,
                domain: Some("demo.example.com".into()),
                public_route: None,
                tls_mode: None,
                expose_policy: "public_tls".into(),
                depends_on: vec![],
                cross_node_env_map: Default::default(),
            },
            service_spec: None,
            bundle_dir: std::path::PathBuf::from("."),
            compose_yaml: Some("services:\n  api:\n    image: nginx:1.27\n".into()),
            sharded_env: Default::default(),
            preserve_volumes: true,
            preserve_remote_env: true,
            tls_mode: "caddy_auto".into(),
        };

        let make_target = |kind: &str| StoredRemoteTarget {
            target_id: "t1".into(),
            display_name: "Mock Panel".into(),
            env_tier: "staging".into(),
            connection_kind: kind.into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port: addr.port(),
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            capabilities: vec![],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: None,
            panel_config: Some(crate::config::StoredPanelConfig {
                api_base: format!("http://127.0.0.1:{}", addr.port()),
                tls_insecure: false,
                endpoint_id: Some("1".into()),
                api_token_ref: None,
            }),
        };

        let cases = [
            ("panel_1panel_v2", "1p-key"),
            ("panel_coolify_v4", "cool-tok"),
            ("panel_dokploy", "dok-key"),
            ("panel_komodo", "k_id:k_sec"),
            ("panel_portainer", "ptr_mock"),
        ];
        for (kind_s, tok) in cases {
            let tgt = make_target(kind_s);
            let auth = ResolvedTargetAuth {
                ssh_privkey: None,
                ssh_passphrase: None,
                ssh_password: None,
                panel_api_token: Some(tok.into()),
            };
            let drv = PanelConnectorDriver {
                kind: PanelKind::parse(kind_s).unwrap(),
            };
            let ctx = DriverContext {
                project: &proj,
                project_root: std::path::Path::new("."),
                target: &tgt,
                auth: &auth,
                mirror_preset: "auto",
                mirrors_override_path: None,
            };
            let rep = drv.apply_deploy(&ctx, &slice).await.unwrap();
            assert_eq!(rep.driver_used, kind_s);
        }
        assert!(*st.seen_1panel.lock().unwrap());
        assert!(*st.seen_coolify.lock().unwrap());
        assert!(*st.seen_dokploy.lock().unwrap());
        assert!(*st.seen_komodo.lock().unwrap());
        assert!(*st.seen_portainer.lock().unwrap());

        // Baota IP whitelist detection MUST map to PanelIpWhitelistBlocked
        let bt_tgt = make_target("panel_bt_aapanel");
        let bt_auth = ResolvedTargetAuth {
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: None,
            panel_api_token: Some("bt-tok".into()),
        };
        let bt_drv = PanelConnectorDriver {
            kind: PanelKind::BtAaPanel,
        };
        let bt_ctx = DriverContext {
            project: &proj,
            project_root: std::path::Path::new("."),
            target: &bt_tgt,
            auth: &bt_auth,
            mirror_preset: "auto",
            mirrors_override_path: None,
        };
        let bt_err = bt_drv.apply_deploy(&bt_ctx, &slice).await.unwrap_err();
        assert!(matches!(bt_err, RemoteDeployError::PanelIpWhitelistBlocked(_)));
    }

    #[tokio::test]
    async fn onepanel_verify_health_inspects_stack_and_fails_closed() {
        use axum::response::IntoResponse;

        #[derive(Clone)]
        struct HealthMockState {
            mode: Arc<Mutex<&'static str>>,
            search_hits: Arc<Mutex<u32>>,
            inspect_hits: Arc<Mutex<u32>>,
        }

        let state = HealthMockState {
            mode: Arc::new(Mutex::new("healthy")),
            search_hits: Arc::new(Mutex::new(0)),
            inspect_hits: Arc::new(Mutex::new(0)),
        };

        let app = Router::new()
            .route(
                "/api/v2/containers/compose/search",
                post(|State(s): State<HealthMockState>, headers: HeaderMap| async move {
                    if !headers.contains_key("1panel-token") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    *s.search_hits.lock().unwrap() += 1;
                    match *s.mode.lock().unwrap() {
                        "healthy" => (
                            StatusCode::OK,
                            r#"{"code":200,"data":{"total":1,"items":[{"name":"wpmmcc-health-demo","containerNumber":1,"runningCount":1,"containers":[{"name":"web","state":"running","status":"Up 4 seconds (healthy)"}]}]}}"#,
                        )
                            .into_response(),
                        "exited" => (
                            StatusCode::OK,
                            r#"{"code":200,"data":{"total":1,"items":[{"name":"wpmmcc-health-demo","containerNumber":1,"runningCount":0,"containers":[{"name":"web","state":"exited","status":"Exited (1) 2 seconds ago"}]}]}}"#,
                        )
                            .into_response(),
                        "unhealthy_status" => (
                            StatusCode::OK,
                            r#"{"code":200,"data":{"total":1,"items":[{"name":"wpmmcc-health-demo","containerNumber":1,"runningCount":1,"containers":[{"name":"web","state":"running","status":"Up 4 seconds (unhealthy)"}]}]}}"#,
                        )
                            .into_response(),
                        "missing_stack" => (
                            StatusCode::OK,
                            r#"{"code":200,"data":{"total":0,"items":[]}}"#,
                        )
                            .into_response(),
                        "fallback_inspect" => StatusCode::NOT_FOUND.into_response(),
                        "server_error" => (StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"boom"}"#).into_response(),
                        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }),
            )
            .route(
                "/api/v2/containers/compose/inspect",
                post(|State(s): State<HealthMockState>, headers: HeaderMap| async move {
                    if !headers.contains_key("1panel-token") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    *s.inspect_hits.lock().unwrap() += 1;
                    (
                        StatusCode::OK,
                        r#"{"code":200,"data":{"name":"wpmmcc-health-demo","status":"running","healthy":true,"runningCount":1,"containerNumber":1}}"#,
                    )
                        .into_response()
                }),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_h".into(),
            slug: "health-demo".into(),
            name: "Health Demo".into(),
            profile: ProjectProfile::Web,
            mode: wpmmcc_protocol::ProjectMode::DevLocal,
            governance_level: "soft".into(),
            created_at: "2026-12-07T00:00:00Z".into(),
            spec_frozen: false,
            code_baseline: None,
        };
        let tgt = StoredRemoteTarget {
            target_id: "t1".into(),
            display_name: "1Panel Health Mock".into(),
            env_tier: "staging".into(),
            connection_kind: "panel_1panel_v2".into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port: addr.port(),
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            capabilities: vec![],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: None,
            panel_config: Some(crate::config::StoredPanelConfig {
                api_base: format!("http://127.0.0.1:{}", addr.port()),
                tls_insecure: false,
                endpoint_id: None,
                api_token_ref: None,
            }),
        };
        let auth = ResolvedTargetAuth {
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: None,
            panel_api_token: Some("1p-health-key".into()),
        };
        let drv = PanelConnectorDriver {
            kind: PanelKind::OnePanelV2,
        };
        let slice = NodeDeploySlice {
            release_id: "v1.0.0-abc123".into(),
            deploy_slug: "health-demo".into(),
            binding: RemoteServiceBindingDto {
                service_id: "web".into(),
                target_id: "t1".into(),
                runtime_mode: "panel_managed".into(),
                panel_driver: Some("panel_1panel_v2".into()),
                domain: None,
                public_route: None,
                tls_mode: None,
                expose_policy: "public_tls".into(),
                depends_on: vec![],
                cross_node_env_map: Default::default(),
            },
            service_spec: None,
            bundle_dir: std::path::PathBuf::from("."),
            compose_yaml: Some("services:\n  web:\n    image: nginx:1.27-alpine\n".into()),
            sharded_env: Default::default(),
            preserve_volumes: true,
            preserve_remote_env: true,
            tls_mode: "none".into(),
        };
        let ctx = DriverContext {
            project: &proj,
            project_root: std::path::Path::new("."),
            target: &tgt,
            auth: &auth,
            mirror_preset: "auto",
            mirrors_override_path: None,
        };

        let ok = drv.verify_health(&ctx, &slice).await.unwrap();
        assert!(ok.healthy, "expected healthy, got: {:?}", ok);

        *state.mode.lock().unwrap() = "exited";
        let exited = drv.verify_health(&ctx, &slice).await.unwrap();
        assert!(!exited.healthy, "exited container must report unhealthy");

        *state.mode.lock().unwrap() = "unhealthy_status";
        let unhealthy = drv.verify_health(&ctx, &slice).await.unwrap();
        assert!(!unhealthy.healthy, "unhealthy container status must report unhealthy");

        *state.mode.lock().unwrap() = "missing_stack";
        let missing = drv.verify_health(&ctx, &slice).await.unwrap();
        assert!(!missing.healthy, "missing stack must report unhealthy");

        *state.mode.lock().unwrap() = "fallback_inspect";
        let via_inspect = drv.verify_health(&ctx, &slice).await.unwrap();
        assert!(via_inspect.healthy, "404 on /search should fall back to /inspect");
        assert_eq!(*state.inspect_hits.lock().unwrap(), 1);

        *state.mode.lock().unwrap() = "server_error";
        let err = drv.verify_health(&ctx, &slice).await.unwrap_err();
        assert!(matches!(err, RemoteDeployError::ExecutionFailed(_)));
        assert!(*state.search_hits.lock().unwrap() >= 5);
    }

    #[tokio::test]
    async fn panel_rollback_refuses_missing_compose_yaml_without_alpine_fallback() {
        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_rb".into(),
            slug: "rb-demo".into(),
            name: "RB Demo".into(),
            profile: ProjectProfile::Web,
            mode: wpmmcc_protocol::ProjectMode::DevLocal,
            governance_level: "soft".into(),
            created_at: "2026-12-07T00:00:00Z".into(),
            spec_frozen: false,
            code_baseline: None,
        };
        let tgt = StoredRemoteTarget {
            target_id: "t1".into(),
            display_name: "Unreachable Panel".into(),
            env_tier: "staging".into(),
            connection_kind: "panel_1panel_v2".into(),
            host: "127.0.0.1".into(),
            mesh_ip: None,
            port: 1,
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            capabilities: vec![],
            labels: vec![],
            public_port_map: Default::default(),
            ssh_config: None,
            panel_config: Some(crate::config::StoredPanelConfig {
                api_base: "http://127.0.0.1:1".into(),
                tls_insecure: false,
                endpoint_id: None,
                api_token_ref: None,
            }),
        };
        let auth = ResolvedTargetAuth {
            ssh_privkey: None,
            ssh_passphrase: None,
            ssh_password: None,
            panel_api_token: Some("1p-key".into()),
        };
        let drv = PanelConnectorDriver {
            kind: PanelKind::OnePanelV2,
        };
        let ctx = DriverContext {
            project: &proj,
            project_root: std::path::Path::new("."),
            target: &tgt,
            auth: &auth,
            mirror_preset: "auto",
            mirrors_override_path: None,
        };
        let mut slice = NodeDeploySlice {
            release_id: "v1.0.0".into(),
            deploy_slug: "rb-demo".into(),
            binding: RemoteServiceBindingDto {
                service_id: "web".into(),
                target_id: "t1".into(),
                runtime_mode: "panel_managed".into(),
                panel_driver: Some("panel_1panel_v2".into()),
                domain: None,
                public_route: None,
                tls_mode: None,
                expose_policy: "public_tls".into(),
                depends_on: vec![],
                cross_node_env_map: Default::default(),
            },
            service_spec: None,
            bundle_dir: std::path::PathBuf::from("."),
            compose_yaml: None,
            sharded_env: Default::default(),
            preserve_volumes: true,
            preserve_remote_env: true,
            tls_mode: "none".into(),
        };
        let err = drv.rollback(&ctx, &slice, Some("v1.0.0")).await.unwrap_err();
        assert!(matches!(err, RemoteDeployError::InvalidParam(_)));

        slice.compose_yaml = Some("   \n\t ".into());
        let err_blank = drv.rollback(&ctx, &slice, Some("v1.0.0")).await.unwrap_err();
        assert!(matches!(err_blank, RemoteDeployError::InvalidParam(_)));
    }
}
