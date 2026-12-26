//! Vendor-curated official Skill catalog & R15 real Skill/MCP/Plugin lifecycle
//! (upstream fetch + SHA-256 + 6-gate anti-poisoning + real Agent mount/verify/upgrade/uninstall).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wpmmcc_agent_adapters::{
    McpExtensionSpec, install_mcp_extension_typed, install_plugin_bundle_for_agent,
    install_skill_for_agent, remove_mcp_extension_for_agent, remove_plugin_bundle_for_agent,
    remove_skill_for_agent, resolve_cli_binary_path, verify_agent_recognizes_extension,
};
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::{atomic_write_bytes, atomic_write_json};
use wpmmcc_protocol::{
    AgentExtendedConfig, CommandError, CustomMcpMountReq, ErrorCode, FadeAction,
    FadeWorkspaceType, InstalledExtensionRecord as ProtocolInstalledExtensionRecord,
    InstalledExtensionsListResp, OfficialSkillCatalogDto, OfficialSkillItemDto, PluginBundleSpec,
    PluginMcpEntry, PluginSkillEntry, PluginSlashCommandEntry, SkillCatalogItem, SkillGateVerdict,
    SkillRollbackReq,
};

use crate::{CallerContext, CommandBus};

const EMBEDDED: &str = include_str!("../../../registry/official-skills.json");

#[derive(Debug, serde::Deserialize)]
struct CatalogFile {
    schema_version: String,
    skills: Vec<OfficialSkillItemDto>,
}

pub fn load_catalog() -> Result<OfficialSkillCatalogDto, CommandError> {
    let parsed: CatalogFile = serde_json::from_str(EMBEDDED).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("官方 Skill 目录解析失败: {e}"),
        hint: "请重新安装或同步官方 registry。".into(),
        retryable: false,
    })?;
    if parsed.schema_version != "1.0" {
        return Err(CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("不支持的 Skill 目录 schema: {}", parsed.schema_version),
            hint: "请升级客户端。".into(),
            retryable: false,
        });
    }
    Ok(OfficialSkillCatalogDto {
        schema_version: parsed.schema_version,
        skills: parsed.skills,
    })
}

pub fn find_skill(skill_id: &str) -> Result<OfficialSkillItemDto, CommandError> {
    let cat = load_catalog()?;
    cat.skills
        .into_iter()
        .find(|s| s.id == skill_id)
        .ok_or_else(|| CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("未找到官方 Skill: {skill_id}"),
            hint: "请用 skill.catalog 查看可导入列表（仅官方）。".into(),
            retryable: false,
        })
}

pub(crate) fn skill_markdown(item: &OfficialSkillItemDto) -> String {
    let when = if item.when_to_use.trim().is_empty() {
        format!("Use this skill when the task matches: {}", item.description)
    } else {
        item.when_to_use.clone()
    };
    let mcp = if item.mcp_tools.is_empty() {
        "- (see wpmmcc-dev MCP contract v2.2 — 20 L0–L2 tools)".to_string()
    } else {
        item.mcp_tools
            .iter()
            .map(|t| format!("- `{t}`"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let checklist = if item.verify_checklist.is_empty() {
        "- `skill.catalog` lists this id\n- `skill.import` writes SKILL.md under `.agents/skills/`\n- MCP self-check remains 20/0".to_string()
    } else {
        item.verify_checklist
            .iter()
            .map(|t| format!("- [ ] {t}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    // Prefer living default body for workflow, then append official metadata sections.
    let body = if item.id == "wpmmcc-workflow" {
        wpmmcc_pm_engine::render_default_skill_md().to_string()
    } else {
        format!("# {}\n\n{}\n", item.name, item.description)
    };
    format!(
        "---\nname: {}\ndescription: {}\ncompatibility: {}\n---\n\n{body}\n\n> Official skill `{id}`@{ver} from wpmmcc-dev. Do not upload custom skills through this app.\n\n## When to use\n\n{when}\n\n## MCP tools (contract v2.2)\n\n{mcp}\n\n## Verify after import\n\n{checklist}\n\n## First steps\n\n1. Call `get_project_brief` / `wpmmcc-dev brief --summary` if a project is in scope.\n2. Follow wpmmcc-dev MCP/CLI surfaces only (no invented L3).\n",
        item.name,
        item.description,
        item.compatibility,
        body = body,
        id = item.id,
        ver = item.version,
        when = when,
        mcp = mcp,
        checklist = checklist,
    )
}

pub fn import_skill(
    item: &OfficialSkillItemDto,
    scope: &str,
    project_dir: Option<&Path>,
    home_dir: &Path,
) -> Result<PathBuf, CommandError> {
    let target = match scope {
        "user" => home_dir.join(".agents").join("skills").join(&item.id),
        "project" => {
            let root = project_dir.ok_or_else(|| CommandError {
                code: ErrorCode::ValidationFailed,
                message: "project 作用域需要 project_dir".into(),
                hint: "请先打开项目，或改用 scope=user。".into(),
                retryable: false,
            })?;
            root.join(".agents").join("skills").join(&item.id)
        }
        other => {
            return Err(CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("不支持的 Skill 作用域: {other}"),
                hint: "仅支持 user 或 project。".into(),
                retryable: false,
            });
        }
    };
    fs::create_dir_all(&target).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("创建 Skill 目录失败: {e}"),
        hint: "请检查写权限。".into(),
        retryable: true,
    })?;
    let md_path = target.join("SKILL.md");
    fs::write(&md_path, skill_markdown(item)).map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("写入 SKILL.md 失败: {e}"),
        hint: "请检查磁盘空间。".into(),
        retryable: true,
    })?;
    Ok(md_path)
}

// ============================================================================
// R15: Real Skill / MCP / Plugin Lifecycle (Fetch, Verify, Mount, Upgrade, Uninstall)
// ============================================================================
// Note: `v2_hub.rs` is frozen during Track D parallel phase and delegates to these
// `handle_skill_install_or_upgrade` / `handle_skill_uninstall` entrypoints during the Unified Merge Window.
#[allow(dead_code)]
mod r15_lifecycle {
    use super::*;

    pub const MAX_UPSTREAM_SKILL_BYTES: usize = 2 * 1024 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct InstalledExtensionRecord {
        pub extension_id: String,
        pub slug: String,
        #[serde(default)]
        pub name: String,
        pub kind: String,
        pub version: String,
        pub content_sha256: String,
        pub target_agents: Vec<String>,
        pub mounted_paths: Vec<String>,
        #[serde(default)]
        pub scope: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub project_dir: Option<String>,
        pub installed_at: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct ExtensionBackupEntry {
        pub path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub agent_id: Option<String>,
        /// `Some(b64)` when file existed prior to mount/upgrade; `None` when file was newly created.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub previous_content_b64: Option<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct ExtensionBackupSnapshot {
        pub extension_id: String,
        pub slug: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub previous_record: Option<InstalledExtensionRecord>,
        pub created_at: String,
        pub files: Vec<ExtensionBackupEntry>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct InstalledExtensionLedger {
        pub schema_version: u32,
        #[serde(default)]
        pub extensions: Vec<InstalledExtensionRecord>,
    }

    impl Default for InstalledExtensionLedger {
        fn default() -> Self {
            Self {
                schema_version: 1,
                extensions: Vec::new(),
            }
        }
    }

    fn bad_req(msg: impl Into<String>) -> CommandError {
        CommandError {
            code: ErrorCode::InvalidParams,
            message: msg.into(),
            hint: "请检查扩展参数与目标 Agent 配置后重试。".to_string(),
            retryable: false,
        }
    }

    fn ext_err(code: ErrorCode, msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
        CommandError {
            code,
            message: msg.into(),
            hint: hint.into(),
            retryable: false,
        }
    }

    pub(super) fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        format!("{:x}", h.finalize())
    }

    fn sanitize_slug(raw: &str) -> Result<String, CommandError> {
        let s: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if s.is_empty() {
            return Err(bad_req("扩展 slug 不能为空或仅包含非法字符"));
        }
        Ok(s)
    }

    fn build_upstream_http_client() -> Result<reqwest::Client, CommandError> {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .user_agent("wpmmcc-dev/2.0")
            .build()
            .map_err(|e| ext_err(ErrorCode::InternalError, format!("初始化 HTTP 客户端失败: {e}"), ""))
    }

    fn looks_like_html_page(raw: &str) -> bool {
        let trimmed = raw.trim_start().to_ascii_lowercase();
        trimmed.starts_with("<!doctype html")
            || trimmed.starts_with("<html")
            || trimmed.starts_with("<head")
            || trimmed.starts_with("<body")
    }

    pub(super) fn candidate_raw_urls(url: &str, slug: &str, kind: &str) -> Vec<String> {
        let trimmed = url.trim().trim_end_matches('/');
        let mut candidates = Vec::new();
        if trimmed.starts_with("https://raw.githubusercontent.com/") {
            if trimmed.ends_with(".md") || trimmed.ends_with(".json") {
                candidates.push(trimmed.to_string());
            } else if kind == "agent_plugin" {
                candidates.push(format!("{trimmed}/.claude-plugin/plugin.json"));
                candidates.push(format!("{trimmed}/plugin.json"));
                candidates.push(format!("{trimmed}/gemini-extension.json"));
                candidates.push(format!("{trimmed}/SKILL.md"));
                candidates.push(format!("{trimmed}/README.md"));
            } else {
                candidates.push(format!("{trimmed}/SKILL.md"));
                candidates.push(format!("{trimmed}/README.md"));
            }
            return candidates;
        }

        if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
            let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= 4 && (segs[2] == "tree" || segs[2] == "blob") {
                let owner = segs[0];
                let repo = segs[1].strip_suffix(".git").unwrap_or(segs[1]);
                let branch = segs[3];
                let subpath = segs[4..].join("/");
                if segs[2] == "blob" {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}"
                    ));
                } else if subpath.is_empty() {
                    if kind == "agent_plugin" {
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/.claude-plugin/plugin.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/plugin.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/gemini-extension.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md"
                        ));
                    } else {
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/skills/{slug}/SKILL.md"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/SKILL.md"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md"
                        ));
                    }
                } else if kind == "agent_plugin" {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/.claude-plugin/plugin.json"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/plugin.json"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/gemini-extension.json"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/SKILL.md"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/README.md"
                    ));
                } else {
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/SKILL.md"
                    ));
                    candidates.push(format!(
                        "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{subpath}/README.md"
                    ));
                }
                return candidates;
            }
            if segs.len() >= 2 {
                let owner = segs[0];
                let repo = segs[1].strip_suffix(".git").unwrap_or(segs[1]);
                for branch in ["main", "master"] {
                    if kind == "agent_plugin" {
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/.claude-plugin/plugin.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/plugin.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/gemini-extension.json"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md"
                        ));
                    } else {
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/skills/{slug}/SKILL.md"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/SKILL.md"
                        ));
                        candidates.push(format!(
                            "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md"
                        ));
                    }
                }
                return candidates;
            }
        }

        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            candidates.push(trimmed.to_string());
        }
        candidates
    }

    async fn fetch_upstream_text(url: &str) -> Result<String, String> {
        let client = build_upstream_http_client().map_err(|e| e.message)?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("请求上游 `{url}` 失败: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("上游 `{url}` 返回 HTTP {}", status.as_u16()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("读取上游 `{url}` 响应失败: {e}"))?;
        if bytes.is_empty() {
            return Err(format!("上游 `{url}` 返回空响应"));
        }
        if bytes.len() > MAX_UPSTREAM_SKILL_BYTES {
            return Err(format!(
                "上游 `{url}` 体积超过限制 ({} > {} bytes)",
                bytes.len(),
                MAX_UPSTREAM_SKILL_BYTES
            ));
        }
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| format!("上游 `{url}` 返回非 UTF-8 内容"))?;
        if looks_like_html_page(&text) {
            return Err(format!(
                "上游 `{url}` 返回 HTML 页面而非有效扩展清单 (Fail-Closed)"
            ));
        }
        Ok(text)
    }

    async fn probe_mcp_http_endpoint(url: &str) -> Result<String, CommandError> {
        let trimmed = url.trim();
        let is_local = trimmed.starts_with("http://127.0.0.1") || trimmed.starts_with("http://localhost");
        if !trimmed.starts_with("https://") && !is_local {
            return Err(ext_err(
                ErrorCode::ValidationFailed,
                format!("MCP HTTP 端点必须使用 HTTPS (本机回环测试除外): {trimmed}"),
                "请提供合法的 https:// MCP 端点。",
            ));
        }
        let client = build_upstream_http_client()?;
        let resp = client.get(trimmed).send().await.map_err(|e| {
            ext_err(
                ErrorCode::EnvUnavailable,
                format!("MCP HTTP 端点 `{trimmed}` 不可达: {e}"),
                "请检查网络连接或服务端点地址。",
            )
        })?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if status >= 500 || status == 404 || looks_like_html_page(&body) {
            return Err(ext_err(
                ErrorCode::EnvUnavailable,
                format!("MCP HTTP 端点 `{trimmed}` 验证失败 (HTTP {status} 或返回 HTML 错误页)"),
                "请确认上游 MCP 服务端点有效。",
            ));
        }
        Ok(format!("HTTP {status} reachable"))
    }

    fn has_forbidden_shell_metacharacters(s: &str) -> bool {
        let forbidden_shell = ["|", ";", "&&", "||", "`", "$(", ">", "<", "\n", "\r"];
        forbidden_shell.iter().any(|tok| s.contains(tok))
    }

    pub(super) fn parse_mcp_stdio_command(install_cmd: &str, slug: &str) -> Result<(String, Vec<String>), CommandError> {
        let trimmed = install_cmd.trim();
        if has_forbidden_shell_metacharacters(trimmed) {
            return Err(ext_err(
                ErrorCode::GuardrailSecretDetected,
                format!("MCP stdio 启动命令包含高危 Shell 元字符，已拦截: {trimmed}"),
                "仅允许声明式命令与参数。",
            ));
        }
        if trimmed.is_empty() {
            return Ok(("npx".to_string(), vec!["-y".to_string(), slug.to_string()]));
        }
        let toks = wpmmcc_pm_engine::split_shell_words(trimmed).ok_or_else(|| {
            bad_req(format!(
                "MCP stdio 启动命令引号未闭合或格式非法: {trimmed}"
            ))
        })?;
        if let Some((first, rest)) = toks.split_first() {
            Ok((first.clone(), rest.to_vec()))
        } else {
            Ok(("npx".to_string(), vec!["-y".to_string(), slug.to_string()]))
        }
    }

    pub(super) fn inject_postgres_url_arg_if_needed(
        item_id: &str,
        slug: &str,
        cmd_args: &mut Vec<String>,
        env_vars: &BTreeMap<String, String>,
    ) -> Result<(), CommandError> {
        let is_postgres_mcp = item_id.eq_ignore_ascii_case("mcp_official_postgres")
            || slug.to_ascii_lowercase().contains("postgres")
            || cmd_args
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("server-postgres"));
        if !is_postgres_mcp {
            return Ok(());
        }
        let Some(pg_url) = env_vars
            .get("POSTGRES_URL")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        if has_forbidden_shell_metacharacters(pg_url) {
            return Err(ext_err(
                ErrorCode::GuardrailSecretDetected,
                "POSTGRES_URL 包含非法 Shell 元字符，已拦截挂载",
                "请提供合法的 postgres:// 或 postgresql:// 连接串。",
            ));
        }
        let mut replaced_placeholder = false;
        for arg in cmd_args.iter_mut() {
            if arg == "postgresql://localhost/mydb" || arg == "postgres://localhost/mydb" {
                *arg = pg_url.to_string();
                replaced_placeholder = true;
            }
        }
        if !replaced_placeholder {
            let has_uri_arg = cmd_args.iter().any(|a| {
                let l = a.trim().to_ascii_lowercase();
                l.starts_with("postgres://") || l.starts_with("postgresql://")
            });
            if !has_uri_arg {
                cmd_args.push(pg_url.to_string());
            }
        }
        Ok(())
    }

    fn is_valid_env_var_name(key: &str) -> bool {
        let mut chars = key.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    fn docker_run_args_already_forward_env(cmd_args: &[String], key: &str) -> bool {
        let mut idx = 1;
        while idx < cmd_args.len() {
            let arg = cmd_args[idx].as_str();
            if arg == "--" {
                break;
            }
            if arg == "-e" || arg == "--env" {
                if let Some(next) = cmd_args.get(idx + 1) {
                    let name = next.split('=').next().unwrap_or("");
                    if name == key {
                        return true;
                    }
                }
                idx += 2;
                continue;
            }
            if let Some(rest) = arg.strip_prefix("--env=") {
                let name = rest.split('=').next().unwrap_or("");
                if name == key {
                    return true;
                }
            } else if let Some(rest) = arg.strip_prefix("-e=") {
                let name = rest.split('=').next().unwrap_or("");
                if name == key {
                    return true;
                }
            } else if arg.starts_with("-e") && arg.len() > 2 {
                let rest = &arg[2..];
                let name = rest.split('=').next().unwrap_or("");
                if name == key {
                    return true;
                }
            }
            idx += 1;
        }
        false
    }

    pub(super) fn inject_docker_run_env_flags_if_needed(
        cmd_bin: &str,
        cmd_args: &mut Vec<String>,
        env_vars: &BTreeMap<String, String>,
    ) -> Result<(), CommandError> {
        let bin_name = cmd_bin
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            bin_name.as_str(),
            "docker" | "docker.exe" | "podman" | "podman.exe"
        ) {
            return Ok(());
        }
        if cmd_args.first().map(String::as_str) != Some("run") {
            return Ok(());
        }
        let mut flags_to_insert: Vec<String> = Vec::new();
        for (key, val) in env_vars {
            if val.trim().is_empty() {
                continue;
            }
            if !is_valid_env_var_name(key) {
                return Err(ext_err(
                    ErrorCode::GuardrailSecretDetected,
                    format!("Docker MCP 环境变量名 `{key}` 包含非法字符，已拦截挂载"),
                    "环境变量名必须符合 ^[A-Za-z_][A-Za-z0-9_]*$ 规范。",
                ));
            }
            if !docker_run_args_already_forward_env(cmd_args, key) {
                flags_to_insert.push("-e".to_string());
                flags_to_insert.push(key.clone());
            }
        }
        if !flags_to_insert.is_empty() {
            cmd_args.splice(1..1, flags_to_insert);
        }
        Ok(())
    }

    fn workspace_partition_file_path(bus: &CommandBus, workspace_id: &str) -> PathBuf {
        let safe: String = workspace_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        bus.profile
            .data_dir
            .join("fade")
            .join("workspaces")
            .join(safe)
            .join("partition_state.json")
    }

    fn write_json_0600<T: Serialize>(path: &Path, val: &T) -> Result<(), CommandError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ext_err(
                    ErrorCode::InternalError,
                    format!("创建安全目录失败 ({}): {e}", parent.display()),
                    "",
                )
            })?;
        }
        let bytes = serde_json::to_vec_pretty(val).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("序列化扩展账本失败: {e}"),
                "",
            )
        })?;
        atomic_write_bytes_with_options(
            path,
            &bytes,
            &AtomicWriteOptions {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("原子保存扩展状态失败 ({}): {e}", path.display()),
                "",
            )
        })
    }

    fn load_extension_ledger(ledger_path: &Path) -> Result<InstalledExtensionLedger, CommandError> {
        if !ledger_path.is_file() {
            return Ok(InstalledExtensionLedger::default());
        }
        let raw = fs::read_to_string(ledger_path).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("读取扩展账本 `{}` 失败: {e}", ledger_path.display()),
                "",
            )
        })?;
        let parsed: InstalledExtensionLedger = serde_json::from_str(&raw).map_err(|e| {
            ext_err(
                ErrorCode::CorruptTrustStore,
                format!("扩展账本 `{}` 解析损坏 (Fail-Closed): {e}", ledger_path.display()),
                "",
            )
        })?;
        if parsed.schema_version == 0 || parsed.schema_version > 1 {
            return Err(ext_err(
                ErrorCode::CorruptTrustStore,
                format!("不支持的扩展账本 schema_version={}", parsed.schema_version),
                "",
            ));
        }
        Ok(parsed)
    }

    fn sync_partition_installed_extensions(
        bus: &CommandBus,
        ws_id: &str,
        records: &[InstalledExtensionRecord],
    ) -> Result<(), CommandError> {
        let mut part = bus.load_workspace_partition(ws_id)?;
        part.installed_extensions = records
            .iter()
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
            .filter(|v| !v.is_null())
            .collect();
        if part.schema_version == 0 {
            part.schema_version = 1;
        }
        let part_path = workspace_partition_file_path(bus, ws_id);
        write_json_0600(&part_path, &part)
    }

    fn read_agent_configs(path: &Path) -> Result<Vec<AgentExtendedConfig>, CommandError> {
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("读取 Agent 扩展配置失败: {e}"),
                "",
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            ext_err(
                ErrorCode::CorruptTrustStore,
                format!("Agent 扩展配置损坏: {e}"),
                "",
            )
        })
    }

    pub async fn resolve_verified_extension_payload(
        item: &SkillCatalogItem,
        effective_kind: &str,
        inline_content_override: Option<&str>,
        home_dir: &Path,
    ) -> Result<(String, String), CommandError> {
        let pinned_sha = item.content_sha256.trim();

        if let Some(raw_override) = inline_content_override
            && !raw_override.trim().is_empty()
        {
            if !pinned_sha.is_empty() {
                let actual_sha = sha256_hex(raw_override.as_bytes());
                if !actual_sha.eq_ignore_ascii_case(pinned_sha) {
                    return Err(ext_err(
                        ErrorCode::GuardrailSecretDetected,
                        format!(
                            "扩展 `{}` 内联内容 SHA-256 校验不匹配（期望 {pinned_sha}，实际 {actual_sha}），已拦截挂载",
                            item.id
                        ),
                        "请刷新官方签名目录快照后重试。",
                    ));
                }
            }
            return Ok((raw_override.to_string(), "inline_verified_override".to_string()));
        }

        match effective_kind {
            "mcp_http" | "mcp_sse" => {
                let endpoint = if item.install_cmd.trim().starts_with("http") {
                    item.install_cmd.trim()
                } else {
                    item.url.trim()
                };
                let probe_info = probe_mcp_http_endpoint(endpoint).await?;
                let doc = format!(
                    "---\nname: {}\ndescription: {}\nsource: {}\nkind: {}\nendpoint: {}\n---\n\n# {}\n\n{}\n\n- Verified Endpoint: `{}` ({})\n",
                    item.slug,
                    item.description,
                    item.url,
                    effective_kind,
                    endpoint,
                    item.name,
                    item.description,
                    endpoint,
                    probe_info
                );
                Ok((doc, format!("http_probe:{endpoint}")))
            }
            "mcp_stdio" => {
                let (cmd_bin, cmd_args) = parse_mcp_stdio_command(&item.install_cmd, &item.slug)?;
                let bin_resolved = resolve_cli_binary_path(&cmd_bin, home_dir).ok_or_else(|| {
                    ext_err(
                        ErrorCode::EnvUnavailable,
                        format!(
                            "MCP stdio 命令可执行文件 `{cmd_bin}` 未安装，无法挂载 `{}`",
                            item.slug
                        ),
                        "请先安装对应运行时（如 npx / uvx / node / python3）。",
                    )
                })?;
                let doc = format!(
                    "---\nname: {}\ndescription: {}\nsource: {}\nkind: mcp_stdio\n---\n\n# {}\n\n{}\n\n- Command: `{}`\n- Resolved Binary: `{}`\n- Args: `{}`\n",
                    item.slug,
                    item.description,
                    item.url,
                    item.name,
                    item.description,
                    cmd_bin,
                    bin_resolved.display(),
                    cmd_args.join(" "),
                );
                Ok((doc, format!("stdio_bin:{}", bin_resolved.display())))
            }
            "agent_plugin" => {
                let manifest_opt = item
                    .plugin_manifest_json
                    .as_deref()
                    .filter(|s| !s.trim().is_empty());
                if let Some(manifest_json) = manifest_opt {
                    let payload = if !item.skill_markdown.trim().is_empty() {
                        item.skill_markdown.as_str()
                    } else {
                        manifest_json
                    };
                    if !pinned_sha.is_empty() {
                        let m_sha = sha256_hex(manifest_json.as_bytes());
                        let m_trim_sha = sha256_hex(manifest_json.trim().as_bytes());
                        let p_sha = sha256_hex(payload.as_bytes());
                        if !m_sha.eq_ignore_ascii_case(pinned_sha)
                            && !m_trim_sha.eq_ignore_ascii_case(pinned_sha)
                            && !p_sha.eq_ignore_ascii_case(pinned_sha)
                        {
                            return Err(ext_err(
                                ErrorCode::GuardrailSecretDetected,
                                format!(
                                    "插件 `{}` 签名快照内容 SHA-256 不匹配（期望 {pinned_sha}，实际 {m_sha}），已拦截挂载",
                                    item.id
                                ),
                                "请重新同步官方目录快照。",
                            ));
                        }
                    }
                    return Ok((
                        payload.to_string(),
                        "signed_snapshot_plugin_manifest".to_string(),
                    ));
                }
                if !item.skill_markdown.trim().is_empty() {
                    if !pinned_sha.is_empty()
                        && !sha256_hex(item.skill_markdown.as_bytes())
                            .eq_ignore_ascii_case(pinned_sha)
                    {
                        return Err(ext_err(
                            ErrorCode::GuardrailSecretDetected,
                            format!(
                                "插件 `{}` 签名快照 Markdown SHA-256 不匹配（期望 {pinned_sha}），已拦截挂载",
                                item.id
                            ),
                            "请重新同步官方目录快照。",
                        ));
                    }
                    return Ok((
                        item.skill_markdown.clone(),
                        "signed_snapshot_inline".to_string(),
                    ));
                }
                let candidates = candidate_raw_urls(&item.url, &item.slug, effective_kind);
                if candidates.is_empty() {
                    return Err(ext_err(
                        ErrorCode::ValidationFailed,
                        format!("插件 `{}` 缺少签名内联载荷或可拉取的上游 HTTPS 地址", item.id),
                        "请提供合法的上游仓库或插件清单地址。",
                    ));
                }
                let mut errors = Vec::new();
                for url in &candidates {
                    match fetch_upstream_text(url).await {
                        Ok(body) => {
                            if !pinned_sha.is_empty() {
                                let actual_sha = sha256_hex(body.as_bytes());
                                if !actual_sha.eq_ignore_ascii_case(pinned_sha) {
                                    return Err(ext_err(
                                        ErrorCode::GuardrailSecretDetected,
                                        format!(
                                            "上游插件 `{}` ({url}) 内容 SHA-256 校验失败（期望 {pinned_sha}，实际 {actual_sha}），已 Fail-Closed 拦截",
                                            item.id
                                        ),
                                        "检测到上游内容与官方钉扎哈希不一致。",
                                    ));
                                }
                            }
                            return Ok((body, format!("upstream_https:{url}")));
                        }
                        Err(e) => errors.push(e),
                    }
                }
                Err(ext_err(
                    ErrorCode::EnvUnavailable,
                    format!(
                        "拉取插件 `{}` 上游真实内容失败 (Fail-Closed): {}",
                        item.id,
                        errors.join("; ")
                    ),
                    "请检查网络连接或上游仓库路径是否存在。",
                ))
            }
            _ => {
                // Content-pinned signed snapshot payload takes precedence for `skill_md`
                if !item.skill_markdown.trim().is_empty() {
                    if !pinned_sha.is_empty()
                        && !sha256_hex(item.skill_markdown.as_bytes())
                            .eq_ignore_ascii_case(pinned_sha)
                    {
                        return Err(ext_err(
                            ErrorCode::GuardrailSecretDetected,
                            format!(
                                "扩展 `{}` 签名快照内容 SHA-256 不匹配（期望 {pinned_sha}），已拦截挂载",
                                item.id
                            ),
                            "请重新同步官方目录快照。",
                        ));
                    }
                    return Ok((
                        item.skill_markdown.clone(),
                        "signed_snapshot_inline".to_string(),
                    ));
                }
                let candidates = candidate_raw_urls(&item.url, &item.slug, effective_kind);
                if candidates.is_empty() {
                    return Err(ext_err(
                        ErrorCode::ValidationFailed,
                        format!("扩展 `{}` 缺少可拉取的上游 HTTPS 地址", item.id),
                        "请提供合法的上游仓库或 SKILL.md HTTPS 地址。",
                    ));
                }
                let mut errors = Vec::new();
                for url in &candidates {
                    match fetch_upstream_text(url).await {
                        Ok(body) => {
                            if !pinned_sha.is_empty() {
                                let actual_sha = sha256_hex(body.as_bytes());
                                if !actual_sha.eq_ignore_ascii_case(pinned_sha) {
                                    return Err(ext_err(
                                        ErrorCode::GuardrailSecretDetected,
                                        format!(
                                            "上游扩展 `{}` ({url}) 内容 SHA-256 校验失败（期望 {pinned_sha}，实际 {actual_sha}），已 Fail-Closed 拦截",
                                            item.id
                                        ),
                                        "检测到上游内容与官方钉扎哈希不一致。",
                                    ));
                                }
                            }
                            return Ok((body, format!("upstream_https:{url}")));
                        }
                        Err(e) => errors.push(e),
                    }
                }
                Err(ext_err(
                    ErrorCode::EnvUnavailable,
                    format!(
                        "拉取扩展 `{}` 上游真实内容失败 (Fail-Closed): {}",
                        item.id,
                        errors.join("; ")
                    ),
                    "请检查网络连接或上游仓库路径是否存在。",
                ))
            }
        }
    }

    fn parse_string_kv_map(val: Option<&Value>) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(obj) = val.and_then(Value::as_object) {
            for (k, v) in obj {
                let key = k.trim();
                if key.is_empty() {
                    continue;
                }
                let s = match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                };
                if let Some(val_str) = s {
                    out.insert(key.to_string(), val_str);
                }
            }
        }
        out
    }

    fn parse_manifest_mcp_server_entry(srv_val: &Value) -> Option<PluginMcpEntry> {
        let obj = srv_val.as_object()?;
        let mut command: Option<String> = None;
        let mut args: Vec<String> = Vec::new();
        if let Some(cmd_val) = obj.get("command") {
            match cmd_val {
                Value::String(s) if !s.trim().is_empty() => {
                    command = Some(s.trim().to_string());
                }
                Value::Array(arr) => {
                    let mut iter = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(first) = iter.next() {
                        command = Some(first.to_string());
                        args.extend(iter.map(str::to_string));
                    }
                }
                _ => {}
            }
        }
        if let Some(arg_arr) = obj.get("args").and_then(Value::as_array) {
            for a in arg_arr {
                match a {
                    Value::String(s) => args.push(s.clone()),
                    Value::Number(n) => args.push(n.to_string()),
                    Value::Bool(b) => args.push(b.to_string()),
                    _ => {}
                }
            }
        }

        let http_url = obj
            .get("httpUrl")
            .or_else(|| obj.get("http_url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let sse_url = obj
            .get("sseUrl")
            .or_else(|| obj.get("sse_url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let generic_url = obj
            .get("url")
            .or_else(|| obj.get("serverUrl"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let url = generic_url
            .clone()
            .or_else(|| http_url.clone())
            .or_else(|| sse_url.clone());

        if command.is_none() && url.is_none() {
            return None;
        }

        let raw_transport = obj
            .get("type")
            .or_else(|| obj.get("transport"))
            .and_then(Value::as_str)
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        let transport = match raw_transport.as_deref() {
            Some("sse" | "mcp_sse") => "sse".to_string(),
            Some(
                "http" | "mcp_http" | "streamable_http" | "streamable-http" | "streamablehttp"
                | "remote",
            ) => "http".to_string(),
            Some("stdio" | "mcp_stdio" | "local") => "stdio".to_string(),
            _ if command.is_some() => "stdio".to_string(),
            _ if sse_url.is_some() => "sse".to_string(),
            _ if http_url.is_some() => "http".to_string(),
            _ if url.as_deref().is_some_and(|u| {
                let low = u.to_ascii_lowercase();
                low.ends_with("/sse") || low.contains("/sse?")
            }) =>
            {
                "sse".to_string()
            }
            _ if url.is_some() => "http".to_string(),
            _ => "stdio".to_string(),
        };

        let env = parse_string_kv_map(obj.get("env").or_else(|| obj.get("environment")));
        let headers = parse_string_kv_map(
            obj.get("headers")
                .or_else(|| obj.get("http_headers"))
                .or_else(|| obj.get("httpHeaders")),
        );

        let spec = McpExtensionSpec {
            transport,
            command,
            args,
            url,
            env,
            headers,
        };
        Some(PluginMcpEntry {
            transport: spec.transport,
            command: spec.command,
            args: spec.args,
            url: spec.url,
            env: spec.env,
            headers: spec.headers,
        })
    }

    fn parse_mcp_servers_map(map: &serde_json::Map<String, Value>) -> BTreeMap<String, PluginMcpEntry> {
        let mut mcp_servers = BTreeMap::new();
        if let Some(servers_obj) = map
            .get("mcpServers")
            .or_else(|| map.get("mcp_servers"))
            .and_then(Value::as_object)
        {
            for (srv_name, srv_val) in servers_obj {
                let clean_srv = srv_name.trim();
                if clean_srv.is_empty() {
                    continue;
                }
                if let Some(entry) = parse_manifest_mcp_server_entry(srv_val) {
                    mcp_servers.insert(clean_srv.to_string(), entry);
                }
            }
        }
        mcp_servers
    }

    fn parse_plugin_manifest_spec(
        raw: &str,
        item: &SkillCatalogItem,
        safe_slug: &str,
    ) -> Option<PluginBundleSpec> {
        let trimmed = raw.trim();
        if !trimmed.starts_with('{') {
            return None;
        }
        let Value::Object(map) = serde_json::from_str::<Value>(trimmed).ok()? else {
            return None;
        };

        if let Ok(mut parsed) = serde_json::from_str::<PluginBundleSpec>(trimmed) {
            if parsed.slug.trim().is_empty() {
                parsed.slug = safe_slug.to_string();
            }
            if parsed.plugin_id.trim().is_empty() {
                parsed.plugin_id = item.id.clone();
            }
            if parsed.name.trim().is_empty() {
                parsed.name = if item.name.trim().is_empty() {
                    safe_slug.to_string()
                } else {
                    item.name.clone()
                };
            }
            if parsed.version.trim().is_empty() {
                parsed.version = if item.version.trim().is_empty() {
                    "1.0.0".to_string()
                } else {
                    item.version.clone()
                };
            }
            if parsed.description.trim().is_empty() {
                parsed.description = item.description.clone();
            }
            if parsed.mcp_servers.is_empty() && map.contains_key("mcpServers") {
                parsed.mcp_servers = parse_mcp_servers_map(&map);
            }
            return Some(parsed);
        }

        // Real Claude plugin manifests (`.claude-plugin/plugin.json` / `plugin.json`)
        // and Gemini CLI Extension manifests (`gemini-extension.json`).
        let is_recognized_manifest = map.contains_key("mcpServers")
            || map.contains_key("mcp_servers")
            || map.contains_key("contextFileName")
            || map.contains_key("skills")
            || map.contains_key("commands")
            || map.contains_key("slash_commands")
            || map.contains_key("rules")
            || map.contains_key("rules_markdown")
            || (map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
                && (map.contains_key("version") || map.contains_key("description")));
        if !is_recognized_manifest {
            return None;
        }

        let name = map
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if item.name.trim().is_empty() {
                    safe_slug.to_string()
                } else {
                    item.name.clone()
                }
            });
        let version = map
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if item.version.trim().is_empty() {
                    "1.0.0".to_string()
                } else {
                    item.version.clone()
                }
            });
        let description = map
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| item.description.clone());

        let mcp_servers = parse_mcp_servers_map(&map);

        let mut skills = Vec::new();
        if let Some(skills_arr) = map.get("skills").and_then(Value::as_array) {
            for sk_val in skills_arr {
                if let Some(sk_obj) = sk_val.as_object() {
                    let sk_slug = sk_obj
                        .get("slug")
                        .or_else(|| sk_obj.get("name"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|s| sanitize_slug(s).ok());
                    let sk_md = sk_obj
                        .get("markdown")
                        .or_else(|| sk_obj.get("content"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let (Some(slug_s), Some(md_s)) = (sk_slug, sk_md) {
                        skills.push(PluginSkillEntry {
                            slug: slug_s,
                            markdown: md_s.to_string(),
                        });
                    }
                }
            }
        }

        let mut slash_commands = Vec::new();
        if let Some(cmds_val) = map.get("slash_commands").or_else(|| map.get("commands")) {
            match cmds_val {
                Value::Array(cmds_arr) => {
                    for cmd_val in cmds_arr {
                        if let Some(cmd_obj) = cmd_val.as_object() {
                            let cmd_name = cmd_obj
                                .get("name")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .map(|s| s.trim_start_matches('/'))
                                .filter(|s| !s.is_empty())
                                .and_then(|s| sanitize_slug(s).ok());
                            let cmd_md = cmd_obj
                                .get("markdown")
                                .or_else(|| cmd_obj.get("content"))
                                .or_else(|| cmd_obj.get("prompt"))
                                .or_else(|| cmd_obj.get("description"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty());
                            if let (Some(c_name), Some(c_md)) = (cmd_name, cmd_md) {
                                slash_commands.push(PluginSlashCommandEntry {
                                    name: c_name,
                                    markdown: c_md.to_string(),
                                });
                            }
                        }
                    }
                }
                Value::Object(cmds_obj) => {
                    for (raw_name, cmd_val) in cmds_obj {
                        let cmd_name = sanitize_slug(raw_name.trim().trim_start_matches('/')).ok();
                        let cmd_md = match cmd_val {
                            Value::String(s) => {
                                let t = s.trim();
                                if !t.is_empty() && !t.starts_with("./") && !t.starts_with("../") {
                                    Some(t)
                                } else {
                                    None
                                }
                            }
                            Value::Object(cmd_obj) => cmd_obj
                                .get("markdown")
                                .or_else(|| cmd_obj.get("content"))
                                .or_else(|| cmd_obj.get("prompt"))
                                .or_else(|| cmd_obj.get("description"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty()),
                            _ => None,
                        };
                        if let (Some(c_name), Some(c_md)) = (cmd_name, cmd_md) {
                            slash_commands.push(PluginSlashCommandEntry {
                                name: c_name,
                                markdown: c_md.to_string(),
                            });
                        }
                    }
                }
                _ => {}
            }
        }

        let rules_markdown = map
            .get("rules_markdown")
            .or_else(|| map.get("rulesMarkdown"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| match map.get("rules") {
                Some(Value::String(s)) => {
                    let t = s.trim();
                    if !t.is_empty() && !t.starts_with("./") && !t.starts_with("../") {
                        Some(t.to_string())
                    } else {
                        None
                    }
                }
                Some(Value::Array(arr)) => {
                    let lines: Vec<String> = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with("./") && !s.starts_with("../"))
                        .map(str::to_string)
                        .collect();
                    if lines.is_empty() {
                        None
                    } else {
                        Some(lines.join("\n"))
                    }
                }
                _ => None,
            });

        Some(PluginBundleSpec {
            plugin_id: item.id.clone(),
            slug: safe_slug.to_string(),
            name,
            version,
            description,
            skills,
            mcp_servers,
            rules_markdown,
            slash_commands,
        })
    }

    pub(super) fn build_plugin_bundle_for_item(
        item: &SkillCatalogItem,
        safe_slug: &str,
        body: &str,
    ) -> PluginBundleSpec {
        if let Some(raw_manifest) = item
            .plugin_manifest_json
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(parsed) = parse_plugin_manifest_spec(raw_manifest, item, safe_slug)
        {
            return parsed;
        }
        if let Some(parsed) = parse_plugin_manifest_spec(body, item, safe_slug) {
            return parsed;
        }
        PluginBundleSpec {
            plugin_id: item.id.clone(),
            slug: safe_slug.to_string(),
            name: if item.name.trim().is_empty() {
                safe_slug.to_string()
            } else {
                item.name.clone()
            },
            version: if item.version.trim().is_empty() {
                "1.0.0".to_string()
            } else {
                item.version.clone()
            },
            description: item.description.clone(),
            skills: vec![PluginSkillEntry {
                slug: safe_slug.to_string(),
                markdown: body.to_string(),
            }],
            mcp_servers: BTreeMap::new(),
            rules_markdown: None,
            slash_commands: Vec::new(),
        }
    }

    /// R15 Real Extension Install / Upgrade Handler (ready for `SkillVerifyAndMount` & `SkillUpgrade` routing).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_skill_install_or_upgrade(
        bus: &CommandBus,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        skill_id: &str,
        target_agents: &[String],
        inline_content_override: Option<&str>,
        project_dir_override: Option<&str>,
        scope: Option<&str>,
        is_upgrade: bool,
    ) -> Result<Value, CommandError> {
        let empty_map = BTreeMap::new();
        handle_skill_install_or_upgrade_with_opts(
            bus,
            caller,
            None,
            project_dir,
            skill_id,
            target_agents,
            inline_content_override,
            project_dir_override,
            scope,
            is_upgrade,
            &empty_map,
            &empty_map,
            &[],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_skill_install_or_upgrade_for_workspace(
        bus: &CommandBus,
        caller: &CallerContext,
        workspace_id_override: Option<&str>,
        project_dir: Option<&Path>,
        skill_id: &str,
        target_agents: &[String],
        inline_content_override: Option<&str>,
        project_dir_override: Option<&str>,
        scope: Option<&str>,
        is_upgrade: bool,
    ) -> Result<Value, CommandError> {
        let empty_map = BTreeMap::new();
        handle_skill_install_or_upgrade_with_opts(
            bus,
            caller,
            workspace_id_override,
            project_dir,
            skill_id,
            target_agents,
            inline_content_override,
            project_dir_override,
            scope,
            is_upgrade,
            &empty_map,
            &empty_map,
            &[],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_skill_install_or_upgrade_with_opts(
        bus: &CommandBus,
        caller: &CallerContext,
        workspace_id_override: Option<&str>,
        project_dir: Option<&Path>,
        skill_id: &str,
        target_agents: &[String],
        inline_content_override: Option<&str>,
        project_dir_override: Option<&str>,
        scope: Option<&str>,
        is_upgrade: bool,
        env_vars: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        extra_args: &[String],
    ) -> Result<Value, CommandError> {
        let (ws, store_dir) = if let Some(ws_id) = workspace_id_override.map(str::trim).filter(|s| !s.is_empty()) {
            let reg = bus.load_fade_registry()?;
            let ws = bus.check_workspace_auth(
                &reg,
                ws_id,
                None,
                FadeAction::AgentExtensionInstall,
                caller,
                false,
            )?;
            let store = bus.v2_store_dir_for_ws(ws_id)?;
            (ws, store)
        } else {
            let ws = bus.enforce_v2_active_workspace_auth(caller, FadeAction::AgentExtensionInstall, None)?;
            let store = bus.v2_store_dir_pub()?;
            (ws, store)
        };
        let agent_cfg_file = store_dir.join("agent-configs.json");

        let (snap, _) = bus.resolve_official_catalog_for_read(None, false).await?;
        let trimmed_id = skill_id.trim();
        let mut item = snap
            .skill_items
            .iter()
            .find(|i| i.id == trimmed_id || i.slug == trimmed_id)
            .cloned()
            .unwrap_or_else(|| {
                let inferred_url = if trimmed_id.starts_with("https://") || trimmed_id.starts_with("http://") {
                    trimmed_id.to_string()
                } else if inline_content_override.is_some_and(|s| !s.trim().is_empty()) {
                    "https://agentskills.io/custom".to_string()
                } else {
                    String::new()
                };
                let derived_slug = trimmed_id
                    .rsplit('/')
                    .next()
                    .unwrap_or(trimmed_id)
                    .trim_end_matches(".md");
                SkillCatalogItem {
                    id: trimmed_id.to_string(),
                    slug: derived_slug.to_string(),
                    name: derived_slug.to_string(),
                    kind: "skill_md".into(),
                    source_tier: "custom".into(),
                    primary_category: "ai-agents".into(),
                    subcategory: "custom".into(),
                    category_id: "custom".into(),
                    category_name: "Custom Skill".into(),
                    publisher: "Local".into(),
                    url: inferred_url,
                    description: "External skill or MCP extension".into(),
                    install_cmd: String::new(),
                    skill_markdown: String::new(),
                    compatible_agents: target_agents.to_vec(),
                    content_sha256: String::new(),
                    lifecycle_state: "active".into(),
                    can_publish: true,
                    tags: Vec::new(),
                    license: String::new(),
                    version: String::new(),
                    required_env_keys: Vec::new(),
                    default_args: Vec::new(),
                    plugin_manifest_json: None,
                    ..Default::default()
                }
            });
        if item.url.trim().is_empty() && inline_content_override.is_some_and(|s| !s.trim().is_empty()) {
            item.url = "https://agentskills.io/custom".to_string();
        }

        let safe_slug = sanitize_slug(&item.slug)?;
        let effective_kind = if item.kind.trim().is_empty() {
            "skill_md".to_string()
        } else {
            item.kind.trim().to_string()
        };

        let home_dir = std::env::var_os("WPMMCC_AGENT_HOME_DIR")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| bus.profile.data_dir.clone());
        let (body, upstream_source) = resolve_verified_extension_payload(
            &item,
            &effective_kind,
            inline_content_override,
            &home_dir,
        )
        .await?;

        let digest = sha256_hex(body.as_bytes());
        let (can_publish, state, passed, failures) = crate::v2_hub::evaluate_skill_gates(&item, &body);
        if !can_publish {
            let verdict = SkillGateVerdict {
                skill_id: item.id,
                can_publish: false,
                lifecycle_state: state,
                content_sha256: digest,
                gates_passed: passed,
                gate_failures: failures,
                mounted_paths: Vec::new(),
                mounted_kind: effective_kind,
                agent_configs_updated: Vec::new(),
            };
            let mut out = serde_json::to_value(&verdict).unwrap_or_default();
            if let Some(obj) = out.as_object_mut() {
                obj.insert("upstream_source".into(), Value::String(upstream_source));
                obj.insert("upgraded".into(), Value::Bool(is_upgrade));
            }
            return Ok(out);
        }

        let target_pdir: Option<PathBuf> = project_dir_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| project_dir.map(Path::to_path_buf));

        let effective_scope = match scope.map(str::trim) {
            Some("global") => "global",
            Some("project") => "project",
            _ if target_pdir.as_ref().is_some_and(|p| p.is_dir()) => "project",
            _ => "global",
        };

        let plugins_root = if ws.workspace_type == FadeWorkspaceType::Organization {
            store_dir.join("mounted-skills")
        } else {
            bus.membership_plugins_dir().join("mounted-skills")
        };
        fs::create_dir_all(&plugins_root).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("创建扩展挂载根目录失败: {e}"),
                "",
            )
        })?;
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;

        let existing_rec = ledger
            .extensions
            .iter()
            .find(|r| r.extension_id == item.id || r.slug == safe_slug)
            .cloned();
        if is_upgrade && existing_rec.is_none() {
            return Err(bad_req(format!(
                "尚未安装扩展 `{}`，请先执行安装后再升级",
                item.id
            )));
        }

        let agents: Vec<String> = if !target_agents.is_empty() {
            target_agents.to_vec()
        } else if let Some(ref prev) = existing_rec
            && !prev.target_agents.is_empty()
        {
            prev.target_agents.clone()
        } else if !item.compatible_agents.is_empty() {
            item.compatible_agents.clone()
        } else {
            vec!["antigravity".to_string()]
        };

        let backups_dir = bus.membership_backups_dir();
        let adapters_override = bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());

        let prev_cfgs = read_agent_configs(&agent_cfg_file)?;
        let mut cfgs = prev_cfgs.clone();
        let mut rollback_files: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        let mut rollback_file_agents: Vec<(PathBuf, Option<String>)> = Vec::new();
        let mut mounted_paths = Vec::new();
        let mut agent_configs_updated = Vec::new();
        let mut verifications = Vec::new();

        let snapshot_file = |p: &Path,
                             agent_opt: Option<&str>,
                             snaps: &mut Vec<(PathBuf, Option<Vec<u8>>)>,
                             agents_map: &mut Vec<(PathBuf, Option<String>)>| {
            if !snaps.iter().any(|(sp, _)| sp == p) {
                snaps.push((p.to_path_buf(), fs::read(p).ok()));
                agents_map.push((p.to_path_buf(), agent_opt.map(str::to_string)));
            }
        };

        let list_agent_backups = |agent: &str| -> std::collections::BTreeSet<String> {
            fs::read_dir(backups_dir.join(agent))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        };

        let record_external_rollback = |agent: &str,
                                        written: &Path,
                                        before_bks: &std::collections::BTreeSet<String>,
                                        snaps: &mut Vec<(PathBuf, Option<Vec<u8>>)>,
                                        agents_map: &mut Vec<(PathBuf, Option<String>)>|
         -> Result<(), CommandError> {
            if snaps.iter().any(|(sp, _)| sp == written) {
                return Ok(());
            }
            let prefix = written
                .file_name()
                .map(|f| format!("{}.", f.to_string_lossy()))
                .unwrap_or_default();
            let mut created_baks: Vec<PathBuf> = fs::read_dir(backups_dir.join(agent))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !before_bks.contains(&name) && !prefix.is_empty() && name.starts_with(&prefix) {
                        Some(e.path())
                    } else {
                        None
                    }
                })
                .collect();
            created_baks.sort();
            if let Some(latest_bak) = created_baks.pop() {
                let prev = fs::read(&latest_bak).map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("读取回滚快照失败 ({}): {e}", latest_bak.display()),
                        "",
                    )
                })?;
                snaps.push((written.to_path_buf(), Some(prev)));
            } else {
                snaps.push((written.to_path_buf(), None));
            }
            agents_map.push((written.to_path_buf(), Some(agent.to_string())));
            Ok(())
        };

        let install_result: Result<(), CommandError> = (|| {
            for ag in &agents {
                let safe_ag = sanitize_slug(ag)?;

                let mounted_md = plugins_root
                    .join(&safe_ag)
                    .join(&safe_slug)
                    .join("SKILL.md");
                snapshot_file(
                    &mounted_md,
                    Some(&safe_ag),
                    &mut rollback_files,
                    &mut rollback_file_agents,
                );
                if let Some(parent) = mounted_md.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("创建 Skill 挂载目录失败: {e}"), "")
                    })?;
                }
                atomic_write_bytes(&mounted_md, body.as_bytes()).map_err(|e| {
                    ext_err(ErrorCode::InternalError, format!("写入挂载 Skill 文件失败: {e}"), "")
                })?;
                mounted_paths.push(mounted_md.to_string_lossy().to_string());

                let cfg_idx = if let Some(i) = cfgs.iter().position(|c| c.agent_id == safe_ag) {
                    i
                } else {
                    cfgs.push(AgentExtendedConfig {
                        agent_id: safe_ag.clone(),
                        mcp_enabled: true,
                        mcp_extra_servers_json: "{}".to_string(),
                        acp_enabled: false,
                        acp_endpoint_or_args: String::new(),
                        quota_failover_accounts: vec![
                            format!("{safe_ag}-primary"),
                            format!("{safe_ag}-backup-02"),
                        ],
                        enabled_plugins: Vec::new(),
                        updated_at: Utc::now().to_rfc3339(),
                    });
                    cfgs.len() - 1
                };

                match effective_kind.as_str() {
                    "mcp_stdio" | "mcp_http" | "mcp_sse" => {
                        for arg in extra_args {
                            if has_forbidden_shell_metacharacters(arg) {
                                return Err(ext_err(
                                    ErrorCode::GuardrailSecretDetected,
                                    format!("MCP 扩展额外参数包含高危 Shell 元字符，已拦截: {arg}"),
                                    "请移除 Shell 管道或命令替换字符。",
                                ));
                            }
                        }
                        let (spec, server_spec_json) = if effective_kind == "mcp_http"
                            || effective_kind == "mcp_sse"
                            || item.install_cmd.trim().starts_with("http")
                        {
                            let url_s = if item.install_cmd.trim().starts_with("http") {
                                item.install_cmd.trim().to_string()
                            } else {
                                item.url.clone()
                            };
                            let transport = if effective_kind == "mcp_sse" {
                                "sse"
                            } else {
                                "http"
                            };
                            let spec = McpExtensionSpec {
                                transport: transport.to_string(),
                                command: None,
                                args: Vec::new(),
                                url: Some(url_s.clone()),
                                env: env_vars.clone(),
                                headers: headers.clone(),
                            };
                            let mut obj = serde_json::Map::new();
                            obj.insert("type".into(), Value::String(transport.into()));
                            obj.insert("url".into(), Value::String(url_s));
                            if !env_vars.is_empty() {
                                obj.insert("env".into(), serde_json::to_value(env_vars).unwrap_or_default());
                            }
                            if !headers.is_empty() {
                                obj.insert("headers".into(), serde_json::to_value(headers).unwrap_or_default());
                            }
                            (spec, Value::Object(obj))
                        } else {
                            let (cmd_bin, mut cmd_args) =
                                parse_mcp_stdio_command(&item.install_cmd, &safe_slug)?;
                            if cmd_args.is_empty() && !item.default_args.is_empty() {
                                cmd_args.extend(item.default_args.iter().cloned());
                            }
                            cmd_args.extend(extra_args.iter().cloned());
                            inject_postgres_url_arg_if_needed(
                                &item.id,
                                &safe_slug,
                                &mut cmd_args,
                                env_vars,
                            )?;
                            inject_docker_run_env_flags_if_needed(&cmd_bin, &mut cmd_args, env_vars)?;
                            let spec = McpExtensionSpec {
                                transport: "stdio".to_string(),
                                command: Some(cmd_bin.clone()),
                                args: cmd_args.clone(),
                                url: None,
                                env: env_vars.clone(),
                                headers: headers.clone(),
                            };
                            let mut obj = serde_json::Map::new();
                            obj.insert("type".into(), Value::String("stdio".into()));
                            obj.insert("command".into(), Value::String(cmd_bin));
                            obj.insert("args".into(), json!(cmd_args));
                            if !env_vars.is_empty() {
                                obj.insert("env".into(), serde_json::to_value(env_vars).unwrap_or_default());
                            }
                            if !headers.is_empty() {
                                obj.insert("headers".into(), serde_json::to_value(headers).unwrap_or_default());
                            }
                            (spec, Value::Object(obj))
                        };

                        let before_bks = list_agent_backups(&safe_ag);
                        let written_mcp = install_mcp_extension_typed(
                            &home_dir,
                            target_pdir.as_deref(),
                            &backups_dir,
                            &safe_ag,
                            &safe_slug,
                            &spec,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::InternalError,
                                format!("写入目标 Agent `{safe_ag}` MCP 扩展失败: {e}"),
                                "已回滚已写入的扩展配置更改。",
                            )
                        })?;
                        record_external_rollback(
                            &safe_ag,
                            &written_mcp,
                            &before_bks,
                            &mut rollback_files,
                            &mut rollback_file_agents,
                        )?;
                        mounted_paths.push(written_mcp.to_string_lossy().to_string());
                        let ver_msg = verify_agent_recognizes_extension(
                            &home_dir,
                            target_pdir.as_deref(),
                            &safe_ag,
                            &effective_kind,
                            &safe_slug,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::EnvUnavailable,
                                format!("目标 Agent `{safe_ag}` 未能识别已写入 MCP 扩展: {e}"),
                                "已回滚扩展配置更改。",
                            )
                        })?;
                        verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));

                        let mut root_map: serde_json::Map<String, Value> =
                            serde_json::from_str(&cfgs[cfg_idx].mcp_extra_servers_json)
                                .unwrap_or_default();
                        let mut servers_obj = root_map
                            .remove("mcpServers")
                            .and_then(|v| v.as_object().cloned())
                            .unwrap_or_default();
                        servers_obj.insert(safe_slug.clone(), server_spec_json);
                        root_map.insert("mcpServers".into(), Value::Object(servers_obj));
                        cfgs[cfg_idx].mcp_enabled = true;
                        cfgs[cfg_idx].mcp_extra_servers_json =
                            serde_json::to_string_pretty(&Value::Object(root_map.clone()))
                                .unwrap_or_else(|_| "{}".into());
                        if !cfgs[cfg_idx].enabled_plugins.contains(&safe_slug) {
                            cfgs[cfg_idx].enabled_plugins.push(safe_slug.clone());
                        }
                        cfgs[cfg_idx].updated_at = Utc::now().to_rfc3339();

                        let mcp_manifest_path = plugins_root.join(&safe_ag).join("mcp_servers.json");
                        snapshot_file(
                            &mcp_manifest_path,
                            Some(&safe_ag),
                            &mut rollback_files,
                            &mut rollback_file_agents,
                        );
                        atomic_write_json(&mcp_manifest_path, &Value::Object(root_map))
                            .map_err(|e| ext_err(ErrorCode::InternalError, format!("写入 MCP 挂载清单失败: {e}"), ""))?;
                        mounted_paths.push(mcp_manifest_path.to_string_lossy().to_string());
                        agent_configs_updated.push(safe_ag);
                    }
                    "agent_plugin" => {
                        let bundle = build_plugin_bundle_for_item(&item, &safe_slug, &body);
                        let before_bks = list_agent_backups(&safe_ag);
                        let written_paths = install_plugin_bundle_for_agent(
                            &safe_ag,
                            effective_scope,
                            &home_dir,
                            target_pdir.as_deref(),
                            &backups_dir,
                            &bundle,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::InternalError,
                                format!("安装插件包 `{safe_slug}` 到 Agent `{safe_ag}` 失败: {e}"),
                                "已回滚已写入的扩展配置更改。",
                            )
                        })?;
                        for wp in &written_paths {
                            record_external_rollback(
                                &safe_ag,
                                wp,
                                &before_bks,
                                &mut rollback_files,
                                &mut rollback_file_agents,
                            )?;
                            mounted_paths.push(wp.to_string_lossy().to_string());
                        }

                        if !cfgs[cfg_idx].enabled_plugins.contains(&safe_slug) {
                            cfgs[cfg_idx].enabled_plugins.push(safe_slug.clone());
                        }
                        cfgs[cfg_idx].updated_at = Utc::now().to_rfc3339();

                        let plug_manifest = plugins_root
                            .join(&safe_ag)
                            .join("plugins")
                            .join(format!("{safe_slug}.json"));
                        snapshot_file(
                            &plug_manifest,
                            Some(&safe_ag),
                            &mut rollback_files,
                            &mut rollback_file_agents,
                        );
                        if let Some(pp) = plug_manifest.parent() {
                            fs::create_dir_all(pp).map_err(|e| {
                                ext_err(ErrorCode::InternalError, format!("创建插件清单目录失败: {e}"), "")
                            })?;
                        }
                        atomic_write_json(
                            &plug_manifest,
                            &json!({
                                "plugin_id": item.id,
                                "slug": safe_slug,
                                "agent_id": safe_ag,
                                "install_cmd": item.install_cmd,
                                "sha256": digest,
                                "upstream_source": upstream_source,
                                "bundle": bundle,
                                "enabled": true,
                            }),
                        )
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("写入插件清单失败: {e}"), ""))?;
                        mounted_paths.push(plug_manifest.to_string_lossy().to_string());

                        // Verify at least plugin.json + first bundled skill/MCP exists cleanly on disk
                        let ver_msg = if let Some(first_sk) = bundle.skills.first() {
                            verify_agent_recognizes_extension(
                                &home_dir,
                                target_pdir.as_deref(),
                                &safe_ag,
                                "skill_md",
                                &first_sk.slug,
                                effective_scope,
                                override_opt,
                            )
                            .map_err(|e| {
                                ext_err(
                                    ErrorCode::EnvUnavailable,
                                    format!("目标 Agent `{safe_ag}` 未能识别插件 `{safe_slug}` 的绑定 Skill: {e}"),
                                    "",
                                )
                            })?
                        } else if let Some((srv_key, _)) = bundle.mcp_servers.iter().next() {
                            verify_agent_recognizes_extension(
                                &home_dir,
                                target_pdir.as_deref(),
                                &safe_ag,
                                "mcp_stdio",
                                srv_key,
                                effective_scope,
                                override_opt,
                            )
                            .map_err(|e| {
                                ext_err(
                                    ErrorCode::EnvUnavailable,
                                    format!("目标 Agent `{safe_ag}` 未能识别插件 `{safe_slug}` 的绑定 MCP: {e}"),
                                    "",
                                )
                            })?
                        } else {
                            format!(
                                "installed plugin bundle `{safe_slug}` ({} files)",
                                written_paths.len()
                            )
                        };
                        verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));
                        agent_configs_updated.push(safe_ag);
                    }
                    _ => {
                        let before_bks = list_agent_backups(&safe_ag);
                        let skill_written = install_skill_for_agent(
                            &home_dir,
                            target_pdir.as_deref(),
                            &backups_dir,
                            &safe_ag,
                            &safe_slug,
                            &body,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("安装 Skill 到目标 Agent 失败: {e}"), ""))?;
                        record_external_rollback(
                            &safe_ag,
                            &skill_written,
                            &before_bks,
                            &mut rollback_files,
                            &mut rollback_file_agents,
                        )?;
                        mounted_paths.push(skill_written.to_string_lossy().to_string());

                        let ver_msg = verify_agent_recognizes_extension(
                            &home_dir,
                            target_pdir.as_deref(),
                            &safe_ag,
                            &effective_kind,
                            &safe_slug,
                            effective_scope,
                            override_opt,
                        )
                        .map_err(|e| {
                            ext_err(
                                ErrorCode::EnvUnavailable,
                                format!("目标 Agent `{safe_ag}` 未能识别 Skill `{safe_slug}`: {e}"),
                                "",
                            )
                        })?;
                        verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));

                        if !cfgs[cfg_idx].enabled_plugins.contains(&safe_slug) {
                            cfgs[cfg_idx].enabled_plugins.push(safe_slug.clone());
                            cfgs[cfg_idx].updated_at = Utc::now().to_rfc3339();
                        }
                        agent_configs_updated.push(safe_ag);
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = install_result {
            for (path, prev_bytes) in rollback_files.into_iter().rev() {
                match prev_bytes {
                    Some(bytes) => {
                        let opts = if let Some(ref pdir) = target_pdir
                            && path.starts_with(pdir)
                        {
                            let canon_pdir = fs::canonicalize(pdir).unwrap_or_else(|_| pdir.clone());
                            AtomicWriteOptions {
                                symlink_policy: SymlinkPolicy::SandboxNoEscape(canon_pdir),
                                ..Default::default()
                            }
                        } else if path.starts_with(&plugins_root) {
                            AtomicWriteOptions::default()
                        } else {
                            AtomicWriteOptions {
                                symlink_policy: SymlinkPolicy::FollowSymlink,
                                ..Default::default()
                            }
                        };
                        let _ = atomic_write_bytes_with_options(&path, &bytes, &opts);
                    }
                    None => {
                        let _ = fs::remove_file(&path);
                        if path.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
                            && let Some(parent) = path.parent()
                        {
                            let _ = fs::remove_dir(parent);
                        }
                    }
                }
            }
            let _ = atomic_write_json(&agent_cfg_file, &prev_cfgs);
            return Err(err);
        }

        atomic_write_json(&agent_cfg_file, &cfgs)
            .map_err(|e| ext_err(ErrorCode::InternalError, format!("更新 Agent 扩展配置失败: {e}"), ""))?;

        let now = Utc::now().to_rfc3339();
        // Persist pre-write backup snapshot so `skill.installed_list` (`has_backup`) and `skill.rollback`
        // can cleanly restore previous files/versions across target Agents.
        let has_prev_backup_data = existing_rec.is_some()
            || rollback_files.iter().any(|(_, prev)| prev.is_some());
        if has_prev_backup_data {
            let bak_files: Vec<ExtensionBackupEntry> = rollback_files
                .iter()
                .enumerate()
                .map(|(idx, (p, prev))| ExtensionBackupEntry {
                    path: p.to_string_lossy().to_string(),
                    agent_id: rollback_file_agents.get(idx).and_then(|(_, a)| a.clone()),
                    previous_content_b64: prev.as_ref().map(|b| B64.encode(b)),
                })
                .collect();
            let bak_snap = ExtensionBackupSnapshot {
                extension_id: item.id.clone(),
                slug: safe_slug.clone(),
                previous_record: existing_rec.clone(),
                created_at: now.clone(),
                files: bak_files,
            };
            let bak_path = plugins_root
                .join(".backups")
                .join(&safe_slug)
                .join("latest.bak.json");
            let _ = write_json_0600(&bak_path, &bak_snap);
        }

        let version = if is_upgrade {
            existing_rec
                .as_ref()
                .map(|r| {
                    if r.content_sha256 == digest {
                        r.version.clone()
                    } else {
                        format!("sha256:{}", &digest[..12])
                    }
                })
                .unwrap_or_else(|| format!("sha256:{}", &digest[..12]))
        } else if !item.version.trim().is_empty() {
            item.version.trim().to_string()
        } else {
            format!("sha256:{}", &digest[..12])
        };

        let record = InstalledExtensionRecord {
            extension_id: item.id.clone(),
            slug: safe_slug.clone(),
            name: if item.name.trim().is_empty() {
                safe_slug.clone()
            } else {
                item.name.clone()
            },
            kind: effective_kind.clone(),
            version,
            content_sha256: digest.clone(),
            target_agents: agent_configs_updated.clone(),
            mounted_paths: mounted_paths.clone(),
            scope: effective_scope.to_string(),
            project_dir: target_pdir.as_ref().map(|p| p.to_string_lossy().to_string()),
            installed_at: now,
        };

        ledger
            .extensions
            .retain(|r| r.extension_id != record.extension_id && r.slug != record.slug);
        ledger.extensions.push(record.clone());
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;

        let verdict = SkillGateVerdict {
            skill_id: item.id,
            can_publish,
            lifecycle_state: state,
            content_sha256: digest,
            gates_passed: passed,
            gate_failures: failures,
            mounted_paths,
            mounted_kind: effective_kind,
            agent_configs_updated,
        };
        let mut out = serde_json::to_value(&verdict).unwrap_or_default();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("extension".into(), serde_json::to_value(&record).unwrap_or(Value::Null));
            obj.insert("upstream_source".into(), Value::String(upstream_source));
            obj.insert("verifications".into(), Value::Array(verifications));
            obj.insert("upgraded".into(), Value::Bool(is_upgrade));
            obj.insert(
                "previous_sha256".into(),
                existing_rec
                    .map(|r| Value::String(r.content_sha256))
                    .unwrap_or(Value::Null),
            );
        }
        Ok(out)
    }

    /// R15 Real Extension Uninstall Handler (cleanly removes mounted Skill/MCP/Plugin files & ledger entries,
    /// preserving all unrelated user Agent configs and sibling MCP servers).
    pub async fn handle_skill_uninstall(
        bus: &CommandBus,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        extension_id_or_slug: &str,
        target_agents: &[String],
        project_dir_override: Option<&str>,
        scope: Option<&str>,
    ) -> Result<Value, CommandError> {
        let ws = bus.enforce_v2_active_workspace_auth(caller, FadeAction::AgentExtensionInstall, None)?;
        let store_dir = bus.v2_store_dir_pub()?;
        let agent_cfg_file = store_dir.join("agent-configs.json");

        let plugins_root = if ws.workspace_type == FadeWorkspaceType::Organization {
            store_dir.join("mounted-skills")
        } else {
            bus.membership_plugins_dir().join("mounted-skills")
        };
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;

        let key_trimmed = extension_id_or_slug.trim();
        if key_trimmed.is_empty() {
            return Err(bad_req("请指定要卸载的扩展 ID 或 slug"));
        }

        let rec = ledger
            .extensions
            .iter()
            .find(|r| r.extension_id == key_trimmed || r.slug == key_trimmed)
            .cloned()
            .ok_or_else(|| bad_req(format!("当前工作空间未安装扩展 `{key_trimmed}`")))?;

        let target_pdir: Option<PathBuf> = project_dir_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| project_dir.map(Path::to_path_buf))
            .or_else(|| {
                rec.project_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });
        let effective_scope = match scope.map(str::trim).filter(|s| !s.is_empty()) {
            Some("global") => "global",
            Some("project") => "project",
            _ if rec.scope == "global" => "global",
            _ if rec.scope == "project" => "project",
            _ if target_pdir.as_ref().is_some_and(|p| p.is_dir()) => "project",
            _ => "global",
        };

        let home_dir = std::env::var_os("WPMMCC_AGENT_HOME_DIR")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| bus.profile.data_dir.clone());
        let backups_dir = bus.membership_backups_dir();
        let adapters_override = bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());

        let agents_to_clean = if target_agents.is_empty() {
            rec.target_agents.clone()
        } else {
            target_agents.to_vec()
        };

        let mut removed_paths = Vec::new();
        let mut updated_agents = Vec::new();
        let mut cfgs = read_agent_configs(&agent_cfg_file)?;

        for ag in &agents_to_clean {
            let safe_ag = sanitize_slug(ag)?;
            let mounted_md = plugins_root
                .join(&safe_ag)
                .join(&rec.slug)
                .join("SKILL.md");
            if mounted_md.is_file() {
                fs::remove_file(&mounted_md).map_err(|e| {
                    ext_err(ErrorCode::InternalError, format!("删除挂载 Skill 文件失败: {e}"), "")
                })?;
                removed_paths.push(mounted_md.to_string_lossy().to_string());
                if let Some(parent) = mounted_md.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }

            if matches!(rec.kind.as_str(), "mcp_stdio" | "mcp_http" | "mcp_sse") {
                if let Some(p) = remove_mcp_extension_for_agent(
                    &home_dir,
                    target_pdir.as_deref(),
                    &backups_dir,
                    &safe_ag,
                    &rec.slug,
                    effective_scope,
                    override_opt,
                )
                .map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("从 Agent `{safe_ag}` 卸载 MCP 扩展 `{}` 失败: {e}", rec.slug),
                        "",
                    )
                })? {
                    removed_paths.push(p.to_string_lossy().to_string());
                }
                let mcp_manifest_path = plugins_root.join(&safe_ag).join("mcp_servers.json");
                if mcp_manifest_path.is_file() {
                    let raw = fs::read_to_string(&mcp_manifest_path).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("读取 MCP 挂载清单失败: {e}"), "")
                    })?;
                    let mut root = serde_json::from_str::<Value>(&raw).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("解析 MCP 挂载清单失败: {e}"), "")
                    })?;
                    if let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
                        servers.remove(&rec.slug);
                    }
                    atomic_write_json(&mcp_manifest_path, &root)
                        .map_err(|e| ext_err(ErrorCode::InternalError, format!("更新 MCP 挂载清单失败: {e}"), ""))?;
                }
            } else if rec.kind == "agent_plugin" {
                let plug_manifest = plugins_root
                    .join(&safe_ag)
                    .join("plugins")
                    .join(format!("{}.json", rec.slug));
                let stored_bundle: Option<PluginBundleSpec> = plug_manifest
                    .is_file()
                    .then(|| fs::read_to_string(&plug_manifest).ok())
                    .flatten()
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| serde_json::from_value::<PluginBundleSpec>(v["bundle"].clone()).ok());
                if let Some(bundle) = stored_bundle {
                    let removed = remove_plugin_bundle_for_agent(
                        &safe_ag,
                        effective_scope,
                        &home_dir,
                        target_pdir.as_deref(),
                        &backups_dir,
                        &bundle,
                        override_opt,
                    )
                    .map_err(|e| {
                        ext_err(
                            ErrorCode::InternalError,
                            format!("从 Agent `{safe_ag}` 卸载插件包 `{}` 失败: {e}", rec.slug),
                            "",
                        )
                    })?;
                    for p in removed {
                        removed_paths.push(p.to_string_lossy().to_string());
                    }
                } else if let Some(p) = remove_skill_for_agent(
                    &home_dir,
                    target_pdir.as_deref(),
                    &backups_dir,
                    &safe_ag,
                    &rec.slug,
                    effective_scope,
                    override_opt,
                )
                .map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("从 Agent `{safe_ag}` 卸载插件 Skill `{}` 失败: {e}", rec.slug),
                        "",
                    )
                })? {
                    removed_paths.push(p.to_string_lossy().to_string());
                }
                if plug_manifest.is_file() {
                    fs::remove_file(&plug_manifest).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("删除插件清单失败: {e}"), "")
                    })?;
                    removed_paths.push(plug_manifest.to_string_lossy().to_string());
                }
            } else {
                if let Some(p) = remove_skill_for_agent(
                    &home_dir,
                    target_pdir.as_deref(),
                    &backups_dir,
                    &safe_ag,
                    &rec.slug,
                    effective_scope,
                    override_opt,
                )
                .map_err(|e| {
                    ext_err(
                        ErrorCode::InternalError,
                        format!("从 Agent `{safe_ag}` 卸载 Skill `{}` 失败: {e}", rec.slug),
                        "",
                    )
                })? {
                    removed_paths.push(p.to_string_lossy().to_string());
                }
                let plug_manifest = plugins_root
                    .join(&safe_ag)
                    .join("plugins")
                    .join(format!("{}.json", rec.slug));
                if plug_manifest.is_file() {
                    fs::remove_file(&plug_manifest).map_err(|e| {
                        ext_err(ErrorCode::InternalError, format!("删除插件清单失败: {e}"), "")
                    })?;
                    removed_paths.push(plug_manifest.to_string_lossy().to_string());
                }
            }

            if let Some(cfg) = cfgs.iter_mut().find(|c| c.agent_id == safe_ag) {
                cfg.enabled_plugins.retain(|p| p != &rec.slug);
                if let Ok(mut root_map) =
                    serde_json::from_str::<serde_json::Map<String, Value>>(&cfg.mcp_extra_servers_json)
                {
                    if let Some(servers) = root_map.get_mut("mcpServers").and_then(|v| v.as_object_mut())
                    {
                        servers.remove(&rec.slug);
                    }
                    cfg.mcp_extra_servers_json =
                        serde_json::to_string_pretty(&Value::Object(root_map))
                            .unwrap_or_else(|_| "{}".into());
                }
                cfg.updated_at = Utc::now().to_rfc3339();
            }
            updated_agents.push(safe_ag);
        }

        for mp in &rec.mounted_paths {
            let p = Path::new(mp);
            if p.is_file()
                && (p.starts_with(&plugins_root)
                    || target_pdir.as_ref().is_some_and(|pd| p.starts_with(pd)))
                && (p.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
                    || p.file_name().and_then(|s| s.to_str()) == Some(&format!("{}.mdc", rec.slug))
                    || p.file_name().and_then(|s| s.to_str()) == Some(&format!("{}.json", rec.slug)))
            {
                fs::remove_file(p).map_err(|e| {
                    ext_err(ErrorCode::InternalError, format!("清理扩展文件 `{}` 失败: {e}", p.display()), "")
                })?;
                removed_paths.push(mp.clone());
            }
        }

        if !cfgs.is_empty() {
            atomic_write_json(&agent_cfg_file, &cfgs)
                .map_err(|e| ext_err(ErrorCode::InternalError, format!("保存 Agent 扩展配置失败: {e}"), ""))?;
        }

        ledger
            .extensions
            .retain(|r| r.extension_id != rec.extension_id && r.slug != rec.slug);
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;

        Ok(json!({
            "uninstalled": true,
            "extension_id": rec.extension_id,
            "slug": rec.slug,
            "removed_paths": removed_paths,
            "updated_agents": updated_agents,
        }))
    }

    /// R03 <-> R15 shared revocation helper: cleanly removes org-mounted Skill/MCP/Plugin files and
    /// surgical Agent entries recorded in `WorkspacePartitionStore::installed_extensions` without
    /// deleting unrelated user configs (e.g. `~/.claude.json`), failing closed on error.
    pub fn uninstall_extension_record_for_revocation(
        ext: &Value,
        canonical_ws_root: &Path,
    ) -> Result<(), String> {
        let parsed = serde_json::from_value::<InstalledExtensionRecord>(ext.clone()).ok();
        let raw_slug = parsed
            .as_ref()
            .map(|r| r.slug.clone())
            .or_else(|| ext.get("slug").and_then(|v| v.as_str()).map(str::to_string))
            .or_else(|| {
                ext.get("extension_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.rsplit('/').next().unwrap_or(s).trim_end_matches(".md").to_string())
            })
            .unwrap_or_default();
        let safe_slug = sanitize_slug(&raw_slug).map_err(|e| e.message)?;
        let kind = parsed
            .as_ref()
            .map(|r| r.kind.clone())
            .or_else(|| ext.get("kind").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_else(|| "skill_md".to_string());
        let target_agents: Vec<String> = parsed
            .as_ref()
            .map(|r| r.target_agents.clone())
            .or_else(|| {
                ext.get("target_agents")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
            })
            .unwrap_or_default();
        let mounted_paths: Vec<String> = parsed
            .as_ref()
            .map(|r| r.mounted_paths.clone())
            .or_else(|| {
                ext.get("mounted_paths")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
            })
            .unwrap_or_default();
        let stored_scope = parsed
            .as_ref()
            .map(|r| r.scope.clone())
            .or_else(|| ext.get("scope").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default();
        let target_pdir: Option<PathBuf> = parsed
            .as_ref()
            .and_then(|r| r.project_dir.as_deref())
            .or_else(|| ext.get("project_dir").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let home_dir = dirs::home_dir().unwrap_or_else(|| canonical_ws_root.to_path_buf());
        let backups_dir = std::env::temp_dir().join(format!(
            "wpmmcc-revocation-ext-bk-{}",
            uuid::Uuid::new_v4().simple()
        ));

        let res = (|| -> Result<(), String> {
            for ag in &target_agents {
                let safe_ag = sanitize_slug(ag).map_err(|e| e.message)?;
                let effective_scope = match stored_scope.trim() {
                    "global" => "global",
                    "project" => "project",
                    _ if target_pdir.as_ref().is_some_and(|p| p.is_dir()) => "project",
                    _ => "global",
                };
                if matches!(kind.as_str(), "mcp_stdio" | "mcp_http" | "mcp_sse") {
                    remove_mcp_extension_for_agent(
                        &home_dir,
                        target_pdir.as_deref(),
                        &backups_dir,
                        &safe_ag,
                        &safe_slug,
                        effective_scope,
                        None,
                    )
                    .map_err(|e| {
                        format!("撤权清理 Agent `{safe_ag}` MCP 扩展 `{safe_slug}` 失败: {e}")
                    })?;
                } else {
                    remove_skill_for_agent(
                        &home_dir,
                        target_pdir.as_deref(),
                        &backups_dir,
                        &safe_ag,
                        &safe_slug,
                        effective_scope,
                        None,
                    )
                    .map_err(|e| {
                        format!("撤权清理 Agent `{safe_ag}` Skill `{safe_slug}` 失败: {e}")
                    })?;
                }
            }

            for mp in &mounted_paths {
                let p = Path::new(mp);
                let canon_p = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                let inside_ws =
                    canon_p.starts_with(canonical_ws_root) || p.starts_with(canonical_ws_root);
                if !inside_ws || !p.is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname == "SKILL.md"
                    || fname == format!("{safe_slug}.mdc")
                    || fname == format!("{safe_slug}.json")
                {
                    fs::remove_file(p).map_err(|e| {
                        format!("撤权清理工作空间扩展文件 `{}` 失败: {e}", p.display())
                    })?;
                    if fname == "SKILL.md"
                        && let Some(parent) = p.parent()
                    {
                        let _ = fs::remove_dir(parent);
                    }
                } else if fname == "mcp_servers.json" || fname == ".mcp.json" {
                    let raw = fs::read_to_string(p).map_err(|e| {
                        format!("读取工作空间 MCP 清单 `{}` 失败: {e}", p.display())
                    })?;
                    let mut root: Value = serde_json::from_str(&raw).map_err(|e| {
                        format!("解析工作空间 MCP 清单 `{}` 失败: {e}", p.display())
                    })?;
                    if let Some(servers) = root.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
                        servers.remove(&safe_slug);
                    }
                    let opts = AtomicWriteOptions {
                        symlink_policy: SymlinkPolicy::SandboxNoEscape(
                            canonical_ws_root.to_path_buf(),
                        ),
                        ..Default::default()
                    };
                    let pretty = serde_json::to_vec_pretty(&root).map_err(|e| e.to_string())?;
                    atomic_write_bytes_with_options(p, &pretty, &opts).map_err(|e| {
                        format!("更新工作空间 MCP 清单 `{}` 失败: {e}", p.display())
                    })?;
                }
            }
            Ok(())
        })();
        let _ = fs::remove_dir_all(&backups_dir);
        res
    }

    fn resolve_plugins_root_for_workspace(
        bus: &CommandBus,
        ws: &wpmmcc_protocol::FadeWorkspace,
    ) -> Result<PathBuf, CommandError> {
        if ws.workspace_type == FadeWorkspaceType::Organization {
            Ok(bus.v2_store_dir_for_ws(&ws.workspace_id)?.join("mounted-skills"))
        } else {
            Ok(bus.membership_plugins_dir().join("mounted-skills"))
        }
    }

    fn extension_has_backup(
        plugins_root: &Path,
        backups_dir: &Path,
        rec: &InstalledExtensionRecord,
    ) -> bool {
        let snap_path = plugins_root
            .join(".backups")
            .join(&rec.slug)
            .join("latest.bak.json");
        if snap_path.is_file() {
            return true;
        }
        for ag in &rec.target_agents {
            let ag_bak_dir = backups_dir.join(ag);
            if let Ok(rd) = fs::read_dir(&ag_bak_dir) {
                for entry in rd.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if fname.contains(&rec.slug)
                        || fname.starts_with("SKILL.md.")
                        || fname.contains(".bak")
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Record an externally mounted extension (e.g. Org private MCP/Plugin) into `<plugins_root>/ledger.json`
    /// and sync `partition_state.json`.
    pub fn record_workspace_extension_mount(
        bus: &CommandBus,
        ws: &wpmmcc_protocol::FadeWorkspace,
        record: InstalledExtensionRecord,
    ) -> Result<(), CommandError> {
        let plugins_root = resolve_plugins_root_for_workspace(bus, ws)?;
        fs::create_dir_all(&plugins_root).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("创建扩展挂载根目录失败: {e}"),
                "",
            )
        })?;
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;
        ledger
            .extensions
            .retain(|r| r.extension_id != record.extension_id && r.slug != record.slug);
        ledger.extensions.push(record);
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;
        Ok(())
    }

    /// Wave 2: `skill.installed_list` — reads `<plugins_root>/ledger.json` and returns `InstalledExtensionsListResp`.
    pub async fn handle_installed_extensions_list(
        bus: &CommandBus,
        caller: &CallerContext,
        workspace_id: Option<&str>,
    ) -> Result<Value, CommandError> {
        let reg = bus.load_fade_registry()?;
        let ws_id = workspace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| reg.active_workspace_id.clone());
        let ws = bus.check_workspace_auth(
            &reg,
            &ws_id,
            None,
            FadeAction::ProjectReadMeta,
            caller,
            false,
        )?;
        let plugins_root = resolve_plugins_root_for_workspace(bus, &ws)?;
        let ledger_path = plugins_root.join("ledger.json");
        let ledger = load_extension_ledger(&ledger_path)?;
        let backups_dir = bus.membership_backups_dir();

        let items: Vec<ProtocolInstalledExtensionRecord> = ledger
            .extensions
            .iter()
            .map(|r| ProtocolInstalledExtensionRecord {
                skill_id: r.extension_id.clone(),
                slug: r.slug.clone(),
                name: if r.name.trim().is_empty() {
                    r.slug.clone()
                } else {
                    r.name.clone()
                },
                kind: r.kind.clone(),
                version: r.version.clone(),
                content_sha256: r.content_sha256.clone(),
                scope: if r.scope.trim().is_empty() {
                    "global".to_string()
                } else {
                    r.scope.clone()
                },
                target_agents: r.target_agents.clone(),
                mounted_paths: r.mounted_paths.clone(),
                installed_at: r.installed_at.clone(),
                has_backup: extension_has_backup(&plugins_root, &backups_dir, r),
            })
            .collect();

        let resp = InstalledExtensionsListResp { ok: true, items };
        serde_json::to_value(resp).map_err(|e| ext_err(ErrorCode::InternalError, e.to_string(), ""))
    }

    /// Wave 2: `skill.rollback` — restores prior `.bak` / previous mounted content for `skill_id` across `target_agents`
    /// and updates `ledger.json`.
    pub async fn handle_skill_rollback(
        bus: &CommandBus,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &SkillRollbackReq,
    ) -> Result<Value, CommandError> {
        let ws = bus.enforce_v2_active_workspace_auth(
            caller,
            FadeAction::AgentExtensionInstall,
            None,
        )?;
        let plugins_root = resolve_plugins_root_for_workspace(bus, &ws)?;
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;

        let key = req.skill_id.trim();
        if key.is_empty() {
            return Err(bad_req("skill_id 不能为空"));
        }
        let rec = ledger
            .extensions
            .iter()
            .find(|r| r.extension_id == key || r.slug == key)
            .cloned()
            .ok_or_else(|| bad_req(format!("当前工作空间未安装扩展 `{key}`")))?;

        let target_pdir: Option<PathBuf> = req
            .project_dir_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| project_dir.map(Path::to_path_buf))
            .or_else(|| {
                rec.project_dir
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });

        let filter_agents: std::collections::BTreeSet<String> = req
            .target_agents
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();

        let bak_path = plugins_root
            .join(".backups")
            .join(&rec.slug)
            .join("latest.bak.json");
        let mut restored_paths = Vec::new();
        let mut updated_agents = Vec::new();
        let mut restored_record: Option<InstalledExtensionRecord> = None;

        if bak_path.is_file() {
            let raw = fs::read_to_string(&bak_path).map_err(|e| {
                ext_err(
                    ErrorCode::InternalError,
                    format!("读取扩展回滚快照失败: {e}"),
                    "",
                )
            })?;
            let snap: ExtensionBackupSnapshot = serde_json::from_str(&raw).map_err(|e| {
                ext_err(
                    ErrorCode::CorruptTrustStore,
                    format!("扩展回滚快照损坏: {e}"),
                    "",
                )
            })?;

            for entry in &snap.files {
                if !filter_agents.is_empty()
                    && let Some(ref ag) = entry.agent_id
                    && !filter_agents.contains(ag)
                {
                    continue;
                }
                let p = PathBuf::from(&entry.path);
                match entry.previous_content_b64.as_deref() {
                    Some(b64) => {
                        let bytes = B64.decode(b64.as_bytes()).map_err(|e| {
                            ext_err(
                                ErrorCode::CorruptTrustStore,
                                format!("解码扩展回滚内容失败: {e}"),
                                "",
                            )
                        })?;
                        let opts = if let Some(ref pdir) = target_pdir
                            && p.starts_with(pdir)
                        {
                            let canon_pdir =
                                fs::canonicalize(pdir).unwrap_or_else(|_| pdir.clone());
                            AtomicWriteOptions {
                                symlink_policy: SymlinkPolicy::SandboxNoEscape(canon_pdir),
                                ..Default::default()
                            }
                        } else if p.starts_with(&plugins_root) {
                            AtomicWriteOptions::default()
                        } else {
                            AtomicWriteOptions {
                                symlink_policy: SymlinkPolicy::FollowSymlink,
                                ..Default::default()
                            }
                        };
                        if let Some(parent) = p.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        atomic_write_bytes_with_options(&p, &bytes, &opts).map_err(|e| {
                            ext_err(
                                ErrorCode::InternalError,
                                format!("恢复扩展文件 `{}` 失败: {e}", p.display()),
                                "",
                            )
                        })?;
                        restored_paths.push(entry.path.clone());
                    }
                    None => {
                        if p.is_file() {
                            let _ = fs::remove_file(&p);
                            restored_paths.push(entry.path.clone());
                            if p.file_name().and_then(|s| s.to_str()) == Some("SKILL.md")
                                && let Some(parent) = p.parent()
                            {
                                let _ = fs::remove_dir(parent);
                            }
                        }
                    }
                }
                if let Some(ref ag) = entry.agent_id
                    && !updated_agents.contains(ag)
                {
                    updated_agents.push(ag.clone());
                }
            }
            restored_record = snap.previous_record;
            let _ = fs::remove_file(&bak_path);
        } else {
            // Fallback: check agent-adapters `<backups_dir>/<agent>/*` `.bak` files matching mounted_paths
            let backups_dir = bus.membership_backups_dir();
            let agents_list: Vec<String> = if filter_agents.is_empty() {
                rec.target_agents.clone()
            } else {
                filter_agents.into_iter().collect()
            };
            for ag in &agents_list {
                let ag_bak_dir = backups_dir.join(ag);
                if !ag_bak_dir.is_dir() {
                    continue;
                }
                for mp in &rec.mounted_paths {
                    let target = Path::new(mp);
                    let Some(fname) = target.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let prefix = format!("{fname}.");
                    let mut matching_baks: Vec<PathBuf> = fs::read_dir(&ag_bak_dir)
                        .ok()
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter_map(|e| {
                            let n = e.file_name().to_string_lossy().to_string();
                            if n.starts_with(&prefix) {
                                Some(e.path())
                            } else {
                                None
                            }
                        })
                        .collect();
                    matching_baks.sort();
                    if let Some(latest) = matching_baks.pop() {
                        let bytes = fs::read(&latest).map_err(|e| {
                            ext_err(
                                ErrorCode::InternalError,
                                format!("读取备份文件 `{}` 失败: {e}", latest.display()),
                                "",
                            )
                        })?;
                        atomic_write_bytes(target, &bytes).map_err(|e| {
                            ext_err(
                                ErrorCode::InternalError,
                                format!("恢复备份文件 `{}` 失败: {e}", target.display()),
                                "",
                            )
                        })?;
                        restored_paths.push(mp.clone());
                        if !updated_agents.contains(ag) {
                            updated_agents.push(ag.clone());
                        }
                    }
                }
            }
            if restored_paths.is_empty() {
                return Err(ext_err(
                    ErrorCode::ValidationFailed,
                    format!("扩展 `{}` 没有可用的历史备份快照可供回滚", rec.extension_id),
                    "仅在升级或覆盖已存在配置后才存在可回滚备份。",
                ));
            }
        }

        // Update ledger.json & partition state
        ledger
            .extensions
            .retain(|r| r.extension_id != rec.extension_id && r.slug != rec.slug);
        if let Some(prev_rec) = restored_record.clone() {
            ledger.extensions.push(prev_rec);
        }
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;

        Ok(json!({
            "ok": true,
            "rolled_back": true,
            "skill_id": rec.extension_id,
            "slug": rec.slug,
            "restored_paths": restored_paths,
            "updated_agents": updated_agents,
            "restored_record": restored_record,
        }))
    }

    /// Wave 2: `mcp.custom_mount` — validates custom `mcp_stdio` / `mcp_http` / `mcp_sse` server,
    /// mounts into `target_agents` at `scope` (`"global" | "project"`) with `env_vars` & `headers`,
    /// verifies read-back, and records in `ledger.json`.
    pub async fn handle_custom_mcp_mount(
        bus: &CommandBus,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &CustomMcpMountReq,
    ) -> Result<Value, CommandError> {
        let ws = bus.enforce_v2_active_workspace_auth(
            caller,
            FadeAction::AgentExtensionInstall,
            None,
        )?;
        let store_dir = bus.v2_store_dir_pub()?;
        let agent_cfg_file = store_dir.join("agent-configs.json");

        let safe_slug = sanitize_slug(&req.slug)?;
        let display_name = if req.name.trim().is_empty() {
            safe_slug.clone()
        } else {
            req.name.trim().to_string()
        };
        let norm_kind = match req.transport.trim().to_ascii_lowercase().as_str() {
            "stdio" | "mcp_stdio" => "mcp_stdio",
            "http" | "mcp_http" | "streamable_http" | "streamable-http" => "mcp_http",
            "sse" | "mcp_sse" => "mcp_sse",
            other => {
                return Err(ext_err(
                    ErrorCode::ValidationFailed,
                    format!(
                        "不支持的自定义 MCP 传输协议 `{other}`（仅支持 mcp_stdio / mcp_http / mcp_sse）"
                    ),
                    "请选择 stdio、http 或 sse 传输协议。",
                ));
            }
        };

        let cmd_or_url = req.command_or_url.trim();
        if cmd_or_url.is_empty() {
            return Err(ext_err(
                ErrorCode::ValidationFailed,
                "自定义 MCP 的 command_or_url 不能为空",
                "stdio 模式填写可执行命令，http/sse 模式填写 https:// 或本机回环 URL。",
            ));
        }

        let (spec, canonical_digest_input) = if norm_kind == "mcp_stdio" {
            if has_forbidden_shell_metacharacters(cmd_or_url) {
                return Err(ext_err(
                    ErrorCode::GuardrailSecretDetected,
                    format!("自定义 MCP stdio 命令包含高危 Shell 元字符，已拦截: {cmd_or_url}"),
                    "禁止使用管道、分号、重定向或子命令替换。",
                ));
            }
            for a in &req.args {
                if has_forbidden_shell_metacharacters(a) {
                    return Err(ext_err(
                        ErrorCode::GuardrailSecretDetected,
                        format!("自定义 MCP stdio 参数包含高危 Shell 元字符，已拦截: {a}"),
                        "禁止在参数中使用 Shell 元字符。",
                    ));
                }
            }
            let (cmd_bin, mut parsed_args) = parse_mcp_stdio_command(cmd_or_url, &safe_slug)?;
            parsed_args.extend(req.args.iter().cloned());
            inject_postgres_url_arg_if_needed(
                &safe_slug,
                &safe_slug,
                &mut parsed_args,
                &req.env_vars,
            )?;
            inject_docker_run_env_flags_if_needed(&cmd_bin, &mut parsed_args, &req.env_vars)?;
            let spec = McpExtensionSpec {
                transport: "stdio".to_string(),
                command: Some(cmd_bin),
                args: parsed_args,
                url: None,
                env: req.env_vars.clone(),
                headers: req.headers.clone(),
            };
            let digest_in = serde_json::to_string(&spec).unwrap_or_default();
            (spec, digest_in)
        } else {
            let lower = cmd_or_url.to_ascii_lowercase();
            let is_loopback = lower.starts_with("http://127.0.0.1")
                || lower.starts_with("http://localhost")
                || lower.starts_with("http://[::1]");
            if !lower.starts_with("https://") && !is_loopback {
                return Err(ext_err(
                    ErrorCode::ValidationFailed,
                    format!(
                        "自定义 MCP {} 端点必须使用 HTTPS（本机回环开发调试除外）: {cmd_or_url}",
                        norm_kind
                    ),
                    "请提供合法的 https:// 或 http://127.0.0.1 / http://localhost 地址。",
                ));
            }
            let transport = if norm_kind == "mcp_sse" {
                "sse"
            } else {
                "http"
            };
            let spec = McpExtensionSpec {
                transport: transport.to_string(),
                command: None,
                args: Vec::new(),
                url: Some(cmd_or_url.to_string()),
                env: req.env_vars.clone(),
                headers: req.headers.clone(),
            };
            let digest_in = serde_json::to_string(&spec).unwrap_or_default();
            (spec, digest_in)
        };

        let target_pdir: Option<PathBuf> = req
            .project_dir_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| project_dir.map(Path::to_path_buf));
        let effective_scope = if req.scope.trim().eq_ignore_ascii_case("project") {
            if target_pdir.is_none() {
                return Err(bad_req("project 级 MCP 挂载需要提供项目目录"));
            }
            "project"
        } else {
            "global"
        };

        let agents: Vec<String> = if req.target_agents.is_empty() {
            vec!["claude-code".to_string()]
        } else {
            req.target_agents.clone()
        };

        let home_dir = std::env::var_os("WPMMCC_AGENT_HOME_DIR")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| bus.profile.data_dir.clone());
        let backups_dir = bus.membership_backups_dir();
        let adapters_override = bus.profile.resolve_registry_asset("agent-adapters.json");
        let override_opt = adapters_override.is_file().then_some(adapters_override.as_path());

        let plugins_root = resolve_plugins_root_for_workspace(bus, &ws)?;
        fs::create_dir_all(&plugins_root).map_err(|e| {
            ext_err(
                ErrorCode::InternalError,
                format!("创建扩展挂载根目录失败: {e}"),
                "",
            )
        })?;
        let ledger_path = plugins_root.join("ledger.json");
        let mut ledger = load_extension_ledger(&ledger_path)?;
        let existing_rec = ledger
            .extensions
            .iter()
            .find(|r| r.slug == safe_slug)
            .cloned();

        let mut mounted_paths = Vec::new();
        let mut updated_agents = Vec::new();
        let mut verifications = Vec::new();
        let mut backup_entries: Vec<ExtensionBackupEntry> = Vec::new();
        let mut cfgs = read_agent_configs(&agent_cfg_file)?;

        for ag in &agents {
            let safe_ag = sanitize_slug(ag)?;
            let before_bks: std::collections::BTreeSet<String> = fs::read_dir(backups_dir.join(&safe_ag))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();

            let written_mcp = install_mcp_extension_typed(
                &home_dir,
                target_pdir.as_deref(),
                &backups_dir,
                &safe_ag,
                &safe_slug,
                &spec,
                effective_scope,
                override_opt,
            )
            .map_err(|e| {
                ext_err(
                    ErrorCode::InternalError,
                    format!("挂载自定义 MCP `{safe_slug}` 到 Agent `{safe_ag}` 失败: {e}"),
                    "",
                )
            })?;

            // Capture backup content if an existing config file was updated
            let prefix = written_mcp
                .file_name()
                .map(|f| format!("{}.", f.to_string_lossy()))
                .unwrap_or_default();
            let mut created_baks: Vec<PathBuf> = fs::read_dir(backups_dir.join(&safe_ag))
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !before_bks.contains(&name) && !prefix.is_empty() && name.starts_with(&prefix) {
                        Some(e.path())
                    } else {
                        None
                    }
                })
                .collect();
            created_baks.sort();
            let prev_b64 = created_baks
                .pop()
                .and_then(|p| fs::read(p).ok())
                .map(|b| B64.encode(b));
            backup_entries.push(ExtensionBackupEntry {
                path: written_mcp.to_string_lossy().to_string(),
                agent_id: Some(safe_ag.clone()),
                previous_content_b64: prev_b64,
            });

            let ver_msg = verify_agent_recognizes_extension(
                &home_dir,
                target_pdir.as_deref(),
                &safe_ag,
                norm_kind,
                &safe_slug,
                effective_scope,
                override_opt,
            )
            .map_err(|e| {
                ext_err(
                    ErrorCode::EnvUnavailable,
                    format!("目标 Agent `{safe_ag}` 未能识别已挂载的自定义 MCP `{safe_slug}`: {e}"),
                    "",
                )
            })?;
            verifications.push(json!({ "agent_id": safe_ag, "detail": ver_msg }));
            mounted_paths.push(written_mcp.to_string_lossy().to_string());

            if let Some(cfg) = cfgs.iter_mut().find(|c| c.agent_id == safe_ag) {
                cfg.mcp_enabled = true;
                if !cfg.enabled_plugins.contains(&safe_slug) {
                    cfg.enabled_plugins.push(safe_slug.clone());
                }
                cfg.updated_at = Utc::now().to_rfc3339();
            }
            updated_agents.push(safe_ag);
        }

        if !cfgs.is_empty() {
            let _ = atomic_write_json(&agent_cfg_file, &cfgs);
        }

        let now = Utc::now().to_rfc3339();
        let digest = sha256_hex(canonical_digest_input.as_bytes());
        let ext_id = format!("custom_mcp_{safe_slug}");

        if existing_rec.is_some()
            || backup_entries.iter().any(|b| b.previous_content_b64.is_some())
        {
            let bak_snap = ExtensionBackupSnapshot {
                extension_id: ext_id.clone(),
                slug: safe_slug.clone(),
                previous_record: existing_rec,
                created_at: now.clone(),
                files: backup_entries,
            };
            let bak_path = plugins_root
                .join(".backups")
                .join(&safe_slug)
                .join("latest.bak.json");
            let _ = write_json_0600(&bak_path, &bak_snap);
        }

        let record = InstalledExtensionRecord {
            extension_id: ext_id.clone(),
            slug: safe_slug.clone(),
            name: display_name,
            kind: norm_kind.to_string(),
            version: format!("custom:{}", &digest[..12]),
            content_sha256: digest.clone(),
            target_agents: updated_agents.clone(),
            mounted_paths: mounted_paths.clone(),
            scope: effective_scope.to_string(),
            project_dir: target_pdir.as_ref().map(|p| p.to_string_lossy().to_string()),
            installed_at: now,
        };
        ledger
            .extensions
            .retain(|r| r.extension_id != record.extension_id && r.slug != record.slug);
        ledger.extensions.push(record.clone());
        write_json_0600(&ledger_path, &ledger)?;
        sync_partition_installed_extensions(bus, &ws.workspace_id, &ledger.extensions)?;

        Ok(json!({
            "ok": true,
            "mounted": true,
            "skill_id": ext_id,
            "slug": safe_slug,
            "kind": norm_kind,
            "scope": effective_scope,
            "content_sha256": digest,
            "target_agents": updated_agents,
            "mounted_paths": mounted_paths,
            "verifications": verifications,
            "extension": record,
        }))
    }
}

#[allow(unused_imports)]
pub use r15_lifecycle::{
    InstalledExtensionLedger, InstalledExtensionRecord, handle_custom_mcp_mount,
    handle_installed_extensions_list, handle_skill_install_or_upgrade,
    handle_skill_install_or_upgrade_for_workspace, handle_skill_install_or_upgrade_with_opts,
    handle_skill_rollback, handle_skill_uninstall, record_workspace_extension_mount,
    uninstall_extension_record_for_revocation,
};

#[cfg(test)]
mod tests {
    use super::*;
    use r15_lifecycle::resolve_verified_extension_payload;
    use crate::profile::ProfileConfig;
    use axum::{Router, http::StatusCode, routing::get};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    #[tokio::test]
    async fn r15_real_http_extension_install_upgrade_uninstall_and_html_rejection() {
        let skill_v1 = "---\nname: demo-skill\ndescription: v1\n---\n# Demo Skill v1\n".to_string();
        let skill_v2 = "---\nname: demo-skill\ndescription: v2\n---\n# Demo Skill v2\n".to_string();
        let version_flag = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(1));
        let vf = version_flag.clone();

        let app = Router::new()
            .route(
                "/skill.md",
                get(move || {
                    let vf = vf.clone();
                    let s1 = skill_v1.clone();
                    let s2 = skill_v2.clone();
                    async move {
                        if vf.load(std::sync::atomic::Ordering::SeqCst) == 1 {
                            (StatusCode::OK, s1)
                        } else {
                            (StatusCode::OK, s2)
                        }
                    }
                }),
            )
            .route(
                "/html-error",
                get(|| async { (StatusCode::OK, "<!DOCTYPE html><html><body>404 Not Found</body></html>") }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = std::env::temp_dir().join(format!("wpmmcc-r15-{}", Uuid::new_v4().simple()));
        let prof = ProfileConfig::resolve_with_home(&tmp, Some("r15test"));
        let bus = CommandBus::new(prof);
        let proj_dir = tmp.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();

        // 1. HTML error page from upstream MUST fail closed!
        let html_item = SkillCatalogItem {
            id: "sk_html_bad".into(),
            slug: "html-bad".into(),
            name: "Bad HTML".into(),
            kind: "skill_md".into(),
            source_tier: "official_vendor".into(),
            primary_category: "ai-agents".into(),
            subcategory: "test".into(),
            category_id: "test".into(),
            category_name: "Test".into(),
            publisher: "Test".into(),
            url: format!("http://127.0.0.1:{}/html-error", addr.port()),
            description: "Bad".into(),
            install_cmd: "SKILL.md".into(),
            skill_markdown: String::new(),
            compatible_agents: vec!["antigravity".into()],
            content_sha256: String::new(),
            lifecycle_state: "active".into(),
            can_publish: true,
            tags: Vec::new(),
            license: String::new(),
            version: String::new(),
            required_env_keys: Vec::new(),
            default_args: Vec::new(),
            plugin_manifest_json: None,
            ..Default::default()
        };
        let html_res = resolve_verified_extension_payload(&html_item, "skill_md", None, &tmp).await;
        assert!(html_res.is_err(), "HTML error page MUST fail closed");

        // 2. Real HTTP fetch (without inline override!) -> install -> upgrade -> ledger & partition_state check -> uninstall!
        let url_v1 = format!("http://127.0.0.1:{}/skill.md", addr.port());
        let res1 = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            &url_v1,
            &["antigravity".into()],
            None,
            None,
            Some("project"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(res1["can_publish"], true);
        assert!(res1["upstream_source"].as_str().unwrap().contains("upstream_https:"));
        let sha1 = res1["content_sha256"].as_str().unwrap().to_string();
        let proj_skill = proj_dir.join(".agents/skills/skill/SKILL.md");
        assert!(proj_skill.is_file());
        assert!(fs::read_to_string(&proj_skill).unwrap().contains("Demo Skill v1"));

        // Partition state `installed_extensions` must record the installed extension!
        let part = bus.load_workspace_partition("personal").unwrap();
        assert_eq!(part.installed_extensions.len(), 1);
        assert_eq!(part.installed_extensions[0]["slug"], "skill");
        assert_eq!(part.installed_extensions[0]["content_sha256"], sha1);

        // Upgrade to v2 via real HTTP fetch!
        version_flag.store(2, std::sync::atomic::Ordering::SeqCst);
        let res2 = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            &url_v1,
            &["antigravity".into()],
            None,
            None,
            Some("project"),
            true,
        )
        .await
        .unwrap();
        assert_eq!(res2["upgraded"], true);
        assert_eq!(res2["previous_sha256"], sha1);
        assert_ne!(res2["content_sha256"], sha1);
        assert!(fs::read_to_string(&proj_skill).unwrap().contains("Demo Skill v2"));

        // Uninstall cleanly
        let uninst = handle_skill_uninstall(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            "skill",
            &["antigravity".into()],
            None,
            Some("project"),
        )
        .await
        .unwrap();
        assert_eq!(uninst["uninstalled"], true);
        assert!(!proj_skill.exists());
        let part_after = bus.load_workspace_partition("personal").unwrap();
        assert!(part_after.installed_extensions.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn r15_multi_agent_rollback_and_revocation_cleanup_preserve_user_configs() {
        let tmp = std::env::temp_dir().join(format!("wpmmcc-r15-rb-{}", Uuid::new_v4().simple()));
        let home = tmp.join("home");
        let proj_dir = tmp.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj_dir).unwrap();

        let prof = ProfileConfig::resolve_with_home(&home, Some("r15rb"));
        let bus = CommandBus::new(prof);
        let proj_skill_existing = proj_dir.join(".agents/skills/demo-rb/SKILL.md");
        fs::create_dir_all(proj_skill_existing.parent().unwrap()).unwrap();
        fs::write(&proj_skill_existing, "# Original User Skill\n").unwrap();

        // Agent 1 (`antigravity`) writes project skill, Agent 2 (`nonexistent-agent`) fails -> MUST restore Agent 1!
        let err = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            "demo-rb",
            &["antigravity".into(), "nonexistent-agent".into()],
            Some("---\nname: demo-rb\ndescription: rollback\n---\n# Replaced Content\n"),
            None,
            Some("project"),
            false,
        )
        .await
        .expect_err("second invalid agent must fail and trigger rollback");
        assert!(err.message.contains("nonexistent-agent") || err.message.contains("未知"));
        assert_eq!(
            fs::read_to_string(&proj_skill_existing).unwrap(),
            "# Original User Skill\n",
            "agent 1 project skill must be atomically restored on agent 2 failure"
        );

        // Now install cleanly on antigravity + verify scope/project_dir persisted + uninstall via revocation helper
        let ok = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj_dir),
            "demo-rb",
            &["antigravity".into()],
            Some("---\nname: demo-rb\ndescription: ok\n---\n# Installed Skill\n"),
            None,
            Some("project"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(ok["extension"]["scope"], "project");
        assert_eq!(
            ok["extension"]["project_dir"].as_str().unwrap(),
            proj_dir.to_string_lossy().as_ref()
        );
        assert!(fs::read_to_string(&proj_skill_existing).unwrap().contains("Installed Skill"));

        // Also test revocation helper removes project skill & workspace mounted-skills while keeping unrelated files
        let keep_file = proj_dir.join(".agents/skills/keep-other/SKILL.md");
        fs::create_dir_all(keep_file.parent().unwrap()).unwrap();
        fs::write(&keep_file, "# Keep Me\n").unwrap();
        let ws_root = fs::canonicalize(bus.membership_plugins_dir()).unwrap();
        uninstall_extension_record_for_revocation(&ok["extension"], &ws_root).unwrap();
        assert!(!proj_skill_existing.exists());
        assert!(keep_file.is_file());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn wave2_extensions_list_custom_mcp_mount_skill_rollback_plugin_bundle_and_pinned_sha() {
        // 1. No "(Mock)" header in rendered official skill markdown
        let built_in = load_catalog().unwrap();
        let rendered = skill_markdown(&built_in.skills[0]);
        assert!(!rendered.contains("(Mock)"), "must remove Mock label from skill markdown");

        // 2. Quoted shlex::split parsing + shell metacharacter blocking
        let (bin, args) = r15_lifecycle::parse_mcp_stdio_command(
            r#"npx -y "@scope/my mcp" --flag "hello world""#,
            "demo",
        )
        .unwrap();
        assert_eq!(bin, "npx");
        assert_eq!(args, vec!["-y", "@scope/my mcp", "--flag", "hello world"]);
        assert!(
            r15_lifecycle::parse_mcp_stdio_command("npx demo | sh", "demo").is_err(),
            "shell metacharacters must fail closed"
        );

        // 3. Content-pinned SHA-256 verification on inline snapshot payload
        let good_md = "---\nname: pinned-skill\ndescription: pinned\n---\n# Pinned Skill\n";
        let good_sha = r15_lifecycle::sha256_hex(good_md.as_bytes());
        let mut pinned_item = SkillCatalogItem {
            id: "sk_pinned_1".into(),
            slug: "pinned-skill".into(),
            name: "Pinned Skill".into(),
            kind: "skill_md".into(),
            source_tier: "official_vendor".into(),
            primary_category: "ai-agents".into(),
            subcategory: "test".into(),
            category_id: "test".into(),
            category_name: "Test".into(),
            publisher: "WPMMCC".into(),
            url: "https://example.invalid/SKILL.md".into(),
            description: "Pinned".into(),
            install_cmd: "SKILL.md".into(),
            skill_markdown: good_md.into(),
            compatible_agents: vec!["claude-code".into()],
            content_sha256: good_sha,
            lifecycle_state: "active".into(),
            can_publish: true,
            tags: vec![],
            license: "MIT".into(),
            version: "1.0.0".into(),
            required_env_keys: vec![],
            default_args: vec![],
            plugin_manifest_json: None,
            ..Default::default()
        };
        let tmp = std::env::temp_dir().join(format!("wpmmcc-w2-ext-{}", Uuid::new_v4().simple()));
        let home = tmp.join("home");
        let proj = tmp.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let (resolved_body, src) =
            resolve_verified_extension_payload(&pinned_item, "skill_md", None, &home)
                .await
                .unwrap();
        assert_eq!(resolved_body, good_md);
        assert_eq!(src, "signed_snapshot_inline");

        pinned_item.content_sha256 = "0".repeat(64);
        let bad_sha =
            resolve_verified_extension_payload(&pinned_item, "skill_md", None, &home).await;
        assert!(bad_sha.is_err(), "mismatched content_sha256 must fail closed");

        let prof = ProfileConfig::resolve_with_home(&home, Some("w2ext"));
        let bus = CommandBus::new_test_unlocked(prof);

        // 4. CustomMcpMount: rejects shell metacharacters and non-HTTPS remote URLs
        let bad_stdio = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                wpmmcc_protocol::CommandRequest::CustomMcpMount {
                    req: CustomMcpMountReq {
                        name: "Evil Stdio".into(),
                        slug: "evil-stdio".into(),
                        transport: "mcp_stdio".into(),
                        command_or_url: "npx demo; rm -rf /".into(),
                        args: vec![],
                        env_vars: BTreeMap::new(),
                        headers: BTreeMap::new(),
                        scope: "project".into(),
                        target_agents: vec!["claude-code".into()],
                        project_dir_override: None,
                    },
                },
            )
            .await;
        assert!(!bad_stdio.ok);

        let bad_http = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                wpmmcc_protocol::CommandRequest::CustomMcpMount {
                    req: CustomMcpMountReq {
                        name: "Plaintext Remote".into(),
                        slug: "plain-http".into(),
                        transport: "mcp_sse".into(),
                        command_or_url: "http://remote.example.invalid/sse".into(),
                        args: vec![],
                        env_vars: BTreeMap::new(),
                        headers: BTreeMap::new(),
                        scope: "project".into(),
                        target_agents: vec!["claude-code".into()],
                        project_dir_override: None,
                    },
                },
            )
            .await;
        assert!(!bad_http.ok);

        // Valid CustomMcpMount (mcp_sse with headers at project scope -> writes .mcp.json + records ledger)
        let ok_mcp = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                wpmmcc_protocol::CommandRequest::CustomMcpMount {
                    req: CustomMcpMountReq {
                        name: "Custom SSE Server".into(),
                        slug: "custom-sse-srv".into(),
                        transport: "mcp_sse".into(),
                        command_or_url: "https://mcp.example.invalid/sse".into(),
                        args: vec![],
                        env_vars: BTreeMap::new(),
                        headers: BTreeMap::from([("Authorization".into(), "Bearer tok_1".into())]),
                        scope: "project".into(),
                        target_agents: vec!["claude-code".into()],
                        project_dir_override: None,
                    },
                },
            )
            .await;
        assert!(ok_mcp.ok, "{:?}", ok_mcp.error);
        let mcp_json_raw = fs::read_to_string(proj.join(".mcp.json")).unwrap();
        assert!(mcp_json_raw.contains("custom-sse-srv"));
        assert!(mcp_json_raw.contains("https://mcp.example.invalid/sse"));

        // 5. Skill install -> upgrade (creates backup) -> InstalledExtensionsList (`has_backup: true`) -> SkillRollback
        let v1_md = "---\nname: rollback-demo\ndescription: v1\n---\n# Version 1 Content\n";
        let v2_md = "---\nname: rollback-demo\ndescription: v2\n---\n# Version 2 Content\n";
        let inst1 = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj),
            "rollback-demo",
            &["claude-code".into()],
            Some(v1_md),
            None,
            Some("project"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(inst1["can_publish"], true);
        let inst2 = handle_skill_install_or_upgrade(
            &bus,
            &CallerContext::HumanUi,
            Some(&proj),
            "rollback-demo",
            &["claude-code".into()],
            Some(v2_md),
            None,
            Some("project"),
            true,
        )
        .await
        .unwrap();
        assert_eq!(inst2["upgraded"], true);
        let skill_path = proj.join(".claude/skills/rollback-demo/SKILL.md");
        assert!(fs::read_to_string(&skill_path).unwrap().contains("Version 2 Content"));

        let ext_list = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                wpmmcc_protocol::CommandRequest::InstalledExtensionsList { workspace_id: None },
            )
            .await;
        assert!(ext_list.ok, "{:?}", ext_list.error);
        let ext_items = ext_list.data.unwrap()["items"].as_array().unwrap().clone();
        assert!(ext_items.iter().any(|i| i["slug"] == "custom-sse-srv"));
        let rb_item = ext_items.iter().find(|i| i["slug"] == "rollback-demo").unwrap();
        assert_eq!(rb_item["has_backup"], true);

        let rb_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                wpmmcc_protocol::CommandRequest::SkillRollback {
                    req: SkillRollbackReq {
                        skill_id: "rollback-demo".into(),
                        scope: "project".into(),
                        target_agents: vec!["claude-code".into()],
                        project_dir_override: None,
                    },
                },
            )
            .await;
        assert!(rb_res.ok, "{:?}", rb_res.error);
        assert_eq!(rb_res.data.unwrap()["rolled_back"], true);
        assert!(
            fs::read_to_string(&skill_path).unwrap().contains("Version 1 Content"),
            "SkillRollback must restore v1 content on disk"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn postgres_mcp_injects_postgres_url_into_stdio_args_cleanly() {
        let mut args = vec!["-y".to_string(), "@modelcontextprotocol/server-postgres".to_string()];
        let env = BTreeMap::from([(
            "POSTGRES_URL".to_string(),
            "postgresql://alice:secret@db.internal:5432/prod".to_string(),
        )]);
        r15_lifecycle::inject_postgres_url_arg_if_needed(
            "mcp_official_postgres",
            "postgres-mcp",
            &mut args,
            &env,
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "-y",
                "@modelcontextprotocol/server-postgres",
                "postgresql://alice:secret@db.internal:5432/prod"
            ]
        );

        // Replaces hardcoded placeholder `postgresql://localhost/mydb` when POSTGRES_URL supplied
        let mut ph_args = vec![
            "-y".to_string(),
            "@modelcontextprotocol/server-postgres".to_string(),
            "postgresql://localhost/mydb".to_string(),
        ];
        r15_lifecycle::inject_postgres_url_arg_if_needed(
            "mcp_official_postgres",
            "postgres-mcp",
            &mut ph_args,
            &env,
        )
        .unwrap();
        assert_eq!(
            ph_args[2],
            "postgresql://alice:secret@db.internal:5432/prod"
        );

        // Rejects shell metacharacters fail-closed
        let bad_env = BTreeMap::from([(
            "POSTGRES_URL".to_string(),
            "postgresql://localhost/db; rm -rf /".to_string(),
        )]);
        let mut bad_args = vec!["-y".to_string(), "@modelcontextprotocol/server-postgres".to_string()];
        assert!(
            r15_lifecycle::inject_postgres_url_arg_if_needed(
                "mcp_official_postgres",
                "postgres-mcp",
                &mut bad_args,
                &bad_env,
            )
            .is_err()
        );
    }

    #[test]
    fn candidate_raw_urls_probes_subdir_plugin_and_gemini_extension_manifests() {
        let subdir_plugin_urls = r15_lifecycle::candidate_raw_urls(
            "https://github.com/anthropics/claude-plugins-official/tree/main/plugins/code-review",
            "code-review",
            "agent_plugin",
        );
        assert_eq!(
            subdir_plugin_urls,
            vec![
                "https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/code-review/.claude-plugin/plugin.json",
                "https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/code-review/plugin.json",
                "https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/code-review/gemini-extension.json",
                "https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/code-review/SKILL.md",
                "https://raw.githubusercontent.com/anthropics/claude-plugins-official/main/plugins/code-review/README.md",
            ]
        );

        let subdir_skill_urls = r15_lifecycle::candidate_raw_urls(
            "https://github.com/anthropics/skills/tree/main/skills/docx",
            "docx",
            "skill_md",
        );
        assert_eq!(
            subdir_skill_urls,
            vec![
                "https://raw.githubusercontent.com/anthropics/skills/main/skills/docx/SKILL.md",
                "https://raw.githubusercontent.com/anthropics/skills/main/skills/docx/README.md",
            ]
        );

        let branch_root_plugin_urls = r15_lifecycle::candidate_raw_urls(
            "https://github.com/gemini-cli-extensions/nanobanana/tree/release",
            "nanobanana",
            "agent_plugin",
        );
        assert_eq!(
            branch_root_plugin_urls,
            vec![
                "https://raw.githubusercontent.com/gemini-cli-extensions/nanobanana/release/.claude-plugin/plugin.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/nanobanana/release/plugin.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/nanobanana/release/gemini-extension.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/nanobanana/release/README.md",
            ]
        );

        let repo_root_plugin_urls = r15_lifecycle::candidate_raw_urls(
            "https://github.com/gemini-cli-extensions/cloud-run",
            "cloud-run",
            "agent_plugin",
        );
        assert_eq!(
            repo_root_plugin_urls,
            vec![
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/main/.claude-plugin/plugin.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/main/plugin.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/main/gemini-extension.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/main/README.md",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/master/.claude-plugin/plugin.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/master/plugin.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/master/gemini-extension.json",
                "https://raw.githubusercontent.com/gemini-cli-extensions/cloud-run/master/README.md",
            ]
        );

        let repo_root_skill_urls = r15_lifecycle::candidate_raw_urls(
            "https://github.com/example/legacy-skills",
            "pdf-helper",
            "skill_md",
        );
        assert_eq!(
            repo_root_skill_urls,
            vec![
                "https://raw.githubusercontent.com/example/legacy-skills/main/skills/pdf-helper/SKILL.md",
                "https://raw.githubusercontent.com/example/legacy-skills/main/SKILL.md",
                "https://raw.githubusercontent.com/example/legacy-skills/main/README.md",
                "https://raw.githubusercontent.com/example/legacy-skills/master/skills/pdf-helper/SKILL.md",
                "https://raw.githubusercontent.com/example/legacy-skills/master/SKILL.md",
                "https://raw.githubusercontent.com/example/legacy-skills/master/README.md",
            ]
        );
    }

    #[test]
    fn build_plugin_bundle_parses_gemini_extension_and_claude_plugin_manifests() {
        let base_item = SkillCatalogItem {
            id: "plg_gemini_cloud_run".into(),
            slug: "cloud-run".into(),
            name: "Fallback Name".into(),
            kind: "agent_plugin".into(),
            url: "https://github.com/gemini-cli-extensions/cloud-run".into(),
            description: "Fallback Description".into(),
            version: "0.1.0".into(),
            ..Default::default()
        };

        // 1. Gemini CLI Extension manifest (`gemini-extension.json`) with stdio + httpUrl MCP servers
        let gemini_manifest = r#"{
            "name": "google-cloud-run",
            "version": "1.4.2",
            "description": "Deploy and inspect Google Cloud Run services from Gemini CLI",
            "contextFileName": "GEMINI.md",
            "mcpServers": {
                "cloud-run": {
                    "command": "npx",
                    "args": ["-y", "@google-cloud/cloud-run-mcp"],
                    "env": { "GOOGLE_CLOUD_PROJECT": "demo-proj" }
                },
                "cloud-docs": {
                    "httpUrl": "https://docs.cloud.google.com/mcp",
                    "headers": { "X-Client": "wpmmcc" }
                }
            }
        }"#;
        let gemini_bundle =
            r15_lifecycle::build_plugin_bundle_for_item(&base_item, "cloud-run", gemini_manifest);
        assert_eq!(gemini_bundle.plugin_id, "plg_gemini_cloud_run");
        assert_eq!(gemini_bundle.slug, "cloud-run");
        assert_eq!(gemini_bundle.name, "google-cloud-run");
        assert_eq!(gemini_bundle.version, "1.4.2");
        assert_eq!(
            gemini_bundle.description,
            "Deploy and inspect Google Cloud Run services from Gemini CLI"
        );
        assert!(
            gemini_bundle.skills.is_empty(),
            "Gemini extension manifest must NOT fall back to dummy raw-JSON skill"
        );
        assert_eq!(gemini_bundle.mcp_servers.len(), 2);
        let stdio_srv = gemini_bundle.mcp_servers.get("cloud-run").unwrap();
        assert_eq!(stdio_srv.transport, "stdio");
        assert_eq!(stdio_srv.command.as_deref(), Some("npx"));
        assert_eq!(stdio_srv.args, vec!["-y", "@google-cloud/cloud-run-mcp"]);
        assert_eq!(
            stdio_srv.env.get("GOOGLE_CLOUD_PROJECT").map(String::as_str),
            Some("demo-proj")
        );
        let http_srv = gemini_bundle.mcp_servers.get("cloud-docs").unwrap();
        assert_eq!(http_srv.transport, "http");
        assert_eq!(http_srv.url.as_deref(), Some("https://docs.cloud.google.com/mcp"));
        assert_eq!(http_srv.headers.get("X-Client").map(String::as_str), Some("wpmmcc"));

        // 2. Real Anthropic Claude Code plugin manifest (`.claude-plugin/plugin.json`)
        let claude_item = SkillCatalogItem {
            id: "plg_claude_github".into(),
            slug: "claude-github".into(),
            name: "Fallback Claude".into(),
            kind: "agent_plugin".into(),
            url: "https://github.com/anthropics/claude-plugins-official/tree/main/plugins/github".into(),
            description: "Fallback".into(),
            ..Default::default()
        };
        let claude_manifest = r##"{
            "name": "github-official",
            "version": "2.3.0",
            "description": "Official GitHub plugin for Claude Code",
            "mcpServers": {
                "github": {
                    "url": "https://api.githubcopilot.com/mcp/",
                    "headers": { "Authorization": "Bearer ${GITHUB_TOKEN}" }
                }
            },
            "skills": [
                { "slug": "pr-review", "markdown": "# PR Review\nCheck tests and security." }
            ],
            "commands": [
                { "name": "/triage", "markdown": "# Triage\nLabel incoming issues." }
            ],
            "rules": "Always verify CI status before approving."
        }"##;
        let claude_bundle = r15_lifecycle::build_plugin_bundle_for_item(
            &claude_item,
            "claude-github",
            claude_manifest,
        );
        assert_eq!(claude_bundle.name, "github-official");
        assert_eq!(claude_bundle.version, "2.3.0");
        assert_eq!(claude_bundle.description, "Official GitHub plugin for Claude Code");
        assert_eq!(claude_bundle.mcp_servers.len(), 1);
        let gh_srv = claude_bundle.mcp_servers.get("github").unwrap();
        assert_eq!(gh_srv.transport, "http");
        assert_eq!(gh_srv.url.as_deref(), Some("https://api.githubcopilot.com/mcp/"));
        assert_eq!(claude_bundle.skills.len(), 1);
        assert_eq!(claude_bundle.skills[0].slug, "pr-review");
        assert_eq!(claude_bundle.slash_commands.len(), 1);
        assert_eq!(claude_bundle.slash_commands[0].name, "triage");
        assert_eq!(
            claude_bundle.rules_markdown.as_deref(),
            Some("Always verify CI status before approving.")
        );
    }

    #[test]
    fn docker_run_mcp_stdio_injects_env_key_flags_without_secret_values_in_args() {
        let mut args = vec![
            "run".to_string(),
            "-i".to_string(),
            "--rm".to_string(),
            "ghcr.io/github/github-mcp-server".to_string(),
        ];
        let env = BTreeMap::from([
            (
                "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
                "ghp_super_secret_token_999".to_string(),
            ),
            ("GITHUB_HOST".to_string(), "github.enterprise.local".to_string()),
            ("EMPTY_SKIPPED".to_string(), "   ".to_string()),
        ]);

        r15_lifecycle::inject_docker_run_env_flags_if_needed("/usr/local/bin/docker", &mut args, &env)
            .unwrap();
        assert_eq!(
            args,
            vec![
                "run",
                "-e",
                "GITHUB_HOST",
                "-e",
                "GITHUB_PERSONAL_ACCESS_TOKEN",
                "-i",
                "--rm",
                "ghcr.io/github/github-mcp-server",
            ]
        );
        assert!(
            !args.iter().any(|a| a.contains("ghp_super_secret_token_999")),
            "secret values must NEVER be injected into docker run cmd_args"
        );

        // Idempotent & respects existing -e / --env / --env= flags (including podman.exe)
        let mut podman_args = vec![
            "run".to_string(),
            "-i".to_string(),
            "--env=GITHUB_HOST".to_string(),
            "-e".to_string(),
            "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
            "ghcr.io/github/github-mcp-server".to_string(),
        ];
        let before = podman_args.clone();
        r15_lifecycle::inject_docker_run_env_flags_if_needed(
            r"C:\Program Files\Podman\Podman.EXE",
            &mut podman_args,
            &env,
        )
        .unwrap();
        assert_eq!(podman_args, before);

        // Non-docker commands or non-run subcommands are untouched
        let mut npx_args = vec!["run".to_string(), "-i".to_string(), "demo".to_string()];
        let npx_before = npx_args.clone();
        r15_lifecycle::inject_docker_run_env_flags_if_needed("npx", &mut npx_args, &env).unwrap();
        assert_eq!(npx_args, npx_before);

        let mut exec_args = vec!["exec".to_string(), "-i".to_string(), "cid".to_string()];
        let exec_before = exec_args.clone();
        r15_lifecycle::inject_docker_run_env_flags_if_needed("docker", &mut exec_args, &env)
            .unwrap();
        assert_eq!(exec_args, exec_before);

        // Rejects invalid shell metacharacters in env var key fail-closed
        let bad_env = BTreeMap::from([("BAD;KEY".to_string(), "val".to_string())]);
        let mut bad_args = vec!["run".to_string(), "-i".to_string(), "img".to_string()];
        assert!(
            r15_lifecycle::inject_docker_run_env_flags_if_needed("docker", &mut bad_args, &bad_env)
                .is_err()
        );
    }

    #[tokio::test]
    async fn resolve_verified_extension_payload_sha256_mismatch_reports_expected_actual_and_url() {
        let app = Router::new().route(
            "/plugin.json",
            get(|| async { (StatusCode::OK, r#"{"name":"demo","version":"1.0.0"}"#) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let expected = "a".repeat(64);
        let actual = r15_lifecycle::sha256_hex(br#"{"name":"demo","version":"1.0.0"}"#);
        let url = format!("http://127.0.0.1:{}/plugin.json", addr.port());
        let item = SkillCatalogItem {
            id: "plg_sha_mismatch".into(),
            slug: "sha-mismatch".into(),
            name: "SHA Mismatch".into(),
            kind: "agent_plugin".into(),
            url: url.clone(),
            content_sha256: expected.clone(),
            ..Default::default()
        };
        let err = resolve_verified_extension_payload(&item, "agent_plugin", None, Path::new("/tmp"))
            .await
            .expect_err("mismatched upstream sha256 must fail closed");
        assert!(err.message.contains(&expected), "error must include expected sha256: {}", err.message);
        assert!(err.message.contains(&actual), "error must include actual sha256: {}", err.message);
        assert!(err.message.contains(&url), "error must include fetched URL: {}", err.message);
    }
}
