use super::*;
use crate::{env_err_to_cmd_err, pm_err_to_cmd_err};
use wpmmcc_env_providers::{EnvContext, ServiceSpec, load_workspace_recipe, ready_compose_container_ids};
use wpmmcc_pm_engine::official_templates::{instantiate_official_template, list_official_templates};
use wpmmcc_protocol::{ProjectMode, ProjectProfile, WpmmccProject};

fn unavailable() -> CommandError {
    fade_err(ErrorCode::EnvUnavailable, "未能确认应用模板、容器身份或业务健康", "请检查本机 Compose 引擎和应用配置。")
}

#[derive(Debug, Clone)]
pub(crate) enum ResolvedTemplateRecipeKind {
    BundledOfficial {
        official_id: &'static str,
        service_id: &'static str,
        web: &'static str,
    },
    DeclarativeCompose {
        service_id: &'static str,
        web: &'static str,
        version: String,
        container_port: u16,
        health_path: String,
        compose_yaml: String,
        has_data_volume: bool,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedTemplateRecipe {
    pub(crate) executor_kind: &'static str,
    pub(crate) image: String,
    pub(crate) container_port: u16,
    pub(crate) kind: ResolvedTemplateRecipeKind,
}

fn split_port_spec_outside_braces(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' && depth > 0 {
            depth -= 1;
            i += 1;
            continue;
        }
        if bytes[i] == b':' && depth == 0 {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn validate_port_token(raw: &str) -> Result<u16, CommandError> {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']');
    let without_proto = cleaned.split('/').next().unwrap_or(cleaned).trim();
    if without_proto.is_empty() {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            "Compose 端口映射为空",
            "请提供有效的容器端口映射（例如 127.0.0.1:${WPMMCC_PORT_STACK:-18080}:3000）。",
        ));
    }
    let parts = split_port_spec_outside_braces(without_proto);
    if parts.len() < 2 || parts.len() > 3 {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            format!("Compose 端口映射格式非法: `{cleaned}`"),
            "请使用 `host_port:container_port` 或 `127.0.0.1:host_port:container_port` 格式。",
        ));
    }
    let container_part = parts.last().copied().unwrap_or("").trim();
    let cport = container_part.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| {
        fade_err(
            ErrorCode::ValidationFailed,
            format!("Compose 容器端口非法: `{cleaned}`"),
            "容器端口必须为 1..=65535 的整数。",
        )
    })?;
    let host_part = parts[parts.len() - 2].trim();
    if !host_part.starts_with("${") {
        let valid_host = host_part.parse::<u16>().is_ok_and(|p| p > 0);
        if !valid_host {
            return Err(fade_err(
                ErrorCode::ValidationFailed,
                format!("Compose 宿主机端口非法: `{cleaned}`"),
                "宿主机端口必须为 1..=65535 的整数或 `${WPMMCC_PORT_...}` 占位符。",
            ));
        }
    }
    Ok(cport)
}

fn is_forbidden_host_mount_source(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if cleaned.is_empty() {
        return true;
    }
    if cleaned == "/" || cleaned.starts_with("//") || cleaned.contains("..") {
        return true;
    }
    let normalized = cleaned.trim_end_matches('/');
    if normalized.is_empty() {
        return true;
    }
    matches!(
        normalized,
        "/" | "/etc"
            | "/proc"
            | "/sys"
            | "/dev"
            | "/root"
            | "/var/run"
            | "/var/run/docker.sock"
            | "/run/docker.sock"
            | "/boot"
            | "/usr"
            | "/bin"
            | "/sbin"
    ) || normalized.starts_with("/etc/")
        || normalized.starts_with("/proc/")
        || normalized.starts_with("/sys/")
        || normalized.starts_with("/dev/")
        || normalized.starts_with("/root/")
        || normalized.ends_with("/docker.sock")
        || normalized.starts_with('/')
}

/// C03/C05: Validate a declarative Compose YAML recipe against mandatory security checks:
/// - Must define `services:`
/// - Rejects `privileged: true`
/// - Rejects `network_mode: host`, `pid: host`, `ipc: host`, and dangerous `cap_add` (`SYS_ADMIN`/`ALL`)
/// - Rejects host root `/` or absolute host bind mounts and `..` path traversal
/// - Requires at least one valid port mapping (`1..=65535`)
pub fn validate_compose_recipe_security(compose_yaml: &str) -> Result<(), CommandError> {
    let text = compose_yaml.trim();
    if text.is_empty() {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            "Compose 配方为空，禁止执行",
            "请提供有效的 docker-compose.yml 内容。",
        ));
    }

    let mut has_services = false;
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    let mut in_volumes = false;
    let mut volumes_indent = 0usize;
    let mut in_cap_add = false;
    let mut cap_add_indent = 0usize;
    let mut valid_port_count = 0usize;

    for raw_line in text.lines() {
        let line_no_comment = raw_line.split('#').next().unwrap_or("");
        let trimmed = line_no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line_no_comment.len() - line_no_comment.trim_start().len();
        let lower = trimmed.to_ascii_lowercase();

        if indent == 0 && (lower == "services:" || lower.starts_with("services:")) {
            has_services = true;
        }

        if in_ports && indent <= ports_indent && !trimmed.starts_with('-') {
            in_ports = false;
        }
        if in_volumes && indent <= volumes_indent && !trimmed.starts_with('-') {
            in_volumes = false;
        }
        if in_cap_add && indent <= cap_add_indent && !trimmed.starts_with('-') {
            in_cap_add = false;
        }

        if let Some((key_raw, val_raw)) = trimmed.split_once(':') {
            let key = key_raw.trim().trim_start_matches('-').trim().to_ascii_lowercase();
            let val = val_raw
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_ascii_lowercase();

            if key == "privileged" && val == "true" {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "COMPOSE_SECURITY_REJECTED: 禁止使用 privileged: true 特权容器",
                    "请移除 privileged: true 后重试。",
                ));
            }
            if key == "network_mode" && (val == "host" || val.starts_with("host")) {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    "COMPOSE_SECURITY_REJECTED: 禁止使用 network_mode: host 宿主机网络模式",
                    "请改用隔离桥接网络并显式声明 127.0.0.1 端口映射。",
                ));
            }
            if matches!(key.as_str(), "pid" | "ipc") && val == "host" {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("COMPOSE_SECURITY_REJECTED: 禁止使用 {key}: host 宿主机命名空间共享"),
                    "请移除宿主机命名空间配置。",
                ));
            }
            if key == "source" && in_volumes && is_forbidden_host_mount_source(val_raw) {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("COMPOSE_SECURITY_REJECTED: 禁止挂载宿主机根目录或敏感绝对路径 `{}`", val_raw.trim()),
                    "请使用命名数据卷（例如 wiki_data:/data）代替宿主机绝对路径挂载。",
                ));
            }
            if key == "ports" {
                in_ports = true;
                ports_indent = indent;
                let inline = val_raw.trim();
                if inline.starts_with('[') && inline.ends_with(']') {
                    for tok in inline[1..inline.len() - 1].split(',') {
                        if !tok.trim().is_empty() {
                            validate_port_token(tok)?;
                            valid_port_count += 1;
                        }
                    }
                    in_ports = false;
                }
                continue;
            }
            if key == "volumes" && indent > 0 {
                in_volumes = true;
                volumes_indent = indent;
                let inline = val_raw.trim();
                if inline.starts_with('[') && inline.ends_with(']') {
                    for tok in inline[1..inline.len() - 1].split(',') {
                        let entry = tok.trim().trim_matches(|c| c == '"' || c == '\'');
                        if let Some((src, _)) = entry.split_once(':')
                            && is_forbidden_host_mount_source(src)
                        {
                            return Err(fade_err(
                                ErrorCode::ValidationFailed,
                                format!("COMPOSE_SECURITY_REJECTED: 禁止挂载宿主机根目录或敏感路径 `{entry}`"),
                                "请使用命名数据卷代替宿主机绝对路径挂载。",
                            ));
                        }
                    }
                    in_volumes = false;
                }
                continue;
            }
            if key == "cap_add" {
                in_cap_add = true;
                cap_add_indent = indent;
                if val.contains("sys_admin") || val.contains("all") {
                    return Err(fade_err(
                        ErrorCode::ValidationFailed,
                        "COMPOSE_SECURITY_REJECTED: 禁止授予 SYS_ADMIN / ALL 内核能力",
                        "请使用最小权限容器配置。",
                    ));
                }
                continue;
            }
        }

        if in_ports && let Some(item) = trimmed.strip_prefix('-') {
            validate_port_token(item)?;
            valid_port_count += 1;
        }
        if in_volumes && let Some(item) = trimmed.strip_prefix('-') {
            let entry = item.trim().trim_matches(|c| c == '"' || c == '\'');
            if !entry.starts_with("type:")
                && !entry.starts_with("source:")
                && !entry.starts_with("target:")
                && let Some((src, _)) = entry.split_once(':')
                && is_forbidden_host_mount_source(src)
            {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("COMPOSE_SECURITY_REJECTED: 禁止挂载宿主机根目录或敏感路径 `{entry}`"),
                    "请使用命名数据卷代替宿主机绝对路径挂载。",
                ));
            }
        }
        if in_cap_add && let Some(item) = trimmed.strip_prefix('-') {
            let cap = item
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_ascii_uppercase();
            if matches!(cap.as_str(), "SYS_ADMIN" | "ALL" | "CAP_SYS_ADMIN") {
                return Err(fade_err(
                    ErrorCode::ValidationFailed,
                    format!("COMPOSE_SECURITY_REJECTED: 禁止授予危险内核能力 `{cap}`"),
                    "请移除 SYS_ADMIN/ALL 能力。",
                ));
            }
        }
    }

    if !has_services {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            "COMPOSE_SECURITY_REJECTED: Compose 配方缺少 `services:` 定义",
            "请提供标准 Docker Compose YAML。",
        ));
    }
    if valid_port_count == 0 {
        return Err(fade_err(
            ErrorCode::ValidationFailed,
            "COMPOSE_SECURITY_REJECTED: Compose 配方缺少有效端口映射",
            "请至少声明一个有效容器端口映射。",
        ));
    }
    Ok(())
}

fn wiki_experimental_compose_yaml() -> String {
    r#"services:
  wiki:
    image: docker.io/requarks/wiki:2.5
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    environment:
      DB_TYPE: sqlite
      DB_FILEPATH: /wiki/data/wiki.sqlite
    ports:
      - "127.0.0.1:${WPMMCC_PORT_STACK:-18080}:3000"
    volumes:
      - wiki_data:/wiki/data

volumes:
  wiki_data:
"#
    .to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedOssComposeSpec {
    pub image: &'static str,
    pub container_port: u16,
    pub health_path: &'static str,
    pub data_mount_path: Option<&'static str>,
    pub command: &'static [&'static str],
    pub env: &'static [(&'static str, &'static str)],
}

impl VerifiedOssComposeSpec {
    pub(crate) fn render_compose_yaml(&self, host_port_expr: &str) -> String {
        let mut yaml = format!(
            "services:\n  app:\n    image: {}\n    restart: unless-stopped\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n",
            self.image
        );
        if !self.command.is_empty() {
            yaml.push_str("    command:\n");
            for arg in self.command {
                let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
                yaml.push_str(&format!("      - \"{escaped}\"\n"));
            }
        }
        if !self.env.is_empty() {
            yaml.push_str("    environment:\n");
            for (k, v) in self.env {
                let escaped = v.replace('\\', "\\\\").replace('"', "\\\"");
                yaml.push_str(&format!("      {k}: \"{escaped}\"\n"));
            }
        }
        yaml.push_str(&format!(
            "    ports:\n      - \"127.0.0.1:{host_port_expr}:{}\"\n",
            self.container_port
        ));
        if let Some(mount) = self.data_mount_path {
            yaml.push_str(&format!(
                "    volumes:\n      - app_data:{mount}\n\nvolumes:\n  app_data:\n"
            ));
        }
        yaml
    }
}

const VERIFIED_OSS_STANDALONE_RECIPES: &[(&[&str], VerifiedOssComposeSpec)] = &[
    (
        &["n8n", "n8n-io/n8n"],
        VerifiedOssComposeSpec {
            image: "docker.io/n8nio/n8n:1.72.1",
            container_port: 5678,
            health_path: "/healthz",
            data_mount_path: Some("/home/node/.n8n"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["wikijs", "wiki", "wiki-js", "wiki.js", "requarks/wiki"],
        VerifiedOssComposeSpec {
            image: "docker.io/requarks/wiki:2.5",
            container_port: 3000,
            health_path: "/",
            data_mount_path: Some("/wiki/data"),
            command: &[],
            env: &[
                ("DB_TYPE", "sqlite"),
                ("DB_FILEPATH", "/wiki/data/wiki.sqlite"),
            ],
        },
    ),
    (
        &["uptime-kuma", "uptime_kuma", "louislam/uptime-kuma"],
        VerifiedOssComposeSpec {
            image: "docker.io/louislam/uptime-kuma:1.23.16",
            container_port: 3001,
            health_path: "/",
            data_mount_path: Some("/app/data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["gitea", "go-gitea/gitea"],
        VerifiedOssComposeSpec {
            image: "docker.io/gitea/gitea:1.22.6-rootless",
            container_port: 3000,
            health_path: "/",
            data_mount_path: Some("/var/lib/gitea"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["meilisearch", "meilisearch/meilisearch"],
        VerifiedOssComposeSpec {
            image: "docker.io/getmeili/meilisearch:v1.11.3",
            container_port: 7700,
            health_path: "/health",
            data_mount_path: Some("/meili_data"),
            command: &[],
            env: &[("MEILI_NO_ANALYTICS", "true")],
        },
    ),
    (
        &["minio", "minio/minio"],
        VerifiedOssComposeSpec {
            image: "docker.io/minio/minio:RELEASE.2024-11-07T00-52-20Z",
            container_port: 9000,
            health_path: "/minio/health/live",
            data_mount_path: Some("/data"),
            command: &["server", "/data", "--console-address", ":9001"],
            env: &[
                ("MINIO_ROOT_USER", "minioadmin"),
                ("MINIO_ROOT_PASSWORD", "minioadmin123"),
            ],
        },
    ),
    (
        &["nocodb", "nocodb/nocodb"],
        VerifiedOssComposeSpec {
            image: "docker.io/nocodb/nocodb:0.258.2",
            container_port: 8080,
            health_path: "/api/v1/health",
            data_mount_path: Some("/usr/app/data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["memos", "usememos/memos"],
        VerifiedOssComposeSpec {
            image: "docker.io/neosmemo/memos:0.22.5",
            container_port: 5230,
            health_path: "/",
            data_mount_path: Some("/var/opt/memos"),
            command: &[],
            env: &[],
        },
    ),
    (
        &[
            "stirling-pdf",
            "stirling_pdf",
            "stirling-tools/stirling-pdf",
            "frooodle/stirling-pdf",
        ],
        VerifiedOssComposeSpec {
            image: "docker.io/frooodle/s-pdf:0.30.1",
            container_port: 8080,
            health_path: "/",
            data_mount_path: Some("/configs"),
            command: &[],
            env: &[("DOCKER_ENABLE_SECURITY", "false")],
        },
    ),
    (
        &["vaultwarden", "dani-garcia/vaultwarden"],
        VerifiedOssComposeSpec {
            image: "docker.io/vaultwarden/server:1.32.5",
            container_port: 8080,
            health_path: "/alive",
            data_mount_path: Some("/data"),
            command: &[],
            env: &[("ROCKET_PORT", "8080")],
        },
    ),
    (
        &["grafana", "grafana/grafana"],
        VerifiedOssComposeSpec {
            image: "docker.io/grafana/grafana-oss:11.3.1",
            container_port: 3000,
            health_path: "/api/health",
            data_mount_path: Some("/var/lib/grafana"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["prometheus", "prometheus/prometheus"],
        VerifiedOssComposeSpec {
            image: "docker.io/prom/prometheus:v2.55.1",
            container_port: 9090,
            health_path: "/-/healthy",
            data_mount_path: Some("/prometheus"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["qdrant", "qdrant/qdrant"],
        VerifiedOssComposeSpec {
            image: "docker.io/qdrant/qdrant:v1.12.4",
            container_port: 6333,
            health_path: "/healthz",
            data_mount_path: Some("/qdrant/storage"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["metabase", "metabase/metabase"],
        VerifiedOssComposeSpec {
            image: "docker.io/metabase/metabase:v0.51.4",
            container_port: 3000,
            health_path: "/api/health",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["flowise", "flowiseai/flowise"],
        VerifiedOssComposeSpec {
            image: "docker.io/flowiseai/flowise:2.1.4",
            container_port: 3000,
            health_path: "/",
            data_mount_path: Some("/root/.flowise"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["ollama", "ollama/ollama"],
        VerifiedOssComposeSpec {
            image: "docker.io/ollama/ollama:0.4.4",
            container_port: 11434,
            health_path: "/",
            data_mount_path: Some("/root/.ollama"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["drawio", "jgraph/drawio"],
        VerifiedOssComposeSpec {
            image: "docker.io/jgraph/drawio:24.7.17",
            container_port: 8080,
            health_path: "/",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["gotenberg", "gotenberg/gotenberg"],
        VerifiedOssComposeSpec {
            image: "docker.io/gotenberg/gotenberg:8.14.1",
            container_port: 3000,
            health_path: "/health",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["alist", "alist-org/alist", "alistgo/alist"],
        VerifiedOssComposeSpec {
            image: "docker.io/xhofe/alist:v3.39.4",
            container_port: 5244,
            health_path: "/",
            data_mount_path: Some("/opt/alist/data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["kroki", "yuzutech/kroki"],
        VerifiedOssComposeSpec {
            image: "docker.io/yuzutech/kroki:0.25.0",
            container_port: 8000,
            health_path: "/health",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["node-red", "node_red", "nodered/node-red", "node-red/node-red"],
        VerifiedOssComposeSpec {
            image: "docker.io/nodered/node-red:4.0.5",
            container_port: 1880,
            health_path: "/",
            data_mount_path: Some("/data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["chroma", "chromadb", "chroma-core/chroma"],
        VerifiedOssComposeSpec {
            image: "docker.io/chromadb/chroma:0.5.20",
            container_port: 8000,
            health_path: "/api/v1/heartbeat",
            data_mount_path: Some("/chroma/chroma"),
            command: &[],
            env: &[("ANONYMIZED_TELEMETRY", "FALSE")],
        },
    ),
    (
        &["surrealdb", "surrealdb/surrealdb"],
        VerifiedOssComposeSpec {
            image: "docker.io/surrealdb/surrealdb:v2.1.2",
            container_port: 8000,
            health_path: "/health",
            data_mount_path: None,
            command: &["start", "--bind", "0.0.0.0:8000", "memory"],
            env: &[],
        },
    ),
    (
        &["typesense", "typesense/typesense"],
        VerifiedOssComposeSpec {
            image: "docker.io/typesense/typesense:27.1",
            container_port: 8108,
            health_path: "/health",
            data_mount_path: Some("/data"),
            command: &[
                "--data-dir",
                "/data",
                "--api-key=wpmmcc_local_dev_key",
                "--enable-cors",
            ],
            env: &[],
        },
    ),
    (
        &["weaviate", "weaviate/weaviate"],
        VerifiedOssComposeSpec {
            image: "cr.weaviate.io/semitechnologies/weaviate:1.27.5",
            container_port: 8080,
            health_path: "/v1/.well-known/ready",
            data_mount_path: Some("/var/lib/weaviate"),
            command: &[],
            env: &[
                ("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "true"),
                ("PERSISTENCE_DATA_PATH", "/var/lib/weaviate"),
                ("DEFAULT_VECTORIZER_MODULE", "none"),
                ("CLUSTER_HOSTNAME", "node1"),
            ],
        },
    ),
    (
        &["ntfy", "binwiederhier/ntfy"],
        VerifiedOssComposeSpec {
            image: "docker.io/binwiederhier/ntfy:v2.11.0",
            container_port: 8080,
            health_path: "/v1/health",
            data_mount_path: None,
            command: &["serve", "--listen-http", ":8080"],
            env: &[],
        },
    ),
    (
        &["syncthing", "syncthing/syncthing"],
        VerifiedOssComposeSpec {
            image: "docker.io/syncthing/syncthing:1.28.0",
            container_port: 8384,
            health_path: "/rest/noauth/health",
            data_mount_path: Some("/var/syncthing"),
            command: &[],
            env: &[("STGUIADDRESS", "0.0.0.0:8384")],
        },
    ),
    (
        &["navidrome", "navidrome/navidrome", "deluan/navidrome"],
        VerifiedOssComposeSpec {
            image: "docker.io/deluan/navidrome:0.53.3",
            container_port: 4533,
            health_path: "/ping",
            data_mount_path: Some("/data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["silverbullet", "silverbulletmd/silverbullet"],
        VerifiedOssComposeSpec {
            image: "ghcr.io/silverbulletmd/silverbullet:0.10.1",
            container_port: 3000,
            health_path: "/",
            data_mount_path: Some("/space"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["questdb", "questdb/questdb"],
        VerifiedOssComposeSpec {
            image: "docker.io/questdb/questdb:8.1.4",
            container_port: 9000,
            health_path: "/",
            data_mount_path: Some("/var/lib/questdb"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["jaeger", "jaegertracing/jaeger"],
        VerifiedOssComposeSpec {
            image: "docker.io/jaegertracing/all-in-one:1.63.0",
            container_port: 16686,
            health_path: "/",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["victoriametrics", "victoriametrics/victoriametrics"],
        VerifiedOssComposeSpec {
            image: "docker.io/victoriametrics/victoria-metrics:v1.106.1",
            container_port: 8428,
            health_path: "/health",
            data_mount_path: Some("/victoria-metrics-data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["gatus", "twinproduction/gatus"],
        VerifiedOssComposeSpec {
            image: "docker.io/twinproduction/gatus:v5.15.0",
            container_port: 8080,
            health_path: "/health",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["alertmanager", "prometheus/alertmanager"],
        VerifiedOssComposeSpec {
            image: "docker.io/prom/alertmanager:v0.27.0",
            container_port: 9093,
            health_path: "/-/healthy",
            data_mount_path: Some("/alertmanager"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["loki", "grafana/loki"],
        VerifiedOssComposeSpec {
            image: "docker.io/grafana/loki:3.2.1",
            container_port: 3100,
            health_path: "/ready",
            data_mount_path: Some("/loki"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["pyroscope", "grafana/pyroscope"],
        VerifiedOssComposeSpec {
            image: "docker.io/grafana/pyroscope:1.10.0",
            container_port: 4040,
            health_path: "/ready",
            data_mount_path: Some("/data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &[
            "etherpad",
            "etherpad-lite",
            "ether/etherpad",
            "ether/etherpad-lite",
        ],
        VerifiedOssComposeSpec {
            image: "docker.io/etherpad/etherpad:2.2.7",
            container_port: 9001,
            health_path: "/",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["mailpit", "axllent/mailpit"],
        VerifiedOssComposeSpec {
            image: "docker.io/axllent/mailpit:v1.21.5",
            container_port: 8025,
            health_path: "/livez",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["homer", "bastienwirtz/homer"],
        VerifiedOssComposeSpec {
            image: "docker.io/b4bz/homer:v24.11.2",
            container_port: 8080,
            health_path: "/",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &[
            "changedetection",
            "changedetection.io",
            "changedetection-io",
            "dgtlmoon/changedetection.io",
        ],
        VerifiedOssComposeSpec {
            image: "ghcr.io/dgtlmoon/changedetection.io:0.47.06",
            container_port: 5000,
            health_path: "/",
            data_mount_path: Some("/datastore"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["beszel", "henrygd-beszel", "henrygd/beszel"],
        VerifiedOssComposeSpec {
            image: "docker.io/henrygd/beszel:0.9.1",
            container_port: 8090,
            health_path: "/api/health",
            data_mount_path: Some("/beszel_data"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["shiori", "go-shiori-shiori", "go-shiori/shiori"],
        VerifiedOssComposeSpec {
            image: "ghcr.io/go-shiori/shiori:v1.7.4",
            container_port: 8080,
            health_path: "/",
            data_mount_path: Some("/shiori"),
            command: &[],
            env: &[],
        },
    ),
    (
        &["go2rtc", "alexxit-go2rtc", "alexxit/go2rtc"],
        VerifiedOssComposeSpec {
            image: "docker.io/alexxit/go2rtc:1.9.7",
            container_port: 1984,
            health_path: "/",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["quickwit", "quickwit-oss-quickwit", "quickwit-oss/quickwit"],
        VerifiedOssComposeSpec {
            image: "docker.io/quickwit/quickwit:v0.8.2",
            container_port: 7280,
            health_path: "/health/livez",
            data_mount_path: None,
            command: &["run"],
            env: &[],
        },
    ),
    (
        &["filebrowser", "filebrowser-filebrowser", "filebrowser/filebrowser"],
        VerifiedOssComposeSpec {
            image: "docker.io/filebrowser/filebrowser:v2.31.2",
            container_port: 8080,
            health_path: "/health",
            data_mount_path: None,
            command: &[
                "--address=0.0.0.0",
                "--port=8080",
                "--database=/tmp/filebrowser.db",
                "--root=/srv",
            ],
            env: &[],
        },
    ),
    (
        &["traefik", "traefik-traefik", "traefik/traefik"],
        VerifiedOssComposeSpec {
            image: "docker.io/library/traefik:v3.2.3",
            container_port: 8080,
            health_path: "/ping",
            data_mount_path: None,
            command: &["--api.insecure=true", "--ping=true"],
            env: &[],
        },
    ),
    (
        &["cerbos", "cerbos-cerbos", "cerbos/cerbos"],
        VerifiedOssComposeSpec {
            image: "ghcr.io/cerbos/cerbos:0.40.0",
            container_port: 3592,
            health_path: "/_cerbos/health",
            data_mount_path: None,
            command: &[],
            env: &[],
        },
    ),
    (
        &["opa", "open-policy-agent-opa", "open-policy-agent/opa"],
        VerifiedOssComposeSpec {
            image: "docker.io/openpolicyagent/opa:0.70.0-static",
            container_port: 8181,
            health_path: "/health",
            data_mount_path: None,
            command: &["run", "--server", "--addr=0.0.0.0:8181"],
            env: &[],
        },
    ),
];

fn extract_owner_repo_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let path_part = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        let (_, path) = rest.split_once('/')?;
        path
    } else if let Some(rest) = trimmed.strip_prefix("git@") {
        let (_, path) = rest.split_once(':')?;
        path
    } else {
        trimmed
    };
    let mut segs = path_part.split('/').filter(|s| !s.is_empty());
    let owner = segs.next()?.trim().to_ascii_lowercase();
    let repo_raw = segs.next()?.trim();
    let repo = repo_raw
        .strip_suffix(".git")
        .unwrap_or(repo_raw)
        .to_ascii_lowercase();
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn is_wordpress_oss_item(slug: &str, url: &str) -> bool {
    let norm_slug = slug
        .trim()
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or(slug.trim().trim_matches('/'))
        .to_ascii_lowercase();
    if matches!(norm_slug.as_str(), "wordpress" | "wordpress/wordpress") {
        return true;
    }
    extract_owner_repo_from_url(url)
        .is_some_and(|or| or == "wordpress/wordpress")
}

pub(crate) fn verified_oss_standalone_compose_recipe(
    slug: &str,
    url: &str,
) -> Option<VerifiedOssComposeSpec> {
    let norm_slug = slug
        .trim()
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or(slug.trim().trim_matches('/'))
        .to_ascii_lowercase();
    let norm_owner_repo = extract_owner_repo_from_url(url);

    for (aliases, spec) in VERIFIED_OSS_STANDALONE_RECIPES {
        if (!norm_slug.is_empty() && aliases.contains(&norm_slug.as_str()))
            || norm_owner_repo
                .as_deref()
                .is_some_and(|or| aliases.contains(&or))
        {
            return Some(*spec);
        }
    }
    None
}

pub(super) struct Runtime {
    pub(super) ctx: EnvContext,
    pub(super) spec: ServiceSpec,
    pub(super) web: &'static str,
    pub(super) health_path: String,
    pub(super) has_data_volume: bool,
    pub(super) port: u16,
    pub(super) digest: String,
}

impl Runtime {
    pub(super) fn logical_volumes(&self) -> &'static [&'static str] {
        match self.web {
            "wordpress" => &["wp_content", "mariadb_data"],
            "n8n" => &["n8n_data"],
            "wiki" => &["wiki_data"],
            _ if self.has_data_volume => &["app_data"],
            _ => &[],
        }
    }

    pub(super) fn volumes(&self) -> Vec<String> {
        self.logical_volumes().iter().map(|name| format!("wpmmcc-{}_{name}", self.ctx.project_id)).collect()
    }

    async fn observe(&self) -> Result<BTreeMap<String, String>, CommandError> {
        let ids = ready_compose_container_ids(&self.ctx, &self.spec, self.web, self.port)
            .await.map_err(env_err_to_cmd_err)?;
        if self.web == "wordpress" && !ids.contains_key("mariadb") {
            return Err(unavailable());
        }
        self.check_business_url(&format!("http://127.0.0.1:{}", self.port)).await?;
        Ok(ids)
    }

    pub(super) async fn check_business_url(&self, base: &str) -> Result<(), CommandError> {
        let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8)).build().map_err(|_| unavailable())?;
        let path = match self.web {
            "wordpress" => "/wp-login.php",
            "n8n" => "/healthz",
            _ => {
                if self.health_path.starts_with('/') {
                    self.health_path.as_str()
                } else {
                    "/"
                }
            }
        };
        let resp = client.get(format!("{base}{path}"))
            .send().await.map_err(|_| unavailable())?;
        let ok = match self.web {
            "wordpress" => {
                if resp.status().is_redirection() {
                    resp.headers().get("location").and_then(|s| s.to_str().ok())
                        .is_some_and(|v| v.contains("/wp-admin/install.php"))
                } else {
                    resp.status().is_success() && resp.text().await.is_ok_and(|body| {
                        body.contains("wp-login.php") && body.contains("loginform")
                    })
                }
            }
            "n8n" => {
                resp.status().is_success() && resp.json::<Value>().await.is_ok_and(|v| v["status"] == "ok")
            }
            _ => resp.status().is_success() || resp.status().is_redirection(),
        };
        if !ok {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(super) async fn up(&self, bus: &CommandBus) -> Result<String, CommandError> {
        let provider = bus.orchestrator.try_resolve(&self.spec.provider).map_err(env_err_to_cmd_err)?;
        let started = provider.up(&self.ctx, &self.spec).await.map_err(env_err_to_cmd_err);
        if started.is_ok() {
            for _ in 0..30 {
                if let Ok(ids) = self.observe().await {
                    if let Err(e) = write_secret_json_0600(&self.ctx.project_root.join("engine-containers.json"), &ids) {
                        self.down(bus).await?;
                        return Err(e);
                    }
                    return ids.get(self.web).cloned().ok_or_else(unavailable);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        self.down(bus).await?;
        started?;
        Err(unavailable())
    }

    pub(super) async fn down(&self, bus: &CommandBus) -> Result<(), CommandError> {
        let provider = bus.orchestrator.try_resolve(&self.spec.provider).map_err(env_err_to_cmd_err)?;
        provider.down(&self.ctx, &self.spec).await.map_err(env_err_to_cmd_err)?;
        if wpmmcc_env_providers::compose_service_is_running(&self.ctx, &self.spec)
            .await.map_err(env_err_to_cmd_err)?
        {
            return Err(unavailable());
        }
        Ok(())
    }

    pub(super) async fn probe(&self, expected: Option<&str>) -> bool {
        let Ok(ids) = self.observe().await else { return false };
        let Ok(raw) = fs::read(self.ctx.project_root.join("engine-containers.json")) else { return false };
        ids.get(self.web).map(String::as_str) == expected
            && serde_json::from_slice::<BTreeMap<String, String>>(&raw).is_ok_and(|saved| saved == ids)
    }
}

pub(super) fn app_source_digest(root: &Path) -> Result<String, CommandError> {
    let mut hash = Sha256::new();
    for rel in ["wpmmcc.json", "workspace.toml", "deploy/docker-compose.yml"] {
        let bytes = fs::read(root.join(rel)).map_err(|_| unavailable())?;
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) struct ObservedCompose {
    pub(super) runtime_state: &'static str,
    pub(super) business_health_state: &'static str,
    pub(super) last_error: Option<String>,
}

impl CommandBus {
    pub(super) async fn observe_local_compose(
        &self,
        store: &WorkspacePartitionStore,
        app: &FadeApplication,
        dep: &FadeDeployment,
    ) -> ObservedCompose {
        if dep.target_host_id != "local" || dep.driver_kind != "docker_compose" {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("非本机 Compose 部署，无法观测本机引擎状态".into()),
            };
        }
        let Some(release) = store.releases.iter().find(|r| {
            r.app_id == app.app_id
                && r.release_id == dep.release_id
                && r.envelope.workspace_id == app.envelope.workspace_id
        }) else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("应用版本记录缺失".into()),
            };
        };
        let Some(template) = app.source_template_id.as_deref() else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("应用模板标识缺失".into()),
            };
        };
        let Ok(root) = super::direct_move::runtime_root(self, app, dep, &store.direct_moves) else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("无法定位应用运行目录".into()),
            };
        };
        let Ok(runtime) = self.prepare_app_runtime(
            &root,
            template,
            &app.name,
            &release.version,
            dep.host_port,
            Some(&release.artifact_sha256),
        ) else {
            return ObservedCompose {
                runtime_state: "unknown",
                business_health_state: "unknown",
                last_error: Some("应用配置摘要不符或模板不可用".into()),
            };
        };
        match wpmmcc_env_providers::compose_service_is_running(&runtime.ctx, &runtime.spec).await {
            Err(_) => ObservedCompose {
                runtime_state: "engine_unavailable",
                business_health_state: "unknown",
                last_error: Some("本机容器引擎不可达，无法确认实际运行状态".into()),
            },
            Ok(false) => ObservedCompose {
                runtime_state: "stopped",
                business_health_state: "unknown",
                last_error: None,
            },
            Ok(true) => {
                if runtime.probe(dep.container_id.as_deref()).await {
                    ObservedCompose {
                        runtime_state: "runtime_running",
                        business_health_state: "business_healthy",
                        last_error: None,
                    }
                } else {
                    ObservedCompose {
                        runtime_state: "runtime_running",
                        business_health_state: "business_unhealthy",
                        last_error: Some("容器运行但业务探活或容器身份与登记不一致".into()),
                    }
                }
            }
        }
    }

    pub(crate) async fn observe_local_compose_status(
        &self,
        workspace_id: &str,
        deployment_id: &str,
    ) -> Option<&'static str> {
        let store = self.load_workspace_partition(workspace_id).ok()?;
        let dep = store.deployments.iter().find(|d| {
            d.deployment_id == deployment_id
                && d.target_host_id == "local"
                && d.driver_kind == "docker_compose"
        })?;
        let app = store.applications.iter().find(|a| a.app_id == dep.app_id)?;
        Some(self.observe_local_compose(&store, app, dep).await.runtime_state)
    }

    pub(super) async fn manage_compose_app(
        &self, store: &mut WorkspacePartitionStore, app: &FadeApplication, action: &str, id: Option<&str>,
    ) -> Result<(), CommandError> {
        let ws = &app.envelope.workspace_id;
        let mut deployments = store.deployments.iter_mut().filter(|d| d.app_id == app.app_id);
        let dep = deployments.next().ok_or_else(unavailable)?;
        let remote = dep.target_host_id != "local";
        if deployments.next().is_some()
            || (remote && dep.driver_kind != "remote_ssh_compose")
            || (!remote && dep.driver_kind != "docker_compose")
            || dep.envelope.workspace_id != *ws
            || (action != "uninstall" && id != Some(dep.deployment_id.as_str()))
            || !app.app_id.starts_with("fapp_") || !app.app_id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(unavailable());
        }
        let release = store.releases.iter().find(|r| {
            r.app_id == app.app_id && r.release_id == dep.release_id && r.envelope.workspace_id == *ws
        }).ok_or_else(unavailable)?;
        let root = super::direct_move::runtime_root(self, app, dep, &store.direct_moves)?;
        let expected = if remote {
            self.remote_source_digest(&root, &app.app_id, &dep.target_host_id, &dep.release_id)?
        } else {
            release.artifact_sha256.clone()
        };
        let runtime = self.prepare_app_runtime(&root, app.source_template_id.as_deref().ok_or_else(unavailable)?,
            &app.name, &release.version, dep.host_port, Some(&expected))?;
        if remote {
            if action == "start" && dep.runtime_state == "runtime_running" {
                return Err(fade_err(ErrorCode::ResourceBusy, "应用已运行，请先复核运行状态", ""));
            }
            let observed = self.manage_remote_app(
                &runtime, &app.app_id, &dep.target_host_id, &dep.release_id, action,
            ).await?;
            match action {
                "stop" | "uninstall" => {
                    dep.runtime_state = "stopped".into();
                    dep.business_health_state = "unknown".into();
                }
                "start" | "probe_health" => {
                    if let Some(observed) = observed {
                        dep.container_id = Some(observed.web_container_id);
                        dep.access_url = Some(observed.access_url);
                        dep.runtime_state = "runtime_running".into();
                        dep.business_health_state = "business_healthy".into();
                    } else {
                        dep.runtime_state = "unknown".into();
                        dep.business_health_state = "unknown".into();
                    }
                }
                _ => return Err(unavailable()),
            }
            if action == "start" {
                dep.last_error = None;
            }
            dep.last_health_checked_at = Some(Utc::now().to_rfc3339());
            if action != "uninstall" {
                self.sync_app_deployment_container(ws, app, dep, &release.version)?;
            }
            return Ok(());
        }
        let mut retained = None;
        match action {
            "stop" | "uninstall" => {
                runtime.down(self).await?;
                dep.runtime_state = "stopped".into();
                dep.business_health_state = "unknown".into();
                if action == "uninstall" {
                    retained = Some(RetainedAppData {
                        app_id: app.app_id.clone(),
                        deployment_id: dep.deployment_id.clone(),
                        app_name: app.name.clone(),
                        template_id: app.source_template_id.clone().unwrap_or_default(),
                        release_id: release.release_id.clone(),
                        release_version: release.version.clone(),
                        artifact_sha256: release.artifact_sha256.clone(),
                        host_port: dep.host_port,
                        project_id: runtime.ctx.project_id.clone(),
                        volume_names: runtime.volumes(),
                        retained_at: Utc::now().to_rfc3339(),
                    });
                }
            }
            "start" => {
                if dep.runtime_state == "runtime_running" {
                    return Err(fade_err(ErrorCode::ResourceBusy, "应用已运行，请先复核运行状态", ""));
                }
                dep.container_id = Some(runtime.up(self).await?);
                dep.runtime_state = "runtime_running".into();
                dep.business_health_state = "business_healthy".into();
            }
            "probe_health" => {
                if runtime.probe(dep.container_id.as_deref()).await {
                    dep.runtime_state = "runtime_running".into();
                    dep.business_health_state = "business_healthy".into();
                } else {
                    dep.runtime_state = match wpmmcc_env_providers::compose_service_is_running(&runtime.ctx, &runtime.spec).await {
                        Ok(false) => "stopped",
                        _ => "unknown",
                    }.into();
                    dep.business_health_state = "unknown".into();
                }
            }
            _ => return Err(unavailable()),
        }
        if action == "start" {
            dep.last_error = None;
        }
        dep.last_health_checked_at = Some(Utc::now().to_rfc3339());
        if action != "uninstall" {
            self.sync_app_deployment_container(ws, app, dep, &release.version)?;
        }
        if let Some(entry) = retained
            && !store.retained_app_data.iter().any(|r| r.deployment_id == entry.deployment_id)
        {
            store.retained_app_data.push(entry);
        }
        Ok(())
    }

    pub(crate) fn resolve_template_compose_recipe(
        &self,
        template: &str,
    ) -> Option<ResolvedTemplateRecipe> {
        match template.trim() {
            "tpl_official_wordpress_site" => Some(ResolvedTemplateRecipe {
                executor_kind: "docker_compose_builtin",
                image: "docker.io/library/wordpress:php8.3-apache".into(),
                container_port: 80,
                kind: ResolvedTemplateRecipeKind::BundledOfficial {
                    official_id: "official-web-wordpress-cms",
                    service_id: "cms",
                    web: "wordpress",
                },
            }),
            "tpl_official_n8n_workflows" | "tpl_official_n8n_automation" => {
                Some(ResolvedTemplateRecipe {
                    executor_kind: "docker_compose_builtin",
                    image: "docker.io/n8nio/n8n:1.72.1".into(),
                    container_port: 5678,
                    kind: ResolvedTemplateRecipeKind::BundledOfficial {
                        official_id: "official-script-n8n-workflows",
                        service_id: "stack",
                        web: "n8n",
                    },
                })
            }
            "tpl_official_wiki_experimental" | "tpl_experimental_unverified_t2" => {
                let yaml = wiki_experimental_compose_yaml();
                validate_compose_recipe_security(&yaml).ok()?;
                Some(ResolvedTemplateRecipe {
                    executor_kind: "docker_compose_generic",
                    image: "docker.io/requarks/wiki:2.5".into(),
                    container_port: 3000,
                    kind: ResolvedTemplateRecipeKind::DeclarativeCompose {
                        service_id: "stack",
                        web: "wiki",
                        version: "0.3.0".into(),
                        container_port: 3000,
                        health_path: "/".into(),
                        compose_yaml: yaml,
                        has_data_volume: true,
                    },
                })
            }
            other if other.starts_with("oss_tpl_") => {
                let cached = self.load_cached_official_catalog()?;
                let suffix = other.strip_prefix("oss_tpl_")?;
                let item = cached.oss_items.iter().find(|it| {
                    let slug_id = if it.slug.trim().is_empty() {
                        format!("item-{}", it.id)
                    } else {
                        format!("{}-{}", it.slug.trim(), it.id)
                    };
                    suffix == slug_id
                        || (!it.slug.trim().is_empty() && suffix == it.slug.trim())
                })?;
                if !item.delivery_form.is_empty() && item.delivery_form != "deployable_service" {
                    return None;
                }
                if is_wordpress_oss_item(&item.slug, &item.url) {
                    return Some(ResolvedTemplateRecipe {
                        executor_kind: "docker_compose_builtin",
                        image: "docker.io/library/wordpress:php8.3-apache".into(),
                        container_port: 80,
                        kind: ResolvedTemplateRecipeKind::BundledOfficial {
                            official_id: "official-web-wordpress-cms",
                            service_id: "cms",
                            web: "wordpress",
                        },
                    });
                }
                let spec = verified_oss_standalone_compose_recipe(&item.slug, &item.url)?;
                let yaml = spec.render_compose_yaml("${WPMMCC_PORT_STACK:-18080}");
                validate_compose_recipe_security(&yaml).ok()?;
                Some(ResolvedTemplateRecipe {
                    executor_kind: "docker_compose_generic",
                    image: spec.image.into(),
                    container_port: spec.container_port,
                    kind: ResolvedTemplateRecipeKind::DeclarativeCompose {
                        service_id: "stack",
                        web: "app",
                        version: "1.0.0".into(),
                        container_port: spec.container_port,
                        health_path: spec.health_path.into(),
                        compose_yaml: yaml,
                        has_data_volume: spec.data_mount_path.is_some(),
                    },
                })
            }
            _ => None,
        }
    }

    fn materialize_declarative_compose_dir(
        root: &Path,
        name: &str,
        service_id: &str,
        compose_yaml: &str,
        container_port: u16,
    ) -> Result<(), CommandError> {
        validate_compose_recipe_security(compose_yaml)?;
        fs::create_dir_all(root.join("deploy"))
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("创建应用目录失败: {e}"), ""))?;
        let now = Utc::now().to_rfc3339();
        let pid = format!("fappproj_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let slug: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: pid,
            name: name.trim().to_string(),
            slug: if slug.is_empty() { "compose-app".into() } else { slug },
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: now,
            spec_frozen: false,
            code_baseline: None,
        };
        atomic_write_json(&root.join("wpmmcc.json"), &proj)
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("写入 wpmmcc.json 失败: {e}"), ""))?;
        let ws_toml = format!(
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"{service_id}\"\nlabel = \"Generic Validated Compose App\"\nprovider = \"podman-compose\"\nworkdir = \".\"\ncompose_file = \"deploy/docker-compose.yml\"\nport = {container_port}\n"
        );
        atomic_write_bytes(&root.join("workspace.toml"), ws_toml.as_bytes())
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("写入 workspace.toml 失败: {e}"), ""))?;
        atomic_write_bytes(&root.join("deploy/docker-compose.yml"), compose_yaml.as_bytes())
            .map_err(|e| fade_err(ErrorCode::InternalError, format!("写入 deploy/docker-compose.yml 失败: {e}"), ""))?;
        Ok(())
    }

    /// Public helper to validate and prepare a generic declarative compose template or custom compose YAML.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_validated_compose_recipe(
        &self,
        root: &Path,
        template_id: &str,
        name: &str,
        version: &str,
        port: u16,
        compose_yaml_override: Option<&str>,
        expected: Option<&str>,
    ) -> Result<String, CommandError> {
        if let Some(custom_yaml) = compose_yaml_override {
            validate_compose_recipe_security(custom_yaml)?;
            if port == 0 || name.trim().is_empty() {
                return Err(fade_err(ErrorCode::InvalidParams, "应用名称与端口不能为空", ""));
            }
            if expected.is_none() {
                Self::materialize_declarative_compose_dir(root, name, "stack", custom_yaml, port)?;
            }
            let digest = app_source_digest(root)?;
            if expected.is_some_and(|value| value != digest) {
                return Err(unavailable());
            }
            return Ok(digest);
        }
        let rt = self.prepare_app_runtime(root, template_id, name, version, port, expected)?;
        Ok(rt.digest)
    }

    pub(super) fn prepare_app_runtime(
        &self, root: &Path, template: &str, name: &str, version: &str, port: u16, expected: Option<&str>,
    ) -> Result<Runtime, CommandError> {
        if port == 0 || name.trim().is_empty() {
            return Err(unavailable());
        }
        let resolved = self
            .resolve_template_compose_recipe(template)
            .ok_or_else(unavailable)?;
        let (service, web, health_path, has_data_volume) = match &resolved.kind {
            ResolvedTemplateRecipeKind::BundledOfficial {
                official_id,
                service_id,
                web,
                ..
            } => {
                if !list_official_templates()
                    .iter()
                    .any(|t| t.template_id == *official_id && t.version == version)
                {
                    return Err(unavailable());
                }
                if expected.is_none() {
                    instantiate_official_template(official_id, root, name)
                        .map_err(pm_err_to_cmd_err)?;
                }
                let hp = if *web == "wordpress" {
                    "/wp-login.php".to_string()
                } else {
                    "/healthz".to_string()
                };
                (*service_id, *web, hp, true)
            }
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                service_id,
                web,
                version: recipe_ver,
                container_port,
                health_path,
                compose_yaml,
                has_data_volume,
                ..
            } => {
                if !recipe_ver.is_empty() && version.trim() != recipe_ver {
                    return Err(unavailable());
                }
                validate_compose_recipe_security(compose_yaml)?;
                if expected.is_none() {
                    Self::materialize_declarative_compose_dir(
                        root,
                        name,
                        service_id,
                        compose_yaml,
                        *container_port,
                    )?;
                } else {
                    // Re-validate on-disk compose YAML before executing existing deployment!
                    let disk_yaml = fs::read_to_string(root.join("deploy/docker-compose.yml"))
                        .map_err(|_| unavailable())?;
                    validate_compose_recipe_security(&disk_yaml)?;
                }
                (*service_id, *web, health_path.clone(), *has_data_volume)
            }
        };
        let digest = app_source_digest(root)?;
        if expected.is_some_and(|value| value != digest) {
            return Err(unavailable());
        }
        let project = crate::load_project(root)?;
        let recipe = load_workspace_recipe(root).map_err(env_err_to_cmd_err)?;
        let spec = recipe
            .services
            .into_iter()
            .find(|s| {
                s.id == service
                    && matches!(s.provider.as_str(), "podman-compose" | "docker-compose")
            })
            .ok_or_else(unavailable)?;
        let mut ctx = self.build_env_context(root, &project, None, None, false)?;
        ctx.scoped_env.remove("WPMMCC_COMPOSE_REMOVE_VOLUMES");
        ctx.allocated_ports.insert(service.into(), u32::from(port));
        ctx.scoped_env.insert(format!("WPMMCC_PORT_{}", service.to_ascii_uppercase()), port.to_string());
        ctx.scoped_env.insert("PUBLIC_URL".into(), format!("http://127.0.0.1:{port}"));
        if expected.is_none() {
            self.provision_compose_dev_secrets_if_needed(root, &project, &spec, &mut ctx, &mut Vec::new());
        }
        let ctx = wpmmcc_env_providers::service_scoped_context(&ctx, &spec);
        Ok(Runtime {
            ctx,
            spec,
            web,
            health_path,
            has_data_volume,
            port,
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_app_requires_bundled_recipe_and_matching_digest() {
        let tmp = std::env::temp_dir().join(format!("fade-app-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("compose")));
        let app = tmp.join("managed");
        let template = "tpl_official_n8n_workflows";
        assert!(bus.prepare_app_runtime(&app, "oss_tpl_unverified", "Test", "1.0.0", 18777, None).is_err());
        assert!(bus.prepare_app_runtime(&app, template, "Test", "unknown", 18777, None).is_err());
        assert!(!app.exists());
        let runtime = bus.prepare_app_runtime(&app, template, "Test", "1.0.0", 18777, None).unwrap();
        assert_eq!(runtime.spec.id, "stack");
        assert_eq!(runtime.ctx.allocated_ports["stack"], 18777);
        assert!(!app.join("_fade_http_runner.py").exists());
        assert!(!app.join("engine-containers.json").exists());
        let compose = app.join("deploy/docker-compose.yml");
        assert!(fs::read_to_string(&compose).unwrap().contains("docker.io/n8nio/n8n:1.72.1"));
        atomic_write_bytes(&compose, b"services: {}").unwrap();
        assert!(bus.prepare_app_runtime(&app, template, "Test", "1.0.0", 18777, Some(&runtime.digest)).is_err());
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn observe_local_compose_reports_unknown_without_valid_runtime() {
        let tmp = std::env::temp_dir().join(format!("fade-observe-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("observe")));
        let now = Utc::now().to_rfc3339();
        let env = |asset_type: FadeAssetType, id: &str, host_id: Option<String>| FadeAssetEnvelope {
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type,
            asset_id: id.into(),
            display_name: id.into(),
            owner_id: "local_personal".into(),
            created_by: "local_personal".into(),
            policy_version: 1,
            host_id,
            remote_only: false,
            export_allowed: true,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let app = FadeApplication {
            envelope: env(FadeAssetType::Application, "fapp_obs", None),
            app_id: "fapp_obs".into(),
            name: "Test n8n".into(),
            app_type: wpmmcc_protocol::FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: Some("tpl_official_n8n_workflows".into()),
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "Apache-2.0".into(),
            license_allows_modification: true,
            active_release_id: Some("frel_obs".into()),
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        let release = FadeRelease {
            envelope: env(FadeAssetType::Release, "frel_obs", None),
            release_id: "frel_obs".into(),
            app_id: "fapp_obs".into(),
            version: "1.0.0".into(),
            artifact_sha256: sha256_bytes(b"wrong-digest"),
            source_project_id: None,
            source_checkpoint_id: None,
            entrypoint_spec: "docker_compose".into(),
            default_port: 18778,
            notes: String::new(),
        };
        let dep = FadeDeployment {
            envelope: env(FadeAssetType::Deployment, "fdep_obs", Some("local".into())),
            deployment_id: "fdep_obs".into(),
            app_id: "fapp_obs".into(),
            release_id: "frel_obs".into(),
            previous_release_id: None,
            target_host_id: "local".into(),
            host_port: 18778,
            driver_kind: "docker_compose".into(),
            runtime_state: "runtime_running".into(),
            business_health_state: "business_healthy".into(),
            runtime_pid: None,
            access_url: Some("http://127.0.0.1:18778".into()),
            container_id: Some("ctr_missing".into()),
            attached_volume_ids: vec!["wpmmcc-obs_n8n_data".into()],
            last_health_checked_at: None,
            last_error: None,
        };
        let store = WorkspacePartitionStore {
            schema_version: 1,
            applications: vec![app.clone()],
            releases: vec![release],
            deployments: vec![dep.clone()],
            ..Default::default()
        };
        let app_dir = bus.fade_workspace_dir(PERSONAL_WORKSPACE_ID).join("apps").join(&app.app_id);
        assert!(!app_dir.exists());
        let obs = bus.observe_local_compose(&store, &app, &dep).await;
        assert_eq!(obs.runtime_state, "unknown");
        assert_eq!(obs.business_health_state, "unknown");
        assert!(obs.last_error.is_some());
        assert!(!app_dir.exists());
        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn all_verified_oss_standalone_recipes_are_pinned_and_pass_security_validators() {
        assert!(
            VERIFIED_OSS_STANDALONE_RECIPES.len() >= 48,
            "expected >= 48 verified H08-compliant HTTP standalone OSS recipes (got {})",
            VERIFIED_OSS_STANDALONE_RECIPES.len()
        );
        let mut seen_aliases = BTreeSet::new();
        for (aliases, spec) in VERIFIED_OSS_STANDALONE_RECIPES {
            assert!(!aliases.is_empty(), "recipe aliases must not be empty");
            assert!(
                !spec.image.ends_with(":latest") && spec.image.contains(':'),
                "verified OSS image `{}` must be pinned to a non-:latest tag",
                spec.image
            );
            assert!(
                spec.container_port >= 1024,
                "H08 cap_drop: [ALL] recipe `{}` must bind an unprivileged container port >= 1024 (got {})",
                aliases[0],
                spec.container_port
            );
            assert!(
                spec.health_path.starts_with('/'),
                "health_path `{}` must start with '/'",
                spec.health_path
            );

            let yaml_expr = spec.render_compose_yaml("${WPMMCC_PORT_STACK:-18080}");
            validate_compose_recipe_security(&yaml_expr).unwrap_or_else(|e| {
                panic!(
                    "recipe `{}` failed validate_compose_recipe_security: {}",
                    aliases[0], e.message
                )
            });

            let yaml_literal = spec.render_compose_yaml("18420");
            validate_compose_recipe_security(&yaml_literal).unwrap_or_else(|e| {
                panic!(
                    "recipe `{}` (literal port) failed validate_compose_recipe_security: {}",
                    aliases[0], e.message
                )
            });
            wpmmcc_env_providers::validate_compose_yaml_least_privilege(&yaml_literal)
                .unwrap_or_else(|e| {
                    panic!(
                        "recipe `{}` failed validate_compose_yaml_least_privilege: {e}",
                        aliases[0]
                    )
                });
            let (passed_audit, findings, _) =
                crate::v2_hub::audit_container_blueprint(&yaml_literal, None);
            assert!(
                passed_audit && findings.is_empty(),
                "recipe `{}` must pass audit_container_blueprint cleanly, findings={findings:?}",
                aliases[0]
            );
            let extracted = wpmmcc_env_providers::extract_compose_images_from_yaml(&yaml_literal);
            assert_eq!(extracted, vec![spec.image.to_string()]);

            // Ensure alias uniqueness and round-trip lookup by both short slug and GitHub owner/repo URL
            for &alias in *aliases {
                assert!(
                    seen_aliases.insert(alias),
                    "duplicate verified OSS recipe alias `{alias}`"
                );
                if alias.contains('/') {
                    let gh_url = format!("https://github.com/{alias}");
                    assert_eq!(
                        verified_oss_standalone_compose_recipe("", &gh_url),
                        Some(*spec),
                        "URL lookup failed for {gh_url}"
                    );
                } else {
                    assert_eq!(
                        verified_oss_standalone_compose_recipe(alias, ""),
                        Some(*spec),
                        "slug lookup failed for {alias}"
                    );
                }
            }
        }

        // Verify MinIO has required server command & Wiki.js has SQLite env vars
        let minio = verified_oss_standalone_compose_recipe("minio", "").unwrap();
        let minio_yaml = minio.render_compose_yaml("19000");
        assert!(minio_yaml.contains("\"server\""));
        assert!(minio_yaml.contains("\"--console-address\""));
        let wiki = verified_oss_standalone_compose_recipe("wikijs", "").unwrap();
        let wiki_yaml = wiki.render_compose_yaml("19001");
        assert!(wiki_yaml.contains("DB_TYPE: \"sqlite\""));
        assert!(wiki_yaml.contains("DB_FILEPATH: \"/wiki/data/wiki.sqlite\""));
    }

    #[test]
    fn resolve_template_compose_recipe_rejects_unverified_oss_and_resolves_verified_oss() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let tmp = std::env::temp_dir().join(format!("fade-oss-recipes-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let bus = CommandBus::new(crate::ProfileConfig::resolve_with_home(&tmp, Some("ossrec")));

        let oss_items = vec![
            wpmmcc_protocol::OssCatalogItem {
                id: 101,
                slug: "dify".into(),
                cat: "ai-agents".into(),
                name: "Dify".into(),
                url: "https://github.com/langgenius/dify".into(),
                recommended_preset: "python-ai".into(),
                default_port: 3000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 102,
                slug: "supabase".into(),
                cat: "data-storage".into(),
                name: "Supabase".into(),
                url: "https://github.com/supabase/supabase".into(),
                recommended_preset: "node-ts".into(),
                default_port: 8000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 103,
                slug: "gotenberg".into(),
                cat: "dev-tools".into(),
                name: "Gotenberg".into(),
                url: "https://github.com/gotenberg/gotenberg".into(),
                recommended_preset: "rust-go".into(),
                default_port: 3000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 104,
                slug: "meilisearch".into(),
                cat: "data-storage".into(),
                name: "Meilisearch".into(),
                url: "https://github.com/meilisearch/meilisearch".into(),
                recommended_preset: "rust-go".into(),
                default_port: 7700,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 105,
                slug: "minio".into(),
                cat: "data-storage".into(),
                name: "MinIO".into(),
                url: "https://github.com/minio/minio".into(),
                recommended_preset: "rust-go".into(),
                default_port: 9000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 106,
                slug: "wordpress".into(),
                cat: "cms".into(),
                name: "WordPress".into(),
                url: "https://github.com/WordPress/WordPress".into(),
                recommended_preset: "php-caddy".into(),
                default_port: 80,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 107,
                slug: "node-red".into(),
                cat: "hardware-iot".into(),
                name: "Node-RED".into(),
                url: "https://github.com/node-red/node-red".into(),
                recommended_preset: "node-ts".into(),
                default_port: 1880,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 108,
                slug: "surrealdb".into(),
                cat: "data-bi".into(),
                name: "SurrealDB".into(),
                url: "https://github.com/surrealdb/surrealdb".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 109,
                slug: "ntfy".into(),
                cat: "automation-ops".into(),
                name: "ntfy".into(),
                url: "https://github.com/binwiederhier/ntfy".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8080,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 110,
                slug: "chroma".into(),
                cat: "ai-agents".into(),
                name: "Chroma".into(),
                url: "https://github.com/chroma-core/chroma".into(),
                recommended_preset: "python-ai".into(),
                default_port: 8000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 111,
                slug: "gatus".into(),
                cat: "automation-ops".into(),
                name: "Gatus".into(),
                url: "https://github.com/twinproduction/gatus".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8080,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 112,
                slug: "mailpit".into(),
                cat: "dev-tools".into(),
                name: "Mailpit".into(),
                url: "https://github.com/axllent/mailpit".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8025,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 113,
                slug: "homer".into(),
                cat: "web-content".into(),
                name: "Homer".into(),
                url: "https://github.com/bastienwirtz/homer".into(),
                recommended_preset: "node-ts".into(),
                default_port: 8080,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 114,
                slug: "changedetection.io".into(),
                cat: "automation-ops".into(),
                name: "changedetection.io".into(),
                url: "https://github.com/dgtlmoon/changedetection.io".into(),
                recommended_preset: "python-ai".into(),
                default_port: 5000,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 115,
                slug: "henrygd-beszel".into(),
                cat: "automation-ops".into(),
                name: "Beszel".into(),
                url: "https://github.com/henrygd/beszel".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8090,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 116,
                slug: "traefik-traefik".into(),
                cat: "automation-ops".into(),
                name: "Traefik".into(),
                url: "https://github.com/traefik/traefik".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8080,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 117,
                slug: "cerbos-cerbos".into(),
                cat: "app-backend".into(),
                name: "Cerbos".into(),
                url: "https://github.com/cerbos/cerbos".into(),
                recommended_preset: "rust-go".into(),
                default_port: 3592,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
            wpmmcc_protocol::OssCatalogItem {
                id: 118,
                slug: "opa".into(),
                cat: "app-backend".into(),
                name: "Open Policy Agent".into(),
                url: "https://github.com/open-policy-agent/opa".into(),
                recommended_preset: "rust-go".into(),
                default_port: 8181,
                delivery_form: "deployable_service".into(),
                tier: "L1".into(),
                status: "active".into(),
                ..Default::default()
            },
        ];

        let seed = [42u8; 32];
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());
        let oss_sha = sha256_bytes(&serde_json::to_vec(&oss_items).unwrap());
        let sk_sha = sha256_bytes(b"[]");
        let manifest = wpmmcc_protocol::OfficialCatalogSnapshotManifest {
            schema: "wpmmcc.official.catalog.v1".into(),
            catalog_version: "2026.12.26".into(),
            sequence: 1,
            issued_at: "2026-12-26T00:00:00Z".into(),
            oss_sha256: oss_sha.clone(),
            skills_sha256: sk_sha.clone(),
            industry_solutions_sha256: None,
            connectors_sha256: None,
            taxonomy_sha256: None,
            workflow_templates_sha256: None,
            public_key_b64: pub_b64.clone(),
            signature_b64: String::new(),
        };
        let sig_b64 = B64.encode(kp.sign(&manifest.canonical_signing_bytes()).as_ref());
        let cache_dir = bus.profile.data_dir.join("official-catalog-cache");
        fs::create_dir_all(&cache_dir).unwrap();
        let cached = crate::v2_hub::CachedOfficialCatalog {
            schema: manifest.schema,
            catalog_version: manifest.catalog_version,
            sequence: manifest.sequence,
            issued_at: manifest.issued_at,
            synced_at: "2026-12-26T00:00:00Z".into(),
            source_url: "https://api.wpmmcc.dev".into(),
            public_key_b64: pub_b64,
            signature_b64: sig_b64,
            oss_sha256: oss_sha,
            skills_sha256: sk_sha,
            industry_solutions_sha256: None,
            connectors_sha256: None,
            taxonomy_sha256: None,
            workflow_templates_sha256: None,
            oss_items,
            skill_items: vec![],
            taxonomy: None,
            mcp_connectors: vec![],
            workflow_templates: vec![],
        };
        fs::write(
            cache_dir.join("snapshot.json"),
            serde_json::to_vec_pretty(&cached).unwrap(),
        )
        .unwrap();

        // Unverified multi-service OSS items MUST return None (no fake node:20-alpine / python:3.12-slim!)
        assert!(bus.resolve_template_compose_recipe("oss_tpl_dify-101").is_none());
        assert!(bus.resolve_template_compose_recipe("oss_tpl_supabase-102").is_none());

        // Verified standalone OSS items return real pinned OCI recipes passing H08 least-privilege security checks
        let gotenberg = bus.resolve_template_compose_recipe("oss_tpl_gotenberg-103").unwrap();
        assert_eq!(gotenberg.image, "docker.io/gotenberg/gotenberg:8.14.1");
        assert_eq!(gotenberg.container_port, 3000);
        match gotenberg.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                has_data_volume,
                ..
            } => {
                assert!(!has_data_volume);
                validate_compose_recipe_security(compose_yaml).unwrap();
                assert!(!compose_yaml.contains("app_data:"));
            }
            _ => panic!("expected DeclarativeCompose for gotenberg"),
        }

        let meili = bus.resolve_template_compose_recipe("oss_tpl_meilisearch-104").unwrap();
        assert_eq!(meili.image, "docker.io/getmeili/meilisearch:v1.11.3");
        assert_eq!(meili.container_port, 7700);

        let minio = bus.resolve_template_compose_recipe("oss_tpl_minio-105").unwrap();
        assert_eq!(minio.image, "docker.io/minio/minio:RELEASE.2024-11-07T00-52-20Z");
        assert_eq!(minio.container_port, 9000);
        match minio.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(has_data_volume);
                assert_eq!(health_path, "/minio/health/live");
                assert!(compose_yaml.contains("\"server\""));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for minio"),
        }

        // WordPress OSS item delegates cleanly to BundledOfficial recipe
        let wp = bus.resolve_template_compose_recipe("oss_tpl_wordpress-106").unwrap();
        assert_eq!(wp.executor_kind, "docker_compose_builtin");
        assert!(matches!(
            wp.kind,
            ResolvedTemplateRecipeKind::BundledOfficial {
                official_id: "official-web-wordpress-cms",
                service_id: "cms",
                web: "wordpress",
            }
        ));

        // Stage 6 newly added H08-compliant recipes (`node-red`, `surrealdb`, `ntfy`, `chroma`)
        let nodered = bus.resolve_template_compose_recipe("oss_tpl_node-red-107").unwrap();
        assert_eq!(nodered.image, "docker.io/nodered/node-red:4.0.5");
        assert_eq!(nodered.container_port, 1880);
        match nodered.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(has_data_volume);
                assert_eq!(health_path, "/");
                assert!(compose_yaml.contains("app_data:/data"));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for node-red"),
        }

        let surreal = bus.resolve_template_compose_recipe("oss_tpl_surrealdb-108").unwrap();
        assert_eq!(surreal.image, "docker.io/surrealdb/surrealdb:v2.1.2");
        assert_eq!(surreal.container_port, 8000);
        match surreal.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(!has_data_volume);
                assert_eq!(health_path, "/health");
                assert!(compose_yaml.contains("\"0.0.0.0:8000\""));
                assert!(compose_yaml.contains("\"memory\""));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for surrealdb"),
        }

        let ntfy = bus.resolve_template_compose_recipe("oss_tpl_ntfy-109").unwrap();
        assert_eq!(ntfy.image, "docker.io/binwiederhier/ntfy:v2.11.0");
        assert_eq!(ntfy.container_port, 8080);
        match ntfy.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(!has_data_volume);
                assert_eq!(health_path, "/v1/health");
                assert!(compose_yaml.contains("\"serve\""));
                assert!(compose_yaml.contains("\":8080\""));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for ntfy"),
        }

        let chroma = bus.resolve_template_compose_recipe("oss_tpl_chroma-110").unwrap();
        assert_eq!(chroma.image, "docker.io/chromadb/chroma:0.5.20");
        assert_eq!(chroma.container_port, 8000);
        match chroma.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(has_data_volume);
                assert_eq!(health_path, "/api/v1/heartbeat");
                assert!(compose_yaml.contains("ANONYMIZED_TELEMETRY: \"FALSE\""));
                assert!(compose_yaml.contains("app_data:/chroma/chroma"));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for chroma"),
        }

        // Stage 7 Cycle 1 live-verified H08 recipes (`gatus`, `mailpit`, `homer`, `changedetection.io`)
        let gatus = bus.resolve_template_compose_recipe("oss_tpl_gatus-111").unwrap();
        assert_eq!(gatus.image, "docker.io/twinproduction/gatus:v5.15.0");
        assert_eq!(gatus.container_port, 8080);

        let mailpit = bus.resolve_template_compose_recipe("oss_tpl_mailpit-112").unwrap();
        assert_eq!(mailpit.image, "docker.io/axllent/mailpit:v1.21.5");
        assert_eq!(mailpit.container_port, 8025);

        let homer = bus.resolve_template_compose_recipe("oss_tpl_homer-113").unwrap();
        assert_eq!(homer.image, "docker.io/b4bz/homer:v24.11.2");
        assert_eq!(homer.container_port, 8080);

        let cd = bus
            .resolve_template_compose_recipe("oss_tpl_changedetection.io-114")
            .unwrap();
        assert_eq!(cd.image, "ghcr.io/dgtlmoon/changedetection.io:0.47.06");
        assert_eq!(cd.container_port, 5000);
        match cd.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(has_data_volume);
                assert_eq!(health_path, "/");
                assert!(compose_yaml.contains("app_data:/datastore"));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for changedetection.io"),
        }

        // Stage 7 Cycle 2 live-verified H08 recipes (`beszel`, `traefik`, `cerbos`, `opa`)
        let beszel = bus.resolve_template_compose_recipe("oss_tpl_henrygd-beszel-115").unwrap();
        assert_eq!(beszel.image, "docker.io/henrygd/beszel:0.9.1");
        assert_eq!(beszel.container_port, 8090);

        let traefik = bus.resolve_template_compose_recipe("oss_tpl_traefik-traefik-116").unwrap();
        assert_eq!(traefik.image, "docker.io/library/traefik:v3.2.3");
        assert_eq!(traefik.container_port, 8080);

        let cerbos = bus.resolve_template_compose_recipe("oss_tpl_cerbos-cerbos-117").unwrap();
        assert_eq!(cerbos.image, "ghcr.io/cerbos/cerbos:0.40.0");
        assert_eq!(cerbos.container_port, 3592);

        let opa = bus.resolve_template_compose_recipe("oss_tpl_opa-118").unwrap();
        assert_eq!(opa.image, "docker.io/openpolicyagent/opa:0.70.0-static");
        assert_eq!(opa.container_port, 8181);
        match opa.kind {
            ResolvedTemplateRecipeKind::DeclarativeCompose {
                ref compose_yaml,
                ref health_path,
                has_data_volume,
                ..
            } => {
                assert!(!has_data_volume);
                assert_eq!(health_path, "/health");
                assert!(compose_yaml.contains("\"--addr=0.0.0.0:8181\""));
                validate_compose_recipe_security(compose_yaml).unwrap();
            }
            _ => panic!("expected DeclarativeCompose for opa"),
        }

        drop(bus);
        let _ = fs::remove_dir_all(tmp);
    }
}
