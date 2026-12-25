//! Secret-brokered remote deployment orchestrator (`ARCH-18` · W10–W13).
//!
//! Coordinates configuration storage (`remote-targets.json`, `remote-plan.json`),
//! Keyring Vault credential brokering, topological multi-node DAG ordering,
//! pluggable SSH container / bare-metal native / server panel / cluster drivers,
//! and strict log/config secret redaction.

pub mod broker;
pub mod caddy;
pub mod config;
pub mod drivers;
pub mod error;
pub mod image_pull;
pub mod ssh;
pub mod supervisors;
pub mod topology;
pub mod tunnel;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wpmmcc_delivery::{effective_deploy_slug, prepare_release_bundle_with_docker};
use wpmmcc_env_providers::load_workspace_recipe;
use wpmmcc_pm_engine::secrets::{SecretBackend, resolve_runtime_secrets};
use wpmmcc_pm_engine::{atomic_write_json, create_dir_in_sandbox, resolve_sandbox_path_no_symlink};
use wpmmcc_protocol::{
    HardwareReport, ProjectMode, ProjectProfile, RemoteDeployReportDto, RemoteDeployStepDto,
    RemoteLogsReportDto, RemoteNodeProbeDto, RemotePlanProfileDto, RemoteProbeReportDto,
    RemoteServiceBindingDto, WpmmccProject,
};
use wpmmcc_recipe_parser::ServiceSpec;

use crate::broker::{load_target_auth, scrub_remote_output};
use crate::config::{
    StoredRemoteTarget, load_remote_plan, load_targets_store, refuse_plaintext_secret_fields,
    validate_identifier, validate_plan_profile,
};
use crate::drivers::{DriverContext, NodeDeploySlice, select_driver};
use crate::error::RemoteDeployError;
use crate::topology::{
    build_deployment_waves, inspect_topology_warnings, preferred_node_interconnect_addr,
    resolve_binding_cross_node_env,
};

const REMOTE_RELEASES_DIR_REL: &str = ".wpmmcc-dev/remote-releases";

/// Pure non-secret per-service release snapshot persisted alongside remote release history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRemoteServiceSnapshot {
    pub service_id: String,
    pub target_id: String,
    pub driver_used: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_yaml: Option<String>,
}

/// Pure non-secret metadata + sanitized Compose snapshot for a healthy deployed release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRemoteRelease {
    pub release_id: String,
    pub version: String,
    pub deployed_at: String,
    pub env_tier: String,
    pub deploy_slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_rel_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_yaml: Option<String>,
    #[serde(default)]
    pub services: BTreeMap<String, StoredRemoteServiceSnapshot>,
}

/// Per-profile remote release history stored under `<project>/.wpmmcc-dev/remote-releases/<profile>.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRemoteReleaseHistory {
    pub schema_version: String,
    pub profile_name: String,
    #[serde(default)]
    pub current_release: Option<String>,
    #[serde(default)]
    pub previous_release: Option<String>,
    #[serde(default)]
    pub releases: BTreeMap<String, StoredRemoteRelease>,
}

impl StoredRemoteReleaseHistory {
    pub fn empty(profile_name: &str) -> Self {
        Self {
            schema_version: "1.0".to_string(),
            profile_name: profile_name.to_string(),
            current_release: None,
            previous_release: None,
            releases: BTreeMap::new(),
        }
    }
}

fn release_history_rel_path(profile_name: &str) -> Result<String, RemoteDeployError> {
    let safe_profile = validate_identifier(profile_name, "profile_name")?;
    Ok(format!("{REMOTE_RELEASES_DIR_REL}/{safe_profile}.json"))
}

pub fn load_release_history(
    project_root: &Path,
    profile_name: &str,
) -> Result<StoredRemoteReleaseHistory, RemoteDeployError> {
    let rel = release_history_rel_path(profile_name)?;
    let path = resolve_sandbox_path_no_symlink(project_root, &rel)?;
    if !path.exists() {
        return Ok(StoredRemoteReleaseHistory::empty(profile_name));
    }
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() {
        return Err(RemoteDeployError::SecurityBlocked(format!(
            "远端发布历史文件禁止为符号链接: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(&path)?;
    let parsed: StoredRemoteReleaseHistory = serde_json::from_str(&raw)?;
    Ok(parsed)
}

pub fn save_release_history(
    project_root: &Path,
    profile_name: &str,
    history: &StoredRemoteReleaseHistory,
) -> Result<(), RemoteDeployError> {
    let _ = create_dir_in_sandbox(project_root, REMOTE_RELEASES_DIR_REL)?;
    let rel = release_history_rel_path(profile_name)?;
    let path = resolve_sandbox_path_no_symlink(project_root, &rel)?;
    let value = serde_json::to_value(history)?;
    refuse_plaintext_secret_fields(&value, "remote-releases")?;
    atomic_write_json(&path, &value)?;
    Ok(())
}

fn validate_release_selector(raw: &str) -> Result<String, RemoteDeployError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.starts_with('.')
        || clean.contains("..")
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "回滚目标版本号非法（仅允许 ASCII 字母/数字/点/连字符/下划线）: `{raw}`"
        )));
    }
    Ok(clean.to_string())
}

pub fn resolve_release_from_history<'a>(
    history: &'a StoredRemoteReleaseHistory,
    requested: Option<&str>,
) -> Option<&'a StoredRemoteRelease> {
    let req = match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => r,
        None => {
            let prev_id = history.previous_release.as_deref()?;
            return history.releases.get(prev_id);
        }
    };
    if let Some(exact) = history.releases.get(req) {
        return Some(exact);
    }
    let norm_ver = req.trim_start_matches('v');
    let exact_v = format!("v{norm_ver}");
    let v_prefix = format!("v{norm_ver}-");
    history
        .releases
        .values()
        .filter(|rel| {
            rel.version.trim_start_matches('v') == norm_ver
                || rel.release_id == exact_v
                || rel.release_id.starts_with(&v_prefix)
        })
        .max_by(|a, b| {
            a.deployed_at
                .cmp(&b.deployed_at)
                .then_with(|| a.release_id.cmp(&b.release_id))
        })
}

fn load_compose_from_release_dir(project_root: &Path, rel_or_ver: &str) -> Option<String> {
    let clean = rel_or_ver.trim();
    if clean.is_empty() || clean.contains("..") || clean.contains(['/', '\\', '\0']) {
        return None;
    }
    let norm = clean.trim_start_matches('v');
    let candidates = [
        format!("releases/{clean}/deploy/docker-compose.prod.yml"),
        format!("releases/v{norm}/deploy/docker-compose.prod.yml"),
    ];
    for rel in candidates {
        if let Ok(path) = resolve_sandbox_path_no_symlink(project_root, &rel)
            && path.is_file()
            && let Ok(content) = fs::read_to_string(&path)
            && !content.trim().is_empty()
        {
            return Some(content);
        }
    }
    None
}

fn load_compose_from_stored_release(
    project_root: &Path,
    stored: &StoredRemoteRelease,
) -> Option<String> {
    if let Some(ref bundle_rel) = stored.bundle_rel_dir {
        let rel = format!(
            "{}/deploy/docker-compose.prod.yml",
            bundle_rel.trim_end_matches('/')
        );
        if let Ok(path) = resolve_sandbox_path_no_symlink(project_root, &rel)
            && path.is_file()
            && let Ok(content) = fs::read_to_string(&path)
            && !content.trim().is_empty()
        {
            return Some(content);
        }
    }
    load_compose_from_release_dir(project_root, &stored.version)
        .or_else(|| load_compose_from_release_dir(project_root, &stored.release_id))
}

fn resolve_bundle_dir_for_stored_release(
    project_root: &Path,
    stored: &StoredRemoteRelease,
) -> PathBuf {
    if let Some(ref bundle_rel) = stored.bundle_rel_dir
        && let Ok(path) = resolve_sandbox_path_no_symlink(project_root, bundle_rel)
    {
        return path;
    }
    project_root
        .join("releases")
        .join(format!("v{}", stored.version.trim_start_matches('v')))
}

pub fn resolve_active_profile<'a>(
    plan: &'a config::StoredRemotePlan,
    requested_profile: Option<&str>,
) -> Result<&'a RemotePlanProfileDto, RemoteDeployError> {
    let target_name = requested_profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&plan.active_profile);
    plan.profiles
        .iter()
        .find(|p| p.profile_name == target_name)
        .or_else(|| {
            if requested_profile.is_none() && plan.profiles.len() == 1 {
                plan.profiles.first()
            } else {
                None
            }
        })
        .ok_or_else(|| {
            RemoteDeployError::NotFound(format!(
                "项目尚未配置名为 `{target_name}` 的远程部署方案；请先在桌面端配置或通过 CLI `remote plan apply` 添加方案。"
            ))
        })
}

/// Execute L0 read-only probe across all target nodes referenced by a plan profile,
/// compute DAG wave order, and surface cross-arch / mesh security warnings.
#[allow(clippy::too_many_arguments)]
pub async fn probe_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    host_hw: Option<&HardwareReport>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteProbeReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?;
    let dag_waves = build_deployment_waves(profile)?;

    let mut needed_target_ids = BTreeSet::new();
    for b in &profile.bindings {
        needed_target_ids.insert(b.target_id.clone());
    }
    if let Some(ref c) = profile.cluster_spec {
        if let Some(ref m) = c.manager_target_id {
            needed_target_ids.insert(m.clone());
        }
        for w in &c.worker_target_ids {
            needed_target_ids.insert(w.clone());
        }
        if let Some(ref g) = c.lb_gateway_target_id {
            needed_target_ids.insert(g.clone());
        }
    }

    let mut nodes = Vec::new();
    let mut cross_arch_warnings = Vec::new();
    let local_arch = host_hw.map(|h| h.arch.as_str()).unwrap_or(std::env::consts::ARCH);

    for tid in needed_target_ids {
        let Some(target) = targets_store.targets.iter().find(|t| t.target_id == tid) else {
            nodes.push(RemoteNodeProbeDto {
                target_id: tid.clone(),
                host: String::new(),
                reachable: false,
                host_key_sha256: None,
                host_key_trusted: false,
                os: None,
                arch: None,
                distro: None,
                cpu_cores: None,
                mem_total_mb: None,
                disk_free_mb: None,
                docker_installed: false,
                compose_v2: false,
                systemd_available: false,
                launchd_available: false,
                caddy_installed: false,
                tailscale_ip: None,
                wireguard_ifaces: vec![],
                gpu_summary: None,
                panel_version: None,
                mirror_compat_warnings: vec![],
                error_code: Some("INVALID_PARAMS".into()),
                error_message: Some(format!("未找到目标 `{tid}`，请在目标清册中补充登记")),
            });
            continue;
        };
        let auth = load_target_auth(secrets, &target.target_id)?;
        let binding_hint = profile.bindings.iter().find(|b| b.target_id == target.target_id);
        let drv = select_driver(target, binding_hint)?;
        let ctx = DriverContext {
            project,
            project_root,
            target,
            auth: &auth,
            mirror_preset,
            mirrors_override_path,
        };
        match drv.probe_readonly(&ctx).await {
            Ok(mut np) => {
                if let Some(ref remote_arch) = np.arch {
                    let norm_local = if local_arch == "aarch64" { "arm64" } else if local_arch == "x86_64" { "amd64" } else { local_arch };
                    if remote_arch != norm_local {
                        let msg = format!(
                            "跨架构提示：本机 `{norm_local}` 与远端 `{}` (`{remote_arch}`) 不同，容器镜像建议使用 `--platform linux/{remote_arch}` 构建或走远端构建。",
                            np.target_id
                        );
                        np.mirror_compat_warnings.push(msg.clone());
                        cross_arch_warnings.push(msg);
                    }
                }
                nodes.push(np);
            }
            Err(err) => {
                // T11: surface observed fingerprint on unpinned first-trust so UI can ask a human.
                let observed_fp = match &err {
                    RemoteDeployError::HostKeyNotPinned { observed_sha256 } => {
                        Some(observed_sha256.clone())
                    }
                    _ => None,
                };
                nodes.push(RemoteNodeProbeDto {
                    target_id: target.target_id.clone(),
                    host: target.host.clone(),
                    reachable: false,
                    host_key_sha256: observed_fp,
                    host_key_trusted: false,
                    os: target.os.clone(),
                    arch: target.arch.clone(),
                    distro: None,
                    cpu_cores: None,
                    mem_total_mb: None,
                    disk_free_mb: None,
                    docker_installed: false,
                    compose_v2: false,
                    systemd_available: false,
                    launchd_available: false,
                    caddy_installed: false,
                    tailscale_ip: None,
                    wireguard_ifaces: vec![],
                    gpu_summary: None,
                    panel_version: None,
                    mirror_compat_warnings: vec![],
                    error_code: serde_json::to_value(err.protocol_error_code())
                        .ok()
                        .and_then(|v| v.as_str().map(ToOwned::to_owned)),
                    error_message: Some(scrub_remote_output(&err.to_string(), Some(&auth))),
                });
            }
        }
    }

    let topology_warnings = inspect_topology_warnings(profile, &targets_store.targets, &nodes);
    let healthy = !nodes.is_empty() && nodes.iter().all(|n| n.reachable);

    Ok(RemoteProbeReportDto {
        profile_name: profile.profile_name.clone(),
        nodes,
        dag_waves,
        topology_warnings,
        cross_arch_warnings,
        healthy,
    })
}

/// Standalone read-only probe of a single target in `remote-targets.json` without requiring a `project_dir`
/// (`remote.target.probe`). Loads target metadata + Vault credentials and invokes the matching SSH or panel
/// driver's `probe_readonly`.
pub async fn probe_single_target(
    data_dir: &Path,
    secrets: &SecretBackend,
    target_id: &str,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteNodeProbeDto, RemoteDeployError> {
    let clean_id = validate_identifier(target_id, "target_id")?;
    let targets_store = load_targets_store(data_dir)?;
    let target = targets_store
        .targets
        .iter()
        .find(|t| t.target_id == clean_id)
        .ok_or_else(|| {
            RemoteDeployError::NotFound(format!(
                "未找到远端目标 `{clean_id}`，请先通过 remote.target.upsert 登记"
            ))
        })?;
    let auth = load_target_auth(secrets, &target.target_id)?;
    let drv = select_driver(target, None)?;
    let standalone_project = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: format!("standalone_probe_{clean_id}"),
        slug: clean_id.clone(),
        name: target.display_name.clone(),
        profile: ProjectProfile::Web,
        mode: ProjectMode::DeployProd,
        governance_level: "standard".to_string(),
        created_at: Utc::now().to_rfc3339(),
        spec_frozen: false,
        code_baseline: None,
    };
    let ctx = DriverContext {
        project: &standalone_project,
        project_root: data_dir,
        target,
        auth: &auth,
        mirror_preset,
        mirrors_override_path,
    };
    match drv.probe_readonly(&ctx).await {
        Ok(np) => Ok(np),
        Err(err) => {
            let observed_fp = match &err {
                RemoteDeployError::HostKeyNotPinned { observed_sha256 } => {
                    Some(observed_sha256.clone())
                }
                _ => None,
            };
            Ok(RemoteNodeProbeDto {
                target_id: target.target_id.clone(),
                host: target.host.clone(),
                reachable: false,
                host_key_sha256: observed_fp,
                host_key_trusted: false,
                os: target.os.clone(),
                arch: target.arch.clone(),
                distro: None,
                cpu_cores: None,
                mem_total_mb: None,
                disk_free_mb: None,
                docker_installed: false,
                compose_v2: false,
                systemd_available: false,
                launchd_available: false,
                caddy_installed: false,
                tailscale_ip: None,
                wireguard_ifaces: vec![],
                gpu_summary: None,
                panel_version: None,
                mirror_compat_warnings: vec![],
                error_code: serde_json::to_value(err.protocol_error_code())
                    .ok()
                    .and_then(|v| v.as_str().map(ToOwned::to_owned)),
                error_message: Some(scrub_remote_output(&err.to_string(), Some(&auth))),
            })
        }
    }
}

/// Offline / dry-run DAG & compatibility diff planning (`remote.plan.diff`).
#[allow(clippy::too_many_arguments)]
pub async fn diff_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    requested_profile: Option<&str>,
    proposal_id: Option<&str>,
    host_hw: Option<&HardwareReport>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteProbeReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let profile: RemotePlanProfileDto = if let Some(pid) = proposal_id.map(str::trim).filter(|s| !s.is_empty()) {
        let props = config::list_pending_proposals(project_root)?;
        props
            .into_iter()
            .find(|p| p.proposal_id == pid)
            .map(|p| p.plan_profile)
            .ok_or_else(|| RemoteDeployError::NotFound(format!("未找到提案 `{pid}`")))?
    } else {
        let plan = load_remote_plan(project_root)?;
        resolve_active_profile(&plan, requested_profile)?.clone()
    };

    let dag_waves = build_deployment_waves(&profile)?;
    let compat = wpmmcc_runtime_mgr::smart_resolver::analyze_mirror_compatibility(
        wpmmcc_runtime_mgr::smart_resolver::CompatCheckInput {
            project_dir: Some(project_root),
            preset: mirror_preset,
            override_path: mirrors_override_path,
            hardware: host_hw,
            target_tool: None,
            target_version: None,
            check_remote: false,
        },
    )
    .await;

    let mut nodes = Vec::new();
    for b in &profile.bindings {
        if let Some(tgt) = targets_store.targets.iter().find(|t| t.target_id == b.target_id)
            && !nodes.iter().any(|n: &RemoteNodeProbeDto| n.target_id == tgt.target_id)
        {
            nodes.push(RemoteNodeProbeDto {
                target_id: tgt.target_id.clone(),
                host: tgt.host.clone(),
                reachable: true,
                host_key_sha256: tgt.ssh_config.as_ref().and_then(|s| s.host_key_sha256.clone()),
                host_key_trusted: true,
                os: tgt.os.clone(),
                arch: tgt.arch.clone(),
                distro: None,
                cpu_cores: None,
                mem_total_mb: None,
                disk_free_mb: None,
                docker_installed: true,
                compose_v2: true,
                systemd_available: tgt.os.as_deref() == Some("linux"),
                launchd_available: tgt.os.as_deref() == Some("macos"),
                caddy_installed: true,
                tailscale_ip: tgt.mesh_ip.clone(),
                wireguard_ifaces: vec![],
                gpu_summary: None,
                panel_version: None,
                mirror_compat_warnings: compat
                    .issues
                    .iter()
                    .map(|i| format!("[{}] {}", i.code, i.title))
                    .collect(),
                error_code: None,
                error_message: None,
            });
        }
    }
    let topology_warnings = inspect_topology_warnings(&profile, &targets_store.targets, &nodes);
    let healthy = compat.healthy && topology_warnings.is_empty();
    let _ = project;
    Ok(RemoteProbeReportDto {
        profile_name: profile.profile_name,
        nodes,
        dag_waves,
        topology_warnings,
        cross_arch_warnings: vec![],
        healthy,
    })
}

/// Execute authorized remote deployment across DAG waves (single host, native, panel, split, or cluster).
#[allow(clippy::too_many_arguments)]
pub async fn deploy_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    version: Option<&str>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteDeployReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?.clone();
    validate_plan_profile(&profile, &targets_store)?;
    let dag_waves = build_deployment_waves(&profile)?;
    let mut history = load_release_history(project_root, &profile.profile_name)?;
    let prior_healthy_release = history
        .current_release
        .as_deref()
        .and_then(|cur| history.releases.get(cur))
        .cloned();

    let clean_ver = version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.0.0")
        .to_string();
    let release_id = format!(
        "v{}-{}",
        clean_ver.trim_start_matches('v'),
        &Uuid::new_v4().simple().to_string()[..6]
    );
    let deploy_slug = effective_deploy_slug(project);

    // Stage verified clean release bundle via existing 5-check preflight & bundle generator
    let prep_val = prepare_release_bundle_with_docker(project_root, project, &clean_ver, None)
        .map_err(RemoteDeployError::SecurityBlocked)?;
    let bundle_dir = prep_val["release_dir"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            prep_val["bundle_dir"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            project_root
                .join("releases")
                .join(format!("v{}", clean_ver.trim_start_matches('v')))
        });
    let compose_yaml = std::fs::read_to_string(bundle_dir.join("deploy/docker-compose.prod.yml")).ok();
    let recipe = load_workspace_recipe(project_root).ok();
    let shared_secrets =
        resolve_runtime_secrets(secrets, project_root, &project.project_id, &profile.env_tier);

    let mut service_endpoints: BTreeMap<String, String> = BTreeMap::new();
    let mut steps = Vec::new();
    let mut public_urls = Vec::new();
    let mut log_excerpt = Vec::new();
    let mut mutated_slices: Vec<(RemoteServiceBindingDto, StoredRemoteTarget, NodeDeploySlice)> =
        Vec::new();
    let mut deployed_services: BTreeMap<String, StoredRemoteServiceSnapshot> = BTreeMap::new();
    let eff_preset = profile
        .mirror_preset_override
        .as_deref()
        .unwrap_or(mirror_preset);

    for (wave_idx, svc_ids) in dag_waves.iter().enumerate() {
        for svc_id in svc_ids {
            let Some(binding) = profile.bindings.iter().find(|b| &b.service_id == svc_id) else {
                continue;
            };
            let target = targets_store
                .targets
                .iter()
                .find(|t| t.target_id == binding.target_id)
                .ok_or_else(|| {
                    RemoteDeployError::NotFound(format!(
                        "目标节点 `{}` 未找到",
                        binding.target_id
                    ))
                })?;
            let auth = load_target_auth(secrets, &target.target_id)?;
            let svc_spec: Option<ServiceSpec> = recipe
                .as_ref()
                .and_then(|r| r.services.iter().find(|s| &s.id == svc_id).cloned());
            let sharded_env =
                resolve_binding_cross_node_env(binding, &service_endpoints, &shared_secrets);

            let effective_compose = compose_yaml.clone().map(|yaml| {
                if let Some(ref cs) = profile.cluster_spec
                    && cs.mode == "docker_swarm"
                {
                    let img = format!("wpmmcc-{deploy_slug}-{svc_id}:latest");
                    format!(
                        "{yaml}\n# Swarm Cluster Override\n{}",
                        drivers::cluster::render_swarm_stack_override(
                            svc_id,
                            &img,
                            cs,
                            &format!("wpmmcc-{deploy_slug}-net")
                        )
                    )
                } else {
                    yaml
                }
            });

            let slice = NodeDeploySlice {
                release_id: release_id.clone(),
                deploy_slug: deploy_slug.clone(),
                binding: binding.clone(),
                service_spec: svc_spec.clone(),
                bundle_dir: bundle_dir.clone(),
                compose_yaml: effective_compose.clone(),
                sharded_env,
                preserve_volumes: profile.preserve_volumes,
                preserve_remote_env: profile.preserve_remote_env,
                tls_mode: binding
                    .tls_mode
                    .clone()
                    .unwrap_or_else(|| profile.tls_mode.clone()),
            };

            let drv = select_driver(target, Some(binding))?;
            let ctx = DriverContext {
                project,
                project_root,
                target,
                auth: &auth,
                mirror_preset: eff_preset,
                mirrors_override_path,
            };

            let started = Instant::now();
            match drv.apply_deploy(&ctx, &slice).await {
                Ok(res) => {
                    let health = drv.verify_health(&ctx, &slice).await.unwrap_or_else(|e| {
                        drivers::HealthVerification {
                            healthy: false,
                            message: scrub_remote_output(&e.to_string(), Some(&auth)),
                            log_excerpt: vec![],
                        }
                    });
                    let port = svc_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
                    let (routable_ip, _) =
                        preferred_node_interconnect_addr(target, None, &profile.interconnect);
                    service_endpoints
                        .insert(svc_id.clone(), format!("{routable_ip}:{port}"));

                    for u in &res.public_urls {
                        if !public_urls.contains(u) {
                            public_urls.push(u.clone());
                        }
                    }
                    log_excerpt.extend(
                        res.log_excerpt
                            .into_iter()
                            .map(|l| scrub_remote_output(&l, Some(&auth))),
                    );
                    let driver_used = res.driver_used.clone();
                    steps.push(RemoteDeployStepDto {
                        wave: wave_idx as u32,
                        service_id: svc_id.clone(),
                        target_id: target.target_id.clone(),
                        driver_used: res.driver_used,
                        status: if health.healthy {
                            "deployed".into()
                        } else {
                            "unhealthy".into()
                        },
                        release_id: Some(res.release_id),
                        endpoint_resolved: res.endpoint_resolved,
                        health_ok: health.healthy,
                        elapsed_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                        message: if health.healthy {
                            res.message
                        } else {
                            format!("{}（健康检查未通过: {}）", res.message, health.message)
                        },
                    });
                    mutated_slices.push((binding.clone(), target.clone(), slice.clone()));
                    if !health.healthy {
                        log_excerpt.extend(
                            health
                                .log_excerpt
                                .into_iter()
                                .map(|l| scrub_remote_output(&l, Some(&auth))),
                        );
                        let mut rolled_back = false;
                        let rollback_detail = if let Some(ref prev_rel) = prior_healthy_release {
                            let mut all_ok = true;
                            for (rb_binding, rb_target, rb_failed_slice) in
                                mutated_slices.iter().rev()
                            {
                                let rb_auth = match load_target_auth(secrets, &rb_target.target_id)
                                {
                                    Ok(a) => a,
                                    Err(e) => {
                                        all_ok = false;
                                        log_excerpt.push(format!(
                                            "rollback auth failed for `{}`: {e}",
                                            rb_binding.service_id
                                        ));
                                        continue;
                                    }
                                };
                                let rb_drv = match select_driver(rb_target, Some(rb_binding)) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        all_ok = false;
                                        log_excerpt.push(scrub_remote_output(
                                            &e.to_string(),
                                            Some(&rb_auth),
                                        ));
                                        continue;
                                    }
                                };
                                let prev_compose = prev_rel
                                    .services
                                    .get(&rb_binding.service_id)
                                    .and_then(|s| s.compose_yaml.clone())
                                    .or_else(|| prev_rel.compose_yaml.clone())
                                    .or_else(|| {
                                        load_compose_from_stored_release(project_root, prev_rel)
                                    });
                                let prev_slice = NodeDeploySlice {
                                    release_id: prev_rel.release_id.clone(),
                                    deploy_slug: deploy_slug.clone(),
                                    binding: rb_binding.clone(),
                                    service_spec: rb_failed_slice.service_spec.clone(),
                                    bundle_dir: resolve_bundle_dir_for_stored_release(
                                        project_root,
                                        prev_rel,
                                    ),
                                    compose_yaml: prev_compose,
                                    sharded_env: rb_failed_slice.sharded_env.clone(),
                                    preserve_volumes: true,
                                    preserve_remote_env: true,
                                    tls_mode: rb_failed_slice.tls_mode.clone(),
                                };
                                let rb_ctx = DriverContext {
                                    project,
                                    project_root,
                                    target: rb_target,
                                    auth: &rb_auth,
                                    mirror_preset: eff_preset,
                                    mirrors_override_path,
                                };
                                match rb_drv
                                    .rollback(&rb_ctx, &prev_slice, Some(&prev_rel.release_id))
                                    .await
                                {
                                    Ok(rb_res) => {
                                        log_excerpt.extend(
                                            rb_res
                                                .log_excerpt
                                                .into_iter()
                                                .map(|l| scrub_remote_output(&l, Some(&rb_auth))),
                                        );
                                        let rb_health = rb_drv
                                            .verify_health(&rb_ctx, &prev_slice)
                                            .await
                                            .unwrap_or_else(|e| drivers::HealthVerification {
                                                healthy: false,
                                                message: scrub_remote_output(
                                                    &e.to_string(),
                                                    Some(&rb_auth),
                                                ),
                                                log_excerpt: vec![],
                                            });
                                        if !rb_health.healthy {
                                            all_ok = false;
                                            log_excerpt.push(format!(
                                                "rollback health check failed for `{}`: {}",
                                                rb_binding.service_id, rb_health.message
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        all_ok = false;
                                        log_excerpt.push(format!(
                                            "rollback failed for `{}`: {}",
                                            rb_binding.service_id,
                                            scrub_remote_output(&e.to_string(), Some(&rb_auth))
                                        ));
                                    }
                                }
                            }
                            rolled_back = all_ok;
                            if all_ok {
                                format!("已自动回滚至上一健康版本 `{}`。", prev_rel.release_id)
                            } else {
                                format!(
                                    "尝试自动回滚至上一健康版本 `{}` 失败，请人工排查。",
                                    prev_rel.release_id
                                )
                            }
                        } else {
                            "无上一健康版本快照，未执行自动回滚。".to_string()
                        };
                        let error_code = if rolled_back {
                            "HEALTHCHECK_TIMEOUT_ROLLED_BACK"
                        } else if prior_healthy_release.is_some() {
                            "HEALTHCHECK_FAILED_ROLLBACK_FAILED"
                        } else {
                            "HEALTHCHECK_FAILED_NO_PRIOR_RELEASE"
                        };
                        return Ok(RemoteDeployReportDto {
                            deploy_id: format!("rdep_{}", &Uuid::new_v4().simple().to_string()[..8]),
                            profile_name: profile.profile_name,
                            env_tier: profile.env_tier,
                            strategy: profile.strategy,
                            release_id,
                            dry_run: false,
                            ok: false,
                            rolled_back,
                            public_urls,
                            steps,
                            redacted_log_excerpt: log_excerpt,
                            error_code: Some(error_code.into()),
                            summary: format!(
                                "第 {} 波次服务 `{svc_id}` 健康检查失败：{rollback_detail}",
                                wave_idx + 1
                            ),
                        });
                    }
                    deployed_services.insert(
                        svc_id.clone(),
                        StoredRemoteServiceSnapshot {
                            service_id: svc_id.clone(),
                            target_id: target.target_id.clone(),
                            driver_used,
                            compose_yaml: effective_compose
                                .as_deref()
                                .map(|y| scrub_remote_output(y, Some(&auth))),
                        },
                    );
                }
                Err(err) => {
                    steps.push(RemoteDeployStepDto {
                        wave: wave_idx as u32,
                        service_id: svc_id.clone(),
                        target_id: target.target_id.clone(),
                        driver_used: drv.driver_id().to_string(),
                        status: "failed".into(),
                        release_id: Some(release_id.clone()),
                        endpoint_resolved: None,
                        health_ok: false,
                        elapsed_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                        message: scrub_remote_output(&err.to_string(), Some(&auth)),
                    });
                    return Ok(RemoteDeployReportDto {
                        deploy_id: format!("rdep_{}", &Uuid::new_v4().simple().to_string()[..8]),
                        profile_name: profile.profile_name,
                        env_tier: profile.env_tier,
                        strategy: profile.strategy,
                        release_id,
                        dry_run: false,
                        ok: false,
                        rolled_back: false,
                        public_urls,
                        steps,
                        redacted_log_excerpt: log_excerpt,
                        error_code: Some(format!("{:?}", err.protocol_error_code())),
                        summary: format!(
                            "第 {} 波次部署服务 `{svc_id}` 失败: {}",
                            wave_idx + 1,
                            err.remediation_hint()
                        ),
                    });
                }
            }
        }
    }

    let bundle_rel_dir = bundle_dir
        .strip_prefix(project_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"));
    let stored_release = StoredRemoteRelease {
        release_id: release_id.clone(),
        version: clean_ver,
        deployed_at: Utc::now().to_rfc3339(),
        env_tier: profile.env_tier.clone(),
        deploy_slug,
        bundle_rel_dir,
        compose_yaml: compose_yaml
            .as_deref()
            .map(|y| scrub_remote_output(y, None)),
        services: deployed_services,
    };
    if history.current_release.as_deref() != Some(release_id.as_str()) {
        if history.current_release.is_some() {
            history.previous_release = history.current_release.clone();
        }
        history.current_release = Some(release_id.clone());
    }
    history.releases.insert(release_id.clone(), stored_release);
    save_release_history(project_root, &profile.profile_name, &history)?;

    Ok(RemoteDeployReportDto {
        deploy_id: format!("rdep_{}", &Uuid::new_v4().simple().to_string()[..8]),
        profile_name: profile.profile_name.clone(),
        env_tier: profile.env_tier.clone(),
        strategy: profile.strategy.clone(),
        release_id,
        dry_run: false,
        ok: true,
        rolled_back: false,
        public_urls,
        steps,
        redacted_log_excerpt: log_excerpt,
        error_code: None,
        summary: format!(
            "方案 `{}` 已按 {} 层 DAG 波次成功完成远程发布。",
            profile.profile_name,
            dag_waves.len().max(1)
        ),
    })
}

/// Fetch secret-redacted logs for a bound remote service (`remote.logs`).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_service_logs(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    service_id: &str,
    tail: Option<u32>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteLogsReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?;
    let binding = profile
        .bindings
        .iter()
        .find(|b| b.service_id == service_id)
        .ok_or_else(|| {
            RemoteDeployError::NotFound(format!(
                "方案 `{}` 中未绑定服务 `{service_id}`",
                profile.profile_name
            ))
        })?;
    let target: &StoredRemoteTarget = targets_store
        .targets
        .iter()
        .find(|t| t.target_id == binding.target_id)
        .ok_or_else(|| RemoteDeployError::NotFound(format!("未找到目标 `{}`", binding.target_id)))?;
    let auth = load_target_auth(secrets, &target.target_id)?;
    let drv = select_driver(target, Some(binding))?;
    let deploy_slug = effective_deploy_slug(project);
    let slice = NodeDeploySlice {
        release_id: "current".into(),
        deploy_slug,
        binding: binding.clone(),
        service_spec: None,
        bundle_dir: project_root.to_path_buf(),
        compose_yaml: None,
        sharded_env: Default::default(),
        preserve_volumes: profile.preserve_volumes,
        preserve_remote_env: profile.preserve_remote_env,
        tls_mode: profile.tls_mode.clone(),
    };
    let ctx = DriverContext {
        project,
        project_root,
        target,
        auth: &auth,
        mirror_preset,
        mirrors_override_path,
    };
    let t = tail.unwrap_or(80).clamp(10, 500);
    let lines = drv.fetch_logs_redacted(&ctx, &slice, t).await?;
    Ok(RemoteLogsReportDto {
        profile_name: profile.profile_name.clone(),
        service_id: service_id.to_string(),
        target_id: target.target_id.clone(),
        driver_used: drv.driver_id().to_string(),
        tail: t,
        lines,
    })
}

/// Explicitly roll back one service or all services in a remote plan profile (`remote.rollback`).
#[allow(clippy::too_many_arguments)]
pub async fn rollback_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    service_filter: Option<&str>,
    to_release: Option<&str>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteDeployReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?.clone();
    validate_plan_profile(&profile, &targets_store)?;
    let deploy_slug = effective_deploy_slug(project);

    let selected: Vec<&RemoteServiceBindingDto> = profile
        .bindings
        .iter()
        .filter(|b| service_filter.is_none_or(|f| f == b.service_id))
        .collect();
    if selected.is_empty() {
        return Err(RemoteDeployError::NotFound(
            "未匹配到需要回滚的服务绑定".into(),
        ));
    }

    let mut history = load_release_history(project_root, &profile.profile_name)?;
    let (target_release_id, stored_release_opt, disk_compose_opt) =
        if let Some(req_raw) = to_release.map(str::trim).filter(|s| !s.is_empty()) {
            let clean_req = validate_release_selector(req_raw)?;
            if let Some(stored) = resolve_release_from_history(&history, Some(&clean_req)).cloned()
            {
                (stored.release_id.clone(), Some(stored), None)
            } else if let Some(disk_compose) =
                load_compose_from_release_dir(project_root, &clean_req)
            {
                (
                    format!("v{}", clean_req.trim_start_matches('v')),
                    None,
                    Some(disk_compose),
                )
            } else {
                return Err(RemoteDeployError::NotFound(format!(
                    "未找到回滚目标版本 `{clean_req}` 的远端发布记录或本地交付快照"
                )));
            }
        } else if let Some(stored) = resolve_release_from_history(&history, None).cloned() {
            (stored.release_id.clone(), Some(stored), None)
        } else {
            return Err(RemoteDeployError::NotFound(format!(
                "部署方案 `{}` 无上一健康版本记录，拒绝盲目回滚",
                profile.profile_name
            )));
        };

    let mut steps = Vec::new();
    let mut final_rel = target_release_id.clone();
    let eff_preset = profile
        .mirror_preset_override
        .as_deref()
        .unwrap_or(mirror_preset);

    for &binding in &selected {
        let target = targets_store
            .targets
            .iter()
            .find(|t| t.target_id == binding.target_id)
            .ok_or_else(|| {
                RemoteDeployError::NotFound(format!("未找到目标 `{}`", binding.target_id))
            })?;
        let auth = load_target_auth(secrets, &target.target_id)?;
        let drv = select_driver(target, Some(binding))?;
        let compose_yaml = stored_release_opt
            .as_ref()
            .and_then(|rel| {
                rel.services
                    .get(&binding.service_id)
                    .and_then(|s| s.compose_yaml.clone())
                    .or_else(|| rel.compose_yaml.clone())
                    .or_else(|| load_compose_from_stored_release(project_root, rel))
            })
            .or_else(|| disk_compose_opt.clone());
        let bundle_dir = stored_release_opt
            .as_ref()
            .map(|rel| resolve_bundle_dir_for_stored_release(project_root, rel))
            .unwrap_or_else(|| {
                project_root
                    .join("releases")
                    .join(format!("v{}", target_release_id.trim_start_matches('v')))
            });
        let slice = NodeDeploySlice {
            release_id: target_release_id.clone(),
            deploy_slug: deploy_slug.clone(),
            binding: binding.clone(),
            service_spec: None,
            bundle_dir,
            compose_yaml,
            sharded_env: Default::default(),
            preserve_volumes: true,
            preserve_remote_env: true,
            tls_mode: binding
                .tls_mode
                .clone()
                .unwrap_or_else(|| profile.tls_mode.clone()),
        };
        let ctx = DriverContext {
            project,
            project_root,
            target,
            auth: &auth,
            mirror_preset: eff_preset,
            mirrors_override_path,
        };
        let started = Instant::now();
        let res = drv.rollback(&ctx, &slice, Some(&target_release_id)).await?;
        let health = drv.verify_health(&ctx, &slice).await.unwrap_or_else(|e| {
            drivers::HealthVerification {
                healthy: false,
                message: scrub_remote_output(&e.to_string(), Some(&auth)),
                log_excerpt: vec![],
            }
        });
        if !health.healthy {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "回滚服务 `{}` 至版本 `{target_release_id}` 后健康检查失败: {}",
                binding.service_id, health.message
            )));
        }
        final_rel = res.release_id.clone();
        steps.push(RemoteDeployStepDto {
            wave: 0,
            service_id: binding.service_id.clone(),
            target_id: target.target_id.clone(),
            driver_used: res.driver_used,
            status: "rolled_back".into(),
            release_id: Some(res.release_id),
            endpoint_resolved: res.endpoint_resolved,
            health_ok: true,
            elapsed_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
            message: res.message,
        });
    }

    if service_filter.is_none() || selected.len() == profile.bindings.len() {
        if history.current_release.as_deref() != Some(final_rel.as_str()) {
            if history.current_release.is_some() {
                history.previous_release = history.current_release.clone();
            }
            history.current_release = Some(final_rel.clone());
        }
        if !history.releases.contains_key(&final_rel) {
            history.releases.insert(
                final_rel.clone(),
                StoredRemoteRelease {
                    release_id: final_rel.clone(),
                    version: final_rel.trim_start_matches('v').to_string(),
                    deployed_at: Utc::now().to_rfc3339(),
                    env_tier: profile.env_tier.clone(),
                    deploy_slug,
                    bundle_rel_dir: Some(format!(
                        "releases/v{}",
                        final_rel.trim_start_matches('v')
                    )),
                    compose_yaml: disk_compose_opt
                        .as_deref()
                        .map(|y| scrub_remote_output(y, None)),
                    services: BTreeMap::new(),
                },
            );
        }
        save_release_history(project_root, &profile.profile_name, &history)?;
    }

    Ok(RemoteDeployReportDto {
        deploy_id: format!("rrol_{}", &Uuid::new_v4().simple().to_string()[..8]),
        profile_name: profile.profile_name,
        env_tier: profile.env_tier,
        strategy: profile.strategy,
        release_id: final_rel.clone(),
        dry_run: false,
        ok: true,
        rolled_back: true,
        public_urls: vec![],
        steps,
        redacted_log_excerpt: vec![],
        error_code: None,
        summary: format!("已完成远程回滚至版本 `{final_rel}`"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use wpmmcc_protocol::{ProjectMode, ProjectProfile};

    use crate::broker::store_target_secrets;
    use crate::config::{
        RemoteTargetsStore, StoredPanelConfig, StoredRemotePlan, save_remote_plan,
        save_targets_store,
    };

    #[derive(Clone, Default)]
    struct MockOnePanelState {
        posted_files: Arc<Mutex<Vec<String>>>,
        active_file: Arc<Mutex<Option<String>>>,
        fail_search_http_500: Arc<Mutex<bool>>,
        fail_deploy_on_call: Arc<Mutex<Option<usize>>>,
        deploy_calls: Arc<Mutex<usize>>,
    }

    async fn spawn_mock_1panel() -> (u16, MockOnePanelState) {
        let state = MockOnePanelState::default();
        let app = Router::new()
            .route(
                "/api/v2/containers/compose",
                post(
                    |State(s): State<MockOnePanelState>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        if !headers.contains_key("1panel-token") {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let call_no = {
                            let mut c = s.deploy_calls.lock().unwrap();
                            *c += 1;
                            *c
                        };
                        if *s.fail_deploy_on_call.lock().unwrap() == Some(call_no) {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                r#"{"error":"simulated deploy/rollback failure"}"#,
                            )
                                .into_response();
                        }
                        let file = body
                            .get("file")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        s.posted_files.lock().unwrap().push(file.clone());
                        *s.active_file.lock().unwrap() = Some(file);
                        (StatusCode::OK, r#"{"code":200,"data":{"status":"running"}}"#)
                            .into_response()
                    },
                ),
            )
            .route(
                "/api/v2/containers/compose/search",
                post(
                    |State(s): State<MockOnePanelState>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        if !headers.contains_key("1panel-token") {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if *s.fail_search_http_500.lock().unwrap() {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                r#"{"error":"health probe backend down"}"#,
                            )
                                .into_response();
                        }
                        let stack_name = body
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        let active = s.active_file.lock().unwrap().clone().unwrap_or_default();
                        let unhealthy = active.contains("v2-bad") || active.contains("fail-health");
                        let payload = if unhealthy {
                            json!({
                                "code": 200,
                                "data": {
                                    "total": 1,
                                    "items": [{
                                        "name": stack_name,
                                        "containerNumber": 1,
                                        "runningCount": 0,
                                        "containers": [{
                                            "name": "web",
                                            "state": "exited",
                                            "status": "Exited (1) 1 second ago"
                                        }]
                                    }]
                                }
                            })
                        } else {
                            json!({
                                "code": 200,
                                "data": {
                                    "total": 1,
                                    "items": [{
                                        "name": stack_name,
                                        "containerNumber": 1,
                                        "runningCount": 1,
                                        "containers": [{
                                            "name": "web",
                                            "state": "running",
                                            "status": "Up 2 seconds (healthy)"
                                        }]
                                    }]
                                }
                            })
                        };
                        (StatusCode::OK, Json(payload)).into_response()
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (port, state)
    }

    fn setup_panel_fixture(
        port: u16,
        target_tier: &str,
        profile_tier: &str,
    ) -> (PathBuf, PathBuf, PathBuf, WpmmccProject, SecretBackend) {
        let root = std::env::temp_dir().join(format!("wpmmcc-b05-rd-{}", Uuid::new_v4().simple()));
        let data_dir = root.join("data");
        let proj_dir = root.join("proj");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(proj_dir.join("deploy")).unwrap();
        fs::write(proj_dir.join("index.html"), "<h1>B05 Test</h1>\n").unwrap();

        let project = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_b05_12345678".into(),
            slug: "b05-demo".into(),
            name: "B05 Demo".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft".into(),
            created_at: "2026-12-25T00:00:00Z".into(),
            spec_frozen: false,
            code_baseline: None,
        };

        let store = RemoteTargetsStore {
            schema_version: "1.0".into(),
            targets: vec![StoredRemoteTarget {
                target_id: "stg-1panel".into(),
                display_name: "Mock 1Panel".into(),
                env_tier: target_tier.into(),
                connection_kind: "panel_1panel_v2".into(),
                host: "127.0.0.1".into(),
                mesh_ip: None,
                port,
                os: Some("linux".into()),
                arch: Some("amd64".into()),
                capabilities: vec!["docker".into()],
                labels: vec![],
                public_port_map: BTreeMap::new(),
                ssh_config: None,
                panel_config: Some(StoredPanelConfig {
                    api_base: format!("http://127.0.0.1:{port}"),
                    tls_insecure: false,
                    endpoint_id: None,
                    api_token_ref: Some("keyring:wpmmcc.remote.stg-1panel.panel_token".into()),
                }),
            }],
        };
        save_targets_store(&data_dir, &store).unwrap();

        let plan = StoredRemotePlan {
            schema_version: "1.0".into(),
            revision: 2,
            active_profile: "stg".into(),
            profiles: vec![RemotePlanProfileDto {
                profile_name: "stg".into(),
                env_tier: profile_tier.into(),
                strategy: "panel_connector".into(),
                domain: None,
                tls_mode: "none".into(),
                preserve_volumes: true,
                preserve_remote_env: true,
                interconnect: "direct".into(),
                mirror_preset_override: None,
                bindings: vec![RemoteServiceBindingDto {
                    service_id: "web".into(),
                    target_id: "stg-1panel".into(),
                    runtime_mode: "panel_managed".into(),
                    panel_driver: Some("panel_1panel_v2".into()),
                    domain: None,
                    public_route: None,
                    tls_mode: None,
                    expose_policy: "public_tls".into(),
                    depends_on: vec![],
                    cross_node_env_map: BTreeMap::new(),
                }],
                cluster_spec: None,
            }],
        };
        save_remote_plan(&proj_dir, &plan).unwrap();

        let mut secrets = SecretBackend::ProfileFileVault {
            vault_path: data_dir.join("secrets-vault.json"),
        };
        secrets
            .vault_set_master_password(None, "b05-test-passphrase", Some(300))
            .unwrap();
        store_target_secrets(
            &secrets,
            "stg-1panel",
            None,
            None,
            None,
            Some("MOCK_1PANEL_TEST_KEY_B05"),
        )
        .unwrap();

        (root, data_dir, proj_dir, project, secrets)
    }

    #[tokio::test]
    async fn deploy_v2_health_failure_auto_rolls_back_to_v1_compose_and_keeps_v1_current() {
        let (port, mock) = spawn_mock_1panel().await;
        let (root, data_dir, proj_dir, project, secrets) =
            setup_panel_fixture(port, "staging", "staging");

        let v1_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n    labels:\n      app.version: v1-good\n";
        fs::write(proj_dir.join("deploy/docker-compose.yml"), v1_compose).unwrap();

        let dep1 = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(dep1.ok, "v1 deploy must succeed: {:?}", dep1);
        assert!(!dep1.rolled_back);

        let hist1 = load_release_history(&proj_dir, "stg").unwrap();
        assert_eq!(hist1.current_release.as_deref(), Some(dep1.release_id.as_str()));
        assert_eq!(hist1.previous_release, None);

        // Now upgrade to broken v2 that fails 1Panel stack health verification
        let v2_bad_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n    labels:\n      app.version: v2-bad\n";
        fs::write(proj_dir.join("deploy/docker-compose.yml"), v2_bad_compose).unwrap();

        let dep2 = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("2.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(!dep2.ok, "unhealthy v2 deploy must report ok=false");
        assert!(dep2.rolled_back, "auto-rollback back to healthy v1 must report rolled_back=true");
        assert_eq!(
            dep2.error_code.as_deref(),
            Some("HEALTHCHECK_TIMEOUT_ROLLED_BACK")
        );

        let posted = mock.posted_files.lock().unwrap().clone();
        assert_eq!(posted.len(), 3, "expected v1 deploy, v2 deploy, v1 rollback");
        assert!(posted[0].contains("v1-good"));
        assert!(posted[1].contains("v2-bad"));
        assert!(
            posted[2].contains("v1-good")
                && !posted[2].contains("v2-bad")
                && !posted[2].contains("alpine:3.20"),
            "auto-rollback must replay v1 compose (not v2 or alpine:3.20), got:\n{}",
            posted[2]
        );

        let hist2 = load_release_history(&proj_dir, "stg").unwrap();
        assert_eq!(
            hist2.current_release.as_deref(),
            Some(dep1.release_id.as_str()),
            "failed v2 must never overwrite current_release"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn deploy_verify_health_error_is_fail_closed_and_honest_when_rollback_fails() {
        let (port, mock) = spawn_mock_1panel().await;
        let (root, data_dir, proj_dir, project, secrets) =
            setup_panel_fixture(port, "staging", "staging");

        let v1_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n    labels:\n      app.version: v1-good\n";
        fs::write(proj_dir.join("deploy/docker-compose.yml"), v1_compose).unwrap();

        // First-ever deploy when health endpoint returns HTTP 500 -> fail-closed & rolled_back=false
        *mock.fail_search_http_500.lock().unwrap() = true;
        let dep_first_err = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(!dep_first_err.ok, "verify_health HTTP 500 must fail closed");
        assert!(
            !dep_first_err.rolled_back,
            "cannot claim rolled_back=true when no prior release exists"
        );
        assert_eq!(
            load_release_history(&proj_dir, "stg").unwrap().current_release,
            None
        );

        // Recover panel health -> deploy v1 cleanly
        *mock.fail_search_http_500.lock().unwrap() = false;
        let dep1 = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(dep1.ok);

        // Deploy v2 where v2 is unhealthy AND rollback POST itself fails with HTTP 500:
        // Call #1 was v1_first_err, Call #2 was v1_ok, Call #3 will be v2_bad, Call #4 will be rollback POST.
        let next_rollback_call = *mock.deploy_calls.lock().unwrap() + 2;
        *mock.fail_deploy_on_call.lock().unwrap() = Some(next_rollback_call);
        let v2_bad = "services:\n  web:\n    image: nginx:1.27-alpine\n    labels:\n      app.version: v2-bad\n";
        fs::write(proj_dir.join("deploy/docker-compose.yml"), v2_bad).unwrap();
        let dep2_post_rb_fail = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("2.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(!dep2_post_rb_fail.ok);
        assert!(
            !dep2_post_rb_fail.rolled_back,
            "rolled_back must be false when rollback POST itself fails"
        );
        assert_eq!(
            dep2_post_rb_fail.error_code.as_deref(),
            Some("HEALTHCHECK_FAILED_ROLLBACK_FAILED")
        );
        assert_eq!(
            load_release_history(&proj_dir, "stg")
                .unwrap()
                .current_release
                .as_deref(),
            Some(dep1.release_id.as_str())
        );

        // Also test when rollback POST succeeds, but post-rollback verify_health fails (HTTP 500)
        let (port2, mock2) = spawn_mock_1panel().await;
        let (root2, data_dir2, proj_dir2, project2, secrets2) =
            setup_panel_fixture(port2, "staging", "staging");
        fs::write(proj_dir2.join("deploy/docker-compose.yml"), v1_compose).unwrap();
        let v1_ok = deploy_plan(
            &project2,
            &proj_dir2,
            &data_dir2,
            &secrets2,
            Some("stg"),
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(v1_ok.ok);

        // Keep health search failing (500) so even after rollback POST returns 200,
        // post-rollback verify_health fails closed and rolled_back MUST be false!
        *mock2.fail_search_http_500.lock().unwrap() = true;
        fs::write(proj_dir2.join("deploy/docker-compose.yml"), v2_bad).unwrap();
        let dep2_rb_fail = deploy_plan(
            &project2,
            &proj_dir2,
            &data_dir2,
            &secrets2,
            Some("stg"),
            Some("2.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(!dep2_rb_fail.ok);
        assert!(
            !dep2_rb_fail.rolled_back,
            "rolled_back must be false when post-rollback health check fails"
        );
        assert_eq!(
            dep2_rb_fail.error_code.as_deref(),
            Some("HEALTHCHECK_FAILED_ROLLBACK_FAILED")
        );
        assert_eq!(
            load_release_history(&proj_dir2, "stg")
                .unwrap()
                .current_release
                .as_deref(),
            Some(v1_ok.release_id.as_str())
        );

        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(root2);
    }

    #[tokio::test]
    async fn rollback_plan_restores_v1_compose_and_fails_closed_without_prior_release() {
        let (port, mock) = spawn_mock_1panel().await;
        let (root, data_dir, proj_dir, project, secrets) =
            setup_panel_fixture(port, "staging", "staging");

        // Fresh project with no prior release -> rollback_plan fails closed
        let no_prior = rollback_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            None,
            None,
            "auto",
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(no_prior, RemoteDeployError::NotFound(_)));

        let unknown_ver = rollback_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            None,
            Some("9.9.9"),
            "auto",
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(unknown_ver, RemoteDeployError::NotFound(_)));

        // Deploy v1 then v2
        let v1_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n    labels:\n      app.version: v1-good\n";
        fs::write(proj_dir.join("deploy/docker-compose.yml"), v1_compose).unwrap();
        let dep1 = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(dep1.ok);

        let v2_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n    labels:\n      app.version: v2-good\n";
        fs::write(proj_dir.join("deploy/docker-compose.yml"), v2_compose).unwrap();
        let dep2 = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("2.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(dep2.ok);

        // Explicit rollback to 1.0.0 restores v1 compose & updates current_release
        let rb = rollback_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            None,
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap();
        assert!(rb.ok && rb.rolled_back);
        assert_eq!(rb.release_id, dep1.release_id);

        let posted = mock.posted_files.lock().unwrap().clone();
        assert_eq!(posted.len(), 3);
        assert!(
            posted[2].contains("v1-good") && !posted[2].contains("alpine:3.20"),
            "explicit rollback must deploy recorded v1 compose, got:\n{}",
            posted[2]
        );

        let hist = load_release_history(&proj_dir, "stg").unwrap();
        assert_eq!(hist.current_release.as_deref(), Some(dep1.release_id.as_str()));
        assert_eq!(hist.previous_release.as_deref(), Some(dep2.release_id.as_str()));

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn deploy_plan_and_rollback_plan_reject_tier_mismatch_defense_in_depth() {
        let (port, mock) = spawn_mock_1panel().await;
        // Intentionally persist a mismatched staging profile bound to a production target on disk
        let (root, data_dir, proj_dir, project, secrets) =
            setup_panel_fixture(port, "production", "staging");
        fs::write(
            proj_dir.join("deploy/docker-compose.yml"),
            "services:\n  web:\n    image: nginx:1.27-alpine\n",
        )
        .unwrap();

        let dep_err = deploy_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(dep_err, RemoteDeployError::InvalidParam(_)));

        let rb_err = rollback_plan(
            &project,
            &proj_dir,
            &data_dir,
            &secrets,
            Some("stg"),
            None,
            Some("1.0.0"),
            "auto",
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(rb_err, RemoteDeployError::InvalidParam(_)));
        assert!(
            mock.posted_files.lock().unwrap().is_empty(),
            "panel must never be contacted on tier mismatch"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn wave2_standalone_probe_single_target_works_without_project_dir() {
        use axum::{Router, routing::get};
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/status",
            get(|| async { axum::Json(serde_json::json!({ "Version": "2.21.5" })) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let root = std::env::temp_dir().join(format!("rd_probe_w2_{}", Uuid::new_v4().simple()));
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let mut secrets = SecretBackend::ProfileFileVault {
            vault_path: data_dir.join("vault.json"),
        };
        secrets
            .vault_set_master_password(None, "test-pass", Some(3600))
            .unwrap();
        crate::broker::store_target_secrets(&secrets, "portainer_standalone", None, None, None, Some("ptr_tok_123"))
            .unwrap();
        let store = RemoteTargetsStore {
            schema_version: "1.0".into(),
            targets: vec![StoredRemoteTarget {
                target_id: "portainer_standalone".into(),
                display_name: "Standalone Portainer".into(),
                env_tier: "staging".into(),
                connection_kind: "panel_portainer".into(),
                host: "127.0.0.1".into(),
                mesh_ip: None,
                port: addr.port(),
                os: Some("linux".into()),
                arch: Some("amd64".into()),
                capabilities: vec!["docker".into()],
                labels: vec![],
                public_port_map: BTreeMap::new(),
                ssh_config: None,
                panel_config: Some(StoredPanelConfig {
                    api_base: format!("http://127.0.0.1:{}", addr.port()),
                    tls_insecure: false,
                    endpoint_id: Some("1".into()),
                    api_token_ref: Some("vault://portainer_standalone/panel_token".into()),
                }),
            }],
        };
        config::save_targets_store(&data_dir, &store).unwrap();

        let probe = probe_single_target(&data_dir, &secrets, "portainer_standalone", "auto", None)
            .await
            .unwrap();
        assert!(probe.reachable, "panel probe must succeed without project_dir: {:?}", probe.error_message);
        assert_eq!(probe.target_id, "portainer_standalone");
        assert_eq!(probe.panel_version.as_deref(), Some("2.21.5"));

        srv.abort();
        let _ = fs::remove_dir_all(root);
    }
}
