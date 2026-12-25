//! B03 + B05 Formal Integration Test Suite:
//! - B03: `env.up(all)` partial-failure rollback (zero running processes / stale PID files),
//!   live port-occupancy rebind on `env.up` (preserving `env.status` cached leases),
//!   `evaluate_host_fit` self-exclusion for already-running projects,
//!   and `ProjectResourceBindings{Get,Save}` valid project root guard.
//! - B05: staging lease target-ID binding & fail-closed mismatch rejection,
//!   `remote.plan.apply` stale staging lease revocation & profile-scoped auto-revocation,
//!   `brief.get` active-profile lease accuracy, expired lease rejection,
//!   `BackupRestore` RBAC enforcement (Org Viewer denied), and cross-project restore
//!   mismatch rejection (both plaintext & encrypted `WPMBAK1` paths, plus index upsert parity).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use axum::{
    Json as AxumJson, Router,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_pm_engine::index::RemoteStagingLeaseRecord;
use wpmmcc_protocol::{
    BackupPlanRunReq, BackupPlanUpsertReq, BackupProviderKind, CommandRequest, EnvAction,
    ErrorCode, FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, FitIntent,
    FitPolicyOverridesDto, FitRequirementDto, PERSONAL_WORKSPACE_ID, ProjectProfile,
    ProjectResourceBindingsDto, RemotePlanProfileDto, RemoteServiceBindingDto,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-b03-b05-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn init_unlocked_bus(home: &Path, profile_name: &str) -> (CommandBus, ProfileConfig) {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile.clone());
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: format!("B03B05-Master-{}", Uuid::new_v4().simple()),
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(
        set_pw.ok,
        "VaultSetMasterPassword failed: {:?}",
        set_pw.error
    );
    (bus, profile)
}

async fn init_project(bus: &CommandBus, dir: &Path, name: &str) -> String {
    let res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: dir.to_string_lossy().into_owned(),
                name: name.to_string(),
                profile: ProjectProfile::Script,
                overwrite: false,
            },
        )
        .await;
    assert!(res.ok, "ProjectInit `{name}` failed: {:?}", res.error);
    res.project_id
        .expect("ProjectInit must return project_id")
}

fn sleep_cmd() -> &'static str {
    if cfg!(target_os = "windows") {
        "ping -n 30 127.0.0.1"
    } else {
        "sleep 30"
    }
}

fn fail_cmd() -> &'static str {
    if cfg!(target_os = "windows") {
        "exit /b 1"
    } else {
        "exit 1"
    }
}

fn list_pid_json_files(proj_dir: &Path) -> Vec<PathBuf> {
    let pids_dir = proj_dir.join(".wpmmcc-dev").join("pids");
    let Ok(entries) = fs::read_dir(&pids_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect()
}

fn reserve_ephemeral_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral local_addr").port()
}

fn reserve_two_ephemeral_ports() -> (u16, u16) {
    let l1 = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port 1");
    let l2 = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port 2");
    (
        l1.local_addr().expect("ephemeral local_addr 1").port(),
        l2.local_addr().expect("ephemeral local_addr 2").port(),
    )
}

#[tokio::test]
async fn b03_env_up_all_rolls_back_started_service_when_later_required_service_fails() {
    let tmp = TempDirGuard::new("env-up-rollback");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(tmp.path(), Some("b03rb")));
    let proj = tmp.path().join("proj-rollback");
    let _pid = init_project(&bus, &proj, "B03 Rollback Proj").await;

    let (port1, port2) = reserve_two_ephemeral_ports();
    fs::write(
        proj.join("workspace.toml"),
        format!(
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n\
             [[services]]\nid = \"svc1\"\nlabel = \"Svc 1\"\nprovider = \"mise\"\nworkdir = \".\"\nport = {port1}\nstart_cmd = \"{}\"\n\n\
             [[services]]\nid = \"svc2\"\nlabel = \"Svc 2\"\nprovider = \"mise\"\nworkdir = \".\"\nport = {port2}\nstart_cmd = \"{}\"\n",
            sleep_cmd(),
            fail_cmd()
        ),
    )
    .expect("write workspace.toml");

    let up_all = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::EnvControl {
                target_service: Some("all".into()),
                action: EnvAction::Up,
                command: None,
            },
        )
        .await;
    assert!(
        !up_all.ok,
        "env.up(all) must fail when required svc2 exits immediately"
    );

    let running = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::RunningServicesList,
        )
        .await;
    assert!(running.ok, "RunningServicesList failed: {:?}", running.error);
    let services = running.data.unwrap()["services"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        services.is_empty(),
        "rollback must stop svc1 leaving 0 running services, found: {services:?}"
    );

    let pid_files = list_pid_json_files(&proj);
    assert!(
        pid_files.is_empty(),
        "rollback must leave 0 stale PID files, found: {pid_files:?}"
    );
}

#[tokio::test]
async fn b03_env_up_rebinds_externally_occupied_cached_port_lease() {
    let tmp = TempDirGuard::new("env-up-rebind");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(tmp.path(), Some("b03rebind")));
    let proj = tmp.path().join("proj-rebind");
    let _pid = init_project(&bus, &proj, "B03 Rebind Proj").await;

    let initial_port = reserve_ephemeral_port();
    fs::write(
        proj.join("workspace.toml"),
        format!(
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n\
             [[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\nport = {initial_port}\nstart_cmd = \"{}\"\n",
            sleep_cmd()
        ),
    )
    .expect("write workspace.toml");

    let up1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::EnvControl {
                target_service: Some("web".into()),
                action: EnvAction::Up,
                command: None,
            },
        )
        .await;
    assert!(up1.ok, "initial env.up failed: {:?}", up1.error);
    let leased_port = up1.data.unwrap()["port"].as_u64().expect("port u64") as u16;

    let down1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::EnvControl {
                target_service: Some("web".into()),
                action: EnvAction::Down,
                command: None,
            },
        )
        .await;
    assert!(down1.ok, "env.down failed: {:?}", down1.error);

    // External process steals the stopped service's cached leased port.
    let _occupant =
        StdTcpListener::bind(("127.0.0.1", leased_port)).expect("occupy cached leased port");

    // env.status must NOT rebind the occupied lease (rebind_if_occupied = false).
    let status = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::EnvControl {
                target_service: None,
                action: EnvAction::Status,
                command: None,
            },
        )
        .await;
    assert!(status.ok, "env.status failed: {:?}", status.error);
    assert_eq!(
        status.data.unwrap()["allocated_ports"]["web"].as_u64(),
        Some(u64::from(leased_port)),
        "env.status must preserve existing lease without rebinding"
    );

    // env.up on the stopped service MUST rebind to a fresh free port cleanly before spawn.
    let up2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::EnvControl {
                target_service: Some("web".into()),
                action: EnvAction::Up,
                command: None,
            },
        )
        .await;
    assert!(up2.ok, "env.up after port steal failed: {:?}", up2.error);
    let rebound_port = up2.data.unwrap()["port"].as_u64().expect("rebound port") as u16;
    assert_ne!(
        rebound_port, leased_port,
        "env.up must rebind away from externally occupied cached lease port"
    );

    // Clean up live child process.
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::EnvControl {
                target_service: Some("web".into()),
                action: EnvAction::Down,
                command: None,
            },
        )
        .await;
}

#[tokio::test]
async fn b03_evaluate_host_fit_excludes_self_for_already_running_project() {
    let tmp = TempDirGuard::new("host-fit-self");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(tmp.path(), Some("b03fit")));
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    let _pid_a = init_project(&bus, &proj_a, "Fit Proj A").await;
    let _pid_b = init_project(&bus, &proj_b, "Fit Proj B").await;

    let port_a = reserve_ephemeral_port();
    fs::write(
        proj_a.join("workspace.toml"),
        format!(
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n\
             [[services]]\nid = \"web\"\nlabel = \"Web A\"\nprovider = \"mise\"\nworkdir = \".\"\nport = {port_a}\nstart_cmd = \"{}\"\n",
            sleep_cmd()
        ),
    )
    .expect("write workspace.toml");

    // Cap concurrent stacks to 1 in strict mode so any other project hits the stack ceiling.
    let set_pol = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::HostFitPolicySet {
                overrides: FitPolicyOverridesDto {
                    max_concurrent_stacks: Some(1),
                    heavy_start_parallel: None,
                    memory_reserve_mib: Some(512),
                    strict_mode: Some(true),
                    auto_hibernate_idle: None,
                },
                reset_to_recommended: false,
            },
        )
        .await;
    assert!(
        set_pol.ok,
        "HostFitPolicySet failed: {:?}",
        set_pol.error
    );

    let up_a = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_a),
            CommandRequest::EnvControl {
                target_service: Some("web".into()),
                action: EnvAction::Up,
                command: None,
            },
        )
        .await;
    assert!(up_a.ok, "proj_a env.up failed: {:?}", up_a.error);

    // Evaluating fit for already-running proj_a must exclude proj_a itself (running_stack_count == 0).
    let fit_a = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_a),
            CommandRequest::HostFitEvaluate {
                intent: FitIntent::EnvUp,
                requirements: FitRequirementDto::default(),
                force: false,
            },
        )
        .await;
    assert!(fit_a.ok, "HostFitEvaluate(proj_a) failed: {:?}", fit_a.error);
    let dec_a = fit_a.data.unwrap();
    assert_eq!(
        dec_a["running_stack_count"],
        json!(0),
        "already-running proj_a must be excluded from its own EnvUp stack count: {dec_a}"
    );
    let reasons_a = dec_a["reasons"].as_array().cloned().unwrap_or_default();
    assert!(
        !reasons_a
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("已运行环境数")),
        "proj_a must not be self-blocked by concurrent stack cap: {dec_a}"
    );

    // Evaluating fit for a DIFFERENT project proj_b must still see proj_a running and deny.
    let fit_b = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_b),
            CommandRequest::HostFitEvaluate {
                intent: FitIntent::EnvUp,
                requirements: FitRequirementDto::default(),
                force: false,
            },
        )
        .await;
    assert!(fit_b.ok, "HostFitEvaluate(proj_b) failed: {:?}", fit_b.error);
    let dec_b = fit_b.data.unwrap();
    assert_eq!(
        dec_b["running_stack_count"],
        json!(1),
        "proj_b must count proj_a as a running stack: {dec_b}"
    );
    assert_eq!(
        dec_b["outcome"],
        json!("deny"),
        "proj_b must be denied when max_concurrent_stacks=1 is saturated by proj_a: {dec_b}"
    );

    // Clean up live child process.
    let _ = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_a),
            CommandRequest::EnvControl {
                target_service: Some("web".into()),
                action: EnvAction::Down,
                command: None,
            },
        )
        .await;
}

#[tokio::test]
async fn b03_project_resource_bindings_rejects_non_project_dir_with_zero_writes() {
    let tmp = TempDirGuard::new("res-bindings");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(tmp.path(), Some("b03bind")));

    // Non-project directory (no wpmmcc.json) MUST be rejected with zero filesystem writes.
    let non_proj = tmp.path().join("not-a-project");
    fs::create_dir_all(&non_proj).expect("create non-project dir");

    let save_bad = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&non_proj),
            CommandRequest::ProjectResourceBindingsSave {
                bindings: ProjectResourceBindingsDto {
                    project_dir: non_proj.to_string_lossy().into_owned(),
                    project_id: Some("fake_proj".into()),
                    container_ids: vec!["ctr_1".into()],
                    app_ids: vec![],
                    data_connection_ids: vec![],
                    server_ids: vec!["srv_1".into()],
                    updated_at: String::new(),
                },
            },
        )
        .await;
    assert!(
        !save_bad.ok,
        "ProjectResourceBindingsSave must reject directory without wpmmcc.json"
    );
    assert_eq!(
        save_bad.error.unwrap().code,
        ErrorCode::ProjectNotFound,
        "expected ProjectNotFound for non-project dir"
    );
    assert!(
        !non_proj.join(".wpmmcc-dev").exists(),
        "rejected save must not create .wpmmcc-dev directory"
    );
    assert!(
        !non_proj
            .join(".wpmmcc-dev")
            .join("resource-bindings.json")
            .exists(),
        "rejected save must not write resource-bindings.json"
    );

    let get_bad = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&non_proj),
            CommandRequest::ProjectResourceBindingsGet {
                project_dir: Some(non_proj.to_string_lossy().into_owned()),
            },
        )
        .await;
    assert!(
        !get_bad.ok,
        "ProjectResourceBindingsGet must reject directory without wpmmcc.json"
    );
    assert_eq!(get_bad.error.unwrap().code, ErrorCode::ProjectNotFound);

    // Valid initialized project succeeds for both Save and Get.
    let valid_proj = tmp.path().join("valid-proj");
    let valid_pid = init_project(&bus, &valid_proj, "Valid Bindings Proj").await;
    let save_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&valid_proj),
            CommandRequest::ProjectResourceBindingsSave {
                bindings: ProjectResourceBindingsDto {
                    project_dir: valid_proj.to_string_lossy().into_owned(),
                    project_id: None,
                    container_ids: vec!["ctr_a".into(), "ctr_a".into()],
                    app_ids: vec!["app_1".into()],
                    data_connection_ids: vec![],
                    server_ids: vec!["srv_1".into()],
                    updated_at: String::new(),
                },
            },
        )
        .await;
    assert!(
        save_ok.ok,
        "valid project save failed: {:?}",
        save_ok.error
    );
    assert!(
        valid_proj
            .join(".wpmmcc-dev")
            .join("resource-bindings.json")
            .is_file()
    );

    let get_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&valid_proj),
            CommandRequest::ProjectResourceBindingsGet { project_dir: None },
        )
        .await;
    assert!(get_ok.ok, "valid project get failed: {:?}", get_ok.error);
    let b = &get_ok.data.unwrap()["bindings"];
    assert_eq!(b["project_id"], json!(valid_pid));
    assert_eq!(b["container_ids"], json!(["ctr_a"]));
    assert_eq!(b["server_ids"], json!(["srv_1"]));
}

fn make_profile(profile_name: &str, env_tier: &str, target_id: &str) -> RemotePlanProfileDto {
    RemotePlanProfileDto {
        profile_name: profile_name.to_string(),
        env_tier: env_tier.to_string(),
        strategy: "direct_ssh_container".to_string(),
        domain: Some(format!("{profile_name}.example.com")),
        tls_mode: "caddy_auto".to_string(),
        preserve_volumes: true,
        preserve_remote_env: true,
        interconnect: "tailscale_mesh_preferred".to_string(),
        mirror_preset_override: None,
        bindings: vec![RemoteServiceBindingDto {
            service_id: "web".to_string(),
            target_id: target_id.to_string(),
            runtime_mode: "docker_compose".to_string(),
            panel_driver: None,
            domain: Some(format!("{profile_name}.example.com")),
            public_route: Some("/".to_string()),
            tls_mode: Some("caddy_auto".to_string()),
            expose_policy: "public_tls".to_string(),
            depends_on: vec![],
            cross_node_env_map: BTreeMap::new(),
        }],
        cluster_spec: None,
    }
}

#[tokio::test]
async fn b05_staging_lease_target_binding_plan_apply_revocation_and_expiry() {
    let tmp = TempDirGuard::new("staging-lease");
    let (bus, _profile) = init_unlocked_bus(tmp.path(), "b05lease").await;
    let proj = tmp.path().join("proj-lease");
    let pid = init_project(&bus, &proj, "B05 Staging Lease Proj").await;

    // 1. Register staging targets stg-a, stg-b and production target prd-1.
    for (tid, tier) in [
        ("stg-a", "staging"),
        ("stg-b", "staging"),
        ("prd-1", "production"),
    ] {
        let up = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::RemoteTargetUpsert {
                    target_id: tid.into(),
                    display_name: tid.into(),
                    env_tier: tier.into(),
                    connection_kind: "ssh".into(),
                    host: "198.51.100.20".into(),
                    mesh_ip: Some("100.64.0.20".into()),
                    port: 22,
                    os: Some("linux".into()),
                    arch: Some("amd64".into()),
                    ssh_username: Some("deploy".into()),
                    host_key_sha256: None,
                    ssh_privkey: None,
                    ssh_passphrase: None,
                    ssh_password: None,
                    panel_api_base: None,
                    panel_tls_insecure: false,
                    panel_endpoint_id: None,
                    panel_api_token: None,
                    capabilities: vec!["docker".into()],
                    labels: vec![],
                    public_port_map: None,
                },
            )
            .await;
        assert!(up.ok, "RemoteTargetUpsert {tid} failed: {:?}", up.error);
    }

    // 2. Apply profiles: stg -> stg-a, stg2 -> stg-b, prd -> prd-1 (active = stg).
    let apply_stg = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemotePlanApply {
                proposal_id: None,
                expected_revision: None,
                plan_profile: Some(make_profile("stg", "staging", "stg-a")),
                activate_profile: Some("stg".into()),
            },
        )
        .await;
    assert!(apply_stg.ok, "apply stg failed: {:?}", apply_stg.error);

    let apply_stg2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemotePlanApply {
                proposal_id: None,
                expected_revision: None,
                plan_profile: Some(make_profile("stg2", "staging", "stg-b")),
                activate_profile: None,
            },
        )
        .await;
    assert!(apply_stg2.ok, "apply stg2 failed: {:?}", apply_stg2.error);

    let apply_prd = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemotePlanApply {
                proposal_id: None,
                expected_revision: None,
                plan_profile: Some(make_profile("prd", "production", "prd-1")),
                activate_profile: None,
            },
        )
        .await;
    assert!(apply_prd.ok, "apply prd failed: {:?}", apply_prd.error);

    // 3. Grant staging lease for stg, then grant staging lease for stg2 -> stg lease must survive!
    let grant_stg = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemoteStagingLeaseGrant {
                profile_name: "stg".into(),
                ttl_minutes: Some(30),
            },
        )
        .await;
    assert!(grant_stg.ok, "grant stg failed: {:?}", grant_stg.error);

    let grant_stg2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemoteStagingLeaseGrant {
                profile_name: "stg2".into(),
                ttl_minutes: Some(30),
            },
        )
        .await;
    assert!(grant_stg2.ok, "grant stg2 failed: {:?}", grant_stg2.error);

    let now_ms = Utc::now().timestamp_millis();
    assert!(
        bus.index()
            .find_active_remote_staging_lease(&pid, Some("stg"), now_ms)
            .unwrap()
            .is_some(),
        "granting stg2 lease must NOT revoke stg lease in the same project"
    );
    assert!(
        bus.index()
            .find_active_remote_staging_lease(&pid, Some("stg2"), now_ms)
            .unwrap()
            .is_some()
    );

    // 4. brief.get reflects active_profile's actual staging lease status.
    let brief_stg = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BriefGet {
                include_standards: false,
                include_open_issues: false,
                include_associated_resources: false,
            },
        )
        .await;
    assert!(brief_stg.ok, "brief.get (stg) failed: {:?}", brief_stg.error);
    assert_eq!(
        brief_stg.data.unwrap()["remote_deploy_summary"]["has_active_staging_lease"],
        json!(true)
    );

    let switch_prd = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemotePlanApply {
                proposal_id: None,
                expected_revision: None,
                plan_profile: None,
                activate_profile: Some("prd".into()),
            },
        )
        .await;
    assert!(switch_prd.ok, "activate prd failed: {:?}", switch_prd.error);

    let brief_prd = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::BriefGet {
                include_standards: false,
                include_open_issues: false,
                include_associated_resources: false,
            },
        )
        .await;
    assert!(brief_prd.ok, "brief.get (prd) failed: {:?}", brief_prd.error);
    assert_eq!(
        brief_prd.data.unwrap()["remote_deploy_summary"]["has_active_staging_lease"],
        json!(false),
        "brief.get must report has_active_staging_lease=false when active_profile is prd"
    );

    // Switch active profile back to stg without modifying bindings (stg lease still intact).
    let switch_stg = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemotePlanApply {
                proposal_id: None,
                expected_revision: None,
                plan_profile: None,
                activate_profile: Some("stg".into()),
            },
        )
        .await;
    assert!(switch_stg.ok);

    // 5. Target-mismatch rejection: tamper remote-plan.json so stg binds stg-b while lease only covers stg-a.
    let plan_path = proj.join(".wpmmcc-dev").join("remote-plan.json");
    let orig_plan_raw = fs::read_to_string(&plan_path).expect("read remote-plan.json");
    let mut plan_val: Value = serde_json::from_str(&orig_plan_raw).expect("parse remote-plan.json");
    for prof in plan_val["profiles"].as_array_mut().unwrap() {
        if prof["profile_name"] == "stg" {
            prof["bindings"][0]["target_id"] = json!("stg-b");
        }
    }
    fs::write(&plan_path, serde_json::to_vec_pretty(&plan_val).unwrap())
        .expect("write tampered remote-plan.json");

    let mismatch_deploy = bus
        .dispatch(
            &CallerContext::LocalCli {
                interactive_tty: false,
                ui_nonce: None,
            },
            Some(&proj),
            CommandRequest::RemoteDeploy {
                profile_name: Some("stg".into()),
                version: None,
            },
        )
        .await;
    assert!(
        !mismatch_deploy.ok,
        "CLI deploy must reject lease when profile target swapped from stg-a to stg-b"
    );
    assert_eq!(
        mismatch_deploy.error.unwrap().code,
        ErrorCode::AuthHumanApprovalRequired,
        "target mismatch must fail closed to AuthHumanApprovalRequired"
    );

    // Restore original plan file before formal remote.plan.apply test.
    fs::write(&plan_path, orig_plan_raw).expect("restore remote-plan.json");
    assert!(
        bus.index()
            .find_active_remote_staging_lease(&pid, Some("stg"), Utc::now().timestamp_millis())
            .unwrap()
            .is_some()
    );

    // 6. remote.plan.apply changing stg target from stg-a -> stg-b MUST immediately revoke stg's lease
    //    while keeping stg2's lease untouched!
    let rebind_apply = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj),
            CommandRequest::RemotePlanApply {
                proposal_id: None,
                expected_revision: None,
                plan_profile: Some(make_profile("stg", "staging", "stg-b")),
                activate_profile: Some("stg".into()),
            },
        )
        .await;
    assert!(
        rebind_apply.ok,
        "remote.plan.apply rebinding stg failed: {:?}",
        rebind_apply.error
    );
    assert!(
        rebind_apply.data.unwrap()["active_staging_lease"].is_null(),
        "remote.plan.apply must return null active_staging_lease after target change"
    );

    let after_apply_ms = Utc::now().timestamp_millis();
    assert!(
        bus.index()
            .find_active_remote_staging_lease(&pid, Some("stg"), after_apply_ms)
            .unwrap()
            .is_none(),
        "remote.plan.apply must revoke stale staging lease for stg"
    );
    assert!(
        bus.index()
            .find_active_remote_staging_lease(&pid, Some("stg2"), after_apply_ms)
            .unwrap()
            .is_some(),
        "remote.plan.apply on stg must NOT revoke unrelated stg2 lease"
    );

    let post_apply_cli = bus
        .dispatch(
            &CallerContext::LocalCli {
                interactive_tty: false,
                ui_nonce: None,
            },
            Some(&proj),
            CommandRequest::RemoteDeploy {
                profile_name: Some("stg".into()),
                version: None,
            },
        )
        .await;
    assert!(!post_apply_cli.ok);
    assert_eq!(
        post_apply_cli.error.unwrap().code,
        ErrorCode::AuthHumanApprovalRequired
    );

    // 7. Expired lease (expires_at_ms <= now) with matching target MUST be rejected.
    let expired_now = Utc::now().timestamp_millis();
    bus.index()
        .insert_remote_staging_lease(&RemoteStagingLeaseRecord {
            lease_id: format!("rlease_exp_{}", &Uuid::new_v4().simple().to_string()[..8]),
            project_id: pid.clone(),
            target_profile: "stg".into(),
            target_ids_json: serde_json::to_string(&vec!["stg-b"]).unwrap(),
            allowed_commands_json: serde_json::to_string(&vec![
                "remote.deploy",
                "remote.rollback",
            ])
            .unwrap(),
            issued_at_ms: expired_now - 60_000,
            expires_at_ms: expired_now - 1_000,
            revoked_at_ms: None,
        })
        .expect("insert expired lease");

    assert!(
        bus.index()
            .find_active_remote_staging_lease(&pid, Some("stg"), Utc::now().timestamp_millis())
            .unwrap()
            .is_none(),
        "expired staging lease must not be returned as active"
    );
    let expired_cli = bus
        .dispatch(
            &CallerContext::LocalCli {
                interactive_tty: false,
                ui_nonce: None,
            },
            Some(&proj),
            CommandRequest::RemoteDeploy {
                profile_name: Some("stg".into()),
                version: None,
            },
        )
        .await;
    assert!(!expired_cli.ok);
    assert_eq!(
        expired_cli.error.unwrap().code,
        ErrorCode::AuthHumanApprovalRequired,
        "expired staging lease must be rejected"
    );
}

async fn spawn_mock_org_viewer_server(org_instance_id: &str, org_id: &str) -> String {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = B64.encode(kp.public_key().as_ref());

    #[derive(Clone)]
    struct MockOrgState {
        inst_id: String,
        org_id: String,
        pub_b64: String,
        last_device_id: Arc<StdMutex<String>>,
    }

    let make_viewer = |st: &MockOrgState, login: &str| FadeOrgMemberGrant {
        member_id: "mem_b05_viewer".into(),
        org_instance_id: st.inst_id.clone(),
        organization_id: st.org_id.clone(),
        login_handle: login.into(),
        display_name: "B05 Viewer".into(),
        department_id: Some("dept_eng".into()),
        role: FadeOrgRole::Viewer,
        status: "active".into(),
        extra_actions: vec![],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: vec![],
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: Utc::now().to_rfc3339(),
    };

    let state = MockOrgState {
        inst_id: org_instance_id.to_string(),
        org_id: org_id.to_string(),
        pub_b64,
        last_device_id: Arc::new(StdMutex::new("dev_b05_1".into())),
    };

    let router = Router::new()
        .route(
            "/v1/channel/auth/login",
            post(
                move |State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                    let login = body["login_handle"]
                        .as_str()
                        .unwrap_or("viewer@org.example")
                        .to_string();
                    let member = make_viewer(&st, &login);
                    let dev_id = st.last_device_id.lock().unwrap().clone();
                    let device = FadeDeviceRecord {
                        device_id: dev_id,
                        organization_id: st.org_id.clone(),
                        member_id: member.member_id.clone(),
                        device_label: "B05 Viewer Device".into(),
                        platform_os: "macos-arm64".into(),
                        status: "active".into(),
                        local_exec_authorized: true,
                        offline_lease_allowed: false,
                        offline_lease_ttl_hours: 24,
                        last_seen_at: Utc::now().to_rfc3339(),
                    };
                    AxumJson(json!({
                        "ok": true,
                        "access_token": "tok_b05_viewer",
                        "org_instance_id": st.inst_id,
                        "organization_id": st.org_id,
                        "organization_name": "B05 Org",
                        "org_public_key_b64": st.pub_b64,
                        "license_state": FadeLicenseState::Active,
                        "policy_version": 1,
                        "member": member,
                        "device": device,
                    }))
                },
            ),
        )
        .route(
            "/v1/channel/devices/register",
            post(
                |State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                    let dev_id = body["device_id"]
                        .as_str()
                        .unwrap_or("dev_b05_1")
                        .to_string();
                    *st.last_device_id.lock().unwrap() = dev_id.clone();
                    let device = FadeDeviceRecord {
                        device_id: dev_id,
                        organization_id: st.org_id.clone(),
                        member_id: "mem_b05_viewer".into(),
                        device_label: "B05 Viewer Device".into(),
                        platform_os: "macos-arm64".into(),
                        status: "active".into(),
                        local_exec_authorized: true,
                        offline_lease_allowed: false,
                        offline_lease_ttl_hours: 24,
                        last_seen_at: Utc::now().to_rfc3339(),
                    };
                    AxumJson(json!({ "ok": true, "device": device }))
                },
            ),
        )
        .route(
            "/v1/channel/offline-leases/issue",
            post(|| async { AxumJson(json!({ "ok": false })) }),
        )
        .route(
            "/v1/channel/revocations/poll",
            get(|| async { AxumJson(json!({ "ok": true, "revocations": [] })) }),
        )
        .route(
            "/v1/channel/auth/me",
            get(move |State(st): State<MockOrgState>| async move {
                let dev_id = st.last_device_id.lock().unwrap().clone();
                let mut member = make_viewer(&st, "viewer@org.example");
                member.authorized_device_ids = vec![dev_id.clone()];
                AxumJson(json!({
                    "ok": true,
                    "org_instance_id": st.inst_id,
                    "organization_id": st.org_id,
                    "device_id": dev_id,
                    "license_state": FadeLicenseState::Active,
                    "offline_allowed": false,
                    "policy_version": 1,
                    "member": member,
                }))
            }),
        )
        .with_state(state);

    let std_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock org viewer server");
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

async fn spawn_mock_webdav_server() -> String {
    let blobs: Arc<StdMutex<HashMap<String, Vec<u8>>>> = Arc::new(StdMutex::new(HashMap::new()));
    let router = Router::new()
        .route(
            "/dav/{*key}",
            put(
                |State(st): State<Arc<StdMutex<HashMap<String, Vec<u8>>>>>,
                 AxumPath(key): AxumPath<String>,
                 bytes: Bytes| async move {
                    st.lock().unwrap().insert(key, bytes.to_vec());
                    StatusCode::CREATED
                },
            )
            .get(
                |State(st): State<Arc<StdMutex<HashMap<String, Vec<u8>>>>>,
                 AxumPath(key): AxumPath<String>| async move {
                    match st.lock().unwrap().get(&key).cloned() {
                        Some(b) => (StatusCode::OK, b).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .with_state(blobs);

    let std_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock webdav server");
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}/dav")
}

#[tokio::test]
async fn b05_backup_restore_rbac_viewer_denied_and_cross_project_mismatch_rejected() {
    let tmp = TempDirGuard::new("backup-rbac-mismatch");
    let (bus, _profile) = init_unlocked_bus(tmp.path(), "b05bak").await;

    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    let pid_a = init_project(&bus, &proj_a, "Backup Proj A").await;
    let _pid_b = init_project(&bus, &proj_b, "Backup Proj B").await;

    fs::write(proj_a.join("app.txt"), b"PROJECT_A_DATA").unwrap();
    fs::write(proj_b.join("app.txt"), b"PROJECT_B_SACRED_BYTES").unwrap();

    let orig_b_manifest = fs::read(proj_b.join("wpmmcc.json")).unwrap();
    let orig_b_app = fs::read(proj_b.join("app.txt")).unwrap();

    // 1. Plaintext path (`v2_mock_and_ade.rs`): backup Project A, try restoring onto Project B.
    let bak_plain = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupCreate {
                scope: "project".into(),
                target_project_dir: Some(proj_a.to_string_lossy().into_owned()),
                storage_target: "local".into(),
                note: Some("plain-a".into()),
            },
        )
        .await;
    assert!(
        bak_plain.ok,
        "BackupCreate(proj_a) failed: {:?}",
        bak_plain.error
    );
    let plain_bid = bak_plain.data.unwrap()["backup"]["backup_id"]
        .as_str()
        .unwrap()
        .to_string();

    let cross_plain = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: plain_bid.clone(),
                target_dir: Some(proj_b.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(
        !cross_plain.ok,
        "cross-project plaintext restore onto Project B must fail closed"
    );
    let err_plain = cross_plain.error.unwrap();
    assert_eq!(err_plain.code, ErrorCode::ValidationFailed);
    assert!(
        err_plain
            .message
            .contains("BACKUP_RESTORE_PROJECT_MISMATCH"),
        "expected BACKUP_RESTORE_PROJECT_MISMATCH, got: {}",
        err_plain.message
    );
    assert_eq!(
        fs::read(proj_b.join("wpmmcc.json")).unwrap(),
        orig_b_manifest,
        "Project B wpmmcc.json must be 100% untouched"
    );
    assert_eq!(
        fs::read(proj_b.join("app.txt")).unwrap(),
        orig_b_app,
        "Project B app.txt must be 100% untouched"
    );

    // Same-project restore onto Project A and fresh empty directory restore must both succeed.
    let empty_plain_dest = tmp.path().join("restored-plain-empty");
    let ok_empty = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: plain_bid.clone(),
                target_dir: Some(empty_plain_dest.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(ok_empty.ok, "empty-dir restore failed: {:?}", ok_empty.error);
    assert_eq!(
        fs::read(empty_plain_dest.join("app.txt")).unwrap(),
        b"PROJECT_A_DATA"
    );

    let ok_same = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: plain_bid,
                target_dir: Some(proj_a.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(
        ok_same.ok,
        "same-project restore onto Project A failed: {:?}",
        ok_same.error
    );

    // 2. Encrypted `WPMBAK1` path (`backup_crypto.rs`): cross-project rejection + index upsert parity.
    let dav_url = spawn_mock_webdav_server().await;
    let plan_up = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_a),
            CommandRequest::BackupPlanUpsert {
                req: BackupPlanUpsertReq {
                    plan_id: None,
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    name: "B05 Encrypted Plan".into(),
                    scope: "project".into(),
                    target_id: None,
                    project_dir: Some(proj_a.to_string_lossy().into_owned()),
                    target_provider: BackupProviderKind::Webdav,
                    addressing_style: Some("webdav".into()),
                    endpoint: Some(dav_url),
                    bucket_or_root: Some("b05bak".into()),
                    region: None,
                    prefix: None,
                    access_key_or_user: Some("u".into()),
                    secret_key_or_password: Some("p".into()),
                    encryption_passphrase: Some("B05-Pass-2026!".into()),
                    schedule_cron: None,
                    retention_count: Some(2),
                    encrypt: true,
                    enabled: true,
                    storage_mode: Some("personal".into()),
                },
            },
        )
        .await;
    assert!(plan_up.ok, "BackupPlanUpsert failed: {:?}", plan_up.error);
    let plan_id = plan_up.data.unwrap()["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    let plan_run = bus
        .dispatch(
            &CallerContext::HumanUi,
            Some(&proj_a),
            CommandRequest::BackupPlanRun {
                req: BackupPlanRunReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    plan_id,
                    note: Some("enc-a".into()),
                    encryption_passphrase: None,
                },
            },
        )
        .await;
    assert!(plan_run.ok, "BackupPlanRun failed: {:?}", plan_run.error);
    let enc_bid = plan_run.data.unwrap()["backup"]["backup_id"]
        .as_str()
        .unwrap()
        .to_string();

    let cross_enc = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: enc_bid.clone(),
                target_dir: Some(proj_b.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: Some("B05-Pass-2026!".into()),
            },
        )
        .await;
    assert!(
        !cross_enc.ok,
        "cross-project WPMBAK1 restore onto Project B must fail closed"
    );
    let err_enc = cross_enc.error.unwrap();
    assert_eq!(err_enc.code, ErrorCode::ValidationFailed);
    assert!(
        err_enc.message.contains("BACKUP_RESTORE_PROJECT_MISMATCH"),
        "expected BACKUP_RESTORE_PROJECT_MISMATCH, got: {}",
        err_enc.message
    );
    assert_eq!(
        fs::read(proj_b.join("wpmmcc.json")).unwrap(),
        orig_b_manifest,
        "Project B wpmmcc.json must remain 100% untouched after rejected WPMBAK1 restore"
    );
    assert_eq!(
        fs::read(proj_b.join("app.txt")).unwrap(),
        orig_b_app,
        "Project B app.txt must remain 100% untouched after rejected WPMBAK1 restore"
    );

    // Verify encrypted project restore upserts restored wpmmcc.json into index.sqlite.
    bus.index().remove_project(&pid_a).expect("remove proj_a from index");
    assert!(bus.index().get_project(&pid_a).unwrap().is_none());
    let empty_enc_dest = tmp.path().join("restored-enc-empty");
    let ok_enc = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: enc_bid,
                target_dir: Some(empty_enc_dest.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: Some("B05-Pass-2026!".into()),
            },
        )
        .await;
    assert!(ok_enc.ok, "WPMBAK1 empty-dir restore failed: {:?}", ok_enc.error);
    assert_eq!(
        fs::read(empty_enc_dest.join("app.txt")).unwrap(),
        b"PROJECT_A_DATA"
    );
    assert!(
        bus.index().get_project(&pid_a).unwrap().is_some(),
        "WPMBAK1 project restore must upsert restored project into index.sqlite"
    );

    // 3. RBAC enforcement: Org Viewer MUST be denied BackupRestore before touching disk.
    let viewer_home = TempDirGuard::new("org-viewer-backup-rbac");
    let viewer_bus = CommandBus::new(ProfileConfig::resolve_with_home(
        viewer_home.path(),
        Some("b05viewer"),
    ));
    let org_url = spawn_mock_org_viewer_server("inst_b05", "org_b05").await;
    let conn = viewer_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_url,
                login_handle: "viewer@org.example".into(),
                password: "Password123!".into(),
                device_label: Some("B05 Viewer".into()),
                request_offline_lease: Some(false),
            },
        )
        .await;
    assert!(conn.ok, "connect org viewer failed: {:?}", conn.error);

    let viewer_target = viewer_home.path().join("viewer-restore-target");
    let denied = viewer_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::BackupRestore {
                backup_id: "bak_any".into(),
                target_dir: Some(viewer_target.to_string_lossy().into_owned()),
                prefer_remote_download: Some(false),
                passphrase: None,
            },
        )
        .await;
    assert!(!denied.ok, "Org Viewer MUST be denied BackupRestore");
    assert_eq!(
        denied.error.unwrap().code,
        ErrorCode::AuthScopeViolation,
        "Org Viewer BackupRestore must fail with AuthScopeViolation"
    );
    assert!(
        !viewer_target.exists(),
        "denied BackupRestore must not create target directory"
    );
}
