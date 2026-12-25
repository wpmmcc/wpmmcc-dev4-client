//! B04 Formal Integration Test Suite:
//! - App Publish (`FadeProjectPublishRelease`) with real deterministic `.tar.gz`, SHA-256,
//!   honest capabilities (`can_open_source_project`, `can_derive_project`, `can_backup`),
//!   and strict rejection of publishing onto `Shortcut`, `DataConnection`, `direct_template`,
//!   or another project's application.
//! - Formal non-fixture App -> Dev Project derivation (`FadeAppConvertToProject`):
//!   verified source archive extraction, unique `project_id`, `ProjectList` visibility,
//!   preservation of parent app's `source_project_id` / `source_project_root_path`,
//!   second derive without poisoning `unique_project_claims`, and cold `CommandBus` restart.
//! - Comprehensive rejection matrix asserting ZERO files created, ZERO `index.sqlite` rows added,
//!   and ZERO `part.projects` entries added across missing source, deleted/tampered archives,
//!   malicious symlink/`..` tar entries, disallowed SPDX licenses, empty name, non-empty target dir,
//!   and org `Viewer` missing `FadeAction::ProjectCreate`.
//! - Immediate `can_open_source_project: false` transition after `project.delete`.

use std::fs;
use std::io::Write;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use axum::{
    Json as AxumJson, Router,
    extract::State,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use flate2::{Compression, write::GzEncoder};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    AppDataConnectionSpec, AppShortcutSpec, CommandRequest, ErrorCode, FadeAppType,
    FadeDeviceRecord, FadeLicenseState, FadeOrgMemberGrant, FadeOrgRole, PERSONAL_WORKSPACE_ID,
    ProjectProfile, WpmmccProject,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-b04-{label}-{}",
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn partition_path(profile: &ProfileConfig, ws_id: &str) -> PathBuf {
    profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join(ws_id)
        .join("partition_state.json")
}

fn read_partition_json(profile: &ProfileConfig, ws_id: &str) -> Value {
    let p = partition_path(profile, ws_id);
    if !p.is_file() {
        return json!({});
    }
    serde_json::from_str(&fs::read_to_string(&p).expect("read partition_state.json"))
        .expect("parse partition_state.json")
}

fn write_partition_json(profile: &ProfileConfig, ws_id: &str, val: &Value) {
    let p = partition_path(profile, ws_id);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create partition dir");
    }
    fs::write(&p, serde_json::to_vec_pretty(val).expect("serialize partition"))
        .expect("write partition_state.json");
}

fn partition_projects_count(profile: &ProfileConfig, ws_id: &str) -> usize {
    read_partition_json(profile, ws_id)["projects"]
        .as_array()
        .map_or(0, Vec::len)
}

fn build_tar_gz_with_single_file(rel_path: &str, content: &[u8]) -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    tar.append_data(&mut header, rel_path, content)
        .expect("append regular tar entry");
    let gz = tar.into_inner().expect("finish tar");
    gz.finish().expect("finish gzip")
}

fn build_malicious_symlink_tar_gz() -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(gz);
    let mut reg_hdr = tar::Header::new_gnu();
    let payload = b"console.log('ok');\n";
    reg_hdr.set_size(payload.len() as u64);
    reg_hdr.set_mode(0o644);
    reg_hdr.set_cksum();
    tar.append_data(&mut reg_hdr, "src/index.js", &payload[..])
        .expect("append regular entry");

    let mut sym_hdr = tar::Header::new_gnu();
    sym_hdr.set_entry_type(tar::EntryType::Symlink);
    sym_hdr.set_size(0);
    sym_hdr.set_mode(0o777);
    tar.append_link(&mut sym_hdr, "src/evil_link", "/etc/passwd")
        .expect("append symlink entry");

    let gz = tar.into_inner().expect("finish tar");
    gz.finish().expect("finish gzip")
}

fn build_malicious_traversal_tar_gz() -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    let bad_path = b"../escape.txt\0";
    header.as_mut_bytes()[..bad_path.len()].copy_from_slice(bad_path);
    header.set_size(5);
    header.set_mode(0o644);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    tar.append(&header, b"pwned".as_slice())
        .expect("append traversal entry");
    let gz = tar.into_inner().expect("finish tar");
    gz.finish().expect("finish gzip")
}

async fn spawn_mock_org_server_with_role(
    org_instance_id: &str,
    org_id: &str,
    role: FadeOrgRole,
    granted_app_ids: Vec<String>,
) -> String {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = B64.encode(kp.public_key().as_ref());

    #[derive(Clone)]
    struct MockOrgState {
        inst_id: String,
        org_id: String,
        pub_b64: String,
        role: FadeOrgRole,
        granted_app_ids: Vec<String>,
        last_device_id: Arc<StdMutex<String>>,
    }

    let make_member = |st: &MockOrgState, login: &str| FadeOrgMemberGrant {
        member_id: "mem_viewer_1".into(),
        org_instance_id: st.inst_id.clone(),
        organization_id: st.org_id.clone(),
        login_handle: login.into(),
        display_name: "Org Member".into(),
        department_id: Some("dept_eng".into()),
        role: st.role,
        status: "active".into(),
        extra_actions: vec![],
        denied_actions: vec![],
        granted_project_ids: vec![],
        export_authorized_project_ids: vec![],
        granted_host_ids: vec![],
        granted_app_ids: st.granted_app_ids.clone(),
        authorized_device_ids: vec![],
        policy_version: 1,
        updated_at: Utc::now().to_rfc3339(),
    };

    let state = MockOrgState {
        inst_id: org_instance_id.to_string(),
        org_id: org_id.to_string(),
        pub_b64,
        role,
        granted_app_ids,
        last_device_id: Arc::new(StdMutex::new("dev_b04_1".into())),
    };

    let router = Router::new()
        .route(
            "/v1/channel/auth/login",
            post(move |State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                let login = body["login_handle"]
                    .as_str()
                    .unwrap_or("viewer@org.example")
                    .to_string();
                let member = make_member(&st, &login);
                let dev_id = st.last_device_id.lock().unwrap().clone();
                let device = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: st.org_id.clone(),
                    member_id: member.member_id.clone(),
                    device_label: "B04 Device".into(),
                    platform_os: "macos-arm64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: Utc::now().to_rfc3339(),
                };
                AxumJson(json!({
                    "ok": true,
                    "access_token": "tok_b04_viewer",
                    "org_instance_id": st.inst_id,
                    "organization_id": st.org_id,
                    "organization_name": "B04 Org",
                    "org_public_key_b64": st.pub_b64,
                    "license_state": FadeLicenseState::Active,
                    "policy_version": 1,
                    "member": member,
                    "device": device,
                }))
            }),
        )
        .route(
            "/v1/channel/devices/register",
            post(|State(st): State<MockOrgState>, AxumJson(body): AxumJson<Value>| async move {
                let dev_id = body["device_id"]
                    .as_str()
                    .unwrap_or("dev_b04_1")
                    .to_string();
                *st.last_device_id.lock().unwrap() = dev_id.clone();
                let device = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: st.org_id.clone(),
                    member_id: "mem_viewer_1".into(),
                    device_label: "B04 Device".into(),
                    platform_os: "macos-arm64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: Utc::now().to_rfc3339(),
                };
                AxumJson(json!({ "ok": true, "device": device }))
            }),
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
                let mut member = make_member(&st, "viewer@org.example");
                member.authorized_device_ids = vec![dev_id.clone()];
                let device = FadeDeviceRecord {
                    device_id: dev_id,
                    organization_id: st.org_id.clone(),
                    member_id: member.member_id.clone(),
                    device_label: "B04 Device".into(),
                    platform_os: "macos-arm64".into(),
                    status: "active".into(),
                    local_exec_authorized: true,
                    offline_lease_allowed: false,
                    offline_lease_ttl_hours: 24,
                    last_seen_at: Utc::now().to_rfc3339(),
                };
                AxumJson(json!({
                    "ok": true,
                    "org_instance_id": st.inst_id,
                    "organization_id": st.org_id,
                    "device_id": device.device_id,
                    "offline_allowed": false,
                    "license_state": FadeLicenseState::Active,
                    "policy_version": 1,
                    "member": member,
                    "device": device,
                }))
            }),
        )
        .with_state(state);

    let std_listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock org server");
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn b04_publish_mit_formal_derive_double_cold_restart_and_delete_source_caps() {
    let home = TempDirGuard::new("lifecycle-home");
    let proj_dir = home.path().join("alpha-source-proj");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("b04life")));

    // 1. Initialize MIT project with real source files
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.to_string_lossy().into_owned(),
                name: "Alpha Source".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok, "ProjectInit failed: {:?}", init.error);
    let orig_pid = init.project_id.expect("orig project_id");
    fs::write(
        proj_dir.join("package.json"),
        r#"{"name":"alpha-source","version":"1.0.0","license":"MIT"}"#,
    )
    .unwrap();
    fs::create_dir_all(proj_dir.join("src/nested")).unwrap();
    let app_js_content = b"export const greeting = 'hello-from-alpha-v1';\n";
    let helper_content = b"nested-helper-payload-42\n";
    fs::write(proj_dir.join("src/app.js"), app_js_content).unwrap();
    fs::write(proj_dir.join("src/nested/helper.txt"), helper_content).unwrap();

    // 2. Publish ProjectOutput release -> real `.tar.gz` + SHA-256 + honest capabilities
    let pub_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: orig_pid.clone(),
                app_id: None,
                app_name: "Alpha Portal".into(),
                version: "1.0.0".into(),
                default_port: 18421,
                license_spdx: None,
                license: None,
                build_target: None,
                notes: Some("Initial MIT release".into()),
            },
        )
        .await;
    assert!(pub_res.ok, "publish failed: {:?}", pub_res.error);
    let pub_data = pub_res.data.unwrap();
    let app_id = pub_data["application_id"].as_str().unwrap().to_string();
    let art_path = PathBuf::from(pub_data["artifact_path"].as_str().unwrap());
    let art_sha = pub_data["artifact_sha256"].as_str().unwrap().to_string();
    assert!(art_path.is_file());
    assert_eq!(sha256_hex(&fs::read(&art_path).unwrap()), art_sha);
    assert_eq!(pub_data["license"], "MIT");

    let list_1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(list_1.ok);
    let list_1_data = list_1.data.unwrap();
    let caps = &list_1_data["app_capabilities"][&app_id];
    assert_eq!(caps["can_open_source_project"], true);
    assert_eq!(caps["can_derive_project"], true);
    assert_eq!(caps["can_backup"], false);

    // 3. Reject publishing onto Shortcut, DataConnection, or direct_template (original apps untouched!)
    let sc_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: "Docs Link".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://example.invalid/docs".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: true,
                    icon: None,
                }),
                data_connection_spec: None,
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(sc_res.ok);
    let sc_app_id = sc_res.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let dc_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: "GitHub Connector".into(),
                app_type: FadeAppType::DataConnection,
                shortcut_spec: None,
                data_connection_spec: Some(AppDataConnectionSpec {
                    platform_id: "github".into(),
                    transport_kind: "official_remote_http".into(),
                    credential_ref: None,
                    auth_mode: "bearer_token".into(),
                    granted_scopes: "read_only".into(),
                    source_scope: "personal".into(),
                    endpoint_url: Some("https://api.example.invalid/mcp".into()),
                    container_id: None,
                    org_connection_id: None,
                }),
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await;
    assert!(dc_res.ok);
    let dc_app_id = dc_res.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed a direct_template ContainerService app in partition
    let direct_app_id = "fapp_direct_tpl_01".to_string();
    {
        let mut pjson = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
        let now = Utc::now().to_rfc3339();
        pjson["applications"].as_array_mut().unwrap().push(json!({
            "envelope": {
                "workspace_id": PERSONAL_WORKSPACE_ID,
                "workspace_type": "personal",
                "organization_id": null,
                "asset_type": "application",
                "asset_id": direct_app_id,
                "display_name": "Direct Template App",
                "owner_id": "local_personal",
                "created_by": "local_personal",
                "policy_version": 1,
                "host_id": null,
                "remote_only": false,
                "export_allowed": true,
                "created_at": now,
                "updated_at": now
            },
            "app_id": direct_app_id,
            "name": "Direct Template App",
            "app_type": "container_service",
            "origin_kind": "direct_template",
            "source_template_id": "tpl_official_wordpress_site",
            "source_project_id": null,
            "source_project_root_path": null,
            "source_archive_path": null,
            "has_source_code": false,
            "license_spdx": "GPL-2.0-or-later",
            "license_allows_modification": false,
            "active_release_id": null,
            "shortcut_spec": null,
            "data_connection_spec": null,
            "workflow_node_capable": true,
            "workflow_node_descriptor": null
        }));
        write_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID, &pjson);
    }

    for forbidden_target in [&sc_app_id, &dc_app_id, &direct_app_id] {
        let before_apps = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID)["applications"]
            .clone();
        let hijack = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeProjectPublishRelease {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    project_id: orig_pid.clone(),
                    app_id: Some(forbidden_target.clone()),
                    app_name: "Hijack Attempt".into(),
                    version: "1.0.1".into(),
                    default_port: 18422,
                    license_spdx: Some("MIT".into()),
                    license: None,
                    build_target: None,
                    notes: None,
                },
            )
            .await;
        assert!(
            !hijack.ok,
            "publishing onto `{forbidden_target}` must be rejected"
        );
        let code = hijack.error.unwrap().code;
        assert!(
            matches!(code, ErrorCode::ValidationFailed | ErrorCode::InvalidParams),
            "unexpected hijack error code: {code:?}"
        );
        let after_apps = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID)["applications"]
            .clone();
        assert_eq!(
            after_apps, before_apps,
            "rejected publish must leave `{forbidden_target}` completely untouched"
        );
    }

    // 4. Formal derive #1 from published ProjectOutput (non-fixture!)
    let derive_1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppConvertToProject {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: app_id.clone(),
                new_project_name: "Alpha Derived One".into(),
                target_dir: None,
                release_id: None,
            },
        )
        .await;
    assert!(derive_1.ok, "derive #1 failed: {:?}", derive_1.error);
    let d1_data = derive_1.data.unwrap();
    let derived_pid_1 = d1_data["project_id"].as_str().unwrap().to_string();
    let derived_root_1 = PathBuf::from(d1_data["project_root"].as_str().unwrap());
    assert_ne!(derived_pid_1, orig_pid);
    assert!(derived_pid_1.starts_with("proj_"));
    assert_eq!(fs::read(derived_root_1.join("src/app.js")).unwrap(), app_js_content);
    assert_eq!(
        fs::read(derived_root_1.join("src/nested/helper.txt")).unwrap(),
        helper_content
    );
    let derived_meta_1: WpmmccProject =
        serde_json::from_str(&fs::read_to_string(derived_root_1.join("wpmmcc.json")).unwrap())
            .unwrap();
    assert_eq!(derived_meta_1.project_id, derived_pid_1);
    assert_eq!(derived_meta_1.name, "Alpha Derived One");
    assert_eq!(
        derived_meta_1.code_baseline.as_ref().map(|b| b.source.as_str()),
        Some("app_derive")
    );
    assert!(bus.index().get_project(&derived_pid_1).unwrap().is_some());

    // Parent app's `source_project_id` & `source_project_root_path` MUST NOT be overwritten!
    let p_after_1 = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
    let orig_app_after_1 = p_after_1["applications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["app_id"] == app_id)
        .unwrap();
    assert_eq!(orig_app_after_1["source_project_id"], orig_pid);
    assert_eq!(
        fs::canonicalize(orig_app_after_1["source_project_root_path"].as_str().unwrap()).unwrap(),
        fs::canonicalize(&proj_dir).unwrap()
    );

    // 5. Formal derive #2 from the SAME app & SAME project name (auto-disambiguated dir + distinct project_id, no claim poisoning!)
    let derive_2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppConvertToProject {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_id: app_id.clone(),
                new_project_name: "Alpha Derived One".into(),
                target_dir: None,
                release_id: None,
            },
        )
        .await;
    assert!(derive_2.ok, "derive #2 failed: {:?}", derive_2.error);
    let d2_data = derive_2.data.unwrap();
    let derived_pid_2 = d2_data["project_id"].as_str().unwrap().to_string();
    let derived_root_2 = PathBuf::from(d2_data["project_root"].as_str().unwrap());
    assert_ne!(derived_pid_2, derived_pid_1);
    assert_ne!(derived_pid_2, orig_pid);
    assert_ne!(derived_root_2, derived_root_1);
    assert_eq!(fs::read(derived_root_2.join("src/app.js")).unwrap(), app_js_content);

    // All 3 projects visible via ProjectList (unique_project_claims not poisoned!)
    let plist = bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
        .await;
    assert!(plist.ok);
    let listed_ids: Vec<String> = plist.data.unwrap()["projects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["project_id"].as_str().map(str::to_string))
        .collect();
    assert!(listed_ids.contains(&orig_pid), "missing orig_pid in {listed_ids:?}");
    assert!(listed_ids.contains(&derived_pid_1), "missing derived_pid_1 in {listed_ids:?}");
    assert!(listed_ids.contains(&derived_pid_2), "missing derived_pid_2 in {listed_ids:?}");

    // 6. Cold CommandBus restart reads back both derived projects & original app cleanly
    drop(bus);
    let bus2 = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("b04life")));
    let plist_cold = bus2
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
        .await;
    assert!(plist_cold.ok);
    let cold_ids: Vec<String> = plist_cold.data.unwrap()["projects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["project_id"].as_str().map(str::to_string))
        .collect();
    assert!(cold_ids.contains(&orig_pid));
    assert!(cold_ids.contains(&derived_pid_1));
    assert!(cold_ids.contains(&derived_pid_2));

    let apps_cold = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(apps_cold.ok);
    let apps_cold_data = apps_cold.data.unwrap();
    let cold_app = apps_cold_data["applications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["app_id"] == app_id)
        .unwrap();
    assert_eq!(cold_app["source_project_id"], orig_pid);
    assert_eq!(apps_cold_data["app_capabilities"][&app_id]["can_open_source_project"], true);
    assert_eq!(apps_cold_data["app_capabilities"][&app_id]["can_derive_project"], true);

    // 7. After `project.delete`, `can_open_source_project` immediately flips to `false`!
    let del = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectDelete {
                project_id: orig_pid.clone(),
                purge_files: false,
                delete_volumes: false,
            },
        )
        .await;
    assert!(del.ok, "ProjectDelete failed: {:?}", del.error);

    let apps_after_del = bus2
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(apps_after_del.ok);
    assert_eq!(
        apps_after_del.data.unwrap()["app_capabilities"][&app_id]["can_open_source_project"],
        false,
        "can_open_source_project must flip to false immediately after project.delete"
    );
}

#[tokio::test]
async fn b04_derive_rejection_matrix_leaves_zero_files_db_rows_and_partition_entries() {
    let home = TempDirGuard::new("reject-matrix-home");
    let proj_dir = home.path().join("source-app-proj");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("b04rej")));

    // Initialize source project
    let init = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::ProjectInit {
                dir: proj_dir.to_string_lossy().into_owned(),
                name: "Reject Source".into(),
                profile: ProjectProfile::Web,
                overwrite: false,
            },
        )
        .await;
    assert!(init.ok);
    let src_pid = init.project_id.unwrap();
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    fs::write(proj_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

    // Publish valid MIT app (for archive tamper/delete/malicious/empty-name/non-empty-dir checks)
    let pub_mit = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeProjectPublishRelease {
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                project_id: src_pid.clone(),
                app_id: None,
                app_name: "Valid MIT App".into(),
                version: "1.0.0".into(),
                default_port: 18430,
                license_spdx: Some("MIT".into()),
                license: None,
                build_target: None,
                notes: None,
            },
        )
        .await;
    assert!(pub_mit.ok);
    let mit_data = pub_mit.data.unwrap();
    let mit_app_id = mit_data["application_id"].as_str().unwrap().to_string();
    let mit_rel_id = mit_data["release"]["release_id"].as_str().unwrap().to_string();
    let mit_art_path = PathBuf::from(mit_data["artifact_path"].as_str().unwrap());
    let orig_mit_bytes = fs::read(&mit_art_path).unwrap();
    let orig_mit_sha = mit_data["artifact_sha256"].as_str().unwrap().to_string();

    // Register Shortcut, DataConnection, and direct-installed no-source app
    let sc_id = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: "Shortcut App".into(),
                app_type: FadeAppType::Shortcut,
                shortcut_spec: Some(AppShortcutSpec {
                    target_kind: "external_url".into(),
                    target: "https://example.invalid".into(),
                    args: vec![],
                    working_dir: None,
                    open_in_browser: true,
                    icon: None,
                }),
                data_connection_spec: None,
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await
        .data
        .unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let dc_id = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppRegisterTyped {
                app_id: None,
                workspace_id: PERSONAL_WORKSPACE_ID.into(),
                app_name: "Data Conn App".into(),
                app_type: FadeAppType::DataConnection,
                shortcut_spec: None,
                data_connection_spec: Some(AppDataConnectionSpec {
                    platform_id: "github".into(),
                    transport_kind: "official_remote_http".into(),
                    credential_ref: None,
                    auth_mode: "bearer_token".into(),
                    granted_scopes: "read_only".into(),
                    source_scope: "personal".into(),
                    endpoint_url: Some("https://api.example.invalid/mcp".into()),
                    container_id: None,
                    org_connection_id: None,
                }),
                target_host_id: None,
                host_port: None,
                source_template_id: None,
                source_project_id: None,
                workflow_node_descriptor: None,
            },
        )
        .await
        .data
        .unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    let direct_no_src_id = "fapp_direct_nosrc".to_string();
    {
        let mut pjson = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
        let now = Utc::now().to_rfc3339();
        pjson["applications"].as_array_mut().unwrap().push(json!({
            "envelope": {
                "workspace_id": PERSONAL_WORKSPACE_ID,
                "workspace_type": "personal",
                "organization_id": null,
                "asset_type": "application",
                "asset_id": direct_no_src_id,
                "display_name": "Direct No Source",
                "owner_id": "local_personal",
                "created_by": "local_personal",
                "policy_version": 1,
                "host_id": null,
                "remote_only": false,
                "export_allowed": true,
                "created_at": now,
                "updated_at": now
            },
            "app_id": direct_no_src_id,
            "name": "Direct No Source",
            "app_type": "container_service",
            "origin_kind": "direct_template",
            "source_template_id": "tpl_official_n8n_workflows",
            "source_project_id": null,
            "source_project_root_path": null,
            "source_archive_path": null,
            "has_source_code": false,
            "license_spdx": "MIT",
            "license_allows_modification": true,
            "active_release_id": null,
            "shortcut_spec": null,
            "data_connection_spec": null,
            "workflow_node_capable": true,
            "workflow_node_descriptor": null
        }));
        write_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID, &pjson);
    }

    // Publish disallowed-license apps
    let disallowed_licenses = [
        "UNLICENSED",
        "Proprietary-No-Modify",
        "CC-BY-ND-4.0",
        "unknown",
        "LicenseRef-n8n-Sustainable-Use",
    ];
    let mut disallowed_app_ids: Vec<(String, String)> = Vec::new();
    for (idx, lic) in disallowed_licenses.iter().enumerate() {
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeProjectPublishRelease {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    project_id: src_pid.clone(),
                    app_id: None,
                    app_name: format!("Disallowed App {idx}"),
                    version: "1.0.0".into(),
                    default_port: 18440 + idx as u16,
                    license_spdx: Some((*lic).into()),
                    license: None,
                    build_target: None,
                    notes: None,
                },
            )
            .await;
        assert!(res.ok, "publish disallowed `{lic}` failed: {:?}", res.error);
        let aid = res.data.unwrap()["application_id"]
            .as_str()
            .unwrap()
            .to_string();
        disallowed_app_ids.push((aid, (*lic).to_string()));
    }

    // Force `license_allows_modification = true` on CC-BY-ND-4.0 to confirm SPDX check still fails closed
    {
        let mut pjson = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
        for a in pjson["applications"].as_array_mut().unwrap() {
            if a["license_spdx"] == "CC-BY-ND-4.0" {
                a["license_allows_modification"] = json!(true);
            }
        }
        write_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID, &pjson);
    }

    let assert_rejected_zero_side_effects = |label: &str,
                                             res_ok: bool,
                                             target: &Path,
                                             idx_before: usize,
                                             part_before: usize| {
        assert!(!res_ok, "case `{label}` must be rejected");
        assert!(
            !target.exists(),
            "case `{label}` must NOT create target dir {}",
            target.display()
        );
        assert_eq!(
            bus.index().list_projects().unwrap().len(),
            idx_before,
            "case `{label}` must add ZERO rows to index.sqlite"
        );
        assert_eq!(
            partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID),
            part_before,
            "case `{label}` must add ZERO entries to part.projects"
        );
    };

    // Case A: Direct-installed no-source / Shortcut / DataConnection
    for (label, aid) in [
        ("direct_no_source", &direct_no_src_id),
        ("shortcut", &sc_id),
        ("data_connection", &dc_id),
    ] {
        let target = home.path().join(format!("should-not-exist-{label}"));
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: aid.clone(),
                    new_project_name: format!("Bad {label}"),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_rejected_zero_side_effects(label, res.ok, &target, idx_before, part_before);
    }

    // Case B: Disallowed SPDX licenses
    for (aid, lic) in &disallowed_app_ids {
        let target = home.path().join(format!("should-not-exist-lic-{}", lic.replace('/', "_")));
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: aid.clone(),
                    new_project_name: "Disallowed License Dev".into(),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_rejected_zero_side_effects(lic, res.ok, &target, idx_before, part_before);
    }

    // Case C: Empty / whitespace `new_project_name`
    for (label, bad_name) in [("empty_name", ""), ("blank_name", "   \t  ")] {
        let target = home.path().join(format!("should-not-exist-{label}"));
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: mit_app_id.clone(),
                    new_project_name: bad_name.into(),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_rejected_zero_side_effects(label, res.ok, &target, idx_before, part_before);
    }

    // Case D: Non-empty existing `target_dir`
    {
        let existing_dir = home.path().join("existing-non-empty-dir");
        fs::create_dir_all(&existing_dir).unwrap();
        let sentinel = existing_dir.join("keep.txt");
        fs::write(&sentinel, b"do-not-touch").unwrap();
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: mit_app_id.clone(),
                    new_project_name: "Collide Non Empty".into(),
                    target_dir: Some(existing_dir.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert!(!res.ok, "non-empty target_dir must be rejected");
        assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");
        let entries: Vec<_> = fs::read_dir(&existing_dir).unwrap().collect();
        assert_eq!(entries.len(), 1, "must leave zero extra files in non-empty target_dir");
        assert_eq!(bus.index().list_projects().unwrap().len(), idx_before);
        assert_eq!(partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID), part_before);
    }

    // Case E: Tampered archive SHA-256
    {
        let mut tampered = orig_mit_bytes.clone();
        tampered.push(0xAA);
        fs::write(&mit_art_path, &tampered).unwrap();
        let target = home.path().join("should-not-exist-tampered");
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: mit_app_id.clone(),
                    new_project_name: "Tampered SHA".into(),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_eq!(res.error.as_ref().map(|e| e.code), Some(ErrorCode::CorruptTrustStore));
        assert_rejected_zero_side_effects("tampered_sha", res.ok, &target, idx_before, part_before);
    }

    // Case F: Malicious `.tar.gz` containing symlink (update release SHA so archive pre-validator runs!)
    {
        let symlink_bytes = build_malicious_symlink_tar_gz();
        let symlink_sha = sha256_hex(&symlink_bytes);
        fs::write(&mit_art_path, &symlink_bytes).unwrap();
        let mut pjson = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
        for r in pjson["releases"].as_array_mut().unwrap() {
            if r["release_id"] == mit_rel_id {
                r["artifact_sha256"] = json!(symlink_sha);
            }
        }
        write_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID, &pjson);

        let target = home.path().join("should-not-exist-symlink-tar");
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: mit_app_id.clone(),
                    new_project_name: "Symlink Tar".into(),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_eq!(
            res.error.as_ref().map(|e| e.code),
            Some(ErrorCode::GuardrailPathOutOfSandbox)
        );
        assert_rejected_zero_side_effects("symlink_tar", res.ok, &target, idx_before, part_before);
    }

    // Case G: Malicious `.tar.gz` containing `../escape.txt` traversal (update release SHA so archive pre-validator runs!)
    {
        let trav_bytes = build_malicious_traversal_tar_gz();
        let trav_sha = sha256_hex(&trav_bytes);
        fs::write(&mit_art_path, &trav_bytes).unwrap();
        let mut pjson = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
        for r in pjson["releases"].as_array_mut().unwrap() {
            if r["release_id"] == mit_rel_id {
                r["artifact_sha256"] = json!(trav_sha);
            }
        }
        write_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID, &pjson);

        let target = home.path().join("should-not-exist-traversal-tar");
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: mit_app_id.clone(),
                    new_project_name: "Traversal Tar".into(),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_eq!(
            res.error.as_ref().map(|e| e.code),
            Some(ErrorCode::GuardrailPathOutOfSandbox)
        );
        assert!(!home.path().join("escape.txt").exists());
        assert_rejected_zero_side_effects(
            "traversal_tar",
            res.ok,
            &target,
            idx_before,
            part_before,
        );
    }

    // Case H: Deleted source archive on disk
    {
        // Restore expected SHA, then delete archive file
        let mut pjson = read_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID);
        for r in pjson["releases"].as_array_mut().unwrap() {
            if r["release_id"] == mit_rel_id {
                r["artifact_sha256"] = json!(orig_mit_sha);
            }
        }
        write_partition_json(&bus.profile, PERSONAL_WORKSPACE_ID, &pjson);
        fs::remove_file(&mit_art_path).unwrap();

        let target = home.path().join("should-not-exist-deleted-archive");
        let idx_before = bus.index().list_projects().unwrap().len();
        let part_before = partition_projects_count(&bus.profile, PERSONAL_WORKSPACE_ID);
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::FadeAppConvertToProject {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    app_id: mit_app_id.clone(),
                    new_project_name: "Deleted Archive".into(),
                    target_dir: Some(target.to_string_lossy().into_owned()),
                    release_id: None,
                },
            )
            .await;
        assert_rejected_zero_side_effects(
            "deleted_archive",
            res.ok,
            &target,
            idx_before,
            part_before,
        );
    }
}

#[tokio::test]
async fn b04_org_viewer_missing_project_create_denied_with_zero_side_effects() {
    let home = TempDirGuard::new("org-viewer-home");
    let bus = CommandBus::new(ProfileConfig::resolve_with_home(home.path(), Some("b04org")));
    let org_app_id = "fapp_org_mit_01".to_string();
    let org_url = spawn_mock_org_server_with_role(
        "inst_b04",
        "org_b04",
        FadeOrgRole::Viewer,
        vec![org_app_id.clone()],
    )
    .await;

    let conn = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeWorkspaceConnectOrg {
                org_server_url: org_url,
                login_handle: "viewer@org.example".into(),
                password: "Password123!".into(),
                device_label: Some("B04 Viewer Device".into()),
                request_offline_lease: None,
            },
        )
        .await;
    assert!(conn.ok, "connect org failed: {:?}", conn.error);
    let org_ws_id = conn.data.unwrap()["workspace"]["workspace_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed a valid MIT ProjectOutput app + release + real .tar.gz inside org workspace managed directory
    let tar_bytes = build_tar_gz_with_single_file("src/index.ts", b"export const ok = true;\n");
    let tar_sha = sha256_hex(&tar_bytes);
    let art_dir = bus
        .profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join(&org_ws_id)
        .join("release-artifacts")
        .join(&org_app_id)
        .join("1.0.0");
    fs::create_dir_all(&art_dir).unwrap();
    let art_file = art_dir.join(format!("{tar_sha}.tar.gz"));
    {
        let mut f = fs::File::create(&art_file).unwrap();
        f.write_all(&tar_bytes).unwrap();
    }
    let now = Utc::now().to_rfc3339();
    let pjson = json!({
        "schema_version": 2,
        "projects": [],
        "applications": [{
            "envelope": {
                "workspace_id": org_ws_id,
                "workspace_type": "organization",
                "organization_id": "org_b04",
                "asset_type": "application",
                "asset_id": org_app_id,
                "display_name": "Org MIT App",
                "owner_id": "org_b04",
                "created_by": "mem_owner",
                "policy_version": 1,
                "host_id": null,
                "remote_only": false,
                "export_allowed": false,
                "created_at": now,
                "updated_at": now
            },
            "app_id": org_app_id,
            "name": "Org MIT App",
            "app_type": "project_output",
            "origin_kind": "project_release",
            "source_template_id": null,
            "source_project_id": null,
            "source_project_root_path": null,
            "source_archive_path": art_file.to_string_lossy(),
            "has_source_code": true,
            "license_spdx": "MIT",
            "license_allows_modification": true,
            "active_release_id": "frel_org_1",
            "shortcut_spec": null,
            "data_connection_spec": null,
            "workflow_node_capable": true,
            "workflow_node_descriptor": null
        }],
        "releases": [{
            "envelope": {
                "workspace_id": org_ws_id,
                "workspace_type": "organization",
                "organization_id": "org_b04",
                "asset_type": "release",
                "asset_id": "frel_org_1",
                "display_name": "Org MIT App v1.0.0",
                "owner_id": "org_b04",
                "created_by": "mem_owner",
                "policy_version": 1,
                "host_id": null,
                "remote_only": false,
                "export_allowed": false,
                "created_at": now,
                "updated_at": now
            },
            "release_id": "frel_org_1",
            "app_id": org_app_id,
            "version": "1.0.0",
            "artifact_sha256": tar_sha,
            "source_project_id": null,
            "source_checkpoint_id": null,
            "entrypoint_spec": "project_source",
            "default_port": 18460,
            "notes": "Org release"
        }],
        "deployments": [],
        "tasks": [],
        "backups": [],
        "retained_app_data": [],
        "direct_moves": {},
        "installed_extensions": []
    });
    write_partition_json(&bus.profile, &org_ws_id, &pjson);

    let idx_before = bus.index().list_projects().unwrap().len();
    let part_before = partition_projects_count(&bus.profile, &org_ws_id);
    let org_projects_dir = bus
        .profile
        .data_dir
        .join("fade")
        .join("workspaces")
        .join(&org_ws_id)
        .join("projects");
    let explicit_target = org_projects_dir.join("viewer-denied-proj");

    let denied = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::FadeAppConvertToProject {
                workspace_id: org_ws_id.clone(),
                app_id: org_app_id,
                new_project_name: "Viewer Denied Derive".into(),
                target_dir: Some(explicit_target.to_string_lossy().into_owned()),
                release_id: None,
            },
        )
        .await;
    assert!(!denied.ok, "Viewer without ProjectCreate MUST be denied derivation");
    let err = denied.error.unwrap();
    assert_eq!(err.code, ErrorCode::AuthScopeViolation);
    assert!(
        err.message.contains("Q08_PERMISSION_DENIED"),
        "expected Q08_PERMISSION_DENIED, got: {}",
        err.message
    );
    assert!(!explicit_target.exists(), "denied Viewer derive must create ZERO files");
    assert!(!org_projects_dir.exists(), "denied Viewer derive must not create projects dir");
    assert_eq!(
        bus.index().list_projects().unwrap().len(),
        idx_before,
        "denied Viewer derive must add ZERO index.sqlite rows"
    );
    assert_eq!(
        partition_projects_count(&bus.profile, &org_ws_id),
        part_before,
        "denied Viewer derive must add ZERO part.projects entries"
    );
}
