//! B06 / QA07 Integration Tests: Pure No-Agent Workflows, Idempotent Retries, Run Resume,
//! Paginated History, Cold Restart Readback, Industry Solutions (No-Agent / Revisions / Honest Status),
//! and Active-Run Deletion Guard + Revision Cleanup.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::{
    Json as AxumJson, Router,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;

use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::{
    CommandRequest, DataConnectionConnectReq, ErrorCode, IndustrySolutionInstallReq,
    IndustrySolutionItem, OfficialCatalogSnapshotManifest, PERSONAL_WORKSPACE_ID,
    WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    WorkflowNodeKind, WorkflowTriggerSpec,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-b06-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn setup_unlocked_bus(home: &Path, profile_name: &str) -> (CommandBus, ProfileConfig) {
    let profile = ProfileConfig::resolve_with_home(home, Some(profile_name));
    let bus = CommandBus::new(profile.clone());
    let master_pw = format!("B06-Vault-{}", Uuid::new_v4().simple());
    let set_pw = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::VaultSetMasterPassword {
                current_passphrase: None,
                new_passphrase: master_pw,
                idle_lock_secs: Some(900),
            },
        )
        .await;
    assert!(set_pw.ok, "VaultSetMasterPassword failed: {:?}", set_pw.error);
    (bus, profile)
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn mk_node(id: &str, kind: WorkflowNodeKind, config: Value, retry_count: u32) -> WorkflowNode {
    WorkflowNode {
        node_id: id.into(),
        kind,
        label: id.into(),
        position_x: 0.0,
        position_y: 0.0,
        config,
        timeout_secs: Some(30),
        retry_count,
    }
}

fn mk_edge(id: &str, src: &str, dst: &str, handle: Option<&str>) -> WorkflowEdge {
    WorkflowEdge {
        edge_id: id.into(),
        source: src.into(),
        target: dst.into(),
        source_handle: handle.map(ToString::to_string),
        condition_expr: None,
    }
}

fn mk_wf(id: &str, nodes: Vec<WorkflowNode>, edges: Vec<WorkflowEdge>) -> WorkflowDefinition {
    let now = Utc::now().to_rfc3339();
    WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: id.into(),
        workspace_id: PERSONAL_WORKSPACE_ID.into(),
        name: format!("B06 {id}"),
        description: "Pure no-Agent business workflow".into(),
        nodes,
        edges,
        triggers: vec![WorkflowTriggerSpec {
            trigger_id: "trig_manual".into(),
            kind: WorkflowNodeKind::TriggerManual,
            enabled: true,
            cron_expr: None,
            webhook_path: None,
            config: json!({}),
        }],
        target_execution_host: "local".into(),
        created_at: now.clone(),
        updated_at: now,
    }
}

#[tokio::test]
async fn b06_pure_no_agent_workflow_revisions_cancel_idempotency_resume_pagination_and_cold_restart() {
    let tmp = TempDirGuard::new("no-agent-wf");
    let (bus, profile) = setup_unlocked_bus(&tmp.0, "b06-no-agent").await;

    // Shared mock server telemetry
    let mcp_read_hits = Arc::new(AtomicUsize::new(0));
    let mcp_bad_req_hits = Arc::new(AtomicUsize::new(0));
    let mcp_flaky_attempts = Arc::new(AtomicUsize::new(0));
    let mcp_flaky_keys = Arc::new(StdMutex::new(Vec::<String>::new()));

    let webhook_write_hits = Arc::new(AtomicUsize::new(0));
    let slow_started = Arc::new(AtomicBool::new(false));
    let flaky_raw_attempts = Arc::new(AtomicUsize::new(0));
    let flaky_dedup_writes = Arc::new(AtomicUsize::new(0));
    let flaky_seen_keys = Arc::new(StdMutex::new(HashSet::<String>::new()));
    let perm_400_hits = Arc::new(AtomicUsize::new(0));
    let resume_step1_writes = Arc::new(AtomicUsize::new(0));
    let resume_step2_fail_once = Arc::new(AtomicBool::new(true));
    let resume_step2_writes = Arc::new(AtomicUsize::new(0));

    let mcp_read_c = mcp_read_hits.clone();
    let mcp_bad_c = mcp_bad_req_hits.clone();
    let mcp_flaky_att_c = mcp_flaky_attempts.clone();
    let mcp_flaky_keys_c = mcp_flaky_keys.clone();
    let wh_write_c = webhook_write_hits.clone();
    let slow_started_c = slow_started.clone();
    let flaky_raw_c = flaky_raw_attempts.clone();
    let flaky_dedup_c = flaky_dedup_writes.clone();
    let flaky_seen_c = flaky_seen_keys.clone();
    let perm_400_c = perm_400_hits.clone();
    let rs1_c = resume_step1_writes.clone();
    let rs2_fail_c = resume_step2_fail_once.clone();
    let rs2_c = resume_step2_writes.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(move |headers: HeaderMap, AxumJson(body): AxumJson<Value>| {
                let read_c = mcp_read_c.clone();
                let bad_c = mcp_bad_c.clone();
                let flaky_att_c = mcp_flaky_att_c.clone();
                let flaky_keys_c = mcp_flaky_keys_c.clone();
                async move {
                    let tool = body["params"]["name"].as_str().unwrap_or("");
                    match tool {
                        "read_order" => {
                            read_c.fetch_add(1, Ordering::SeqCst);
                            (
                                StatusCode::OK,
                                AxumJson(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "order_id": body["params"]["arguments"]["order_id"],
                                        "tier": "vip",
                                        "amount": 500
                                    }
                                })),
                            )
                        }
                        "bad_payload_tool" => {
                            bad_c.fetch_add(1, Ordering::SeqCst);
                            (
                                StatusCode::BAD_REQUEST,
                                AxumJson(json!({ "error": "invalid schema parameter" })),
                            )
                        }
                        "flaky_read_tool" => {
                            let attempt = flaky_att_c.fetch_add(1, Ordering::SeqCst) + 1;
                            if let Some(k) = headers
                                .get("idempotency-key")
                                .and_then(|v| v.to_str().ok())
                            {
                                flaky_keys_c.lock().unwrap().push(k.to_string());
                            }
                            if attempt == 1 {
                                (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    AxumJson(json!({ "error": "transient upstream 503" })),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    AxumJson(json!({
                                        "jsonrpc": "2.0",
                                        "id": body["id"],
                                        "result": { "recovered": true, "rpc_id": body["id"] }
                                    })),
                                )
                            }
                        }
                        _ => (
                            StatusCode::OK,
                            AxumJson(json!({ "jsonrpc": "2.0", "id": body["id"], "result": {} })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/hook/write",
            post(move |AxumJson(body): AxumJson<Value>| {
                let c = wh_write_c.clone();
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    (StatusCode::OK, AxumJson(json!({ "written": true, "seq": n, "echo": body })))
                }
            }),
        )
        .route(
            "/hook/slow-final",
            post(move || {
                let started = slow_started_c.clone();
                async move {
                    started.store(true, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    (StatusCode::OK, AxumJson(json!({ "slow_done": true })))
                }
            }),
        )
        .route(
            "/hook/flaky-503",
            post(move |headers: HeaderMap| {
                let raw_c = flaky_raw_c.clone();
                let dedup_c = flaky_dedup_c.clone();
                let seen = flaky_seen_c.clone();
                async move {
                    let attempt = raw_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let idem_key = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .expect("Idempotency-Key header must be sent on workflow HTTP calls")
                        .to_string();
                    // Idempotent downstream commits at most once per Idempotency-Key
                    {
                        let mut guard = seen.lock().unwrap();
                        if guard.insert(idem_key.clone()) {
                            dedup_c.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if attempt == 1 {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            AxumJson(json!({ "error": "transient 503 after commit" })),
                        )
                    } else {
                        (
                            StatusCode::OK,
                            AxumJson(json!({ "ok": true, "idempotency_key": idem_key })),
                        )
                    }
                }
            }),
        )
        .route(
            "/hook/perm-400",
            post(move || {
                let c = perm_400_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::BAD_REQUEST, AxumJson(json!({ "error": "permanent 400" })))
                }
            }),
        )
        .route(
            "/hook/resume-step1",
            post(move |AxumJson(body): AxumJson<Value>| {
                let c = rs1_c.clone();
                async move {
                    let count = c.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::OK,
                        AxumJson(json!({ "step1_ref": "order-commit-1", "write_count": count, "input": body })),
                    )
                }
            }),
        )
        .route(
            "/hook/resume-step2",
            post(move |AxumJson(body): AxumJson<Value>| {
                let fail_once = rs2_fail_c.clone();
                let c = rs2_c.clone();
                async move {
                    if fail_once.swap(false, Ordering::SeqCst) {
                        return (
                            StatusCode::BAD_REQUEST,
                            AxumJson(json!({ "error": "step2 failed on first run" })),
                        );
                    }
                    let count = c.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::OK,
                        AxumJson(json!({ "step2_ok": true, "write_count": count, "payload": body })),
                    )
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Connect Personal DataConnection (zero Agents installed)
    let dc_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::DataConnectionConnect {
                req: DataConnectionConnectReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    platform_id: "github".into(),
                    app_name: "B06 Orders MCP".into(),
                    transport_kind: "official_remote_http".into(),
                    auth_mode: "bearer_token".into(),
                    endpoint_url: Some(format!("http://{addr}/mcp")),
                    token_or_secret: Some("b06_secret_token_xyz".into()),
                    oauth_code: None,
                    oauth_state: None,
                    oauth_code_verifier: None,
                    granted_scopes: Some("read_write".into()),
                    target_host_id: None,
                    container_image: None,
                    org_connection_id: None,
                    ..Default::default()
                },
            },
        )
        .await;
    assert!(dc_res.ok, "DataConnectionConnect failed: {:?}", dc_res.error);
    let dc_app_id = dc_res.data.unwrap()["application"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Pure No-Agent workflow v1: TriggerManual -> DataConnection read -> Condition -> Webhook write
    let wf_v1 = mk_wf(
        "wf_b06_orders",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "dc_read",
                WorkflowNodeKind::AppDataConnection,
                json!({
                    "connection_id": &dc_app_id,
                    "tool_name": "read_order",
                    "params": { "order_id": "{{inputs.order_id}}" }
                }),
                0,
            ),
            mk_node(
                "cond",
                WorkflowNodeKind::Condition,
                json!({
                    "expression": "{{nodes.dc_read.output.result.tier}} == \"vip\"",
                    "true_route": "vip_write",
                    "false_route": "std_skip"
                }),
                0,
            ),
            mk_node(
                "wh_write",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/hook/write"),
                    "method": "POST",
                    "payload": {
                        "route": "v1_vip",
                        "order_id": "{{nodes.dc_read.output.result.order_id}}"
                    }
                }),
                0,
            ),
        ],
        vec![
            mk_edge("e1", "t0", "dc_read", None),
            mk_edge("e2", "dc_read", "cond", None),
            mk_edge("e3", "cond", "wh_write", Some("vip_write")),
        ],
    );
    let save_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: wf_v1.clone(),
            },
        )
        .await;
    assert!(save_v1.ok, "save v1 failed: {:?}", save_v1.error);
    let save_v1_data = save_v1.data.unwrap();
    let rev_v1 = save_v1_data["revision_id"].as_str().unwrap().to_string();
    let sha_v1 = save_v1_data["definition_sha256"].as_str().unwrap().to_string();

    let run_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_orders".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "order_id": "ORD-1001" }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(run_v1.ok, "run v1 failed: {:?}", run_v1.error);
    let run_v1_data = run_v1.data.unwrap();
    assert_eq!(run_v1_data["status"], json!("succeeded"));
    assert_eq!(run_v1_data["revision_id"], json!(&rev_v1));
    assert_eq!(run_v1_data["definition_sha256"], json!(&sha_v1));
    assert_eq!(run_v1_data["final_output"]["body"]["echo"]["route"], json!("v1_vip"));
    assert_eq!(mcp_read_hits.load(Ordering::SeqCst), 1);
    assert_eq!(webhook_write_hits.load(Ordering::SeqCst), 1);
    let run_v1_id = run_v1_data["run_id"].as_str().unwrap().to_string();

    // Save v2 (changes payload route to v2_vip) and run v2 -> v1 historical run preserves v1 revision snapshot!
    let mut wf_v2 = wf_v1.clone();
    wf_v2.nodes[3].config["payload"]["route"] = json!("v2_vip");
    let save_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: wf_v2 },
        )
        .await;
    assert!(save_v2.ok);
    let save_v2_data = save_v2.data.unwrap();
    let rev_v2 = save_v2_data["revision_id"].as_str().unwrap().to_string();
    let sha_v2 = save_v2_data["definition_sha256"].as_str().unwrap().to_string();
    assert_ne!(rev_v2, rev_v1);
    assert_ne!(sha_v2, sha_v1);

    let run_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_orders".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "order_id": "ORD-1002" }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(run_v2.ok);
    let run_v2_data = run_v2.data.unwrap();
    assert_eq!(run_v2_data["revision_id"], json!(&rev_v2));
    assert_eq!(run_v2_data["final_output"]["body"]["echo"]["route"], json!("v2_vip"));

    let hist_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: run_v1_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(hist_v1["revision_id"], json!(&rev_v1));
    assert_eq!(hist_v1["definition_sha256"], json!(&sha_v1));
    assert_eq!(
        hist_v1["locked_revision"]["definition"]["nodes"][3]["config"]["payload"]["route"],
        json!("v1_vip")
    );

    // 2. Mid-node cancellation of a slow final node stays `cancelled` (never overwritten to `succeeded`)
    let slow_wf = mk_wf(
        "wf_b06_slow_cancel",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "slow_final",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/hook/slow-final"),
                    "method": "POST",
                    "payload": {}
                }),
                0,
            ),
        ],
        vec![mk_edge("e1", "t0", "slow_final", None)],
    );
    assert!(
        bus.dispatch(&CallerContext::HumanUi, None, CommandRequest::WorkflowSave { definition: slow_wf })
            .await
            .ok
    );
    let slow_trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_slow_cancel".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "__async": true }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await
        .data
        .unwrap();
    let slow_run_id = slow_trig["run_id"].as_str().unwrap().to_string();
    for _ in 0..40 {
        if slow_started.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(slow_started.load(Ordering::SeqCst), "slow_final node should have started");

    let cancelled = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id: slow_run_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(cancelled["status"], json!("cancelled"));
    assert_eq!(cancelled["cancelled"], json!(true));

    // Wait beyond slow node's original duration to prove terminal `cancelled` is never overwritten!
    tokio::time::sleep(Duration::from_millis(700)).await;
    let slow_after = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: slow_run_id,
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(slow_after["status"], json!("cancelled"));

    // 3. 503 transient retry sends IDENTICAL Idempotency-Key (idempotent downstream counts 1 write, not 2)
    let flaky_wf = mk_wf(
        "wf_b06_idempotent_retry",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "dc_flaky",
                WorkflowNodeKind::AppDataConnection,
                json!({
                    "connection_id": &dc_app_id,
                    "tool_name": "flaky_read_tool",
                    "params": {}
                }),
                2,
            ),
            mk_node(
                "wh_flaky",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/hook/flaky-503"),
                    "method": "POST",
                    "payload": { "action": "charge" }
                }),
                2,
            ),
        ],
        vec![
            mk_edge("e1", "t0", "dc_flaky", None),
            mk_edge("e2", "dc_flaky", "wh_flaky", None),
        ],
    );
    assert!(
        bus.dispatch(&CallerContext::HumanUi, None, CommandRequest::WorkflowSave { definition: flaky_wf })
            .await
            .ok
    );
    let flaky_run = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_idempotent_retry".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(flaky_run["status"], json!("succeeded"));
    assert_eq!(flaky_raw_attempts.load(Ordering::SeqCst), 2, "503 must trigger 1 retry");
    assert_eq!(
        flaky_dedup_writes.load(Ordering::SeqCst),
        1,
        "identical Idempotency-Key across retry must result in exactly 1 downstream write"
    );
    assert_eq!(mcp_flaky_attempts.load(Ordering::SeqCst), 2);
    {
        let keys = mcp_flaky_keys.lock().unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], keys[1], "DataConnection retry must send identical Idempotency-Key");
    }

    // 4. 400 permanent error fails fast in 1 attempt (BOTH Webhook and DataConnection)
    let perm_wh_wf = mk_wf(
        "wf_b06_perm_400_wh",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "bad_wh",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/hook/perm-400"),
                    "method": "POST",
                    "payload": {}
                }),
                3,
            ),
        ],
        vec![mk_edge("e1", "t0", "bad_wh", None)],
    );
    assert!(
        bus.dispatch(&CallerContext::HumanUi, None, CommandRequest::WorkflowSave { definition: perm_wh_wf })
            .await
            .ok
    );
    let perm_wh_run = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_perm_400_wh".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(perm_wh_run["status"], json!("failed"));
    assert_eq!(perm_wh_run["error_code"], json!("ValidationFailed"));
    assert_eq!(perm_400_hits.load(Ordering::SeqCst), 1, "HTTP 400 must fail fast in 1 attempt");

    let perm_dc_wf = mk_wf(
        "wf_b06_perm_400_dc",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "bad_dc",
                WorkflowNodeKind::AppDataConnection,
                json!({
                    "connection_id": &dc_app_id,
                    "tool_name": "bad_payload_tool",
                    "params": {}
                }),
                3,
            ),
        ],
        vec![mk_edge("e1", "t0", "bad_dc", None)],
    );
    assert!(
        bus.dispatch(&CallerContext::HumanUi, None, CommandRequest::WorkflowSave { definition: perm_dc_wf })
            .await
            .ok
    );
    let perm_dc_run = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_perm_400_dc".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(perm_dc_run["status"], json!("failed"));
    assert_eq!(perm_dc_run["error_code"], json!("ValidationFailed"));
    assert_eq!(
        mcp_bad_req_hits.load(Ordering::SeqCst),
        1,
        "DataConnection HTTP 400 must fail fast in 1 attempt"
    );

    // 5. Run-level resume via `inputs.__retry_run_id` skips already-succeeded step1 cleanly
    let resume_wf_v1 = mk_wf(
        "wf_b06_resume",
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "step1",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/hook/resume-step1"),
                    "method": "POST",
                    "payload": { "ticket": "{{inputs.ticket}}" }
                }),
                0,
            ),
            mk_node(
                "step2",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/hook/resume-step2"),
                    "method": "POST",
                    "payload": { "ref": "{{nodes.step1.output.body.step1_ref}}" }
                }),
                0,
            ),
        ],
        vec![
            mk_edge("e1", "t0", "step1", None),
            mk_edge("e2", "step1", "step2", None),
        ],
    );
    let save_res_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: resume_wf_v1.clone(),
            },
        )
        .await
        .data
        .unwrap();
    let resume_rev_v1 = save_res_v1["revision_id"].as_str().unwrap().to_string();

    // Run 1: step1 succeeds (writes=1), step2 fails with 400
    let failed_run1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_resume".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "ticket": "T-900" }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(failed_run1["status"], json!("failed"));
    assert_eq!(resume_step1_writes.load(Ordering::SeqCst), 1);
    assert_eq!(resume_step2_writes.load(Ordering::SeqCst), 0);
    let failed_run1_id = failed_run1["run_id"].as_str().unwrap().to_string();

    // Fail-closed: unknown __retry_run_id MUST fail
    let bad_resume = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_resume".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "__retry_run_id": "wfrun_does_not_exist" }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(!bad_resume.ok);
    assert_eq!(bad_resume.error.unwrap().code, ErrorCode::InvalidParams);

    // Fail-closed: editing workflow to v2 and attempting resume against v2 digest MUST fail!
    let mut resume_wf_v2 = resume_wf_v1.clone();
    resume_wf_v2.description = "Edited v2".into();
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: resume_wf_v2
            }
        )
        .await
        .ok
    );
    let mismatch_resume = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_resume".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "__retry_run_id": &failed_run1_id }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(!mismatch_resume.ok, "cross-revision resume must fail closed");
    assert_eq!(mismatch_resume.error.unwrap().code, ErrorCode::ValidationFailed);

    // Valid resume against original v1 revision: step1 is skipped (write count stays 1!), step2 succeeds!
    let resumed_run2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: "wf_b06_resume".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({
                    "__retry_run_id": &failed_run1_id,
                    "__revision_id": &resume_rev_v1,
                    "ticket": "T-900"
                }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(resumed_run2.ok, "resumed run failed: {:?}", resumed_run2.error);
    let resumed_data = resumed_run2.data.unwrap();
    assert_eq!(resumed_data["status"], json!("succeeded"));
    assert_eq!(
        resume_step1_writes.load(Ordering::SeqCst),
        1,
        "already-succeeded step1 MUST NOT re-execute on resume"
    );
    assert_eq!(
        resume_step2_writes.load(Ordering::SeqCst),
        1,
        "failed step2 must execute and succeed on resume"
    );
    assert_eq!(
        resumed_data["final_output"]["body"]["payload"]["ref"],
        json!("order-commit-1"),
        "step2 must receive step1's preserved output from prior run"
    );
    let resumed_run2_id = resumed_data["run_id"].as_str().unwrap().to_string();

    // 6. Paginated WorkflowGet (`limit`/`offset` returning disjoint pages)
    for idx in 0..4 {
        let tr = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::WorkflowTrigger {
                    workflow_id: "wf_b06_orders".into(),
                    workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                    inputs: json!({ "order_id": format!("ORD-PAGE-{idx}") }),
                    trigger_kind: Some("manual".into()),
                },
            )
            .await;
        assert!(tr.ok);
    }

    let page1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_b06_orders".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: Some(2),
                offset: Some(0),
            },
        )
        .await
        .data
        .unwrap();
    let p1_runs = page1["runs"].as_array().unwrap();
    assert_eq!(p1_runs.len(), 2);
    assert_eq!(page1["has_more"], json!(true));
    assert_eq!(page1["next_offset"], json!(2));

    let page2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_b06_orders".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: Some(2),
                offset: Some(2),
            },
        )
        .await
        .data
        .unwrap();
    let p2_runs = page2["runs"].as_array().unwrap();
    assert_eq!(p2_runs.len(), 2);
    assert_eq!(page2["has_more"], json!(true));
    assert_eq!(page2["next_offset"], json!(4));

    let page3 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: "wf_b06_orders".into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: Some(2),
                offset: Some(4),
            },
        )
        .await
        .data
        .unwrap();
    let p3_runs = page3["runs"].as_array().unwrap();
    assert_eq!(p3_runs.len(), 2);
    assert_eq!(page3["has_more"], json!(false));
    assert!(page3["next_offset"].is_null());

    let mut page_ids = HashSet::new();
    for r in p1_runs.iter().chain(p2_runs.iter()).chain(p3_runs.iter()) {
        assert!(
            page_ids.insert(r["run_id"].as_str().unwrap().to_string()),
            "paginated WorkflowGet pages must be disjoint"
        );
    }
    assert_eq!(page_ids.len(), 6);

    // 7. Cold restart readback: new CommandBus instance on same ProfileConfig
    drop(bus);
    let restarted_bus = CommandBus::new(profile);
    let after_restart_list = restarted_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowList {
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: Some(3),
                offset: Some(0),
            },
        )
        .await;
    assert!(after_restart_list.ok, "{:?}", after_restart_list.error);
    let list_data = after_restart_list.data.unwrap();
    assert_eq!(list_data["runs"].as_array().unwrap().len(), 3);
    assert_eq!(list_data["has_more"], json!(true));

    let after_restart_v1 = restarted_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: run_v1_id,
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(after_restart_v1["revision_id"], json!(&rev_v1));
    assert_eq!(
        after_restart_v1["locked_revision"]["definition"]["nodes"][3]["config"]["payload"]["route"],
        json!("v1_vip")
    );

    let after_restart_resumed = restarted_bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: resumed_run2_id,
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(after_restart_resumed["status"], json!("succeeded"));

    srv_task.abort();
}

#[tokio::test]
async fn b06_industry_solution_no_agent_revision_preservation_and_honest_status() {
    let tmp = TempDirGuard::new("ind-sol-no-agent");
    let (bus, profile) = setup_unlocked_bus(&tmp.0, "b06-ind-sol").await;

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_b64 = B64.encode(kp.public_key().as_ref());

    let unique_skill_slug = format!("b06-no-agent-skill-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let skill_md = format!("---\nname: {unique_skill_slug}\n---\n# No-Agent Test Skill\n");
    let skill_sha = sha256_hex(skill_md.as_bytes());

    let oss_items = json!([
        {
            "id": 9991,
            "slug": "b06-cli-only",
            "name": "B06 CLI Tool",
            "primary_category": "automation-ops",
            "subcategory": "automation",
            "category": "automation",
            "url": "https://github.com/example/b06-cli-only",
            "delivery_form": "cli_desktop_tool",
            "tier": "curated",
            "recommended_preset": "clean-linux",
            "default_port": 3000,
            "health_path": "/health",
            "license": "MIT",
            "lang": "Rust",
            "stars": 100,
            "pushed_at": "2026-12-20T00:00:00Z",
            "tags": "cli",
            "desc": "CLI-only tool skipped by container installer",
            "status": "active",
            "updated_by": "admin",
            "updated_at": "2026-12-20T00:00:00Z"
        }
    ]);
    let skill_items = json!([
        {
            "id": "sk_b06_no_agent",
            "slug": &unique_skill_slug,
            "name": "B06 No-Agent Skill",
            "kind": "skill_md",
            "source_tier": "official_curated",
            "primary_category": "automation-ops",
            "subcategory": "automation",
            "category_id": "automation",
            "category_name": "Automation",
            "publisher": "wpmmcc",
            "url": "https://github.com/example/b06-skill",
            "description": "Must NOT be mounted when target_agents is empty",
            "install_cmd": "",
            "skill_markdown": skill_md,
            "compatible_agents": ["claude-code"],
            "content_sha256": skill_sha,
            "lifecycle_state": "active",
            "can_publish": true,
            "updated_by": "admin",
            "updated_at": "2026-12-20T00:00:00Z"
        }
    ]);
    let solutions = vec![
        IndustrySolutionItem {
            solution_id: "sol_b06_partial".into(),
            slug: "b06-partial".into(),
            industry_key: "b06-partial".into(),
            name: "B06 Partial Suite".into(),
            summary: "CLI OSS + Skill + Sample Workflow".into(),
            oss_project_ids: vec!["b06-cli-only".into()],
            skill_ids: vec!["sk_b06_no_agent".into()],
            sample_workflow_json: Some(
                r#"{"nodes":[{"id":"t0","kind":"trigger_manual"}]}"#.into(),
            ),
            status: "active".into(),
            version: "1.0.0".into(),
            updated_by: "admin".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
            ..Default::default()
        },
        IndustrySolutionItem {
            solution_id: "sol_b06_complete_wf".into(),
            slug: "b06-complete-wf".into(),
            industry_key: "b06-complete-wf".into(),
            name: "B06 Workflow-Only Suite".into(),
            summary: "Pure no-Agent workflow suite".into(),
            oss_project_ids: vec![],
            skill_ids: vec![],
            sample_workflow_json: Some(
                r#"{"nodes":[{"id":"t0","kind":"trigger_manual"}]}"#.into(),
            ),
            status: "active".into(),
            version: "1.0.0".into(),
            updated_by: "admin".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
            ..Default::default()
        },
    ];

    let oss_sha = sha256_hex(&serde_json::to_vec(&oss_items).unwrap());
    let sk_sha = sha256_hex(&serde_json::to_vec(&skill_items).unwrap());
    let sol_sha = sha256_hex(&serde_json::to_vec(&solutions).unwrap());

    let mut manifest = OfficialCatalogSnapshotManifest {
        schema: "wpmmcc.official.catalog.v2".into(),
        catalog_version: "2026.12.25-b06".into(),
        sequence: 20,
        issued_at: "2026-12-25T00:00:00Z".into(),
        oss_sha256: oss_sha.clone(),
        skills_sha256: sk_sha.clone(),
        industry_solutions_sha256: Some(sol_sha.clone()),
        connectors_sha256: None,
        taxonomy_sha256: None,
        workflow_templates_sha256: None,
        public_key_b64: pub_b64.clone(),
        signature_b64: String::new(),
    };
    let sig = kp.sign(&manifest.canonical_signing_bytes());
    manifest.signature_b64 = B64.encode(sig.as_ref());

    let payload = json!({
        "ok": true,
        "schema": manifest.schema,
        "catalog_version": manifest.catalog_version,
        "sequence": manifest.sequence,
        "issued_at": manifest.issued_at,
        "oss_sha256": oss_sha,
        "skills_sha256": sk_sha,
        "industry_solutions_sha256": sol_sha,
        "public_key_b64": pub_b64,
        "signature_b64": manifest.signature_b64,
        "oss_items": oss_items,
        "skill_items": skill_items,
        "industry_solutions": solutions,
    });

    let app = Router::new().route(
        "/v1/meta/catalog/snapshot",
        get(move || {
            let body = payload.clone();
            async move { AxumJson(body) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let api_url = format!("http://{addr}");

    // Sync catalog first
    let synced = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url: Some(api_url.clone()),
                industry_key: None,
                force_sync: Some(true),
            },
        )
        .await;
    assert!(synced.ok, "{:?}", synced.error);

    // 1. Install with `target_agents: []` -> 0 writes to `~/.claude/skills`, partial status, v1 revision recorded!
    let partial_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall {
                req: IndustrySolutionInstallReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    solution_id: "sol_b06_partial".into(),
                    target_host_id: Some("local".into()),
                    target_agents: vec![],
                    install_sample_workflow: true,
                    api_base_url: Some(api_url.clone()),
                },
            },
        )
        .await;
    assert!(partial_res.ok, "partial install should succeed: {:?}", partial_res.error);
    let pd = partial_res.data.unwrap();
    assert_eq!(pd["install_status"], json!("partial"));
    assert_eq!(pd["mounted_skills"], json!([]));
    let warnings = pd["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("[skills_skipped_no_agent]")),
        "expected no-Agent skip warning, got: {warnings:?}"
    );
    // Verify ZERO writes to ~/.claude/skills or temp home .claude/skills
    if let Some(real_home) = dirs::home_dir() {
        assert!(
            !real_home.join(".claude").join("skills").join(&unique_skill_slug).exists(),
            "No-Agent mode MUST NOT write into ~/.claude/skills"
        );
        assert!(
            !real_home.join(".agents").join("skills").join(&unique_skill_slug).exists(),
            "No-Agent mode MUST NOT write into ~/.agents/skills"
        );
    }
    assert!(
        !tmp.0.join(".claude").join("skills").exists(),
        "No-Agent mode MUST NOT create temp .claude/skills"
    );

    let wf_id = pd["imported_workflow_id"].as_str().unwrap().to_string();
    let wf_dir = profile.data_dir.join("v2-state").join("workflows");
    assert!(wf_dir.join(format!("{wf_id}.json")).is_file());
    assert!(
        wf_dir.join(format!("{wf_id}.revisions.json")).is_file(),
        "industry solution workflow materialization must write initial v1 .revisions.json"
    );

    // Trigger imported workflow v1, then edit & re-save as v2 -> v1 locked_revision MUST remain intact!
    let trig_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: wf_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({}),
                trigger_kind: Some("manual".into()),
            },
        )
        .await;
    assert!(trig_v1.ok, "trigger imported wf v1 failed: {:?}", trig_v1.error);
    let trig_v1_data = trig_v1.data.unwrap();
    let run_v1_id = trig_v1_data["run_id"].as_str().unwrap().to_string();
    let rev_v1 = trig_v1_data["revision_id"].as_str().unwrap().to_string();
    let sha_v1 = trig_v1_data["definition_sha256"].as_str().unwrap().to_string();

    let got_v1 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowGet {
                workflow_id: wf_id.clone(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                limit: None,
                offset: None,
            },
        )
        .await
        .data
        .unwrap();
    let mut edited_wf: WorkflowDefinition = serde_json::from_value(got_v1["workflow"].clone()).unwrap();
    let orig_node_count = edited_wf.nodes.len();
    edited_wf.nodes.push(mk_node(
        "cond_added",
        WorkflowNodeKind::Condition,
        json!({ "expression": "true" }),
        0,
    ));
    edited_wf
        .edges
        .push(mk_edge("e_added", &edited_wf.nodes[0].node_id, "cond_added", None));
    let save_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: edited_wf,
            },
        )
        .await;
    assert!(save_v2.ok, "save v2 of solution wf failed: {:?}", save_v2.error);
    assert_eq!(save_v2.data.unwrap()["revisions_count"], json!(2));

    let run_v1_status = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunStatus {
                run_id: run_v1_id,
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await
        .data
        .unwrap();
    assert_eq!(run_v1_status["revision_id"], json!(&rev_v1));
    assert_eq!(run_v1_status["definition_sha256"], json!(&sha_v1));
    assert_eq!(
        run_v1_status["locked_revision"]["definition"]["nodes"]
            .as_array()
            .unwrap()
            .len(),
        orig_node_count,
        "editing solution workflow after install must preserve v1 locked_revision snapshot"
    );

    // 2. Total failure: 0 apps + 0 skills + 0 workflows -> honest failure (`ok: false`)!
    let failed_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall {
                req: IndustrySolutionInstallReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    solution_id: "sol_b06_partial".into(),
                    target_host_id: Some("local".into()),
                    target_agents: vec![],
                    install_sample_workflow: false,
                    api_base_url: Some(api_url.clone()),
                },
            },
        )
        .await;
    assert!(
        !failed_res.ok,
        "solution install with 0 materialized artifacts must return honest failure"
    );
    assert_eq!(failed_res.error.unwrap().code, ErrorCode::EnvUnavailable);

    // 3. Complete install: workflow-only suite with 0 warnings -> `install_status == "complete"`
    let complete_res = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::CatalogIndustrySolutionsInstall {
                req: IndustrySolutionInstallReq {
                    workspace_id: PERSONAL_WORKSPACE_ID.into(),
                    solution_id: "sol_b06_complete_wf".into(),
                    target_host_id: Some("local".into()),
                    target_agents: vec![],
                    install_sample_workflow: true,
                    api_base_url: Some(api_url),
                },
            },
        )
        .await;
    assert!(complete_res.ok, "{:?}", complete_res.error);
    let cd = complete_res.data.unwrap();
    assert_eq!(cd["install_status"], json!("complete"));
    assert_eq!(cd["warnings"], json!([]));

    srv_task.abort();
}

#[tokio::test]
async fn b06_workflow_delete_blocks_active_run_and_cleans_revisions_file() {
    let tmp = TempDirGuard::new("wf-delete-guard");
    let (bus, profile) = setup_unlocked_bus(&tmp.0, "b06-wf-del").await;

    let started_flag = Arc::new(AtomicBool::new(false));
    let started_c = started_flag.clone();
    let app = Router::new().route(
        "/slow",
        post(move || {
            let s = started_c.clone();
            async move {
                s.store(true, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(800)).await;
                (StatusCode::OK, AxumJson(json!({ "ok": true })))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let wf_id = "wf_b06_del_target";
    let mut wf = mk_wf(
        wf_id,
        vec![
            mk_node("t0", WorkflowNodeKind::TriggerManual, json!({}), 0),
            mk_node(
                "slow",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://{addr}/slow"),
                    "method": "POST",
                    "payload": {}
                }),
                0,
            ),
        ],
        vec![mk_edge("e1", "t0", "slow", None)],
    );
    assert!(
        bus.dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: wf.clone()
            }
        )
        .await
        .ok
    );
    wf.description = "v2 revision before delete".into();
    let save_v2 = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave {
                definition: wf.clone(),
            },
        )
        .await;
    assert!(save_v2.ok);
    assert_eq!(save_v2.data.unwrap()["revisions_count"], json!(2));

    let wf_dir = profile.data_dir.join("v2-state").join("workflows");
    let wf_file = wf_dir.join(format!("{wf_id}.json"));
    let rev_file = wf_dir.join(format!("{wf_id}.revisions.json"));
    assert!(wf_file.is_file());
    assert!(rev_file.is_file());

    // Start async run -> WorkflowDelete MUST fail with ResourceBusy while run is active
    let trig = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowTrigger {
                workflow_id: wf_id.into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
                inputs: json!({ "__async": true }),
                trigger_kind: Some("manual".into()),
            },
        )
        .await
        .data
        .unwrap();
    let run_id = trig["run_id"].as_str().unwrap().to_string();
    for _ in 0..40 {
        if started_flag.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let del_busy = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowDelete {
                workflow_id: wf_id.into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(!del_busy.ok, "deleting workflow with active run must be rejected");
    assert_eq!(del_busy.error.unwrap().code, ErrorCode::ResourceBusy);
    assert!(wf_file.is_file());
    assert!(rev_file.is_file());

    // Cancel active run -> now WorkflowDelete succeeds and removes BOTH .json and .revisions.json
    let cancel = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowRunCancel {
                run_id,
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(cancel.ok);
    assert_eq!(cancel.data.unwrap()["status"], json!("cancelled"));

    let del_ok = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowDelete {
                workflow_id: wf_id.into(),
                workspace_id: Some(PERSONAL_WORKSPACE_ID.into()),
            },
        )
        .await;
    assert!(del_ok.ok, "WorkflowDelete after cancel failed: {:?}", del_ok.error);
    assert!(!wf_file.exists());
    assert!(
        !rev_file.exists(),
        "WorkflowDelete must remove <workflow_id>.revisions.json"
    );

    // Recreating workflow with same ID starts fresh at rev_1 with revisions_count == 1
    let recreate = bus
        .dispatch(
            &CallerContext::HumanUi,
            None,
            CommandRequest::WorkflowSave { definition: wf },
        )
        .await;
    assert!(recreate.ok);
    let rec_data = recreate.data.unwrap();
    assert_eq!(rec_data["revision_number"], json!(1));
    assert_eq!(rec_data["revisions_count"], json!(1));

    srv_task.abort();
}
