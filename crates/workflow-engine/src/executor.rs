use std::collections::{HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::sync::watch;
use uuid::Uuid;
use wpmmcc_protocol::{
    WorkflowDefinition, WorkflowEdge, WorkflowNode, WorkflowNodeKind, WorkflowNodeRunLog,
    WorkflowRunRecord,
};

use crate::dag::{
    evaluate_condition, interpolate_value, is_edge_active_with_siblings, validate_host_placement,
    validate_workflow_dag,
};
use crate::error::WorkflowEngineError;
use crate::http_nodes::{ByoModelRuntimeSpec, HttpIdempotencyContext, redact_workflow_secrets};
use crate::ssrf::validate_workflow_urls;

/// Alias for per-node execution log entries used when resuming a prior failed run.
pub type NodeExecutionLog = WorkflowNodeRunLog;

pub struct NodeExecutionContext<'a> {
    pub run_id: &'a str,
    pub workflow: &'a WorkflowDefinition,
    pub inputs: &'a Value,
    pub node_outputs: &'a HashMap<String, Value>,
    pub byo_models: &'a [ByoModelRuntimeSpec],
}

#[async_trait]
pub trait WorkflowNodeExecutor: Send + Sync {
    async fn execute_node(
        &self,
        node: &WorkflowNode,
        interpolated_config: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError>;
}

/// Execute built-in stateless nodes (`TriggerManual`, `TriggerCron`, `TriggerWebhook` pass-through,
/// `Condition`, `N8n`, `NodeRed`, `ByoModelDecision`) that do not depend on local Owner state.
pub async fn execute_builtin_node(
    node: &WorkflowNode,
    interpolated_config: &Value,
    ctx: &NodeExecutionContext<'_>,
) -> Result<Option<Value>, WorkflowEngineError> {
    let timeout_secs = u64::from(node.timeout_secs.unwrap_or(60).clamp(1, 3600));
    match node.kind {
        WorkflowNodeKind::TriggerManual
        | WorkflowNodeKind::TriggerCron
        | WorkflowNodeKind::TriggerWebhook => Ok(Some(json!({
            "triggered": true,
            "inputs": ctx.inputs,
        }))),
        WorkflowNodeKind::Condition => {
            let expr = interpolated_config
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or("true");
            let true_route = interpolated_config
                .get("true_route")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("true");
            let false_route = interpolated_config
                .get("false_route")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("false");
            let matched = evaluate_condition(expr, ctx.inputs, ctx.node_outputs);
            let route_key = if matched { true_route } else { false_route };
            Ok(Some(json!({
                "matched": matched,
                "route_key": route_key,
            })))
        }
        WorkflowNodeKind::N8n => {
            let raw_url = interpolated_config
                .get("webhook_url")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "n8n node '{}' missing config.webhook_url",
                        node.node_id
                    ))
                })?;
            let method = interpolated_config.get("method").and_then(Value::as_str);
            let headers = interpolated_config.get("headers").and_then(Value::as_object);
            let payload = interpolated_config.get("payload").or(Some(ctx.inputs));
            let res = crate::http_nodes::execute_http_webhook_node_with_idempotency(
                raw_url,
                method,
                headers,
                payload,
                None,
                timeout_secs,
                Some(HttpIdempotencyContext {
                    run_id: ctx.run_id,
                    node_id: &node.node_id,
                }),
            )
            .await?;
            Ok(Some(res))
        }
        WorkflowNodeKind::NodeRed => {
            let raw_url = interpolated_config
                .get("endpoint_url")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "node_red node '{}' missing config.endpoint_url",
                        node.node_id
                    ))
                })?;
            let method = interpolated_config.get("method").and_then(Value::as_str);
            let headers = interpolated_config.get("headers").and_then(Value::as_object);
            let payload = interpolated_config.get("payload").or(Some(ctx.inputs));
            let res = crate::http_nodes::execute_http_webhook_node_with_idempotency(
                raw_url,
                method,
                headers,
                payload,
                None,
                timeout_secs,
                Some(HttpIdempotencyContext {
                    run_id: ctx.run_id,
                    node_id: &node.node_id,
                }),
            )
            .await?;
            Ok(Some(res))
        }
        WorkflowNodeKind::ByoModelDecision => {
            let cfg_id = interpolated_config
                .get("byo_model_config_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "byo_model_decision node '{}' missing config.byo_model_config_id",
                        node.node_id
                    ))
                })?;
            let spec = ctx
                .byo_models
                .iter()
                .find(|m| m.config_id == cfg_id)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "BYO model config '{}' not found (user must configure endpoint and api_key)",
                        cfg_id
                    ))
                })?;
            let system_prompt = interpolated_config
                .get("system_prompt")
                .and_then(Value::as_str);
            let prompt = interpolated_config
                .get("prompt")
                .and_then(Value::as_str)
                .unwrap_or("");
            let output_schema = interpolated_config
                .get("output_schema")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let route_keys: Option<Vec<String>> = interpolated_config
                .get("route_keys")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                });
            let temperature = interpolated_config
                .get("temperature")
                .and_then(Value::as_f64);
            let max_tokens = interpolated_config
                .get("max_tokens")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());

            let out = crate::http_nodes::execute_byo_model_decision(
                spec,
                system_prompt,
                prompt,
                &output_schema,
                route_keys.as_deref(),
                temperature,
                max_tokens,
                timeout_secs,
            )
            .await?;
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

async fn wait_for_cancel(cancel_rx: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = cancel_rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    if *rx.borrow_and_update() {
        return;
    }
    loop {
        match rx.changed().await {
            Ok(()) => {
                if *rx.borrow_and_update() {
                    return;
                }
            }
            Err(_) => {
                // Sender dropped while value remained `false`: never spuriously cancel.
                std::future::pending::<()>().await;
                return;
            }
        }
    }
}

pub async fn execute_workflow(
    def: &WorkflowDefinition,
    run_id_opt: Option<String>,
    inputs: Value,
    trigger_kind: &str,
    executor: &dyn WorkflowNodeExecutor,
    byo_models: &[ByoModelRuntimeSpec],
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<WorkflowRunRecord, WorkflowEngineError> {
    execute_workflow_with_resume(
        def,
        run_id_opt,
        inputs,
        trigger_kind,
        executor,
        byo_models,
        cancel_rx,
        None,
    )
    .await
}

/// Execute a workflow DAG with optional run-level resume from a prior failed run's succeeded
/// node logs (same locked revision). Already-succeeded nodes are pre-populated into
/// `succeeded_nodes`, `node_outputs`, and `node_logs` and skipped so upstream side effects are
/// never duplicated.
#[allow(clippy::too_many_arguments)]
pub async fn execute_workflow_with_resume(
    def: &WorkflowDefinition,
    run_id_opt: Option<String>,
    inputs: Value,
    trigger_kind: &str,
    executor: &dyn WorkflowNodeExecutor,
    byo_models: &[ByoModelRuntimeSpec],
    mut cancel_rx: Option<watch::Receiver<bool>>,
    prior_succeeded_logs: Option<&[NodeExecutionLog]>,
) -> Result<WorkflowRunRecord, WorkflowEngineError> {
    let order = validate_workflow_dag(def)?;
    validate_workflow_urls(def)?;
    validate_host_placement(def)?;

    let run_id = run_id_opt
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("wfrun_{}", Uuid::new_v4().simple()));
    let started_at = Utc::now().to_rfc3339();

    let node_map: HashMap<&str, &WorkflowNode> = def
        .nodes
        .iter()
        .map(|n| (n.node_id.as_str(), n))
        .collect();
    let mut incoming_edges: HashMap<&str, Vec<&WorkflowEdge>> = HashMap::new();
    let mut outgoing_edges: HashMap<&str, Vec<&WorkflowEdge>> = HashMap::new();
    for edge in &def.edges {
        incoming_edges
            .entry(edge.target.as_str())
            .or_default()
            .push(edge);
        outgoing_edges
            .entry(edge.source.as_str())
            .or_default()
            .push(edge);
    }

    let extra_secrets: Vec<&str> = byo_models.iter().map(|m| m.api_key.as_str()).collect();
    let mut prior_succeeded_map: HashMap<String, WorkflowNodeRunLog> = HashMap::new();
    if let Some(prior_logs) = prior_succeeded_logs {
        for log in prior_logs {
            if log.status == "succeeded"
                && node_map
                    .get(log.node_id.as_str())
                    .is_some_and(|n| n.kind == log.kind)
            {
                prior_succeeded_map.insert(log.node_id.clone(), log.clone());
            }
        }
    }

    let mut node_outputs: HashMap<String, Value> = HashMap::new();
    let mut succeeded_nodes: HashSet<String> = HashSet::new();
    let mut node_logs: Vec<WorkflowNodeRunLog> = Vec::with_capacity(order.len());
    let mut final_output: Option<Value> = None;
    let mut run_status = "succeeded".to_string();
    let mut run_error_code: Option<String> = None;
    let mut run_error_message: Option<String> = None;

    for node_id in order {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            run_status = "cancelled".to_string();
            run_error_code = Some("InternalError".to_string());
            run_error_message = Some("workflow run cancelled before completing".to_string());
            break;
        }

        let Some(node) = node_map.get(node_id.as_str()).copied() else {
            continue;
        };

        // Run-level resume: preserve already-succeeded upstream nodes without re-executing them.
        if let Some(mut resumed_log) = prior_succeeded_map.remove(&node_id) {
            let redacted_val = redact_json_value(&resumed_log.output, &extra_secrets);
            let scrubbed_note = redact_workflow_secrets(&resumed_log.redacted_log, &extra_secrets);
            resumed_log.output = redacted_val.clone();
            resumed_log.redacted_log = if scrubbed_note.is_empty() {
                "[resumed]".to_string()
            } else if scrubbed_note.contains("[resumed]") {
                scrubbed_note
            } else {
                format!("[resumed] {scrubbed_note}")
            };
            succeeded_nodes.insert(node.node_id.clone());
            node_outputs.insert(node.node_id.clone(), redacted_val.clone());
            final_output = Some(redacted_val);
            node_logs.push(resumed_log);
            continue;
        }

        // Determine if all incoming edges are inactive (branch skipped).
        if let Some(in_edges) = incoming_edges.get(node_id.as_str())
            && !in_edges.is_empty()
        {
            let any_active = in_edges.iter().any(|edge| {
                if !succeeded_nodes.contains(edge.source.as_str()) {
                    return false;
                }
                let src_out = node_outputs
                    .get(edge.source.as_str())
                    .unwrap_or(&Value::Null);
                let siblings = outgoing_edges
                    .get(edge.source.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                is_edge_active_with_siblings(edge, siblings, src_out, &inputs, &node_outputs)
            });
            if !any_active {
                let ts = Utc::now().to_rfc3339();
                node_logs.push(WorkflowNodeRunLog {
                    node_id: node.node_id.clone(),
                    kind: node.kind,
                    status: "skipped".to_string(),
                    latency_ms: 0,
                    output: Value::Null,
                    redacted_log: String::new(),
                    error_code: None,
                    error_message: None,
                    started_at: ts.clone(),
                    finished_at: Some(ts),
                });
                continue;
            }
        }

        let node_instant = std::time::Instant::now();
        let node_started = Utc::now().to_rfc3339();
        let interpolated_config = interpolate_value(&node.config, &inputs, &node_outputs);
        let timeout_secs = u64::from(node.timeout_secs.unwrap_or(60).clamp(1, 3600));
        let max_attempts = node.retry_count.min(5) + 1;

        let mut last_err: Option<WorkflowEngineError> = None;
        let mut node_res: Option<Value> = None;

        enum AttemptOutcome {
            Cancelled,
            Completed(Result<Result<Value, WorkflowEngineError>, tokio::time::error::Elapsed>),
        }

        for attempt in 1..=max_attempts {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                last_err = Some(WorkflowEngineError::Cancelled(
                    "workflow run cancelled during execution".to_string(),
                ));
                break;
            }

            let attempt_outcome = {
                let ctx = NodeExecutionContext {
                    run_id: &run_id,
                    workflow: def,
                    inputs: &inputs,
                    node_outputs: &node_outputs,
                    byo_models,
                };
                let fut = executor.execute_node(node, &interpolated_config, &ctx);
                tokio::select! {
                    biased;
                    _ = wait_for_cancel(&mut cancel_rx) => AttemptOutcome::Cancelled,
                    outcome = tokio::time::timeout(Duration::from_secs(timeout_secs), fut) => {
                        AttemptOutcome::Completed(outcome)
                    }
                }
            };

            let should_backoff_sleep;
            match attempt_outcome {
                AttemptOutcome::Cancelled => {
                    last_err = Some(WorkflowEngineError::Cancelled(format!(
                        "node '{}' cancelled during execution",
                        node.node_id
                    )));
                    node_res = None;
                    break;
                }
                AttemptOutcome::Completed(Ok(Ok(val))) => {
                    if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                        last_err = Some(WorkflowEngineError::Cancelled(format!(
                            "node '{}' cancelled before completion commit",
                            node.node_id
                        )));
                        node_res = None;
                    } else {
                        node_res = Some(val);
                        last_err = None;
                    }
                    break;
                }
                AttemptOutcome::Completed(Ok(Err(err))) => {
                    if matches!(err, WorkflowEngineError::Cancelled(_))
                        || cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
                    {
                        last_err = Some(WorkflowEngineError::Cancelled(format!(
                            "node '{}' cancelled during execution",
                            node.node_id
                        )));
                        break;
                    }
                    let retryable = err.is_retryable();
                    last_err = Some(err);
                    if !retryable || attempt >= max_attempts {
                        break;
                    }
                    should_backoff_sleep = true;
                }
                AttemptOutcome::Completed(Err(_)) => {
                    if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                        last_err = Some(WorkflowEngineError::Cancelled(format!(
                            "node '{}' cancelled during execution",
                            node.node_id
                        )));
                        break;
                    }
                    last_err = Some(WorkflowEngineError::NodeExecutionFailed {
                        code: wpmmcc_protocol::ErrorCode::InternalError,
                        message: format!(
                            "node '{}' timed out after {}s",
                            node.node_id, timeout_secs
                        ),
                    });
                    if attempt >= max_attempts {
                        break;
                    }
                    should_backoff_sleep = true;
                }
            }

            if should_backoff_sleep {
                let backoff = Duration::from_millis(100 * u64::from(attempt));
                let cancelled_during_sleep = tokio::select! {
                    biased;
                    _ = wait_for_cancel(&mut cancel_rx) => true,
                    _ = tokio::time::sleep(backoff) => false,
                };
                if cancelled_during_sleep || cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    last_err = Some(WorkflowEngineError::Cancelled(format!(
                        "node '{}' cancelled during retry backoff",
                        node.node_id
                    )));
                    break;
                }
            }
        }

        let latency_ms = u64::try_from(node_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        let node_finished = Utc::now().to_rfc3339();
        match node_res {
            Some(output_val) => {
                let redacted_val = redact_json_value(&output_val, &extra_secrets);
                let redacted_log = redact_workflow_secrets(&redacted_val.to_string(), &extra_secrets);
                succeeded_nodes.insert(node.node_id.clone());
                node_outputs.insert(node.node_id.clone(), redacted_val.clone());
                final_output = Some(redacted_val.clone());
                node_logs.push(WorkflowNodeRunLog {
                    node_id: node.node_id.clone(),
                    kind: node.kind,
                    status: "succeeded".to_string(),
                    latency_ms,
                    output: redacted_val,
                    redacted_log,
                    error_code: None,
                    error_message: None,
                    started_at: node_started,
                    finished_at: Some(node_finished),
                });
            }
            None => {
                let err = last_err.unwrap_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                    code: wpmmcc_protocol::ErrorCode::InternalError,
                    message: "node failed with unknown error".to_string(),
                });
                let safe_msg = redact_workflow_secrets(&err.to_string(), &extra_secrets);
                let code_str = format!("{:?}", err.error_code());
                let is_cancel = matches!(err, WorkflowEngineError::Cancelled(_));
                node_logs.push(WorkflowNodeRunLog {
                    node_id: node.node_id.clone(),
                    kind: node.kind,
                    status: if is_cancel {
                        "cancelled".to_string()
                    } else {
                        "failed".to_string()
                    },
                    latency_ms,
                    output: Value::Null,
                    redacted_log: safe_msg.clone(),
                    error_code: Some(code_str.clone()),
                    error_message: Some(safe_msg.clone()),
                    started_at: node_started,
                    finished_at: Some(node_finished),
                });
                run_status = if is_cancel {
                    "cancelled".to_string()
                } else {
                    "failed".to_string()
                };
                run_error_code = Some(code_str);
                run_error_message = Some(safe_msg);
                break;
            }
        }
    }

    Ok(WorkflowRunRecord {
        run_id,
        workflow_id: def.workflow_id.clone(),
        workspace_id: def.workspace_id.clone(),
        trigger_kind: trigger_kind.to_string(),
        target_execution_host: def.target_execution_host.clone(),
        status: run_status,
        node_logs,
        final_output,
        error_code: run_error_code,
        error_message: run_error_message,
        started_at,
        finished_at: Some(Utc::now().to_rfc3339()),
    })
}

fn redact_json_value(val: &Value, extra_secrets: &[&str]) -> Value {
    match val {
        Value::String(s) => Value::String(redact_workflow_secrets(s, extra_secrets)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| redact_json_value(v, extra_secrets))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), redact_json_value(v, extra_secrets)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use wpmmcc_protocol::{ErrorCode, WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowTriggerSpec};

    use super::*;

    fn mk_wf(
        host: &str,
        nodes: Vec<WorkflowNode>,
        edges: Vec<WorkflowEdge>,
    ) -> WorkflowDefinition {
        WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_b06".into(),
            workspace_id: "ws_b06".into(),
            name: "B06 Test".into(),
            description: String::new(),
            nodes,
            edges,
            triggers: vec![WorkflowTriggerSpec {
                trigger_id: "trig".into(),
                kind: WorkflowNodeKind::TriggerManual,
                enabled: true,
                cron_expr: None,
                webhook_path: None,
                config: json!({}),
            }],
            target_execution_host: host.into(),
            created_at: "2026-12-25T00:00:00Z".into(),
            updated_at: "2026-12-25T00:00:00Z".into(),
        }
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

    fn mk_edge(id: &str, src: &str, dst: &str) -> WorkflowEdge {
        WorkflowEdge {
            edge_id: id.into(),
            source: src.into(),
            target: dst.into(),
            source_handle: None,
            condition_expr: None,
        }
    }

    struct BuiltinExec;

    #[async_trait]
    impl WorkflowNodeExecutor for BuiltinExec {
        async fn execute_node(
            &self,
            node: &WorkflowNode,
            interpolated_config: &Value,
            ctx: &NodeExecutionContext<'_>,
        ) -> Result<Value, WorkflowEngineError> {
            if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
                return Ok(res);
            }
            Ok(json!({ "handled": node.node_id }))
        }
    }

    #[tokio::test]
    async fn mid_node_cancel_aborts_slow_final_node_and_stays_cancelled() {
        struct SlowFinalExecutor {
            started: Arc<Notify>,
            completed_body: Arc<AtomicBool>,
        }

        #[async_trait]
        impl WorkflowNodeExecutor for SlowFinalExecutor {
            async fn execute_node(
                &self,
                node: &WorkflowNode,
                interpolated_config: &Value,
                ctx: &NodeExecutionContext<'_>,
            ) -> Result<Value, WorkflowEngineError> {
                if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
                    return Ok(res);
                }
                self.started.notify_one();
                tokio::time::sleep(Duration::from_secs(10)).await;
                self.completed_body.store(true, Ordering::SeqCst);
                Ok(json!({ "done": true }))
            }
        }

        let started = Arc::new(Notify::new());
        let completed_body = Arc::new(AtomicBool::new(false));
        let exec = SlowFinalExecutor {
            started: started.clone(),
            completed_body: completed_body.clone(),
        };

        let def = mk_wf(
            "local",
            vec![
                mk_node("t", WorkflowNodeKind::TriggerManual, json!({}), 0),
                mk_node("slow_final", WorkflowNodeKind::Skill, json!({}), 0),
            ],
            vec![mk_edge("e1", "t", "slow_final")],
        );

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_trigger = tokio::spawn(async move {
            started.notified().await;
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = cancel_tx.send(true);
        });

        let t0 = std::time::Instant::now();
        let run = execute_workflow(
            &def,
            Some("wfrun_mid_cancel".into()),
            json!({}),
            "manual",
            &exec,
            &[],
            Some(cancel_rx),
        )
        .await
        .unwrap();
        let elapsed = t0.elapsed();
        cancel_trigger.await.unwrap();

        assert!(
            elapsed < Duration::from_secs(2),
            "mid-node cancel should abort promptly, took {elapsed:?}"
        );
        assert_eq!(run.status, "cancelled");
        assert!(!completed_body.load(Ordering::SeqCst));
        let slow_log = run
            .node_logs
            .iter()
            .find(|l| l.node_id == "slow_final")
            .expect("slow_final log must exist");
        assert_eq!(slow_log.status, "cancelled");
    }

    #[tokio::test]
    async fn cancel_during_retry_backoff_sleep_aborts_immediately() {
        struct RetryableFailExecutor {
            attempts: Arc<AtomicUsize>,
            first_attempt_done: Arc<Notify>,
        }

        #[async_trait]
        impl WorkflowNodeExecutor for RetryableFailExecutor {
            async fn execute_node(
                &self,
                node: &WorkflowNode,
                interpolated_config: &Value,
                ctx: &NodeExecutionContext<'_>,
            ) -> Result<Value, WorkflowEngineError> {
                if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
                    return Ok(res);
                }
                let n = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    self.first_attempt_done.notify_one();
                }
                Err(WorkflowEngineError::NodeExecutionFailed {
                    code: ErrorCode::EnvUnavailable,
                    message: "transient upstream error".into(),
                })
            }
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let first_done = Arc::new(Notify::new());
        let exec = RetryableFailExecutor {
            attempts: attempts.clone(),
            first_attempt_done: first_done.clone(),
        };

        let def = mk_wf(
            "local",
            vec![mk_node("retry_node", WorkflowNodeKind::Skill, json!({}), 5)],
            vec![],
        );

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let trigger = tokio::spawn(async move {
            first_done.notified().await;
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = cancel_tx.send(true);
        });

        let run = execute_workflow(
            &def,
            Some("wfrun_backoff_cancel".into()),
            json!({}),
            "manual",
            &exec,
            &[],
            Some(cancel_rx),
        )
        .await
        .unwrap();
        trigger.await.unwrap();

        assert_eq!(run.status, "cancelled");
        assert_eq!(run.node_logs[0].status, "cancelled");
        assert!(
            attempts.load(Ordering::SeqCst) <= 2,
            "backoff cancel must stop remaining retries"
        );
    }

    #[tokio::test]
    async fn http_4xx_fails_fast_in_one_attempt_and_503_retries_with_identical_idempotency_key() {
        let hits_400 = Arc::new(AtomicUsize::new(0));
        let hits_503 = Arc::new(AtomicUsize::new(0));
        let captured_503_headers: Arc<Mutex<Vec<(String, String, String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));

        let h400 = hits_400.clone();
        let h503 = hits_503.clone();
        let caps = captured_503_headers.clone();

        let app = Router::new()
            .route(
                "/perm-400",
                post(move || {
                    let c = h400.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid payload"})))
                    }
                }),
            )
            .route(
                "/flaky-503",
                post(move |headers: HeaderMap| {
                    let c = h503.clone();
                    let cap_vec = caps.clone();
                    async move {
                        let attempt = c.fetch_add(1, Ordering::SeqCst) + 1;
                        let get_hdr = |name: &str| {
                            headers
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string()
                        };
                        cap_vec.lock().unwrap().push((
                            get_hdr("idempotency-key"),
                            get_hdr("x-wpmmcc-idempotency-key"),
                            get_hdr("x-wpmmcc-run-id"),
                            get_hdr("x-wpmmcc-node-id"),
                        ));
                        if attempt == 1 {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"error": "temporarily unavailable"})),
                            )
                        } else {
                            (StatusCode::OK, Json(json!({"accepted": true, "attempt": attempt})))
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1) Permanent 400 with retry_count=3 MUST fail in exactly 1 attempt
        let wf_400 = mk_wf(
            "remote-runner",
            vec![mk_node(
                "bad_hook",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://127.0.0.1:{}/perm-400", addr.port()),
                    "payload": {"x": 1}
                }),
                3,
            )],
            vec![],
        );
        let run_400 = execute_workflow(
            &wf_400,
            Some("wfrun_400_fast".into()),
            json!({}),
            "manual",
            &BuiltinExec,
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(run_400.status, "failed");
        assert_eq!(run_400.error_code.as_deref(), Some("ValidationFailed"));
        assert_eq!(hits_400.load(Ordering::SeqCst), 1);

        // 2) Transient 503 with retry_count=3 MUST retry with identical idempotency headers
        let wf_503 = mk_wf(
            "remote-runner",
            vec![mk_node(
                "flaky_hook",
                WorkflowNodeKind::N8n,
                json!({
                    "webhook_url": format!("http://127.0.0.1:{}/flaky-503", addr.port()),
                    "payload": {"order": 99}
                }),
                3,
            )],
            vec![],
        );
        let run_503 = execute_workflow(
            &wf_503,
            Some("wfrun_503_idem".into()),
            json!({}),
            "manual",
            &BuiltinExec,
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(run_503.status, "succeeded");
        assert_eq!(hits_503.load(Ordering::SeqCst), 2);

        let seen = captured_503_headers.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], seen[1], "retries MUST carry identical idempotency headers");
        assert_eq!(seen[0].0, "wfrun_503_idem:flaky_hook");
        assert_eq!(seen[0].1, "wfrun_503_idem:flaky_hook");
        assert_eq!(seen[0].2, "wfrun_503_idem");
        assert_eq!(seen[0].3, "flaky_hook");

        srv.abort();
    }

    #[tokio::test]
    async fn run_level_resume_skips_already_succeeded_step1_without_duplicate_writes() {
        struct ResumeTestExecutor {
            step1_writes: Arc<AtomicUsize>,
            step2_should_fail: Arc<AtomicBool>,
        }

        #[async_trait]
        impl WorkflowNodeExecutor for ResumeTestExecutor {
            async fn execute_node(
                &self,
                node: &WorkflowNode,
                interpolated_config: &Value,
                ctx: &NodeExecutionContext<'_>,
            ) -> Result<Value, WorkflowEngineError> {
                if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
                    return Ok(res);
                }
                match node.node_id.as_str() {
                    "step1" => {
                        let count = self.step1_writes.fetch_add(1, Ordering::SeqCst) + 1;
                        Ok(json!({ "receipt": "rcpt_777", "write_count": count }))
                    }
                    "step2" => {
                        if self.step2_should_fail.load(Ordering::SeqCst) {
                            return Err(WorkflowEngineError::ValidationFailed(
                                "downstream validation failure".into(),
                            ));
                        }
                        Ok(json!({
                            "consumed_receipt": interpolated_config["receipt"],
                            "ok": true
                        }))
                    }
                    _ => Ok(json!({})),
                }
            }
        }

        let step1_writes = Arc::new(AtomicUsize::new(0));
        let step2_should_fail = Arc::new(AtomicBool::new(true));
        let exec = ResumeTestExecutor {
            step1_writes: step1_writes.clone(),
            step2_should_fail: step2_should_fail.clone(),
        };

        let def = mk_wf(
            "local",
            vec![
                mk_node("t", WorkflowNodeKind::TriggerManual, json!({}), 0),
                mk_node("step1", WorkflowNodeKind::Skill, json!({}), 0),
                mk_node(
                    "step2",
                    WorkflowNodeKind::Skill,
                    json!({ "receipt": "{{nodes.step1.output.receipt}}" }),
                    0,
                ),
            ],
            vec![
                mk_edge("e1", "t", "step1"),
                mk_edge("e2", "step1", "step2"),
            ],
        );

        let failed_run = execute_workflow(
            &def,
            Some("wfrun_fail_1".into()),
            json!({}),
            "manual",
            &exec,
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(failed_run.status, "failed");
        assert_eq!(step1_writes.load(Ordering::SeqCst), 1);

        // Fix step2 and resume using prior run's logs
        step2_should_fail.store(false, Ordering::SeqCst);
        let resumed_run = execute_workflow_with_resume(
            &def,
            Some("wfrun_resume_2".into()),
            json!({}),
            "manual",
            &exec,
            &[],
            None,
            Some(&failed_run.node_logs),
        )
        .await
        .unwrap();

        assert_eq!(resumed_run.status, "succeeded");
        assert_eq!(
            step1_writes.load(Ordering::SeqCst),
            1,
            "step1 MUST NOT be re-executed on run-level resume"
        );
        assert_eq!(
            resumed_run.final_output.as_ref().unwrap()["consumed_receipt"],
            json!("rcpt_777")
        );
        let step1_log = resumed_run
            .node_logs
            .iter()
            .find(|l| l.node_id == "step1")
            .unwrap();
        assert_eq!(step1_log.status, "succeeded");
        assert!(step1_log.redacted_log.contains("[resumed]"));
    }

    #[tokio::test]
    async fn remote_host_placement_rejects_container_action_pre_flight_before_upstream_webhook() {
        let webhook_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = webhook_hits.clone();
        let app = Router::new().route(
            "/upstream",
            post(move || {
                let c = hits_clone.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "written": true }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let def = mk_wf(
            "remote-runner-1",
            vec![
                mk_node("t", WorkflowNodeKind::TriggerManual, json!({}), 0),
                mk_node(
                    "upstream_hook",
                    WorkflowNodeKind::N8n,
                    json!({
                        "webhook_url": format!("http://127.0.0.1:{}/upstream", addr.port()),
                        "payload": {"step": 1}
                    }),
                    0,
                ),
                mk_node(
                    "local_ctr",
                    WorkflowNodeKind::ContainerAction,
                    json!({ "container_id": "ctr_1", "action": "restart" }),
                    0,
                ),
            ],
            vec![
                mk_edge("e1", "t", "upstream_hook"),
                mk_edge("e2", "upstream_hook", "local_ctr"),
            ],
        );

        let err = execute_workflow(
            &def,
            Some("wfrun_remote_ctr_guard".into()),
            json!({}),
            "manual",
            &BuiltinExec,
            &[],
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::EnvUnavailable);
        assert!(err.to_string().contains("WORKFLOW_NODE_HOST_INCOMPATIBLE"));
        assert_eq!(
            webhook_hits.load(Ordering::SeqCst),
            0,
            "remote pre-flight host guard MUST reject ContainerAction BEFORE executing upstream webhook"
        );

        srv.abort();
    }
}
