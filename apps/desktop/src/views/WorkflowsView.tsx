import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  CloudDownload,
  Cpu,
  KeyRound,
  Layers,
  Link2,
  MessageSquarePlus,
  Play,
  Plus,
  RefreshCw,
  Rocket,
  Save,
  Search,
  ShieldCheck,
  Square,
  Trash2,
  Workflow,
  X,
} from "lucide-react";
import type { CatalogTaxonomyBundle, WorkflowTemplateItem } from "../bindings";
import {
  mergeDynamicCatalogTaxonomy,
  resolveDynamicCategoryLabels,
} from "../utils/templateTaxonomy";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import TemplateDetailDrawer, {
  type TemplateDetailDrawerPayload,
} from "../components/TemplateDetailDrawer";
import WorkflowCanvas, {
  WORKFLOW_NODE_PALETTE_GROUPS,
  defaultConfigForKind,
  extractTriggersFromNodes,
  getNodeMeta,
  hasWorkflowCycle,
  type WorkflowDefinitionDto,
  type WorkflowNodeDto,
  type WorkflowNodeKind,
  type WorkflowNodeRunLogDto,
  type WorkflowRunRecordDto,
} from "../components/WorkflowCanvas";
import {
  fetchFadeApps,
  type FadeApplicationDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  hasUiBridge,
  isTauriRuntime,
  type WorkflowTemplateItemDto,
} from "../services/bridge";
import { Badge, Button, EmptyHint, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

const CJK_DETECT_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

type WorkflowTemplateRecord = WorkflowTemplateItem &
  Partial<WorkflowTemplateItemDto> & {
    scope?: "official" | "channel";
  };

interface ParsedWorkflowPreview {
  triggerKind: WorkflowNodeKind;
  steps: Array<{ node_id: string; kind: WorkflowNodeKind; label: string }>;
  inferredBindings: string[];
}

function parseWorkflowTemplatePreview(workflowJson?: string | null): ParsedWorkflowPreview {
  const fallback: ParsedWorkflowPreview = {
    triggerKind: "trigger_manual",
    steps: [],
    inferredBindings: [],
  };
  if (!workflowJson || !workflowJson.trim()) return fallback;
  try {
    const parsed = JSON.parse(workflowJson) as {
      triggers?: Array<{ kind?: string }>;
      nodes?: Array<{
        node_id?: string;
        kind?: string;
        label?: string;
        position_x?: number;
        position_y?: number;
        config?: Record<string, unknown>;
      }>;
    };
    const rawNodes = Array.isArray(parsed?.nodes) ? parsed.nodes : [];
    const sorted = [...rawNodes].sort((a, b) => {
      const dx = (a.position_x ?? 0) - (b.position_x ?? 0);
      if (dx !== 0) return dx;
      return (a.position_y ?? 0) - (b.position_y ?? 0);
    });
    const firstTrigger =
      (Array.isArray(parsed?.triggers) && parsed.triggers[0]?.kind) ||
      sorted.find((n) => typeof n.kind === "string" && n.kind.startsWith("trigger_"))?.kind ||
      "trigger_manual";
    const steps = sorted
      .filter((n) => typeof n.kind === "string" && n.kind.trim())
      .map((n, idx) => ({
        node_id: n.node_id?.trim() || `step_${idx + 1}`,
        kind: n.kind as WorkflowNodeKind,
        label: n.label?.trim() || n.kind!,
      }));
    const bindings: string[] = [];
    const seen = new Set<string>();
    const addBinding = (b: string) => {
      if (b && !seen.has(b)) {
        seen.add(b);
        bindings.push(b);
      }
    };
    for (const n of sorted) {
      const cfg = n.config && typeof n.config === "object" ? n.config : {};
      if (n.kind === "app_data_connection") {
        const pid = String(cfg.platform_id ?? cfg.connection_id ?? "").trim();
        addBinding(pid ? `data_connection:${pid}` : "data_connection");
      } else if (n.kind === "app_container" || n.kind === "container_action") {
        const cid = String(cfg.container_id ?? "").trim();
        addBinding(cid ? `container:${cid}` : "container");
      } else if (n.kind === "byo_model_decision") {
        const bid = String(cfg.byo_model_config_id ?? "").trim();
        addBinding(bid ? `byo_model:${bid}` : "byo_model");
      } else if (n.kind === "agent" || n.kind === "agent_decision") {
        const aid = String(cfg.agent_id ?? "").trim();
        addBinding(aid ? `agent:${aid}` : "agent");
      } else if (n.kind === "skill") {
        const sid = String(cfg.skill_id ?? "").trim();
        if (sid) addBinding(`skill:${sid}`);
      }
    }
    return {
      triggerKind: firstTrigger as WorkflowNodeKind,
      steps,
      inferredBindings: bindings,
    };
  } catch {
    return fallback;
  }
}

function resolveTemplateSyncSourceBadge(
  syncSource: string | null
): { tone: "good" | "accent" | "neutral"; labelKey: MessageKey } {
  const clean = (syncSource ?? "").trim().toLowerCase();
  if (clean.includes("cloud") || clean.includes("live") || clean.includes("remote") || clean.includes("portal")) {
    return { tone: "good", labelKey: "ux4WfTemplatesSourceCloud" };
  }
  if (clean.includes("cache")) {
    return { tone: "accent", labelKey: "ux4WfTemplatesSourceCache" };
  }
  return { tone: "neutral", labelKey: "ux4WfTemplatesSourceOffline" };
}

function navigateGlobalFromWorkflows(view: "integrations" | "mcp" | "apps") {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("wpmmcc:navigate-global", { detail: { view } }));
  }
}

type TypedFadeApp = FadeApplicationDto & {
  app_type?: string;
  bound_container_id?: string | null;
  workflow_node_capable?: boolean;
  workflow_node_descriptor?: {
    app_id: string;
    app_type: string;
    invocation_kind: string;
  } | null;
};

interface ServerOptionItem {
  server_id: string;
  name: string;
  host: string;
  status: string;
}

interface DataConnectionItem {
  app_id: string;
  name?: string;
  platform_id?: string;
  transport_kind?: string;
}

interface AgentAdapterOption {
  agent_id?: string;
  id?: string;
  display_name?: string;
  name?: string;
}

export interface ByoModelProviderConfigDto {
  config_id: string;
  name: string;
  provider_kind: string;
  base_url: string;
  model: string;
  api_key_configured: boolean;
  credential_ref?: string | null;
}

interface WorkflowRunnerDeployResultDto {
  ok?: boolean;
  runner_id?: string;
  target_host_id?: string;
  target_host?: string;
  endpoint_url?: string;
  endpoint?: string;
  container_id?: string | null;
  status?: string;
  healthy?: boolean;
  auth_configured?: boolean;
}

interface AvailableSkillChoice {
  id: string;
  label: string;
  source?: string;
}

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  refreshToken: number;
  focusId?: string | null;
}

function notifyVaultIfRequired(code?: string | null) {
  if (
    (code === "VAULT_LOCKED" || code === "KEYRING_UNAVAILABLE") &&
    typeof window !== "undefined"
  ) {
    window.dispatchEvent(new CustomEvent("wpmmcc:vault-action-required", { detail: { code } }));
  }
}

async function dispatchWorkflowCmd(
  command: string,
  params?: Record<string, unknown>
) {
  return dispatch(null, {
    command,
    ...(params ? { params } : {}),
  } as unknown as Parameters<typeof dispatch>[1]);
}

function createDraftWorkflow(
  workspaceId: string,
  defaultLabel: string,
  existingCount: number
): WorkflowDefinitionDto {
  const suffix = Date.now().toString(36);
  const now = new Date().toISOString();
  const triggerId = `n_trigger_${suffix}`;
  return {
    schema_version: 1,
    workflow_id: `wf_${suffix}`,
    workspace_id: workspaceId,
    name: `workflow-${existingCount + 1}`,
    description: "",
    nodes: [
      {
        node_id: triggerId,
        kind: "trigger_manual",
        label: defaultLabel,
        position_x: 80,
        position_y: 140,
        config: defaultConfigForKind("trigger_manual"),
        timeout_secs: 30,
        retry_count: 0,
      },
    ],
    edges: [],
    triggers: [
      {
        trigger_id: `trg_${triggerId}`,
        kind: "trigger_manual",
        enabled: true,
        cron_expr: null,
        webhook_path: null,
        config: defaultConfigForKind("trigger_manual"),
      },
    ],
    target_execution_host: "local",
    created_at: now,
    updated_at: now,
  };
}

type ExtendedWorkflowDefinitionDto = WorkflowDefinitionDto & {
  revision_id?: string | null;
  published_revision_id?: string | null;
  definition_sha256?: string | null;
};

type ExtendedWorkflowRunRecordDto = WorkflowRunRecordDto & {
  revision_id?: string | null;
  definition_sha256?: string | null;
  cancel_state?: string | null;
  already_terminal?: boolean;
  cancelled?: boolean;
};

function serializeWorkflowComparable(wf: WorkflowDefinitionDto | null): string {
  if (!wf) return "";
  return JSON.stringify({
    workflow_id: wf.workflow_id,
    name: wf.name,
    description: wf.description,
    nodes: wf.nodes,
    edges: wf.edges,
    target_execution_host: wf.target_execution_host,
  });
}

function unwrapWorkflowDefinition(data: unknown): ExtendedWorkflowDefinitionDto | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  const candidate = (rec.workflow ?? rec.definition ?? rec) as ExtendedWorkflowDefinitionDto;
  if (candidate && typeof candidate.workflow_id === "string" && Array.isArray(candidate.nodes)) {
    return {
      ...candidate,
      revision_id:
        (typeof rec.revision_id === "string" ? rec.revision_id : null) ??
        candidate.revision_id ??
        candidate.published_revision_id ??
        null,
      definition_sha256:
        (typeof rec.definition_sha256 === "string" ? rec.definition_sha256 : null) ??
        candidate.definition_sha256 ??
        null,
    };
  }
  return null;
}

function unwrapWorkflowRun(data: unknown): ExtendedWorkflowRunRecordDto | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  const candidate = (rec.run ?? rec) as ExtendedWorkflowRunRecordDto;
  if (candidate && typeof candidate.run_id === "string") {
    return {
      ...candidate,
      status:
        (typeof rec.status === "string" && rec.status ? rec.status : candidate.status) || "queued",
      node_logs: Array.isArray(candidate.node_logs) ? candidate.node_logs : [],
      revision_id:
        (typeof rec.revision_id === "string" ? rec.revision_id : null) ??
        candidate.revision_id ??
        null,
      definition_sha256:
        (typeof rec.definition_sha256 === "string" ? rec.definition_sha256 : null) ??
        candidate.definition_sha256 ??
        null,
      cancel_state:
        typeof rec.cancel_state === "string" ? rec.cancel_state : candidate.cancel_state ?? null,
      already_terminal:
        typeof rec.already_terminal === "boolean"
          ? rec.already_terminal
          : candidate.already_terminal,
      cancelled: typeof rec.cancelled === "boolean" ? rec.cancelled : candidate.cancelled,
    };
  }
  return null;
}

function isActivePollStatus(status: string): boolean {
  return (
    status === "queued" ||
    status === "running" ||
    status === "cancelling" ||
    status === "cancel_pending_reconcile"
  );
}

function formatJsonSafe(val: unknown): string {
  if (val === undefined || val === null) return "{}";
  if (typeof val === "string") return val;
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val);
  }
}

export default function WorkflowsView({ activeWorkspace, refreshToken, focusId = null }: Props) {
  const { t, lang } = useI18n();
  const [workflows, setWorkflows] = useState<ExtendedWorkflowDefinitionDto[]>([]);
  // U11: When workspace has NO saved workflows, draft starts as null (no phantom `workflow-1` or "1 node"!).
  const [draft, setDraft] = useState<ExtendedWorkflowDefinitionDto | null>(null);
  const [pendingFocusId, setPendingFocusId] = useState<string | null>(focusId);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const [apps, setApps] = useState<TypedFadeApp[]>([]);
  const [boundContainerByAppId, setBoundContainerByAppId] = useState<Record<string, string>>({});
  const [dataConnections, setDataConnections] = useState<DataConnectionItem[]>([]);
  const [servers, setServers] = useState<ServerOptionItem[]>([]);
  const [agentOptions, setAgentOptions] = useState<AgentAdapterOption[]>([]);
  const [availableSkills, setAvailableSkills] = useState<AvailableSkillChoice[]>([]);
  const [byoConfigs, setByoConfigs] = useState<ByoModelProviderConfigDto[]>([]);

  const [activeRun, setActiveRun] = useState<ExtendedWorkflowRunRecordDto | null>(null);
  const [runHistory, setRunHistory] = useState<ExtendedWorkflowRunRecordDto[]>([]);
  const [runsHasMore, setRunsHasMore] = useState(false);
  const [runsNextOffset, setRunsNextOffset] = useState<number | null>(null);
  const [loadingMoreRuns, setLoadingMoreRuns] = useState(false);
  const [runUnsavedPromptOpen, setRunUnsavedPromptOpen] = useState(false);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [byoModalOpen, setByoModalOpen] = useState(false);
  const [byoEditId, setByoEditId] = useState<string | null>(null);
  const [byoName, setByoName] = useState("");
  const [byoProviderKind, setByoProviderKind] = useState<"openai" | "anthropic">("openai");
  const [byoBaseUrl, setByoBaseUrl] = useState("");
  const [byoModel, setByoModel] = useState("");
  const [byoApiKey, setByoApiKey] = useState("");
  const [byoBusy, setByoBusy] = useState(false);
  const [byoModalError, setByoModalError] = useState<string | null>(null);
  const [byoTestById, setByoTestById] = useState<
    Record<string, { ok: boolean; detail: string; ms: number }>
  >({});
  const [byoTestingId, setByoTestingId] = useState<string | null>(null);
  const [byoConfirmDeleteId, setByoConfirmDeleteId] = useState<string | null>(null);

  const [templatesModalOpen, setTemplatesModalOpen] = useState(false);
  const [wfTemplates, setWfTemplates] = useState<WorkflowTemplateRecord[]>([]);
  const [wfChannelTemplates, setWfChannelTemplates] = useState<WorkflowTemplateRecord[]>([]);
  const [wfDynamicTaxonomy, setWfDynamicTaxonomy] = useState<CatalogTaxonomyBundle | null>(null);
  const [wfTemplatesLoading, setWfTemplatesLoading] = useState(false);
  const [wfTemplatesSyncing, setWfTemplatesSyncing] = useState(false);
  const [wfTemplatesSyncSource, setWfTemplatesSyncSource] = useState<string | null>(null);
  const [expandedTemplatePreview, setExpandedTemplatePreview] = useState<Record<string, boolean>>(
    {}
  );
  const [wfTemplatesQuery, setWfTemplatesQuery] = useState("");
  const [wfTemplatesCat, setWfTemplatesCat] = useState("all");
  const [wfTemplatesSubCat, setWfTemplatesSubCat] = useState("all");
  const [instantiatingTemplateId, setInstantiatingTemplateId] = useState<string | null>(null);
  const [wfTemplatesError, setWfTemplatesError] = useState<string | null>(null);
  const [wfDetailDrawerPayload, setWfDetailDrawerPayload] =
    useState<TemplateDetailDrawerPayload | null>(null);

  const wfTaxonomyGroups = useMemo(
    () => mergeDynamicCatalogTaxonomy(wfDynamicTaxonomy, lang, t),
    [wfDynamicTaxonomy, lang, t]
  );

  const wfSelectedL1Subcategories = useMemo(() => {
    if (wfTemplatesCat === "all") return [];
    return wfTaxonomyGroups.find((g) => g.id === wfTemplatesCat)?.subcategories ?? [];
  }, [wfTaxonomyGroups, wfTemplatesCat]);

  const combinedWorkflowTemplates = useMemo(() => {
    const all: WorkflowTemplateRecord[] = [
      ...wfTemplates.map((item) => ({ ...item, scope: item.scope ?? ("official" as const) })),
      ...wfChannelTemplates,
    ];
    return all.filter((tpl) => {
      if (wfTemplatesCat !== "all") {
        const cat = resolveDynamicCategoryLabels(
          tpl.primary_category,
          tpl.subcategory,
          wfDynamicTaxonomy,
          lang,
          t
        );
        if (cat.primaryId.toLowerCase() !== wfTemplatesCat.toLowerCase()) return false;
      }
      if (wfTemplatesSubCat !== "all") {
        const sub = (tpl.subcategory ?? "").trim().toLowerCase();
        if (sub !== wfTemplatesSubCat.toLowerCase()) return false;
      }
      const kw = wfTemplatesQuery.trim().toLowerCase();
      if (kw) {
        const hay = `${tpl.name} ${tpl.title_en ?? ""} ${tpl.template_id} ${tpl.description ?? ""}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }, [
    wfTemplates,
    wfChannelTemplates,
    wfTemplatesCat,
    wfTemplatesSubCat,
    wfTemplatesQuery,
    wfDynamicTaxonomy,
    lang,
    t,
  ]);

  const [runnerModalOpen, setRunnerModalOpen] = useState(false);
  const [runnerHostId, setRunnerHostId] = useState("local");
  const [runnerPort, setRunnerPort] = useState("");
  const [runnerName, setRunnerName] = useState("");
  const [runnerRemoteConfirmOpen, setRunnerRemoteConfirmOpen] = useState(false);
  const [runnerBusy, setRunnerBusy] = useState(false);
  const [runnerModalError, setRunnerModalError] = useState<string | null>(null);
  const [runnerResult, setRunnerResult] = useState<WorkflowRunnerDeployResultDto | null>(null);

  const [nodeConfigRaw, setNodeConfigRaw] = useState<string>("{}");
  const [nodeSchemaRaw, setNodeSchemaRaw] = useState<string>("{}");
  const workspaceIdRef = useRef(activeWorkspace.workspace_id);
  workspaceIdRef.current = activeWorkspace.workspace_id;
  const savedComparableRef = useRef<Record<string, string>>({});

  const isSavedWorkflow = Boolean(
    draft && workflows.some((w) => w.workflow_id === draft.workflow_id)
  );
  const isDirty = useMemo(() => {
    if (!draft) return false;
    const baseline = savedComparableRef.current[draft.workflow_id];
    if (!baseline) return true;
    return serializeWorkflowComparable(draft) !== baseline;
  }, [draft, workflows]);
  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;

  const activeNodes = draft?.nodes ?? [];
  const activeEdges = draft?.edges ?? [];

  const selectedNode = useMemo(
    () => activeNodes.find((n) => n.node_id === selectedNodeId) ?? null,
    [activeNodes, selectedNodeId]
  );
  const selectedEdge = useMemo(
    () => activeEdges.find((e) => e.edge_id === selectedEdgeId) ?? null,
    [activeEdges, selectedEdgeId]
  );

  useEffect(() => {
    if (!selectedNode) {
      setNodeConfigRaw("{}");
      setNodeSchemaRaw("{}");
      return;
    }
    setNodeConfigRaw(formatJsonSafe(selectedNode.config));
    setNodeSchemaRaw(formatJsonSafe(selectedNode.config?.output_schema ?? {}));
  }, [selectedNode?.node_id]);

  const runLogsByNodeId = useMemo(() => {
    const map: Record<string, WorkflowNodeRunLogDto> = {};
    for (const log of activeRun?.node_logs ?? []) {
      map[log.node_id] = log;
    }
    return map;
  }, [activeRun]);

  const applyRunsPage = useCallback(
    (rawData: Record<string, unknown>, append: boolean) => {
      const rawRuns = Array.isArray(rawData.runs)
        ? (rawData.runs as unknown[])
            .map((r) => unwrapWorkflowRun(r))
            .filter((r): r is ExtendedWorkflowRunRecordDto => r !== null)
        : [];
      setRunHistory((prev) => {
        if (!append) return rawRuns;
        const seen = new Set(prev.map((r) => r.run_id));
        return [...prev, ...rawRuns.filter((r) => !seen.has(r.run_id))];
      });
      setRunsHasMore(rawData.has_more === true);
      setRunsNextOffset(
        typeof rawData.next_offset === "number" ? rawData.next_offset : null
      );
    },
    []
  );

  const loadWorkspaceResources = useCallback(async () => {
    if (!isTauriRuntime() && !hasUiBridge()) {
      return;
    }
    const wsId = activeWorkspace.workspace_id;
    const [wfRes, appSnap, dcRes, srvRes, agRes, byoRes, skRes, orgTplRes] = await Promise.all([
      dispatchWorkflowCmd("workflow_list", { workspace_id: wsId }).catch(() => null),
      fetchFadeApps(wsId).catch(() => null),
      dispatchWorkflowCmd("data_connection_list", { workspace_id: wsId }).catch(() => null),
      dispatchWorkflowCmd("server_list").catch(() => null),
      dispatchWorkflowCmd("agent_scan").catch(() => null),
      dispatchWorkflowCmd("byo_model_config_list", { workspace_id: wsId }).catch(() => null),
      dispatchWorkflowCmd("skill_catalog_search", {
        query: null,
        category_id: null,
        kind: null,
        api_base_url: null,
        force_sync: null,
        page: 1,
        page_size: 50,
      }).catch(() => null),
      dispatchWorkflowCmd("fade_template_catalog_query", {
        workspace_id: wsId,
        resource_kind: null,
        target_platform: null,
        direct_template_id: null,
      }).catch(() => null),
    ]);

    if (workspaceIdRef.current !== wsId) return;

    if (wfRes?.ok && wfRes.data && typeof wfRes.data === "object") {
      const dataObj = wfRes.data as Record<string, unknown>;
      const list = dataObj.workflows as ExtendedWorkflowDefinitionDto[] | undefined;
      if (Array.isArray(list)) {
        const nextSnapMap: Record<string, string> = {};
        for (const w of list) {
          nextSnapMap[w.workflow_id] = serializeWorkflowComparable(w);
        }
        savedComparableRef.current = nextSnapMap;
        setWorkflows(list);
        // F05: Do NOT discard dirty draft on list refresh!
        if (!isDirtyRef.current) {
          if (list.length > 0) {
            setDraft((prev) =>
              prev ? list.find((w) => w.workflow_id === prev.workflow_id) ?? list[0] : list[0]
            );
          } else {
            setDraft(null);
          }
        }
      }
      if (Array.isArray(dataObj.runs)) {
        applyRunsPage(dataObj, false);
      }
    }

    if (appSnap && Array.isArray(appSnap.applications)) {
      setApps(appSnap.applications as TypedFadeApp[]);
      const depMap: Record<string, string> = {};
      if (Array.isArray(appSnap.deployments)) {
        for (const dep of appSnap.deployments) {
          if (dep.app_id && dep.container_id && !depMap[dep.app_id]) {
            depMap[dep.app_id] = dep.container_id;
          }
        }
      }
      setBoundContainerByAppId(depMap);
    }

    if (dcRes?.ok && dcRes.data && typeof dcRes.data === "object") {
      const conns = (dcRes.data as { connections?: DataConnectionItem[] }).connections;
      if (Array.isArray(conns)) {
        setDataConnections(conns);
      }
    }

    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      const srvs = (srvRes.data as { servers?: ServerOptionItem[] }).servers;
      if (Array.isArray(srvs)) {
        setServers(srvs);
      }
    }

    if (agRes?.ok && agRes.data) {
      const ads = Array.isArray(agRes.data)
        ? (agRes.data as AgentAdapterOption[])
        : ((agRes.data as { adapters?: AgentAdapterOption[] })?.adapters ?? []);
      if (Array.isArray(ads)) {
        setAgentOptions(
          ads.filter((a) => (a.agent_id ?? a.id) !== "wpmmcc-mock-agent")
        );
      }
    }

    const nextSkills: AvailableSkillChoice[] = [];
    const seenSkillIds = new Set<string>();
    if (skRes?.ok && skRes.data && typeof skRes.data === "object") {
      const items = (
        skRes.data as {
          items?: Array<{
            skill_id?: string;
            id?: string;
            slug?: string;
            name?: string;
            installed?: boolean;
          }>;
        }
      ).items;
      if (Array.isArray(items)) {
        for (const item of items) {
          const sid = (item.skill_id ?? item.slug ?? item.id ?? "").trim();
          if (sid && !seenSkillIds.has(sid)) {
            seenSkillIds.add(sid);
            nextSkills.push({
              id: sid,
              label: item.name ? `${item.name} (${sid})` : sid,
              source: "official",
            });
          }
        }
      }
    }
    if (orgTplRes?.ok && orgTplRes.data && typeof orgTplRes.data === "object") {
      const orgTpls = (
        orgTplRes.data as {
          org_templates?: Array<{
            template_id?: string;
            name?: string;
            resource_kind?: string;
          }>;
        }
      ).org_templates;
      if (Array.isArray(orgTpls)) {
        for (const ot of orgTpls) {
          if (
            ot.template_id &&
            ["skill", "mcp", "plugin"].includes(ot.resource_kind ?? "") &&
            !seenSkillIds.has(ot.template_id)
          ) {
            seenSkillIds.add(ot.template_id);
            nextSkills.push({
              id: ot.template_id,
              label: ot.name ? `[${t("tplScopeThisOrgBadge")}] ${ot.name} (${ot.template_id})` : ot.template_id,
              source: "org",
            });
          }
        }
      }
    }
    if (!seenSkillIds.has("wpmmcc-workflow")) {
      nextSkills.push({
        id: "wpmmcc-workflow",
        label: "wpmmcc-workflow",
        source: "builtin",
      });
    }
    setAvailableSkills(nextSkills);

    if (byoRes?.ok && byoRes.data && typeof byoRes.data === "object") {
      const cfgs = (byoRes.data as { configs?: ByoModelProviderConfigDto[] }).configs;
      if (Array.isArray(cfgs)) {
        setByoConfigs(cfgs);
      }
    }
  }, [activeWorkspace.workspace_id, applyRunsPage, t]);

  useEffect(() => {
    void loadWorkspaceResources();
  }, [loadWorkspaceResources, refreshToken]);

  useEffect(() => {
    if (focusId) {
      setPendingFocusId(focusId);
    }
  }, [focusId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusObj = (ev: Event) => {
      const detail = (ev as CustomEvent<{ stableId?: string; view?: string }>).detail;
      if (detail?.stableId && (!detail.view || detail.view === "workflows")) {
        setPendingFocusId(detail.stableId);
      }
    };
    window.addEventListener("wpmmcc:focus-workspace-object", onFocusObj);
    return () => window.removeEventListener("wpmmcc:focus-workspace-object", onFocusObj);
  }, []);

  useEffect(() => {
    if (!pendingFocusId || workflows.length === 0) return;
    const matched = workflows.find((w) => w.workflow_id === pendingFocusId);
    if (matched) {
      setDraft(matched);
      setSelectedNodeId(matched.nodes[0]?.node_id ?? null);
      setSelectedEdgeId(null);
      setPendingFocusId(null);
    }
  }, [pendingFocusId, workflows]);

  useEffect(() => {
    if (!activeRun || !isActivePollStatus(activeRun.status)) {
      return;
    }
    const timer = window.setInterval(() => {
      void dispatchWorkflowCmd("workflow_run_status", {
        run_id: activeRun.run_id,
        workspace_id: activeWorkspace.workspace_id,
      }).then((res) => {
        if (res?.ok) {
          const parsed = unwrapWorkflowRun(res.data);
          if (parsed) {
            setActiveRun(parsed);
            setRunHistory((prev) =>
              prev.map((r) => (r.run_id === parsed.run_id ? parsed : r))
            );
          }
        }
      });
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeRun?.run_id, activeRun?.status, activeWorkspace.workspace_id]);

  const addNodeToCanvas = useCallback(
    (
      kind: WorkflowNodeKind,
      posX?: number,
      posY?: number,
      preset?: { label?: string; config?: Record<string, unknown> }
    ) => {
      const baseDraft =
        draft ??
        createDraftWorkflow(
          activeWorkspace.workspace_id,
          t("wfNodeTriggerManual"),
          workflows.length
        );
      const idx = draft ? baseDraft.nodes.length : 0;
      const nodeId = `n_${kind}_${Date.now().toString(36)}_${idx}`;
      const meta = getNodeMeta(kind);
      const nextNode: WorkflowNodeDto = {
        node_id: nodeId,
        kind,
        label: preset?.label ?? t(meta.labelKey),
        position_x: posX ?? 120 + (idx % 4) * 240,
        position_y: posY ?? 100 + Math.floor(idx / 4) * 140,
        config: { ...defaultConfigForKind(kind), ...(preset?.config ?? {}) },
        timeout_secs: 60,
        retry_count: 0,
      };
      setDraft((prev) => {
        const target =
          prev ??
          {
            ...createDraftWorkflow(
              activeWorkspace.workspace_id,
              t("wfNodeTriggerManual"),
              workflows.length
            ),
            nodes: [],
            triggers: [],
          };
        const nextNodes = [...target.nodes, nextNode];
        return {
          ...target,
          nodes: nextNodes,
          triggers: extractTriggersFromNodes(nextNodes),
        };
      });
      setSelectedNodeId(nodeId);
      setSelectedEdgeId(null);
      setErrorMsg(null);
    },
    [activeWorkspace.workspace_id, draft, t, workflows.length]
  );

  const updateSelectedNode = useCallback(
    (updater: (node: WorkflowNodeDto) => WorkflowNodeDto) => {
      if (!selectedNodeId) return;
      setDraft((prev) => {
        if (!prev) return prev;
        const nextNodes = prev.nodes.map((n) => (n.node_id === selectedNodeId ? updater(n) : n));
        return {
          ...prev,
          nodes: nextNodes,
          triggers: extractTriggersFromNodes(nextNodes),
        };
      });
    },
    [selectedNodeId]
  );

  const updateSelectedNodeConfig = useCallback(
    (patch: Record<string, unknown>) => {
      updateSelectedNode((n) => {
        const nextCfg = { ...(n.config ?? {}), ...patch };
        setNodeConfigRaw(formatJsonSafe(nextCfg));
        return { ...n, config: nextCfg };
      });
    },
    [updateSelectedNode]
  );

  const removeSelectedNode = useCallback(() => {
    if (!selectedNodeId) return;
    setDraft((prev) => {
      if (!prev) return prev;
      const nextNodes = prev.nodes.filter((n) => n.node_id !== selectedNodeId);
      const nextEdges = prev.edges.filter(
        (e) => e.source !== selectedNodeId && e.target !== selectedNodeId
      );
      return {
        ...prev,
        nodes: nextNodes,
        edges: nextEdges,
        triggers: extractTriggersFromNodes(nextNodes),
      };
    });
    setSelectedNodeId(null);
  }, [selectedNodeId]);

  const removeSelectedEdge = useCallback(() => {
    if (!selectedEdgeId) return;
    setDraft((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        edges: prev.edges.filter((e) => e.edge_id !== selectedEdgeId),
      };
    });
    setSelectedEdgeId(null);
  }, [selectedEdgeId]);

  // F05: Validate DAG MUST NEVER claim workflow was saved (`wfSavedOk`)!
  const handleValidateDag = useCallback(() => {
    setErrorMsg(null);
    setNotice(null);
    if (!draft || draft.nodes.length === 0) {
      setErrorMsg(t("wfDagEmptyValidateErr"));
      return false;
    }
    if (hasWorkflowCycle(draft.nodes, draft.edges)) {
      setErrorMsg(t("wfCycleDetectedErr"));
      return false;
    }
    setNotice(t("wfValidatePassUnsaved"));
    return true;
  }, [draft, t]);

  const handleSaveWorkflow = useCallback(async (): Promise<ExtendedWorkflowDefinitionDto | null> => {
    if (!draft) {
      setErrorMsg(t("wfDraftRequiredSaveErr"));
      return null;
    }
    setErrorMsg(null);
    setNotice(null);
    if (hasWorkflowCycle(draft.nodes, draft.edges)) {
      setErrorMsg(t("wfCycleDetectedErr"));
      return null;
    }
    setBusy(true);
    try {
      const payload: WorkflowDefinitionDto = {
        ...draft,
        schema_version: 1,
        workspace_id: activeWorkspace.workspace_id,
        triggers: extractTriggersFromNodes(draft.nodes),
        updated_at: new Date().toISOString(),
      };
      const res = await dispatchWorkflowCmd("workflow_save", { definition: payload });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        if (res.error?.code === "TOPOLOGY_CYCLE_DETECTED") {
          setErrorMsg(t("wfCycleDetectedErr"));
        } else {
          setErrorMsg(formatHumanErrorText(res.error, lang));
        }
        return null;
      }
      const saved = unwrapWorkflowDefinition(res.data) ?? payload;
      savedComparableRef.current[saved.workflow_id] = serializeWorkflowComparable(saved);
      setDraft(saved);
      setWorkflows((prev) => {
        const exists = prev.some((w) => w.workflow_id === saved.workflow_id);
        return exists
          ? prev.map((w) => (w.workflow_id === saved.workflow_id ? saved : w))
          : [saved, ...prev];
      });
      setNotice(t("wfSavedOk", { name: saved.name }));
      return saved;
    } finally {
      setBusy(false);
    }
  }, [activeWorkspace.workspace_id, draft, lang, t]);

  // F05: Trigger saved/published workflow directly by workflow_id WITHOUT calling workflow_save!
  const triggerPublishedWorkflowById = useCallback(
    async (workflowId: string) => {
      setBusy(true);
      setErrorMsg(null);
      setNotice(null);
      try {
        const res = await dispatchWorkflowCmd("workflow_trigger", {
          workflow_id: workflowId,
          workspace_id: activeWorkspace.workspace_id,
          inputs: { __async: true },
          trigger_kind: "manual",
        });
        if (!res.ok) {
          notifyVaultIfRequired(res.error?.code);
          setErrorMsg(formatHumanErrorText(res.error, lang));
          return;
        }
        const run = unwrapWorkflowRun(res.data);
        if (run) {
          setActiveRun(run);
          setRunHistory((prev) => [run, ...prev.filter((r) => r.run_id !== run.run_id)]);
          setNotice(t("wfTriggeredOk", { runId: run.run_id }));
        }
      } finally {
        setBusy(false);
      }
    },
    [activeWorkspace.workspace_id, lang, t]
  );

  const handleTriggerRun = useCallback(async () => {
    setErrorMsg(null);
    setNotice(null);
    if (!draft) {
      setErrorMsg(t("wfDraftRequiredRunErr"));
      return;
    }
    if (hasWorkflowCycle(draft.nodes, draft.edges)) {
      setErrorMsg(t("wfCycleDetectedErr"));
      return;
    }
    // F05: If already saved with no unsaved edits, trigger directly without calling workflow_save!
    if (isSavedWorkflow && !isDirty) {
      await triggerPublishedWorkflowById(draft.workflow_id);
      return;
    }
    // If dirty or brand-new unsaved draft, ask explicitly: "Save & Run" vs "Run Saved Version Only"
    setRunUnsavedPromptOpen(true);
  }, [draft, isDirty, isSavedWorkflow, lang, t, triggerPublishedWorkflowById]);

  const handleSaveAndRun = useCallback(async () => {
    setRunUnsavedPromptOpen(false);
    const saved = await handleSaveWorkflow();
    if (!saved) return;
    await triggerPublishedWorkflowById(saved.workflow_id);
  }, [handleSaveWorkflow, triggerPublishedWorkflowById]);

  const handleRunPublishedOnly = useCallback(async () => {
    setRunUnsavedPromptOpen(false);
    if (!draft || !isSavedWorkflow) return;
    await triggerPublishedWorkflowById(draft.workflow_id);
  }, [draft, isSavedWorkflow, triggerPublishedWorkflowById]);

  const handleLoadMoreRunHistory = useCallback(async () => {
    if (loadingMoreRuns || !runsHasMore) return;
    setLoadingMoreRuns(true);
    try {
      const cmd = draft && isSavedWorkflow ? "workflow_get" : "workflow_list";
      const params: Record<string, unknown> = {
        workspace_id: activeWorkspace.workspace_id,
        limit: 20,
        offset: runsNextOffset ?? runHistory.length,
      };
      if (cmd === "workflow_get" && draft) {
        params.workflow_id = draft.workflow_id;
      }
      const res = await dispatchWorkflowCmd(cmd, params);
      if (res.ok && res.data && typeof res.data === "object") {
        applyRunsPage(res.data as Record<string, unknown>, true);
      } else if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setLoadingMoreRuns(false);
    }
  }, [
    activeWorkspace.workspace_id,
    applyRunsPage,
    draft,
    isSavedWorkflow,
    lang,
    loadingMoreRuns,
    runHistory.length,
    runsHasMore,
    runsNextOffset,
  ]);

  const handleRefreshRunStatus = useCallback(async () => {
    if (!activeRun) return;
    const res = await dispatchWorkflowCmd("workflow_run_status", {
      run_id: activeRun.run_id,
      workspace_id: activeWorkspace.workspace_id,
    });
    if (res.ok) {
      const run = unwrapWorkflowRun(res.data);
      if (run) {
        setActiveRun(run);
        setRunHistory((prev) => prev.map((r) => (r.run_id === run.run_id ? run : r)));
      }
    } else {
      setErrorMsg(formatHumanErrorText(res.error, lang));
    }
  }, [activeRun, activeWorkspace.workspace_id, lang]);

  // F06: Never pretend an unconfirmed cancel succeeded; surface cancelling / cancel_pending_reconcile honestly!
  const handleCancelRun = useCallback(async () => {
    if (!activeRun) return;
    setBusy(true);
    setErrorMsg(null);
    setNotice(null);
    try {
      const res = await dispatchWorkflowCmd("workflow_run_cancel", {
        run_id: activeRun.run_id,
        workspace_id: activeWorkspace.workspace_id,
      });
      if (res.ok) {
        const rec = (res.data ?? {}) as Record<string, unknown>;
        const run = unwrapWorkflowRun(res.data);
        if (run) {
          setActiveRun(run);
          setRunHistory((prev) => prev.map((r) => (r.run_id === run.run_id ? run : r)));
        }
        const st = run?.status ?? (typeof rec.status === "string" ? rec.status : "");
        const cancelled = rec.cancelled === true || st === "cancelled";
        const alreadyTerminal = rec.already_terminal === true;
        const cancelState = typeof rec.cancel_state === "string" ? rec.cancel_state : st;
        const msg = typeof rec.message === "string" ? rec.message : "";
        if (cancelled) {
          setNotice(t("wfInspectorCancelledOk", { runId: activeRun.run_id }));
        } else if (cancelState === "cancel_pending_reconcile" || st === "cancel_pending_reconcile") {
          setErrorMsg(msg || t("wfCancelPendingReconcileMsg"));
        } else if (st === "cancelling") {
          setNotice(t("wfCancellingRunMsg", { runId: activeRun.run_id }));
        } else if (alreadyTerminal) {
          setNotice(t("wfCancelAlreadyTerminalMsg", { status: st }));
        } else {
          setNotice(t("wfCancelStatusMsg", { status: st || "pending" }));
        }
      } else {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  }, [activeRun, activeWorkspace.workspace_id, lang, t]);

  const handleConfirmDeleteWorkflow = useCallback(async () => {
    if (!draft) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const targetId = draft.workflow_id;
      const res = await dispatchWorkflowCmd("workflow_delete", {
        workflow_id: targetId,
        workspace_id: activeWorkspace.workspace_id,
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
        return;
      }
      setDeleteModalOpen(false);
      delete savedComparableRef.current[targetId];
      setWorkflows((prev) => {
        const remaining = prev.filter((w) => w.workflow_id !== targetId);
        if (remaining.length > 0) {
          setDraft(remaining[0]);
        } else {
          setDraft(null);
        }
        return remaining;
      });
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      setNotice(t("wfDeletedOk"));
    } finally {
      setBusy(false);
    }
  }, [activeWorkspace.workspace_id, draft, lang, t]);

  const handleUpsertByoConfig = useCallback(async () => {
    if (!byoName.trim() || !byoBaseUrl.trim() || !byoModel.trim()) {
      const msg = t("wfByoRequiredFieldsErr");
      setByoModalError(msg);
      setErrorMsg(msg);
      return;
    }
    setByoBusy(true);
    setByoModalError(null);
    setErrorMsg(null);
    try {
      const res = await dispatchWorkflowCmd("byo_model_config_upsert", {
        req: {
          config_id: byoEditId,
          name: byoName.trim(),
          provider_kind: byoProviderKind,
          base_url: byoBaseUrl.trim(),
          model: byoModel.trim(),
          api_key: byoApiKey.trim() ? byoApiKey.trim() : null,
          workspace_id: activeWorkspace.workspace_id,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        const msg = `${res.error?.code ?? "BYO_SAVE_FAILED"}: ${res.error?.message ?? t("v2OpFailed")}`;
        setByoModalError(msg);
        setErrorMsg(msg);
        return;
      }
      const savedCfg =
        res.data && typeof res.data === "object" && "config" in res.data
          ? (res.data as { config: ByoModelProviderConfigDto }).config
          : (res.data as ByoModelProviderConfigDto | null);
      if (savedCfg && savedCfg.config_id) {
        setByoConfigs((prev) => {
          const exists = prev.some((c) => c.config_id === savedCfg.config_id);
          return exists
            ? prev.map((c) => (c.config_id === savedCfg.config_id ? savedCfg : c))
            : [savedCfg, ...prev];
        });
      }
      setByoEditId(null);
      setByoName("");
      setByoBaseUrl("");
      setByoModel("");
      setByoApiKey("");
      setNotice(t("wfByoSavedOk", { name: savedCfg?.name ?? byoName.trim() }));
    } finally {
      setByoBusy(false);
    }
  }, [activeWorkspace.workspace_id, byoApiKey, byoBaseUrl, byoEditId, byoModel, byoName, byoProviderKind, t]);

  const handleTestByoConfig = useCallback(
    async (cfg: ByoModelProviderConfigDto) => {
      setByoTestingId(cfg.config_id);
      setByoModalError(null);
      try {
        const res = await dispatchWorkflowCmd("byo_model_config_test", {
          workspace_id: activeWorkspace.workspace_id,
          config_id: cfg.config_id,
        });
        if (res.ok && res.data && typeof res.data === "object") {
          const d = res.data as { ok?: boolean; latency_ms?: number; detail?: string; message?: string };
          const ok = d.ok !== false;
          const ms = Number(d.latency_ms ?? 0);
          const detail = d.detail || d.message || (ok ? "OK" : "FAIL");
          setByoTestById((prev) => ({ ...prev, [cfg.config_id]: { ok, detail, ms } }));
          if (ok) {
            setNotice(t("byoModelTestOkMsg", { name: cfg.name, ms }));
          } else {
            setByoModalError(t("byoModelTestFailMsg", { name: cfg.name, detail }));
          }
        } else {
          const detail = formatHumanErrorText(res.error, lang);
          setByoTestById((prev) => ({ ...prev, [cfg.config_id]: { ok: false, detail, ms: 0 } }));
          setByoModalError(t("byoModelTestFailMsg", { name: cfg.name, detail }));
        }
      } finally {
        setByoTestingId(null);
      }
    },
    [activeWorkspace.workspace_id, lang, t]
  );

  const handleDeleteByoConfig = useCallback(
    async (cfg: ByoModelProviderConfigDto) => {
      setByoBusy(true);
      setByoModalError(null);
      try {
        const res = await dispatchWorkflowCmd("byo_model_config_delete", {
          workspace_id: activeWorkspace.workspace_id,
          config_id: cfg.config_id,
        });
        setByoConfirmDeleteId(null);
        if (!res.ok) {
          setByoModalError(formatHumanErrorText(res.error, lang));
          return;
        }
        setByoConfigs((prev) => prev.filter((c) => c.config_id !== cfg.config_id));
        if (byoEditId === cfg.config_id) {
          setByoEditId(null);
          setByoName("");
          setByoBaseUrl("");
          setByoModel("");
          setByoApiKey("");
        }
        setNotice(t("byoModelDeleteOkMsg", { name: cfg.name }));
      } finally {
        setByoBusy(false);
      }
    },
    [activeWorkspace.workspace_id, byoEditId, lang, t]
  );

  const loadWorkflowTemplates = useCallback(
    async (queryStr = wfTemplatesQuery, primaryCat = wfTemplatesCat, forceSync = false) => {
      setWfTemplatesLoading(true);
      if (forceSync) setWfTemplatesSyncing(true);
      setWfTemplatesError(null);
      try {
        if (forceSync) {
          const [skillSyncRes] = await Promise.all([
            dispatchWorkflowCmd("skill_catalog_search", {
              query: null,
              category_id: null,
              kind: null,
              api_base_url: null,
              force_sync: true,
              page: 1,
              page_size: 1,
            }).catch(() => null),
            dispatchWorkflowCmd("catalog_industry_solutions_list", {
              api_base_url: null,
              industry_key: null,
              force_sync: true,
            }).catch(() => null),
          ]);
          const syncedTax = (skillSyncRes?.data as { taxonomy?: CatalogTaxonomyBundle } | undefined)
            ?.taxonomy;
          if (syncedTax) setWfDynamicTaxonomy(syncedTax);
        }
        const [res, orgRes] = await Promise.all([
          dispatchWorkflowCmd("workflow_templates_list", {
            query: queryStr.trim() || null,
            primary_category: primaryCat === "all" ? null : primaryCat,
          }),
          activeWorkspace.workspace_type === "organization"
            ? dispatchWorkflowCmd("fade_template_catalog_query", {
                workspace_id: activeWorkspace.workspace_id,
                resource_kind: "workflow_template",
                target_platform: null,
                direct_template_id: null,
              }).catch(() => null)
            : Promise.resolve(null),
        ]);
        if (!res.ok) {
          setWfTemplatesError(formatHumanErrorText(res.error, lang));
          setWfTemplates([]);
          return;
        }
        const payload = (res.data ?? {}) as {
          items?: WorkflowTemplateRecord[];
          sync_source?: string;
          taxonomy?: CatalogTaxonomyBundle;
        };
        if (payload.taxonomy) {
          setWfDynamicTaxonomy(payload.taxonomy);
        }
        setWfTemplates(Array.isArray(payload.items) ? payload.items : []);
        setWfTemplatesSyncSource(
          typeof payload.sync_source === "string" && payload.sync_source.trim()
            ? payload.sync_source.trim()
            : "builtin_seed"
        );
        if (orgRes?.ok && orgRes.data && typeof orgRes.data === "object") {
          const rawOrg = (orgRes.data as { org_templates?: Array<Record<string, unknown>> })
            .org_templates;
          if (Array.isArray(rawOrg)) {
            const mapped: WorkflowTemplateRecord[] = rawOrg
              .filter((r) => {
                const rk = String(r.resource_kind ?? "").toLowerCase();
                return rk.includes("workflow");
              })
              .map((r) => {
                const tid = String(r.template_id ?? "");
                return {
                  template_id: tid,
                  slug: typeof r.slug === "string" && r.slug.trim() ? r.slug : tid,
                  name: String(r.name ?? tid),
                  version: String(r.latest_version ?? "1.0.0"),
                  primary_category:
                    typeof r.primary_category === "string" ? r.primary_category : "automation-ops",
                  subcategory: typeof r.subcategory === "string" ? r.subcategory : "",
                  description: typeof r.summary === "string" ? r.summary : "",
                  tags: Array.isArray(r.tags) ? (r.tags as string[]) : [],
                  workflow_json: typeof r.workflow_json === "string" ? r.workflow_json : "{}",
                  scope: "channel" as const,
                };
              })
              .filter((r) => Boolean(r.template_id));
            setWfChannelTemplates(mapped);
          } else {
            setWfChannelTemplates([]);
          }
        } else {
          setWfChannelTemplates([]);
        }
      } finally {
        setWfTemplatesLoading(false);
        if (forceSync) setWfTemplatesSyncing(false);
      }
    },
    [
      activeWorkspace.workspace_id,
      activeWorkspace.workspace_type,
      lang,
      wfTemplatesCat,
      wfTemplatesQuery,
    ]
  );

  const handleInstantiateWorkflowTemplate = useCallback(
    async (tpl: WorkflowTemplateRecord) => {
      setInstantiatingTemplateId(tpl.template_id);
      setWfTemplatesError(null);
      setErrorMsg(null);
      setNotice(null);
      try {
        const res = await dispatchWorkflowCmd("workflow_template_instantiate", {
          workspace_id: activeWorkspace.workspace_id,
          template_id: tpl.template_id,
          project_dir: null,
        });
        if (!res.ok) {
          setWfTemplatesError(formatHumanErrorText(res.error, lang));
          return;
        }
        const created = unwrapWorkflowDefinition(res.data);
        if (created) {
          savedComparableRef.current[created.workflow_id] = serializeWorkflowComparable(created);
          setWorkflows((prev) => [
            created,
            ...prev.filter((w) => w.workflow_id !== created.workflow_id),
          ]);
          setDraft(created);
          setSelectedNodeId(created.nodes[0]?.node_id ?? null);
          setSelectedEdgeId(null);
          setNotice(t("wfTemplatesInstantiatedOk", { name: created.name || tpl.name }));
        } else {
          setNotice(t("wfTemplatesInstantiatedOk", { name: tpl.name }));
          await loadWorkspaceResources();
        }
        setTemplatesModalOpen(false);
      } finally {
        setInstantiatingTemplateId(null);
      }
    },
    [activeWorkspace.workspace_id, lang, loadWorkspaceResources, t]
  );

  const executeDeployRunner = useCallback(async () => {
    setRunnerBusy(true);
    setRunnerModalError(null);
    setErrorMsg(null);
    try {
      const parsedPort = runnerPort.trim() ? Number.parseInt(runnerPort.trim(), 10) : null;
      const res = await dispatchWorkflowCmd("workflow_runner_deploy", {
        req: {
          workspace_id: activeWorkspace.workspace_id,
          target_host_id: runnerHostId,
          host_port: Number.isFinite(parsedPort) && (parsedPort ?? 0) > 0 ? parsedPort : null,
          runner_name: runnerName.trim() ? runnerName.trim() : null,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        const msg = `${res.error?.code ?? "DEPLOY_FAILED"}: ${res.error?.message ?? t("v2OpFailed")}`;
        setRunnerRemoteConfirmOpen(false);
        setRunnerModalError(msg);
        setErrorMsg(msg);
        return;
      }
      const result = (res.data ?? {}) as WorkflowRunnerDeployResultDto;
      setRunnerResult(result);
      setRunnerRemoteConfirmOpen(false);
      setNotice(
        t("wfRunnerDeployOk", {
          host: result.target_host_id ?? result.target_host ?? runnerHostId,
          endpoint: result.endpoint_url ?? result.endpoint ?? "",
        })
      );
    } finally {
      setRunnerBusy(false);
    }
  }, [activeWorkspace.workspace_id, runnerHostId, runnerName, runnerPort, t]);

  const containerApps = useMemo(
    () => apps.filter((a) => !a.app_type || a.app_type === "container_service"),
    [apps]
  );
  const shortcutApps = useMemo(
    () => apps.filter((a) => a.app_type === "shortcut"),
    [apps]
  );
  const dataConnApps = useMemo(
    () => apps.filter((a) => a.app_type === "data_connection"),
    [apps]
  );
  const projectOutputApps = useMemo(
    () => apps.filter((a) => a.app_type === "project_output"),
    [apps]
  );
  const resolvedAgentChoices = useMemo(() => {
    const byId = new Map<string, string>();
    for (const ag of agentOptions) {
      const id = (ag.agent_id ?? ag.id ?? "").trim();
      if (id && !byId.has(id)) {
        byId.set(id, ag.display_name ?? ag.name ?? id);
      }
    }
    const defaults: Array<[string, string]> = [
      ["claude-code", "Claude Code"],
      ["codex", "Codex"],
      ["gemini-cli", "Gemini CLI"],
      ["opencode", "OpenCode"],
    ];
    for (const [id, label] of defaults) {
      if (!byId.has(id)) {
        byId.set(id, label);
      }
    }
    return Array.from(byId.entries()).map(([id, label]) => ({ id, label }));
  }, [agentOptions]);

  const validConnectionIdSet = useMemo(() => {
    const set = new Set<string>();
    for (const a of dataConnApps) set.add(a.app_id);
    for (const c of dataConnections) set.add(c.app_id);
    return set;
  }, [dataConnApps, dataConnections]);

  const validContainerIdSet = useMemo(() => {
    const set = new Set<string>();
    for (const a of containerApps) {
      set.add(a.app_id);
      if (a.bound_container_id) set.add(a.bound_container_id);
      if (boundContainerByAppId[a.app_id]) set.add(boundContainerByAppId[a.app_id]);
    }
    for (const cid of Object.values(boundContainerByAppId)) {
      if (cid) set.add(cid);
    }
    return set;
  }, [containerApps, boundContainerByAppId]);

  const validByoIdSet = useMemo(
    () => new Set<string>(byoConfigs.map((c) => c.config_id)),
    [byoConfigs]
  );

  const unboundNodes = useMemo(() => {
    if (!draft) return [];
    const items: Array<{
      node: WorkflowNodeDto;
      reason: string;
      missingKind: "connection" | "container" | "byo" | "agent";
    }> = [];
    for (const node of draft.nodes) {
      const cfg = node.config ?? {};
      if (node.kind === "app_data_connection") {
        const cid = String(cfg.connection_id ?? "").trim();
        const platHint = String(cfg.platform_id ?? "").trim();
        if (!cid || !validConnectionIdSet.has(cid)) {
          const hint = platHint || (cid && !cid.startsWith("fapp_") ? cid : "");
          items.push({
            node,
            reason: hint
              ? t("ux4WfUnboundNeedConnHint", { platform: hint })
              : t("ux4WfUnboundNeedConn"),
            missingKind: "connection",
          });
        }
      } else if (node.kind === "app_container" || node.kind === "container_action") {
        const cid = String(cfg.container_id ?? "").trim();
        const isSymbolicPlaceholder =
          validContainerIdSet.size === 0 &&
          /^(postgres|ragflow|redis|mysql|nginx|n8n|grafana)$/i.test(cid);
        if (
          !cid ||
          (validContainerIdSet.size > 0 && !validContainerIdSet.has(cid)) ||
          isSymbolicPlaceholder
        ) {
          items.push({
            node,
            reason: t("ux4WfUnboundNeedContainer"),
            missingKind: "container",
          });
        }
      } else if (node.kind === "byo_model_decision") {
        const byoId = String(cfg.byo_model_config_id ?? "").trim();
        if (!byoId || !validByoIdSet.has(byoId)) {
          items.push({
            node,
            reason: t("ux4WfUnboundNeedByo"),
            missingKind: "byo",
          });
        }
      } else if (node.kind === "agent" || node.kind === "agent_decision") {
        const agentId = String(cfg.agent_id ?? "").trim();
        const prompt = String(cfg.prompt ?? "").trim();
        if (!agentId || !prompt) {
          items.push({
            node,
            reason: t("ux4WfUnboundNeedAgent"),
            missingKind: "agent",
          });
        }
      }
    }
    return items;
  }, [draft, t, validByoIdSet, validConnectionIdSet, validContainerIdSet]);

  const handleCreateBlankWorkflow = () => {
    const fresh = createDraftWorkflow(
      activeWorkspace.workspace_id,
      t("wfNodeTriggerManual"),
      workflows.length
    );
    setDraft(fresh);
    setSelectedNodeId(fresh.nodes[0]?.node_id ?? null);
    setSelectedEdgeId(null);
    setActiveRun(null);
    setErrorMsg(null);
    setNotice(null);
  };

  const handleOpenTemplatesModal = () => {
    setTemplatesModalOpen(true);
    void loadWorkflowTemplates(wfTemplatesQuery, wfTemplatesCat, false);
  };

  return (
    <div className="mx-auto max-w-[1440px] space-y-4" data-testid="workflows-workbench">
      {/* Top Header & Workflow Actions Toolbar */}
      <Panel>
        <PanelHeader
          title={
            <div className="flex items-center gap-2">
              <Workflow className="h-4 w-4 text-accent" />
              <span>{t("wfTitle")}</span>
            </div>
          }
          desc={t("wfSubtitle")}
          action={
            <div className="flex flex-wrap items-center gap-2">
              {/* Group 1: Templates & Workspace */}
              <div
                data-testid="wf-toolbar-group-workspace"
                className="flex flex-wrap items-center gap-1.5"
              >
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-templates-open-btn"
                  onClick={handleOpenTemplatesModal}
                >
                  <Layers className="h-3.5 w-3.5" />
                  <span>{t("wfTemplatesOpenBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-create-btn"
                  onClick={handleCreateBlankWorkflow}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t("wfCreateBtn")}</span>
                </Button>
              </div>

              <span className="hidden h-5 w-px bg-ink-200 sm:inline-block" aria-hidden="true" />

              {/* Group 2: Active Workflow Validation / Save / Run */}
              <div
                data-testid="wf-toolbar-group-execution"
                className="flex flex-wrap items-center gap-1.5"
              >
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-validate-btn"
                  onClick={handleValidateDag}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{t("wfValidateBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-save-btn"
                  disabled={busy || !draft}
                  onClick={() => void handleSaveWorkflow()}
                >
                  <Save className="h-3.5 w-3.5" />
                  <span>{t("wfSaveBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="wf-run-btn"
                  disabled={busy || !draft}
                  onClick={() => void handleTriggerRun()}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>
                    {isSavedWorkflow && !isDirty
                      ? t("wfRunPublishedBtn")
                      : t("wfRunBtn")}
                  </span>
                </Button>
              </div>

              <span className="hidden h-5 w-px bg-ink-200 sm:inline-block" aria-hidden="true" />

              {/* Group 3: Secondary Tools */}
              <div
                data-testid="wf-toolbar-group-tools"
                className="flex flex-wrap items-center gap-1.5"
              >
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-byo-open-btn"
                  onClick={() => {
                    setByoModalError(null);
                    setByoModalOpen(true);
                  }}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{t("wfByoOpenBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-runner-deploy-open-btn"
                  onClick={() => {
                    setRunnerModalError(null);
                    setRunnerModalOpen(true);
                  }}
                >
                  <Rocket className="h-3.5 w-3.5" />
                  <span>{t("wfRunnerDeployOpenBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="danger"
                  data-testid="wf-delete-btn"
                  disabled={busy || !draft || !isSavedWorkflow}
                  onClick={() => setDeleteModalOpen(true)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>{t("wfDeleteBtn")}</span>
                </Button>
              </div>
            </div>
          }
        />

        <div className="grid gap-3 px-4 py-3 md:grid-cols-4">
          <Field label={t("shellGlobalWorkflows")}>
            <select
              data-testid="wf-select"
              value={draft?.workflow_id ?? ""}
              onChange={(e) => {
                const found = workflows.find((w) => w.workflow_id === e.target.value);
                if (found) {
                  setDraft(found);
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                  setErrorMsg(null);
                }
              }}
              className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            >
              {!draft && (
                <option value="">
                  {t("wfSelectEmptyOpt")}
                </option>
              )}
              {draft && !isSavedWorkflow && (
                <option value={draft.workflow_id}>
                  {`${draft.name || draft.workflow_id} (${t("wfUnsavedDraftLabel")})`}
                </option>
              )}
              {workflows.map((w) => (
                <option key={w.workflow_id} value={w.workflow_id}>
                  {w.name} ({w.workflow_id})
                </option>
              ))}
            </select>
          </Field>

          <Field label={t("wfNodeLabelField")}>
            <input
              data-testid="wf-name-input"
              type="text"
              value={draft?.name ?? ""}
              disabled={!draft}
              placeholder={t("wfNameEmptyPlaceholder")}
              onChange={(e) =>
                setDraft((prev) => (prev ? { ...prev, name: e.target.value } : prev))
              }
              className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs disabled:bg-ink-50"
            />
          </Field>

          <Field label={t("wfExecutionHostLabel")}>
            <select
              data-testid="wf-host-select"
              value={draft?.target_execution_host ?? "local"}
              disabled={!draft}
              onChange={(e) =>
                setDraft((prev) =>
                  prev ? { ...prev, target_execution_host: e.target.value } : prev
                )
              }
              className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs disabled:bg-ink-50"
            >
              <option value="local">{t("wfExecutionHostLocal")}</option>
              {servers.map((srv) => (
                <option key={srv.server_id} value={srv.server_id}>
                  {srv.name} ({srv.host})
                </option>
              ))}
            </select>
          </Field>

          <Field label={t("wfInspectorStatus")}>
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              <Badge tone="accent">{activeNodes.length} nodes</Badge>
              <Badge tone="neutral">{activeEdges.length} edges</Badge>
              {draft && !isSavedWorkflow && (
                <span data-testid="wf-unsaved-draft-badge">
                  <Badge tone="warn">{t("wfUnsavedDraftLabel")}</Badge>
                </span>
              )}
              {draft && isSavedWorkflow && isDirty && (
                <span data-testid="wf-unsaved-changes-badge">
                  <Badge tone="warn">{t("wfUnsavedChangesLabel")}</Badge>
                </span>
              )}
              {draft?.revision_id && (
                <span data-testid="wf-published-revision-badge">
                  <Badge tone="good">{draft.revision_id}</Badge>
                </span>
              )}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => void loadWorkspaceResources()}
                title={t("v2RefreshBtn")}
              >
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          </Field>
        </div>

        {!draft && (
          <div
            data-testid="wf-empty-workspace-hint"
            className="flex flex-wrap items-center justify-between gap-3 px-4 pb-3.5"
          >
            <div className="min-w-0 flex-1">
              <EmptyHint>{t("wfEmptyHint")}</EmptyHint>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="primary"
                data-testid="wf-empty-open-templates-btn"
                onClick={handleOpenTemplatesModal}
              >
                <Layers className="h-3.5 w-3.5" />
                <span>{t("ux4WfEmptyFromTemplatesBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="wf-empty-create-blank-btn"
                onClick={handleCreateBlankWorkflow}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("ux4WfEmptyCreateBlankBtn")}</span>
              </Button>
            </div>
          </div>
        )}

        {notice && (
          <div
            data-testid="wf-notice"
            className="mx-4 mb-3 flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" />
            <span>{notice}</span>
          </div>
        )}

        {errorMsg && (
          <div
            data-testid="wf-error"
            className="mx-4 mb-3 flex items-center gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-700" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}
      </Panel>

      {/* Main 3-Column Builder: Left Palette + Center React Flow Canvas + Right Inspector */}
      <div className="grid gap-4 lg:grid-cols-12">
        {/* Left Palette (3 cols) */}
        <Panel className="lg:col-span-3" data-testid="wf-palette">
          <PanelHeader title={t("wfPaletteTitle")} />
          <div className="max-h-[540px] space-y-4 overflow-y-auto p-3">
            {WORKFLOW_NODE_PALETTE_GROUPS.map((group) => (
              <div key={group.category} className="space-y-1.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-500">
                  {t(group.titleKey)}
                </div>
                <div className="space-y-1">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    return (
                      <button
                        key={item.kind}
                        type="button"
                        draggable
                        data-testid={`wf-palette-node-${item.kind}`}
                        onDragStart={(ev) => {
                          ev.dataTransfer.setData("application/x-wpmmcc-wf-kind", item.kind);
                          ev.dataTransfer.effectAllowed = "move";
                        }}
                        onClick={() => addNodeToCanvas(item.kind)}
                        className="flex w-full items-center gap-2 rounded-lg border border-ink-200 bg-white px-2.5 py-2 text-left text-xs font-medium text-ink-800 transition hover:border-accent hover:bg-accent-soft/40"
                      >
                        <span
                          className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border ${item.accentClass}`}
                        >
                          <Icon className="h-3.5 w-3.5" />
                        </span>
                        <span className="min-w-0 flex-1 truncate">{t(item.labelKey)}</span>
                        <Plus className="h-3.5 w-3.5 shrink-0 text-ink-400" />
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}

            {apps.length > 0 && (
              <div className="space-y-1.5 border-t border-ink-100 pt-3">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-500">
                  {t("wfPaletteApps")} ({apps.length})
                </div>
                <div className="space-y-1">
                  {apps.slice(0, 8).map((app) => {
                    const mappedKind: WorkflowNodeKind =
                      app.app_type === "shortcut"
                        ? "app_shortcut"
                        : app.app_type === "data_connection"
                          ? "app_data_connection"
                          : app.app_type === "project_output"
                            ? "app_project_output"
                            : "app_container";
                    const resolvedContainerId =
                      app.bound_container_id ?? boundContainerByAppId[app.app_id] ?? app.app_id;
                    const presetCfg: Record<string, unknown> =
                      mappedKind === "app_shortcut"
                        ? { shortcut_id: app.app_id, app_id: app.app_id }
                        : mappedKind === "app_data_connection"
                          ? { connection_id: app.app_id, app_id: app.app_id }
                          : mappedKind === "app_project_output"
                            ? { project_id: app.source_project_id ?? app.app_id, app_id: app.app_id }
                            : { container_id: resolvedContainerId, app_id: app.app_id, action: "status" };
                    return (
                      <button
                        key={app.app_id}
                        type="button"
                        data-testid={`wf-palette-app-${app.app_id}`}
                        onClick={() =>
                          addNodeToCanvas(mappedKind, undefined, undefined, {
                            label: app.name,
                            config: presetCfg,
                          })
                        }
                        className="flex w-full items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-emerald-50/50 px-2.5 py-1.5 text-left text-[11px] text-emerald-950 hover:bg-emerald-100/70"
                      >
                        <span className="truncate font-medium">{app.name}</span>
                        <Badge tone="good">
                          {app.app_type ?? "container_service"}
                        </Badge>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </Panel>

        {/* Center Interactive React Flow Canvas (6 cols) */}
        <div className="space-y-4 lg:col-span-6">
          {unboundNodes.length > 0 && (
            <div
              data-testid="wf-unbound-checklist"
              className="space-y-2.5 rounded-xl border border-amber-300 bg-amber-50/90 p-3.5 text-xs text-amber-950"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-semibold text-amber-950">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
                  <span>{t("ux4WfUnboundTitle", { count: unboundNodes.length })}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {unboundNodes.some((u) => u.missingKind === "connection") &&
                    validConnectionIdSet.size === 0 && (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="wf-unbound-open-connectors-btn"
                        onClick={() => navigateGlobalFromWorkflows("integrations")}
                      >
                        <Link2 className="h-3.5 w-3.5" />
                        <span>{t("ux4WfUnboundOpenConnectorsBtn")}</span>
                      </Button>
                    )}
                  {unboundNodes.some((u) => u.missingKind === "byo") &&
                    validByoIdSet.size === 0 && (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="wf-unbound-open-byo-btn"
                        onClick={() => {
                          setByoModalError(null);
                          setByoModalOpen(true);
                        }}
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        <span>{t("ux4WfUnboundOpenByoBtn")}</span>
                      </Button>
                    )}
                </div>
              </div>
              <p className="text-[11px] leading-relaxed text-amber-900">
                {t("ux4WfUnboundDesc")}
              </p>
              <div className="space-y-1.5">
                {unboundNodes.map((item) => {
                  const isFocused = selectedNodeId === item.node.node_id;
                  return (
                    <button
                      key={item.node.node_id}
                      type="button"
                      data-testid={`wf-unbound-item-${item.node.node_id}`}
                      onClick={() => {
                        setSelectedNodeId(item.node.node_id);
                        setSelectedEdgeId(null);
                      }}
                      className={`flex w-full flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left text-[11px] transition ${
                        isFocused
                          ? "border-amber-600 bg-white ring-1 ring-amber-500"
                          : "border-amber-200 bg-white/90 hover:border-amber-400 hover:bg-white"
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <span className="font-semibold text-ink-900">{item.node.label}</span>
                        <span className="ml-2 text-amber-800">{item.reason}</span>
                      </div>
                      <span className="shrink-0 font-semibold text-amber-900">
                        {t("ux4WfUnboundGotoBind")}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <Panel className="p-3">
            <WorkflowCanvas
              nodes={activeNodes}
              edges={activeEdges}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={selectedEdgeId}
              runLogsByNodeId={runLogsByNodeId}
              onChangeNodes={(nextNodes) =>
                setDraft((prev) =>
                  prev
                    ? {
                        ...prev,
                        nodes: nextNodes,
                        triggers: extractTriggersFromNodes(nextNodes),
                      }
                    : prev
                )
              }
              onChangeEdges={(nextEdges) =>
                setDraft((prev) =>
                  prev
                    ? {
                        ...prev,
                        edges: nextEdges,
                      }
                    : prev
                )
              }
              onSelectNode={setSelectedNodeId}
              onSelectEdge={setSelectedEdgeId}
              onDropAddNode={(kind, x, y) => addNodeToCanvas(kind, x, y)}
            />
          </Panel>

          {/* Live Run Inspector Drawer */}
          <Panel data-testid="wf-inspector">
            <PanelHeader
              title={
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-accent" />
                  <span>{t("wfInspectorTitle")}</span>
                </div>
              }
              action={
                activeRun && (
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid="wf-inspector-refresh-btn"
                      onClick={() => void handleRefreshRunStatus()}
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      <span>{t("wfInspectorRefreshBtn")}</span>
                    </Button>
                    {isActivePollStatus(activeRun.status) && (
                      <Button
                        size="sm"
                        variant="danger"
                        data-testid="wf-inspector-cancel-btn"
                        disabled={busy}
                        onClick={() => void handleCancelRun()}
                      >
                        <Square className="h-3.5 w-3.5" />
                        <span>
                          {activeRun.status === "cancel_pending_reconcile"
                            ? t("wfReconcileCancelBtn")
                            : t("wfInspectorCancelBtn")}
                        </span>
                      </Button>
                    )}
                  </div>
                )
              }
            />
            <div className="p-4 text-xs space-y-3">
              {!activeRun ? (
                <EmptyHint>{t("wfInspectorEmpty")}</EmptyHint>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-3 rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2">
                    <span>
                      <strong>{t("wfInspectorRunId")}:</strong>{" "}
                      <code className="font-mono">{activeRun.run_id}</code>
                    </span>
                    <Badge
                      tone={
                        activeRun.status === "succeeded"
                          ? "good"
                          : activeRun.status === "failed"
                            ? "danger"
                            : activeRun.status === "running"
                              ? "accent"
                              : "warn"
                      }
                    >
                      {t("wfInspectorStatus")}:{" "}
                      {activeRun.status === "cancelling"
                        ? t("wfStatusCancelling")
                        : activeRun.status === "cancel_pending_reconcile"
                          ? t("wfStatusCancelPendingReconcile")
                          : activeRun.status}
                    </Badge>
                    <span>
                      <strong>{t("wfInspectorTriggerKind")}:</strong> {activeRun.trigger_kind}
                    </span>
                    {(activeRun.revision_id || activeRun.definition_sha256) && (
                      <span
                        data-testid="wf-run-revision-meta"
                        className="font-mono text-[10px] text-ink-600"
                      >
                        {activeRun.revision_id ? `rev=${activeRun.revision_id}` : ""}
                        {activeRun.revision_id && activeRun.definition_sha256 ? " · " : ""}
                        {activeRun.definition_sha256
                          ? `sha256=${activeRun.definition_sha256.slice(0, 12)}`
                          : ""}
                      </span>
                    )}
                  </div>

                  {(activeRun.status === "cancelling" ||
                    activeRun.status === "cancel_pending_reconcile") && (
                    <div
                      data-testid="wf-run-cancel-honest-banner"
                      className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-[11px] text-amber-950"
                    >
                      {activeRun.status === "cancel_pending_reconcile"
                        ? t("wfCancelPendingReconcileBanner")
                        : t("wfCancellingBanner")}
                    </div>
                  )}

                  {activeRun.error_message && (
                    <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 font-mono text-[11px] text-rose-800">
                      {activeRun.error_code ? `${activeRun.error_code}: ` : ""}
                      {activeRun.error_message}
                    </div>
                  )}

                  <div className="space-y-2">
                    {activeRun.node_logs.map((log) => (
                      <div
                        key={log.node_id}
                        data-testid={`wf-run-node-log-${log.node_id}`}
                        className="rounded-xl border border-ink-200 bg-white p-3 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 font-mono text-xs font-semibold text-ink-900">
                            <span>{log.node_id}</span>
                            <Badge tone="neutral">{log.kind}</Badge>
                          </div>
                          <div className="flex items-center gap-2">
                            <Badge
                              tone={
                                log.status === "succeeded"
                                  ? "good"
                                  : log.status === "failed"
                                    ? "danger"
                                    : "warn"
                              }
                            >
                              {log.status}
                            </Badge>
                            <span className="font-mono text-[11px] text-ink-500">
                              {t("wfInspectorLatencyMs")}: {log.latency_ms}
                            </span>
                          </div>
                        </div>

                        {log.redacted_log && (
                          <div>
                            <div className="text-[11px] font-medium text-ink-500">
                              {t("wfInspectorLogs")}
                            </div>
                            <pre className="mt-1 max-h-28 overflow-auto rounded-lg bg-ink-950 p-2 font-mono text-[11px] text-emerald-200">
                              {log.redacted_log}
                            </pre>
                          </div>
                        )}

                        <div>
                          <div className="text-[11px] font-medium text-ink-500">
                            {t("wfInspectorOutput")}
                          </div>
                          <pre className="mt-1 max-h-32 overflow-auto rounded-lg border border-ink-200 bg-ink-50 p-2 font-mono text-[11px] text-ink-800">
                            {formatJsonSafe(log.output)}
                          </pre>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
                  <div className="space-y-2">
                    {runHistory.length > 0 && (
                      <div
                        data-testid="wf-run-history"
                        className="space-y-2 border-t border-ink-100 pt-3"
                      >
                        <div className="text-[11px] font-semibold text-ink-600">
                          {t("wfRunHistoryCountTitle", { count: runHistory.length })}
                        </div>
                        <div className="space-y-1.5">
                          {runHistory.map((runItem) => (
                            <button
                              key={runItem.run_id}
                              type="button"
                              data-testid={`wf-run-history-item-${runItem.run_id}`}
                              onClick={() => setActiveRun(runItem)}
                              className={`flex w-full flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left text-[11px] transition ${
                                activeRun?.run_id === runItem.run_id
                                  ? "border-accent bg-accent-soft/40"
                                  : "border-ink-200 bg-white hover:bg-ink-50"
                              }`}
                            >
                              <div className="flex flex-wrap items-center gap-2 font-mono">
                                <span className="font-semibold text-ink-900">{runItem.run_id}</span>
                                {runItem.revision_id && (
                                  <span className="text-ink-500">{runItem.revision_id}</span>
                                )}
                                {runItem.definition_sha256 && (
                                  <span className="text-ink-400">
                                    {runItem.definition_sha256.slice(0, 8)}
                                  </span>
                                )}
                              </div>
                              <Badge
                                tone={
                                  runItem.status === "succeeded"
                                    ? "good"
                                    : runItem.status === "failed"
                                      ? "danger"
                                      : "warn"
                                }
                              >
                                {runItem.status}
                              </Badge>
                            </button>
                          ))}
                        </div>
                        {runsHasMore && (
                          <div className="pt-1">
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid="wf-run-history-load-more-btn"
                              disabled={loadingMoreRuns}
                              onClick={() => void handleLoadMoreRunHistory()}
                            >
                              <span>
                                {loadingMoreRuns
                                  ? t("wfLoadingMoreRunsBtn")
                                  : t("wfLoadMoreRunsBtn")}
                              </span>
                            </Button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
            </div>
          </Panel>
        </div>

        {/* Right Node / Edge Inspector Panel (3 cols) */}
        <Panel className="lg:col-span-3" data-testid="wf-node-inspector">
          <PanelHeader title={t("wfNodeConfigTitle")} />
          <div className="max-h-[700px] space-y-3 overflow-y-auto p-3 text-xs">
            {selectedNode ? (
              <>
                <div className="flex items-center justify-between gap-2">
                  <Badge tone="accent">{selectedNode.kind}</Badge>
                  <Button
                    size="sm"
                    variant="danger"
                    data-testid="wf-remove-selected-node-btn"
                    onClick={removeSelectedNode}
                  >
                    <Trash2 className="h-3 w-3" />
                  </Button>
                </div>

                <Field label={t("wfNodeLabelField")}>
                  <input
                    data-testid="wf-inspector-node-label"
                    type="text"
                    value={selectedNode.label}
                    onChange={(e) =>
                      updateSelectedNode((n) => ({ ...n, label: e.target.value }))
                    }
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                  />
                </Field>

                <div className="grid grid-cols-2 gap-2">
                  <Field label={t("wfNodeTimeoutLabel")}>
                    <input
                      type="number"
                      min={1}
                      value={selectedNode.timeout_secs ?? 60}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({
                          ...n,
                          timeout_secs: Number.parseInt(e.target.value, 10) || 60,
                        }))
                      }
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                  <Field label={t("wfNodeRetryLabel")}>
                    <input
                      type="number"
                      min={0}
                      value={selectedNode.retry_count ?? 0}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({
                          ...n,
                          retry_count: Math.max(0, Number.parseInt(e.target.value, 10) || 0),
                        }))
                      }
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                </div>

                {selectedNode.kind === "trigger_cron" && (
                  <Field label={t("wfNodeCronLabel")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.cron_expr ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ cron_expr: e.target.value })}
                      placeholder="*/15 * * * *"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "trigger_webhook" && (
                  <Field label={t("wfNodeWebhookPathLabel")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.webhook_path ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ webhook_path: e.target.value })}
                      placeholder="/hooks/orders"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {(selectedNode.kind === "app_container" || selectedNode.kind === "container_action") && (
                  <>
                    <Field label={t("wfNodeAppContainer")}>
                      <select
                        value={String(selectedNode.config.container_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ container_id: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">--</option>
                        {containerApps.map((a) => {
                          const cid = a.bound_container_id ?? boundContainerByAppId[a.app_id] ?? a.app_id;
                          return (
                            <option key={a.app_id} value={cid}>
                              {a.name} ({cid})
                            </option>
                          );
                        })}
                      </select>
                    </Field>
                    <Field label={t("wfNodeContainerAction")}>
                      <select
                        value={String(selectedNode.config.action ?? "status")}
                        onChange={(e) => updateSelectedNodeConfig({ action: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="status">status</option>
                        <option value="start">start</option>
                        <option value="stop">stop</option>
                        <option value="restart">restart</option>
                        <option value="inspect">inspect</option>
                      </select>
                    </Field>
                  </>
                )}

                {selectedNode.kind === "app_shortcut" && (
                  <Field label={t("wfNodeAppShortcut")}>
                    <select
                      value={String(selectedNode.config.shortcut_id ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ shortcut_id: e.target.value })}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="">--</option>
                      {shortcutApps.map((a) => (
                        <option key={a.app_id} value={a.app_id}>
                          {a.name} ({a.app_id})
                        </option>
                      ))}
                    </select>
                  </Field>
                )}

                {selectedNode.kind === "app_data_connection" && (
                  <>
                    <Field label={t("wfNodeAppDataConnection")}>
                      <select
                        value={String(selectedNode.config.connection_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ connection_id: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">--</option>
                        {dataConnApps.map((a) => (
                          <option key={a.app_id} value={a.app_id}>
                            {a.name} ({a.app_id})
                          </option>
                        ))}
                        {dataConnections
                          .filter((c) => !dataConnApps.some((a) => a.app_id === c.app_id))
                          .map((c) => (
                            <option key={c.app_id} value={c.app_id}>
                              {c.name ?? c.platform_id ?? c.app_id}
                            </option>
                          ))}
                      </select>
                    </Field>
                    <Field label={t("dataConnGrantAllowedToolsLabel")}>
                      <input
                        type="text"
                        value={String(selectedNode.config.tool_name ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ tool_name: e.target.value })}
                        placeholder="list_issues"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </>
                )}

                {selectedNode.kind === "app_project_output" && (
                  <>
                    <Field label={t("wfNodeAppProjectOutput")}>
                      <select
                        value={String(selectedNode.config.project_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ project_id: e.target.value })}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">--</option>
                        {projectOutputApps.map((a) => (
                          <option key={a.app_id} value={a.source_project_id ?? a.app_id}>
                            {a.name} ({a.app_id})
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label={t("wfNodeWebhookPathLabel")}>
                      <input
                        type="text"
                        value={String(selectedNode.config.output_path ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ output_path: e.target.value })}
                        placeholder="dist/report.json"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </>
                )}

                {(selectedNode.kind === "agent" || selectedNode.kind === "agent_decision") && (
                  <Field label={t("v2AgentTargetSelectLabel")}>
                    <select
                      data-testid="wf-inspector-agent-select"
                      value={String(selectedNode.config.agent_id ?? "claude-code")}
                      onChange={(e) => updateSelectedNodeConfig({ agent_id: e.target.value })}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      {resolvedAgentChoices.map((ag) => (
                        <option key={ag.id} value={ag.id}>
                          {ag.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                )}

                {selectedNode.kind === "byo_model_decision" && (
                  <Field label={t("wfNodeByoConfigLabel")}>
                    <select
                      data-testid="wf-inspector-byo-select"
                      value={String(selectedNode.config.byo_model_config_id ?? "")}
                      onChange={(e) =>
                        updateSelectedNodeConfig({ byo_model_config_id: e.target.value })
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="">--</option>
                      {byoConfigs.map((cfg) => (
                        <option key={cfg.config_id} value={cfg.config_id}>
                          {cfg.name} ({cfg.provider_kind}: {cfg.model})
                        </option>
                      ))}
                    </select>
                  </Field>
                )}

                {(selectedNode.kind === "agent" ||
                  selectedNode.kind === "agent_decision" ||
                  selectedNode.kind === "byo_model_decision") && (
                  <Field label={t("wfNodePromptLabel")}>
                    <textarea
                      rows={3}
                      data-testid="wf-inspector-prompt"
                      value={String(selectedNode.config.prompt ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ prompt: e.target.value })}
                      className="w-full rounded-lg border border-ink-200 p-2 font-mono text-xs"
                    />
                  </Field>
                )}

                {(selectedNode.kind === "agent_decision" ||
                  selectedNode.kind === "byo_model_decision") && (
                  <>
                    <Field label={t("wfNodeJsonSchemaLabel")}>
                      <textarea
                        rows={4}
                        data-testid="wf-inspector-json-schema"
                        value={nodeSchemaRaw}
                        onChange={(e) => {
                          setNodeSchemaRaw(e.target.value);
                          try {
                            const parsed = JSON.parse(e.target.value);
                            updateSelectedNodeConfig({ output_schema: parsed });
                          } catch {
                            // Keep editing buffer until valid JSON
                          }
                        }}
                        className="w-full rounded-lg border border-ink-200 p-2 font-mono text-[11px]"
                      />
                    </Field>
                    <Field label={t("wfEdgeConditionLabel")}>
                      <input
                        type="text"
                        value={
                          Array.isArray(selectedNode.config.route_keys)
                            ? selectedNode.config.route_keys.join(",")
                            : "approve,reject"
                        }
                        onChange={(e) =>
                          updateSelectedNodeConfig({
                            route_keys: e.target.value
                              .split(",")
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="approve,reject"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </>
                )}

                {selectedNode.kind === "condition" && (
                  <Field label={t("wfNodeConditionExprLabel")}>
                    <input
                      type="text"
                      data-testid="wf-inspector-condition-expr"
                      value={String(selectedNode.config.expression ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ expression: e.target.value })}
                      placeholder="nodes.step1.output.ok == true"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "n8n" && (
                  <Field label={t("wfNodeN8n")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.webhook_url ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ webhook_url: e.target.value })}
                      placeholder="http://127.0.0.1:5678/webhook/..."
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "node_red" && (
                  <Field label={t("wfNodeNodeRed")}>
                    <input
                      type="text"
                      value={String(selectedNode.config.endpoint_url ?? "")}
                      onChange={(e) => updateSelectedNodeConfig({ endpoint_url: e.target.value })}
                      placeholder="http://127.0.0.1:1880/flow/..."
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {selectedNode.kind === "skill" && (
                  <>
                    <Field label={t("wfSkillSelectLabel")}>
                      <select
                        data-testid="wf-inspector-skill-select"
                        value={
                          availableSkills.some(
                            (sk) => sk.id === String(selectedNode.config.skill_id ?? "")
                          )
                            ? String(selectedNode.config.skill_id ?? "")
                            : "__custom__"
                        }
                        onChange={(e) => {
                          if (e.target.value !== "__custom__") {
                            updateSelectedNodeConfig({ skill_id: e.target.value });
                          }
                        }}
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        {availableSkills.map((sk) => (
                          <option key={sk.id} value={sk.id}>
                            {sk.label}
                          </option>
                        ))}
                        <option value="__custom__">{t("wfSkillCustomOption")}</option>
                      </select>
                    </Field>
                    <Field label={t("wfSkillCustomIdLabel")}>
                      <input
                        type="text"
                        data-testid="wf-inspector-skill-id-input"
                        value={String(selectedNode.config.skill_id ?? "")}
                        onChange={(e) => updateSelectedNodeConfig({ skill_id: e.target.value })}
                        placeholder="wpmmcc-workflow"
                        className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("wfSkillByoModelLabel")}>
                      <select
                        data-testid="wf-inspector-skill-byo-select"
                        value={String(selectedNode.config.byo_model_id ?? "")}
                        onChange={(e) =>
                          updateSelectedNodeConfig({
                            byo_model_id: e.target.value || null,
                          })
                        }
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="">{t("wfSkillByoModelNoneOpt")}</option>
                        {byoConfigs.map((cfg) => (
                          <option key={cfg.config_id} value={cfg.config_id}>
                            {cfg.name} ({cfg.provider_kind}: {cfg.model})
                          </option>
                        ))}
                      </select>
                    </Field>
                  </>
                )}

                <Field label="JSON Config">
                  <textarea
                    rows={4}
                    value={nodeConfigRaw}
                    onChange={(e) => {
                      setNodeConfigRaw(e.target.value);
                      try {
                        const parsed = JSON.parse(e.target.value);
                        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                          updateSelectedNode((n) => ({
                            ...n,
                            config: parsed as Record<string, unknown>,
                          }));
                        }
                      } catch {
                        // Keep typing
                      }
                    }}
                    className="w-full rounded-lg border border-ink-200 p-2 font-mono text-[11px]"
                  />
                </Field>
              </>
            ) : selectedEdge ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <Badge tone="accent">{selectedEdge.source} -&gt; {selectedEdge.target}</Badge>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={removeSelectedEdge}
                  >
                    <Trash2 className="h-3 w-3" />
                  </Button>
                </div>
                <Field label={t("wfEdgeConditionLabel")}>
                  <input
                    type="text"
                    value={selectedEdge.condition_expr ?? ""}
                    onChange={(e) =>
                      setDraft((prev) =>
                        prev
                          ? {
                              ...prev,
                              edges: prev.edges.map((ed) =>
                                ed.edge_id === selectedEdge.edge_id
                                  ? { ...ed, condition_expr: e.target.value || null }
                                  : ed
                              ),
                            }
                          : prev
                      )
                    }
                    placeholder="approve"
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            ) : (
              <div data-testid="wf-node-inspector-empty">
                <EmptyHint>
                  {t("wfNodeInspectorEmptyHint")}
                </EmptyHint>
              </div>
            )}
          </div>
        </Panel>
      </div>

      {/* F05: Unsaved changes Run choice modal */}
      {runUnsavedPromptOpen && draft && (
        <div
          data-testid="wf-run-unsaved-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/50 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-md space-y-4 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="space-y-1">
              <h3 className="text-sm font-bold text-ink-900">
                {isSavedWorkflow
                  ? t("wfUnsavedModalTitle")
                  : t("wfUnsavedDraftModalTitle")}
              </h3>
              <p className="text-ink-600">
                {isSavedWorkflow
                  ? t("wfUnsavedModalDesc")
                  : t("wfUnsavedDraftModalDesc")}
              </p>
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setRunUnsavedPromptOpen(false)}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              {isSavedWorkflow && (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-run-published-only-btn"
                  disabled={busy}
                  onClick={() => void handleRunPublishedOnly()}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t("wfRunSavedOnlyBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                data-testid="wf-run-save-and-run-btn"
                disabled={busy}
                onClick={() => void handleSaveAndRun()}
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("wfSaveAndRunBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Workflow Confirmation (L3HumanOnly) */}
      <ConfirmL3Modal
        open={deleteModalOpen && draft !== null}
        title={t("wfDeleteConfirmTitle", { name: draft?.name || draft?.workflow_id || "" })}
        description={t("wfDeleteConfirmDesc")}
        targetSummary={`${draft?.workflow_id ?? ""} (${activeWorkspace.workspace_id})`}
        confirmLabel={t("wfDeleteBtn")}
        danger
        busy={busy}
        onCancel={() => setDeleteModalOpen(false)}
        onConfirm={() => void handleConfirmDeleteWorkflow()}
      />

      {/* BYO Model Config Modal (Zero Official Model / Zero Defaults / Vault-Only Key) */}
      {byoModalOpen && (
        <div
          data-testid="wf-byo-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
        >
          <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2">
                <Cpu className="h-5 w-5 text-accent" />
                <h3 className="text-base font-bold text-slate-900">{t("wfByoModalTitle")}</h3>
              </div>
              <button
                type="button"
                onClick={() => {
                  setByoModalError(null);
                  setByoModalOpen(false);
                }}
                aria-label={t("close")}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {byoModalError && (
              <div
                role="alert"
                data-testid="wf-byo-modal-error"
                className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 break-words"
              >
                {byoModalError}
              </div>
            )}

            <div
              data-testid="wf-byo-zero-builtin-notice"
              className="rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950"
            >
              {t("wfByoZeroBuiltinNotice")}
            </div>

            <div className="space-y-2">
              {byoConfigs.length === 0 ? (
                <EmptyHint>{t("wfByoEmptyHint")}</EmptyHint>
              ) : (
                byoConfigs.map((cfg) => {
                  const testRes = byoTestById[cfg.config_id];
                  const isTesting = byoTestingId === cfg.config_id;
                  const confirmingDel = byoConfirmDeleteId === cfg.config_id;
                  return (
                    <div
                      key={cfg.config_id}
                      data-testid={`wf-byo-item-${cfg.config_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-ink-50/60 px-3 py-2 text-xs hover:border-accent"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setByoEditId(cfg.config_id);
                          setByoName(cfg.name);
                          setByoProviderKind(
                            cfg.provider_kind === "anthropic" ? "anthropic" : "openai"
                          );
                          setByoBaseUrl(cfg.base_url);
                          setByoModel(cfg.model);
                          setByoApiKey("");
                        }}
                        className="min-w-0 flex-1 text-left"
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-ink-900">{cfg.name}</span>
                          {cfg.api_key_configured && (
                            <Badge tone="good">{t("wfByoApiKeyConfiguredBadge")}</Badge>
                          )}
                          {testRes && (
                            <Badge tone={testRes.ok ? "good" : "warn"}>
                              {testRes.ok ? `OK (${testRes.ms}ms)` : "FAIL"}
                            </Badge>
                          )}
                        </div>
                        <div className="truncate font-mono text-[11px] text-ink-500">
                          {cfg.provider_kind} · {cfg.model} · {cfg.base_url}
                        </div>
                      </button>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`wf-byo-test-btn-${cfg.config_id}`}
                          disabled={byoBusy || isTesting}
                          onClick={() => void handleTestByoConfig(cfg)}
                        >
                          <Activity className={`h-3 w-3 ${isTesting ? "animate-pulse" : ""}`} />
                          <span>{isTesting ? t("byoModelTestingBtn") : t("byoModelTestBtn")}</span>
                        </Button>
                        {confirmingDel ? (
                          <>
                            <Button
                              size="sm"
                              variant="danger"
                              data-testid={`wf-byo-delete-confirm-btn-${cfg.config_id}`}
                              disabled={byoBusy}
                              onClick={() => void handleDeleteByoConfig(cfg)}
                            >
                              <span>{t("byoModelDeleteConfirmBtn")}</span>
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => setByoConfirmDeleteId(null)}
                            >
                              <span>{t("cancelBtn")}</span>
                            </Button>
                          </>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`wf-byo-delete-btn-${cfg.config_id}`}
                            disabled={byoBusy}
                            onClick={() => setByoConfirmDeleteId(cfg.config_id)}
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>{t("byoModelDeleteBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            <div className="grid gap-3 border-t border-ink-100 pt-3 md:grid-cols-2">
              <Field label={t("wfByoNameLabel")}>
                <input
                  data-testid="wf-byo-name-input"
                  type="text"
                  value={byoName}
                  onChange={(e) => setByoName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("wfByoProviderKindLabel")}>
                <select
                  data-testid="wf-byo-provider-select"
                  value={byoProviderKind}
                  onChange={(e) =>
                    setByoProviderKind(e.target.value === "anthropic" ? "anthropic" : "openai")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="openai">{t("wfByoProviderOpenAi")}</option>
                  <option value="anthropic">{t("wfByoProviderAnthropic")}</option>
                </select>
              </Field>
              <Field label={t("wfByoBaseUrlLabel")}>
                <input
                  data-testid="wf-byo-baseurl-input"
                  type="url"
                  value={byoBaseUrl}
                  onChange={(e) => setByoBaseUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("wfByoModelLabel")}>
                <input
                  data-testid="wf-byo-model-input"
                  type="text"
                  value={byoModel}
                  onChange={(e) => setByoModel(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-2">
                <Field label={t("wfByoApiKeyLabel")}>
                  <input
                    data-testid="wf-byo-apikey-input"
                    type="password"
                    value={byoApiKey}
                    onChange={(e) => setByoApiKey(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  setByoModalError(null);
                  setByoModalOpen(false);
                }}
              >
                {t("close")}
              </Button>
              <Button
                size="sm"
                data-testid="wf-byo-save-btn"
                disabled={byoBusy}
                onClick={() => void handleUpsertByoConfig()}
              >
                <Save className="h-3.5 w-3.5" />
                <span>{t("wfByoSaveBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Official Workflow Templates Library Modal */}
      {templatesModalOpen && (() => {
        const syncBadge = resolveTemplateSyncSourceBadge(wfTemplatesSyncSource);
        return (
          <div
            data-testid="wf-templates-modal"
            className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-sm"
            role="dialog"
            aria-modal="true"
          >
            <div className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
              <div className="flex items-start justify-between gap-3 border-b border-ink-100 px-5 py-4">
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Layers className="h-4 w-4 text-accent" />
                    <h3 className="text-sm font-bold text-ink-900">
                      {t("wfTemplatesModalTitle")}
                    </h3>
                    {wfTemplatesSyncSource && (
                      <span data-testid="wf-templates-sync-source-badge">
                        <Badge tone={syncBadge.tone}>{t(syncBadge.labelKey)}</Badge>
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-ink-500">{t("wfTemplatesModalDesc")}</p>
                </div>
                <button
                  type="button"
                  aria-label={t("close")}
                  onClick={() => setTemplatesModalOpen(false)}
                  className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 bg-ink-50/50 px-5 py-3 text-xs">
                <div className="relative min-w-[200px] flex-1">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
                  <input
                    type="text"
                    data-testid="wf-templates-search-input"
                    aria-label={t("wfTemplatesSearchPlaceholder")}
                    value={wfTemplatesQuery}
                    onChange={(e) => setWfTemplatesQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        void loadWorkflowTemplates(wfTemplatesQuery, wfTemplatesCat, false);
                      }
                    }}
                    placeholder={t("wfTemplatesSearchPlaceholder")}
                    className="w-full rounded-lg border border-ink-200 bg-white py-1.5 pl-8 pr-3 text-xs"
                  />
                </div>
                <select
                  data-testid="wf-templates-category-select"
                  aria-label={t("wfTemplatesAllCats")}
                  value={wfTemplatesCat}
                  onChange={(e) => {
                    const next = e.target.value;
                    setWfTemplatesCat(next);
                    setWfTemplatesSubCat("all");
                    void loadWorkflowTemplates(wfTemplatesQuery, next, false);
                  }}
                  className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="all">{t("wfTemplatesAllCats")}</option>
                  {wfTaxonomyGroups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.label}
                    </option>
                  ))}
                </select>
                {wfTemplatesCat !== "all" && (
                  <select
                    data-testid="wf-templates-subcategory-select"
                    aria-label={t("wfTemplatesAllSubCats")}
                    value={wfTemplatesSubCat}
                    onChange={(e) => setWfTemplatesSubCat(e.target.value)}
                    className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="all">{t("wfTemplatesAllSubCats")}</option>
                    {wfSelectedL1Subcategories.map((sub) => (
                      <option key={sub.id} value={sub.id}>
                        {sub.label}
                      </option>
                    ))}
                  </select>
                )}
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="wf-templates-sync-btn"
                  disabled={wfTemplatesLoading || wfTemplatesSyncing}
                  onClick={() => void loadWorkflowTemplates(wfTemplatesQuery, wfTemplatesCat, true)}
                >
                  <CloudDownload
                    className={`h-3.5 w-3.5 ${wfTemplatesSyncing ? "animate-pulse" : ""}`}
                  />
                  <span>
                    {wfTemplatesSyncing
                      ? t("ux4WfTemplatesSyncingBtn")
                      : t("ux4WfTemplatesSyncBtn")}
                  </span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={wfTemplatesLoading}
                  onClick={() => void loadWorkflowTemplates(wfTemplatesQuery, wfTemplatesCat, false)}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${wfTemplatesLoading ? "animate-spin" : ""}`} />
                  <span>{t("v2RefreshBtn")}</span>
                </Button>
              </div>

              <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-5 text-xs">
                {wfTemplatesError && (
                  <div
                    role="alert"
                    className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-800"
                  >
                    {wfTemplatesError}
                  </div>
                )}
                {combinedWorkflowTemplates.length === 0 ? (
                  <EmptyHint>{t("wfTemplatesEmpty")}</EmptyHint>
                ) : (
                  <div className="grid gap-3 md:grid-cols-2">
                    {combinedWorkflowTemplates.map((tpl) => {
                      const isBusy = instantiatingTemplateId === tpl.template_id;
                      const tplScope: "official" | "channel" =
                        tpl.scope === "channel" ? "channel" : "official";
                      const catLabels = resolveDynamicCategoryLabels(
                        tpl.primary_category,
                        tpl.subcategory,
                        wfDynamicTaxonomy,
                        lang,
                        t
                      );
                      const displayTitle =
                        lang === "en" && tpl.title_en?.trim() ? tpl.title_en.trim() : tpl.name;
                      const rawDesc = tpl.description?.trim() ?? "";
                      const safeDesc =
                        rawDesc && (lang === "zh" || !CJK_DETECT_RE.test(rawDesc)) ? rawDesc : "";
                      const isPreviewOpen = Boolean(expandedTemplatePreview[tpl.template_id]);
                      const preview = isPreviewOpen
                        ? parseWorkflowTemplatePreview(tpl.workflow_json)
                        : null;
                      const bindings =
                        Array.isArray(tpl.required_bindings) && tpl.required_bindings.length > 0
                          ? tpl.required_bindings
                          : preview?.inferredBindings ?? [];
                      const rawMd = tpl.description_md?.trim() ?? "";
                      const mdLines = rawMd
                        ? rawMd
                            .split(/\r?\n/)
                            .map((l) => l.trim())
                            .filter((l) => Boolean(l) && (lang === "zh" || !CJK_DETECT_RE.test(l)))
                        : [];
                      return (
                        <div
                          key={`${tplScope}-${tpl.template_id}`}
                          data-testid={`wf-template-card-${tpl.template_id}`}
                          className="flex flex-col justify-between gap-3 rounded-xl border border-ink-200 bg-white p-3.5"
                        >
                          <div className="space-y-2">
                            <div className="flex items-start justify-between gap-2">
                              <span className="font-semibold text-ink-900">{displayTitle}</span>
                              <div className="flex shrink-0 flex-wrap items-center gap-1">
                                <Badge tone={tplScope === "channel" ? "warn" : "good"}>
                                  {tplScope === "channel"
                                    ? t("wfTemplatesScopeChannelBadge")
                                    : t("wfTemplatesScopeOfficialBadge")}
                                </Badge>
                                <Badge tone="accent">
                                  {catLabels.subLabel
                                    ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
                                    : catLabels.primaryLabel}
                                </Badge>
                                {tpl.version && <Badge tone="neutral">{`v${tpl.version}`}</Badge>}
                              </div>
                            </div>
                            {safeDesc && (
                              <p className="line-clamp-2 text-[11px] leading-relaxed text-ink-600">
                                {safeDesc}
                              </p>
                            )}
                            {Array.isArray(tpl.tags) && tpl.tags.length > 0 && (
                              <div className="flex flex-wrap gap-1">
                                {tpl.tags.slice(0, 5).map((tag) => (
                                  <span
                                    key={tag}
                                    className="rounded-full bg-ink-100 px-2 py-0.5 font-mono text-[10px] text-ink-600"
                                  >
                                    {tag}
                                  </span>
                                ))}
                              </div>
                            )}

                            {isPreviewOpen && preview && (
                              <div
                                data-testid={`wf-template-preview-panel-${tpl.template_id}`}
                                className="space-y-2.5 rounded-xl border border-ink-200 bg-ink-50/70 p-3 text-[11px]"
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-semibold text-ink-700">
                                    {`${t("ux4WfTemplatesTriggerLabel")}:`}
                                  </span>
                                  <Badge tone="accent">
                                    {t(getNodeMeta(preview.triggerKind).labelKey)}
                                  </Badge>
                                </div>

                                {preview.steps.length > 0 && (
                                  <div className="space-y-1">
                                    <div className="font-semibold text-ink-700">
                                      {t("ux4WfTemplatesStepsLabel", {
                                        count: preview.steps.length,
                                      })}
                                    </div>
                                    <div className="flex flex-wrap items-center gap-1">
                                      {preview.steps.map((step, sIdx) => {
                                        const stepTitle =
                                          lang === "en" && CJK_DETECT_RE.test(step.label)
                                            ? t(getNodeMeta(step.kind).labelKey)
                                            : step.label;
                                        return (
                                          <div
                                            key={`${tpl.template_id}-${step.node_id}`}
                                            className="inline-flex items-center gap-1"
                                          >
                                            <span className="rounded-md border border-ink-200 bg-white px-2 py-0.5 text-[10px] font-medium text-ink-800">
                                              {`${sIdx + 1}. ${stepTitle}`}
                                            </span>
                                            {sIdx < preview.steps.length - 1 && (
                                              <ArrowRight className="h-3 w-3 text-ink-400" />
                                            )}
                                          </div>
                                        );
                                      })}
                                    </div>
                                  </div>
                                )}

                                {mdLines.length > 0 && (
                                  <div className="space-y-1 border-t border-ink-200/70 pt-2 text-[11px] text-ink-600">
                                    {mdLines.map((line, idx) => (
                                      <p key={`tpl-md-${idx}`} className="leading-relaxed">
                                        {line.replace(/^#+\s*/, "").replace(/\*\*/g, "").replace(/`/g, "")}
                                      </p>
                                    ))}
                                  </div>
                                )}

                                <div className="space-y-1 border-t border-ink-200/70 pt-2">
                                  <div className="font-semibold text-ink-700">
                                    {t("ux4WfTemplatesBindingsLabel")}
                                  </div>
                                  {bindings.length > 0 ? (
                                    <div className="flex flex-wrap gap-1">
                                      {bindings.map((b) => (
                                        <span
                                          key={b}
                                          className="rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[10px] text-amber-900"
                                        >
                                          {b}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    <p className="text-[10px] text-ink-500">
                                      {t("ux4WfTemplatesNoBindingsHint")}
                                    </p>
                                  )}
                                </div>
                              </div>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-2 border-t border-ink-100 pt-2.5">
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`wf-template-preview-btn-${tpl.template_id}`}
                              aria-expanded={isPreviewOpen}
                              onClick={() =>
                                setExpandedTemplatePreview((prev) => ({
                                  ...prev,
                                  [tpl.template_id]: !prev[tpl.template_id],
                                }))
                              }
                              className="flex-1 justify-center"
                            >
                              {isPreviewOpen ? (
                                <ChevronUp className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronDown className="h-3.5 w-3.5" />
                              )}
                              <span>
                                {isPreviewOpen
                                  ? t("ux4WfTemplatesHidePreviewBtn")
                                  : t("ux4WfTemplatesPreviewBtn")}
                              </span>
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              data-testid={`workflow-tpl-feedback-btn-${tpl.template_id}`}
                              onClick={() =>
                                setWfDetailDrawerPayload({
                                  kind: "workflow_tpl",
                                  data: {
                                    template_id: tpl.template_id,
                                    name: displayTitle,
                                    title_en: tpl.title_en,
                                    version: tpl.version,
                                    primary_category: tpl.primary_category,
                                    subcategory: tpl.subcategory,
                                    description: safeDesc,
                                    description_md: tpl.description_md,
                                    tags: tpl.tags,
                                    scope: tplScope,
                                    workflow_json: tpl.workflow_json,
                                  },
                                })
                              }
                            >
                              <MessageSquarePlus className="h-3.5 w-3.5" />
                              <span>{t("tplFeedbackTriggerBtn")}</span>
                            </Button>
                            <Button
                              size="sm"
                              variant="primary"
                              data-testid={`wf-template-use-btn-${tpl.template_id}`}
                              disabled={isBusy}
                              onClick={() => void handleInstantiateWorkflowTemplate(tpl)}
                              className="flex-1 justify-center"
                            >
                              <Plus className="h-3.5 w-3.5" />
                              <span>
                                {isBusy
                                  ? t("wfTemplatesInstantiatingBtn")
                                  : t("wfTemplatesInstantiateBtn")}
                              </span>
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      })()}

      {/* Deploy workflow-runner Modal */}
      {runnerModalOpen && (
        <div
          data-testid="wf-runner-deploy-modal"
          className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  {t("wfRunnerDeployTitle")}
                </h3>
                <p className="mt-1 text-xs text-slate-600">{t("wfRunnerDeployDesc")}</p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setRunnerModalError(null);
                  setRunnerModalOpen(false);
                }}
                aria-label={t("close")}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {runnerModalError && (
              <div
                role="alert"
                data-testid="wf-runner-modal-error"
                className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 break-words"
              >
                {runnerModalError}
              </div>
            )}

            <div className="space-y-3">
              <Field label={t("wfRunnerTargetHostLabel")}>
                <select
                  data-testid="wf-runner-host-select"
                  value={runnerHostId}
                  onChange={(e) => setRunnerHostId(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="local">{t("wfExecutionHostLocal")}</option>
                  {servers.map((srv) => (
                    <option key={srv.server_id} value={srv.server_id}>
                      {srv.name} ({srv.host})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("wfRunnerPortLabel")}>
                <input
                  data-testid="wf-runner-port-input"
                  type="number"
                  value={runnerPort}
                  onChange={(e) => setRunnerPort(e.target.value)}
                  placeholder="19100"
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("wfRunnerNameLabel")}>
                <input
                  data-testid="wf-runner-name-input"
                  type="text"
                  value={runnerName}
                  onChange={(e) => setRunnerName(e.target.value)}
                  placeholder="wpmmcc-workflow-runner"
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>

            {runnerResult && (
              <div
                data-testid="wf-runner-deploy-result"
                className="space-y-1 rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-950"
              >
                <div>
                  <strong>{t("wfRunnerEndpointLabel")}:</strong>{" "}
                  <code className="font-mono">
                    {runnerResult.endpoint_url ?? runnerResult.endpoint ?? "-"}
                  </code>
                </div>
                <div>
                  <strong>{t("wfRunnerStatusLabel")}:</strong>{" "}
                  {runnerResult.status ?? (runnerResult.healthy ? "healthy" : "deployed")}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  setRunnerModalError(null);
                  setRunnerModalOpen(false);
                }}
              >
                {t("close")}
              </Button>
              <Button
                size="sm"
                data-testid="wf-runner-deploy-submit-btn"
                disabled={runnerBusy}
                onClick={() => {
                  if (runnerHostId !== "local") {
                    setRunnerRemoteConfirmOpen(true);
                  } else {
                    void executeDeployRunner();
                  }
                }}
              >
                <Rocket className="h-3.5 w-3.5" />
                <span>{t("wfRunnerDeployBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      <ConfirmL3Modal
        open={runnerRemoteConfirmOpen}
        title={t("wfRunnerDeployRemoteConfirmTitle")}
        description={t("wfRunnerDeployRemoteConfirmDesc", { host: runnerHostId })}
        targetSummary={`${runnerHostId} (${activeWorkspace.workspace_id})`}
        confirmLabel={t("wfRunnerDeployBtn")}
        busy={runnerBusy}
        onCancel={() => setRunnerRemoteConfirmOpen(false)}
        onConfirm={() => void executeDeployRunner()}
      />

      <TemplateDetailDrawer
        open={wfDetailDrawerPayload !== null}
        payload={wfDetailDrawerPayload}
        onClose={() => setWfDetailDrawerPayload(null)}
        busy={instantiatingTemplateId !== null}
        dispatch={dispatch}
        workspaceId={activeWorkspace.workspace_id}
        dynamicTaxonomy={wfDynamicTaxonomy}
        onInstantiateWorkflowTemplate={(tplData) => {
          setWfDetailDrawerPayload(null);
          const found = combinedWorkflowTemplates.find(
            (x) => x.template_id === tplData.template_id
          );
          if (found) void handleInstantiateWorkflowTemplate(found);
        }}
      />
    </div>
  );
}
