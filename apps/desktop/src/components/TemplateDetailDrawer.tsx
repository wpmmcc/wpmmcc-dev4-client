import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  BookOpen,
  Bot,
  Box,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  ExternalLink,
  FolderPlus,
  Globe,
  Layers,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Workflow,
  X,
} from "lucide-react";
import type {
  CatalogEnvVarSpec,
  CatalogTaxonomyBundle,
  HardwareReport_Serialize,
  PluginBundleSpec_Serialize,
  PluginMcpEntry_Serialize,
} from "../bindings";
import { useI18n, type MessageKey } from "../i18n";
import { dispatch as bridgeDispatch, openExternalUrl } from "../services/bridge";
import { Badge, Button, Field } from "../shell/primitives";
import {
  isAgentAdapterInstalled,
  mergeRegisteredAgents,
  type AgentAdapterLike,
} from "../utils/agentAdapters";
import {
  classifyLicenseRisk,
  resolveAccessLabelKey,
  resolveDeliveryFormLabelKey,
  resolveDynamicCategoryLabels,
  resolvePublisherTypeLabelKey,
  resolveRuntimeLabelKey,
} from "../utils/templateTaxonomy";
import TemplateVoteAndFeedbackPanel, {
  normalizeVoteSummary,
  type NormalizedVoteSummary,
} from "./TemplateVoteAndFeedbackPanel";

export interface DrawerSecurityFinding {
  rule_id: string;
  severity: string;
  title: string;
  remediation: string;
}

export interface DrawerOssProbeReport {
  repo_name: string;
  git_url_or_path?: string;
  probe_tier: string;
  recommended_preset: string;
  detected_port: number;
  sidecars?: string[];
  passed_security_preflight: boolean;
  security_findings?: DrawerSecurityFinding[];
  requires_agent_assist: boolean;
  summary_note: string;
}

export interface DrawerContainerBrief {
  container_id: string;
  name: string;
  target_kind: string;
  host_port: number;
}

export interface DrawerCliToolProbe {
  tool_id?: string;
  binary_name?: string;
  name?: string;
  installed: boolean;
}

export interface DrawerProjectTplData {
  id: string;
  name: string;
  title?: string;
  title_en?: string;
  version: string;
  summary?: string;
  description?: string;
  description_md?: string;
  license?: string;
  homepage?: string;
  url?: string;
  docs_url?: string;
  publisher_type?: string;
  source_tier?: string;
  requires_docker?: boolean;
  runtimes?: string[];
  default_ports?: number[];
  services_summary?: string[];
  env_keys?: string[];
  is_demo?: boolean;
}

export interface DrawerOssData {
  id: number | string;
  slug?: string;
  name: string;
  title?: string;
  title_en?: string;
  version?: string;
  tier?: string;
  stars?: number;
  lang?: string;
  delivery_form?: string;
  summary?: string;
  desc?: string;
  description_md?: string;
  homepage?: string;
  url: string;
  docs_url?: string;
  license?: string;
  install_hint?: string;
  min_ram_gb?: number;
  default_port?: number;
  recommended_preset?: string;
  env_specs?: CatalogEnvVarSpec[];
}

export interface DrawerExtensionData {
  id: string;
  slug: string;
  name: string;
  title?: string;
  title_en?: string;
  kind: string;
  version?: string;
  publisher?: string;
  publisher_type?: string;
  source_tier?: string;
  summary?: string;
  description?: string;
  description_md?: string;
  url?: string;
  docs_url?: string;
  license?: string;
  runtime?: string;
  access?: string;
  auth_kind?: string;
  compatible_agents?: string[];
  required_env_keys?: string[];
  env_specs?: CatalogEnvVarSpec[];
  tools?: string[];
  skill_markdown?: string;
  plugin_manifest_json?: string | null;
  install_cmd?: string;
  mounted_count?: number;
}

export interface DrawerSolutionData {
  solution_id: string;
  slug: string;
  industry_key: string;
  name: string;
  title?: string;
  title_en?: string;
  version: string;
  summary: string;
  description_md?: string;
  oss_project_ids: string[];
  skill_ids: string[];
  sample_workflow_json?: string | null;
  min_ram_gb?: number;
  env_specs?: CatalogEnvVarSpec[];
}

export interface DrawerChannelTplData {
  template_id: string;
  name: string;
  title_en?: string;
  resource_kind: string;
  version?: string;
  primary_category?: string | null;
  subcategory?: string | null;
  visibility?: string;
  review_status?: string;
  summary?: string;
  description_md?: string;
  tags?: string[];
  vote_summary?: unknown;
}

export interface DrawerConnectorData {
  platform_id: string;
  display_name: string;
  title_en?: string;
  region?: string;
  category?: string;
  transport_priority?: string;
  auth_kind?: string;
  remote_mcp_url?: string | null;
  capabilities?: string[];
  summary?: string;
  description_md?: string;
  docs_url?: string | null;
  version?: string;
}

export interface DrawerWorkflowTplData {
  template_id: string;
  name: string;
  title_en?: string;
  version?: string;
  primary_category?: string | null;
  subcategory?: string | null;
  description?: string;
  description_md?: string;
  tags?: string[];
  scope?: "official" | "channel";
  workflow_json?: string | null;
}

export type TemplateDetailDrawerPayload =
  | { kind: "project_tpl"; data: DrawerProjectTplData }
  | { kind: "oss"; data: DrawerOssData }
  | { kind: "skill"; data: DrawerExtensionData }
  | { kind: "plugin"; data: DrawerExtensionData }
  | { kind: "mcp"; data: DrawerExtensionData }
  | { kind: "solution"; data: DrawerSolutionData }
  | { kind: "channel_tpl"; data: DrawerChannelTplData }
  | { kind: "connector"; data: DrawerConnectorData }
  | { kind: "workflow_tpl"; data: DrawerWorkflowTplData };

export interface TemplateDetailDrawerProps {
  open: boolean;
  payload: TemplateDetailDrawerPayload | null;
  onClose: () => void;
  busy?: boolean;
  hwReport?: HardwareReport_Serialize | null;
  probedAgents?: readonly AgentAdapterLike[];
  cliTools?: readonly DrawerCliToolProbe[];
  // Voting & Feedback integration
  dispatch?: typeof bridgeDispatch;
  apiBaseUrl?: string | null;
  workspaceId?: string | null;
  dynamicTaxonomy?: CatalogTaxonomyBundle | null;
  initialVoteSummary?: NormalizedVoteSummary | null;
  onVoteUpdated?: (
    target: { scope: "official" | "channel"; templateKind: string; templateId: string },
    summary: NormalizedVoteSummary
  ) => void;
  // Project Template actions
  onCreateProjectFromTemplate?: (data: DrawerProjectTplData) => void;
  onRunDemoTemplate?: (data: DrawerProjectTplData) => void;
  demoRunning?: boolean;
  // OSS Probe & Deploy state & actions
  ossProbing?: boolean;
  ossProbeReport?: DrawerOssProbeReport | null;
  containers?: readonly DrawerContainerBrief[];
  selectedContainerId?: string;
  onChangeSelectedContainerId?: (id: string) => void;
  autoPreset?: string;
  onChangeAutoPreset?: (preset: string) => void;
  delegateAgentId?: string;
  onChangeDelegateAgentId?: (agentId: string) => void;
  onReprobeOss?: (url: string) => void;
  onDeployOssContainer?: (delegateToAgent: boolean) => void;
  onImportOssDevProject?: (url: string) => void;
  // Skill / Plugin / MCP action
  onConfigureMountExtension?: (data: DrawerExtensionData) => void;
  // Industry Solution lookup maps & action
  ossLookup?: ReadonlyMap<string, DrawerOssData>;
  skillLookup?: ReadonlyMap<string, DrawerExtensionData>;
  onDeploySolution?: (data: DrawerSolutionData) => void;
  // Workflow & Connector optional CTA callbacks
  onInstantiateWorkflowTemplate?: (data: DrawerWorkflowTplData) => void;
  onConnectConnector?: (data: DrawerConnectorData) => void;
}

function renderInlineMarkdown(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null = pattern.exec(text);
  let keyIdx = 0;

  while (match !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(
        <code
          key={`code-${keyIdx++}`}
          className="rounded bg-ink-100 px-1 py-0.5 font-mono text-[11px] text-ink-900"
        >
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(
        <strong key={`bold-${keyIdx++}`} className="font-semibold text-ink-900">
          {token.slice(2, -2)}
        </strong>
      );
    }
    lastIndex = match.index + token.length;
    match = pattern.exec(text);
  }
  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

function SafeMarkdownView({ content }: { content: string }) {
  const blocks = useMemo(() => {
    const lines = content.replace(/\r\n/g, "\n").split("\n");
    const out: Array<
      | { type: "h2" | "h3"; text: string }
      | { type: "ul"; items: string[] }
      | { type: "ol"; items: string[] }
      | { type: "code"; text: string }
      | { type: "p"; text: string }
    > = [];
    let i = 0;
    while (i < lines.length) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (!trimmed) {
        i += 1;
        continue;
      }
      if (trimmed.startsWith("```")) {
        const buf: string[] = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          buf.push(lines[i]);
          i += 1;
        }
        i += 1;
        out.push({ type: "code", text: buf.join("\n") });
        continue;
      }
      if (trimmed.startsWith("### ")) {
        out.push({ type: "h3", text: trimmed.slice(4).trim() });
        i += 1;
        continue;
      }
      if (trimmed.startsWith("## ") || trimmed.startsWith("# ")) {
        out.push({ type: "h2", text: trimmed.replace(/^#+\s+/, "").trim() });
        i += 1;
        continue;
      }
      if (/^[-*]\s+/.test(trimmed)) {
        const items: string[] = [];
        while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
          items.push(lines[i].trim().replace(/^[-*]\s+/, ""));
          i += 1;
        }
        out.push({ type: "ul", items });
        continue;
      }
      if (/^\d+\.\s+/.test(trimmed)) {
        const items: string[] = [];
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          items.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
          i += 1;
        }
        out.push({ type: "ol", items });
        continue;
      }
      const pLines: string[] = [trimmed];
      i += 1;
      while (
        i < lines.length &&
        lines[i].trim() !== "" &&
        !lines[i].trim().startsWith("#") &&
        !lines[i].trim().startsWith("```") &&
        !/^[-*]\s+/.test(lines[i].trim()) &&
        !/^\d+\.\s+/.test(lines[i].trim())
      ) {
        pLines.push(lines[i].trim());
        i += 1;
      }
      out.push({ type: "p", text: pLines.join(" ") });
    }
    return out;
  }, [content]);

  if (blocks.length === 0) return null;

  return (
    <div className="space-y-2.5 text-xs leading-relaxed text-ink-700 break-words">
      {blocks.map((blk, idx) => {
        if (blk.type === "h2") {
          return (
            <h4
              key={idx}
              className="border-b border-ink-100 pt-1.5 pb-1 text-xs font-bold text-ink-900"
            >
              {blk.text}
            </h4>
          );
        }
        if (blk.type === "h3") {
          return (
            <h5 key={idx} className="pt-1 text-xs font-semibold text-ink-800">
              {blk.text}
            </h5>
          );
        }
        if (blk.type === "ul") {
          return (
            <ul key={idx} className="list-disc space-y-1 pl-4">
              {blk.items.map((item, j) => (
                <li key={j}>{renderInlineMarkdown(item)}</li>
              ))}
            </ul>
          );
        }
        if (blk.type === "ol") {
          return (
            <ol key={idx} className="list-decimal space-y-1 pl-4">
              {blk.items.map((item, j) => (
                <li key={j}>{renderInlineMarkdown(item)}</li>
              ))}
            </ol>
          );
        }
        if (blk.type === "code") {
          return (
            <pre
              key={idx}
              className="overflow-x-auto rounded-lg bg-ink-950 p-2.5 font-mono text-[11px] text-ink-100"
            >
              <code>{blk.text}</code>
            </pre>
          );
        }
        return <p key={idx}>{renderInlineMarkdown(blk.text)}</p>;
      })}
    </div>
  );
}

function parsePluginManifest(raw?: string | null): PluginBundleSpec_Serialize | null {
  if (!raw || !raw.trim()) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PluginBundleSpec_Serialize> & {
      mcpServers?: { [key: string]: PluginMcpEntry_Serialize };
    };
    if (!parsed || typeof parsed !== "object") return null;
    const rawMcpServers =
      parsed.mcp_servers && typeof parsed.mcp_servers === "object"
        ? (parsed.mcp_servers as { [key: string]: PluginMcpEntry_Serialize })
        : parsed.mcpServers && typeof parsed.mcpServers === "object"
          ? parsed.mcpServers
          : {};
    return {
      plugin_id: String(parsed.plugin_id ?? ""),
      slug: String(parsed.slug ?? ""),
      name: String(parsed.name ?? ""),
      version: String(parsed.version ?? ""),
      description: String(parsed.description ?? ""),
      skills: Array.isArray(parsed.skills) ? parsed.skills : [],
      mcp_servers: rawMcpServers,
      rules_markdown: typeof parsed.rules_markdown === "string" ? parsed.rules_markdown : undefined,
      slash_commands: Array.isArray(parsed.slash_commands) ? parsed.slash_commands : [],
    };
  } catch {
    return null;
  }
}

function parseSampleWorkflowNodes(raw?: string | null): Array<{ id: string; label: string; kind: string }> {
  if (!raw || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw) as {
      nodes?: Array<{
        id?: string;
        node_id?: string;
        type?: string;
        kind?: string;
        label?: string;
        data?: { label?: string; kind?: string };
      }>;
    };
    if (!Array.isArray(parsed?.nodes)) return [];
    return parsed.nodes.map((n, idx) => ({
      id: String(n.id ?? n.node_id ?? `node-${idx + 1}`),
      label: String(n.label ?? n.data?.label ?? n.id ?? n.node_id ?? `Node ${idx + 1}`),
      kind: String(n.kind ?? n.data?.kind ?? n.type ?? "step"),
    }));
  } catch {
    return [];
  }
}

function hasToolInstalled(
  names: readonly string[],
  hwReport?: HardwareReport_Serialize | null,
  cliTools?: readonly DrawerCliToolProbe[]
): "ready" | "missing" | "unknown" {
  const lowered = names.map((n) => n.toLowerCase());
  const hwTools = hwReport?.tools ?? [];
  const probed = cliTools ?? [];
  if (hwTools.length === 0 && probed.length === 0) return "unknown";
  for (const t of hwTools) {
    if (lowered.includes(t.name.trim().toLowerCase()) && t.installed) {
      return "ready";
    }
  }
  for (const t of probed) {
    const candidates = [t.tool_id, t.binary_name, t.name]
      .filter((v): v is string => typeof v === "string")
      .map((v) => v.trim().toLowerCase());
    if (candidates.some((c) => lowered.includes(c)) && t.installed) {
      return "ready";
    }
  }
  return "missing";
}

function PreflightLamp({
  label,
  status,
  statusText,
}: {
  label: string;
  status: "ready" | "warn" | "missing";
  statusText: string;
}) {
  const cls =
    status === "ready"
      ? "border-emerald-200 bg-emerald-50 text-emerald-900"
      : status === "warn"
        ? "border-amber-200 bg-amber-50 text-amber-950"
        : "border-rose-200 bg-rose-50 text-rose-900";
  const dotCls =
    status === "ready"
      ? "bg-emerald-500"
      : status === "warn"
        ? "bg-amber-500"
        : "bg-rose-500";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${cls}`}
    >
      <span className={`h-2 w-2 shrink-0 rounded-full ${dotCls}`} />
      <span>{label}</span>
      <span className="opacity-75">· {statusText}</span>
    </span>
  );
}

function kindLabelKey(kind: TemplateDetailDrawerPayload["kind"]): MessageKey {
  switch (kind) {
    case "project_tpl":
      return "drawerKindProjectTpl";
    case "oss":
      return "drawerKindOss";
    case "skill":
      return "drawerKindSkill";
    case "plugin":
      return "drawerKindPlugin";
    case "mcp":
      return "drawerKindMcp";
    case "solution":
      return "drawerKindSolution";
    case "channel_tpl":
      return "drawerKindChannelTpl";
    case "connector":
      return "drawerKindConnector";
    case "workflow_tpl":
      return "drawerKindWorkflowTpl";
  }
}

export default function TemplateDetailDrawer({
  open,
  payload,
  onClose,
  busy = false,
  hwReport,
  probedAgents = [],
  cliTools = [],
  dispatch = bridgeDispatch,
  apiBaseUrl = null,
  workspaceId = null,
  dynamicTaxonomy = null,
  initialVoteSummary,
  onVoteUpdated,
  onCreateProjectFromTemplate,
  onRunDemoTemplate,
  demoRunning = false,
  ossProbing = false,
  ossProbeReport = null,
  containers = [],
  selectedContainerId = "__auto__",
  onChangeSelectedContainerId,
  autoPreset = "node-ts",
  onChangeAutoPreset,
  delegateAgentId = "claude-code",
  onChangeDelegateAgentId,
  onReprobeOss,
  onDeployOssContainer,
  onImportOssDevProject,
  onConfigureMountExtension,
  ossLookup,
  skillLookup,
  onDeploySolution,
  onInstantiateWorkflowTemplate,
  onConnectConnector,
}: TemplateDetailDrawerProps) {
  const { lang, t } = useI18n();
  const [copiedCmd, setCopiedCmd] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setCopiedCmd(false);
  }, [payload]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const agentOptions = useMemo(() => mergeRegisteredAgents(probedAgents), [probedAgents]);
  const installedAgentIds = useMemo(() => {
    const set = new Set<string>();
    for (const ag of probedAgents) {
      const id = String(ag.agent_id ?? ag.id ?? "").trim();
      if (id && isAgentAdapterInstalled(ag)) {
        set.add(id);
      }
    }
    return set;
  }, [probedAgents]);

  if (!open || !payload) return null;

  const openUrl = (rawUrl?: string) => {
    const trimmed = (rawUrl ?? "").trim();
    if (!trimmed) return;
    void openExternalUrl(trimmed).catch(() => {
      if (typeof window !== "undefined") {
        window.open(trimmed, "_blank", "noopener,noreferrer");
      }
    });
  };

  const handleCopyCommand = async (cmd: string) => {
    let copied = false;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(cmd);
        copied = true;
      }
    } catch {
      copied = false;
    }
    if (!copied && typeof document !== "undefined") {
      try {
        const ta = document.createElement("textarea");
        ta.value = cmd;
        ta.setAttribute("readonly", "true");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand("copy");
        document.body.removeChild(ta);
      } catch {
        copied = false;
      }
    }
    if (copied) {
      setCopiedCmd(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedCmd(false);
        copyTimerRef.current = null;
      }, 2000);
    }
  };

  // Derive header & Section A fields cleanly across all 9 kinds
  const displayTitle =
    payload.kind === "connector"
      ? payload.data.display_name || payload.data.platform_id
      : payload.kind === "channel_tpl" || payload.kind === "workflow_tpl"
        ? payload.data.name
        : payload.data.title || payload.data.name;

  const titleEn =
    payload.data.title_en && payload.data.title_en.trim() !== displayTitle.trim()
      ? payload.data.title_en.trim()
      : null;

  const version =
    payload.kind === "oss"
      ? payload.data.version || payload.data.tier || ""
      : payload.data.version || "";

  const publisherKey: MessageKey =
    payload.kind === "solution" || payload.kind === "connector"
      ? "catPublisherWpmmccOfficial"
      : payload.kind === "channel_tpl"
        ? "tplScopeThisOrgBadge"
        : payload.kind === "workflow_tpl"
          ? payload.data.scope === "channel"
            ? "tplScopeThisOrgBadge"
            : "catPublisherWpmmccOfficial"
          : payload.kind === "oss"
            ? "catPublisherCommunityVerified"
            : resolvePublisherTypeLabelKey(payload.data.publisher_type, payload.data.source_tier);

  const installedCount =
    payload.kind === "skill" || payload.kind === "plugin" || payload.kind === "mcp"
      ? payload.data.mounted_count ?? 0
      : 0;

  const summary =
    payload.kind === "project_tpl"
      ? payload.data.summary || payload.data.description || ""
      : payload.kind === "oss"
        ? payload.data.summary || payload.data.desc || ""
        : payload.kind === "solution" ||
            payload.kind === "channel_tpl" ||
            payload.kind === "connector"
          ? payload.data.summary || ""
          : payload.kind === "workflow_tpl"
            ? payload.data.description || ""
            : payload.data.summary || payload.data.description || "";

  const descriptionMd = payload.data.description_md || "";

  const homepageUrl =
    payload.kind === "project_tpl" || payload.kind === "oss"
      ? payload.data.homepage || ""
      : "";
  const repoUrl =
    payload.kind === "solution" ||
    payload.kind === "channel_tpl" ||
    payload.kind === "connector" ||
    payload.kind === "workflow_tpl"
      ? ""
      : payload.data.url || "";
  const docsUrl =
    payload.kind === "solution" ||
    payload.kind === "channel_tpl" ||
    payload.kind === "workflow_tpl"
      ? ""
      : payload.data.docs_url || "";

  const licenseStr =
    payload.kind === "solution" ||
    payload.kind === "channel_tpl" ||
    payload.kind === "connector" ||
    payload.kind === "workflow_tpl"
      ? ""
      : payload.data.license || "";
  const licenseInfo = licenseStr ? classifyLicenseRisk(licenseStr) : null;

  const voteTarget: { scope: "official" | "channel"; templateKind: string; templateId: string } =
    (() => {
      switch (payload.kind) {
        case "project_tpl":
          return { scope: "official", templateKind: "project_template", templateId: payload.data.id };
        case "oss":
          return {
            scope: "official",
            templateKind: "oss",
            templateId: payload.data.slug || String(payload.data.id),
          };
        case "skill":
          return { scope: "official", templateKind: "skill", templateId: payload.data.id };
        case "plugin":
          return { scope: "official", templateKind: "plugin", templateId: payload.data.id };
        case "mcp":
          return { scope: "official", templateKind: "mcp", templateId: payload.data.id };
        case "solution":
          return {
            scope: "official",
            templateKind: "solution",
            templateId: payload.data.solution_id,
          };
        case "channel_tpl":
          return {
            scope: "channel",
            templateKind: "channel_template",
            templateId: payload.data.template_id,
          };
        case "connector":
          return {
            scope: "official",
            templateKind: "connector",
            templateId: payload.data.platform_id,
          };
        case "workflow_tpl":
          return {
            scope: payload.data.scope === "channel" ? "channel" : "official",
            templateKind: "workflow",
            templateId: payload.data.template_id,
          };
      }
    })();

  const resolvedInitialVoteSummary: NormalizedVoteSummary | null | undefined =
    initialVoteSummary !== undefined
      ? initialVoteSummary
      : payload.kind === "channel_tpl" && payload.data.vote_summary
        ? normalizeVoteSummary(payload.data.vote_summary)
        : undefined;

  const workflowPreviewNodes =
    payload.kind === "workflow_tpl"
      ? parseSampleWorkflowNodes(payload.data.workflow_json)
      : [];

  const channelCategoryLabels =
    payload.kind === "channel_tpl"
      ? resolveDynamicCategoryLabels(
          payload.data.primary_category,
          payload.data.subcategory,
          dynamicTaxonomy,
          lang,
          t
        )
      : null;

  const workflowCategoryLabels =
    payload.kind === "workflow_tpl"
      ? resolveDynamicCategoryLabels(
          payload.data.primary_category,
          payload.data.subcategory,
          dynamicTaxonomy,
          lang,
          t
        )
      : null;

  // Preflight lamps computation
  const dockerState = hwReport?.docker_status?.daemon_reachable
    ? "ready"
    : hwReport?.docker_status?.cli_available
      ? "warn"
      : hwReport
        ? "missing"
        : "warn";
  const nodeState = hasToolInstalled(["node", "npx"], hwReport, cliTools);
  const pyState = hasToolInstalled(["python3", "python", "uv", "uvx"], hwReport, cliTools);

  const compatAgents =
    payload.kind === "skill" || payload.kind === "plugin" || payload.kind === "mcp"
      ? (payload.data.compatible_agents ?? []).filter((a) => a && a !== "all")
      : [];
  const installedCompatCount =
    compatAgents.length > 0
      ? compatAgents.filter((a) => installedAgentIds.has(a)).length
      : installedAgentIds.size;

  const minRamGb =
    payload.kind === "oss" || payload.kind === "solution"
      ? payload.data.min_ram_gb ?? 0
      : 0;
  const hostRamGb = hwReport?.ram_total_mb
    ? Math.round((hwReport.ram_total_mb / 1024) * 10) / 10
    : null;
  const ramStatus: "ready" | "warn" | "missing" =
    hostRamGb === null
      ? "warn"
      : minRamGb <= 0 || hostRamGb >= minRamGb
        ? "ready"
        : hostRamGb >= minRamGb * 0.75
          ? "warn"
          : "missing";

  const extEnvSpecs: CatalogEnvVarSpec[] =
    payload.kind === "skill" || payload.kind === "plugin" || payload.kind === "mcp"
      ? payload.data.env_specs && payload.data.env_specs.length > 0
        ? payload.data.env_specs
        : (payload.data.required_env_keys ?? []).map((name) => ({
            name,
            required: true,
            secret: true,
            description: "",
          }))
      : [];

  const pluginBundle =
    payload.kind === "plugin" ? parsePluginManifest(payload.data.plugin_manifest_json) : null;

  const solutionWorkflowNodes =
    payload.kind === "solution"
      ? parseSampleWorkflowNodes(payload.data.sample_workflow_json)
      : [];

  const ossDeliveryForm =
    payload.kind === "oss" ? (payload.data.delivery_form ?? "").trim() || "deployable_service" : "";

  return (
    <div
      data-testid="template-detail-drawer"
      role="dialog"
      aria-modal="true"
      aria-label={displayTitle}
      className="fixed inset-0 z-[60] flex justify-end bg-ink-950/50 backdrop-blur-[1px]"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <div className="flex h-full w-full max-w-2xl flex-col bg-white shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-ink-200 px-5 py-4">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="accent">{t(kindLabelKey(payload.kind))}</Badge>
              <Badge tone={publisherKey === "catPublisherWpmmccOfficial" ? "good" : "neutral"}>
                {t(publisherKey)}
              </Badge>
              {version && <Badge tone="neutral">{version.startsWith("v") ? version : `v${version}`}</Badge>}
              {installedCount > 0 && (
                <Badge tone="good">{t("drawerInstalledCountBadge", { count: installedCount })}</Badge>
              )}
              {payload.kind === "oss" && (
                <Badge
                  tone={
                    ossDeliveryForm === "deployable_service"
                      ? "good"
                      : ossDeliveryForm === "cli_desktop_tool"
                        ? "warn"
                        : "neutral"
                  }
                >
                  {t(resolveDeliveryFormLabelKey(ossDeliveryForm))}
                </Badge>
              )}
            </div>
            <h2 className="break-words text-base font-bold text-ink-900">{displayTitle}</h2>
            {titleEn && <div className="truncate text-xs text-ink-500">{titleEn}</div>}
          </div>
          <button
            type="button"
            aria-label={t("close")}
            data-testid="template-detail-drawer-close"
            onClick={onClose}
            className="shrink-0 rounded-lg p-1.5 text-ink-500 hover:bg-ink-100 hover:text-ink-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
          {/* Section A: Scenario & Markdown Guidance */}
          <section className="space-y-3" data-testid="drawer-section-guidance">
            <div className="flex items-center gap-1.5 text-xs font-bold text-ink-900">
              <BookOpen className="h-3.5 w-3.5 text-accent" />
              <span>{t("drawerSectionGuidanceTitle")}</span>
            </div>

            {summary && <p className="leading-relaxed text-ink-700 break-words">{summary}</p>}

            {descriptionMd && (
              <div className="rounded-xl border border-ink-200 bg-ink-50/60 p-3.5">
                <SafeMarkdownView content={descriptionMd} />
              </div>
            )}

            {(homepageUrl || repoUrl || docsUrl) && (
              <div className="flex flex-wrap gap-2">
                {homepageUrl && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => openUrl(homepageUrl)}
                  >
                    <Globe className="h-3.5 w-3.5" />
                    <span>{t("drawerLinkHomepage")}</span>
                    <ExternalLink className="h-3 w-3 opacity-60" />
                  </Button>
                )}
                {repoUrl && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => openUrl(repoUrl)}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>{t("drawerLinkRepo")}</span>
                  </Button>
                )}
                {docsUrl && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => openUrl(docsUrl)}
                  >
                    <BookOpen className="h-3.5 w-3.5" />
                    <span>{t("drawerLinkDocs")}</span>
                    <ExternalLink className="h-3 w-3 opacity-60" />
                  </Button>
                )}
              </div>
            )}

            {licenseInfo && (
              <div
                data-testid="drawer-license-callout"
                className={`rounded-xl border px-3.5 py-2.5 text-xs ${
                  licenseInfo.risk === "permissive"
                    ? "border-emerald-200 bg-emerald-50/70 text-emerald-900"
                    : licenseInfo.risk === "weak_copyleft" || licenseInfo.risk === "unknown"
                      ? "border-amber-200 bg-amber-50/80 text-amber-950"
                      : "border-rose-200 bg-rose-50/80 text-rose-950"
                }`}
              >
                <div className="flex flex-wrap items-center gap-2 font-semibold">
                  {licenseInfo.risk === "permissive" ? (
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>{`${licenseStr} · ${t(licenseInfo.labelKey)}`}</span>
                </div>
                <p className="mt-1 text-[11px] opacity-90">{t(licenseInfo.promptKey)}</p>
              </div>
            )}
          </section>

          {/* Section B: Live Local Environment Preflight Lamps */}
          <section
            className="space-y-2.5 rounded-xl border border-ink-200 bg-ink-50/50 p-3.5"
            data-testid="drawer-section-preflight"
          >
            <div className="flex items-center gap-1.5 text-xs font-bold text-ink-900">
              <Cpu className="h-3.5 w-3.5 text-accent" />
              <span>{t("drawerSectionPreflightTitle")}</span>
            </div>
            <div className="flex flex-wrap gap-2">
              <PreflightLamp
                label={t("drawerPreflightDocker")}
                status={dockerState}
                statusText={
                  dockerState === "ready"
                    ? t("drawerPreflightReady")
                    : dockerState === "warn"
                      ? t("drawerPreflightWarn")
                      : t("drawerPreflightMissing")
                }
              />
              <PreflightLamp
                label={t("drawerPreflightNode")}
                status={nodeState === "unknown" ? "warn" : nodeState}
                statusText={
                  nodeState === "ready"
                    ? t("drawerPreflightReady")
                    : nodeState === "unknown"
                      ? t("drawerPreflightWarn")
                      : t("drawerPreflightMissing")
                }
              />
              <PreflightLamp
                label={t("drawerPreflightPython")}
                status={pyState === "unknown" ? "warn" : pyState}
                statusText={
                  pyState === "ready"
                    ? t("drawerPreflightReady")
                    : pyState === "unknown"
                      ? t("drawerPreflightWarn")
                      : t("drawerPreflightMissing")
                }
              />
              <PreflightLamp
                label={
                  compatAgents.length > 0
                    ? t("drawerPreflightAgents", {
                        installed: installedCompatCount,
                        total: compatAgents.length,
                      })
                    : t("drawerPreflightAgentsAny", { installed: installedAgentIds.size })
                }
                status={installedCompatCount > 0 ? "ready" : "warn"}
                statusText={
                  installedCompatCount > 0 ? t("drawerPreflightReady") : t("drawerPreflightWarn")
                }
              />
              {minRamGb > 0 && (
                <PreflightLamp
                  label={
                    hostRamGb !== null
                      ? t("drawerPreflightRam", { host: hostRamGb, min: minRamGb })
                      : t("drawerPreflightRamUnknown", { min: minRamGb })
                  }
                  status={ramStatus}
                  statusText={
                    ramStatus === "ready"
                      ? t("drawerPreflightReady")
                      : ramStatus === "warn"
                        ? t("drawerPreflightWarn")
                        : t("drawerPreflightMissing")
                  }
                />
              )}
            </div>
          </section>

          {/* Section C: Type-Specific Actionable Details */}
          <section className="space-y-3" data-testid="drawer-section-details">
            <div className="flex items-center gap-1.5 text-xs font-bold text-ink-900">
              <Box className="h-3.5 w-3.5 text-accent" />
              <span>{t("drawerSectionDetailsTitle")}</span>
            </div>

            {payload.kind === "project_tpl" && (
              <div className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5">
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone={payload.data.requires_docker ? "warn" : "good"}>
                    {payload.data.requires_docker
                      ? t("drawerTplRequiresDocker")
                      : t("drawerTplNoDocker")}
                  </Badge>
                  {(payload.data.runtimes ?? []).map((rt) => (
                    <Badge key={rt} tone="neutral">
                      {`${t("drawerTplRuntimesLabel")}: ${rt}`}
                    </Badge>
                  ))}
                  {(payload.data.default_ports ?? []).map((pt) => (
                    <Badge key={pt} tone="accent">
                      {`${t("drawerTplPortsLabel")}: ${pt}`}
                    </Badge>
                  ))}
                </div>
                {Array.isArray(payload.data.services_summary) &&
                  payload.data.services_summary.length > 0 && (
                    <div className="space-y-1">
                      <div className="font-semibold text-ink-800">{t("drawerTplServicesLabel")}</div>
                      <ul className="list-disc space-y-0.5 pl-4 text-ink-600">
                        {payload.data.services_summary.map((svc, idx) => (
                          <li key={idx}>{svc}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                {Array.isArray(payload.data.env_keys) && payload.data.env_keys.length > 0 && (
                  <div className="space-y-1">
                    <div className="font-semibold text-ink-800">{t("drawerTplEnvKeysLabel")}</div>
                    <div className="flex flex-wrap gap-1.5">
                      {payload.data.env_keys.map((k) => (
                        <code
                          key={k}
                          className="rounded bg-ink-100 px-1.5 py-0.5 font-mono text-[11px] text-ink-800"
                        >
                          {k}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {payload.kind === "oss" && ossDeliveryForm === "deployable_service" && (
              <div
                data-testid="drawer-oss-probe-panel"
                className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-ink-900">{t("drawerOssProbePanelTitle")}</span>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="drawer-oss-reprobe-btn"
                    disabled={busy || ossProbing}
                    onClick={() => onReprobeOss?.(payload.data.url)}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${ossProbing ? "animate-spin" : ""}`} />
                    <span>{t("drawerOssReprobeBtn")}</span>
                  </Button>
                </div>

                {ossProbing && (
                  <div className="flex items-center gap-2 rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-sky-900">
                    <Search className="h-3.5 w-3.5 animate-pulse" />
                    <span>{t("drawerOssProbingHint")}</span>
                  </div>
                )}

                {ossProbeReport && (
                  <div className="space-y-2.5 rounded-lg border border-ink-200 bg-ink-50 p-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-ink-900">{ossProbeReport.repo_name}</span>
                      <Badge tone="good">{ossProbeReport.probe_tier}</Badge>
                      {ossProbeReport.detected_port > 0 && (
                        <Badge tone="accent">
                          {`${t("drawerOssDetectedPortLabel")}: ${ossProbeReport.detected_port}`}
                        </Badge>
                      )}
                      <Badge tone={ossProbeReport.passed_security_preflight ? "good" : "warn"}>
                        {ossProbeReport.passed_security_preflight
                          ? t("v2SecPreflightPassBadge")
                          : t("v2SecPreflightWarnBadge")}
                      </Badge>
                    </div>
                    {ossProbeReport.summary_note && (
                      <p className="text-ink-600">{ossProbeReport.summary_note}</p>
                    )}
                    {Array.isArray(ossProbeReport.sidecars) && ossProbeReport.sidecars.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-ink-700">{t("drawerOssSidecarsLabel")}:</span>
                        {ossProbeReport.sidecars.map((sc) => (
                          <Badge key={sc} tone="neutral">
                            {sc}
                          </Badge>
                        ))}
                      </div>
                    )}
                    {Array.isArray(ossProbeReport.security_findings) &&
                    ossProbeReport.security_findings.length > 0 ? (
                      <div className="space-y-1.5 pt-1">
                        <div className="font-semibold text-amber-950">
                          {t("drawerOssSecurityFindingsTitle", {
                            count: ossProbeReport.security_findings.length,
                          })}
                        </div>
                        {ossProbeReport.security_findings.map((f, idx) => (
                          <div
                            key={`${f.rule_id}-${idx}`}
                            className="rounded-lg border border-amber-200 bg-white p-2 text-[11px]"
                          >
                            <div className="flex flex-wrap items-center gap-1.5 font-semibold text-ink-900">
                              <Badge
                                tone={
                                  f.severity === "critical" || f.severity === "high"
                                    ? "danger"
                                    : f.severity === "medium"
                                      ? "warn"
                                      : "neutral"
                                }
                              >
                                {f.severity}
                              </Badge>
                              <span>{f.title || f.rule_id}</span>
                            </div>
                            {f.remediation && (
                              <p className="mt-1 text-ink-600">{f.remediation}</p>
                            )}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="text-[11px] text-emerald-800">
                        {t("drawerOssNoSecurityFindings")}
                      </div>
                    )}
                  </div>
                )}

                <div className="grid gap-2.5 sm:grid-cols-3">
                  <Field label={t("v2TargetContainerSelectLabel")}>
                    <select
                      aria-label={t("v2TargetContainerSelectLabel")}
                      value={selectedContainerId}
                      onChange={(e) => onChangeSelectedContainerId?.(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="__auto__">{t("v2AutoCreateContainerOpt")}</option>
                      {containers.map((c) => (
                        <option key={c.container_id} value={c.container_id}>
                          {`${c.name} (${c.target_kind} · ${c.host_port})`}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label={t("v2ContainerBasePresetLabel")}>
                    <select
                      aria-label={t("v2ContainerBasePresetLabel")}
                      value={autoPreset}
                      onChange={(e) => onChangeAutoPreset?.(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="node-ts">Node.js 22 + TypeScript</option>
                      <option value="python-ai">Python 3.12 + uv AI</option>
                      <option value="web-fullstack">Web + Postgres + Redis</option>
                      <option value="rust-go">Rust + Go</option>
                      <option value="php-caddy">PHP 8.3 + Caddy</option>
                      <option value="clean-linux">Clean Debian 12</option>
                    </select>
                  </Field>
                  <Field label={t("v2AssignAgentFallbackLabel")}>
                    <select
                      aria-label={t("v2AssignAgentFallbackLabel")}
                      value={delegateAgentId}
                      onChange={(e) => onChangeDelegateAgentId?.(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      {agentOptions.map((ag) => (
                        <option key={ag.id} value={ag.id}>
                          {ag.name}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
              </div>
            )}

            {payload.kind === "oss" && ossDeliveryForm === "dev_framework_starter" && (
              <div className="space-y-2 rounded-xl border border-sky-200 bg-sky-50/60 p-3.5">
                <div className="font-semibold text-sky-950">{t("drawerOssFrameworkGuideTitle")}</div>
                <p className="text-sky-900">{t("drawerOssFrameworkGuideDesc")}</p>
                <div className="break-all font-mono text-[11px] text-ink-600">{payload.data.url}</div>
              </div>
            )}

            {payload.kind === "oss" && ossDeliveryForm === "cli_desktop_tool" && (() => {
              const installCommand =
                (payload.data.install_hint ?? "").trim() || `git clone ${payload.data.url}`;
              return (
                <div className="space-y-2.5 rounded-xl border border-ink-200 bg-ink-50 p-3.5">
                  <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                    <Terminal className="h-3.5 w-3.5 text-accent" />
                    <span>{t("drawerOssCliInstallTitle")}</span>
                  </div>
                  <div className="flex items-stretch gap-2">
                    <pre
                      data-testid="drawer-oss-install-hint-code"
                      className="min-w-0 flex-1 overflow-x-auto rounded-lg bg-ink-950 p-3 font-mono text-[11px] text-ink-100"
                    >
                      <code>{installCommand}</code>
                    </pre>
                    <Button
                      size="sm"
                      className="shrink-0 self-start"
                      data-testid="drawer-oss-copy-install-cmd-btn"
                      aria-label={
                        copiedCmd
                          ? t("drawerOssCopiedInstallCmdBtn")
                          : t("drawerOssCopyInstallCmdBtn")
                      }
                      onClick={() => void handleCopyCommand(installCommand)}
                    >
                      {copiedCmd ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {copiedCmd
                          ? t("drawerOssCopiedInstallCmdBtn")
                          : t("drawerOssCopyInstallCmdBtn")}
                      </span>
                    </Button>
                  </div>
                  {payload.data.url && (
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => openUrl(payload.data.url)}
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>{t("drawerOssOpenRepoBtn")}</span>
                      </Button>
                    </div>
                  )}
                </div>
              );
            })()}

            {(payload.kind === "skill" || payload.kind === "plugin" || payload.kind === "mcp") && (
              <div className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5">
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone="neutral">
                    {t(resolveRuntimeLabelKey(payload.data.runtime || payload.data.kind))}
                  </Badge>
                  {payload.data.access && (
                    <Badge tone={payload.data.access === "read_only" ? "good" : "warn"}>
                      {t(resolveAccessLabelKey(payload.data.access))}
                    </Badge>
                  )}
                  {payload.data.auth_kind && (
                    <Badge tone="neutral">{payload.data.auth_kind}</Badge>
                  )}
                  <Badge tone="accent">{payload.data.kind}</Badge>
                </div>

                {compatAgents.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="font-semibold text-ink-800">{t("drawerExtCompatAgentsLabel")}</div>
                    <div className="flex flex-wrap gap-1.5">
                      {compatAgents.map((agId) => {
                        const isInst = installedAgentIds.has(agId);
                        const label = agentOptions.find((a) => a.id === agId)?.name ?? agId;
                        return (
                          <span
                            key={agId}
                            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] ${
                              isInst
                                ? "border-emerald-300 bg-emerald-50 font-medium text-emerald-900"
                                : "border-ink-200 bg-ink-50 text-ink-600"
                            }`}
                          >
                            {isInst && <CheckCircle2 className="h-3 w-3 text-emerald-600" />}
                            <span>{label}</span>
                          </span>
                        );
                      })}
                    </div>
                  </div>
                )}

                {Array.isArray(payload.data.tools) && payload.data.tools.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="font-semibold text-ink-800">
                      {t("drawerExtToolsLabel", { count: payload.data.tools.length })}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {payload.data.tools.map((toolName) => (
                        <code
                          key={toolName}
                          className="rounded border border-sky-200 bg-sky-50 px-1.5 py-0.5 font-mono text-[11px] text-sky-900"
                        >
                          {toolName}
                        </code>
                      ))}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="font-semibold text-ink-800">{t("drawerExtEnvTableTitle")}</div>
                  {extEnvSpecs.length === 0 ? (
                    <p className="text-[11px] text-emerald-800">{t("drawerExtNoEnvHint")}</p>
                  ) : (
                    <div className="overflow-x-auto rounded-lg border border-ink-200">
                      <table className="w-full border-collapse text-left text-[11px]">
                        <thead className="bg-ink-50 text-[10px] text-ink-600">
                          <tr className="border-b border-ink-200">
                            <th className="px-2.5 py-1.5 font-semibold">{t("drawerExtEnvColName")}</th>
                            <th className="px-2.5 py-1.5 font-semibold">{t("drawerExtEnvColRequired")}</th>
                            <th className="px-2.5 py-1.5 font-semibold">{t("drawerExtEnvColSecret")}</th>
                            <th className="px-2.5 py-1.5 font-semibold">{t("drawerExtEnvColDesc")}</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-ink-100">
                          {extEnvSpecs.map((spec) => (
                            <tr key={spec.name}>
                              <td className="px-2.5 py-1.5 font-mono font-semibold text-ink-900">
                                {spec.name}
                              </td>
                              <td className="px-2.5 py-1.5">
                                <Badge tone={spec.required ? "warn" : "neutral"}>
                                  {spec.required
                                    ? t("drawerExtEnvRequiredTag")
                                    : t("drawerExtEnvOptionalTag")}
                                </Badge>
                              </td>
                              <td className="px-2.5 py-1.5">
                                <Badge tone={spec.secret ? "accent" : "neutral"}>
                                  {spec.secret
                                    ? t("drawerExtEnvSecretTag")
                                    : t("drawerExtEnvPlainTag")}
                                </Badge>
                              </td>
                              <td className="px-2.5 py-1.5 text-ink-600 break-words">
                                {spec.description || "-"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {payload.data.skill_markdown && payload.data.skill_markdown.trim() && (
                  <details className="rounded-lg border border-ink-200 bg-ink-50/70 p-2.5">
                    <summary className="cursor-pointer font-semibold text-ink-800">
                      {t("drawerExtSkillMdPreview")}
                    </summary>
                    <pre className="mt-2 max-h-60 overflow-auto whitespace-pre-wrap rounded-lg bg-ink-950 p-2.5 font-mono text-[11px] text-ink-100">
                      {payload.data.skill_markdown}
                    </pre>
                  </details>
                )}

                {pluginBundle && (
                  <div className="space-y-2 rounded-lg border border-indigo-200 bg-indigo-50/50 p-3">
                    <div className="font-semibold text-indigo-950">
                      {t("drawerExtPluginBundleTitle")}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <Badge tone="good">
                        {t("drawerExtPluginSkillsCount", { count: pluginBundle.skills.length })}
                      </Badge>
                      <Badge tone="accent">
                        {t("drawerExtPluginMcpCount", {
                          count: Object.keys(pluginBundle.mcp_servers).length,
                        })}
                      </Badge>
                      <Badge tone="neutral">
                        {t("drawerExtPluginSlashCount", {
                          count: pluginBundle.slash_commands.length,
                        })}
                      </Badge>
                      {pluginBundle.rules_markdown && (
                        <Badge tone="warn">{t("drawerExtPluginRulesIncluded")}</Badge>
                      )}
                    </div>
                    {pluginBundle.skills.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {pluginBundle.skills.map((s) => (
                          <code
                            key={s.slug}
                            className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-ink-800"
                          >
                            {s.slug}
                          </code>
                        ))}
                      </div>
                    )}
                    {Object.keys(pluginBundle.mcp_servers).length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {Object.keys(pluginBundle.mcp_servers).map((mcpKey) => (
                          <code
                            key={mcpKey}
                            className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-indigo-900"
                          >
                            {mcpKey}
                          </code>
                        ))}
                      </div>
                    )}
                    {pluginBundle.slash_commands.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {pluginBundle.slash_commands.map((cmd) => (
                          <code
                            key={cmd.name}
                            className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-emerald-900"
                          >
                            {cmd.name.startsWith("/") ? cmd.name : `/${cmd.name}`}
                          </code>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {payload.kind === "solution" && (
              <div className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5">
                <div className="space-y-1.5">
                  <div className="font-semibold text-ink-900">
                    {t("drawerSolComponentsOssTitle", {
                      count: payload.data.oss_project_ids.length,
                    })}
                  </div>
                  <div className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                    {payload.data.oss_project_ids.map((id) => {
                      const resolved = ossLookup?.get(id) ?? ossLookup?.get(id.toLowerCase());
                      return (
                        <div
                          key={id}
                          className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                        >
                          <div className="min-w-0">
                            <div className="font-semibold text-ink-900">
                              {resolved ? resolved.title || resolved.name : id}
                            </div>
                            {resolved?.summary && (
                              <div className="truncate text-[11px] text-ink-500">
                                {resolved.summary}
                              </div>
                            )}
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            {resolved?.default_port ? (
                              <Badge tone="accent">{`:${resolved.default_port}`}</Badge>
                            ) : null}
                            {resolved?.recommended_preset && (
                              <Badge tone="neutral">{resolved.recommended_preset}</Badge>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="font-semibold text-ink-900">
                    {t("drawerSolComponentsSkillTitle", {
                      count: payload.data.skill_ids.length,
                    })}
                  </div>
                  <div className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                    {payload.data.skill_ids.map((id) => {
                      const resolved = skillLookup?.get(id) ?? skillLookup?.get(id.toLowerCase());
                      return (
                        <div
                          key={id}
                          className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                        >
                          <div className="min-w-0">
                            <div className="font-semibold text-ink-900">
                              {resolved ? resolved.title || resolved.name : id}
                            </div>
                            {resolved?.summary && (
                              <div className="truncate text-[11px] text-ink-500">
                                {resolved.summary}
                              </div>
                            )}
                          </div>
                          <Badge tone="good">{resolved?.kind ?? "skill"}</Badge>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {Array.isArray(payload.data.env_specs) && payload.data.env_specs.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="font-semibold text-ink-900">
                      {t("drawerSolEnvRollupTitle", { count: payload.data.env_specs.length })}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {payload.data.env_specs.map((spec) => (
                        <code
                          key={spec.name}
                          className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 font-mono text-[11px] text-amber-950"
                        >
                          {spec.name}
                          {spec.required ? "*" : ""}
                        </code>
                      ))}
                    </div>
                  </div>
                )}

                {solutionWorkflowNodes.length > 0 && (
                  <div className="space-y-1.5 rounded-lg border border-ink-200 bg-ink-50/70 p-2.5">
                    <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                      <Workflow className="h-3.5 w-3.5 text-accent" />
                      <span>
                        {t("drawerSolWorkflowSummaryTitle", {
                          count: solutionWorkflowNodes.length,
                        })}
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {solutionWorkflowNodes.map((node) => (
                        <Badge key={node.id} tone="neutral">
                          {`${node.label} (${node.kind})`}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {payload.kind === "channel_tpl" && (
              <div className="space-y-2.5 rounded-xl border border-amber-200 bg-amber-50/40 p-3.5">
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone="accent">
                    {`${t("drawerChannelMetaResourceKind")}: ${payload.data.resource_kind}`}
                  </Badge>
                  {payload.data.visibility && (
                    <Badge tone="neutral">
                      {`${t("drawerChannelMetaVisibility")}: ${payload.data.visibility}`}
                    </Badge>
                  )}
                  {payload.data.review_status && (
                    <Badge tone={payload.data.review_status === "approved" ? "good" : "warn"}>
                      {`${t("drawerChannelMetaReviewStatus")}: ${payload.data.review_status}`}
                    </Badge>
                  )}
                  {channelCategoryLabels && (
                    <Badge tone="good">
                      {`${t("drawerChannelMetaCategory")}: ${channelCategoryLabels.primaryLabel}${
                        channelCategoryLabels.subLabel ? ` / ${channelCategoryLabels.subLabel}` : ""
                      }`}
                    </Badge>
                  )}
                </div>
                <div className="font-mono text-[11px] text-ink-500">
                  {payload.data.template_id}
                </div>
                {Array.isArray(payload.data.tags) && payload.data.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {payload.data.tags.map((tg) => (
                      <span
                        key={tg}
                        className="rounded-full bg-white px-2 py-0.5 font-mono text-[10px] text-ink-600"
                      >
                        {tg}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}

            {payload.kind === "connector" && (
              <div className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5">
                <div className="flex flex-wrap gap-1.5">
                  {payload.data.region && (
                    <Badge tone="neutral">
                      {`${t("drawerConnectorMetaRegion")}: ${payload.data.region.toUpperCase()}`}
                    </Badge>
                  )}
                  {payload.data.transport_priority && (
                    <Badge tone="good">
                      {`${t("drawerConnectorMetaTransport")}: ${payload.data.transport_priority}`}
                    </Badge>
                  )}
                  {payload.data.auth_kind && (
                    <Badge tone="accent">
                      {`${t("drawerConnectorMetaAuth")}: ${payload.data.auth_kind}`}
                    </Badge>
                  )}
                </div>
                {payload.data.remote_mcp_url && (
                  <div className="space-y-0.5">
                    <div className="font-semibold text-ink-700">
                      {t("drawerConnectorMetaEndpoint")}
                    </div>
                    <code className="block break-all rounded bg-ink-100 px-2 py-1 font-mono text-[11px] text-ink-800">
                      {payload.data.remote_mcp_url}
                    </code>
                  </div>
                )}
                {Array.isArray(payload.data.capabilities) && payload.data.capabilities.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="font-semibold text-ink-800">
                      {t("drawerConnectorCapabilitiesTitle", {
                        count: payload.data.capabilities.length,
                      })}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {payload.data.capabilities.map((cap) => (
                        <code
                          key={cap}
                          className="rounded border border-ink-200 bg-ink-50 px-2 py-0.5 font-mono text-[11px] text-ink-700"
                        >
                          {cap}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {payload.kind === "workflow_tpl" && (
              <div className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5">
                <div className="flex flex-wrap gap-1.5">
                  {workflowCategoryLabels && (
                    <Badge tone="accent">
                      {`${workflowCategoryLabels.primaryLabel}${
                        workflowCategoryLabels.subLabel
                          ? ` / ${workflowCategoryLabels.subLabel}`
                          : ""
                      }`}
                    </Badge>
                  )}
                  <Badge tone={payload.data.scope === "channel" ? "warn" : "good"}>
                    {payload.data.scope === "channel"
                      ? t("wfTemplatesScopeChannelBadge")
                      : t("wfTemplatesScopeOfficialBadge")}
                  </Badge>
                </div>
                {Array.isArray(payload.data.tags) && payload.data.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {payload.data.tags.map((tg) => (
                      <span
                        key={tg}
                        className="rounded-full bg-ink-100 px-2 py-0.5 font-mono text-[10px] text-ink-600"
                      >
                        {tg}
                      </span>
                    ))}
                  </div>
                )}
                {workflowPreviewNodes.length > 0 && (
                  <div className="space-y-1.5 rounded-lg border border-ink-200 bg-ink-50/70 p-2.5">
                    <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                      <Workflow className="h-3.5 w-3.5 text-accent" />
                      <span>
                        {t("drawerWfStepsTitle", { count: workflowPreviewNodes.length })}
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {workflowPreviewNodes.map((node) => (
                        <Badge key={node.id} tone="neutral">
                          {`${node.label} (${node.kind})`}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Section D: Community Rating & Structured Feedback */}
          <section data-testid="drawer-section-vote-feedback">
            <TemplateVoteAndFeedbackPanel
              key={`${voteTarget.scope}:${voteTarget.templateKind}:${voteTarget.templateId}`}
              scope={voteTarget.scope}
              templateKind={voteTarget.templateKind}
              templateId={voteTarget.templateId}
              templateTitle={displayTitle}
              templateVersion={version || undefined}
              apiBaseUrl={apiBaseUrl}
              workspaceId={workspaceId}
              dynamicTaxonomy={dynamicTaxonomy}
              initialSummary={resolvedInitialVoteSummary}
              onVoteUpdated={(nextSummary) => onVoteUpdated?.(voteTarget, nextSummary)}
              dispatch={dispatch}
            />
          </section>
        </div>

        {/* Sticky Footer CTAs */}
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-ink-200 bg-ink-50/60 px-5 py-3">
          {payload.kind === "project_tpl" && (
            <>
              {payload.data.is_demo && onRunDemoTemplate && (
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy || demoRunning}
                  data-testid="drawer-tpl-run-demo-btn"
                  onClick={() => onRunDemoTemplate(payload.data)}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t("drawerTplRunDemoBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                disabled={busy}
                data-testid="drawer-tpl-create-project-btn"
                onClick={() => onCreateProjectFromTemplate?.(payload.data)}
              >
                <FolderPlus className="h-3.5 w-3.5" />
                <span>{t("drawerTplCreateProjectBtn")}</span>
              </Button>
            </>
          )}

          {payload.kind === "oss" && ossDeliveryForm === "deployable_service" && (
            <>
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                data-testid="drawer-oss-delegate-btn"
                onClick={() => onDeployOssContainer?.(true)}
              >
                <Bot className="h-3.5 w-3.5" />
                <span>{t("drawerOssDelegateAgentBtn")}</span>
              </Button>
              <Button
                size="sm"
                disabled={busy}
                data-testid="drawer-oss-deploy-btn"
                onClick={() => onDeployOssContainer?.(false)}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t("drawerOssDeployContainerBtn")}</span>
              </Button>
            </>
          )}

          {payload.kind === "oss" && ossDeliveryForm === "dev_framework_starter" && (
            <Button
              size="sm"
              disabled={busy || !payload.data.url?.trim()}
              data-testid="drawer-oss-import-dev-btn"
              onClick={() => onImportOssDevProject?.(payload.data.url)}
            >
              <FolderPlus className="h-3.5 w-3.5" />
              <span>{t("drawerOssImportDevProjectBtn")}</span>
            </Button>
          )}

          {(payload.kind === "skill" || payload.kind === "plugin" || payload.kind === "mcp") && (
            <Button
              size="sm"
              disabled={busy}
              data-testid="drawer-ext-mount-btn"
              onClick={() => onConfigureMountExtension?.(payload.data)}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>{t("drawerExtConfigureMountBtn")}</span>
            </Button>
          )}

          {payload.kind === "solution" && (
            <Button
              size="sm"
              disabled={busy}
              data-testid="drawer-sol-deploy-btn"
              onClick={() => onDeploySolution?.(payload.data)}
            >
              <Layers className="h-3.5 w-3.5" />
              <span>{t("drawerSolDeploySuiteBtn")}</span>
            </Button>
          )}

          {payload.kind === "workflow_tpl" && onInstantiateWorkflowTemplate && (
            <Button
              size="sm"
              disabled={busy}
              data-testid="drawer-wf-instantiate-btn"
              onClick={() => onInstantiateWorkflowTemplate(payload.data)}
            >
              <Workflow className="h-3.5 w-3.5" />
              <span>{t("drawerWfInstantiateBtn")}</span>
            </Button>
          )}

          {payload.kind === "connector" && onConnectConnector && (
            <Button
              size="sm"
              disabled={busy}
              data-testid="drawer-connector-connect-btn"
              onClick={() => onConnectConnector(payload.data)}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              <span>{t("ux4ConnConfigureBtn")}</span>
            </Button>
          )}

          {(payload.kind === "channel_tpl" ||
            payload.kind === "connector" ||
            payload.kind === "workflow_tpl" ||
            (payload.kind === "oss" && ossDeliveryForm === "cli_desktop_tool")) && (
            <Button size="sm" variant="secondary" onClick={onClose}>
              <span>{t("close")}</span>
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
