import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Box,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ClipboardList,
  ExternalLink,
  Eye,
  EyeOff,
  FolderOpen,
  FolderPlus,
  GitBranch,
  Layers,
  LayoutGrid,
  Package,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
  Terminal,
  ThumbsUp,
  Trash2,
  Upload,
  Workflow,
  X,
} from "lucide-react";
import type {
  CatalogEnvVarSpec,
  CatalogTaxonomyBundle,
  HardwareReport_Serialize,
  InstalledExtensionRecord,
} from "../bindings";
import { isAgentAdapterInstalled, mergeRegisteredAgents } from "../utils/agentAdapters";
import TemplateDetailDrawer, {
  type DrawerCliToolProbe,
  type DrawerExtensionData,
  type DrawerOssData,
  type DrawerOssProbeReport,
  type DrawerSecurityFinding,
  type TemplateDetailDrawerPayload,
} from "../components/TemplateDetailDrawer";
import {
  extractVoteSummariesMap,
  normalizeVoteSummary,
  type NormalizedVoteSummary,
} from "../components/TemplateVoteAndFeedbackPanel";
export interface IndustrySolutionItemDto {
  solution_id: string;
  slug: string;
  industry_key: string;
  name: string;
  title_en?: string;
  summary: string;
  description_md?: string;
  oss_project_ids: string[];
  skill_ids: string[];
  sample_workflow_json?: string | null;
  min_ram_gb?: number;
  env_specs?: CatalogEnvVarSpec[];
  status: string;
  version: string;
  updated_by?: string;
  updated_at?: string;
}

interface IndustrySolutionListResponseDto {
  ok: boolean;
  catalog_version: string;
  sequence: number;
  items: IndustrySolutionItemDto[];
  sync_source: string;
}
import TemplateDemoPanel, { isDemoTemplate, useTemplateDemos } from "../components/TemplateDemoPanel";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import OpenSourceProjectsView from "./OpenSourceProjectsView";
import SkillsView from "./SkillsView";
import {
  classifyLicenseRisk,
  mergeDynamicCatalogTaxonomy,
  resolveAccessLabelKey,
  resolveCategoryLabelKeys,
  resolveDeliveryFormLabelKey,
  resolveDynamicCategoryLabels,
  resolvePublisherTypeLabelKey,
  resolveRuntimeLabelKey,
  resolveTagLabel,
} from "../utils/templateTaxonomy";
import { translate, useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  hasUiBridge,
  isTauriRuntime,
  openExternalUrl,
  pickDirectory,
  pickFile,
  runHardwareDoctor,
  type AgentAdapterDto,
  type CloudTemplateItemDto,
  type IndexedProjectDto,
  type OfficialTemplateSummaryDto,
  type ProfileRuntimeInfo,
  type WizardTemplatePrefill,
} from "../services/bridge";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import {
  fetchFadeTemplateCatalog,
  type FadeEvaluatedTemplateDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import type { ManagedContainerDto } from "./ContainersView";

export type TemplateSubTab =
  | "oss"
  | "mcp"
  | "plugins"
  | "channelTemplates"
  | "skills"
  | "projectTemplates"
  | "industrySolutions";

const INDUSTRY_OPTIONS: ReadonlyArray<{ key: string; labelKey: MessageKey }> = [
  { key: "ecommerce-retail", labelKey: "industryKeyEcommerceRetail" },
  { key: "food-local-life", labelKey: "industryKeyFoodLocalLife" },
  { key: "education-training", labelKey: "industryKeyEducationTraining" },
  { key: "healthcare-clinic", labelKey: "industryKeyHealthcareClinic" },
  { key: "manufacturing-mes", labelKey: "industryKeyManufacturingMes" },
  { key: "logistics-warehousing", labelKey: "industryKeyLogisticsWarehousing" },
  { key: "finance-smb-erp", labelKey: "industryKeyFinanceSmbErp" },
  { key: "legal-contracts", labelKey: "industryKeyLegalContracts" },
  { key: "real-estate-property", labelKey: "industryKeyRealEstateProperty" },
  { key: "hr-recruiting", labelKey: "industryKeyHrRecruiting" },
  { key: "marketing-content", labelKey: "industryKeyMarketingContent" },
  { key: "support-ticketing", labelKey: "industryKeySupportTicketing" },
  { key: "data-analytics-bi", labelKey: "industryKeyDataAnalyticsBi" },
  { key: "hospitality-travel", labelKey: "industryKeyHospitalityTravel" },
  { key: "gov-nonprofit-community", labelKey: "industryKeyGovNonprofitCommunity" },
  { key: "agriculture", labelKey: "industryKeyAgriculture" },
  { key: "gaming-entertainment", labelKey: "industryKeyGamingEntertainment" },
  { key: "automotive-service", labelKey: "industryKeyAutomotiveService" },
];

interface RemoteServerBrief {
  server_id: string;
  name: string;
  host?: string;
}

interface OrgTemplateCatalogEntryDto {
  template_id: string;
  name: string;
  resource_kind: string;
  visibility?: string;
  latest_version?: string;
  approved_internal?: boolean;
  review_status?: string;
  size_bytes?: number;
  storage_backend?: string;
  summary?: string;
  source_scope?: string;
  source_origin?: string;
  digest?: string | null;
  primary_category?: string | null;
  subcategory?: string | null;
  tags?: string[];
  vote_summary?: {
    helpful: number;
    not_helpful: number;
    inaccurate: number;
    total?: number;
    my_vote?: string | null;
  } | null;
}

export type ExtendedFadeEvaluatedTemplateDto = FadeEvaluatedTemplateDto & {
  source_scope?: string;
  source_origin?: string;
  installable?: boolean;
  executor_kind?: string | null;
  unavailable_reason?: string | null;
  digest?: string | null;
  package_sha256?: string | null;
};

export interface ParsedCloudTemplatesPage {
  templates: CloudTemplateItemDto[];
  next_cursor: string | null;
  has_more: boolean;
  total_visible: number | null;
}

/**
 * T04: Strictly parse `cloud_templates_list` response from `data.templates`
 * (never reading broken `data.items`), preserving keyset pagination metadata.
 */
export function parseCloudTemplatesResponse(data: unknown): ParsedCloudTemplatesPage | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  if (!Array.isArray(rec.templates)) return null;
  const next_cursor =
    typeof rec.next_cursor === "string" && rec.next_cursor.trim()
      ? rec.next_cursor.trim()
      : null;
  const has_more = rec.has_more === true;
  const total_visible =
    typeof rec.total_visible === "number" && Number.isFinite(rec.total_visible)
      ? rec.total_visible
      : null;
  return {
    templates: rec.templates as CloudTemplateItemDto[],
    next_cursor,
    has_more,
    total_visible,
  };
}

export type TemplateSourceOrigin =
  | "official_curated"
  | "official_indexed"
  | "community"
  | "org_private";

export function resolveTemplateSourceOrigin(
  item: Pick<ExtendedFadeEvaluatedTemplateDto, "source_origin" | "source_scope" | "entry">
): TemplateSourceOrigin {
  if (
    item.source_origin === "official_curated" ||
    item.source_origin === "official_indexed" ||
    item.source_origin === "community" ||
    item.source_origin === "org_private"
  ) {
    return item.source_origin;
  }
  if (item.source_scope === "this_org" || item.entry.catalog_scope === "org_private") {
    return "org_private";
  }
  if (item.entry.catalog_scope === "public_community") {
    return "community";
  }
  if (item.entry.official_maintained) {
    return "official_curated";
  }
  return "official_indexed";
}

export function formatSourceOriginBadge(
  origin: TemplateSourceOrigin,
  lang: "zh" | "en"
): { label: string; tone: "good" | "neutral" | "accent" | "warn" } {
  switch (origin) {
    case "official_curated":
      return { label: translate(lang, "tplSrcOfficialCurated"), tone: "good" };
    case "official_indexed":
      return { label: translate(lang, "tplSrcOfficialIndexed"), tone: "neutral" };
    case "community":
      return { label: translate(lang, "tplSrcCommunity"), tone: "accent" };
    case "org_private":
      return { label: translate(lang, "tplSrcThisOrg"), tone: "warn" };
  }
}

function bumpPatchVersion(version?: string | null): string {
  const clean = (version ?? "").trim().replace(/^v/i, "");
  const parts = clean.split(".").map((s) => Number.parseInt(s, 10));
  if (parts.length >= 3 && parts.slice(0, 3).every((n) => Number.isFinite(n) && n >= 0)) {
    return `${parts[0]}.${parts[1]}.${parts[2] + 1}`;
  }
  return "1.0.1";
}

function isThisOrgEvaluatedTemplate(item: ExtendedFadeEvaluatedTemplateDto): boolean {
  return (
    item.source_origin === "org_private" ||
    item.source_scope === "this_org" ||
    item.entry.catalog_scope === "org_private"
  );
}

interface OssItem {
  id: number;
  slug?: string;
  cat: string;
  sub?: string;
  primary_category?: string;
  subcategory?: string;
  delivery_form?: string;
  name: string;
  title?: string;
  title_en?: string;
  url: string;
  homepage?: string;
  docs_url?: string;
  license?: string;
  lang: string;
  stars: number;
  tags?: string;
  desc: string;
  summary?: string;
  description_md?: string;
  install_hint?: string;
  recommended_preset?: string;
  default_port?: number;
  min_ram_gb?: number;
  env_specs?: CatalogEnvVarSpec[];
  tier: string;
}

interface ProbeDto extends DrawerOssProbeReport {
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

interface InstallTaskDto {
  task_id: string;
  repo_name: string;
  git_url: string;
  container_id?: string | null;
  assigned_agent_id: string;
  status: string;
  rules_text: string;
  requirements_text: string;
  task_doc_path: string;
  progress_logs: string[];
  updated_at: string;
}

interface SkillItem {
  id: string;
  slug: string;
  name: string;
  title?: string;
  title_en?: string;
  kind: string;
  source_tier?: string;
  primary_category?: string;
  subcategory?: string;
  category_name: string;
  publisher: string;
  publisher_type?: string;
  url?: string;
  docs_url?: string;
  summary?: string;
  description: string;
  description_md?: string;
  install_cmd: string;
  skill_markdown?: string;
  plugin_manifest_json?: string | null;
  content_sha256?: string;
  tags?: string[];
  compatible_agents?: string[];
  required_env_keys?: string[];
  env_specs?: CatalogEnvVarSpec[];
  default_args?: string[];
  tools?: string[];
  runtime?: string;
  auth_kind?: string;
  access?: string;
  version?: string;
  license?: string;
}

function splitTagCsv(raw?: string | null): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function resolveEnvSpecsForSkill(sk: Pick<SkillItem, "env_specs" | "required_env_keys">): CatalogEnvVarSpec[] {
  if (Array.isArray(sk.env_specs) && sk.env_specs.length > 0) {
    return sk.env_specs;
  }
  if (Array.isArray(sk.required_env_keys) && sk.required_env_keys.length > 0) {
    return sk.required_env_keys.map((name) => ({
      name,
      required: true,
      secret: true,
      description: "",
    }));
  }
  return [];
}

function previewMountTargetPath(
  agentId: string,
  scope: "global" | "project",
  kind: string,
  slug: string,
  projectDir: string
): string {
  const cleanSlug = slug.trim() || "extension";
  const projRoot = projectDir.trim().replace(/[\\/]+$/, "") || "<project>";
  if (kind.startsWith("mcp")) {
    if (scope === "project") {
      if (agentId === "cursor") return `${projRoot}/.cursor/mcp.json`;
      if (agentId === "vscode" || agentId === "github-copilot") return `${projRoot}/.vscode/mcp.json`;
      return `${projRoot}/.mcp.json`;
    }
    if (agentId === "claude-code") return "~/.claude.json";
    if (agentId === "cursor") return "~/.cursor/mcp.json";
    if (agentId === "codex") return "~/.codex/config.toml";
    if (agentId === "gemini-cli") return "~/.gemini/settings.json";
    return `~/.${agentId}/mcp.json`;
  }
  if (kind === "agent_plugin" || kind === "plugin") {
    return scope === "project"
      ? `${projRoot}/.agents/plugins/${cleanSlug}/`
      : `~/.agents/plugins/${cleanSlug}/`;
  }
  return scope === "project"
    ? `${projRoot}/.agents/skills/${cleanSlug}/SKILL.md`
    : `~/.agents/skills/${cleanSlug}/SKILL.md`;
}

function emitGlobalNav(view: string, detail?: { focusId?: string | null; subTab?: string }) {
  if (typeof window === "undefined") return;
  window.dispatchEvent(
    new CustomEvent("wpmmcc:navigate-global", {
      detail: { view, ...detail },
    })
  );
}

function parseKeyValueLines(raw: string, sep: "=" | ":"): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(sep);
    if (idx <= 0) continue;
    const k = trimmed.slice(0, idx).trim();
    const v = trimmed.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

interface Props {
  projectDir: string;
  projects?: readonly IndexedProjectDto[];
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  initialSubTab?: TemplateSubTab;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onOpenWizard: () => void;
  activeWorkspace?: FadeWorkspaceDto;
  onInstallTemplateToApps?: (templateId: string) => void;
  onUseTemplateInWizard?: (prefill: WizardTemplatePrefill) => void;
  onUseGitHubRepository?: (gitUrl: string) => void;
  onNavigateToSafety?: () => void;
  initialIndustrySolutions?: IndustrySolutionItemDto[];
}

export default function TemplatesView({
  projectDir,
  projects = [],
  refreshToken,
  profileInfo,
  initialSubTab = "oss",
  onSelectProjectDir,
  onProjectsChanged,
  activeWorkspace,
  onInstallTemplateToApps,
  onOpenWizard,
  onUseTemplateInWizard,
  onUseGitHubRepository,
  initialIndustrySolutions = [],
}: Props) {
  const { t, lang } = useI18n();
  const [showTasks, setShowTasks] = useState(false);
  const subTab = initialSubTab === "oss" && showTasks ? "tasks" : initialSubTab;
  const isChannelCatalog = subTab === "channelTemplates" && activeWorkspace?.workspace_type === "organization";
  const isProjectCatalog = subTab === "projectTemplates";
  const extensionKind = subTab === "skills" ? "skill" : subTab === "plugins" ? "plugin" : subTab === "mcp" ? "mcp" : null;
  const hasProjectDir = Boolean(projectDir.trim());
  const [selectedPrimaryCat, setSelectedPrimaryCat] = useState<string>("all");
  const [selectedSubCat, setSelectedSubCat] = useState<string>("all");
  const [unifiedQuery, setUnifiedQuery] = useState("");
  const [cloudTagFilter, setCloudTagFilter] = useState("");
  const [sourceOriginFilter, setSourceOriginFilter] = useState<
    "all" | TemplateSourceOrigin
  >("all");
  const canOpenPersonalProject = !activeWorkspace || activeWorkspace.workspace_type === "personal";
  const demoController = useTemplateDemos(canOpenPersonalProject, isProjectCatalog);
  const [officialTemplates, setOfficialTemplates] = useState<OfficialTemplateSummaryDto[]>([]);
  const [cloudTemplates, setCloudTemplates] = useState<CloudTemplateItemDto[]>([]);
  const [cloudPageMeta, setCloudPageMeta] = useState<{
    next_cursor: string | null;
    has_more: boolean;
    total_visible: number | null;
  }>({ next_cursor: null, has_more: false, total_visible: null });
  const [cloudLoadingMore, setCloudLoadingMore] = useState(false);
  const [cloudLoadError, setCloudLoadError] = useState<string | null>(null);
  const [tplPkgTab, setTplPkgTab] = useState<"export" | "restore">("export");
  const demoPanelRef = useRef<HTMLDivElement | null>(null);
  const [hwReport, setHwReport] = useState<HardwareReport_Serialize | null>(null);
  const [cliTools, setCliTools] = useState<DrawerCliToolProbe[]>([]);
  const [detailDrawerPayload, setDetailDrawerPayload] =
    useState<TemplateDetailDrawerPayload | null>(null);
  const [ossProbing, setOssProbing] = useState(false);
  const [postActionJump, setPostActionJump] = useState<"containers" | "agents" | null>(null);
  const [ossLookup, setOssLookup] = useState<Map<string, DrawerOssData>>(() => new Map());
  const [skillLookup, setSkillLookup] = useState<Map<string, DrawerExtensionData>>(() => new Map());
  const [fadeTemplates, setFadeTemplates] = useState<ExtendedFadeEvaluatedTemplateDto[]>([]);
  const [orgCatalogTemplates, setOrgCatalogTemplates] = useState<OrgTemplateCatalogEntryDto[]>([]);
  const [orgCatalogUnavailable, setOrgCatalogUnavailable] = useState(false);
  const [orgCatalogError, setOrgCatalogError] = useState<string | null>(null);
  const [inspectingTemplateId, setInspectingTemplateId] = useState<string | null>(null);
  const [orgSubmitReload, setOrgSubmitReload] = useState(0);
  const [orgSubmitTargetTemplateId, setOrgSubmitTargetTemplateId] = useState<string | null>(null);
  const [orgSubmitName, setOrgSubmitName] = useState("");
  const [orgSubmitKind, setOrgSubmitKind] = useState("app_template");
  const [orgSubmitVersion, setOrgSubmitVersion] = useState("1.0.0");
  const [orgSubmitSummary, setOrgSubmitSummary] = useState("");
  const [orgSubmitArchivePath, setOrgSubmitArchivePath] = useState("");
  const [orgSubmitVisibility, setOrgSubmitVisibility] = useState<"all_members" | "departments" | "members">("all_members");
  const [orgSubmitDeptIds, setOrgSubmitDeptIds] = useState("");
  const [orgSubmitMemberIds, setOrgSubmitMemberIds] = useState("");
  const [orgSubmitBusy, setOrgSubmitBusy] = useState(false);
  const [orgSubmitNotice, setOrgSubmitNotice] = useState<string | null>(null);
  const [orgSubmitError, setOrgSubmitError] = useState<string | null>(null);
  const [showAdvancedCatalogSource, setShowAdvancedCatalogSource] = useState(false);
  const [autoSyncStatus, setAutoSyncStatus] = useState<
    "idle" | "syncing" | "synced" | "offline_cache" | "failed"
  >("idle");
  const [autoSyncError, setAutoSyncError] = useState<string | null>(null);
  const requestVersionRef = useRef(0);
  const autoSyncedTabsRef = useRef<Set<string>>(new Set());
  const isPersonalFadeWorkspace = activeWorkspace?.workspace_type !== "organization";
  const activeWorkspaceId = activeWorkspace?.workspace_id ?? "personal";

  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Official Remote Catalog Sync & Dynamic 2-D Taxonomy state
  const [catalogApiUrl, setCatalogApiUrl] = useState("");
  const [catalogVersion, setCatalogVersion] = useState("2026.12.1");
  const [catalogSeq, setCatalogSeq] = useState(0);
  const [catalogSyncSource, setCatalogSyncSource] = useState("uninitialized_offline");
  const [dynamicTaxonomy, setDynamicTaxonomy] = useState<CatalogTaxonomyBundle | null>(null);

  // Dynamic Channel Templates L1/L2 + module filters & cross-module vote summaries
  const [channelModuleFilter, setChannelModuleFilter] = useState<string>("all");
  const [channelPrimaryFilter, setChannelPrimaryFilter] = useState<string>("all");
  const [channelSubFilter, setChannelSubFilter] = useState<string>("all");
  const [voteSummaryMap, setVoteSummaryMap] = useState<Record<string, NormalizedVoteSummary>>({});
  const fetchedVoteKeysRef = useRef<Set<string>>(new Set());

  const loadTemplateCatalogs = useCallback(async () => {
    const reqVersion = ++requestVersionRef.current;
    setCloudLoadError(null);
    setOrgCatalogUnavailable(false);
    setOrgCatalogError(null);

    const cloudSourceParam =
      sourceOriginFilter === "official_curated" || sourceOriginFilter === "official_indexed"
        ? "official"
        : sourceOriginFilter === "community"
          ? "community"
          : null;

    const [offRes, cldRes, rawFadeRes] = await Promise.all([
      isChannelCatalog ? null : dispatch(null, { command: "template_catalog_official" }).catch(() => null),
      isChannelCatalog ? null : dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: catalogApiUrl.trim() || null,
          profile: null,
          primary_category: selectedPrimaryCat === "all" ? null : selectedPrimaryCat,
          category: selectedSubCat === "all" ? null : selectedSubCat,
          source: cloudSourceParam,
          query: unifiedQuery.trim() || null,
          tag: cloudTagFilter.trim() || null,
          limit: 50,
          cursor: null,
        },
      }).catch((err) => ({ ok: false as const, error: { code: "ENV_UNAVAILABLE", message: String(err) }, data: null })),
      dispatch(null, {
        command: "fade_template_catalog_query",
        params: {
          workspace_id: activeWorkspaceId,
          resource_kind: isProjectCatalog ? "dev_template" : null,
          target_platform: null,
          direct_template_id: null,
        },
      }).catch(() => null),
    ]);

    if (reqVersion !== requestVersionRef.current) return;

    if (offRes?.ok && offRes.data && Array.isArray((offRes.data as { templates?: unknown[] }).templates)) {
      setOfficialTemplates((offRes.data as { templates: OfficialTemplateSummaryDto[] }).templates);
    }

    if (cldRes && cldRes.ok) {
      const parsed = parseCloudTemplatesResponse(cldRes.data);
      if (parsed) {
        setCloudTemplates(parsed.templates);
        setCloudPageMeta({
          next_cursor: parsed.next_cursor,
          has_more: parsed.has_more,
          total_visible: parsed.total_visible,
        });
        setCloudLoadError(null);
      } else {
        setCloudTemplates([]);
        setCloudPageMeta({ next_cursor: null, has_more: false, total_visible: null });
        setCloudLoadError(t("tplCloudUnexpectedFormatErr"));
      }
    } else if (cldRes && !cldRes.ok && (hasUiBridge() || isTauriRuntime())) {
      setCloudTemplates([]);
      setCloudPageMeta({ next_cursor: null, has_more: false, total_visible: null });
      setCloudLoadError(formatHumanErrorText(cldRes.error, lang));
    }

    if (rawFadeRes?.ok && rawFadeRes.data) {
      const data = rawFadeRes.data as {
        templates?: ExtendedFadeEvaluatedTemplateDto[];
        org_templates?: OrgTemplateCatalogEntryDto[];
        org_catalog_unavailable?: boolean;
        org_catalog_error?: string | null;
      };
      if (Array.isArray(data.templates)) {
        setFadeTemplates(data.templates.filter((item) => isThisOrgEvaluatedTemplate(item) === isChannelCatalog));
      } else {
        const fadeList = await fetchFadeTemplateCatalog(activeWorkspaceId).catch(() => []);
        if (reqVersion !== requestVersionRef.current) return;
        setFadeTemplates(fadeList.filter((item) => isThisOrgEvaluatedTemplate(item) === isChannelCatalog));
      }
      setOrgCatalogTemplates(isChannelCatalog && Array.isArray(data.org_templates) ? data.org_templates : []);
      if (data.org_catalog_unavailable === true) {
        setOrgCatalogUnavailable(true);
        setOrgCatalogError(data.org_catalog_error ?? null);
      } else {
        setOrgCatalogUnavailable(false);
        setOrgCatalogError(null);
      }
    } else {
      const fadeList = await fetchFadeTemplateCatalog(activeWorkspaceId).catch(() => []);
      if (reqVersion !== requestVersionRef.current) return;
      setFadeTemplates(fadeList.filter((item) => isThisOrgEvaluatedTemplate(item) === isChannelCatalog));
      setOrgCatalogTemplates([]);
    }
  }, [
    isChannelCatalog,
    isProjectCatalog,
    activeWorkspaceId,
    catalogApiUrl,
    cloudTagFilter,
    lang,
    selectedPrimaryCat,
    selectedSubCat,
    sourceOriginFilter,
    unifiedQuery,
  ]);

  const handleLoadMoreCloudTemplates = useCallback(async () => {
    if (!cloudPageMeta.has_more || !cloudPageMeta.next_cursor || cloudLoadingMore) return;
    setCloudLoadingMore(true);
    setCloudLoadError(null);
    const cloudSourceParam =
      sourceOriginFilter === "official_curated" || sourceOriginFilter === "official_indexed"
        ? "official"
        : sourceOriginFilter === "community"
          ? "community"
          : null;
    try {
      const cldRes = await dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: catalogApiUrl.trim() || null,
          profile: null,
          primary_category: selectedPrimaryCat === "all" ? null : selectedPrimaryCat,
          category: selectedSubCat === "all" ? null : selectedSubCat,
          source: cloudSourceParam,
          query: unifiedQuery.trim() || null,
          tag: cloudTagFilter.trim() || null,
          limit: 50,
          cursor: cloudPageMeta.next_cursor,
        },
      });
      if (cldRes.ok) {
        const parsed = parseCloudTemplatesResponse(cldRes.data);
        if (parsed) {
          setCloudTemplates((prev) => {
            const seen = new Set(prev.map((x) => x.id));
            return [...prev, ...parsed.templates.filter((x) => !seen.has(x.id))];
          });
          setCloudPageMeta({
            next_cursor: parsed.next_cursor,
            has_more: parsed.has_more,
            total_visible: parsed.total_visible,
          });
        }
      } else {
        setCloudLoadError(formatHumanErrorText(cldRes.error, lang));
      }
    } finally {
      setCloudLoadingMore(false);
    }
  }, [
    catalogApiUrl,
    cloudLoadingMore,
    cloudPageMeta.has_more,
    cloudPageMeta.next_cursor,
    cloudTagFilter,
    lang,
    selectedPrimaryCat,
    selectedSubCat,
    sourceOriginFilter,
    unifiedQuery,
  ]);

  // Reset workspace-scoped org catalog state immediately on workspace switch so stale org templates never linger.
  useEffect(() => {
    requestVersionRef.current += 1;
    setOrgCatalogTemplates([]);
    setOrgCatalogUnavailable(false);
    setOrgCatalogError(null);
    setOrgSubmitTargetTemplateId(null);
  }, [activeWorkspaceId]);

  useEffect(() => {
    if (!isProjectCatalog && !isChannelCatalog) return;
    const timer = window.setTimeout(() => {
      void loadTemplateCatalogs();
    }, unifiedQuery.trim() || cloudTagFilter.trim() ? 220 : 0);
    return () => {
      window.clearTimeout(timer);
      requestVersionRef.current += 1;
    };
  }, [isProjectCatalog, isChannelCatalog, loadTemplateCatalogs, refreshToken, orgSubmitReload, unifiedQuery, cloudTagFilter]);

  function handleInstallTemplateWithContext(item: ExtendedFadeEvaluatedTemplateDto) {
    try {
      if (typeof window !== "undefined" && window.sessionStorage) {
        window.sessionStorage.setItem(
          "wpmmcc.prefill_template_meta",
          JSON.stringify({
            template_id: item.entry.template_id,
            version: item.entry.version,
            digest: item.digest ?? item.package_sha256 ?? null,
            name: item.entry.name,
            summary: item.entry.summary,
            maturity: item.effective_maturity,
            source_origin: resolveTemplateSourceOrigin(item),
          })
        );
      }
    } catch {
      // ignore storage errors
    }
    onInstallTemplateToApps?.(item.entry.template_id);
  }

  async function handleMaterializeOrgTemplate(params: {
    templateId: string;
    name: string;
    version?: string | null;
    mode: "install_app" | "create_project";
  }) {
    setBusy(true);
    setNotice(null);
    setIndustryInstallReport(null);
    try {
      let targetProjectDir: string | null = null;
      if (params.mode === "create_project") {
        targetProjectDir = await pickDirectory().catch(() => null);
        if (!targetProjectDir) return;
      }
      const res = await dispatch(null, {
        command: "org_template_materialize",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            template_id: params.templateId,
            mode: params.mode,
            version: params.version ?? null,
            app_name: params.mode === "install_app" ? params.name : null,
            target_host_id: params.mode === "install_app" ? "local" : null,
            host_port: null,
            target_project_dir: targetProjectDir,
            project_name: params.mode === "create_project" ? params.name : null,
            target_agents: [],
          },
        },
      });
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
        return;
      }
      const dataObj = (res.data ?? {}) as {
        application?: { app_id?: string };
        project_root?: string;
        project?: { project_dir?: string };
      };
      if (params.mode === "install_app") {
        setNotice(t("orgTplInstalledAppOk", { name: params.name }));
        if (typeof window !== "undefined") {
          window.dispatchEvent(
            new CustomEvent("wpmmcc:navigate-global", {
              detail: {
                view: "apps",
                focusId: dataObj.application?.app_id ?? null,
              },
            })
          );
        }
      } else {
        const createdDir =
          dataObj.project_root || dataObj.project?.project_dir || targetProjectDir || "";
        onProjectsChanged();
        setNotice(
          t("orgTplCreatedProjectOk", {
            name: params.name,
            dir: createdDir || params.templateId,
          })
        );
        if (createdDir) {
          onSelectProjectDir(createdDir);
        }
      }
    } finally {
      setBusy(false);
    }
  }

  function handleOpenTemplateInWizard(item: ExtendedFadeEvaluatedTemplateDto) {
    if (resolveTemplateSourceOrigin(item) === "org_private") {
      void handleMaterializeOrgTemplate({
        templateId: item.entry.template_id,
        name: item.entry.name,
        version: item.entry.version,
        mode: "create_project",
      });
      return;
    }
    if (onUseTemplateInWizard) {
      const mappedOfficialId =
        item.entry.template_id === "tpl_official_dev_starter_t1"
          ? officialTemplates.find(
              (x) =>
                x.template_id === "official-web-fullstack-ts" ||
                x.template_id === "official-web-vite-api" ||
                x.template_id === "official-monorepo-fullstack"
            )?.template_id ?? "official-web-vite-api"
          : item.entry.template_id;
      const prefill: WizardTemplatePrefill & {
        templateVersion?: string;
        templateDigest?: string | null;
        templateName?: string;
      } = {
        mode: "official",
        officialTemplateId: mappedOfficialId,
        profile: item.entry.resource_kind === "app_template" ? "web" : null,
        templateVersion: item.entry.version,
        templateDigest: item.digest ?? item.package_sha256 ?? null,
        templateName: item.entry.name,
      };
      onUseTemplateInWizard(prefill);
    } else {
      onOpenWizard();
    }
  }

  function startSubmitNewVersionForOrgTemplate(tpl: {
    template_id: string;
    name: string;
    resource_kind: string;
    version?: string | null;
    summary?: string | null;
  }) {
    setOrgSubmitTargetTemplateId(tpl.template_id);
    setOrgSubmitName(tpl.name);
    setOrgSubmitKind(tpl.resource_kind || "app_template");
    setOrgSubmitVersion(bumpPatchVersion(tpl.version));
    setOrgSubmitSummary(tpl.summary ?? "");
    setOrgSubmitError(null);
    setOrgSubmitNotice(null);
    document.getElementById("channel-template-submission")?.scrollIntoView({ block: "start" });
  }

  async function handleBrowseOrgTemplateArchive() {
    const selected = await pickFile();
    if (selected) setOrgSubmitArchivePath(selected);
  }

  async function handleSubmitOrgTemplate() {
    if (!activeWorkspace || isPersonalFadeWorkspace) return;
    if (!orgSubmitName.trim() || !orgSubmitArchivePath.trim()) {
      setOrgSubmitError(t("wizardLocalPathLabel"));
      return;
    }
    setOrgSubmitBusy(true);
    setOrgSubmitNotice(null);
    setOrgSubmitError(null);
    try {
      const visible_department_ids = orgSubmitVisibility === "departments"
        ? orgSubmitDeptIds.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      const visible_member_ids = orgSubmitVisibility === "members"
        ? orgSubmitMemberIds.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      const res = await dispatch(null, {
        command: "org_template_submit",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            template_id: orgSubmitTargetTemplateId,
            name: orgSubmitName.trim(),
            resource_kind: orgSubmitKind,
            version: orgSubmitVersion.trim() || "1.0.0",
            summary: orgSubmitSummary.trim(),
            archive_path: orgSubmitArchivePath.trim(),
            visibility_mode: orgSubmitVisibility,
            visible_department_ids,
            visible_member_ids,
          },
        },
      });
      if (!res.ok) {
        setOrgSubmitError(formatHumanErrorText(res.error, lang));
      } else {
        setOrgSubmitNotice(t("orgTplSubmittedOk", { name: orgSubmitName.trim() }));
        setOrgSubmitTargetTemplateId(null);
        setOrgSubmitName("");
        setOrgSubmitSummary("");
        setOrgSubmitArchivePath("");
        setOrgSubmitReload((n) => n + 1);
      }
    } catch (e) {
      setOrgSubmitError(formatHumanErrorText(String(e), lang));
    } finally {
      setOrgSubmitBusy(false);
    }
  }

  // 1. Open-Source Projects state
  const [ossQuery, setOssQuery] = useState("");
  const [ossDomainFilter, setOssDomainFilter] = useState("all");
  const [ossSubCatFilter, setOssSubCatFilter] = useState("all");
  const [ossTagFilter, setOssTagFilter] = useState("");
  const [ossFormFilter, setOssFormFilter] = useState("all");
  const [ossPage, setOssPage] = useState(1);
  const [ossPageSize, setOssPageSize] = useState<24 | 48 | 96>(24);
  const [ossTotal, setOssTotal] = useState(0);
  const [ossItems, setOssItems] = useState<OssItem[]>([]);
  const [customGitUrl, setCustomGitUrl] = useState("https://github.com/langgenius/dify");
  const [probeResult, setProbeResult] = useState<ProbeDto | null>(null);
  const [containers, setContainers] = useState<ManagedContainerDto[]>([]);
  const [selectedContainerId, setSelectedContainerId] = useState("__auto__");
  const [autoPreset, setAutoPreset] = useState("python-ai");
  const [delegateAgentId, setDelegateAgentId] = useState("claude-code");

  // 2. Agent Install Tasks state
  const [tasks, setTasks] = useState<InstallTaskDto[]>([]);
  const [editingTask, setEditingTask] = useState<InstallTaskDto | null>(null);
  const [taskRules, setTaskRules] = useState("");
  const [taskReqs, setTaskReqs] = useState("");
  const [taskStatus, setTaskStatus] = useState("in_progress");
  const [taskNote, setTaskNote] = useState("");

  // 3. Skills / MCP / Plugins Catalog & Installed Extensions state
  const [skillQuery, setSkillQuery] = useState("");
  const [skillDomainFilter, setSkillDomainFilter] = useState("all");
  const [skillSubCatFilter, setSkillSubCatFilter] = useState("all");
  const [skillTagFilter, setSkillTagFilter] = useState("");
  const [skillCompatAgentFilter, setSkillCompatAgentFilter] = useState("all");
  const [skillPage, setSkillPage] = useState(1);
  const [skillPageSize, setSkillPageSize] = useState<24 | 48 | 96>(24);
  const [transport, setTransport] = useState<"mcp_all" | "mcp_stdio" | "mcp_http" | "mcp_sse">("mcp_all");
  const skillKindFilter = subTab === "mcp" ? transport : subTab === "plugins" ? "agent_plugin" : "skill_md";
  const skillRequest = useRef(0);
  const [skillTotal, setSkillTotal] = useState(0);
  const [skillItems, setSkillItems] = useState<SkillItem[]>([]);
  const [mountAgent, setMountAgent] = useState("claude-code");
  const [mountScope, setMountScope] = useState<"global" | "project">("global");

  // Unified Guided Extension Mount Modal state (`ext-env-mount-modal`)
  const [envMountSkill, setEnvMountSkill] = useState<SkillItem | null>(null);
  const [mountModalAgents, setMountModalAgents] = useState<string[]>(["claude-code"]);
  const [mountModalScope, setMountModalScope] = useState<"global" | "project">("global");
  const [mountModalEnvValues, setMountModalEnvValues] = useState<Record<string, string>>({});
  const [mountModalVisibleSecrets, setMountModalVisibleSecrets] = useState<Record<string, boolean>>({});
  const [mountModalError, setMountModalError] = useState<string | null>(null);
  const [envVarsDraft, setEnvVarsDraft] = useState("");
  const [headersDraft, setHeadersDraft] = useState("");
  const [extraArgsDraft, setExtraArgsDraft] = useState("");

  // Custom MCP Server modal state (`custom_mcp_mount`)
  const [customMcpModalOpen, setCustomMcpModalOpen] = useState(false);
  const [customMcpName, setCustomMcpName] = useState("");
  const [customMcpSlug, setCustomMcpSlug] = useState("");
  const [customMcpTransport, setCustomMcpTransport] = useState<"mcp_stdio" | "mcp_http" | "mcp_sse">("mcp_stdio");
  const [customMcpCmdOrUrl, setCustomMcpCmdOrUrl] = useState("");
  const [customMcpArgs, setCustomMcpArgs] = useState("");
  const [customMcpEnv, setCustomMcpEnv] = useState("");
  const [customMcpHeaders, setCustomMcpHeaders] = useState("");
  const [customMcpScope, setCustomMcpScope] = useState<"global" | "project">("global");
  const [customMcpTargetAgents, setCustomMcpTargetAgents] = useState<string[]>(["claude-code"]);

  // Installed Extensions Ledger (`installed_extensions_list` / `skill_upgrade` / `skill_rollback` / `skill_uninstall`)
  const [installedExtensions, setInstalledExtensions] = useState<InstalledExtensionRecord[]>([]);
  const [confirmUninstallId, setConfirmUninstallId] = useState<string | null>(null);

  // 4. Paid Project Templates state
  const [exportSourceDir, setExportSourceDir] = useState(projectDir);
  const [tplName, setTplName] = useState("enterprise-starter");
  const [tplVersion, setTplVersion] = useState("1.0.0");
  const [includeDocs, setIncludeDocs] = useState(true);
  const [includeTasks, setIncludeTasks] = useState(true);
  const [lastExportPath, setLastExportPath] = useState("");
  const [restoreArchivePath, setRestoreArchivePath] = useState("");
  const [restoreDestDir, setRestoreDestDir] = useState("");
  const [restoreProjName, setRestoreProjName] = useState("restored-from-template");

  // 5. Industry Solutions state (Phase 2B-M4)
  const [industrySolutions, setIndustrySolutions] = useState<IndustrySolutionItemDto[]>(
    () => initialIndustrySolutions
  );
  const [industryFilter, setIndustryFilter] = useState("all");
  const [industrySearch, setIndustrySearch] = useState("");
  const [remoteServers, setRemoteServers] = useState<RemoteServerBrief[]>([]);
  const [availableAgents, setAvailableAgents] = useState<AgentAdapterDto[]>([]);
  const [installModalSol, setInstallModalSol] = useState<IndustrySolutionItemDto | null>(
    null
  );
  const [installTargetHost, setInstallTargetHost] = useState("local");
  const [installTargetAgents, setInstallTargetAgents] = useState<string[]>(["claude-code"]);
  const [installSampleWorkflow, setInstallSampleWorkflow] = useState(true);
  const [installRemoteConfirmed, setInstallRemoteConfirmed] = useState(false);
  const [industryInstallReport, setIndustryInstallReport] = useState<{
    solutionName: string;
    appsCount: number;
    skillsCount: number;
    warnings: string[];
    importedWorkflowId: string | null;
  } | null>(null);

  const loadOss = useCallback(
    async (
      q: string,
      domain = ossDomainFilter,
      form = ossFormFilter,
      forceSync = false,
      overrideApiUrl?: string,
      pageOverride = ossPage,
      pageSizeOverride = ossPageSize,
      subCatOverride = ossSubCatFilter,
      tagOverride = ossTagFilter
    ) => {
      const cleanTag = tagOverride.trim();
      const effectiveCat = cleanTag
        ? `tag:${cleanTag}`
        : subCatOverride !== "all"
          ? `sub:${subCatOverride}`
          : domain === "all"
            ? null
            : domain;
      const res = await dispatch(null, {
        command: "oss_catalog_search",
        params: {
          query: q || null,
          category: effectiveCat,
          delivery_form: form === "all" ? null : form,
          api_base_url: (overrideApiUrl ?? catalogApiUrl).trim() || null,
          force_sync: forceSync || null,
          page: pageOverride,
          page_size: pageSizeOverride,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as {
          total: number;
          items: OssItem[];
          catalog_version?: string;
          sequence?: number;
          sync_source?: string;
          taxonomy?: CatalogTaxonomyBundle | null;
        };
        setOssTotal(d.total ?? 0);
        setOssItems(d.items ?? []);
        if (Array.isArray(d.items) && d.items.length > 0) {
          setOssLookup((prev) => {
            const next = new Map(prev);
            for (const item of d.items) {
              next.set(String(item.id), item);
              if (item.slug) next.set(item.slug.toLowerCase(), item);
              if (item.name) next.set(item.name.toLowerCase(), item);
            }
            return next;
          });
        }
        if (d.catalog_version) setCatalogVersion(d.catalog_version);
        if (typeof d.sequence === "number") setCatalogSeq(d.sequence);
        if (d.sync_source) setCatalogSyncSource(d.sync_source);
        if (d.taxonomy && typeof d.taxonomy === "object") setDynamicTaxonomy(d.taxonomy);
        return d;
      }
      return null;
    },
    [
      ossDomainFilter,
      ossFormFilter,
      ossPage,
      ossPageSize,
      ossSubCatFilter,
      ossTagFilter,
      catalogApiUrl,
    ]
  );

  const loadContainersAndTasks = useCallback(async () => {
    const [cRes, tRes] = await Promise.all([
      dispatch(null, { command: "container_list", params: {} }),
      dispatch(null, { command: "template_task_list" }),
    ]);
    if (cRes.ok && cRes.data) {
      setContainers(((cRes.data as { containers?: ManagedContainerDto[] }).containers) ?? []);
    }
    if (tRes.ok && tRes.data) {
      setTasks(((tRes.data as { tasks?: InstallTaskDto[] }).tasks) ?? []);
    }
  }, []);

  const loadSkills = useCallback(
    async (
      q: string,
      domain = skillDomainFilter,
      kind = skillKindFilter,
      forceSync = false,
      overrideApiUrl?: string,
      pageOverride = skillPage,
      pageSizeOverride = skillPageSize,
      subCatOverride = skillSubCatFilter,
      tagOverride = skillTagFilter,
      compatAgentOverride = skillCompatAgentFilter
    ) => {
      const request = ++skillRequest.current;
      const cleanTag = tagOverride.trim();
      const effectiveCategoryId =
        subCatOverride !== "all"
          ? `sub:${subCatOverride}`
          : cleanTag && domain === "all"
            ? `tag:${cleanTag}`
            : compatAgentOverride !== "all" && domain === "all"
              ? `agent:${compatAgentOverride}`
              : domain === "all"
                ? null
                : domain;
      const res = await dispatch(null, {
        command: "skill_catalog_search",
        params: {
          query: q || null,
          category_id: effectiveCategoryId,
          kind,
          api_base_url: (overrideApiUrl ?? catalogApiUrl).trim() || null,
          force_sync: forceSync || null,
          page: pageOverride,
          page_size: pageSizeOverride,
        },
      });
      if (request !== skillRequest.current) return null;
      if (res.ok && res.data) {
        const d = res.data as {
          total: number;
          items: SkillItem[];
          catalog_version?: string;
          sequence?: number;
          sync_source?: string;
          taxonomy?: CatalogTaxonomyBundle | null;
        };
        const matches = (d.items ?? []).filter((item) =>
          kind === "mcp_all"
            ? item.kind === "mcp_stdio" || item.kind === "mcp_http" || item.kind === "mcp_sse"
            : item.kind === kind
        );
        setSkillTotal(matches.length === d.items?.length ? d.total ?? matches.length : matches.length);
        setSkillItems(matches);
        if (matches.length > 0) {
          setSkillLookup((prev) => {
            const next = new Map(prev);
            for (const sk of matches) {
              next.set(sk.id, sk);
              if (sk.slug) next.set(sk.slug.toLowerCase(), sk);
            }
            return next;
          });
        }
        if (d.catalog_version) setCatalogVersion(d.catalog_version);
        if (typeof d.sequence === "number") setCatalogSeq(d.sequence);
        if (d.sync_source) setCatalogSyncSource(d.sync_source);
        if (d.taxonomy && typeof d.taxonomy === "object") setDynamicTaxonomy(d.taxonomy);
        return d;
      }
      return null;
    },
    [
      skillDomainFilter,
      skillKindFilter,
      skillPage,
      skillPageSize,
      skillSubCatFilter,
      skillTagFilter,
      skillCompatAgentFilter,
      catalogApiUrl,
    ]
  );

  const loadIndustrySolutions = useCallback(
    async (forceSync = false, overrideApiUrl?: string) => {
      const res = await dispatch(null, {
        command: "catalog_industry_solutions_list",
        params: {
          api_base_url: (overrideApiUrl ?? catalogApiUrl).trim() || null,
          industry_key: null,
          force_sync: forceSync || null,
        },
      }).catch(() => null);
      if (res?.ok && res.data && typeof res.data === "object") {
        const d = res.data as IndustrySolutionListResponseDto & {
          taxonomy?: CatalogTaxonomyBundle | null;
        };
        if (Array.isArray(d.items)) {
          setIndustrySolutions(d.items);
        }
        if (d.catalog_version) setCatalogVersion(d.catalog_version);
        if (typeof d.sequence === "number" && d.sequence > 0) setCatalogSeq(d.sequence);
        if (d.taxonomy && typeof d.taxonomy === "object") setDynamicTaxonomy(d.taxonomy);
        if (d.sync_source) {
          setCatalogSyncSource(
            d.sync_source === "cloud_api"
              ? "official_cloud_synced"
              : d.sync_source === "uninitialized_offline"
                ? "uninitialized_offline"
                : "local_verified_cache"
          );
        }
        return d;
      }
    },
    [catalogApiUrl]
  );

  const loadInstallTargetsAndAgents = useCallback(async () => {
    const [srvRes, tgtRes, agRes, toolsRes, hw] = await Promise.all([
      dispatch(null, { command: "server_list" }).catch(() => null),
      dispatch(null, { command: "remote_target_list" }).catch(() => null),
      dispatch(null, { command: "agent_scan" }).catch(() => null),
      dispatch(null, { command: "agent_tools_probe" }).catch(() => null),
      runHardwareDoctor().catch(() => null),
    ]);
    const hosts: RemoteServerBrief[] = [];
    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      const list = (srvRes.data as { servers?: RemoteServerBrief[] }).servers ?? [];
      for (const s of list) {
        if (s?.server_id && !hosts.some((h) => h.server_id === s.server_id)) {
          hosts.push(s);
        }
      }
    }
    if (tgtRes?.ok && tgtRes.data && typeof tgtRes.data === "object") {
      const list =
        (tgtRes.data as { targets?: Array<{ target_id: string; display_name: string; host: string }> })
          .targets ?? [];
      for (const tgt of list) {
        if (tgt?.target_id && !hosts.some((h) => h.server_id === tgt.target_id)) {
          hosts.push({ server_id: tgt.target_id, name: tgt.display_name || tgt.target_id, host: tgt.host });
        }
      }
    }
    setRemoteServers(hosts);
    if (agRes?.ok && agRes.data) {
      const rawAg = Array.isArray(agRes.data)
        ? (agRes.data as AgentAdapterDto[])
        : ((agRes.data as { adapters?: AgentAdapterDto[] })?.adapters ?? []);
      setAvailableAgents(rawAg.filter((a) => a.id !== "wpmmcc-mock-agent"));
    }
    if (toolsRes?.ok && toolsRes.data && Array.isArray((toolsRes.data as { tools?: unknown[] }).tools)) {
      setCliTools((toolsRes.data as { tools: DrawerCliToolProbe[] }).tools);
    }
    if (hw) {
      setHwReport(hw);
    }
  }, []);

  const handleSyncOfficialCatalogNow = useCallback(async () => {
    setBusy(true);
    setNotice(null);
    setAutoSyncStatus("syncing");
    setAutoSyncError(null);
    try {
      const d = extensionKind
        ? await loadSkills(skillQuery, skillDomainFilter, skillKindFilter, true, catalogApiUrl)
        : subTab === "industrySolutions"
          ? await loadIndustrySolutions(true, catalogApiUrl)
          : await loadOss(ossQuery, ossDomainFilter, ossFormFilter, true, catalogApiUrl);
      if (d && d.sequence) {
        setAutoSyncStatus(
          d.sync_source === "official_cloud_synced" || d.sync_source === "cloud_api" ? "synced" : "offline_cache"
        );
        setNotice(
          t("officialCatSyncedOkMsg", {
            version: d.catalog_version || "2026.12.1",
            seq: d.sequence,
          })
        );
      } else {
        setAutoSyncStatus("offline_cache");
      }
    } catch (err) {
      setAutoSyncStatus("failed");
      setAutoSyncError(formatHumanErrorText(String(err), lang));
    } finally {
      setBusy(false);
    }
  }, [
    catalogApiUrl,
    lang,
    loadIndustrySolutions,
    loadOss,
    loadSkills,
    extensionKind,
    subTab,
    ossDomainFilter,
    ossFormFilter,
    ossQuery,
    skillDomainFilter,
    skillKindFilter,
    skillQuery,
    t,
  ]);

  const loadInstalledExtensions = useCallback(async () => {
    const res = await dispatch(projectDir.trim() || null, {
      command: "installed_extensions_list",
      params: { workspace_id: activeWorkspaceId },
    }).catch(() => null);
    if (res?.ok && res.data && typeof res.data === "object") {
      const items = (res.data as { items?: InstalledExtensionRecord[] }).items;
      setInstalledExtensions(Array.isArray(items) ? items : []);
    }
  }, [activeWorkspaceId, projectDir]);

  useEffect(() => {
    if (subTab !== "oss") return;
    void (async () => {
      const d = await loadOss(
        ossQuery,
        ossDomainFilter,
        ossFormFilter,
        false,
        undefined,
        ossPage,
        ossPageSize,
        ossSubCatFilter,
        ossTagFilter
      );
      if (
        !autoSyncedTabsRef.current.has("oss") &&
        (hasUiBridge() || isTauriRuntime()) &&
        (!d || d.sync_source === "uninitialized_offline")
      ) {
        autoSyncedTabsRef.current.add("oss");
        await handleSyncOfficialCatalogNow();
      } else if (d?.sync_source === "official_cloud_synced") {
        setAutoSyncStatus("synced");
      } else if (d?.sync_source === "local_verified_cache") {
        setAutoSyncStatus("offline_cache");
      }
    })();
  }, [
    subTab,
    ossDomainFilter,
    ossSubCatFilter,
    ossFormFilter,
    ossPage,
    ossPageSize,
    refreshToken,
    activeWorkspaceId,
  ]);

  useEffect(() => {
    if (!extensionKind) return;
    void (async () => {
      const [d] = await Promise.all([
        loadSkills(
          skillQuery,
          skillDomainFilter,
          skillKindFilter,
          false,
          undefined,
          skillPage,
          skillPageSize,
          skillSubCatFilter,
          skillTagFilter,
          skillCompatAgentFilter
        ),
        loadInstalledExtensions(),
      ]);
      if (
        !autoSyncedTabsRef.current.has(subTab) &&
        (hasUiBridge() || isTauriRuntime()) &&
        (!d || d.sync_source === "uninitialized_offline")
      ) {
        autoSyncedTabsRef.current.add(subTab);
        await handleSyncOfficialCatalogNow();
      }
    })();
    return () => { skillRequest.current += 1; };
  }, [
    extensionKind,
    subTab,
    skillDomainFilter,
    skillSubCatFilter,
    skillCompatAgentFilter,
    skillKindFilter,
    skillPage,
    skillPageSize,
    refreshToken,
    loadInstalledExtensions,
  ]);

  useEffect(() => {
    if (subTab !== "industrySolutions") return;
    void (async () => {
      const d = await loadIndustrySolutions(false);
      if (
        !autoSyncedTabsRef.current.has("industrySolutions") &&
        (hasUiBridge() || isTauriRuntime()) &&
        (!d || d.sync_source === "uninitialized_offline")
      ) {
        autoSyncedTabsRef.current.add("industrySolutions");
        await handleSyncOfficialCatalogNow();
      }
    })();
  }, [subTab, loadIndustrySolutions, refreshToken]);

  useEffect(() => {
    if (subTab === "oss" || extensionKind || subTab === "industrySolutions" || isProjectCatalog) {
      void loadInstallTargetsAndAgents();
    }
  }, [subTab, extensionKind, isProjectCatalog, loadInstallTargetsAndAgents, refreshToken]);

  useEffect(() => {
    if (!envMountSkill) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !busy) {
        ev.preventDefault();
        setEnvMountSkill(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [envMountSkill, busy]);

  useEffect(() => {
    if (initialSubTab === "oss") void loadContainersAndTasks();
  }, [initialSubTab, loadContainersAndTasks, refreshToken]);

  useEffect(() => {
    if (projectDir && !exportSourceDir) {
      setExportSourceDir(projectDir);
    } else if (!exportSourceDir && projects[0]) {
      setExportSourceDir(projects[0].root_path);
    }
  }, [projectDir, projects, exportSourceDir]);

  const handleProbeRepo = async (url: string) => {
    setCustomGitUrl(url);
    setOssProbing(true);
    setBusy(true);
    setNotice(null);
    setPostActionJump(null);
    try {
      const res = await dispatch(null, {
        command: "oss_repo_probe",
        params: { git_url_or_path: url },
      });
      if (res.ok && res.data) {
        const rep = res.data as ProbeDto;
        setProbeResult(rep);
        setAutoPreset(rep.recommended_preset || "node-ts");
      } else {
        setNotice(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setOssProbing(false);
      setBusy(false);
    }
  };

  const handleInstallOss = async (delegateToAgent: boolean) => {
    if (!customGitUrl.trim()) return;
    setBusy(true);
    setNotice(null);
    setPostActionJump(null);
    try {
      const autoCreate = selectedContainerId === "__auto__";
      const res = await dispatch(null, {
        command: "oss_repo_install",
        params: {
          repo_name: probeResult?.repo_name ?? "",
          git_url: customGitUrl.trim(),
          container_id: autoCreate ? null : selectedContainerId,
          auto_create_container: autoCreate,
          target_kind: "local",
          server_id: null,
          base_preset: autoPreset,
          fallback_agent_id: delegateAgentId,
          force_agent_assist: delegateToAgent,
        },
      });
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
      } else {
        await loadContainersAndTasks();
        setDetailDrawerPayload(null);
        if (delegateToAgent) {
          setNotice(t("v2OssDelegatedToAgentMsg"));
          setShowTasks(true);
        } else {
          setNotice(t("v2OssInstalledMsg"));
          setPostActionJump("containers");
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSelectTaskForEdit = (task: InstallTaskDto) => {
    setEditingTask(task);
    setTaskRules(task.rules_text);
    setTaskReqs(task.requirements_text);
    setTaskStatus(task.status);
    setTaskNote("");
  };

  const handleSaveTaskUpdate = async () => {
    if (!editingTask) return;
    setBusy(true);
    try {
      const res = await dispatch(null, {
        command: "template_task_upsert",
        params: {
          task_id: editingTask.task_id,
          repo_name: editingTask.repo_name,
          git_url: editingTask.git_url,
          container_id: editingTask.container_id ?? null,
          assigned_agent_id: editingTask.assigned_agent_id,
          status: taskStatus,
          rules_text: taskRules,
          requirements_text: taskReqs,
          progress_note: taskNote || null,
        },
      });
      if (res.ok) {
        setNotice(t("v2InstallTaskUpdatedMsg"));
        await loadContainersAndTasks();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteInstallTask = async (taskId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_task_execute",
        params: {
          task_id: taskId,
          simulate_quota_failover: false,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as { account_used?: string; task?: typeof editingTask };
        setNotice(
          t("v2InstallTaskExecutedMsg", {
            account: d.account_used ?? editingTask?.assigned_agent_id ?? "agent",
          })
        );
        if (d.task) {
          setEditingTask(d.task);
          setTaskStatus(d.task.status);
        }
        await loadContainersAndTasks();
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const installedAgentIdSet = useMemo(() => {
    const set = new Set<string>();
    for (const ag of availableAgents) {
      const id = String((ag as unknown as { agent_id?: string }).agent_id ?? ag.id ?? "").trim();
      if (id && isAgentAdapterInstalled(ag)) set.add(id);
    }
    return set;
  }, [availableAgents]);

  const executeVerifyMountSkill = async (
    skillId: string,
    opts?: {
      targetAgents?: string[];
      scope?: "global" | "project";
      envVars?: Record<string, string>;
      headers?: Record<string, string>;
      extraArgs?: string[];
    }
  ) => {
    const effectiveAgents =
      opts?.targetAgents && opts.targetAgents.length > 0 ? opts.targetAgents : [mountAgent];
    const effectiveScope = opts?.scope ?? mountScope;
    setBusy(true);
    setNotice(null);
    setPostActionJump(null);
    try {
      const res = await dispatch(effectiveScope === "project" ? projectDir.trim() || null : null, {
        command: "skill_verify_and_mount",
        params: {
          skill_id: skillId,
          target_agents: effectiveAgents,
          inline_content_override: null,
          project_dir_override: effectiveScope === "project" ? projectDir.trim() || null : null,
          env_vars: opts?.envVars ?? {},
          headers: opts?.headers ?? {},
          extra_args: opts?.extraArgs ?? [],
          scope: effectiveScope,
        },
      });
      if (res.ok && res.data) {
        const v = res.data as { can_publish?: boolean; lifecycle_state?: string };
        setNotice(
          v.can_publish !== false
            ? t("v2SkillMountedOkMsg", { agent: effectiveAgents.join(", ") })
            : t("v2SkillBlockedMsg", { state: v.lifecycle_state ?? "blocked" })
        );
        if (v.can_publish !== false) {
          setPostActionJump("agents");
        }
        setEnvMountSkill(null);
        setMountModalError(null);
        await loadInstalledExtensions();
      } else {
        setMountModalError(formatHumanErrorText(res.error, lang));
        setNotice(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  };

  const openEnvMountDialog = (sk: SkillItem) => {
    setEnvMountSkill(sk);
    setMountModalError(null);
    setMountModalScope(mountScope === "project" && hasProjectDir ? "project" : "global");
    const compat = Array.isArray(sk.compatible_agents)
      ? sk.compatible_agents.filter((a) => a && a !== "all")
      : [];
    const installedCompat =
      compat.length > 0
        ? compat.filter((id) => installedAgentIdSet.has(id))
        : Array.from(installedAgentIdSet);
    const defaultTargets =
      installedCompat.length > 0
        ? installedCompat
        : compat.length > 0 && compat.includes(mountAgent)
          ? [mountAgent]
          : compat.length > 0
            ? [compat[0]]
            : [mountAgent];
    setMountModalAgents(defaultTargets);

    const specs = resolveEnvSpecsForSkill(sk);
    const initEnvValues: Record<string, string> = {};
    for (const sp of specs) {
      initEnvValues[sp.name] = "";
    }
    setMountModalEnvValues(initEnvValues);
    setMountModalVisibleSecrets({});
    setEnvVarsDraft("");
    setHeadersDraft("");
    setExtraArgsDraft(Array.isArray(sk.default_args) ? sk.default_args.join(" ") : "");
  };

  const handleVerifyMountSkill = (sk: SkillItem) => {
    openEnvMountDialog(sk);
  };

  const handleSubmitEnvMount = async () => {
    if (!envMountSkill) return;
    if (mountModalAgents.length === 0) {
      setMountModalError(t("extMountModalNoAgentErr"));
      return;
    }
    const specs = resolveEnvSpecsForSkill(envMountSkill);
    const extraParsed = parseKeyValueLines(envVarsDraft, "=");
    const mergedEnv: Record<string, string> = { ...extraParsed };
    const missingReq: string[] = [];
    for (const sp of specs) {
      const val = (mountModalEnvValues[sp.name] ?? "").trim();
      if (val) {
        mergedEnv[sp.name] = val;
      } else if (sp.required && !(mergedEnv[sp.name] ?? "").trim()) {
        missingReq.push(sp.name);
      }
    }
    if (missingReq.length > 0) {
      setMountModalError(t("extMountModalMissingReqEnvErr", { keys: missingReq.join(", ") }));
      return;
    }
    setMountModalError(null);
    await executeVerifyMountSkill(envMountSkill.id, {
      targetAgents: mountModalAgents,
      scope: mountModalScope,
      envVars: mergedEnv,
      headers: parseKeyValueLines(headersDraft, ":"),
      extraArgs: extraArgsDraft.split(/\s+/).map((s) => s.trim()).filter(Boolean),
    });
  };

  const handleSubmitCustomMcpMount = async () => {
    const cleanName = customMcpName.trim();
    const cleanSlug =
      customMcpSlug.trim() ||
      cleanName
        .toLowerCase()
        .replace(/[^a-z0-9-_]+/g, "-")
        .replace(/^-+|-+$/g, "");
    const cleanCmdOrUrl = customMcpCmdOrUrl.trim();
    if (!cleanName || !cleanSlug || !cleanCmdOrUrl) {
      setNotice(t("v2OpFailed"));
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(customMcpScope === "project" ? projectDir.trim() || null : null, {
        command: "custom_mcp_mount",
        params: {
          req: {
            name: cleanName,
            slug: cleanSlug,
            transport: customMcpTransport,
            command_or_url: cleanCmdOrUrl,
            args: customMcpArgs.split(/\s+/).map((s) => s.trim()).filter(Boolean),
            env_vars: parseKeyValueLines(customMcpEnv, "="),
            headers: parseKeyValueLines(customMcpHeaders, ":"),
            scope: customMcpScope,
            target_agents:
              customMcpTargetAgents.length > 0 ? customMcpTargetAgents : [mountAgent],
            project_dir_override:
              customMcpScope === "project" ? projectDir.trim() || null : null,
          },
        },
      });
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
      } else {
        setCustomMcpModalOpen(false);
        setCustomMcpName("");
        setCustomMcpSlug("");
        setCustomMcpCmdOrUrl("");
        setCustomMcpArgs("");
        setCustomMcpEnv("");
        setCustomMcpHeaders("");
        setNotice(t("mcpCustomMountedOk", { name: cleanName }));
        await loadInstalledExtensions();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUpgradeInstalledExtension = async (ext: InstalledExtensionRecord) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(ext.scope === "project" ? projectDir.trim() || null : null, {
        command: "skill_upgrade",
        params: {
          skill_id: ext.skill_id,
          target_agents: ext.target_agents ?? [mountAgent],
          inline_content_override: null,
          project_dir_override: ext.scope === "project" ? projectDir.trim() || null : null,
          scope: ext.scope || "global",
        },
      });
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("installedExtUpgradeOk", { name: ext.name || ext.slug || ext.skill_id }));
        await loadInstalledExtensions();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRollbackInstalledExtension = async (ext: InstalledExtensionRecord) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(ext.scope === "project" ? projectDir.trim() || null : null, {
        command: "skill_rollback",
        params: {
          req: {
            skill_id: ext.skill_id,
            scope: ext.scope || "global",
            target_agents: ext.target_agents ?? [mountAgent],
            project_dir_override: ext.scope === "project" ? projectDir.trim() || null : null,
          },
        },
      });
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("installedExtRollbackOk", { name: ext.name || ext.slug || ext.skill_id }));
        await loadInstalledExtensions();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUninstallInstalledExtension = async (ext: InstalledExtensionRecord) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(ext.scope === "project" ? projectDir.trim() || null : null, {
        command: "skill_uninstall",
        params: {
          extension_id_or_slug: ext.slug || ext.skill_id,
          target_agents: ext.target_agents ?? [mountAgent],
          project_dir_override: ext.scope === "project" ? projectDir.trim() || null : null,
          scope: ext.scope || "global",
        },
      });
      setConfirmUninstallId(null);
      if (!res.ok) {
        setNotice(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("installedExtUninstallOk", { name: ext.name || ext.slug || ext.skill_id }));
        await loadInstalledExtensions();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExportProjectTemplate = async () => {
    if (!exportSourceDir.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(exportSourceDir, {
        command: "project_template_export",
        params: {
          target_project_dir: exportSourceDir.trim(),
          output_path: "",
          template_name: tplName.trim() || "project-template",
          version: tplVersion.trim() || "1.0.0",
          include_docs_and_specs: includeDocs,
          include_task_and_board_config: includeTasks,
          description: null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else if (res.data) {
        const rep = res.data as { archive_path: string; files_packed: number };
        setLastExportPath(rep.archive_path);
        setRestoreArchivePath(rep.archive_path);
        setNotice(
          t("v2ProjectTemplateExportedMsg", {
            files: rep.files_packed,
            path: rep.archive_path,
          })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreProjectTemplate = async () => {
    if (!restoreArchivePath.trim() || !restoreDestDir.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "project_template_restore",
        params: {
          archive_path: restoreArchivePath.trim(),
          dest_dir: restoreDestDir.trim(),
          new_project_name: restoreProjName.trim() || null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("v2ProjectTemplateRestoredMsg"));
        onProjectsChanged();
        onSelectProjectDir(restoreDestDir.trim());
      }
    } finally {
      setBusy(false);
    }
  };

  const openSolutionDetailDrawer = async (sol: IndustrySolutionItemDto) => {
    setDetailDrawerPayload({ kind: "solution", data: sol });
    if (ossLookup.size === 0) {
      void dispatch(null, {
        command: "oss_catalog_search",
        params: { page: 1, page_size: 100 },
      })
        .then((res) => {
          if (res.ok && res.data && Array.isArray((res.data as { items?: OssItem[] }).items)) {
            const items = (res.data as { items: OssItem[] }).items;
            setOssLookup((prev) => {
              const next = new Map(prev);
              for (const item of items) {
                next.set(String(item.id), item);
                if (item.slug) next.set(item.slug.toLowerCase(), item);
                if (item.name) next.set(item.name.toLowerCase(), item);
              }
              return next;
            });
          }
        })
        .catch(() => {});
    }
    if (skillLookup.size === 0) {
      void dispatch(null, {
        command: "skill_catalog_search",
        params: { page: 1, page_size: 100 },
      })
        .then((res) => {
          if (res.ok && res.data && Array.isArray((res.data as { items?: SkillItem[] }).items)) {
            const items = (res.data as { items: SkillItem[] }).items;
            setSkillLookup((prev) => {
              const next = new Map(prev);
              for (const sk of items) {
                next.set(sk.id, sk);
                if (sk.slug) next.set(sk.slug.toLowerCase(), sk);
              }
              return next;
            });
          }
        })
        .catch(() => {});
    }
  };

  const openIndustryInstallModal = (sol: IndustrySolutionItemDto) => {
    setInstallModalSol(sol);
    setInstallTargetHost("local");
    setInstallRemoteConfirmed(false);
    setInstallSampleWorkflow(Boolean(sol.sample_workflow_json));
    const installedList = Array.from(installedAgentIdSet);
    if (installedList.length > 0) {
      setInstallTargetAgents(installedList);
    } else if (availableAgents.length > 0 && installTargetAgents.length === 0) {
      setInstallTargetAgents([availableAgents[0].id]);
    }
  };

  const toggleInstallAgent = (agentId: string) => {
    setInstallTargetAgents((prev) =>
      prev.includes(agentId) ? prev.filter((id) => id !== agentId) : [...prev, agentId]
    );
  };

  const handleConfirmInstallIndustrySolution = async () => {
    if (!installModalSol) return;
    if (installTargetHost !== "local" && !installRemoteConfirmed) {
      return;
    }
    setBusy(true);
    setNotice(null);
    setIndustryInstallReport(null);
    try {
      const res = await dispatch(null, {
        command: "catalog_industry_solutions_install",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            solution_id: installModalSol.solution_id,
            target_host_id: installTargetHost,
            target_agents: installTargetAgents,
            install_sample_workflow: installSampleWorkflow,
            api_base_url: catalogApiUrl.trim() || null,
          },
        },
      });
      if (!res.ok) {
        setNotice(
          t("industrySolutionsInstallFailed", {
            message: res.error?.message ?? t("v2OpFailed"),
          })
        );
      } else {
        const d = (res.data ?? {}) as {
          installed_apps?: string[];
          mounted_skills?: string[];
          warnings?: string[];
          imported_workflow_id?: string | null;
        };
        const warnings = Array.isArray(d.warnings)
          ? d.warnings.map((w) => String(w)).filter((w) => w.trim().length > 0)
          : [];
        const importedWorkflowId =
          typeof d.imported_workflow_id === "string" && d.imported_workflow_id.trim()
            ? d.imported_workflow_id.trim()
            : null;
        setIndustryInstallReport({
          solutionName: installModalSol.name,
          appsCount: d.installed_apps?.length ?? 0,
          skillsCount: d.mounted_skills?.length ?? 0,
          warnings,
          importedWorkflowId,
        });
        if (warnings.length === 0) {
          setNotice(
            t("industrySolutionsInstallOk", {
              name: installModalSol.name,
              apps: d.installed_apps?.length ?? 0,
              skills: d.mounted_skills?.length ?? 0,
            })
          );
        }
        setInstallModalSol(null);
        await loadContainersAndTasks();
      }
    } finally {
      setBusy(false);
    }
  };

  const filteredIndustrySolutions = industrySolutions.filter((sol) => {
    if (industryFilter !== "all" && sol.industry_key !== industryFilter) return false;
    const kw = industrySearch.trim().toLowerCase();
    if (!kw) return true;
    return (
      sol.name.toLowerCase().includes(kw) ||
      sol.summary.toLowerCase().includes(kw) ||
      sol.industry_key.toLowerCase().includes(kw) ||
      sol.oss_project_ids.some((id) => id.toLowerCase().includes(kw)) ||
      sol.skill_ids.some((id) => id.toLowerCase().includes(kw))
    );
  });

  const agentOptionsList = useMemo(() => mergeRegisteredAgents(availableAgents), [availableAgents]);
  const sortedAgentOptionsList = useMemo(() => {
    return [...agentOptionsList].sort((a, b) => {
      const aInst = installedAgentIdSet.has(a.id) ? 0 : 1;
      const bInst = installedAgentIdSet.has(b.id) ? 0 : 1;
      if (aInst !== bInst) return aInst - bInst;
      return a.name.localeCompare(b.name);
    });
  }, [agentOptionsList, installedAgentIdSet]);

  const mergedTaxonomyGroups = useMemo(
    () => mergeDynamicCatalogTaxonomy(dynamicTaxonomy, lang, t),
    [dynamicTaxonomy, lang, t]
  );

  const effectiveTaxonomyCategories: ReadonlyArray<{ id: string; label: string }> = useMemo(
    () => mergedTaxonomyGroups.map((g) => ({ id: g.id, label: g.label })),
    [mergedTaxonomyGroups]
  );

  const effectiveProjectSubcategories = useMemo(() => {
    if (selectedPrimaryCat === "all") return [];
    return (
      mergedTaxonomyGroups.find((g) => g.id === selectedPrimaryCat)?.subcategories ?? []
    );
  }, [mergedTaxonomyGroups, selectedPrimaryCat]);

  const effectiveOssSubcategories: ReadonlyArray<{ id: string; label: string }> = useMemo(() => {
    if (ossDomainFilter === "all") return [];
    return (
      mergedTaxonomyGroups.find((g) => g.id === ossDomainFilter)?.subcategories ?? []
    ).map((s) => ({ id: s.id, label: s.label }));
  }, [mergedTaxonomyGroups, ossDomainFilter]);

  const effectiveSkillSubcategories: ReadonlyArray<{ id: string; label: string }> = useMemo(() => {
    if (skillDomainFilter === "all") return [];
    return (
      mergedTaxonomyGroups.find((g) => g.id === skillDomainFilter)?.subcategories ?? []
    ).map((s) => ({ id: s.id, label: s.label }));
  }, [mergedTaxonomyGroups, skillDomainFilter]);

  const effectiveChannelSubcategories = useMemo(() => {
    if (channelPrimaryFilter === "all") return [];
    return (
      mergedTaxonomyGroups.find((g) => g.id === channelPrimaryFilter)?.subcategories ?? []
    );
  }, [mergedTaxonomyGroups, channelPrimaryFilter]);

  const channelModuleKinds = useMemo(() => {
    const set = new Set<string>();
    for (const ft of fadeTemplates) {
      if (ft.entry.resource_kind) set.add(ft.entry.resource_kind);
    }
    for (const ot of orgCatalogTemplates) {
      if (ot.resource_kind) set.add(ot.resource_kind);
    }
    return [...set].sort();
  }, [fadeTemplates, orgCatalogTemplates]);

  const effectiveTaxonomyTags: ReadonlyArray<{ id: string; label: string }> =
    dynamicTaxonomy?.tags && dynamicTaxonomy.tags.length > 0
      ? dynamicTaxonomy.tags
          .filter((tg) => tg.enabled !== false)
          .map((tg) => ({
            id: tg.id,
            label: lang === "en" ? tg.id : tg.label_zh || tg.id,
          }))
      : [];

  const resolveSubcategoryDisplay = (primary?: string | null, sub?: string | null): string => {
    const resolved = resolveDynamicCategoryLabels(primary, sub, dynamicTaxonomy, lang, t);
    return resolved.subLabel ?? resolved.primaryLabel;
  };

  const voteKeyFor = (scope: "official" | "channel", kind: string, id: string) =>
    `${scope}:${kind}:${id}`;

  const renderVoteChips = (summary?: NormalizedVoteSummary | null, testIdPrefix?: string) => {
    if (!summary || (summary.helpful <= 0 && summary.inaccurate <= 0)) return null;
    return (
      <div
        className="flex flex-wrap items-center gap-1"
        data-testid={testIdPrefix ? `${testIdPrefix}-vote-chips` : undefined}
      >
        {summary.helpful > 0 && (
          <span
            title={t("tplVoteChipHelpfulTitle", { count: summary.helpful })}
            className="inline-flex items-center gap-0.5 rounded-full border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800"
          >
            <ThumbsUp className="h-2.5 w-2.5" />
            <span>{summary.helpful}</span>
          </span>
        )}
        {summary.inaccurate > 0 && (
          <span
            title={t("tplVoteChipInaccurateTitle", { count: summary.inaccurate })}
            className="inline-flex items-center gap-0.5 rounded-full border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-900"
          >
            <AlertTriangle className="h-2.5 w-2.5" />
            <span>{summary.inaccurate}</span>
          </span>
        )}
      </div>
    );
  };

  // Non-blocking batch fetch of vote summaries for visible cards on the active tab
  const visibleVoteBatch = useMemo<{
    scope: "official" | "channel";
    templateKind: string;
    ids: string[];
  } | null>(() => {
    if (isProjectCatalog) {
      const ids = [
        ...officialTemplates.map((o) => o.template_id),
        ...cloudTemplates.map((c) => c.id),
      ].filter(Boolean);
      return ids.length > 0 ? { scope: "official", templateKind: "project_template", ids } : null;
    }
    if (isChannelCatalog) {
      const ids = [
        ...fadeTemplates.map((f) => f.entry.template_id),
        ...orgCatalogTemplates.map((o) => o.template_id),
      ].filter(Boolean);
      return ids.length > 0
        ? { scope: "channel", templateKind: "channel_template", ids: [...new Set(ids)] }
        : null;
    }
    if (subTab === "oss") {
      const ids = ossItems.map((it) => it.slug || String(it.id)).filter(Boolean);
      return ids.length > 0 ? { scope: "official", templateKind: "oss", ids } : null;
    }
    if (extensionKind) {
      const ids = skillItems.map((sk) => sk.id).filter(Boolean);
      return ids.length > 0 ? { scope: "official", templateKind: extensionKind, ids } : null;
    }
    if (subTab === "industrySolutions") {
      const ids = filteredIndustrySolutions.map((s) => s.solution_id).filter(Boolean);
      return ids.length > 0 ? { scope: "official", templateKind: "solution", ids } : null;
    }
    return null;
  }, [
    isProjectCatalog,
    isChannelCatalog,
    subTab,
    extensionKind,
    officialTemplates,
    cloudTemplates,
    fadeTemplates,
    orgCatalogTemplates,
    ossItems,
    skillItems,
    filteredIndustrySolutions,
  ]);

  const visibleVoteBatchSignature = visibleVoteBatch
    ? `${visibleVoteBatch.scope}|${visibleVoteBatch.templateKind}|${visibleVoteBatch.ids.join(",")}`
    : "";

  useEffect(() => {
    if (!visibleVoteBatch || visibleVoteBatch.ids.length === 0) return;
    const missingIds = visibleVoteBatch.ids.filter(
      (id) =>
        !fetchedVoteKeysRef.current.has(
          voteKeyFor(visibleVoteBatch.scope, visibleVoteBatch.templateKind, id)
        )
    );
    if (missingIds.length === 0) return;
    for (const id of missingIds) {
      fetchedVoteKeysRef.current.add(
        voteKeyFor(visibleVoteBatch.scope, visibleVoteBatch.templateKind, id)
      );
    }
    let cancelled = false;
    void dispatch(null, {
      command: "template_feedback_summary",
      params: {
        scope: visibleVoteBatch.scope,
        template_kind: visibleVoteBatch.templateKind,
        template_ids: missingIds.slice(0, 100),
        api_base_url: catalogApiUrl.trim() || null,
        workspace_id: visibleVoteBatch.scope === "channel" ? activeWorkspaceId : null,
      },
    })
      .then((res) => {
        if (cancelled || !res.ok || !res.data) return;
        const map = extractVoteSummariesMap(res.data);
        const entries = Object.entries(map);
        if (entries.length === 0) return;
        setVoteSummaryMap((prev) => {
          const next = { ...prev };
          for (const [id, sum] of entries) {
            next[voteKeyFor(visibleVoteBatch.scope, visibleVoteBatch.templateKind, id)] = sum;
          }
          return next;
        });
      })
      .catch(() => {
        // Non-blocking: ignore offline/unsupported summary fetch errors
      });
    return () => {
      cancelled = true;
    };
  }, [visibleVoteBatchSignature, catalogApiUrl, activeWorkspaceId]);

  const countMountedAgentsForExtension = (sk: Pick<SkillItem, "id" | "slug">): number => {
    const matched = installedExtensions.filter(
      (ext) => ext.skill_id === sk.id || (sk.slug && ext.slug === sk.slug)
    );
    if (matched.length === 0) return 0;
    const uniqueAgents = new Set<string>();
    for (const ext of matched) {
      for (const ag of ext.target_agents ?? []) {
        if (ag) uniqueAgents.add(ag);
      }
    }
    return Math.max(uniqueAgents.size, matched.length);
  };

  const formatExtKindLabel = (kind: string): string => {
    switch (kind.trim().toLowerCase()) {
      case "skill_md":
      case "skill":
        return t("drawerKindSkill");
      case "agent_plugin":
      case "plugin":
        return t("drawerKindPlugin");
      case "mcp_stdio":
        return "MCP Stdio";
      case "mcp_http":
        return "MCP HTTP";
      case "mcp_sse":
        return "MCP SSE";
      default:
        return kind;
    }
  };

  const filteredSkillItems = skillItems.filter((sk) => {
    if (
      skillSubCatFilter !== "all" &&
      (sk.subcategory ?? "").trim().toLowerCase() !== skillSubCatFilter.toLowerCase()
    ) {
      return false;
    }
    const tagKw = skillTagFilter.trim().toLowerCase();
    if (tagKw && skillDomainFilter !== "all") {
      const tags = Array.isArray(sk.tags) ? sk.tags : [];
      const hay = `${tags.join(" ")} ${sk.title ?? ""} ${sk.name} ${sk.summary ?? ""} ${sk.description}`.toLowerCase();
      if (!hay.includes(tagKw)) return false;
    }
    if (skillCompatAgentFilter !== "all" && skillDomainFilter !== "all") {
      const compat = Array.isArray(sk.compatible_agents) ? sk.compatible_agents : [];
      if (compat.length > 0 && !compat.includes(skillCompatAgentFilter) && !compat.includes("all")) {
        return false;
      }
    }
    return true;
  });

  const ossTotalPages = Math.max(1, Math.ceil(ossTotal / ossPageSize));
  const skillTotalPages = Math.max(1, Math.ceil(skillTotal / skillPageSize));

  const handleStartDemoWithScroll = (templateId: string) => {
    void demoController.run(templateId);
    window.setTimeout(() => {
      demoPanelRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 60);
  };

  const handleImportOssRepo = (gitUrl: string) => {
    if (onUseGitHubRepository) {
      onUseGitHubRepository(gitUrl);
    } else if (onUseTemplateInWizard) {
      onUseTemplateInWizard({ mode: "git", gitUrl, openEnvironment: true });
    } else {
      onOpenWizard();
    }
  };

  const filteredInstalledExtensions = installedExtensions.filter((ext) => {
    if (!extensionKind) return false;
    if (extensionKind === "mcp") return ext.kind.startsWith("mcp");
    if (extensionKind === "plugin") return ext.kind === "agent_plugin" || ext.kind === "plugin";
    return ext.kind === "skill_md" || ext.kind === "skill";
  });

  return (
    <div data-testid="templates-view" className="mx-auto max-w-6xl space-y-4">
      {isProjectCatalog && <TipBanner id="templates">{t("tipTemplates")}</TipBanner>}

      {initialSubTab === "oss" && (
        <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          <Button
            size="sm"
            variant={subTab === "oss" ? "primary" : "secondary"}
            data-testid="templates-tab-oss" onClick={() => setShowTasks(false)}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>{t("v2TplTabOss", { count: ossTotal })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "tasks" ? "primary" : "secondary"}
            data-testid="templates-tab-tasks" onClick={() => setShowTasks(true)}
          >
            <ClipboardList className="h-3.5 w-3.5" />
            <span>{t("v2TplTabTasks", { count: tasks.length })}</span>
          </Button>
        </div>

        <Button size="sm" variant="secondary" onClick={onOpenWizard}>
          <FolderPlus className="h-3.5 w-3.5" />
          <span>{t("shellCtaOpenWizard")}</span>
        </Button>
      </div>
      )}

      {industryInstallReport && industryInstallReport.warnings.length > 0 && (
        <div
          data-testid="industry-solution-warnings-banner"
          className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
              <span>
                {t("industrySolutionsInstallWarnTitle", {
                  name: industryInstallReport.solutionName,
                  count: industryInstallReport.warnings.length,
                })}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {industryInstallReport.importedWorkflowId && (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="industry-solution-open-workflow-btn"
                  onClick={() =>
                    emitGlobalNav("workflows", {
                      focusId: industryInstallReport.importedWorkflowId,
                    })
                  }
                >
                  <Workflow className="h-3.5 w-3.5" />
                  <span>
                    {t("industrySolutionsOpenWorkflowBtn", {
                      id: industryInstallReport.importedWorkflowId,
                    })}
                  </span>
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                data-testid="industry-solution-open-apps-btn"
                onClick={() => emitGlobalNav("apps")}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
                <span>{t("industrySolutionsOpenAppsBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="industry-solution-open-containers-btn"
                onClick={() => emitGlobalNav("containers")}
              >
                <Box className="h-3.5 w-3.5" />
                <span>{t("industrySolutionsOpenContainersBtn")}</span>
              </Button>
            </div>
          </div>
          <ul className="list-disc space-y-0.5 pl-5 text-[11px] text-amber-900">
            {industryInstallReport.warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {notice && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900">
          <span>{notice}</span>
          <div className="flex flex-wrap items-center gap-1.5">
            {postActionJump === "containers" && (
              <Button
                size="sm"
                data-testid="oss-goto-containers-btn"
                onClick={() => emitGlobalNav("containers")}
              >
                <Box className="h-3.5 w-3.5" />
                <span>{t("ossGotoContainersBtn")}</span>
              </Button>
            )}
            {postActionJump === "agents" && (
              <Button
                size="sm"
                data-testid="ext-goto-agents-btn"
                onClick={() => emitGlobalNav("agents")}
              >
                <Bot className="h-3.5 w-3.5" />
                <span>{t("extGotoAgentsBtn")}</span>
              </Button>
            )}
            {industryInstallReport && industryInstallReport.warnings.length === 0 && (
              <>
                {industryInstallReport.importedWorkflowId && (
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="industry-solution-open-workflow-btn"
                    onClick={() =>
                      emitGlobalNav("workflows", {
                        focusId: industryInstallReport.importedWorkflowId,
                      })
                    }
                  >
                    <Workflow className="h-3.5 w-3.5" />
                    <span>
                      {t("industrySolutionsOpenWorkflowBtn", {
                        id: industryInstallReport.importedWorkflowId,
                      })}
                    </span>
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="industry-solution-open-apps-btn"
                  onClick={() => emitGlobalNav("apps")}
                >
                  <LayoutGrid className="h-3.5 w-3.5" />
                  <span>{t("industrySolutionsOpenAppsBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="industry-solution-open-containers-btn"
                  onClick={() => emitGlobalNav("containers")}
                >
                  <Box className="h-3.5 w-3.5" />
                  <span>{t("industrySolutionsOpenContainersBtn")}</span>
                </Button>
              </>
            )}
          </div>
        </div>
      )}

      {(subTab === "oss" || extensionKind || subTab === "industrySolutions") && (
      <div
        data-testid="official-catalog-sync-bar"
        className="space-y-2.5 rounded-xl border border-ink-200 bg-white px-4 py-3 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 font-semibold text-ink-900">
              <span>{t("officialCatSyncBarTitle")}</span>
              <Badge
                tone={
                  autoSyncStatus === "syncing"
                    ? "accent"
                    : catalogSyncSource === "official_cloud_synced"
                      ? "good"
                      : catalogSyncSource === "local_verified_cache"
                        ? "neutral"
                        : "warn"
                }
              >
                {autoSyncStatus === "syncing"
                  ? t("tplCatalogSyncingBadge")
                  : catalogSyncSource === "official_cloud_synced"
                    ? t("officialCatSourceCloudBadge")
                    : catalogSyncSource === "local_verified_cache"
                      ? t("officialCatSourceCacheBadge")
                      : t("officialCatSourceOfflineBadge")}
              </Badge>
              {(catalogSyncSource === "official_cloud_synced" ||
                catalogSyncSource === "local_verified_cache") && (
                <span data-testid="official-catalog-sig-verified-badge">
                  <Badge tone="good">
                    <ShieldCheck className="h-3 w-3" />
                    <span>{t("tplCatalogSigVerifiedBadge")}</span>
                  </Badge>
                </span>
              )}
              {catalogSeq > 0 && (
                <span className="font-mono text-[11px] text-ink-500">
                  {`v${catalogVersion} · #${catalogSeq}`}
                </span>
              )}
            </div>
            <p className="text-[11px] text-ink-500">{t("officialCatSyncBarDesc")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="secondary"
              data-testid="official-catalog-sync-btn"
              disabled={busy}
              onClick={() => void handleSyncOfficialCatalogNow()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy || autoSyncStatus === "syncing" ? "animate-spin" : ""}`} />
              <span>{t("officialCatSyncNowBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="ghost"
              data-testid="official-catalog-advanced-source-toggle"
              onClick={() => setShowAdvancedCatalogSource((v) => !v)}
            >
              {showAdvancedCatalogSource ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" />
              )}
              <span>{t("tplCatalogAdvancedSourceToggle")}</span>
            </Button>
          </div>
        </div>

        {(autoSyncStatus === "failed" ||
          (catalogSyncSource === "uninitialized_offline" && !ossItems.length && !skillItems.length && !industrySolutions.length)) && (
          <div
            data-testid="official-catalog-offline-fallback"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-[11px] text-amber-900"
          >
            <span>
              {autoSyncError ?? t("tplCatalogOfflineFallbackDesc")}
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void handleSyncOfficialCatalogNow()}
              >
                <RotateCcw className="h-3 w-3" />
                <span>{t("tplCatalogRetrySyncBtn")}</span>
              </Button>
            </div>
          </div>
        )}

        {showAdvancedCatalogSource && (
          <div
            data-testid="official-catalog-advanced-source-panel"
            className="flex flex-wrap items-center gap-2 border-t border-ink-100 pt-2"
          >
            <label className="text-[11px] text-ink-600">
              {t("tplCatalogCustomApiUrlLabel")}
            </label>
            <input
              type="text"
              data-testid="official-catalog-api-url-input"
              value={catalogApiUrl}
              onChange={(e) => setCatalogApiUrl(e.target.value)}
              placeholder={t("officialCatApiUrlPlaceholder")}
              className="w-72 rounded-lg border border-ink-200 px-2.5 py-1 font-mono text-xs"
            />
          </div>
        )}
      </div>
      )}

      {(isProjectCatalog || isChannelCatalog) && (
        <>
      {/* Unified Template Search & Filter Bar (T05 / T06 / C07) */}
      <div
        data-testid="templates-unified-search-bar"
        className="flex flex-wrap items-center gap-2 rounded-xl border border-ink-200 bg-white px-4 py-2.5 text-xs"
      >
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
          <input
            type="text"
            data-testid="templates-unified-search-input"
            value={unifiedQuery}
            onChange={(e) => setUnifiedQuery(e.target.value)}
            placeholder={t("tplUnifiedSearchPlaceholder")}
            className="w-full rounded-lg border border-ink-200 py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
        {isProjectCatalog && (
          <>
            <select
          data-testid="templates-source-filter"
          value={sourceOriginFilter}
          onChange={(e) =>
            setSourceOriginFilter(e.target.value as "all" | TemplateSourceOrigin)
          }
          className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
        >
          <option value="all">{t("tplUnifiedAllSourcesOpt")}</option>
          <option value="official_curated">{t("tplSrcOfficialCurated")}</option>
          <option value="official_indexed">{t("tplSrcOfficialIndexed")}</option>
          <option value="community">{t("tplSrcCommunity")}</option>
        </select>
        <input
          type="text"
          data-testid="templates-tag-filter-input"
          value={cloudTagFilter}
          onChange={(e) => setCloudTagFilter(e.target.value)}
          placeholder={t("tplUnifiedTagFilterPlaceholder")}
          className="w-44 rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
        />
        </>
      )}
        {(unifiedQuery || cloudTagFilter || sourceOriginFilter !== "all") && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setUnifiedQuery("");
              setCloudTagFilter("");
              setSourceOriginFilter("all");
            }}
          >
            <X className="h-3.5 w-3.5" />
            <span>{t("tplUnifiedClearFiltersBtn")}</span>
          </Button>
        )}
      </div>

      {isChannelCatalog && orgCatalogUnavailable && (
        <div
          data-testid="templates-org-catalog-unavailable-banner"
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-950"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <div>
              <div className="font-semibold">
                {t("tplOrgCatalogUnavailableTitle")}
              </div>
              {orgCatalogError && (
                <div className="mt-0.5 font-mono text-[11px] text-amber-800">{orgCatalogError}</div>
              )}
            </div>
          </div>
          <Button
            size="sm"
            variant="secondary"
            disabled={busy}
            onClick={() => void loadTemplateCatalogs()}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{t("tplOrgCatalogRetryBtn")}</span>
          </Button>
        </div>
      )}

      {cloudLoadError && (
        <div
          data-testid="templates-cloud-error-banner"
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-900"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <span>{cloudLoadError}</span>
          </div>
          <Button
            size="sm"
            variant="secondary"
            data-testid="templates-cloud-retry-btn"
            disabled={busy}
            onClick={() => void loadTemplateCatalogs()}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{t("tplCloudRetryBtn")}</span>
          </Button>
        </div>
      )}

      {isProjectCatalog && (
        <>
          <div ref={demoPanelRef}>
            <TemplateDemoPanel
              controller={demoController}
              templates={officialTemplates}
              onPromoted={(dir) => {
                onProjectsChanged();
                if (canOpenPersonalProject) onSelectProjectDir(dir);
              }}
            />
          </div>

          <Panel>
            <PanelHeader
              title={t("v2ProjectTplMarketSectionTitle")}
              desc={t("v2ProjectTplMarketSectionDesc")}
              action={
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="templates-import-local-btn"
                    onClick={onOpenWizard}
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    <span>{t("templatesImportLocalInWizardBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="templates-import-git-btn"
                    onClick={() => (onUseGitHubRepository ? onUseGitHubRepository("") : onOpenWizard())}
                  >
                    <GitBranch className="h-3.5 w-3.5" />
                    <span>{t("templatesImportGitInWizardBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  data-testid="tpl-l1-filter-all"
                  onClick={() => {
                    setSelectedPrimaryCat("all");
                    setSelectedSubCat("all");
                  }}
                  className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                    selectedPrimaryCat === "all"
                      ? "bg-ink-900 text-white"
                      : "bg-ink-100 text-ink-700 hover:bg-ink-200"
                  }`}
                >
                  {t("templatesSubCategoryAll")}
                </button>
                {mergedTaxonomyGroups.map((grp) => (
                  <button
                    key={grp.id}
                    type="button"
                    data-testid={`tpl-l1-filter-${grp.id}`}
                    onClick={() => {
                      setSelectedPrimaryCat(grp.id);
                      setSelectedSubCat("all");
                    }}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                      selectedPrimaryCat === grp.id
                        ? "bg-ink-900 text-white"
                        : "bg-ink-100 text-ink-700 hover:bg-ink-200"
                    }`}
                  >
                    {grp.label}
                  </button>
                ))}
              </div>

              {selectedPrimaryCat !== "all" && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {effectiveProjectSubcategories.map((sub) => (
                    <button
                      key={sub.id}
                      type="button"
                      data-testid={`tpl-l2-filter-${sub.id}`}
                      onClick={() => setSelectedSubCat(sub.id)}
                      className={`rounded-lg border px-2.5 py-1 text-[11px] transition ${
                        selectedSubCat === sub.id
                          ? "border-accent bg-accent-soft font-semibold text-ink-900"
                          : "border-ink-200 bg-white text-ink-600 hover:bg-ink-50"
                      }`}
                    >
                      {sub.label}
                    </button>
                  ))}
                </div>
              )}

              {officialTemplates.length > 0 && (
                <div className="grid gap-3 pt-2 md:grid-cols-2 lg:grid-cols-3">
                  {officialTemplates
                    .filter((item) => {
                      const cat = resolveCategoryLabelKeys(item.primary_category, item.category);
                      if (selectedPrimaryCat !== "all" && cat.primaryId !== selectedPrimaryCat) {
                        return false;
                      }
                      if (selectedSubCat !== "all" && cat.subId !== selectedSubCat) {
                        return false;
                      }
                      const kw = unifiedQuery.trim().toLowerCase();
                      if (
                        kw &&
                        !item.name.toLowerCase().includes(kw) &&
                        !item.template_id.toLowerCase().includes(kw) &&
                        !item.description.toLowerCase().includes(kw)
                      ) {
                        return false;
                      }
                      return true;
                    })
                    .map((item) => {
                      const cat = resolveCategoryLabelKeys(item.primary_category, item.category);
                      const demoCapable = isDemoTemplate(item);
                      return (
                        <div
                          key={item.template_id}
                          className="flex flex-col justify-between rounded-xl border border-ink-200 bg-white p-3.5 text-xs shadow-xs"
                        >
                          <div className="space-y-2">
                            <div className="flex items-start justify-between gap-2">
                              <span className="font-semibold text-ink-900">{item.name}</span>
                              <div className="flex shrink-0 items-center gap-1">
                                <Badge tone="good">{t("tplScopeOfficialBadge")}</Badge>
                                <Badge tone="neutral">{item.version}</Badge>
                              </div>
                            </div>
                            <p className="line-clamp-2 text-[11px] text-ink-600">{item.description}</p>
                            <div className="flex flex-wrap gap-1">
                              <Badge tone={item.requires_docker ? "warn" : "good"}>
                                {item.requires_docker
                                  ? t("drawerTplRequiresDocker")
                                  : t("drawerTplNoDocker")}
                              </Badge>
                              {(item.runtimes ?? []).slice(0, 3).map((rt) => (
                                <Badge key={rt} tone="neutral">
                                  {rt}
                                </Badge>
                              ))}
                              {(item.default_ports ?? []).slice(0, 2).map((pt) => (
                                <Badge key={pt} tone="accent">
                                  {`:${pt}`}
                                </Badge>
                              ))}
                              <Badge tone="good">MIT</Badge>
                            </div>
                            {Array.isArray(item.services_summary) && item.services_summary.length > 0 && (
                              <div className="truncate text-[10px] text-ink-500">
                                {item.services_summary.join(" · ")}
                              </div>
                            )}
                            {renderVoteChips(
                              voteSummaryMap[voteKeyFor("official", "project_template", item.template_id)],
                              `tpl-official-${item.template_id}`
                            )}
                          </div>
                          <div className="mt-3 space-y-1.5 border-t border-ink-100 pt-2">
                            {demoCapable && (
                              <Button
                                size="sm"
                                variant="secondary"
                                className="w-full"
                                data-testid={`run-demo-${item.template_id}`}
                                disabled={demoController.runningTemplateId !== null}
                                onClick={() => handleStartDemoWithScroll(item.template_id)}
                              >
                                <Play className="h-3.5 w-3.5" />
                                <span>
                                  {t(
                                    demoController.runningTemplateId === item.template_id
                                      ? "templatesRunDemoRunning"
                                      : "templatesRunDemoBtn"
                                  )}
                                </span>
                              </Button>
                            )}
                            <div className="flex items-center justify-between gap-1.5">
                              <Button
                                size="sm"
                                variant="secondary"
                                data-testid={`tpl-official-detail-${item.template_id}`}
                                onClick={() =>
                                  setDetailDrawerPayload({
                                    kind: "project_tpl",
                                    data: {
                                      id: item.template_id,
                                      name: item.name,
                                      version: item.version,
                                      description: item.description,
                                      license: "MIT",
                                      publisher_type: "wpmmcc_official",
                                      requires_docker: item.requires_docker,
                                      runtimes: item.runtimes,
                                      default_ports: item.default_ports,
                                      services_summary: item.services_summary,
                                      env_keys: item.env_keys,
                                      is_demo: demoCapable,
                                    },
                                  })
                                }
                              >
                                <Eye className="h-3.5 w-3.5" />
                                <span>{t("tplViewDetailsBtn")}</span>
                              </Button>
                              <Button
                                size="sm"
                                data-testid={`use-template-wizard-${item.template_id}`}
                                onClick={() => {
                                  if (onUseTemplateInWizard) {
                                    onUseTemplateInWizard({
                                      mode: "official",
                                      profile: item.profile,
                                      primaryCategory: item.primary_category ?? cat.primaryId,
                                      category: item.category ?? cat.subId,
                                      officialTemplateId: item.template_id,
                                    });
                                  } else {
                                    onOpenWizard();
                                  }
                                }}
                              >
                                <FolderPlus className="h-3.5 w-3.5" />
                                <span>{t("templatesUseInWizardBtn")}</span>
                              </Button>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                </div>
              )}

              {cloudTemplates.length > 0 && (
                <div className="space-y-2.5 pt-2">
                  {cloudPageMeta.total_visible !== null && (
                    <div className="flex items-center justify-between text-[11px] text-ink-500">
                      <span>
                        {t("tplCloudVisibleCount", { count: cloudPageMeta.total_visible })}
                      </span>
                    </div>
                  )}
                  <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                    {cloudTemplates
                      .filter((tpl) => {
                        const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                        if (selectedPrimaryCat !== "all" && cat.primaryId !== selectedPrimaryCat) {
                          return false;
                        }
                        if (selectedSubCat !== "all" && cat.subId !== selectedSubCat) {
                          return false;
                        }
                        const kw = unifiedQuery.trim().toLowerCase();
                        if (
                          kw &&
                          !tpl.name.toLowerCase().includes(kw) &&
                          !tpl.slug.toLowerCase().includes(kw) &&
                          !tpl.description.toLowerCase().includes(kw)
                        ) {
                          return false;
                        }
                        return true;
                      })
                      .map((tpl) => {
                        const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                        const lic = tpl.license ? classifyLicenseRisk(tpl.license) : null;
                        return (
                          <div
                            key={tpl.id}
                            className="flex flex-col justify-between rounded-xl border border-sky-200 bg-sky-50/40 p-3.5 text-xs"
                          >
                            <div className="space-y-2">
                              <div className="flex items-start justify-between gap-2">
                                <span className="font-semibold text-ink-900">{tpl.name}</span>
                                <div className="flex shrink-0 items-center gap-1">
                                  <Badge tone={tpl.is_official ? "good" : "accent"}>
                                    {tpl.is_official
                                      ? t("tplSrcOfficialCurated")
                                      : t("tplSrcCommunity")}
                                  </Badge>
                                  <Badge tone="good">{tpl.latest_version}</Badge>
                                </div>
                              </div>
                              <p className="line-clamp-2 text-[11px] text-ink-600">{tpl.description}</p>
                              <div className="flex flex-wrap gap-1">
                                {typeof tpl.requires_docker === "boolean" && (
                                  <Badge tone={tpl.requires_docker ? "warn" : "good"}>
                                    {tpl.requires_docker
                                      ? t("drawerTplRequiresDocker")
                                      : t("drawerTplNoDocker")}
                                  </Badge>
                                )}
                                {(tpl.runtimes ?? []).slice(0, 3).map((rt) => (
                                  <Badge key={rt} tone="neutral">
                                    {rt}
                                  </Badge>
                                ))}
                                {(tpl.default_ports ?? []).slice(0, 2).map((pt) => (
                                  <Badge key={pt} tone="accent">
                                    {`:${pt}`}
                                  </Badge>
                                ))}
                                {lic && (
                                  <Badge
                                    tone={
                                      lic.risk === "permissive"
                                        ? "good"
                                        : lic.risk === "weak_copyleft" || lic.risk === "unknown"
                                          ? "warn"
                                          : "danger"
                                    }
                                  >
                                    {tpl.license}
                                  </Badge>
                                )}
                              </div>
                              {Array.isArray(tpl.services_summary) && tpl.services_summary.length > 0 && (
                                <div className="truncate text-[10px] text-ink-500">
                                  {tpl.services_summary.join(" · ")}
                                </div>
                              )}
                              {renderVoteChips(
                                voteSummaryMap[voteKeyFor("official", "project_template", tpl.id)],
                                `tpl-cloud-${tpl.id}`
                              )}
                            </div>
                            <div className="mt-3 flex items-center justify-between gap-1.5 border-t border-sky-100 pt-2">
                              <Button
                                size="sm"
                                variant="secondary"
                                data-testid={`tpl-cloud-detail-${tpl.id}`}
                                onClick={() =>
                                  setDetailDrawerPayload({
                                    kind: "project_tpl",
                                    data: {
                                      id: tpl.id,
                                      name: tpl.name,
                                      version: tpl.latest_version,
                                      description: tpl.description,
                                      license: tpl.license,
                                      url: tpl.upstream_url ?? undefined,
                                      publisher_type: tpl.is_official
                                        ? "wpmmcc_official"
                                        : "community_verified",
                                      requires_docker: tpl.requires_docker,
                                      runtimes: tpl.runtimes,
                                      default_ports: tpl.default_ports,
                                      services_summary: tpl.services_summary,
                                      env_keys: tpl.env_keys,
                                    },
                                  })
                                }
                              >
                                <Eye className="h-3.5 w-3.5" />
                                <span>{t("tplViewDetailsBtn")}</span>
                              </Button>
                              <Button
                                size="sm"
                                data-testid={`use-cloud-template-wizard-${tpl.id}`}
                                onClick={() => {
                                  if (onUseTemplateInWizard) {
                                    onUseTemplateInWizard({
                                      mode: "cloud",
                                      profile: tpl.profile,
                                      primaryCategory: tpl.primary_category ?? cat.primaryId,
                                      category: tpl.category ?? cat.subId,
                                      cloudTemplateId: tpl.id,
                                      cloudTemplateItem: tpl,
                                    });
                                  } else {
                                    onOpenWizard();
                                  }
                                }}
                              >
                                <FolderPlus className="h-3.5 w-3.5" />
                                <span>{t("templatesUseInWizardBtn")}</span>
                              </Button>
                            </div>
                          </div>
                        );
                      })}
                  </div>
                  {cloudPageMeta.has_more && cloudPageMeta.next_cursor && (
                    <div className="flex justify-center pt-1">
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="cloud-templates-load-more-btn"
                        disabled={cloudLoadingMore}
                        onClick={() => void handleLoadMoreCloudTemplates()}
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${cloudLoadingMore ? "animate-spin" : ""}`} />
                        <span>
                          {cloudLoadingMore ? t("tplCloudLoadingMoreBtn") : t("tplCloudLoadMoreBtn")}
                        </span>
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </Panel>
        </>
      )}

      <Panel>
        <PanelHeader
          title={isChannelCatalog ? t("shellGlobalTemplates") : t("fadeTplMaturityTitle")}
          desc={isChannelCatalog ? t("shellGlobalTemplatesDesc") : t("fadeTplMaturityDesc")}
        />
        <div data-testid="fade-template-maturity-panel" className="space-y-4 px-4 py-3">
          {/* Scope 1: Public / Official / Community (never mixed with This Org) */}
          {isProjectCatalog && (
          <div data-testid="templates-scope-official-section" className="space-y-2">
            <div className="flex items-center gap-2">
              <Badge tone="good">{t("tplScopeOfficialBadge")}</Badge>
              <span className="text-[11px] font-semibold text-ink-700">
                {t("officialTemplatesTitle")}
              </span>
            </div>
            <div className="grid gap-2.5 md:grid-cols-2 lg:grid-cols-3">
              {fadeTemplates
                .filter((item) => {
                  const origin = resolveTemplateSourceOrigin(item);
                  if (sourceOriginFilter !== "all" && origin !== sourceOriginFilter) return false;
                  const kw = unifiedQuery.trim().toLowerCase();
                  if (!kw) return true;
                  return (
                    item.entry.name.toLowerCase().includes(kw) ||
                    item.entry.template_id.toLowerCase().includes(kw) ||
                    item.entry.summary.toLowerCase().includes(kw)
                  );
                })
                .map((item) => {
                  const tier = item.effective_maturity;
                  const tplId = item.entry.template_id;
                  const origin = resolveTemplateSourceOrigin(item);
                  const originBadge = formatSourceOriginBadge(origin, lang);
                  const isInstallable =
                    item.installable !== undefined
                      ? item.installable
                      : item.allows_verified_one_click || tier === "T2";
                  const isInspectOpen = inspectingTemplateId === tplId;
                  return (
                    <div
                      key={tplId}
                      data-testid={`fade-tpl-card-${tplId}`}
                      className="flex flex-col justify-between rounded-xl border border-ink-200 bg-white p-3 text-xs space-y-2"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-ink-900">{item.entry.name}</span>
                          <div className="flex items-center gap-1">
                            <span
                              data-testid={`tpl-scope-badge-official-${tplId}`}
                              data-source-origin={origin}
                            >
                              <Badge tone={originBadge.tone}>{originBadge.label}</Badge>
                            </span>
                            <Badge
                              tone={
                                tier === "T4" || tier === "T3"
                                  ? "good"
                                  : tier === "T2"
                                    ? "warn"
                                    : "neutral"
                              }
                            >
                              {`${tier} · v${item.entry.version}`}
                            </Badge>
                          </div>
                        </div>
                        <div className="font-mono text-[10px] text-ink-500">
                          {`${item.entry.resource_kind} · ${item.target_platform}${item.executor_kind ? ` · ${item.executor_kind}` : ""}`}
                        </div>
                        <p className="line-clamp-2 text-[11px] text-ink-600">{item.entry.summary}</p>
                        {!isInstallable && item.unavailable_reason && (
                          <div className="rounded bg-ink-50 px-2 py-1 text-[10px] text-ink-600">
                            {item.unavailable_reason}
                          </div>
                        )}
                        {isInspectOpen && (
                          <div
                            data-testid={`fade-tpl-inspect-detail-${tplId}`}
                            className="space-y-1 rounded-lg border border-ink-200 bg-ink-50 p-2 font-mono text-[10px] text-ink-700"
                          >
                            <div>{`id=${tplId} · version=${item.entry.version}`}</div>
                            <div>{`origin=${origin} · executor=${item.executor_kind ?? "none"}`}</div>
                            {(item.digest || item.package_sha256) && (
                              <div className="truncate">{`digest=${item.digest ?? item.package_sha256}`}</div>
                            )}
                            {item.unavailable_reason && <div>{item.unavailable_reason}</div>}
                          </div>
                        )}
                      </div>
                      <div className="flex justify-end gap-1.5 pt-1">
                        {isInstallable && item.allows_verified_one_click ? (
                          <Button
                            size="sm"
                            data-testid={`fade-tpl-install-${tplId}`}
                            onClick={() => handleInstallTemplateWithContext(item)}
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>{t("fadeTplOneClickInstallBtn")}</span>
                          </Button>
                        ) : isInstallable && tier === "T2" ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-tpl-try-${tplId}`}
                            onClick={() => handleInstallTemplateWithContext(item)}
                          >
                            <span>{t("fadeTplTryInstallT2Btn")}</span>
                          </Button>
                        ) : tier === "T1" ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-tpl-dev-${tplId}`}
                            onClick={() => handleOpenTemplateInWizard(item)}
                          >
                            <FolderPlus className="h-3.5 w-3.5" />
                            <span>{t("fadeTplImportDevT1Btn")}</span>
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-tpl-inspect-${tplId}`}
                            onClick={() =>
                              setInspectingTemplateId((prev) => (prev === tplId ? null : tplId))
                            }
                          >
                            <Eye className="h-3.5 w-3.5" />
                            <span>{t("tplInspectAnalyzeBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
            </div>
          </div>
          )}

          {/* Scope 2: This Org (strictly separated from Official) */}
          {isChannelCatalog && (
            <div data-testid="templates-scope-this-org-section" className="space-y-3 border-t border-ink-200 pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>
                  <span className="text-[11px] font-semibold text-ink-700">
                    {activeWorkspace?.display_name ?? t("tplScopeThisOrgBadge")}
                  </span>
                </div>
              </div>

              {/* Dynamic L1 / L2 + Module Filter Bar for Channel Templates */}
              <div
                data-testid="channel-templates-filter-bar"
                className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/50 p-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    data-testid="channel-tpl-module-filter"
                    aria-label={t("tplChannelFilterModuleAll")}
                    value={channelModuleFilter}
                    onChange={(e) => setChannelModuleFilter(e.target.value)}
                    className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
                  >
                    <option value="all">{t("tplChannelFilterModuleAll")}</option>
                    {channelModuleKinds.map((rk) => (
                      <option key={rk} value={rk}>
                        {rk}
                      </option>
                    ))}
                  </select>
                  <select
                    data-testid="channel-tpl-l1-filter"
                    aria-label={t("tplChannelFilterL1All")}
                    value={channelPrimaryFilter}
                    onChange={(e) => {
                      setChannelPrimaryFilter(e.target.value);
                      setChannelSubFilter("all");
                    }}
                    className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
                  >
                    <option value="all">{t("tplChannelFilterL1All")}</option>
                    {mergedTaxonomyGroups.map((grp) => (
                      <option key={grp.id} value={grp.id}>
                        {grp.label}
                      </option>
                    ))}
                  </select>
                  {channelPrimaryFilter !== "all" && (
                    <select
                      data-testid="channel-tpl-l2-filter"
                      aria-label={t("tplChannelFilterL2All")}
                      value={channelSubFilter}
                      onChange={(e) => setChannelSubFilter(e.target.value)}
                      className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
                    >
                      <option value="all">{t("tplChannelFilterL2All")}</option>
                      {effectiveChannelSubcategories.map((sub) => (
                        <option key={sub.id} value={sub.id}>
                          {sub.label}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
              </div>

              <div className="grid gap-2.5 md:grid-cols-2 lg:grid-cols-3">
                {fadeTemplates
                  .filter((item) => {
                    const matchedOrg = orgCatalogTemplates.find(
                      (o) => o.template_id === item.entry.template_id
                    );
                    if (
                      channelModuleFilter !== "all" &&
                      item.entry.resource_kind !== channelModuleFilter
                    ) {
                      return false;
                    }
                    if (channelPrimaryFilter !== "all" || channelSubFilter !== "all") {
                      const cat = resolveDynamicCategoryLabels(
                        matchedOrg?.primary_category ?? null,
                        matchedOrg?.subcategory ?? null,
                        dynamicTaxonomy,
                        lang,
                        t
                      );
                      if (
                        channelPrimaryFilter !== "all" &&
                        cat.primaryId.toLowerCase() !== channelPrimaryFilter.toLowerCase()
                      ) {
                        return false;
                      }
                      if (
                        channelSubFilter !== "all" &&
                        (cat.subId ?? "").toLowerCase() !== channelSubFilter.toLowerCase()
                      ) {
                        return false;
                      }
                    }
                    const kw = unifiedQuery.trim().toLowerCase();
                    if (!kw) return true;
                    return (
                      item.entry.name.toLowerCase().includes(kw) ||
                      item.entry.template_id.toLowerCase().includes(kw) ||
                      item.entry.summary.toLowerCase().includes(kw)
                    );
                  })
                  .map((item) => {
                    const tier = item.effective_maturity;
                    const tplId = item.entry.template_id;
                    const matchedOrg = orgCatalogTemplates.find((o) => o.template_id === tplId);
                    const catLabels = resolveDynamicCategoryLabels(
                      matchedOrg?.primary_category ?? null,
                      matchedOrg?.subcategory ?? null,
                      dynamicTaxonomy,
                      lang,
                      t
                    );
                    const voteSummary =
                      voteSummaryMap[voteKeyFor("channel", "channel_template", tplId)] ??
                      (matchedOrg?.vote_summary ? normalizeVoteSummary(matchedOrg.vote_summary) : null);
                    const isInstallable =
                      item.installable !== undefined
                        ? item.installable
                        : item.allows_verified_one_click;
                    return (
                      <div
                        key={tplId}
                        data-testid={`fade-tpl-card-${tplId}`}
                        className="flex flex-col justify-between rounded-xl border border-amber-200 bg-amber-50/40 p-3 text-xs space-y-2"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-ink-900">{item.entry.name}</span>
                            <div className="flex items-center gap-1">
                              <span
                                data-testid={`tpl-scope-badge-this-org-${tplId}`}
                                data-source-origin="org_private"
                              >
                                <Badge tone="warn">{t("tplSrcThisOrg")}</Badge>
                              </span>
                              <Badge
                                tone={
                                  tier === "T4" || tier === "T3"
                                    ? "good"
                                    : tier === "T2"
                                      ? "warn"
                                      : "neutral"
                                }
                              >
                                {`${tier} · v${item.entry.version}`}
                              </Badge>
                            </div>
                          </div>
                          <div className="font-mono text-[10px] text-ink-500">
                            {`${item.entry.catalog_scope} · ${item.entry.resource_kind} · ${item.target_platform}`}
                          </div>
                          <div className="flex flex-wrap items-center gap-1">
                            <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                              {catLabels.subLabel
                                ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
                                : catLabels.primaryLabel}
                            </span>
                            {renderVoteChips(voteSummary, `org-tpl-${tplId}`)}
                          </div>
                          <p className="line-clamp-2 text-[11px] text-ink-600">{item.entry.summary}</p>
                        </div>
                        <div className="flex flex-wrap justify-end gap-1.5 pt-1">
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`org-tpl-detail-${tplId}`}
                            onClick={() =>
                              setDetailDrawerPayload({
                                kind: "channel_tpl",
                                data: {
                                  template_id: tplId,
                                  name: item.entry.name,
                                  resource_kind: item.entry.resource_kind,
                                  version: item.entry.version,
                                  primary_category: matchedOrg?.primary_category ?? null,
                                  subcategory: matchedOrg?.subcategory ?? null,
                                  visibility: matchedOrg?.visibility,
                                  review_status: matchedOrg?.review_status,
                                  summary: item.entry.summary,
                                  tags: matchedOrg?.tags,
                                  vote_summary: voteSummary ?? matchedOrg?.vote_summary ?? null,
                                },
                              })
                            }
                          >
                            <Eye className="h-3 w-3" />
                            <span>{t("tplChannelDetailFeedbackBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`org-tpl-new-version-btn-${tplId}`}
                            onClick={() =>
                              startSubmitNewVersionForOrgTemplate({
                                template_id: tplId,
                                name: item.entry.name,
                                resource_kind: item.entry.resource_kind,
                                version: item.entry.version,
                                summary: item.entry.summary,
                              })
                            }
                          >
                            <Upload className="h-3 w-3" />
                            <span>{t("tplOrgSubmitNewVersionBtn")}</span>
                          </Button>
                          {isInstallable ? (
                            <Button
                              size="sm"
                              data-testid={`fade-tpl-install-${tplId}`}
                              onClick={() => handleInstallTemplateWithContext(item)}
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              <span>{t("fadeTplOneClickInstallBtn")}</span>
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`fade-tpl-dev-${tplId}`}
                              onClick={() => handleOpenTemplateInWizard(item)}
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("fadeTplImportDevT1Btn")}</span>
                            </Button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                {orgCatalogTemplates
                  .filter((ot) => {
                    if (fadeTemplates.some((ft) => ft.entry.template_id === ot.template_id)) {
                      return false;
                    }
                    if (
                      channelModuleFilter !== "all" &&
                      ot.resource_kind !== channelModuleFilter
                    ) {
                      return false;
                    }
                    if (channelPrimaryFilter !== "all" || channelSubFilter !== "all") {
                      const cat = resolveDynamicCategoryLabels(
                        ot.primary_category ?? null,
                        ot.subcategory ?? null,
                        dynamicTaxonomy,
                        lang,
                        t
                      );
                      if (
                        channelPrimaryFilter !== "all" &&
                        cat.primaryId.toLowerCase() !== channelPrimaryFilter.toLowerCase()
                      ) {
                        return false;
                      }
                      if (
                        channelSubFilter !== "all" &&
                        (cat.subId ?? "").toLowerCase() !== channelSubFilter.toLowerCase()
                      ) {
                        return false;
                      }
                    }
                    const kw = unifiedQuery.trim().toLowerCase();
                    if (!kw) return true;
                    return (
                      ot.name.toLowerCase().includes(kw) ||
                      ot.template_id.toLowerCase().includes(kw) ||
                      (ot.summary ?? "").toLowerCase().includes(kw)
                    );
                  })
                  .map((ot) => {
                    const catLabels = resolveDynamicCategoryLabels(
                      ot.primary_category ?? null,
                      ot.subcategory ?? null,
                      dynamicTaxonomy,
                      lang,
                      t
                    );
                    const voteSummary =
                      voteSummaryMap[voteKeyFor("channel", "channel_template", ot.template_id)] ??
                      (ot.vote_summary ? normalizeVoteSummary(ot.vote_summary) : null);
                    return (
                      <div
                        key={ot.template_id}
                        data-testid={`org-catalog-tpl-card-${ot.template_id}`}
                        className="flex flex-col justify-between rounded-xl border border-amber-200 bg-amber-50/40 p-3 text-xs space-y-2"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-ink-900">{ot.name}</span>
                            <div className="flex items-center gap-1">
                              <span
                                data-testid={`tpl-scope-badge-this-org-${ot.template_id}`}
                                data-source-origin="org_private"
                              >
                                <Badge tone="warn">{t("tplSrcThisOrg")}</Badge>
                              </span>
                              <Badge tone={ot.approved_internal ? "good" : "neutral"}>
                                {ot.latest_version ?? ot.review_status ?? "draft"}
                              </Badge>
                            </div>
                          </div>
                          <div className="font-mono text-[10px] text-ink-500">
                            {`${ot.resource_kind} · ${ot.visibility ?? "all_members"} · ${ot.review_status ?? "pending_review"}`}
                          </div>
                          <div className="flex flex-wrap items-center gap-1">
                            <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                              {catLabels.subLabel
                                ? `${catLabels.primaryLabel} / ${catLabels.subLabel}`
                                : catLabels.primaryLabel}
                            </span>
                            {renderVoteChips(voteSummary, `org-tpl-${ot.template_id}`)}
                          </div>
                          {ot.summary && <p className="line-clamp-2 text-[11px] text-ink-600">{ot.summary}</p>}
                        </div>
                        <div className="flex flex-wrap justify-end gap-1.5 pt-1">
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`org-tpl-detail-${ot.template_id}`}
                            onClick={() =>
                              setDetailDrawerPayload({
                                kind: "channel_tpl",
                                data: {
                                  template_id: ot.template_id,
                                  name: ot.name,
                                  resource_kind: ot.resource_kind,
                                  version: ot.latest_version,
                                  primary_category: ot.primary_category ?? null,
                                  subcategory: ot.subcategory ?? null,
                                  visibility: ot.visibility,
                                  review_status: ot.review_status,
                                  summary: ot.summary,
                                  tags: ot.tags,
                                  vote_summary: voteSummary ?? ot.vote_summary ?? null,
                                },
                              })
                            }
                          >
                            <Eye className="h-3 w-3" />
                            <span>{t("tplChannelDetailFeedbackBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`org-tpl-new-version-btn-${ot.template_id}`}
                            onClick={() =>
                              startSubmitNewVersionForOrgTemplate({
                                template_id: ot.template_id,
                                name: ot.name,
                                resource_kind: ot.resource_kind,
                                version: ot.latest_version,
                                summary: ot.summary,
                              })
                            }
                          >
                            <Upload className="h-3 w-3" />
                            <span>{t("tplOrgSubmitNewVersionBtn")}</span>
                          </Button>
                          {(ot.approved_internal || ot.review_status === "approved") && (
                            <>
                              <Button
                                size="sm"
                                data-testid={`org-tpl-install-app-btn-${ot.template_id}`}
                                disabled={busy}
                                onClick={() =>
                                  void handleMaterializeOrgTemplate({
                                    templateId: ot.template_id,
                                    name: ot.name,
                                    version: ot.latest_version,
                                    mode: "install_app",
                                  })
                                }
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                <span>{t("orgTplInstallToAppsBtn")}</span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                data-testid={`org-tpl-create-project-btn-${ot.template_id}`}
                                disabled={busy}
                                onClick={() =>
                                  void handleMaterializeOrgTemplate({
                                    templateId: ot.template_id,
                                    name: ot.name,
                                    version: ot.latest_version,
                                    mode: "create_project",
                                  })
                                }
                              >
                                <FolderPlus className="h-3.5 w-3.5" />
                                <span>{t("orgTplCreateDevProjectBtn")}</span>
                              </Button>
                            </>
                          )}
                        </div>
                      </div>
                    );
                  })}
              </div>
            </div>
          )}
        </div>
      </Panel>
        </>
      )}

      {/* Sub-tab 1: Open-Source Projects Auto-Probe & Container Install */}
      {subTab === "oss" && (
        <>
          <div
            data-testid="oss-workflow-contrast-banner"
            className="grid gap-2.5 rounded-xl border border-ink-200 bg-white p-3.5 text-xs md:grid-cols-2"
          >
            <div className="flex items-start gap-2.5 rounded-lg border border-sky-200 bg-sky-50/60 p-3">
              <GitBranch className="mt-0.5 h-4 w-4 shrink-0 text-sky-700" />
              <div className="space-y-0.5">
                <div className="font-semibold text-sky-950">{t("ossWorkflowContrastDevTitle")}</div>
                <p className="text-[11px] text-sky-900">{t("ossWorkflowContrastDevDesc")}</p>
              </div>
            </div>
            <div className="flex items-start gap-2.5 rounded-lg border border-emerald-200 bg-emerald-50/60 p-3">
              <Box className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
              <div className="space-y-0.5">
                <div className="font-semibold text-emerald-950">
                  {t("ossWorkflowContrastContainerTitle")}
                </div>
                <p className="text-[11px] text-emerald-900">
                  {t("ossWorkflowContrastContainerDesc")}
                </p>
              </div>
            </div>
          </div>

          <OpenSourceProjectsView
            onUseRepository={handleImportOssRepo}
          />
          <Panel>
            <PanelHeader
              title={t("v2OssProbePanelTitle")}
              desc={t("v2OssProbePanelDesc")}
            />
            <div className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  aria-label={t("v2OssProbePanelTitle")}
                  value={customGitUrl}
                  onChange={(e) => setCustomGitUrl(e.target.value)}
                  className="min-w-[260px] flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleProbeRepo(customGitUrl)}
                >
                  <Search className="h-3.5 w-3.5" />
                  <span>{t("v2ProbeRepoBtn")}</span>
                </Button>
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                <Field label={t("v2TargetContainerSelectLabel")}>
                  <select
                    aria-label={t("v2TargetContainerSelectLabel")}
                    value={selectedContainerId}
                    onChange={(e) => setSelectedContainerId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="__auto__">{t("v2AutoCreateContainerOpt")}</option>
                    {containers.map((c) => (
                      <option key={c.container_id} value={c.container_id}>
                        {c.name} ({c.target_kind} · {c.host_port})
                      </option>
                    ))}
                  </select>
                </Field>

                <Field label={t("v2ContainerBasePresetLabel")}>
                  <select
                    aria-label={t("v2ContainerBasePresetLabel")}
                    value={autoPreset}
                    onChange={(e) => setAutoPreset(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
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
                    onChange={(e) => setDelegateAgentId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    {agentOptionsList.map((ag) => (
                      <option key={ag.id} value={ag.id}>
                        {ag.name}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>

              {probeResult && (
                <div className="rounded-xl border border-ink-200 bg-ink-50 p-3 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink-900">{probeResult.repo_name}</span>
                    <Badge tone="good">{probeResult.probe_tier}</Badge>
                    <Badge tone={probeResult.passed_security_preflight ? "good" : "warn"}>
                      {probeResult.passed_security_preflight
                        ? t("v2SecPreflightPassBadge")
                        : t("v2SecPreflightWarnBadge")}
                    </Badge>
                  </div>
                  <p className="text-ink-600">{probeResult.summary_note}</p>
                </div>
              )}

              <div className="flex flex-wrap justify-end gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() => void handleInstallOss(true)}
                >
                  <Bot className="h-3.5 w-3.5" />
                  <span>{t("v2AssignAgentInstallBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleInstallOss(false)}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{t("v2AutoProbeInstallBtn")}</span>
                </Button>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2OssCatalogTitle")}
              desc={t("v2OssCatalogDesc", { total: ossTotal })}
              action={
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    data-testid="oss-domain-filter"
                    aria-label={t("officialCatDomainAll")}
                    value={ossDomainFilter}
                    onChange={(e) => {
                      setOssDomainFilter(e.target.value);
                      setOssSubCatFilter("all");
                      setOssPage(1);
                    }}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="all">{t("officialCatDomainAll")}</option>
                    {effectiveTaxonomyCategories.map((cat) => (
                      <option key={cat.id} value={cat.id}>
                        {cat.label}
                      </option>
                    ))}
                  </select>
                  {effectiveOssSubcategories.length > 0 && (
                    <select
                      data-testid="oss-subcat-filter"
                      aria-label={t("ossSubCatAll")}
                      value={ossSubCatFilter}
                      onChange={(e) => {
                        setOssSubCatFilter(e.target.value);
                        setOssPage(1);
                      }}
                      className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                    >
                      <option value="all">{t("ossSubCatAll")}</option>
                      {effectiveOssSubcategories.map((sub) => (
                        <option key={sub.id} value={sub.id}>
                          {sub.label}
                        </option>
                      ))}
                    </select>
                  )}
                  <select
                    data-testid="oss-delivery-form-filter"
                    aria-label={t("officialOssFormAll")}
                    value={ossFormFilter}
                    onChange={(e) => {
                      setOssFormFilter(e.target.value);
                      setOssPage(1);
                    }}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="all">{t("officialOssFormAll")}</option>
                    <option value="deployable_service">{t("officialOssFormDeployable")}</option>
                    <option value="dev_framework_starter">{t("officialOssFormFramework")}</option>
                    <option value="cli_desktop_tool">{t("officialOssFormCliDesktop")}</option>
                  </select>
                  <input
                    type="text"
                    data-testid="oss-tag-filter"
                    aria-label={t("ossTagFilterPlaceholder")}
                    list="oss-taxonomy-tags-datalist"
                    value={ossTagFilter}
                    onChange={(e) => {
                      setOssTagFilter(e.target.value);
                      setOssPage(1);
                    }}
                    placeholder={t("ossTagFilterPlaceholder")}
                    className="w-28 rounded-lg border border-ink-200 px-2 py-1 text-xs"
                  />
                  {effectiveTaxonomyTags.length > 0 && (
                    <datalist id="oss-taxonomy-tags-datalist">
                      {effectiveTaxonomyTags.map((tg) => (
                        <option key={tg.id} value={tg.id}>
                          {tg.label}
                        </option>
                      ))}
                    </datalist>
                  )}
                  <input
                    type="text"
                    aria-label={t("v2SearchPlaceholder")}
                    value={ossQuery}
                    onChange={(e) => setOssQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        setOssPage(1);
                        void loadOss(
                          ossQuery,
                          ossDomainFilter,
                          ossFormFilter,
                          false,
                          undefined,
                          1,
                          ossPageSize,
                          ossSubCatFilter,
                          ossTagFilter
                        );
                      }
                    }}
                    placeholder={t("v2SearchPlaceholder")}
                    className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    aria-label={t("v2SearchPlaceholder")}
                    onClick={() => {
                      setOssPage(1);
                      void loadOss(
                        ossQuery,
                        ossDomainFilter,
                        ossFormFilter,
                        false,
                        undefined,
                        1,
                        ossPageSize,
                        ossSubCatFilter,
                        ossTagFilter
                      );
                    }}
                  >
                    <Search className="h-3.5 w-3.5" />
                  </Button>
                </div>
              }
            />
            {ossItems.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-ink-500">
                {t("officialCatEmptyOfflineHint")}
              </div>
            ) : (
              <div className="grid gap-3 px-4 py-4 md:grid-cols-2">
                {ossItems.map((it) => {
                  const displayTitle = it.title || it.name;
                  const titleEn =
                    it.title_en && it.title_en.trim() !== displayTitle.trim()
                      ? it.title_en.trim()
                      : null;
                  const deliveryForm = it.delivery_form || "deployable_service";
                  const lic = it.license ? classifyLicenseRisk(it.license) : null;
                  const subLabel = resolveSubcategoryDisplay(
                    it.primary_category || it.cat,
                    it.subcategory || it.sub
                  );
                  const localizedTags = splitTagCsv(it.tags)
                    .slice(0, 3)
                    .map((tg) => resolveTagLabel(tg, dynamicTaxonomy, lang));
                  return (
                    <div
                      key={it.id}
                      data-testid={`oss-card-${it.id}`}
                      className="flex flex-col justify-between space-y-2.5 rounded-xl border border-ink-200 bg-white p-3.5 text-xs"
                    >
                      <div className="space-y-1.5">
                        {/* Layer 1: Title & Tier/Stars */}
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="truncate font-semibold text-ink-900">{displayTitle}</div>
                            {titleEn && (
                              <div className="truncate text-[10px] text-ink-400">{titleEn}</div>
                            )}
                          </div>
                          <Badge tone="neutral">
                            {it.stars > 0 ? `${it.tier} · ★ ${it.stars}` : it.tier}
                          </Badge>
                        </div>

                        {/* Layer 2: Summary */}
                        <p className="line-clamp-2 text-[11px] text-ink-600">
                          {it.summary || it.desc}
                        </p>

                        {/* Layer 3: Delivery Form, RAM/Port, License, Subcat & Tags */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            tone={
                              deliveryForm === "deployable_service"
                                ? "good"
                                : deliveryForm === "cli_desktop_tool"
                                  ? "warn"
                                  : "accent"
                            }
                          >
                            {t(resolveDeliveryFormLabelKey(deliveryForm))}
                          </Badge>
                          {it.min_ram_gb && it.min_ram_gb > 0 ? (
                            <Badge tone="neutral">
                              {t("ossCardRamMinPill", { ram: it.min_ram_gb })}
                            </Badge>
                          ) : null}
                          {it.default_port && it.default_port > 0 ? (
                            <Badge tone="neutral">{`:${it.default_port}`}</Badge>
                          ) : null}
                          {lic && (
                            <Badge
                              tone={
                                lic.risk === "permissive"
                                  ? "good"
                                  : lic.risk === "weak_copyleft" || lic.risk === "unknown"
                                    ? "warn"
                                    : "danger"
                              }
                            >
                              {`${it.license} · ${t(lic.labelKey)}`}
                            </Badge>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1 pt-0.5 text-[10px]">
                          <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-medium text-emerald-800">
                            {subLabel}
                          </span>
                          {it.lang && (
                            <span className="rounded bg-ink-100 px-1.5 py-0.5 text-ink-600">
                              {it.lang}
                            </span>
                          )}
                          {localizedTags.map((tgLabel) => (
                            <span
                              key={tgLabel}
                              className="rounded bg-ink-100 px-1.5 py-0.5 text-ink-600"
                            >
                              {tgLabel}
                            </span>
                          ))}
                          {renderVoteChips(
                            voteSummaryMap[voteKeyFor("official", "oss", it.slug || String(it.id))],
                            `oss-${it.id}`
                          )}
                        </div>
                      </div>

                      {/* Layer 4: Standardized 2-Button Footer */}
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 pt-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`oss-detail-btn-${it.id}`}
                          onClick={() => {
                            setCustomGitUrl(it.url);
                            if (it.recommended_preset) setAutoPreset(it.recommended_preset);
                            setDetailDrawerPayload({ kind: "oss", data: it });
                          }}
                        >
                          <Eye className="h-3.5 w-3.5" />
                          <span>{t("tplViewDetailsBtn")}</span>
                        </Button>
                        {deliveryForm === "dev_framework_starter" ? (
                          <Button
                            size="sm"
                            data-testid={`oss-import-dev-btn-${it.id}`}
                            onClick={() => handleImportOssRepo(it.url)}
                          >
                            <FolderPlus className="h-3.5 w-3.5" />
                            <span>{t("ossCardImportDevBtn")}</span>
                          </Button>
                        ) : deliveryForm === "cli_desktop_tool" ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`oss-cli-guide-btn-${it.id}`}
                            onClick={() => setDetailDrawerPayload({ kind: "oss", data: it })}
                          >
                            <Terminal className="h-3.5 w-3.5" />
                            <span>{t("ossCardViewInstallGuideBtn")}</span>
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            data-testid={`oss-deploy-btn-${it.id}`}
                            disabled={busy}
                            onClick={() => {
                              setCustomGitUrl(it.url);
                              if (it.recommended_preset) setAutoPreset(it.recommended_preset);
                              setProbeResult(null);
                              setDetailDrawerPayload({ kind: "oss", data: it });
                              void handleProbeRepo(it.url);
                            }}
                          >
                            <Box className="h-3.5 w-3.5" />
                            <span>{t("ossCardDeployServiceBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* OSS Pagination Bar */}
            <div
              data-testid="oss-pagination-bar"
              className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3 text-xs"
            >
              <span className="text-ink-600">
                {t("paginationSummaryText", {
                  page: ossPage,
                  totalPages: ossTotalPages,
                  total: ossTotal,
                })}
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  data-testid="oss-page-size-select"
                  aria-label={t("paginationPageSizeLabel")}
                  value={ossPageSize}
                  onChange={(e) => {
                    const nextSize = Number(e.target.value) as 24 | 48 | 96;
                    setOssPageSize(nextSize);
                    setOssPage(1);
                  }}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  <option value={24}>{t("paginationPageSizeOption", { size: 24 })}</option>
                  <option value={48}>{t("paginationPageSizeOption", { size: 48 })}</option>
                  <option value={96}>{t("paginationPageSizeOption", { size: 96 })}</option>
                </select>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="oss-page-prev-btn"
                  disabled={ossPage <= 1}
                  onClick={() => setOssPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  <span>{t("paginationPrevBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="oss-page-next-btn"
                  disabled={ossPage >= ossTotalPages}
                  onClick={() => setOssPage((p) => Math.min(ossTotalPages, p + 1))}
                >
                  <span>{t("paginationNextBtn")}</span>
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </Panel>
        </>
      )}

      {/* Sub-tab 2: Agent-Assisted Install Tasks */}
      {subTab === "tasks" && (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel>
              <PanelHeader
                title={t("v2InstallTaskListTitle")}
                desc={t("v2InstallTaskListDesc")}
              />
              <div className="divide-y divide-ink-100">
                {tasks.length === 0 ? (
                  <div className="px-4 py-8 text-center text-xs text-ink-500">
                    {t("v2InstallTaskEmptyHint")}
                  </div>
                ) : (
                  tasks.map((tk) => (
                    <button
                      key={tk.task_id}
                      type="button"
                      onClick={() => handleSelectTaskForEdit(tk)}
                      className={`w-full px-4 py-3 text-left text-xs transition ${
                        editingTask?.task_id === tk.task_id ? "bg-accent-soft" : "hover:bg-ink-50"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-ink-900">{tk.repo_name}</span>
                        <Badge tone={tk.status === "completed" ? "good" : "warn"}>
                          {tk.status}
                        </Badge>
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-ink-500">
                        {`${tk.assigned_agent_id} · ${tk.container_id ?? "-"}`}
                      </div>
                    </button>
                  ))
                )}
              </div>
            </Panel>
          </div>

          <div className="lg:col-span-7">
            <Panel>
              <PanelHeader
                title={t("v2InstallTaskDetailTitle")}
                desc={t("v2InstallTaskDetailDesc")}
              />
              {!editingTask ? (
                <div className="px-4 py-8 text-center text-xs text-ink-500">
                  {t("v2SelectInstallTaskHint")}
                </div>
              ) : (
                <div className="space-y-3 px-4 py-4 text-xs">
                  <div className="rounded-lg border border-ink-200 bg-ink-50 p-2.5 font-mono text-[11px] text-ink-700">
                    {`${t("v2TaskDocPathLabel")}: ${editingTask.task_doc_path}`}
                  </div>
                  <Field label={t("v2TaskStatusLabel")}>
                    <select
                      value={taskStatus}
                      onChange={(e) => setTaskStatus(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="pending">pending</option>
                      <option value="in_progress">in_progress</option>
                      <option value="waiting_rules">waiting_rules</option>
                      <option value="completed">completed</option>
                    </select>
                  </Field>
                  <Field label={t("v2TaskRulesLabel")}>
                    <textarea
                      rows={3}
                      value={taskRules}
                      onChange={(e) => setTaskRules(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 p-2 text-xs"
                    />
                  </Field>
                  <Field label={t("v2TaskReqsLabel")}>
                    <textarea
                      rows={3}
                      value={taskReqs}
                      onChange={(e) => setTaskReqs(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 p-2 text-xs"
                    />
                  </Field>
                  <Field label={t("v2TaskFollowUpNoteLabel")}>
                    <input
                      type="text"
                      value={taskNote}
                      onChange={(e) => setTaskNote(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                    />
                  </Field>
                  <div className="flex flex-wrap justify-end gap-2">
                    {editingTask.status !== "completed" && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleExecuteInstallTask(editingTask.task_id)}
                      >
                        <span>{t("v2RunInstallTaskBtn")}</span>
                      </Button>
                    )}
                    <Button size="sm" disabled={busy} onClick={() => void handleSaveTaskUpdate()}>
                      <span>{t("v2SaveTaskDocBtn")}</span>
                    </Button>
                  </div>
                  {editingTask.progress_logs.length > 0 && (
                    <div className="max-h-36 space-y-1 overflow-auto rounded-lg border border-ink-200 bg-ink-50 p-2.5 font-mono text-[11px] text-ink-700">
                      {editingTask.progress_logs.map((lg, i) => (
                        <div key={`${editingTask.task_id}-log-${i}`}>{lg}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {extensionKind && (
        <div className="space-y-4" data-testid={extensionKind === "mcp" ? "mcp-catalog-view" : `agent-extensions-view-${skillKindFilter}`}>
          <Panel>
            <PanelHeader
              title={t(extensionKind === "mcp" ? "shellCtxMcpTitle" : extensionKind === "plugin" ? "agentsSubTabPlugins" : "agentsSubTabSkills")}
              desc={t("v2SkillCatalogDesc", { total: skillTotal })}
              action={
                <div className="flex flex-wrap items-center gap-2">
                  {extensionKind === "mcp" && (
                    <Button
                      size="sm"
                      data-testid="mcp-custom-add-btn"
                      onClick={() => {
                        setCustomMcpTargetAgents([mountAgent]);
                        setCustomMcpScope(mountScope);
                        setCustomMcpModalOpen(true);
                      }}
                    >
                      <Plus className="h-3.5 w-3.5" />
                      <span>{t("mcpCustomAddBtn")}</span>
                    </Button>
                  )}
                  <select
                    data-testid="skill-domain-filter"
                    aria-label={t("officialCatDomainAll")}
                    value={skillDomainFilter}
                    onChange={(e) => {
                      setSkillDomainFilter(e.target.value);
                      setSkillSubCatFilter("all");
                      setSkillPage(1);
                    }}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="all">{t("officialCatDomainAll")}</option>
                    {effectiveTaxonomyCategories.map((cat) => (
                      <option key={cat.id} value={cat.id}>
                        {cat.label}
                      </option>
                    ))}
                  </select>
                  {effectiveSkillSubcategories.length > 0 && (
                    <select
                      data-testid="ext-subcat-filter"
                      aria-label={t("extSubCatAll")}
                      value={skillSubCatFilter}
                      onChange={(e) => {
                        setSkillSubCatFilter(e.target.value);
                        setSkillPage(1);
                      }}
                      className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                    >
                      <option value="all">{t("extSubCatAll")}</option>
                      {effectiveSkillSubcategories.map((sub) => (
                        <option key={sub.id} value={sub.id}>
                          {sub.label}
                        </option>
                      ))}
                    </select>
                  )}
                  {extensionKind === "mcp" && (
                    <select
                      data-testid="mcp-transport-filter"
                      aria-label={t("mcpCustomTransportLabel")}
                      value={transport}
                      onChange={(e) => {
                        setSkillItems([]);
                        setSkillTotal(0);
                        setSkillPage(1);
                        const val = e.target.value;
                        setTransport(
                          val === "mcp_stdio" || val === "mcp_http" || val === "mcp_sse"
                            ? val
                            : "mcp_all"
                        );
                      }}
                      className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                    >
                      <option value="mcp_all">{t("officialSkillKindMcpAll")}</option>
                      <option value="mcp_stdio">{t("officialSkillKindMcpStdio")}</option>
                      <option value="mcp_http">{t("officialSkillKindMcpHttp")}</option>
                      <option value="mcp_sse">{t("officialSkillKindMcpSse")}</option>
                    </select>
                  )}
                  <select
                    data-testid="ext-compat-agent-filter"
                    aria-label={t("extAgentFilterAll")}
                    value={skillCompatAgentFilter}
                    onChange={(e) => {
                      setSkillCompatAgentFilter(e.target.value);
                      setSkillPage(1);
                    }}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="all">{t("extAgentFilterAll")}</option>
                    {agentOptionsList.map((ag) => (
                      <option key={ag.id} value={ag.id}>
                        {ag.name}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    data-testid="ext-tag-filter"
                    aria-label={t("extTagFilterPlaceholder")}
                    list="ext-taxonomy-tags-datalist"
                    value={skillTagFilter}
                    onChange={(e) => {
                      setSkillTagFilter(e.target.value);
                      setSkillPage(1);
                    }}
                    placeholder={t("extTagFilterPlaceholder")}
                    className="w-32 rounded-lg border border-ink-200 px-2 py-1 text-xs"
                  />
                  {effectiveTaxonomyTags.length > 0 && (
                    <datalist id="ext-taxonomy-tags-datalist">
                      {effectiveTaxonomyTags.map((tg) => (
                        <option key={tg.id} value={tg.id}>
                          {tg.label}
                        </option>
                      ))}
                    </datalist>
                  )}
                  <select
                    data-testid="ext-mount-agent-select"
                    aria-label={t("v2AgentTargetSelectLabel")}
                    value={mountAgent}
                    onChange={(e) => setMountAgent(e.target.value)}
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    {agentOptionsList.map((ag) => (
                      <option key={ag.id} value={ag.id}>
                        {ag.name}
                      </option>
                    ))}
                  </select>
                  <select
                    data-testid="ext-mount-scope-select"
                    aria-label={t("extMountScopeLabel")}
                    value={mountScope}
                    onChange={(e) =>
                      setMountScope(e.target.value === "project" ? "project" : "global")
                    }
                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                  >
                    <option value="global">{t("extMountScopeGlobal")}</option>
                    <option value="project" disabled={!hasProjectDir}>
                      {t("extMountScopeProject")}
                    </option>
                  </select>
                  <input
                    type="text"
                    aria-label={t("v2SearchPlaceholder")}
                    value={skillQuery}
                    onChange={(e) => setSkillQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        setSkillPage(1);
                        void loadSkills(
                          skillQuery,
                          skillDomainFilter,
                          skillKindFilter,
                          false,
                          undefined,
                          1,
                          skillPageSize,
                          skillSubCatFilter,
                          skillTagFilter,
                          skillCompatAgentFilter
                        );
                      }
                    }}
                    placeholder={t("v2SearchPlaceholder")}
                    className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    aria-label={t("v2SearchPlaceholder")}
                    onClick={() => {
                      setSkillPage(1);
                      void loadSkills(
                        skillQuery,
                        skillDomainFilter,
                        skillKindFilter,
                        false,
                        undefined,
                        1,
                        skillPageSize,
                        skillSubCatFilter,
                        skillTagFilter,
                        skillCompatAgentFilter
                      );
                    }}
                  >
                    <Search className="h-3.5 w-3.5" />
                  </Button>
                </div>
              }
            />
            {filteredSkillItems.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-ink-500">
                {t("officialCatEmptyOfflineHint")}
              </div>
            ) : (
              <div className="grid gap-3 px-4 py-4 md:grid-cols-2">
                {filteredSkillItems.map((sk) => {
                  const displayTitle = sk.title || sk.name;
                  const mountedCount = countMountedAgentsForExtension(sk);
                  const envSpecs = resolveEnvSpecsForSkill(sk);
                  const pubKey = resolvePublisherTypeLabelKey(sk.publisher_type, sk.source_tier);
                  const lic = sk.license ? classifyLicenseRisk(sk.license) : null;
                  const compatCount =
                    Array.isArray(sk.compatible_agents) && sk.compatible_agents.length > 0
                      ? sk.compatible_agents.includes("all")
                        ? agentOptionsList.length
                        : sk.compatible_agents.length
                      : agentOptionsList.length;
                  const subLabel = resolveSubcategoryDisplay(
                    sk.primary_category,
                    sk.subcategory || sk.category_name
                  );
                  const localizedTags = (Array.isArray(sk.tags) ? sk.tags : [])
                    .slice(0, 3)
                    .map((tg) => resolveTagLabel(tg, dynamicTaxonomy, lang));
                  return (
                    <div
                      key={sk.id}
                      data-testid={`ext-catalog-card-${sk.id}`}
                      className="flex flex-col justify-between space-y-2.5 rounded-xl border border-ink-200 bg-white p-3.5 text-xs"
                    >
                      <div className="space-y-1.5">
                        {/* Layer 1: Title, Type, 3-Tier Publisher, Version, Mounted */}
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-semibold text-ink-900">{displayTitle}</span>
                          <div className="flex shrink-0 flex-wrap items-center justify-end gap-1">
                            <Badge tone="accent">{formatExtKindLabel(sk.kind)}</Badge>
                            <Badge tone={pubKey === "catPublisherWpmmccOfficial" ? "good" : "neutral"}>
                              {t(pubKey)}
                            </Badge>
                            {sk.version && <Badge tone="neutral">{`v${sk.version}`}</Badge>}
                            {mountedCount > 0 && (
                              <Badge tone="good">
                                {t("drawerInstalledCountBadge", { count: mountedCount })}
                              </Badge>
                            )}
                          </div>
                        </div>

                        {/* Layer 2: Summary */}
                        <p className="line-clamp-2 text-[11px] text-ink-600">
                          {sk.summary || sk.description}
                        </p>

                        {/* Layer 3: Prerequisite Strip & Taxonomy */}
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone="neutral">
                            {t("extCardCompatAgentsChip", { count: compatCount })}
                          </Badge>
                          <Badge tone="neutral">
                            {t(resolveRuntimeLabelKey(sk.runtime || sk.kind))}
                          </Badge>
                          <Badge tone={envSpecs.length > 0 ? "warn" : "good"}>
                            {envSpecs.length > 0
                              ? t("extCardNeedsSecretChip", { count: envSpecs.length })
                              : t("extCardNoSecretChip")}
                          </Badge>
                          {sk.access && (
                            <Badge tone={sk.access === "read_only" ? "good" : "warn"}>
                              {t(resolveAccessLabelKey(sk.access))}
                            </Badge>
                          )}
                          {lic && (
                            <Badge
                              tone={
                                lic.risk === "permissive"
                                  ? "good"
                                  : lic.risk === "weak_copyleft" || lic.risk === "unknown"
                                    ? "warn"
                                    : "danger"
                              }
                            >
                              {sk.license}
                            </Badge>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1 pt-0.5 text-[10px]">
                          <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-medium text-emerald-800">
                            {subLabel}
                          </span>
                          {localizedTags.map((tgLabel) => (
                            <span
                              key={tgLabel}
                              className="rounded bg-ink-100 px-1.5 py-0.5 text-ink-600"
                            >
                              {tgLabel}
                            </span>
                          ))}
                          {renderVoteChips(
                            voteSummaryMap[voteKeyFor("official", extensionKind, sk.id)],
                            `ext-${sk.id}`
                          )}
                        </div>
                      </div>

                      {/* Layer 4: Standardized 2-Button Footer */}
                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 pt-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`ext-detail-btn-${sk.id}`}
                          onClick={() =>
                            setDetailDrawerPayload({
                              kind: extensionKind,
                              data: {
                                ...sk,
                                mounted_count: mountedCount,
                              },
                            })
                          }
                        >
                          <Eye className="h-3.5 w-3.5" />
                          <span>{t("tplViewDetailsBtn")}</span>
                        </Button>
                        <Button
                          size="sm"
                          variant={mountedCount > 0 ? "secondary" : "primary"}
                          data-testid={`ext-mount-btn-${sk.id}`}
                          disabled={busy}
                          onClick={() => handleVerifyMountSkill(sk)}
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          <span>
                            {mountedCount > 0
                              ? t("extCardManageMountedBtn", { count: mountedCount })
                              : envSpecs.length > 0
                                ? t("extConfigAndMountBtn")
                                : t("extCardSelectAgentMountBtn")}
                          </span>
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Extensions Pagination Bar */}
            <div
              data-testid="ext-pagination-bar"
              className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3 text-xs"
            >
              <span className="text-ink-600">
                {t("paginationSummaryText", {
                  page: skillPage,
                  totalPages: skillTotalPages,
                  total: skillTotal,
                })}
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  data-testid="ext-page-size-select"
                  aria-label={t("paginationPageSizeLabel")}
                  value={skillPageSize}
                  onChange={(e) => {
                    const nextSize = Number(e.target.value) as 24 | 48 | 96;
                    setSkillPageSize(nextSize);
                    setSkillPage(1);
                  }}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  <option value={24}>{t("paginationPageSizeOption", { size: 24 })}</option>
                  <option value={48}>{t("paginationPageSizeOption", { size: 48 })}</option>
                  <option value={96}>{t("paginationPageSizeOption", { size: 96 })}</option>
                </select>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="ext-page-prev-btn"
                  disabled={skillPage <= 1}
                  onClick={() => setSkillPage((p) => Math.max(1, p - 1))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  <span>{t("paginationPrevBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="ext-page-next-btn"
                  disabled={skillPage >= skillTotalPages}
                  onClick={() => setSkillPage((p) => Math.min(skillTotalPages, p + 1))}
                >
                  <span>{t("paginationNextBtn")}</span>
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </Panel>

          {/* Installed Extensions Manager (`installed_extensions_list` / Upgrade / Rollback / Uninstall) */}
          <Panel data-testid="installed-extensions-panel">
            <PanelHeader
              title={t("installedExtTitle")}
              desc={t("installedExtDesc")}
              action={
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() => void loadInstalledExtensions()}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>{t("v2RefreshBtn")}</span>
                </Button>
              }
            />
            <div className="divide-y divide-ink-100">
              {filteredInstalledExtensions.length === 0 ? (
                <div className="px-4 py-4 text-xs text-ink-500">{t("installedExtEmpty")}</div>
              ) : (
                filteredInstalledExtensions.map((ext) => {
                  const confirming = confirmUninstallId === ext.skill_id;
                  return (
                    <div
                      key={`${ext.skill_id}-${ext.scope ?? "global"}`}
                      data-testid={`installed-ext-row-${ext.skill_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-ink-900">
                            {ext.name || ext.slug || ext.skill_id}
                          </span>
                          <Badge tone="neutral">{ext.kind}</Badge>
                          {ext.version && <Badge tone="accent">{`v${ext.version}`}</Badge>}
                          <Badge tone="neutral">{ext.scope || "global"}</Badge>
                          {ext.has_backup && (
                            <Badge tone="good">{t("installedExtBackupBadge")}</Badge>
                          )}
                        </div>
                        <div className="truncate font-mono text-[10px] text-ink-500">
                          {`agents=${(ext.target_agents ?? []).join(",") || "-"}${ext.mounted_paths?.[0] ? ` · ${ext.mounted_paths[0]}` : ""}`}
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`installed-ext-upgrade-${ext.skill_id}`}
                          disabled={busy}
                          onClick={() => void handleUpgradeInstalledExtension(ext)}
                        >
                          <RefreshCw className="h-3 w-3" />
                          <span>{t("installedExtUpgradeBtn")}</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`installed-ext-rollback-${ext.skill_id}`}
                          disabled={busy || !ext.has_backup}
                          title={
                            ext.has_backup
                              ? t("installedExtRollbackBtn")
                              : t("installedExtNoBackupTooltip")
                          }
                          onClick={() => void handleRollbackInstalledExtension(ext)}
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>{t("installedExtRollbackBtn")}</span>
                        </Button>
                        {confirming ? (
                          <>
                            <Button
                              size="sm"
                              variant="danger"
                              data-testid={`installed-ext-uninstall-confirm-${ext.skill_id}`}
                              disabled={busy}
                              onClick={() => void handleUninstallInstalledExtension(ext)}
                            >
                              <span>{t("installedExtUninstallConfirmBtn")}</span>
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              onClick={() => setConfirmUninstallId(null)}
                            >
                              <span>{t("cancelBtn")}</span>
                            </Button>
                          </>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`installed-ext-uninstall-${ext.skill_id}`}
                            disabled={busy}
                            onClick={() => setConfirmUninstallId(ext.skill_id)}
                          >
                            <Trash2 className="h-3 w-3" />
                            <span>{t("installedExtUninstallBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Panel>

          {!isPersonalFadeWorkspace && (
            <SkillsView
              channelOnly
              resourceKind={extensionKind}
              projectDir={projectDir}
              refreshToken={refreshToken}
              activeWorkspace={activeWorkspace}
            />
          )}
        </div>
      )}

      {isProjectCatalog && isPersonalFadeWorkspace && (
            <div
              data-testid="fade-b03-personal-no-private-tpl"
              className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs font-medium text-amber-950"
            >
              {t("fadeTplPersonalNoPrivateNotice")}
            </div>
      )}

      {isChannelCatalog && (
        <>
            <Panel>
              <PanelHeader
                title={t("orgTplSubmitTitle")}
                desc={t("orgTplSizeLimitHint")}
                action={<Badge tone="warn">{t("tplScopeThisOrgBadge")}</Badge>}
              />
              <div id="channel-template-submission" data-testid="templates-org-submit-panel" className="space-y-3 px-4 py-3 text-xs">
                {orgSubmitTargetTemplateId && (
                  <div
                    data-testid="templates-org-submit-target-banner"
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-amber-950"
                  >
                    <span>
                      {t("tplOrgSubmitTargetBanner", { id: orgSubmitTargetTemplateId })}
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setOrgSubmitTargetTemplateId(null)}
                    >
                      <X className="h-3.5 w-3.5" />
                      <span>{t("tplOrgSubmitSwitchNewBtn")}</span>
                    </Button>
                  </div>
                )}
                <div className="grid gap-3 md:grid-cols-4">
                  <Field label={t("backupPlanNameLabel")}>
                    <input
                      type="text"
                      value={orgSubmitName}
                      onChange={(e) => setOrgSubmitName(e.target.value)}
                      placeholder="channel-starter-template"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                  <Field label={t("templatesPrimaryFilterLabel")}>
                    <select
                      value={orgSubmitKind}
                      onChange={(e) => setOrgSubmitKind(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="app_template">app_template</option>
                      <option value="dev_template">dev_template</option>
                      <option value="skill">skill</option>
                      <option value="mcp">mcp</option>
                      <option value="plugin">plugin</option>
                    </select>
                  </Field>
                  <Field label="Version">
                    <input
                      type="text"
                      value={orgSubmitVersion}
                      onChange={(e) => setOrgSubmitVersion(e.target.value)}
                      placeholder="1.0.0"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label={t("orgTplVisibilityLabel")}>
                    <select
                      value={orgSubmitVisibility}
                      onChange={(e) =>
                        setOrgSubmitVisibility(
                          e.target.value as "all_members" | "departments" | "members"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    >
                      <option value="all_members">{t("orgTplVisibilityAll")}</option>
                      <option value="departments">{t("orgTplVisibilityDepts")}</option>
                      <option value="members">{t("orgTplVisibilityMembers")}</option>
                    </select>
                  </Field>
                </div>

                {orgSubmitVisibility === "departments" && (
                  <Field label={t("orgTplVisibilityDepts")}>
                    <input
                      type="text"
                      value={orgSubmitDeptIds}
                      onChange={(e) => setOrgSubmitDeptIds(e.target.value)}
                      placeholder="dept-eng, dept-ops"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                {orgSubmitVisibility === "members" && (
                  <Field label={t("orgTplVisibilityMembers")}>
                    <input
                      type="text"
                      value={orgSubmitMemberIds}
                      onChange={(e) => setOrgSubmitMemberIds(e.target.value)}
                      placeholder="member-01, member-02"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                )}

                <div className="grid gap-3 md:grid-cols-2">
                  <Field label={t("orgTplArchivePathLabel")}>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={orgSubmitArchivePath}
                        onChange={(e) => setOrgSubmitArchivePath(e.target.value)}
                        placeholder="/path/to/template.tplpkg"
                        className="flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                      <Button size="sm" variant="secondary" onClick={() => void handleBrowseOrgTemplateArchive()}>
                        <FolderOpen className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </Field>
                  <Field label={t("safetyTplDescriptionLabel")}>
                    <input
                      type="text"
                      value={orgSubmitSummary}
                      onChange={(e) => setOrgSubmitSummary(e.target.value)}
                      placeholder="summary"
                      className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                    />
                  </Field>
                </div>

                {orgSubmitError && (
                  <div className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-rose-800">
                    {orgSubmitError}
                  </div>
                )}
                {orgSubmitNotice && (
                  <div className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-emerald-800">
                    {orgSubmitNotice}
                  </div>
                )}

                <div className="flex justify-end">
                  <Button
                    size="sm"
                    data-testid="templates-org-submit-btn"
                    disabled={orgSubmitBusy}
                    onClick={() => void handleSubmitOrgTemplate()}
                  >
                    <Upload className="h-3.5 w-3.5" />
                    <span>{t("orgTplSubmitBtn")}</span>
                  </Button>
                </div>
              </div>
            </Panel>
        </>
      )}

      {/* Unified Single .tplpkg Section (zero duplication with WorkspaceSafetyTab) */}
      {isChannelCatalog && (
        <Panel>
          <PanelHeader
            title={t("v2ProjectTplTitle")}
            desc={t("v2ProjectTplDesc")}
            action={<Badge tone="warn">{t("v2PaidFeatureBadge")}</Badge>}
          />
          <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
            <Field label={t("v2SourceProjectDirLabel")}>
              <input
                type="text"
                value={exportSourceDir}
                onChange={(e) => setExportSourceDir(e.target.value)}
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </Field>
            <Field label={t("v2TemplateNameLabel")}>
              <input
                type="text"
                value={tplName}
                onChange={(e) => setTplName(e.target.value)}
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
              />
            </Field>
            <Field label={t("v2TemplateVersionLabel")}>
              <input
                type="text"
                value={tplVersion}
                onChange={(e) => setTplVersion(e.target.value)}
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </Field>

            <div className="md:col-span-3 flex flex-wrap gap-4 pt-1 text-xs text-ink-800">
              <label className="inline-flex items-center gap-2 font-medium">
                <input
                  type="checkbox"
                  checked={includeDocs}
                  onChange={(e) => setIncludeDocs(e.target.checked)}
                />
                <span>{t("v2IncludeDocsToggleLabel")}</span>
              </label>
              <label className="inline-flex items-center gap-2 font-medium">
                <input
                  type="checkbox"
                  checked={includeTasks}
                  onChange={(e) => setIncludeTasks(e.target.checked)}
                />
                <span>{t("v2IncludeTasksToggleLabel")}</span>
              </label>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
            <span className="font-mono text-[11px] text-ink-500">
              {lastExportPath || t("v2ProjectTplHint")}
            </span>
            <Button
              size="sm"
              data-testid="fade-export-private-tpl-btn"
              disabled={busy || !exportSourceDir.trim()}
              onClick={() => void handleExportProjectTemplate()}
            >
              <Package className="h-3.5 w-3.5" />
              <span>{t("v2ExportProjectTplBtn")}</span>
            </Button>
          </div>
        </Panel>
      )}

      {isProjectCatalog && (
        hasProjectDir ? (
          <WorkspaceSafetyTab
            sections={["templates"]}
            projectDir={projectDir}
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
          />
        ) : (
          <>
            <TipBanner id="templates-project-hint">{t("templatesProjectHint")}</TipBanner>
            <Panel data-testid="unified-tplpkg-panel">
              <PanelHeader
                title={t("tplUnifiedPkgPanelTitle")}
                desc={t("tplUnifiedPkgPanelDesc")}
                action={
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant={tplPkgTab === "export" ? "primary" : "secondary"}
                      onClick={() => setTplPkgTab("export")}
                    >
                      <span>{t("tplUnifiedPkgTabExport")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant={tplPkgTab === "restore" ? "primary" : "secondary"}
                      onClick={() => setTplPkgTab("restore")}
                    >
                      <span>{t("tplUnifiedPkgTabRestore")}</span>
                    </Button>
                  </div>
                }
              />
              {tplPkgTab === "export" ? (
                <>
                  <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
                    <Field label={t("v2SourceProjectDirLabel")}>
                      <input
                        type="text"
                        value={exportSourceDir}
                        onChange={(e) => setExportSourceDir(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("v2TemplateNameLabel")}>
                      <input
                        type="text"
                        value={tplName}
                        onChange={(e) => setTplName(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                      />
                    </Field>
                    <Field label={t("v2TemplateVersionLabel")}>
                      <input
                        type="text"
                        value={tplVersion}
                        onChange={(e) => setTplVersion(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <div className="md:col-span-3 flex flex-wrap gap-4 pt-1 text-xs text-ink-800">
                      <label className="inline-flex items-center gap-2 font-medium">
                        <input
                          type="checkbox"
                          checked={includeDocs}
                          onChange={(e) => setIncludeDocs(e.target.checked)}
                        />
                        <span>{t("v2IncludeDocsToggleLabel")}</span>
                      </label>
                      <label className="inline-flex items-center gap-2 font-medium">
                        <input
                          type="checkbox"
                          checked={includeTasks}
                          onChange={(e) => setIncludeTasks(e.target.checked)}
                        />
                        <span>{t("v2IncludeTasksToggleLabel")}</span>
                      </label>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
                    <span className="font-mono text-[11px] text-ink-500">
                      {lastExportPath || t("v2ProjectTplHint")}
                    </span>
                    <Button
                      size="sm"
                      data-testid="fade-export-private-tpl-btn"
                      disabled={busy || !exportSourceDir.trim()}
                      onClick={() => void handleExportProjectTemplate()}
                    >
                      <Package className="h-3.5 w-3.5" />
                      <span>{t("v2ExportProjectTplBtn")}</span>
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
                    <Field label={t("v2TplArchivePathLabel")}>
                      <input
                        type="text"
                        value={restoreArchivePath}
                        onChange={(e) => setRestoreArchivePath(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("v2RestoreDestDirLabel")}>
                      <input
                        type="text"
                        value={restoreDestDir}
                        onChange={(e) => setRestoreDestDir(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("v2RestoreNewNameLabel")}>
                      <input
                        type="text"
                        value={restoreProjName}
                        onChange={(e) => setRestoreProjName(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                      />
                    </Field>
                  </div>
                  <div className="flex justify-end border-t border-ink-100 px-4 py-3">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleRestoreProjectTemplate()}
                    >
                      <span>{t("v2RestoreProjectTplBtn")}</span>
                    </Button>
                  </div>
                </>
              )}
            </Panel>
          </>
        )
      )}

      {subTab === "industrySolutions" && (
        <Panel data-testid="industry-solutions-panel">
          <PanelHeader
            title={t("industrySolutionsTitle")}
            desc={t("industrySolutionsSubtitle")}
            action={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  data-testid="industry-solutions-filter"
                  aria-label={t("industryKeyAll")}
                  value={industryFilter}
                  onChange={(e) => setIndustryFilter(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
                >
                  <option value="all">{t("industryKeyAll")}</option>
                  {INDUSTRY_OPTIONS.map((ind) => (
                    <option key={ind.key} value={ind.key}>
                      {t(ind.labelKey)}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  data-testid="industry-solutions-search"
                  value={industrySearch}
                  onChange={(e) => setIndustrySearch(e.target.value)}
                  placeholder={t("v2SearchPlaceholder")}
                  className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                />
              </div>
            }
          />
          {filteredIndustrySolutions.length === 0 ? (
            <div
              data-testid="industry-solutions-empty"
              className="px-4 py-8 text-center text-xs text-ink-500"
            >
              {t("industrySolutionsEmpty")}
            </div>
          ) : (
            <div className="grid gap-3 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
              {filteredIndustrySolutions.map((sol) => {
                const indMeta = INDUSTRY_OPTIONS.find((i) => i.key === sol.industry_key);
                return (
                  <div
                    key={sol.solution_id}
                    data-testid={`industry-solution-card-${sol.solution_id}`}
                    className="flex flex-col justify-between gap-3 rounded-xl border border-ink-200 bg-white p-3.5 text-xs"
                  >
                    <div className="space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="font-semibold text-ink-900">{sol.name}</div>
                          <div className="font-mono text-[10px] text-emerald-700">
                            {indMeta ? t(indMeta.labelKey) : sol.industry_key}
                          </div>
                        </div>
                        <div className="flex items-center gap-1">
                          <Badge tone="good">{t("tplScopeOfficialBadge")}</Badge>
                          <Badge tone="neutral">{`v${sol.version}`}</Badge>
                        </div>
                      </div>
                      <p className="line-clamp-2 text-[11px] text-ink-600">{sol.summary}</p>
                      <div className="flex flex-wrap gap-1.5">
                        <Badge tone="accent">
                          {t("industrySolutionsOssCount", {
                            count: sol.oss_project_ids.length,
                          })}
                        </Badge>
                        <Badge tone="good">
                          {t("industrySolutionsSkillCount", {
                            count: sol.skill_ids.length,
                          })}
                        </Badge>
                        {sol.sample_workflow_json && (
                          <Badge tone="neutral">
                            <span className="inline-flex items-center gap-1">
                              <Workflow className="h-3 w-3" />
                              {t("industrySolutionsWorkflowIncluded")}
                            </span>
                          </Badge>
                        )}
                      </div>
                      <div className="space-y-1 font-mono text-[10px] text-ink-500">
                        <div className="truncate">
                          {`OSS: ${sol.oss_project_ids.join(", ") || "-"}`}
                        </div>
                        <div className="truncate">
                          {`Skills: ${sol.skill_ids.join(", ") || "-"}`}
                        </div>
                      </div>
                      {renderVoteChips(
                        voteSummaryMap[voteKeyFor("official", "solution", sol.solution_id)],
                        `sol-${sol.solution_id}`
                      )}
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-1.5 border-t border-ink-100 pt-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`industry-solution-detail-btn-${sol.solution_id}`}
                        onClick={() => void openSolutionDetailDrawer(sol)}
                      >
                        <Eye className="h-3.5 w-3.5" />
                        <span>{t("industrySolutionsViewChecklistBtn")}</span>
                      </Button>
                      <Button
                        size="sm"
                        data-testid={`industry-solution-install-btn-${sol.solution_id}`}
                        disabled={busy}
                        onClick={() => openIndustryInstallModal(sol)}
                      >
                        <Layers className="h-3.5 w-3.5" />
                        <span>{t("industrySolutionsOneClickInstallBtn")}</span>
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      )}

      {/* Unified Guided Extension Mount Modal (`ext-env-mount-modal`) */}
      {envMountSkill && (() => {
        const specs = resolveEnvSpecsForSkill(envMountSkill);
        const compatList = Array.isArray(envMountSkill.compatible_agents)
          ? envMountSkill.compatible_agents.filter((a) => a && a !== "all")
          : [];
        const incompatSelected =
          compatList.length > 0
            ? mountModalAgents.filter((ag) => !compatList.includes(ag))
            : [];
        const primaryTargetAgent = mountModalAgents[0] ?? mountAgent;
        const targetPathPreview = previewMountTargetPath(
          primaryTargetAgent,
          mountModalScope,
          envMountSkill.kind,
          envMountSkill.slug || envMountSkill.id,
          projectDir
        );
        const rtRaw = (envMountSkill.runtime || envMountSkill.kind || "").toLowerCase();
        const rtLabel = t(resolveRuntimeLabelKey(rtRaw));
        const rtReady =
          rtRaw === "remote" || rtRaw === "mcp_http" || rtRaw === "mcp_sse" || rtRaw === "skill" || rtRaw === "skill_md" || rtRaw === "plugin" || rtRaw === "agent_plugin"
            ? true
            : rtRaw === "docker"
              ? Boolean(hwReport?.docker_status?.daemon_reachable)
              : rtRaw === "uvx" || rtRaw === "python"
                ? (hwReport?.tools ?? []).some((x) => ["uv", "uvx", "python3", "python"].includes(x.name.toLowerCase()) && x.installed) ||
                  cliTools.some((x) => ["uv", "uvx", "python3", "python"].includes((x.binary_name ?? x.name ?? "").toLowerCase()) && x.installed)
                : (hwReport?.tools ?? []).some((x) => ["node", "npx"].includes(x.name.toLowerCase()) && x.installed) ||
                  cliTools.some((x) => ["node", "npx"].includes((x.binary_name ?? x.name ?? "").toLowerCase()) && x.installed);
        const docsHref = (envMountSkill.docs_url || envMountSkill.url || "").trim();

        return (
          <div
            data-testid="ext-env-mount-modal"
            role="dialog"
            aria-modal="true"
            aria-label={t("extEnvDialogTitle")}
            onClick={(ev) => {
              if (ev.target === ev.currentTarget && !busy) setEnvMountSkill(null);
            }}
            className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
          >
            <div className="max-h-[90vh] w-full max-w-2xl space-y-4 overflow-y-auto rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
              <div className="flex items-start justify-between gap-2">
                <div className="space-y-0.5">
                  <h3 className="text-sm font-bold text-ink-900">{t("extEnvDialogTitle")}</h3>
                  <p className="text-[11px] text-ink-600">
                    {t("extEnvDialogDesc", { name: envMountSkill.title || envMountSkill.name })}
                  </p>
                </div>
                <button
                  type="button"
                  aria-label={t("close")}
                  onClick={() => setEnvMountSkill(null)}
                  className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {mountModalError && (
                <div
                  role="alert"
                  data-testid="ext-mount-validation-error"
                  className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900"
                >
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                  <span>{mountModalError}</span>
                </div>
              )}

              {/* Step 1: Multi-select Target Agents */}
              <div className="space-y-2">
                <div className="font-semibold text-ink-900">
                  {t("extMountModalTargetAgentsLabel")}
                </div>
                <div
                  data-testid="ext-mount-target-agents-grid"
                  className="grid max-h-40 grid-cols-1 gap-1.5 overflow-y-auto rounded-xl border border-ink-200 bg-ink-50/60 p-2.5 sm:grid-cols-2"
                >
                  {sortedAgentOptionsList.map((ag) => {
                    const checked = mountModalAgents.includes(ag.id);
                    const installed = installedAgentIdSet.has(ag.id);
                    return (
                      <label
                        key={ag.id}
                        className={`flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 ${
                          checked
                            ? "border-accent bg-white font-medium text-ink-900"
                            : "border-ink-200 bg-white/70 text-ink-700"
                        }`}
                      >
                        <span className="inline-flex min-w-0 items-center gap-1.5">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => {
                              setMountModalError(null);
                              setMountModalAgents((prev) =>
                                prev.includes(ag.id)
                                  ? prev.filter((x) => x !== ag.id)
                                  : [...prev, ag.id]
                              );
                            }}
                          />
                          <span className="truncate">{ag.name}</span>
                        </span>
                        <Badge tone={installed ? "good" : "neutral"}>
                          {installed
                            ? t("extMountModalAgentInstalledTag")
                            : t("extMountModalAgentNotDetectedTag")}
                        </Badge>
                      </label>
                    );
                  })}
                </div>
                {incompatSelected.length > 0 && (
                  <div className="flex items-start gap-1.5 rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-950">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700" />
                    <span>
                      {t("extMountModalIncompatWarn", { agents: incompatSelected.join(", ") })}
                    </span>
                  </div>
                )}
              </div>

              {/* Step 2: Mount Scope + Live Config Path Preview */}
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("extMountModalScopeLabel")}>
                  <select
                    data-testid="ext-mount-modal-scope-select"
                    aria-label={t("extMountModalScopeLabel")}
                    value={mountModalScope}
                    onChange={(e) =>
                      setMountModalScope(e.target.value === "project" ? "project" : "global")
                    }
                    className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="global">{t("extMountScopeGlobal")}</option>
                    <option value="project" disabled={!hasProjectDir}>
                      {t("extMountScopeProject")}
                    </option>
                  </select>
                </Field>
                <Field label={t("extMountModalRuntimeLabel")}>
                  <div className="flex h-8 items-center gap-2 rounded-lg border border-ink-200 bg-ink-50 px-2.5">
                    <span
                      className={`h-2 w-2 rounded-full ${rtReady ? "bg-emerald-500" : "bg-amber-500"}`}
                    />
                    <span className="font-medium text-ink-900">{rtLabel}</span>
                    <Badge tone={rtReady ? "good" : "warn"}>
                      {rtReady ? t("drawerPreflightReady") : t("drawerPreflightWarn")}
                    </Badge>
                  </div>
                </Field>
              </div>

              <div className="rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 text-[11px]">
                <span className="font-medium text-ink-600">
                  {`${t("extMountModalTargetPathPreview")}: `}
                </span>
                <code className="break-all font-mono text-ink-900">{targetPathPreview}</code>
              </div>

              {/* Step 4: Dynamic Per-Key Env Specs */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-ink-900">
                    {t("extMountModalEnvSectionLabel")}
                  </span>
                  {docsHref && (
                    <button
                      type="button"
                      onClick={() => {
                        void openExternalUrl(docsHref).catch(() => {
                          if (typeof window !== "undefined") {
                            window.open(docsHref, "_blank", "noopener,noreferrer");
                          }
                        });
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                    >
                      <span>{t("extMountModalApplyDocsLink")}</span>
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  )}
                </div>

                {specs.length === 0 ? (
                  <p className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-[11px] text-emerald-900">
                    {t("drawerExtNoEnvHint")}
                  </p>
                ) : (
                  <div className="space-y-2.5 rounded-xl border border-ink-200 bg-ink-50/50 p-3">
                    {specs.map((spec) => {
                      const isSecret = spec.secret !== false;
                      const revealed = Boolean(mountModalVisibleSecrets[spec.name]);
                      return (
                        <div key={spec.name} className="space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-1">
                            <label
                              htmlFor={`ext-env-input-${spec.name}`}
                              className="font-mono text-[11px] font-semibold text-ink-900"
                            >
                              {spec.name}
                              {spec.required && (
                                <span className="ml-0.5 text-rose-600">*</span>
                              )}
                            </label>
                            <div className="flex items-center gap-1">
                              <Badge tone={spec.required ? "warn" : "neutral"}>
                                {spec.required
                                  ? t("drawerExtEnvRequiredTag")
                                  : t("drawerExtEnvOptionalTag")}
                              </Badge>
                              {isSecret && (
                                <Badge tone="accent">{t("drawerExtEnvSecretTag")}</Badge>
                              )}
                            </div>
                          </div>
                          {spec.description && (
                            <p className="text-[11px] text-ink-600">{spec.description}</p>
                          )}
                          <div className="flex items-center gap-1.5">
                            <input
                              id={`ext-env-input-${spec.name}`}
                              data-testid={`ext-env-key-input-${spec.name}`}
                              type={isSecret && !revealed ? "password" : "text"}
                              value={mountModalEnvValues[spec.name] ?? ""}
                              onChange={(e) => {
                                setMountModalError(null);
                                setMountModalEnvValues((prev) => ({
                                  ...prev,
                                  [spec.name]: e.target.value,
                                }));
                              }}
                              placeholder={spec.name}
                              className="flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                            />
                            {isSecret && (
                              <button
                                type="button"
                                aria-label={
                                  revealed
                                    ? t("extMountModalHideSecretLabel")
                                    : t("extMountModalShowSecretLabel")
                                }
                                onClick={() =>
                                  setMountModalVisibleSecrets((prev) => ({
                                    ...prev,
                                    [spec.name]: !prev[spec.name],
                                  }))
                                }
                                className="rounded-lg border border-ink-200 bg-white p-1.5 text-ink-500 hover:bg-ink-100 hover:text-ink-900"
                              >
                                {revealed ? (
                                  <EyeOff className="h-3.5 w-3.5" />
                                ) : (
                                  <Eye className="h-3.5 w-3.5" />
                                )}
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                <details className="rounded-xl border border-ink-200 bg-ink-50/40 p-3">
                  <summary className="cursor-pointer font-medium text-ink-700">
                    {t("extMountModalAdvancedToggle")}
                  </summary>
                  <div className="mt-3 space-y-3">
                    <Field label={t("extEnvVarsLabel")}>
                      <textarea
                        rows={3}
                        data-testid="ext-env-vars-textarea"
                        value={envVarsDraft}
                        onChange={(e) => setEnvVarsDraft(e.target.value)}
                        placeholder="EXTRA_KEY=value"
                        className="w-full rounded-lg border border-ink-200 bg-white p-2 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("extHeadersLabel")}>
                      <textarea
                        rows={2}
                        data-testid="ext-headers-textarea"
                        value={headersDraft}
                        onChange={(e) => setHeadersDraft(e.target.value)}
                        placeholder="Authorization: Bearer ..."
                        className="w-full rounded-lg border border-ink-200 bg-white p-2 font-mono text-xs"
                      />
                    </Field>
                    <Field label={t("extExtraArgsLabel")}>
                      <input
                        type="text"
                        data-testid="ext-extra-args-input"
                        value={extraArgsDraft}
                        onChange={(e) => setExtraArgsDraft(e.target.value)}
                        placeholder="--port 8080"
                        className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </div>
                </details>
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <Button size="sm" variant="secondary" onClick={() => setEnvMountSkill(null)}>
                  <span>{t("cancelBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="ext-env-mount-confirm-btn"
                  disabled={busy}
                  onClick={() => void handleSubmitEnvMount()}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>{t("extMountConfirmBtn")}</span>
                </Button>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Custom MCP Server Modal (`custom_mcp_mount`) */}
      {customMcpModalOpen && (
        <div
          data-testid="mcp-custom-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
        >
          <div className="max-h-[90vh] w-full max-w-xl space-y-3.5 overflow-y-auto rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-0.5">
                <h3 className="text-sm font-bold text-ink-900">{t("mcpCustomModalTitle")}</h3>
                <p className="text-[11px] text-ink-600">{t("mcpCustomModalDesc")}</p>
              </div>
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => setCustomMcpModalOpen(false)}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <Field label={t("mcpCustomNameLabel")}>
                <input
                  type="text"
                  data-testid="mcp-custom-name-input"
                  value={customMcpName}
                  onChange={(e) => setCustomMcpName(e.target.value)}
                  placeholder="My Custom MCP"
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("mcpCustomSlugLabel")}>
                <input
                  type="text"
                  data-testid="mcp-custom-slug-input"
                  value={customMcpSlug}
                  onChange={(e) => setCustomMcpSlug(e.target.value)}
                  placeholder="my-custom-mcp"
                  className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("mcpCustomTransportLabel")}>
                <select
                  data-testid="mcp-custom-transport-select"
                  value={customMcpTransport}
                  onChange={(e) =>
                    setCustomMcpTransport(
                      e.target.value as "mcp_stdio" | "mcp_http" | "mcp_sse"
                    )
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="mcp_stdio">mcp_stdio (Command)</option>
                  <option value="mcp_http">mcp_http (Streamable HTTP)</option>
                  <option value="mcp_sse">mcp_sse (SSE Endpoint)</option>
                </select>
              </Field>
              <Field label={t("extMountScopeLabel")}>
                <select
                  data-testid="mcp-custom-scope-select"
                  value={customMcpScope}
                  onChange={(e) =>
                    setCustomMcpScope(e.target.value === "project" ? "project" : "global")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="global">{t("extMountScopeGlobal")}</option>
                  <option value="project" disabled={!hasProjectDir}>
                    {t("extMountScopeProject")}
                  </option>
                </select>
              </Field>
              <div className="md:col-span-2">
                <Field label={t("mcpCustomCmdOrUrlLabel")}>
                  <input
                    type="text"
                    data-testid="mcp-custom-cmd-input"
                    value={customMcpCmdOrUrl}
                    onChange={(e) => setCustomMcpCmdOrUrl(e.target.value)}
                    placeholder={
                      customMcpTransport === "mcp_stdio"
                        ? "npx"
                        : "https://mcp.example.com/mcp"
                    }
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
              {customMcpTransport === "mcp_stdio" && (
                <div className="md:col-span-2">
                  <Field label={t("mcpCustomArgsLabel")}>
                    <input
                      type="text"
                      data-testid="mcp-custom-args-input"
                      value={customMcpArgs}
                      onChange={(e) => setCustomMcpArgs(e.target.value)}
                      placeholder="-y @modelcontextprotocol/server-filesystem /path"
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </div>
              )}
              <Field label={t("extEnvVarsLabel")}>
                <textarea
                  rows={3}
                  data-testid="mcp-custom-env-textarea"
                  value={customMcpEnv}
                  onChange={(e) => setCustomMcpEnv(e.target.value)}
                  placeholder="API_TOKEN=..."
                  className="w-full rounded-lg border border-ink-200 p-2 font-mono text-xs"
                />
              </Field>
              <Field label={t("extHeadersLabel")}>
                <textarea
                  rows={3}
                  data-testid="mcp-custom-headers-textarea"
                  value={customMcpHeaders}
                  onChange={(e) => setCustomMcpHeaders(e.target.value)}
                  placeholder="Authorization: Bearer ..."
                  className="w-full rounded-lg border border-ink-200 p-2 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-2">
                <Field label={t("mcpCustomTargetAgentsLabel")}>
                  <div className="flex max-h-32 flex-wrap gap-1.5 overflow-y-auto rounded-lg border border-ink-200 bg-ink-50/50 p-2">
                    {agentOptionsList.map((ag) => (
                      <label
                        key={ag.id}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-ink-200 bg-white px-2 py-1"
                      >
                        <input
                          type="checkbox"
                          checked={customMcpTargetAgents.includes(ag.id)}
                          onChange={() =>
                            setCustomMcpTargetAgents((prev) =>
                              prev.includes(ag.id)
                                ? prev.filter((x) => x !== ag.id)
                                : [...prev, ag.id]
                            )
                          }
                        />
                        <span>{ag.name}</span>
                      </label>
                    ))}
                  </div>
                </Field>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="secondary" onClick={() => setCustomMcpModalOpen(false)}>
                <span>{t("cancelBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="mcp-custom-submit-btn"
                disabled={busy || !customMcpName.trim() || !customMcpCmdOrUrl.trim()}
                onClick={() => void handleSubmitCustomMcpMount()}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("mcpCustomSubmitBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* 1-Click Industry Solution Suite Install Modal */}
      {installModalSol && (
        <div
          data-testid="industry-solution-install-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-lg space-y-4 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-0.5">
                <h3 className="text-sm font-bold text-ink-900">
                  {t("industrySolutionsModalTitle", { name: installModalSol.name })}
                </h3>
                <p className="text-[11px] text-ink-600">{t("industrySolutionsModalDesc")}</p>
              </div>
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => setInstallModalSol(null)}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3">
              {/* Local Preflight summary: Docker + RAM + Env Specs hint */}
              <div className="space-y-1.5 rounded-xl border border-ink-200 bg-ink-50/70 p-3">
                <div className="font-semibold text-ink-900">
                  {t("industrySolutionsModalPreflightTitle")}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge
                    tone={
                      hwReport?.docker_status?.daemon_reachable
                        ? "good"
                        : hwReport?.docker_status?.cli_available
                          ? "warn"
                          : "danger"
                    }
                  >
                    {`${t("drawerPreflightDocker")}: ${
                      hwReport?.docker_status?.daemon_reachable
                        ? t("drawerPreflightReady")
                        : hwReport?.docker_status?.cli_available
                          ? t("drawerPreflightWarn")
                          : t("drawerPreflightMissing")
                    }`}
                  </Badge>
                  {installModalSol.min_ram_gb && installModalSol.min_ram_gb > 0 ? (
                    <Badge tone="neutral">
                      {t("industrySolutionsModalRamHint", { ram: installModalSol.min_ram_gb })}
                    </Badge>
                  ) : null}
                </div>
                {Array.isArray(installModalSol.env_specs) && installModalSol.env_specs.length > 0 && (
                  <p className="text-[11px] text-amber-900">
                    {t("industrySolutionsModalEnvHint", {
                      count: installModalSol.env_specs.length,
                      keys: installModalSol.env_specs.map((s) => s.name).join(", "),
                    })}
                  </p>
                )}
              </div>

              <Field label={t("industrySolutionsModalHostLabel")}>
                <div className="flex items-center gap-2">
                  <Server className="h-4 w-4 shrink-0 text-ink-500" />
                  <select
                    data-testid="industry-solution-modal-host-select"
                    aria-label={t("industrySolutionsModalHostLabel")}
                    value={installTargetHost}
                    onChange={(e) => {
                      setInstallTargetHost(e.target.value);
                      setInstallRemoteConfirmed(false);
                    }}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                  >
                    <option value="local">local</option>
                    {remoteServers.map((s) => (
                      <option key={s.server_id} value={s.server_id}>
                        {s.name} ({s.server_id})
                      </option>
                    ))}
                  </select>
                </div>
              </Field>

              <Field label={t("industrySolutionsModalAgentsLabel")}>
                <div className="flex max-h-36 flex-wrap gap-1.5 overflow-y-auto rounded-lg border border-ink-200 bg-ink-50/40 p-2">
                  {sortedAgentOptionsList.map((ag) => {
                    const installed = installedAgentIdSet.has(ag.id);
                    return (
                      <label
                        key={ag.id}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
                      >
                        <input
                          type="checkbox"
                          checked={installTargetAgents.includes(ag.id)}
                          onChange={() => toggleInstallAgent(ag.id)}
                        />
                        <span>{ag.name}</span>
                        <Badge tone={installed ? "good" : "neutral"}>
                          {installed
                            ? t("extMountModalAgentInstalledTag")
                            : t("extMountModalAgentNotDetectedTag")}
                        </Badge>
                      </label>
                    );
                  })}
                </div>
              </Field>

              {installModalSol.sample_workflow_json && (
                <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-ink-200 bg-ink-50 px-3 py-2">
                  <input
                    type="checkbox"
                    data-testid="industry-solution-modal-workflow-checkbox"
                    checked={installSampleWorkflow}
                    onChange={(e) => setInstallSampleWorkflow(e.target.checked)}
                  />
                  <span className="font-medium text-ink-900">
                    {t("industrySolutionsModalWorkflowLabel")}
                  </span>
                </label>
              )}

              {installTargetHost !== "local" && (
                <div
                  data-testid="industry-solution-remote-confirm-box"
                  className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-amber-950"
                >
                  <div className="font-semibold">
                    {t("industrySolutionsModalRemoteConfirmTitle")}
                  </div>
                  <p className="text-[11px]">
                    {t("industrySolutionsModalRemoteConfirmDesc", {
                      host: installTargetHost,
                      name: installModalSol.name,
                    })}
                  </p>
                  <label className="flex cursor-pointer items-center gap-2 font-medium">
                    <input
                      type="checkbox"
                      data-testid="industry-solution-remote-confirm-checkbox"
                      checked={installRemoteConfirmed}
                      onChange={(e) => setInstallRemoteConfirmed(e.target.checked)}
                    />
                    <span>{t("confirmActionBtn")}</span>
                  </label>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setInstallModalSol(null)}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="industry-solution-modal-confirm-btn"
                disabled={
                  busy || (installTargetHost !== "local" && !installRemoteConfirmed)
                }
                onClick={() => void handleConfirmInstallIndustrySolution()}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t("industrySolutionsModalConfirmBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Reusable Detail & Preflight Slide-Over Drawer */}
      <TemplateDetailDrawer
        open={detailDrawerPayload !== null}
        payload={detailDrawerPayload}
        onClose={() => setDetailDrawerPayload(null)}
        busy={busy}
        hwReport={hwReport}
        probedAgents={availableAgents}
        cliTools={cliTools}
        dispatch={dispatch}
        apiBaseUrl={catalogApiUrl.trim() || null}
        workspaceId={activeWorkspaceId}
        dynamicTaxonomy={dynamicTaxonomy}
        initialVoteSummary={(() => {
          if (!detailDrawerPayload) return undefined;
          switch (detailDrawerPayload.kind) {
            case "project_tpl":
              return voteSummaryMap[
                voteKeyFor("official", "project_template", detailDrawerPayload.data.id)
              ];
            case "oss":
              return voteSummaryMap[
                voteKeyFor(
                  "official",
                  "oss",
                  detailDrawerPayload.data.slug || String(detailDrawerPayload.data.id)
                )
              ];
            case "skill":
            case "plugin":
            case "mcp":
              return voteSummaryMap[
                voteKeyFor("official", detailDrawerPayload.kind, detailDrawerPayload.data.id)
              ];
            case "solution":
              return voteSummaryMap[
                voteKeyFor("official", "solution", detailDrawerPayload.data.solution_id)
              ];
            case "channel_tpl":
              return (
                voteSummaryMap[
                  voteKeyFor("channel", "channel_template", detailDrawerPayload.data.template_id)
                ] ??
                (detailDrawerPayload.data.vote_summary
                  ? normalizeVoteSummary(detailDrawerPayload.data.vote_summary)
                  : undefined)
              );
            default:
              return undefined;
          }
        })()}
        onVoteUpdated={(target, nextSummary) => {
          const key = voteKeyFor(target.scope, target.templateKind, target.templateId);
          setVoteSummaryMap((prev) => ({ ...prev, [key]: nextSummary }));
        }}
        demoRunning={demoController.runningTemplateId !== null}
        onCreateProjectFromTemplate={(tplData) => {
          setDetailDrawerPayload(null);
          const off = officialTemplates.find((x) => x.template_id === tplData.id);
          if (off) {
            const cat = resolveCategoryLabelKeys(off.primary_category, off.category);
            if (onUseTemplateInWizard) {
              onUseTemplateInWizard({
                mode: "official",
                profile: off.profile,
                primaryCategory: off.primary_category ?? cat.primaryId,
                category: off.category ?? cat.subId,
                officialTemplateId: off.template_id,
              });
            } else {
              onOpenWizard();
            }
            return;
          }
          const cld = cloudTemplates.find((x) => x.id === tplData.id);
          if (cld) {
            const cat = resolveCategoryLabelKeys(cld.primary_category, cld.category);
            if (onUseTemplateInWizard) {
              onUseTemplateInWizard({
                mode: "cloud",
                profile: cld.profile,
                primaryCategory: cld.primary_category ?? cat.primaryId,
                category: cld.category ?? cat.subId,
                cloudTemplateId: cld.id,
                cloudTemplateItem: cld,
              });
            } else {
              onOpenWizard();
            }
            return;
          }
          onOpenWizard();
        }}
        onRunDemoTemplate={(tplData) => {
          setDetailDrawerPayload(null);
          handleStartDemoWithScroll(tplData.id);
        }}
        ossProbing={ossProbing}
        ossProbeReport={probeResult}
        containers={containers}
        selectedContainerId={selectedContainerId}
        onChangeSelectedContainerId={setSelectedContainerId}
        autoPreset={autoPreset}
        onChangeAutoPreset={setAutoPreset}
        delegateAgentId={delegateAgentId}
        onChangeDelegateAgentId={setDelegateAgentId}
        onReprobeOss={(url) => void handleProbeRepo(url)}
        onDeployOssContainer={(delegate) => void handleInstallOss(delegate)}
        onImportOssDevProject={(url) => {
          setDetailDrawerPayload(null);
          handleImportOssRepo(url);
        }}
        onConfigureMountExtension={(extData) => {
          setDetailDrawerPayload(null);
          const found = skillItems.find((s) => s.id === extData.id);
          openEnvMountDialog(
            found ?? {
              id: extData.id,
              slug: extData.slug,
              name: extData.name,
              title: extData.title,
              kind: extData.kind,
              category_name: "",
              publisher: extData.publisher ?? "",
              description: extData.description ?? "",
              install_cmd: extData.install_cmd ?? "",
              compatible_agents: extData.compatible_agents,
              required_env_keys: extData.required_env_keys,
              env_specs: extData.env_specs,
              docs_url: extData.docs_url,
              url: extData.url,
              runtime: extData.runtime,
            }
          );
        }}
        ossLookup={ossLookup}
        skillLookup={skillLookup}
        onDeploySolution={(solData) => {
          setDetailDrawerPayload(null);
          const found = industrySolutions.find((s) => s.solution_id === solData.solution_id);
          if (found) openIndustryInstallModal(found);
        }}
      />
    </div>
  );
}
