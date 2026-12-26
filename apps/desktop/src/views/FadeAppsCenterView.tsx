import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowUpCircle,
  BookOpen,
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  Database,
  ExternalLink,
  FolderOpen,
  Globe,
  KeyRound,
  LayoutGrid,
  Link2,
  MessageSquarePlus,
  Pencil,
  Play,
  Plug,
  Plus,
  Rocket,
  RotateCcw,
  Search,
  ShieldCheck,
  Square,
  Trash2,
  Workflow,
  X,
} from "lucide-react";
import ExternalTunnelDrawer from "../components/ExternalTunnelDrawer";
import TemplateDetailDrawer, {
  type TemplateDetailDrawerPayload,
} from "../components/TemplateDetailDrawer";
import { RiskConfirmModal, type RiskConfirmImpactItem, type RiskLevel } from "../components/RiskConfirmModal";
import { formatHumanErrorText, humanizeError } from "../utils/errorHumanizer";
import type {
  AppDataConnectionSpec_Serialize,
  AppShortcutSpec_Serialize,
  DataConnectionTestResult_Serialize,
  FadeAppType,
  WorkflowNodeDescriptor_Serialize,
} from "../bindings";

export interface McpPlatformCatalogItemDto {
  platform_id: string;
  region: string;
  display_name: string;
  transport_priority: string;
  remote_mcp_url?: string | null;
  oauth_pkce_supported: boolean;
  container_image?: string | null;
  auth_kind: string;
  capabilities: string[];
  category?: string;
  oauth_authorize_url?: string | null;
  oauth_token_url?: string | null;
  oauth_scopes?: string[];
  oauth_client_id?: string | null;
  container_env_keys?: string[];
  status?: string;
  title?: string;
  title_en?: string;
  summary?: string;
  description_md?: string;
  docs_url?: string;
  tags?: string[];
  env_specs?: CatalogEnvVarSpecDto[];
  container_image_verified?: boolean;
}

interface McpPlatformCatalogListResponseDto {
  total: number;
  items: McpPlatformCatalogItemDto[];
  sync_source: string;
}

interface OAuthPkceStartRespDto {
  state: string;
  code_challenge: string;
  code_challenge_method: string;
  authorize_url: string;
  redirect_uri: string;
  expires_at: string;
}

interface SimulationModeState {
  enabled: boolean;
  mock_service_url?: string | null;
}
import {
  type FadeAppBackupRecordDto,
  type FadeAppTargetDto,
  type FadeAppUninstallPreviewDto,
  type FadeApplicationDto,
  type FadeDeploymentDto,
  type FadeEvaluatedTemplateDto,
  type FadeReleaseDto,
  type FadeRetainedAppDataDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { translate, useI18n, type MessageKey, type TranslateFn } from "../i18n";
import {
  dataConnectionGrantRevoke,
  dataConnectionGrantsList,
  dispatch,
  hasUiBridge,
  isTauriRuntime,
  openExternalUrl,
  subscribeOAuthCallback,
  type CatalogEnvVarSpecDto,
  type DataConnectionGrantRecordDto,
  type DataConnectionGrantsListPayloadDto,
  type IndexedProjectDto,
  type OAuthCallbackPayload,
} from "../services/bridge";
import { mergeRegisteredAgents } from "../utils/agentAdapters";
import {
  CONNECTOR_BUSINESS_CATEGORIES,
  inferConnectorCategory,
  type ConnectorBusinessCategoryId,
} from "../utils/templateTaxonomy";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

const CJK_DETECT_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;
const OAUTH_REDIRECT_URI_DISPLAY = "wpmmcc://oauth/callback";

function isUnverifiedPlaceholderImage(image?: string | null): boolean {
  const trimmed = (image ?? "").trim().toLowerCase();
  return trimmed.startsWith("ghcr.io/wpmmcc/mcp-");
}

export function hasVerifiedContainerImage(plat: McpPlatformCatalogItemDto): boolean {
  const img = (plat.container_image ?? "").trim();
  if (!img) return false;
  if (plat.container_image_verified === false) return false;
  if (isUnverifiedPlaceholderImage(img)) return false;
  return true;
}

export function resolveDefaultConnectorTransport(
  plat: McpPlatformCatalogItemDto
): "official_remote_http" | "self_hosted_container" {
  if (
    plat.transport_priority === "self_hosted_container" &&
    hasVerifiedContainerImage(plat)
  ) {
    return "self_hosted_container";
  }
  return "official_remote_http";
}

function resolvePlatformTitle(plat: McpPlatformCatalogItemDto, lang: "zh" | "en"): string {
  if (lang === "en") {
    if (plat.title_en?.trim()) return plat.title_en.trim();
    if (plat.title?.trim() && !CJK_DETECT_RE.test(plat.title)) return plat.title.trim();
    if (plat.display_name && !CJK_DETECT_RE.test(plat.display_name)) return plat.display_name;
    const parenMatch = plat.display_name.match(/\(([^)]+)\)/);
    if (parenMatch?.[1]?.trim()) return parenMatch[1].trim();
    return plat.platform_id;
  }
  return plat.title?.trim() || plat.display_name;
}

function resolvePlatformSummary(
  plat: McpPlatformCatalogItemDto,
  lang: "zh" | "en",
  t: TranslateFn
): string {
  const raw = plat.summary?.trim() ?? "";
  if (raw && (lang === "zh" || !CJK_DETECT_RE.test(raw))) {
    return raw;
  }
  const caps = (plat.capabilities ?? []).slice(0, 4).join(", ");
  return t("ux4ConnCapabilitySummary", { caps: caps || plat.platform_id });
}

function resolvePlatformEnvSpecs(plat: McpPlatformCatalogItemDto): CatalogEnvVarSpecDto[] {
  if (Array.isArray(plat.env_specs) && plat.env_specs.length > 0) {
    return plat.env_specs;
  }
  if (Array.isArray(plat.container_env_keys) && plat.container_env_keys.length > 0) {
    return plat.container_env_keys.map((key) => ({
      name: key,
      required: true,
      secret: !/(URL|HOST|REGION|TEAM_ID|AGENT_ID|CORP_ID|APP_ID|APP_KEY|CLIENT_KEY)$/i.test(key),
      description: "",
    }));
  }
  return [];
}

function resolveConnectorCategoryLabelKey(plat: McpPlatformCatalogItemDto): MessageKey {
  const rawCat =
    plat.category && plat.category.trim()
      ? plat.category.trim()
      : inferConnectorCategory(plat.platform_id);
  const found = CONNECTOR_BUSINESS_CATEGORIES.find((c) => c.id === rawCat);
  return found?.labelKey ?? "dcCatCollabIm";
}

function openExternalDocsLink(url: string) {
  const clean = url.trim();
  if (!clean) return;
  if (isTauriRuntime()) {
    void openExternalUrl(clean).catch(() => {});
  } else if (typeof window !== "undefined" && typeof window.open === "function") {
    window.open(clean, "_blank", "noopener,noreferrer");
  }
}

function renderSafeMarkdownLines(md: string, lang: "zh" | "en") {
  const lines = md
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const filtered =
    lang === "en" ? lines.filter((l) => !CJK_DETECT_RE.test(l)) : lines;
  return filtered.map((line, idx) => {
    if (line.startsWith("### ")) {
      return (
        <h5 key={`md-h3-${idx}`} className="pt-1 text-xs font-semibold text-ink-900">
          {line.slice(4)}
        </h5>
      );
    }
    if (line.startsWith("## ")) {
      return (
        <h4 key={`md-h2-${idx}`} className="pt-1 text-xs font-bold text-ink-900">
          {line.slice(3)}
        </h4>
      );
    }
    if (line.startsWith("- ")) {
      const content = line.slice(2).replace(/\*\*/g, "").replace(/`/g, "");
      return (
        <div key={`md-li-${idx}`} className="flex items-start gap-1.5 pl-1 text-[11px] text-ink-700">
          <span className="mt-1 h-1 w-1 shrink-0 rounded-full bg-ink-400" />
          <span className="break-words">{content}</span>
        </div>
      );
    }
    return (
      <p key={`md-p-${idx}`} className="text-[11px] leading-relaxed text-ink-700">
        {line.replace(/\*\*/g, "").replace(/`/g, "")}
      </p>
    );
  });
}

type TypedFadeApplicationDto = FadeApplicationDto & {
  app_type?: FadeAppType;
  shortcut_spec?: AppShortcutSpec_Serialize | null;
  data_connection_spec?: AppDataConnectionSpec_Serialize | null;
  workflow_node_capable?: boolean;
  workflow_node_descriptor?: WorkflowNodeDescriptor_Serialize | null;
};

type AppTypeFilter = "all" | FadeAppType;

const APP_TYPE_LABEL_KEYS: Record<FadeAppType, MessageKey> = {
  container_service: "fadeAppTypeContainerService",
  shortcut: "fadeAppTypeShortcut",
  data_connection: "fadeAppTypeDataConnection",
  project_output: "fadeAppTypeProjectOutput",
};

function resolveAppType(app: TypedFadeApplicationDto): FadeAppType {
  if (
    app.app_type === "container_service" ||
    app.app_type === "shortcut" ||
    app.app_type === "data_connection" ||
    app.app_type === "project_output"
  ) {
    return app.app_type;
  }
  if (app.origin_kind === "shortcut") return "shortcut";
  if (app.origin_kind === "data_connection") return "data_connection";
  if (app.origin_kind === "project_release" && !app.source_template_id && app.has_source_code) {
    return "project_output";
  }
  return "container_service";
}

function notifyVaultIfRequired(code?: string | null) {
  if (
    (code === "VAULT_LOCKED" || code === "KEYRING_UNAVAILABLE") &&
    typeof window !== "undefined"
  ) {
    window.dispatchEvent(new CustomEvent("wpmmcc:vault-action-required", { detail: { code } }));
  }
}

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  refreshToken: number;
  prefillTemplateId?: string | null;
  onClearPrefillTemplate?: () => void;
  onProjectsChanged: () => void;
  onOpenProjectDir: (dir: string) => void;
  projects?: readonly IndexedProjectDto[];
  focusId?: string | null;
  initialRetainedAppData?: FadeRetainedAppDataDto[];
  connectorsOnly?: boolean;
  initialMcpPlatforms?: McpPlatformCatalogItemDto[];
  initialSimulationMode?: SimulationModeState;
}

export type ExtendedCatalogTemplateDto = FadeEvaluatedTemplateDto & {
  installable?: boolean;
  executor_kind?: string | null;
  unavailable_reason?: string | null;
  source_origin?: string;
};

export interface FadeAppCapabilitiesDto {
  can_backup: boolean;
  can_open_source_project: boolean;
  can_derive_project: boolean;
  requires_deployment_selection: boolean;
  deployment_count: number;
  capability_notes: string[];
}

interface DetectedAgentChoice {
  id: string;
  label: string;
}

interface PendingRiskAction {
  risk: RiskLevel;
  title: string;
  summary: string;
  impacts: RiskConfirmImpactItem[];
  rollbackNote?: string;
  confirmLabel: string;
  run: () => Promise<void>;
}

interface ActionReceiptBanner {
  summary: string;
  appId?: string | null;
  deploymentId?: string | null;
  backupId?: string | null;
}

/**
 * C05: Dynamically filter installable catalog templates (zero hardcoded 2-ID whitelist).
 */
export function filterInstallableTemplates(
  catalog: readonly ExtendedCatalogTemplateDto[],
  prefillTemplateId?: string | null
): ExtendedCatalogTemplateDto[] {
  return catalog.filter((c) => {
    if (c.installable === false) return false;
    if (c.installable === true || c.executor_kind != null) return true;
    if (c.allows_verified_one_click || c.effective_maturity === "T2") return true;
    if (prefillTemplateId && c.entry.template_id === prefillTemplateId) return true;
    return false;
  });
}

/**
 * C03: Derive honest per-app capabilities (preferring backend `app_capabilities`).
 */
export function resolveAppCapabilities(
  app: TypedFadeApplicationDto,
  appDeployments: readonly FadeDeploymentDto[],
  serverCaps?: FadeAppCapabilitiesDto | null
): FadeAppCapabilitiesDto {
  if (serverCaps) return serverCaps;
  const appType = resolveAppType(app);
  const deploymentCount = appDeployments.length;
  const isContainerOrOutput = appType === "container_service" || appType === "project_output";
  const hasSupportedComposeDep =
    Boolean(app.source_template_id?.trim()) &&
    appDeployments.some(
      (d) => d.driver_kind === "docker_compose" || d.driver_kind === "remote_ssh_compose"
    );
  return {
    can_backup: isContainerOrOutput && hasSupportedComposeDep,
    can_open_source_project: Boolean(
      app.source_project_root_path?.trim() || app.source_project_id
    ),
    can_derive_project:
      isContainerOrOutput &&
      Boolean(app.has_source_code) &&
      Boolean(app.source_archive_path?.trim()) &&
      Boolean(app.license_allows_modification),
    requires_deployment_selection: deploymentCount > 1,
    deployment_count: deploymentCount,
    capability_notes: [],
  };
}

function formatMaturityHumanLabel(tier: string, lang: "zh" | "en"): string {
  if (tier === "T4" || tier === "T3") {
    return translate(lang, "fadeAppMaturityVerifiedLabel");
  }
  if (tier === "T2") {
    return translate(lang, "fadeAppMaturityTrialLabel");
  }
  return translate(lang, "fadeAppMaturityInspectOnlyLabel");
}

function readPrefillTemplateMeta(targetId: string): {
  name?: string;
  version?: string;
  summary?: string;
} | null {
  try {
    if (typeof window === "undefined" || !window.sessionStorage) return null;
    const raw = window.sessionStorage.getItem("wpmmcc.prefill_template_meta");
    if (!raw) return null;
    const parsed = JSON.parse(raw) as {
      template_id?: string;
      name?: string;
      version?: string;
      summary?: string;
    };
    if (parsed && parsed.template_id === targetId) {
      return parsed;
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

function navigateGlobalView(view: string) {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("wpmmcc:navigate-global", { detail: { view } }));
  }
}

export function FadeRetainedAppDataSection({ items }: { items: FadeRetainedAppDataDto[] }) {
  const { t } = useI18n();
  if (items.length === 0) return null;
  return (
    <Panel data-testid="fade-apps-retained-data-panel" className="p-4 space-y-3">
      <PanelHeader
        title={t("fadeAppsRetainedTitle")}
        action={<Badge tone="warn">{items.length}</Badge>}
      />
      <p
        data-testid="fade-apps-retained-data-notice"
        className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900"
      >
        {t("fadeAppsRetainedNotice")}
      </p>
      <div className="space-y-2">
        {items.map((item) => (
          <div
            key={`${item.app_id}-${item.deployment_id}`}
            data-testid={`fade-retained-app-${item.deployment_id}`}
            className="rounded-lg border border-ink-200/80 bg-ink-50/50 px-3 py-2.5 text-xs text-ink-700 space-y-1"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-ink-900">{item.app_name}</span>
              <Badge tone="neutral">
                {t("fadeAppsRetainedVersion")}: v{item.release_version}
              </Badge>
            </div>
            <div className="font-mono text-[11px] text-ink-600 break-all">
              {t("fadeAppsRetainedVolumes")}: {item.volume_names.join(", ") || "-"}
            </div>
            <div className="text-[11px] text-ink-500">
              {t("fadeAppsRetainedAt")}: {item.retained_at}
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

export default function FadeAppsCenterView({
  activeWorkspace,
  refreshToken,
  prefillTemplateId = null,
  onClearPrefillTemplate,
  onProjectsChanged,
  onOpenProjectDir,
  projects = [],
  focusId = null,
  initialRetainedAppData = [],
  connectorsOnly = false,
  initialMcpPlatforms = [],
  initialSimulationMode,
}: Props) {
  const { t, lang } = useI18n();
  const [apps, setApps] = useState<TypedFadeApplicationDto[]>([]);
  const [appCapabilities, setAppCapabilities] = useState<Record<string, FadeAppCapabilitiesDto>>({});
  const [selectedDepByApp, setSelectedDepByApp] = useState<Record<string, string>>({});
  const [deployPortByApp, setDeployPortByApp] = useState<Record<string, string>>({});
  const [editingAppId, setEditingAppId] = useState<string | null>(null);
  const [dcProbeByApp, setDcProbeByApp] = useState<Record<string, DataConnectionTestResult_Serialize>>({});
  const [tunnelDrawerTarget, setTunnelDrawerTarget] = useState<{
    resourceName: string;
    containerId: string | null;
    projectId: string | null;
    defaultLocalPort: number | null;
    defaultLocalUrl: string | null;
  } | null>(null);
  const [appSearch, setAppSearch] = useState("");
  const [highlightedAppId, setHighlightedAppId] = useState<string | null>(focusId);
  const [selectedType, setTypeFilter] = useState<AppTypeFilter>("all");
  const typeFilter = connectorsOnly ? "data_connection" : selectedType;
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [dcCatalogOpen, setDcCatalogOpen] = useState(false);
  const [registerType, setRegisterType] = useState<"shortcut" | "data_connection">("shortcut");
  const [regAppName, setRegAppName] = useState("");
  const [shortcutTargetKind, setShortcutTargetKind] = useState<"local_binary" | "external_url" | "system_app">("external_url");
  const [shortcutTarget, setShortcutTarget] = useState("");
  const [shortcutArgs, setShortcutArgs] = useState("");
  const [dcPlatformId, setDcPlatformId] = useState("github");
  const [dcTransportKind, setDcTransportKind] = useState<"official_remote_http" | "self_hosted_container" | "org_mcp_gateway">("official_remote_http");
  const [dcAuthMode, setDcAuthMode] = useState<"oauth2_pkce" | "bearer_token" | "api_key" | "org_gateway">("bearer_token");
  const [dcCredentialRef, setDcCredentialRef] = useState("");
  const [dcGrantedScopes, setDcGrantedScopes] = useState<"read_only" | "read_write">("read_only");
  const [dcSourceScope, setDcSourceScope] = useState<"personal" | "org_gateway">("personal");
  const [dcEndpointUrl, setDcEndpointUrl] = useState("");

  // Phase 2B: 39-Platform MCP Data Connections & Simulation Mode state
  const [mcpPlatforms, setMcpPlatforms] = useState<McpPlatformCatalogItemDto[]>(
    () => initialMcpPlatforms
  );
  const [mcpRegionFilter, setMcpRegionFilter] = useState<"all" | "cn" | "global">("all");
  const [mcpCategoryFilter, setMcpCategoryFilter] = useState<"all" | ConnectorBusinessCategoryId>(
    "all"
  );
  const [mcpSearch, setMcpSearch] = useState("");
  const [simMode, setSimMode] = useState<SimulationModeState>(
    () => initialSimulationMode ?? { enabled: false, mock_service_url: null }
  );

  // Connect Platform modal state (`data_connection_connect`)
  const [detailModalPlatform, setDetailModalPlatform] =
    useState<McpPlatformCatalogItemDto | null>(null);
  const [feedbackDrawerPayload, setFeedbackDrawerPayload] =
    useState<TemplateDetailDrawerPayload | null>(null);
  const [connectModalPlatform, setConnectModalPlatform] =
    useState<McpPlatformCatalogItemDto | null>(null);
  const [connectAppName, setConnectAppName] = useState("");
  const [connectTransport, setConnectTransport] = useState<
    "official_remote_http" | "self_hosted_container" | "org_mcp_gateway"
  >("official_remote_http");
  const [connectAuthMode, setConnectAuthMode] = useState<
    "oauth2_pkce" | "bearer_token" | "api_key" | "org_gateway"
  >("oauth2_pkce");
  const [connectEndpointUrl, setConnectEndpointUrl] = useState("");
  const [connectSecret, setConnectSecret] = useState("");
  const [connectEnvValues, setConnectEnvValues] = useState<Record<string, string>>({});
  const [connectContainerImage, setConnectContainerImage] = useState("");
  const [connectTargetHost, setConnectTargetHost] = useState("local");
  const [connectOrgConnId, setConnectOrgConnId] = useState("");
  const [connectScope, setConnectScope] = useState<"read_only" | "read_write">("read_only");
  const [connectOAuthClientId, setConnectOAuthClientId] = useState("");
  const [connectOAuthAuthorizeUrl, setConnectOAuthAuthorizeUrl] = useState("");
  const [oauthRedirectCopied, setOAuthRedirectCopied] = useState(false);
  const [oauthCallbackNotice, setOAuthCallbackNotice] = useState<string | null>(null);
  const [pkceStart, setPkceStart] = useState<OAuthPkceStartRespDto | null>(null);
  const [pkceCode, setPkceCode] = useState("");
  const [connectModalError, setConnectModalError] = useState<string | null>(null);

  // Grant DataConnection modal state (`data_connection_grant` / `data_connection_grants_list` / `data_connection_grant_revoke`)
  const [grantsByAppId, setGrantsByAppId] = useState<Record<string, DataConnectionGrantRecordDto[]>>({});
  const [revokingGrantId, setRevokingGrantId] = useState<string | null>(null);
  const [grantModalApp, setGrantModalApp] = useState<TypedFadeApplicationDto | null>(null);
  const [grantSubjectType, setGrantSubjectType] = useState<"agent" | "project" | "workflow">(
    "agent"
  );
  const [grantSubjectId, setGrantSubjectId] = useState("claude-code");
  const [grantSubjectCustomMode, setGrantSubjectCustomMode] = useState(false);
  const [grantAccessMode, setGrantAccessMode] = useState<"read_only" | "read_write">("read_only");
  const [grantSelectedTools, setGrantSelectedTools] = useState<string[]>([]);
  const [grantAllowedTools, setGrantAllowedTools] = useState("");
  const [grantProjects, setGrantProjects] = useState<IndexedProjectDto[]>(() => [...projects]);
  const [grantWorkflows, setGrantWorkflows] = useState<Array<{ workflow_id: string; name: string }>>([]);
  const [grantModalError, setGrantModalError] = useState<string | null>(null);
  const [moreOpsOpenByApp, setMoreOpsOpenByApp] = useState<Record<string, boolean>>({});

  // Derive Dev Project modal state (`fade_app_convert_to_project`)
  const [deriveModalApp, setDeriveModalApp] = useState<TypedFadeApplicationDto | null>(null);
  const [deriveProjectName, setDeriveProjectName] = useState("");
  const [deriveTargetDir, setDeriveTargetDir] = useState("");
  const [deriveModalError, setDeriveModalError] = useState<string | null>(null);
  const [releases, setReleases] = useState<FadeReleaseDto[]>([]);
  const [deployments, setDeployments] = useState<FadeDeploymentDto[]>([]);
  const [backups, setBackups] = useState<FadeAppBackupRecordDto[]>([]);
  const [retainedAppData, setRetainedAppData] = useState<FadeRetainedAppDataDto[]>(initialRetainedAppData);
  const [catalogTemplates, setCatalogTemplates] = useState<ExtendedCatalogTemplateDto[]>([]);
  const [detectedAgents, setDetectedAgents] = useState<DetectedAgentChoice[]>([]);
  const [selectedOpsAgentId, setSelectedOpsAgentId] = useState<string>("");
  const [opsTodoOnly, setOpsTodoOnly] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [errorTechnicalDetail, setErrorTechnicalDetail] = useState<string | null>(null);
  const [noticeBanner, setNoticeBanner] = useState<ActionReceiptBanner | null>(null);
  const [pendingRisk, setPendingRisk] = useState<PendingRiskAction | null>(null);
  const [busy, setBusy] = useState(false);

  // Direct install form (`F04-02`, U05: no hardcoded English "Portal App")
  const [templateId, setTemplateId] = useState(
    prefillTemplateId || "tpl_official_wordpress_site"
  );
  const [appName, setAppName] = useState("");
  const [appNameTouched, setAppNameTouched] = useState(false);
  const [trialConfirmed, setTrialConfirmed] = useState(false);
  const [hostPort, setHostPort] = useState("18890");
  const [targets, setTargets] = useState<FadeAppTargetDto[]>([]);
  const [targetsUnavailable, setTargetsUnavailable] = useState(false);
  const [installHost, setInstallHost] = useState("local");
  const [restoreHost, setRestoreHost] = useState("local");
  const [restorePort, setRestorePort] = useState("");
  const [moveHost, setMoveHost] = useState("");
  const requestVersion = useRef(0);
  const installDriver = installHost === "local" ? "docker_compose" : "remote_ssh_compose";

  // Uninstall impact preview (`F04-05`)
  const [uninstallPreview, setUninstallPreview] = useState<FadeAppUninstallPreviewDto | null>(null);

  const showHumanError = useCallback(
    (err: { code?: string | null; message?: string | null; hint?: string | null } | string | null | undefined) => {
      const h = humanizeError(err, lang);
      setErrorBanner(formatHumanErrorText(err, lang));
      setErrorTechnicalDetail(h.technicalDetail);
    },
    [lang]
  );

  useEffect(() => {
    if (prefillTemplateId && prefillTemplateId.trim()) {
      const cleanId = prefillTemplateId.trim();
      setTemplateId(cleanId);
      const meta = readPrefillTemplateMeta(cleanId);
      if (meta?.name && !appNameTouched) {
        setAppName(meta.name);
      }
      onClearPrefillTemplate?.();
    }
  }, [prefillTemplateId, onClearPrefillTemplate, appNameTouched]);

  useEffect(() => {
    if (focusId) {
      setHighlightedAppId(focusId);
    }
  }, [focusId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusObj = (ev: Event) => {
      const detail = (ev as CustomEvent<{ stableId?: string; view?: string }>).detail;
      if (detail?.stableId && (!detail.view || detail.view === "apps")) {
        setHighlightedAppId(detail.stableId);
      }
    };
    window.addEventListener("wpmmcc:focus-workspace-object", onFocusObj);
    return () => window.removeEventListener("wpmmcc:focus-workspace-object", onFocusObj);
  }, []);

  const loadApps = useCallback(async () => {
    const version = ++requestVersion.current;
    try {
      setErrorBanner(null);
      setErrorTechnicalDetail(null);
      if (activeWorkspace.workspace_type === "organization") {
        // Trigger auto-sync of Org MCP Gateway connections before listing apps
        await dispatch(null, {
          command: "data_connection_list",
          params: { workspace_id: activeWorkspace.workspace_id },
        }).catch(() => null);
      }
      const [appRes, catRes] = await Promise.all([
        dispatch(null, {
          command: "fade_app_list",
          params: { workspace_id: activeWorkspace.workspace_id },
        }),
        connectorsOnly ? null : dispatch(null, {
          command: "fade_template_catalog_query",
          params: {
            workspace_id: activeWorkspace.workspace_id,
            resource_kind: "app_template",
            target_platform: null,
            direct_template_id: null,
          },
        }).catch(() => null),
      ]);
      if (version !== requestVersion.current) return;

      if (!appRes.ok) {
        throw new Error(
          `${appRes.error?.code ?? "APP_LIST_FAILED"}: ${appRes.error?.message ?? "Failed to query applications"}`
        );
      }
      const data = (appRes.data ?? {}) as {
        workspace_id?: string;
        remote_targets_available?: boolean;
        remote_targets?: FadeAppTargetDto[];
        applications?: TypedFadeApplicationDto[];
        releases?: FadeReleaseDto[];
        deployments?: FadeDeploymentDto[];
        backups?: FadeAppBackupRecordDto[];
        retained_app_data?: FadeRetainedAppDataDto[];
        app_capabilities?: Record<string, FadeAppCapabilitiesDto>;
      };
      if (data.workspace_id !== activeWorkspace.workspace_id) {
        throw new Error("AUTH_SCOPE_VIOLATION");
      }
      const normalizedTargets =
        data.remote_targets_available && Array.isArray(data.remote_targets)
          ? data.remote_targets.filter(
              (target) =>
                target &&
                /^[A-Za-z0-9_-]{1,64}$/.test(target.target_id) &&
                target.target_id !== "local" &&
                ["staging", "production"].includes(target.env_tier)
            )
          : [];
      setTargets(normalizedTargets);
      setTargetsUnavailable(data.remote_targets_available !== true);
      setApps(Array.isArray(data.applications) ? data.applications : []);
      setReleases(Array.isArray(data.releases) ? data.releases : []);
      setDeployments(Array.isArray(data.deployments) ? data.deployments : []);
      setBackups(Array.isArray(data.backups) ? data.backups : []);
      setRetainedAppData(Array.isArray(data.retained_app_data) ? data.retained_app_data : []);
      setAppCapabilities(
        data.app_capabilities && typeof data.app_capabilities === "object"
          ? data.app_capabilities
          : {}
      );

      const rawCat =
        catRes?.ok && catRes.data && Array.isArray((catRes.data as { templates?: unknown[] }).templates)
          ? ((catRes.data as { templates: ExtendedCatalogTemplateDto[] }).templates)
          : [];
      const installable = filterInstallableTemplates(rawCat, prefillTemplateId || templateId);
      setCatalogTemplates(installable);
    } catch (err) {
      if (version !== requestVersion.current) return;
      setTargets([]);
      setTargetsUnavailable(true);
      setApps([]);
      setAppCapabilities({});
      setReleases([]);
      setDeployments([]);
      setBackups([]);
      setRetainedAppData([]);
      setUninstallPreview(null);
      setCatalogTemplates([]);
      const msg = err instanceof Error ? err.message : String(err ?? "");
      showHumanError(msg);
    }
  }, [activeWorkspace.workspace_id, connectorsOnly, prefillTemplateId, showHumanError]);

  // U08: Probe real installed/capable agents instead of hardcoding any fixed agent ID.
  const loadDetectedAgents = useCallback(async () => {
    if (!isTauriRuntime() && !hasUiBridge()) return;
    const [scanRes, toolsRes] = await Promise.all([
      dispatch(null, { command: "agent_scan" }).catch(() => null),
      dispatch(null, { command: "agent_tools_probe" }).catch(() => null),
    ]);
    const found: DetectedAgentChoice[] = [];
    const seen = new Set<string>();
    const rawAdapters = scanRes?.ok && scanRes.data
      ? Array.isArray((scanRes.data as { adapters?: unknown[] }).adapters)
        ? ((scanRes.data as { adapters: Array<Record<string, unknown>> }).adapters)
        : Array.isArray(scanRes.data)
          ? (scanRes.data as Array<Record<string, unknown>>)
          : []
      : [];
    for (const ag of rawAdapters) {
      const id = String(ag.agent_id ?? ag.id ?? "").trim();
      if (!id || id === "wpmmcc-mock-agent" || seen.has(id)) continue;
      const isReady =
        ag.detected === true ||
        ag.status === "connected_healthy" ||
        ag.status === "detected_not_configured";
      if (!isReady) continue;
      seen.add(id);
      found.push({ id, label: String(ag.display_name ?? ag.name ?? id) });
    }
    if (toolsRes?.ok && toolsRes.data && Array.isArray((toolsRes.data as { tools?: unknown[] }).tools)) {
      const tools = (toolsRes.data as { tools: Array<Record<string, unknown>> }).tools;
      for (const tool of tools) {
        const tid = String(tool.tool_id ?? "").trim();
        if (tool.installed === true && tid && !seen.has(tid) && /(claude|codex|gemini|cursor|cline|opencode)/i.test(tid)) {
          seen.add(tid);
          found.push({ id: tid, label: String(tool.display_name ?? tid) });
        }
      }
    }
    setDetectedAgents(found);
    setSelectedOpsAgentId((prev) => (prev && found.some((a) => a.id === prev) ? prev : found[0]?.id ?? ""));
  }, []);

  const loadDataConnectionGrants = useCallback(async () => {
    if (!isTauriRuntime() && !hasUiBridge()) return;
    const res = await dataConnectionGrantsList({
      workspaceId: activeWorkspace.workspace_id,
    }).catch(() => null);
    if (res?.ok && res.data && typeof res.data === "object") {
      const payload = res.data as Partial<DataConnectionGrantsListPayloadDto>;
      const grouped: Record<string, DataConnectionGrantRecordDto[]> = {};
      for (const g of Array.isArray(payload.grants) ? payload.grants : []) {
        if (!g || !g.app_id) continue;
        if (!grouped[g.app_id]) grouped[g.app_id] = [];
        grouped[g.app_id].push(g);
      }
      setGrantsByAppId(grouped);
    }
  }, [activeWorkspace.workspace_id]);

  useEffect(() => {
    if (projects.length > 0) {
      setGrantProjects([...projects]);
    }
  }, [projects]);

  useEffect(() => {
    void loadApps();
    void loadDetectedAgents();
    void loadDataConnectionGrants();
    return () => { requestVersion.current += 1; };
  }, [loadApps, loadDetectedAgents, loadDataConnectionGrants, refreshToken]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onSimChanged = (ev: Event) => {
      const detail = (ev as CustomEvent<SimulationModeState | undefined>).detail;
      if (detail && typeof detail.enabled === "boolean") {
        setSimMode(detail);
      }
    };
    window.addEventListener("wpmmcc:simulation-mode-changed", onSimChanged);

    let cancelled = false;
    if (isTauriRuntime() || hasUiBridge()) {
      void Promise.all([
        dispatch(null, {
          command: "mcp_platforms_catalog_list",
          params: { api_base_url: null, region: null, query: null },
        }).catch(() => null),
        initialSimulationMode
          ? Promise.resolve(null)
          : dispatch(null, { command: "simulation_mode_get" }).catch(() => null),
      ]).then(([platRes, simRes]) => {
        if (cancelled) return;
        if (platRes?.ok && platRes.data && typeof platRes.data === "object") {
          const d = platRes.data as McpPlatformCatalogListResponseDto;
          if (Array.isArray(d.items)) {
            setMcpPlatforms(d.items);
          }
        }
        if (simRes?.ok && simRes.data && typeof simRes.data === "object") {
          const d = simRes.data as SimulationModeState;
          if (typeof d.enabled === "boolean") {
            setSimMode(d);
          }
        }
      });
    }

    return () => {
      cancelled = true;
      window.removeEventListener("wpmmcc:simulation-mode-changed", onSimChanged);
    };
  }, [refreshToken, initialSimulationMode]);

  // Listen for Tauri `"wpmmcc-oauth-callback"` deep-link / loopback OAuth PKCE callback
  useEffect(() => {
    if (typeof window === "undefined") return;
    let unlistenTauri: (() => void) | undefined;
    const handleCallback = (payload: OAuthCallbackPayload) => {
      if (payload.error) {
        setConnectModalError(
          payload.error_description
            ? `${payload.error}: ${payload.error_description}`
            : payload.error
        );
        return;
      }
      const incomingCode = typeof payload.code === "string" ? payload.code.trim() : "";
      const incomingState = typeof payload.state === "string" ? payload.state.trim() : "";
      if (!incomingCode) return;
      if (pkceStart?.state && incomingState && incomingState !== pkceStart.state) {
        return;
      }
      setPkceCode(incomingCode);
      setOAuthCallbackNotice(t("dcOAuthCallbackReceivedMsg"));
      setConnectModalError(null);
    };
    const onWindowCallback = (ev: Event) => {
      const detail = (ev as CustomEvent<OAuthCallbackPayload | undefined>).detail;
      if (detail) handleCallback(detail);
    };
    window.addEventListener("wpmmcc-oauth-callback", onWindowCallback);
    void subscribeOAuthCallback(handleCallback).then((fn) => {
      unlistenTauri = fn;
    });
    return () => {
      window.removeEventListener("wpmmcc-oauth-callback", onWindowCallback);
      if (unlistenTauri) unlistenTauri();
    };
  }, [pkceStart?.state, t]);

  const selected = catalogTemplates.find((c) => c.entry.template_id === templateId);
  const selectedPrefillMeta = readPrefillTemplateMeta(templateId);
  const derivedAppName = appName.trim() || selected?.entry.name || selectedPrefillMeta?.name || "";
  const selectedTemplateTier = selected?.effective_maturity ?? "T0";
  const available = (host: string) => host === "local" || targets.some((target) => target.target_id === host);
  const canInstall =
    available(installHost) &&
    (selected?.installable !== false) &&
    (selectedTemplateTier === "T2"
      ? trialConfirmed
      : Boolean(selected?.allows_verified_one_click || selected?.executor_kind));
  useEffect(() => setTrialConfirmed(false), [activeWorkspace.workspace_id, templateId, selected?.entry.version, installHost]);

  const hostOptions = (host: string) => (
    <>
      <option value="local">{t("fadeAppLocalHostOpt")}</option>
      {!available(host) && <option disabled value={host}>{host} ({t("fadeAppsNoTargets")})</option>}
      {targets.map((item) => (
        <option key={item.target_id} value={item.target_id}>{item.target_id} ({item.env_tier})</option>
      ))}
    </>
  );

  const executeDirectInstall = async (cleanName: string, portNum: number) => {
    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_install_direct",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          template_id: templateId.trim(),
          app_name: cleanName,
          target_host_id: installHost,
          host_port: portNum,
          driver_kind: installDriver,
          allow_try_install_t2: selectedTemplateTier === "T2" && trialConfirmed,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        showHumanError(res.error);
      } else {
        const d = (res.data ?? {}) as {
          application?: { app_id?: string };
          deployment?: { deployment_id?: string };
          app_id?: string;
          deployment_id?: string;
        };
        const createdAppId = d.application?.app_id ?? d.app_id ?? null;
        const createdDepId = d.deployment?.deployment_id ?? d.deployment_id ?? null;
        setNoticeBanner({
          summary: t("fadeAppInstalledOnHostMsg", {
            name: cleanName,
            host: installHost,
            port: portNum,
          }),
          appId: createdAppId,
          deploymentId: createdDepId,
        });
        await loadApps();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleDirectInstall = async () => {
    if (!canInstall) return;
    const cleanName = derivedAppName.trim();
    const portNum = Number(hostPort);
    if (!cleanName || !Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) {
      showHumanError({
        code: "INVALID_PARAMS",
        message: t("fadeAppInvalidNamePortErr"),
      });
      return;
    }
    if (installHost !== "local") {
      const target = targets.find((item) => item.target_id === installHost);
      if (!target) {
        setErrorBanner(t("fadeAppsNoTargets"));
        return;
      }
      setPendingRisk({
        risk: target.env_tier === "production" ? "high" : "medium",
        title: t("fadeAppRemoteInstallTitle"),
        summary: t("fadeAppRemoteInstallSummary", {
          host: installHost,
          tier: target.env_tier,
          name: cleanName,
        }),
        impacts: [
          { label: t("fadeAppImpactAppLabel"), value: cleanName },
          {
            label: t("fadeAppImpactTemplateLabel"),
            value: `${selected?.entry.name ?? templateId} v${selected?.entry.version ?? "-"}`,
          },
          { label: t("fadeAppImpactHostPortLabel"), value: `${installHost}:${portNum} (${target.env_tier})` },
          { label: t("fadeAppImpactMaturityLabel"), value: formatMaturityHumanLabel(selectedTemplateTier, lang) },
        ],
        rollbackNote: t("fadeAppRemoteInstallRollbackNote"),
        confirmLabel: t("fadeAppConfirmInstallBtn"),
        run: () => executeDirectInstall(cleanName, portNum),
      });
      return;
    }
    await executeDirectInstall(cleanName, portNum);
  };

  const handleRegisterTypedApp = async () => {
    const cleanName = regAppName.trim();
    if (!cleanName) {
      showHumanError({ code: "INVALID_PARAMS", message: t("fadeAppRegNameRequiredErr") });
      return;
    }
    if (registerType === "shortcut" && !shortcutTarget.trim()) {
      showHumanError({ code: "INVALID_PARAMS", message: t("fadeAppRegShortcutTargetRequiredErr") });
      return;
    }
    if (registerType === "data_connection" && !dcPlatformId.trim()) {
      showHumanError({ code: "INVALID_PARAMS", message: t("fadeAppRegPlatformRequiredErr") });
      return;
    }
    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const parsedArgs = shortcutArgs
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await dispatch(null, {
        command: "fade_app_register_typed",
        params: {
          app_id: registerType === "shortcut" ? editingAppId : null,
          workspace_id: activeWorkspace.workspace_id,
          app_name: cleanName,
          app_type: registerType,
          shortcut_spec:
            registerType === "shortcut"
              ? {
                  target_kind: shortcutTargetKind,
                  target: shortcutTarget.trim(),
                  args: parsedArgs,
                  working_dir: null,
                  open_in_browser: shortcutTargetKind === "external_url",
                  icon: null,
                }
              : null,
          data_connection_spec:
            registerType === "data_connection"
              ? {
                  platform_id: dcPlatformId.trim(),
                  transport_kind: dcTransportKind,
                  credential_ref: dcCredentialRef.trim() || null,
                  auth_mode: dcAuthMode,
                  granted_scopes: dcGrantedScopes,
                  source_scope: dcSourceScope,
                  endpoint_url: dcEndpointUrl.trim() || null,
                  container_id: null,
                  org_connection_id: null,
                }
              : null,
          target_host_id: null,
          host_port: null,
          source_template_id: null,
          source_project_id: null,
          workflow_node_descriptor: null,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        showHumanError(res.error);
        return;
      }
      const wasEditingId = registerType === "shortcut" ? editingAppId : null;
      setEditingAppId(null);
      setRegAppName("");
      setShortcutTarget("");
      setShortcutArgs("");
      setDcCredentialRef("");
      setDcEndpointUrl("");
      setDrawerOpen(false);
      setNoticeBanner({
        summary: wasEditingId
          ? t("fadeAppShortcutUpdatedMsg", { name: cleanName })
          : t("fadeAppRegisteredOkMsg", { name: cleanName, type: registerType }),
        appId: wasEditingId,
      });
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const executeDeployAction = async (
    action: string,
    appId: string,
    host: string | undefined,
    port: number | undefined,
    dep: FadeDeploymentDto | undefined,
    opts?: {
      deploymentId?: string | null;
      releaseId?: string | null;
      backupId?: string | null;
    }
  ) => {
    const restoring = action === "restore";
    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_deploy_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action,
          app_id: appId,
          deployment_id: restoring ? null : dep?.deployment_id ?? opts?.deploymentId ?? null,
          release_id: opts?.releaseId ?? null,
          target_host_id: host ?? null,
          host_port: restoring || action === "deploy" ? port ?? null : null,
          driver_kind: null,
          backup_id: opts?.backupId ?? null,
          delete_volumes: false,
          delete_project: false,
          is_emergency_recovery: false,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        showHumanError(res.error);
        return;
      }
      if (action === "uninstall_preview" && res.data && typeof res.data === "object") {
        const preview = (res.data as { uninstall_preview?: FadeAppUninstallPreviewDto })
          .uninstall_preview;
        if (preview) {
          setUninstallPreview(preview);
        }
      } else if (action === "uninstall") {
        setUninstallPreview(null);
        setNoticeBanner({
          summary: t("fadeAppUninstalledRetainedMsg", { appId }),
          appId,
        });
      } else {
        const d = (res.data ?? {}) as {
          deployment?: { deployment_id?: string };
          backup?: { backup_id?: string };
          deployment_id?: string;
          backup_id?: string;
        };
        const depId = d.deployment?.deployment_id ?? d.deployment_id ?? dep?.deployment_id ?? opts?.deploymentId ?? null;
        const bakId = d.backup?.backup_id ?? d.backup_id ?? opts?.backupId ?? null;
        setNoticeBanner({
          summary: t("fadeAppActionDoneMsg", { action, appId }),
          appId,
          deploymentId: depId,
          backupId: bakId,
        });
      }
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const handleDeployAction = async (
    action: string,
    appId: string,
    opts?: {
      deploymentId?: string | null;
      releaseId?: string | null;
      backupId?: string | null;
    }
  ) => {
    const appObj = apps.find((a) => a.app_id === appId);
    const appLabel = appObj?.name || appObj?.envelope.display_name || appId;
    const allAppDeps = deployments.filter((d) => d.app_id === appId);
    const explicitDepId = opts?.deploymentId ?? selectedDepByApp[appId] ?? null;
    const matches = allAppDeps.filter(
      (d) => !explicitDepId || explicitDepId === d.deployment_id
    );
    const dep = matches.length === 1 ? matches[0] : undefined;
    const restoring = action === "restore";
    const host = restoring ? restoreHost : action === "migrate" ? moveHost : dep?.target_host_id;
    const port = restoring ? Number(restorePort) : dep?.host_port;

    if (
      !restoring &&
      !["probe_health", "uninstall_preview", "uninstall"].includes(action) &&
      allAppDeps.length > 1 &&
      !dep
    ) {
      showHumanError({
        code: "INVALID_PARAMS",
        message: t("fadeAppMultiDepRequiredErr"),
      });
      return;
    }

    if (
      restoring &&
      (!available(restoreHost) ||
        !port ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535 ||
        deployments.some((item) => item.target_host_id === host && item.host_port === port))
    ) {
      setErrorBanner(t("fadeAppsRestoreInvalid"));
      return;
    }
    if (!["probe_health", "uninstall_preview", "uninstall"].includes(action)) {
      if (!host || !port) {
        showHumanError({
          code: "INVALID_PARAMS",
          message: t("fadeAppSelectValidDepErr"),
        });
        return;
      }
    }

    const needsRiskConfirm =
      action === "uninstall" ||
      action === "migrate" ||
      action === "rollback" ||
      action === "restore" ||
      action === "stop" ||
      (host !== undefined && host !== "local" && !["probe_health", "uninstall_preview"].includes(action));

    if (needsRiskConfirm) {
      const targetMeta = host && host !== "local" ? targets.find((item) => item.target_id === host) : null;
      if (host && host !== "local" && !targetMeta) {
        setErrorBanner(t("fadeAppsNoTargets"));
        return;
      }
      const riskLevel: RiskLevel =
        action === "uninstall" || action === "rollback" || targetMeta?.env_tier === "production"
          ? "high"
          : "medium";
      setPendingRisk({
        risk: riskLevel,
        title: t("fadeAppActionConfirmTitle", { action }),
        summary: t("fadeAppActionConfirmSummary", { name: appLabel, action }),
        impacts: [
          { label: t("fadeAppImpactAppLabel"), value: `${appLabel} (${appId})` },
          { label: t("fadeAppImpactDepLabel"), value: dep?.deployment_id ?? opts?.deploymentId ?? "-" },
          {
            label: t("fadeAppImpactHostPortLabel"),
            value: host ? `${host}${port ? `:${port}` : ""}${targetMeta ? ` (${targetMeta.env_tier})` : ""}` : "-",
          },
          {
            label: t("fadeAppImpactDataLabel"),
            value:
              action === "uninstall"
                ? t("fadeAppImpactUninstallVal")
                : action === "restore"
                  ? t("fadeAppImpactRestoreVal", { backupId: opts?.backupId ?? "-" })
                  : t("fadeAppImpactDefaultDataVal"),
          },
        ],
        rollbackNote: t("fadeAppActionRollbackNote"),
        confirmLabel: t("fadeAppConfirmExecuteBtn"),
        run: () => executeDeployAction(action, appId, host, port, dep, opts),
      });
      return;
    }

    await executeDeployAction(action, appId, host, port, dep, opts);
  };

  const openDeriveModal = (app: TypedFadeApplicationDto) => {
    const displayName = app.name || app.envelope.display_name;
    setDeriveModalApp(app);
    setDeriveProjectName(`${displayName}-dev`);
    setDeriveTargetDir("");
    setDeriveModalError(null);
  };

  const handleSubmitDeriveProject = async () => {
    if (!deriveModalApp) return;
    const cleanName = deriveProjectName.trim();
    if (!cleanName) {
      setDeriveModalError(t("fadeAppsDeriveNameRequiredErr"));
      return;
    }
    const cleanTargetDir = deriveTargetDir.trim();
    setBusy(true);
    setDeriveModalError(null);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_convert_to_project",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          app_id: deriveModalApp.app_id,
          new_project_name: cleanName,
          target_dir: cleanTargetDir || null,
        },
      });
      if (!res.ok) {
        setDeriveModalError(formatHumanErrorText(res.error, lang));
        showHumanError(res.error);
        return;
      }
      setDeriveModalApp(null);
      setDeriveModalError(null);
      onProjectsChanged();
      const dataObj = (res.data ?? {}) as {
        project_root?: string;
        project?: { project_dir?: string };
      };
      const createdDir = dataObj.project_root || dataObj.project?.project_dir || "";
      if (createdDir) {
        onOpenProjectDir(createdDir);
      } else {
        await loadApps();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleDeployProjectOutputApp = async (
    app: TypedFadeApplicationDto,
    defaultPort: number
  ) => {
    const rawPort = (deployPortByApp[app.app_id] ?? String(defaultPort || 18080)).trim();
    const parsedPort = Number.parseInt(rawPort, 10);
    const portNum =
      Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
        ? parsedPort
        : defaultPort || 18080;
    const appRels = releases.filter((r) => r.app_id === app.app_id);
    const latestRel = appRels[appRels.length - 1] ?? null;
    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_deploy_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action: "deploy",
          app_id: app.app_id,
          deployment_id: null,
          release_id: latestRel?.release_id ?? app.active_release_id ?? null,
          target_host_id: "local",
          host_port: portNum,
          driver_kind: null,
          backup_id: null,
          delete_volumes: false,
          delete_project: false,
          is_emergency_recovery: false,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        showHumanError(res.error);
        return;
      }
      const d = (res.data ?? {}) as {
        deployment?: { deployment_id?: string };
        deployment_id?: string;
      };
      setNoticeBanner({
        summary: t("fadeAppDeployedOkMsg", {
          name: app.name || app.envelope.display_name,
          port: portNum,
        }),
        appId: app.app_id,
        deploymentId: d.deployment?.deployment_id ?? d.deployment_id ?? null,
      });
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const handleOpenSourceProject = async (app: TypedFadeApplicationDto) => {
    const isArchivePath = (p: string) => /\.(tar\.gz|tgz|tar\.zst|zip)$/i.test(p.trim());
    const directRoot = app.source_project_root_path?.trim() ?? "";
    if (directRoot && !isArchivePath(directRoot)) {
      onOpenProjectDir(directRoot);
      return;
    }
    if (app.source_project_id) {
      const matchedProp = projects.find((p) => p.project_id === app.source_project_id);
      if (matchedProp?.root_path && !isArchivePath(matchedProp.root_path)) {
        onOpenProjectDir(matchedProp.root_path);
        return;
      }
      const listRes = await dispatch(null, { command: "project_list" }).catch(() => null);
      const allProjects =
        listRes?.ok && listRes.data && typeof listRes.data === "object"
          ? ((listRes.data as { projects?: IndexedProjectDto[] }).projects ?? [])
          : [];
      const matchedFetched = allProjects.find((p) => p.project_id === app.source_project_id);
      if (matchedFetched?.root_path && !isArchivePath(matchedFetched.root_path)) {
        onOpenProjectDir(matchedFetched.root_path);
        return;
      }
    }
    showHumanError({
      code: "PROJECT_NOT_FOUND",
      message: t("fadeAppOpenSourceMissingErr"),
    });
  };

  const handleLaunchShortcut = async (app: TypedFadeApplicationDto) => {
    const spec = app.shortcut_spec;
    const tgt = spec?.target?.trim() ?? "";
    if (!tgt) return;
    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_shortcut_launch",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          app_id: app.app_id,
        },
      });
      if (!res.ok) {
        if (/^https?:\/\//i.test(tgt)) {
          if (isTauriRuntime()) {
            await openExternalUrl(tgt).catch(() => {});
          } else if (typeof window !== "undefined" && typeof window.open === "function") {
            window.open(tgt, "_blank", "noopener,noreferrer");
          }
          setNoticeBanner({
            summary: t("fadeAppShortcutLaunchedMsg", {
              name: app.name || app.envelope.display_name,
              target: tgt,
            }),
            appId: app.app_id,
          });
          return;
        }
        showHumanError(res.error);
        return;
      }
      setNoticeBanner({
        summary: t("fadeAppShortcutLaunchedMsg", {
          name: app.name || app.envelope.display_name,
          target: tgt,
        }),
        appId: app.app_id,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleTestDataConnection = async (app: TypedFadeApplicationDto) => {
    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "data_connection_test",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          connection_id: app.app_id,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        showHumanError(res.error);
        return;
      }
      const probe = (res.data ?? {}) as DataConnectionTestResult_Serialize;
      setDcProbeByApp((prev) => ({ ...prev, [app.app_id]: probe }));
      if (probe.ok) {
        setNoticeBanner({
          summary: t("fadeAppDcProbeOkMsg", {
            name: app.name || app.envelope.display_name,
            status: probe.status || "ok",
            latency: probe.latency_ms ?? 0,
            tools: probe.tools_count ?? 0,
          }),
          appId: app.app_id,
        });
      } else {
        setErrorBanner(
          t("fadeAppDcProbeFailMsg", {
            name: app.name || app.envelope.display_name,
            status: probe.status || "unhealthy",
            detail: probe.detail || "-",
          })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStatelessAgentFollowup = async (
    app: FadeApplicationDto,
    dep: FadeDeploymentDto
  ) => {
    const useTodoOnly = opsTodoOnly || detectedAgents.length === 0;
    const chosenAgent = useTodoOnly ? "unassigned" : selectedOpsAgentId || detectedAgents[0]?.id || "";
    if (!useTodoOnly && !chosenAgent) {
      setErrorBanner(t("fadeAppNoAgentErr"));
      return;
    }

    setBusy(true);
    setErrorBanner(null);
    setErrorTechnicalDetail(null);
    setNoticeBanner(null);
    try {
      const taskTitle = t("fadeAppFollowupTaskTitle", { name: app.name });
      const taskRules = t("fadeAppFollowupTaskRules");
      const assignRes = await dispatch(null, {
        command: "ade_task_assign",
        params: {
          scope_kind: "application",
          target_project_dir: null,
          app_id: app.app_id,
          deployment_id: dep.deployment_id,
          lifecycle_mode: "stateless_followup",
          item_kind: "app_business_monitor",
          item_id: `APP-MON-${app.app_id}`,
          title: taskTitle,
          assigned_agent_id: chosenAgent,
          container_id: dep.container_id ?? null,
          env_stage: "prod",
          execution_rules: taskRules,
          status: null,
          follow_up_message: null,
        },
      });
      if (!assignRes.ok || !assignRes.data) {
        showHumanError(assignRes.error);
        return;
      }
      const assignmentId =
        (
          assignRes.data as {
            assignment?: { assignment_id?: string };
          }
        ).assignment?.assignment_id ?? "";
      if (!assignmentId) return;

      if (useTodoOnly) {
        setNoticeBanner({
          summary: t("fadeAppTodoCreatedMsg", { name: app.name }),
          appId: app.app_id,
          deploymentId: dep.deployment_id,
        });
        await loadApps();
        return;
      }

      const execRes = await dispatch(null, {
        command: "ade_task_execute",
        params: {
          assignment_id: assignmentId,
          simulate_quota_failover: false,
          bound_skill_ids: null,
        },
      });
      if (!execRes.ok) {
        showHumanError(execRes.error);
        return;
      }
      const payload = (execRes.data ?? {}) as {
        round?: number;
        assignment?: { last_health_snapshot?: string | null };
      };
      setNoticeBanner({
        summary: t("fadeAppsAgentFollowupDone", {
          round: payload.round ?? 1,
          summary: payload.assignment?.last_health_snapshot ?? "ok",
        }),
        appId: app.app_id,
        deploymentId: dep.deployment_id,
      });
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const openConnectPlatformModal = (platform: McpPlatformCatalogItemDto) => {
    setDetailModalPlatform(null);
    setConnectModalPlatform(platform);
    setConnectAppName(resolvePlatformTitle(platform, lang));
    const defaultTransport = resolveDefaultConnectorTransport(platform);
    setConnectTransport(defaultTransport);
    const defaultAuth =
      platform.auth_kind === "oauth2_pkce"
        ? "oauth2_pkce"
        : platform.auth_kind === "api_key" || platform.auth_kind === "app_credentials"
          ? "api_key"
          : "bearer_token";
    setConnectAuthMode(defaultAuth);
    setConnectEndpointUrl(platform.remote_mcp_url ?? "");
    setConnectContainerImage(
      hasVerifiedContainerImage(platform) ? (platform.container_image ?? "") : ""
    );
    setConnectSecret("");
    const envSpecs = resolvePlatformEnvSpecs(platform);
    const initEnv: Record<string, string> = {};
    for (const spec of envSpecs) {
      initEnv[spec.name] = "";
    }
    setConnectEnvValues(initEnv);
    setConnectTargetHost("local");
    setConnectOrgConnId("");
    setConnectScope("read_only");
    setConnectOAuthClientId(platform.oauth_client_id ?? "");
    setConnectOAuthAuthorizeUrl(platform.oauth_authorize_url ?? "");
    setOAuthRedirectCopied(false);
    setOAuthCallbackNotice(null);
    setPkceStart(null);
    setPkceCode("");
    setConnectModalError(null);
  };

  const handleCopyOAuthRedirectUri = () => {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(OAUTH_REDIRECT_URI_DISPLAY).catch(() => {});
    }
    setOAuthRedirectCopied(true);
    if (typeof window !== "undefined") {
      window.setTimeout(() => setOAuthRedirectCopied(false), 1800);
    }
  };

  const handleStartOAuthPkce = async () => {
    if (!connectModalPlatform) return;
    const effectiveClientId =
      connectOAuthClientId.trim() || connectModalPlatform.oauth_client_id?.trim() || "";
    const effectiveAuthUrl =
      connectOAuthAuthorizeUrl.trim() || connectModalPlatform.oauth_authorize_url?.trim() || "";
    if (!effectiveClientId || !effectiveAuthUrl) {
      setConnectModalError(t("ux4ConnOAuthMissingCredsErr"));
      return;
    }
    setBusy(true);
    setErrorBanner(null);
    setConnectModalError(null);
    try {
      const res = await dispatch(null, {
        command: "data_connection_connect",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            platform_id: connectModalPlatform.platform_id,
            app_name: connectAppName.trim() || resolvePlatformTitle(connectModalPlatform, lang),
            transport_kind: connectTransport,
            auth_mode: "oauth2_pkce",
            endpoint_url: connectEndpointUrl.trim() || null,
            token_or_secret: null,
            oauth_code: null,
            oauth_state: null,
            oauth_code_verifier: null,
            target_host_id: connectTargetHost,
            container_image: connectContainerImage.trim() || null,
            org_connection_id: null,
            granted_scopes: connectScope,
            oauth_client_id: connectOAuthClientId.trim() || null,
            oauth_authorize_url: connectOAuthAuthorizeUrl.trim() || null,
          },
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        const msg = t("dataConnConnectFailed", { message: res.error?.message ?? "" });
        setConnectModalError(msg);
        setErrorBanner(msg);
        return;
      }
      const d = (res.data ?? {}) as { pkce_start?: OAuthPkceStartRespDto };
      if (d.pkce_start) {
        let authUrl = d.pkce_start.authorize_url;
        if (connectOAuthAuthorizeUrl.trim() || connectOAuthClientId.trim()) {
          try {
            const parsed = new URL(connectOAuthAuthorizeUrl.trim() || d.pkce_start.authorize_url);
            const orig = new URL(d.pkce_start.authorize_url);
            orig.searchParams.forEach((v, k) => {
              if (!parsed.searchParams.has(k)) parsed.searchParams.set(k, v);
            });
            if (connectOAuthClientId.trim()) {
              parsed.searchParams.set("client_id", connectOAuthClientId.trim());
            }
            authUrl = parsed.toString();
          } catch {
            // Keep backend-provided authorize_url if custom URL is incomplete
          }
        }
        const effectiveStart = { ...d.pkce_start, authorize_url: authUrl };
        setPkceStart(effectiveStart);
        setOAuthCallbackNotice(null);
        if (effectiveStart.authorize_url && isTauriRuntime()) {
          void openExternalUrl(effectiveStart.authorize_url).catch(() => {});
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitConnectPlatform = async () => {
    if (!connectModalPlatform) return;
    if (connectTransport === "self_hosted_container") {
      const trimmedImg = connectContainerImage.trim();
      if (!trimmedImg || isUnverifiedPlaceholderImage(trimmedImg)) {
        setConnectModalError(
          t("ux4ConnUnverifiedImageBlockedErr", {
            image: trimmedImg || connectModalPlatform.container_image || "-",
          })
        );
        return;
      }
    }
    const cleanName = connectAppName.trim() || resolvePlatformTitle(connectModalPlatform, lang);
    const envSpecs = resolvePlatformEnvSpecs(connectModalPlatform);
    const useMultiKeyForm =
      connectTransport !== "org_mcp_gateway" &&
      connectAuthMode === "api_key" &&
      envSpecs.length > 1;

    let serializedSecret: string | null = connectSecret.trim() || null;
    if (useMultiKeyForm) {
      const missingKeys: string[] = [];
      const keyValuesMap: Record<string, string> = {};
      for (const spec of envSpecs) {
        const val = (connectEnvValues[spec.name] ?? "").trim();
        if (spec.required !== false && !val) {
          missingKeys.push(spec.name);
        }
        if (val) {
          keyValuesMap[spec.name] = val;
        }
      }
      if (missingKeys.length > 0) {
        setConnectModalError(
          t("ux4ConnMissingRequiredKeysErr", { keys: missingKeys.join(", ") })
        );
        return;
      }
      serializedSecret =
        Object.keys(keyValuesMap).length > 0 ? JSON.stringify(keyValuesMap) : null;
    }

    setBusy(true);
    setErrorBanner(null);
    setConnectModalError(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "data_connection_connect",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            platform_id: connectModalPlatform.platform_id,
            app_name: cleanName,
            transport_kind: connectTransport,
            auth_mode: connectAuthMode,
            endpoint_url: connectEndpointUrl.trim() || null,
            token_or_secret: serializedSecret,
            oauth_code: connectAuthMode === "oauth2_pkce" ? pkceCode.trim() || null : null,
            oauth_state: connectAuthMode === "oauth2_pkce" ? pkceStart?.state ?? null : null,
            oauth_code_verifier: null,
            target_host_id:
              connectTransport === "self_hosted_container" ? connectTargetHost : null,
            container_image:
              connectTransport === "self_hosted_container"
                ? connectContainerImage.trim() || null
                : null,
            org_connection_id:
              connectTransport === "org_mcp_gateway" || connectAuthMode === "org_gateway"
                ? connectOrgConnId.trim() || null
                : null,
            granted_scopes: connectScope,
            oauth_client_id: connectOAuthClientId.trim() || null,
            oauth_authorize_url: connectOAuthAuthorizeUrl.trim() || null,
          },
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        const msg = t("dataConnConnectFailed", { message: res.error?.message ?? "" });
        setConnectModalError(msg);
        setErrorBanner(msg);
        return;
      }
      const d = (res.data ?? {}) as {
        pkce_start?: OAuthPkceStartRespDto;
        status?: string;
        application?: { app_id?: string };
        app_id?: string;
      };
      if (d.status === "awaiting_oauth_callback" && d.pkce_start) {
        setPkceStart(d.pkce_start);
        return;
      }
      const createdAppId = d.application?.app_id ?? d.app_id ?? null;
      setConnectModalError(null);
      setConnectModalPlatform(null);
      setNoticeBanner({
        summary: t("dataConnConnectOk", { name: cleanName }),
        appId: createdAppId,
      });
      if (createdAppId) {
        setHighlightedAppId(createdAppId);
      }
      await Promise.all([loadApps(), loadDataConnectionGrants()]);
      if (createdAppId && typeof window !== "undefined" && typeof document !== "undefined") {
        window.setTimeout(() => {
          document
            .querySelector(`[data-testid="fade-app-card-${createdAppId}"]`)
            ?.scrollIntoView({ behavior: "smooth", block: "center" });
        }, 80);
      }
    } finally {
      setBusy(false);
    }
  };

  const grantAgentChoices = useMemo(
    () =>
      mergeRegisteredAgents(
        detectedAgents.map((a) => ({ id: a.id, name: a.label, detected: true }))
      ),
    [detectedAgents]
  );

  const loadGrantSubjectInventories = useCallback(async () => {
    if (!isTauriRuntime() && !hasUiBridge()) return;
    const [projRes, wfRes] = await Promise.all([
      projects.length > 0
        ? Promise.resolve(null)
        : dispatch(null, { command: "project_list" }).catch(() => null),
      dispatch(null, {
        command: "workflow_list",
        params: { workspace_id: activeWorkspace.workspace_id },
      } as unknown as Parameters<typeof dispatch>[1]).catch(() => null),
    ]);
    if (projRes?.ok && projRes.data && typeof projRes.data === "object") {
      const list = (projRes.data as { projects?: IndexedProjectDto[] }).projects;
      if (Array.isArray(list)) {
        setGrantProjects(list);
      }
    }
    if (wfRes?.ok && wfRes.data && typeof wfRes.data === "object") {
      const wfs = (
        wfRes.data as { workflows?: Array<{ workflow_id?: string; name?: string }> }
      ).workflows;
      if (Array.isArray(wfs)) {
        setGrantWorkflows(
          wfs
            .filter((w) => typeof w.workflow_id === "string" && w.workflow_id.trim())
            .map((w) => ({
              workflow_id: w.workflow_id!.trim(),
              name: (w.name ?? w.workflow_id!).trim(),
            }))
        );
      }
    }
  }, [activeWorkspace.workspace_id, projects.length]);

  const openGrantModal = (app: TypedFadeApplicationDto) => {
    setGrantModalApp(app);
    setGrantSubjectType("agent");
    setGrantSubjectId("claude-code");
    setGrantSubjectCustomMode(false);
    const appScope =
      app.data_connection_spec?.granted_scopes === "read_write" ? "read_write" : "read_only";
    setGrantAccessMode(appScope === "read_only" ? "read_only" : "read_only");
    setGrantSelectedTools([]);
    setGrantAllowedTools("");
    setGrantModalError(null);
    void loadDataConnectionGrants();
    void loadGrantSubjectInventories();
  };

  const handleGrantSubjectTypeChange = (nextType: "agent" | "project" | "workflow") => {
    setGrantSubjectType(nextType);
    if (nextType === "agent") {
      setGrantSubjectCustomMode(false);
      setGrantSubjectId(
        grantAgentChoices.some((a) => a.id === "claude-code")
          ? "claude-code"
          : grantAgentChoices[0]?.id ?? "claude-code"
      );
      return;
    }
    if (nextType === "project") {
      const avail = grantProjects.length > 0 ? grantProjects : projects;
      if (avail.length > 0) {
        setGrantSubjectCustomMode(false);
        setGrantSubjectId(avail[0].project_id);
      } else {
        setGrantSubjectCustomMode(true);
        setGrantSubjectId("");
      }
      return;
    }
    if (grantWorkflows.length > 0) {
      setGrantSubjectCustomMode(false);
      setGrantSubjectId(grantWorkflows[0].workflow_id);
    } else {
      setGrantSubjectCustomMode(true);
      setGrantSubjectId("");
    }
  };

  const handleSubmitDataConnectionGrant = async () => {
    if (!grantModalApp) return;
    const cleanSubjectId = grantSubjectId.trim();
    if (!cleanSubjectId) {
      setGrantModalError(
        t("dataConnGrantFailed", { message: t("dataConnGrantSubjectIdLabel") })
      );
      return;
    }
    setBusy(true);
    setErrorBanner(null);
    setGrantModalError(null);
    setNoticeBanner(null);
    try {
      const manualTools = grantAllowedTools
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedTools = Array.from(new Set([...grantSelectedTools, ...manualTools]));
      const res = await dispatch(null, {
        command: "data_connection_grant",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            app_id: grantModalApp.app_id,
            subject_type: grantSubjectType,
            subject_id: cleanSubjectId,
            access_mode: grantAccessMode,
            allowed_tools: allowedTools,
          },
        },
      });
      if (!res.ok) {
        const msg = t("dataConnGrantFailed", { message: res.error?.message ?? "" });
        setGrantModalError(msg);
        setErrorBanner(msg);
        return;
      }
      setGrantModalError(null);
      setNoticeBanner({
        summary: t("dataConnGrantOk", {
          subjectType: grantSubjectType,
          subjectId: cleanSubjectId,
          accessMode: grantAccessMode,
        }),
        appId: grantModalApp.app_id,
      });
      await loadDataConnectionGrants();
      setGrantModalApp(null);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeDataConnectionGrant = async (grant: DataConnectionGrantRecordDto) => {
    setRevokingGrantId(grant.grant_id);
    setGrantModalError(null);
    setErrorBanner(null);
    try {
      const res = await dataConnectionGrantRevoke({
        workspaceId: activeWorkspace.workspace_id,
        grantId: grant.grant_id,
      });
      if (!res.ok) {
        const msg = formatHumanErrorText(res.error, lang);
        setGrantModalError(msg);
        setErrorBanner(msg);
        return;
      }
      setNoticeBanner({
        summary: t("ux4ConnGrantRevokedOkMsg", { subjectId: grant.subject_id }),
        appId: grant.app_id,
      });
      await loadDataConnectionGrants();
    } finally {
      setRevokingGrantId(null);
    }
  };

  const connectedAppsByPlatform = useMemo(() => {
    const map: Record<string, TypedFadeApplicationDto[]> = {};
    for (const app of apps) {
      if (resolveAppType(app) !== "data_connection") continue;
      const pid = (app.data_connection_spec?.platform_id ?? "").trim().toLowerCase();
      if (!pid) continue;
      if (!map[pid]) map[pid] = [];
      map[pid].push(app);
    }
    return map;
  }, [apps]);

  const scrollToConnectedAppCard = (appId: string) => {
    setHighlightedAppId(appId);
    if (typeof document !== "undefined") {
      document
        .querySelector(`[data-testid="fade-app-card-${appId}"]`)
        ?.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  };

  const handleRequestDisconnectDataConnection = (app: TypedFadeApplicationDto) => {
    const label = app.name || app.envelope.display_name || app.app_id;
    setPendingRisk({
      risk: "medium",
      title: t("ux4ConnDisconnectTitle"),
      summary: t("ux4ConnDisconnectSummary", { name: label }),
      impacts: [
        { label: t("fadeAppImpactAppLabel"), value: `${label} (${app.app_id})` },
        {
          label: t("fadeAppDataPlatformLabel"),
          value: app.data_connection_spec?.platform_id ?? "-",
        },
      ],
      confirmLabel: t("ux4ConnDisconnectBtn"),
      run: () => executeDeployAction("uninstall", app.app_id, undefined, undefined, undefined),
    });
  };

  const filteredMcpPlatforms = mcpPlatforms.filter((p) => {
    if (mcpRegionFilter !== "all" && p.region !== mcpRegionFilter) return false;
    const platCat =
      p.category && p.category.trim() ? p.category.trim() : inferConnectorCategory(p.platform_id);
    if (mcpCategoryFilter !== "all" && platCat !== mcpCategoryFilter) return false;
    const kw = mcpSearch.trim().toLowerCase();
    if (!kw) return true;
    return (
      p.platform_id.toLowerCase().includes(kw) ||
      p.display_name.toLowerCase().includes(kw) ||
      (p.title ?? "").toLowerCase().includes(kw) ||
      (p.title_en ?? "").toLowerCase().includes(kw) ||
      (p.summary ?? "").toLowerCase().includes(kw) ||
      platCat.toLowerCase().includes(kw) ||
      (p.tags ?? []).some((tag) => tag.toLowerCase().includes(kw)) ||
      p.capabilities.some((c) => c.toLowerCase().includes(kw))
    );
  });

  const cnMcpCount = mcpPlatforms.filter((p) => p.region === "cn").length;
  const globalMcpCount = mcpPlatforms.filter((p) => p.region === "global").length;
  const categoryCounts = Object.fromEntries(
    CONNECTOR_BUSINESS_CATEGORIES.map((cat) => [
      cat.id,
      mcpPlatforms.filter((p) => {
        if (mcpRegionFilter !== "all" && p.region !== mcpRegionFilter) return false;
        const platCat =
          p.category && p.category.trim()
            ? p.category.trim()
            : inferConnectorCategory(p.platform_id);
        return platCat === cat.id;
      }).length,
    ])
  ) as Record<ConnectorBusinessCategoryId, number>;

  const templateOptions =
    catalogTemplates.length > 0
      ? catalogTemplates.map((c) => {
          const shortSummary = c.entry.summary ? ` — ${c.entry.summary.slice(0, 44)}` : "";
          return {
            id: c.entry.template_id,
            label: `${c.entry.name} v${c.entry.version}${shortSummary}`,
          };
        })
      : [
          {
            id: templateId,
            label: selectedPrefillMeta?.name
              ? `${selectedPrefillMeta.name}${selectedPrefillMeta.version ? ` v${selectedPrefillMeta.version}` : ""}`
              : templateId,
          },
        ];

  const appSearchKw = appSearch.trim().toLowerCase();
  const filteredApps = apps.filter((app) => {
    if (typeFilter !== "all" && resolveAppType(app) !== typeFilter) return false;
    if (!appSearchKw) return true;
    return (
      (app.name || "").toLowerCase().includes(appSearchKw) ||
      (app.envelope.display_name || "").toLowerCase().includes(appSearchKw) ||
      app.app_id.toLowerCase().includes(appSearchKw) ||
      (app.source_template_id ?? "").toLowerCase().includes(appSearchKw) ||
      (app.data_connection_spec?.platform_id ?? "").toLowerCase().includes(appSearchKw) ||
      (app.shortcut_spec?.target ?? "").toLowerCase().includes(appSearchKw)
    );
  });
  const typeCounts: Record<AppTypeFilter, number> = {
    all: apps.length,
    container_service: apps.filter((a) => resolveAppType(a) === "container_service").length,
    shortcut: apps.filter((a) => resolveAppType(a) === "shortcut").length,
    data_connection: apps.filter((a) => resolveAppType(a) === "data_connection").length,
    project_output: apps.filter((a) => resolveAppType(a) === "project_output").length,
  };

  return (
    <div data-testid="fade-apps-workbench" className="space-y-4">
      {simMode.enabled && (
        <div
          data-testid="fade-apps-sim-mode-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border-2 border-amber-400 bg-amber-50 px-4 py-2 text-xs text-amber-950"
        >
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            <span className="rounded bg-amber-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
              {t("simModeBadge")}
            </span>
            <span>{t("simModeBannerText")}</span>
          </div>
          {simMode.mock_service_url && (
            <span className="font-mono text-[11px] text-amber-900">
              {simMode.mock_service_url}
            </span>
          )}
        </div>
      )}

      {!connectorsOnly && (
      <Panel>
        <PanelHeader
          title={t("fadeAppsTitle")}
          desc={t("fadeAppsSubtitle")}
          action={
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-apps-dc-catalog-toggle-btn"
                onClick={() => setDcCatalogOpen((prev) => !prev)}
              >
                <Database className="h-3.5 w-3.5" />
                <span>{t("dataConnConnectBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-apps-register-typed-toggle-btn"
                onClick={() => setDrawerOpen((prev) => !prev)}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("fadeAppRegisterTypedBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="space-y-3 px-4 py-4">
          <div className="text-xs font-semibold text-ink-800">{t("fadeAppsDirectInstallTitle")}</div>
          <div className="grid gap-2.5 md:grid-cols-5">
            <select
              data-testid="fade-apps-template-select"
              aria-label={t("fadeAppsDirectInstallTitle")}
              value={templateId}
              onChange={(e) => {
                const nextId = e.target.value;
                setTemplateId(nextId);
                if (!appNameTouched) {
                  const matched = catalogTemplates.find((c) => c.entry.template_id === nextId);
                  if (matched?.entry.name) {
                    setAppName(matched.entry.name);
                  }
                }
              }}
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            >
              {templateOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
            <input
              data-testid="fade-apps-name-input"
              type="text"
              value={appName}
              onChange={(e) => {
                setAppName(e.target.value);
                setAppNameTouched(true);
              }}
              placeholder={
                selected?.entry.name
                  ? t("fadeAppExamplePlaceholder", { name: selected.entry.name })
                  : t("fadeAppsNamePlaceholder")
              }
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
            <select
              data-testid="fade-apps-host-input"
              aria-label={t("fadeAppsTarget")}
              value={installHost}
              disabled={busy}
              onChange={(e) => setInstallHost(e.target.value)}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            >
              {hostOptions(installHost)}
            </select>
            <input
              data-testid="fade-apps-port-input"
              type="number"
              value={hostPort}
              onChange={(e) => setHostPort(e.target.value)}
              placeholder={t("fadeAppsPortPlaceholder")}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            />
            <select
              data-testid="fade-apps-driver-select"
              aria-label="Install driver"
              value={installDriver}
              disabled
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              <option value={installDriver}>{installDriver}</option>
            </select>
          </div>
          {targetsUnavailable && <p role="status" className="text-xs text-ink-700">{t("fadeAppsNoTargets")}</p>}
          {backups.some((backup) => backup.format_version === 1) && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <label>{t("fadeAppsRestoreBtn")} · {t("fadeAppsTarget")}
                <select data-testid="fade-apps-restore-host" disabled={busy} value={restoreHost}
                  className="ml-2 rounded-lg border border-ink-200 px-2 py-1.5"
                  onChange={(event) => setRestoreHost(event.target.value)}>
                  {hostOptions(restoreHost)}
                </select>
              </label>
              <label>{t("fadeAppsRestorePort")}
                <input data-testid="fade-apps-restore-port" type="number" min={1} max={65535}
                  className="ml-2 rounded-lg border border-ink-200 px-2 py-1.5"
                  disabled={busy} value={restorePort} onChange={(event) => setRestorePort(event.target.value)} />
              </label>
            </div>
          )}
          <div
            data-testid="fade-apps-install-summary"
            className="space-y-2 rounded-xl border border-ink-100 bg-ink-50/60 px-3 py-2.5 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5 text-ink-700">
                <div className="flex flex-wrap items-center gap-2 font-medium text-ink-900">
                  <span>
                    {t("fadeAppInstallSummaryPrefix")}
                    {derivedAppName || t("fadeAppUnnamedApp")}
                  </span>
                  <Badge
                    tone={
                      selectedTemplateTier === "T4" || selectedTemplateTier === "T3"
                        ? "good"
                        : selectedTemplateTier === "T2"
                          ? "warn"
                          : "neutral"
                    }
                  >
                    {formatMaturityHumanLabel(selectedTemplateTier, lang)}
                  </Badge>
                </div>
                <div className="text-[11px] text-ink-600">
                  {t("fadeAppInstallSummaryDetail", {
                    template:
                      selected?.entry.name ??
                      selectedPrefillMeta?.name ??
                      t("fadeAppPendingCatalog"),
                    version: selected?.entry.version ? ` v${selected.entry.version}` : "",
                    host: installHost === "local" ? t("fadeAppLocalDockerLabel") : installHost,
                    port: hostPort || "-",
                  })}
                </div>
                {selected?.entry.summary && (
                  <div className="text-[11px] text-ink-500">{selected.entry.summary}</div>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {selectedTemplateTier === "T2" && (
                  <label className="inline-flex items-center gap-1.5 text-xs text-ink-700">
                    <input type="checkbox" checked={trialConfirmed} onChange={(e) => setTrialConfirmed(e.target.checked)} />
                    <span>{t("fadeAppsTryUnverified")}</span>
                  </label>
                )}
                <Button
                  size="sm"
                  data-testid="fade-apps-direct-install-btn"
                  disabled={busy || !canInstall}
                  onClick={() => void handleDirectInstall()}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t("fadeAppsDirectInstallBtn")}</span>
                </Button>
              </div>
            </div>
            <details
              data-testid="fade-apps-tech-details"
              className="border-t border-ink-200/70 pt-1.5 text-[11px] text-ink-500"
            >
              <summary className="cursor-pointer select-none text-ink-600 hover:text-ink-900">
                {t("fadeAppExpandTechDetails")}
              </summary>
              <div className="mt-1 font-mono text-[10px] text-ink-500">
                {`template_id=${templateId} · workspace=${activeWorkspace.workspace_id} · tier=${selectedTemplateTier}${selected?.executor_kind ? ` · executor=${selected.executor_kind}` : ""}`}
              </div>
            </details>
          </div>
        </div>
      </Panel>
      )}

      {!connectorsOnly && drawerOpen && (
        <Panel data-testid="fade-apps-register-drawer">
          <PanelHeader
            title={t("fadeAppCreateDrawerTitle")}
            action={
              <Button size="sm" variant="secondary" onClick={() => setDrawerOpen(false)}>
                <span>{t("close")}</span>
              </Button>
            }
          />
          <div className="space-y-3 px-4 py-4 text-xs">
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                data-testid="fade-apps-drawer-type-shortcut"
                variant={registerType === "shortcut" ? "primary" : "secondary"}
                onClick={() => setRegisterType("shortcut")}
              >
                <Link2 className="h-3.5 w-3.5" />
                <span>{t("fadeAppTypeShortcut")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="fade-apps-drawer-type-data-connection"
                variant={registerType === "data_connection" ? "primary" : "secondary"}
                onClick={() => setRegisterType("data_connection")}
              >
                <Database className="h-3.5 w-3.5" />
                <span>{t("fadeAppTypeDataConnection")}</span>
              </Button>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <Field label={t("fadeAppsNamePlaceholder")}>
                <input
                  data-testid="fade-apps-typed-name-input"
                  type="text"
                  value={regAppName}
                  onChange={(e) => setRegAppName(e.target.value)}
                  placeholder={t("fadeAppsNamePlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>

              {registerType === "shortcut" ? (
                <>
                  <Field label={t("fadeAppShortcutTargetKindLabel")}>
                    <select
                      data-testid="fade-apps-shortcut-kind-select"
                      value={shortcutTargetKind}
                      onChange={(e) =>
                        setShortcutTargetKind(
                          e.target.value as "local_binary" | "external_url" | "system_app"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="external_url">external_url</option>
                      <option value="local_binary">local_binary</option>
                      <option value="system_app">system_app</option>
                    </select>
                  </Field>
                  <Field label={t("fadeAppShortcutTargetLabel")}>
                    <input
                      data-testid="fade-apps-shortcut-target-input"
                      type="text"
                      value={shortcutTarget}
                      onChange={(e) => setShortcutTarget(e.target.value)}
                      placeholder="https://... or /Applications/..."
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label={t("fadeAppShortcutArgsLabel")}>
                    <input
                      data-testid="fade-apps-shortcut-args-input"
                      type="text"
                      value={shortcutArgs}
                      onChange={(e) => setShortcutArgs(e.target.value)}
                      placeholder="--profile work"
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </>
              ) : (
                <>
                  <Field label={t("fadeAppDataPlatformLabel")}>
                    {mcpPlatforms.length > 0 ? (
                      <select
                        data-testid="fade-apps-dc-platform-input"
                        value={dcPlatformId}
                        onChange={(e) => {
                          const pid = e.target.value;
                          setDcPlatformId(pid);
                          const match = mcpPlatforms.find((p) => p.platform_id === pid);
                          if (match) {
                            setDcEndpointUrl(match.remote_mcp_url ?? "");
                            setDcTransportKind(resolveDefaultConnectorTransport(match));
                          }
                        }}
                        className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                      >
                        {mcpPlatforms.map((p) => (
                          <option key={p.platform_id} value={p.platform_id}>
                            {p.display_name} ({p.platform_id} · {p.region})
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        data-testid="fade-apps-dc-platform-input"
                        type="text"
                        value={dcPlatformId}
                        onChange={(e) => setDcPlatformId(e.target.value)}
                        placeholder="github / feishu / notion"
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    )}
                  </Field>
                  <Field label={t("fadeAppDataTransportLabel")}>
                    <select
                      data-testid="fade-apps-dc-transport-select"
                      value={dcTransportKind}
                      onChange={(e) =>
                        setDcTransportKind(
                          e.target.value as
                            | "official_remote_http"
                            | "self_hosted_container"
                            | "org_mcp_gateway"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="official_remote_http">official_remote_http</option>
                      <option value="self_hosted_container">self_hosted_container</option>
                      <option value="org_mcp_gateway">org_mcp_gateway</option>
                    </select>
                  </Field>
                  <Field label={t("fadeAppDataAuthModeLabel")}>
                    <select
                      data-testid="fade-apps-dc-auth-select"
                      value={dcAuthMode}
                      onChange={(e) =>
                        setDcAuthMode(
                          e.target.value as
                            | "oauth2_pkce"
                            | "bearer_token"
                            | "api_key"
                            | "org_gateway"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="bearer_token">bearer_token</option>
                      <option value="oauth2_pkce">oauth2_pkce</option>
                      <option value="api_key">api_key</option>
                      <option value="org_gateway">org_gateway</option>
                    </select>
                  </Field>
                  <Field label="Scope">
                    <select
                      data-testid="fade-apps-dc-scope-select"
                      value={dcGrantedScopes}
                      onChange={(e) =>
                        setDcGrantedScopes(e.target.value as "read_only" | "read_write")
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="read_only">{t("fadeAppDataScopeReadOnly")}</option>
                      <option value="read_write">{t("fadeAppDataScopeReadWrite")}</option>
                    </select>
                  </Field>
                  <Field label="Source">
                    <select
                      data-testid="fade-apps-dc-source-select"
                      value={dcSourceScope}
                      onChange={(e) =>
                        setDcSourceScope(e.target.value as "personal" | "org_gateway")
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="personal">{t("fadeAppSourcePersonalBadge")}</option>
                      <option value="org_gateway">{t("fadeAppSourceOrgGatewayBadge")}</option>
                    </select>
                  </Field>
                  <Field label="Credential Ref">
                    <input
                      data-testid="fade-apps-dc-cred-input"
                      type="text"
                      value={dcCredentialRef}
                      onChange={(e) => setDcCredentialRef(e.target.value)}
                      placeholder="vault://mcp/github"
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label="Endpoint URL">
                    <input
                      data-testid="fade-apps-dc-endpoint-input"
                      type="text"
                      value={dcEndpointUrl}
                      onChange={(e) => setDcEndpointUrl(e.target.value)}
                      placeholder="https://mcp.example.com/sse"
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              {registerType === "shortcut" && editingAppId ? (
                <div className="flex items-center gap-2">
                  <Badge tone="warn">
                    {t("fadeAppShortcutEditingBadge", { id: editingAppId })}
                  </Badge>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      setEditingAppId(null);
                      setRegAppName("");
                      setShortcutTarget("");
                      setShortcutArgs("");
                    }}
                  >
                    <span>{t("fadeAppShortcutCancelEditBtn")}</span>
                  </Button>
                </div>
              ) : (
                <span />
              )}
              <div className="flex justify-end gap-2">
                {registerType === "data_connection" && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      const matched = mcpPlatforms.find((p) => p.platform_id === dcPlatformId);
                      if (matched) {
                        openConnectPlatformModal(matched);
                      } else {
                        setDcCatalogOpen(true);
                      }
                    }}
                  >
                    <Database className="h-3.5 w-3.5" />
                    <span>{t("dataConnConnectBtn")}</span>
                  </Button>
                )}
                <Button
                  size="sm"
                  data-testid="fade-apps-register-typed-submit-btn"
                  disabled={busy}
                  onClick={() => void handleRegisterTypedApp()}
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t("fadeAppRegisterTypedBtn")}</span>
                </Button>
              </div>
            </div>
          </div>
        </Panel>
      )}

      {(dcCatalogOpen || typeFilter === "data_connection") && (
        <Panel data-testid="data-connections-catalog-panel">
          <PanelHeader
            title={t("dataConnCatalogTitle")}
            desc={t("dataConnCatalogSubtitle")}
            action={
              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  size="sm"
                  data-testid="dc-region-all"
                  variant={mcpRegionFilter === "all" ? "primary" : "secondary"}
                  onClick={() => setMcpRegionFilter("all")}
                >
                  <span>{`${t("dataConnRegionAll")} (${mcpPlatforms.length})`}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="dc-region-cn"
                  variant={mcpRegionFilter === "cn" ? "primary" : "secondary"}
                  onClick={() => setMcpRegionFilter("cn")}
                >
                  <span>{`${t("dataConnRegionCn")} (${cnMcpCount})`}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="dc-region-global"
                  variant={mcpRegionFilter === "global" ? "primary" : "secondary"}
                  onClick={() => setMcpRegionFilter("global")}
                >
                  <span>{`${t("dataConnRegionGlobal")} (${globalMcpCount})`}</span>
                </Button>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-ink-400" />
                  <input
                    type="text"
                    data-testid="dc-platform-search-input"
                    aria-label={t("v2SearchPlaceholder")}
                    value={mcpSearch}
                    onChange={(e) => setMcpSearch(e.target.value)}
                    placeholder={t("v2SearchPlaceholder")}
                    className="w-40 rounded-lg border border-ink-200 py-1 pl-7 pr-2.5 text-xs"
                  />
                </div>
              </div>
            }
          />
          <div
            data-testid="mcp-vs-connector-guide"
            className="flex flex-wrap items-center justify-between gap-2.5 border-b border-indigo-100 bg-indigo-50/70 px-4 py-2.5 text-xs text-indigo-950"
          >
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5 font-semibold text-indigo-950">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-indigo-700" />
                <span>{t("ux4ConnBannerTitle")}</span>
              </div>
              <p className="text-[11px] leading-relaxed text-indigo-900/90">
                {t("ux4ConnBannerBody")}
              </p>
            </div>
            <Button
              size="sm"
              variant="secondary"
              data-testid="mcp-vs-connector-goto-mcp-btn"
              onClick={() => navigateGlobalView("mcp")}
            >
              <Plug className="h-3.5 w-3.5" />
              <span>{t("ux4ConnBannerGotoMcpBtn")}</span>
            </Button>
          </div>
          <div
            data-testid="dc-category-filter-bar"
            className="flex flex-wrap items-center gap-1.5 border-b border-ink-100 bg-ink-50/50 px-4 py-2.5 text-xs"
          >
            <button
              type="button"
              data-testid="dc-cat-filter-all"
              aria-pressed={mcpCategoryFilter === "all"}
              onClick={() => setMcpCategoryFilter("all")}
              className={`rounded-full px-3 py-1 text-[11px] font-medium transition ${
                mcpCategoryFilter === "all"
                  ? "bg-ink-900 text-white"
                  : "border border-ink-200 bg-white text-ink-700 hover:bg-ink-100"
              }`}
            >
              {t("dcCatAll")}
            </button>
            {CONNECTOR_BUSINESS_CATEGORIES.map((cat) => (
              <button
                key={cat.id}
                type="button"
                data-testid={`dc-cat-filter-${cat.id}`}
                aria-pressed={mcpCategoryFilter === cat.id}
                onClick={() => setMcpCategoryFilter(cat.id)}
                className={`rounded-full px-3 py-1 text-[11px] font-medium transition ${
                  mcpCategoryFilter === cat.id
                    ? "bg-ink-900 text-white"
                    : "border border-ink-200 bg-white text-ink-700 hover:bg-ink-100"
                }`}
              >
                {`${t(cat.labelKey)}${categoryCounts[cat.id] > 0 ? ` (${categoryCounts[cat.id]})` : ""}`}
              </button>
            ))}
          </div>
          <div className="grid gap-3 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
            {filteredMcpPlatforms.map((plat) => {
              const isRemoteHttp = plat.transport_priority === "official_remote_http";
              const platTitle = resolvePlatformTitle(plat, lang);
              const platSummary = resolvePlatformSummary(plat, lang, t);
              const catLabelKey = resolveConnectorCategoryLabelKey(plat);
              const connectedList =
                connectedAppsByPlatform[plat.platform_id.toLowerCase()] ?? [];
              const connectedCount = connectedList.length;
              const isUnverifiedContainer =
                plat.transport_priority === "self_hosted_container" &&
                !hasVerifiedContainerImage(plat);
              return (
                <div
                  key={plat.platform_id}
                  data-testid={`dc-platform-card-${plat.platform_id}`}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-ink-200 bg-white p-3.5 text-xs transition hover:border-ink-300"
                >
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="truncate font-semibold text-ink-900">{platTitle}</div>
                        <div className="font-mono text-[10px] text-ink-500">
                          {`${plat.platform_id} · ${plat.region.toUpperCase()}`}
                        </div>
                      </div>
                      {connectedCount > 0 && (
                        <span
                          data-testid={`dc-platform-connected-badge-${plat.platform_id}`}
                          className="shrink-0"
                        >
                          <Badge tone="good">
                            {t("ux4ConnConnectedBadge", { count: connectedCount })}
                          </Badge>
                        </span>
                      )}
                    </div>
                    <p className="line-clamp-2 text-[11px] leading-relaxed text-ink-600">
                      {platSummary}
                    </p>
                    <div className="flex flex-wrap gap-1">
                      <Badge tone="neutral">{t(catLabelKey)}</Badge>
                      <Badge tone={isRemoteHttp ? "good" : "neutral"}>
                        {isRemoteHttp
                          ? t("dataConnTransportRemoteHttp")
                          : t("dataConnTransportContainer")}
                      </Badge>
                      <Badge tone="accent">
                        {plat.auth_kind === "oauth2_pkce"
                          ? t("dataConnAuthOAuthPkce")
                          : plat.auth_kind === "bearer_token"
                            ? t("dataConnAuthBearerToken")
                            : t("dataConnAuthApiKey")}
                      </Badge>
                      {isUnverifiedContainer && (
                        <span data-testid={`dc-platform-unverified-img-badge-${plat.platform_id}`}>
                          <Badge tone="warn">{t("ux4ConnUnverifiedImageBadge")}</Badge>
                        </span>
                      )}
                    </div>
                    {plat.capabilities.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {plat.capabilities.slice(0, 4).map((cap) => (
                          <span
                            key={cap}
                            className="rounded bg-ink-100 px-1.5 py-0.5 font-mono text-[10px] text-ink-600"
                          >
                            {cap}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 border-t border-ink-100 pt-2.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`dc-platform-detail-btn-${plat.platform_id}`}
                      onClick={() => setDetailModalPlatform(plat)}
                      className="flex-1 justify-center"
                    >
                      <BookOpen className="h-3.5 w-3.5" />
                      <span>{t("ux4ConnViewGuideBtn")}</span>
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      data-testid={`connector-feedback-btn-${plat.platform_id}`}
                      onClick={() =>
                        setFeedbackDrawerPayload({
                          kind: "connector",
                          data: {
                            platform_id: plat.platform_id,
                            display_name: platTitle,
                            title_en: plat.title_en,
                            region: plat.region,
                            category: plat.category,
                            transport_priority: plat.transport_priority,
                            auth_kind: plat.auth_kind,
                            remote_mcp_url: plat.remote_mcp_url ?? null,
                            capabilities: plat.capabilities,
                            summary: platSummary,
                            description_md: plat.description_md,
                            docs_url: plat.docs_url ?? null,
                          },
                        })
                      }
                    >
                      <MessageSquarePlus className="h-3.5 w-3.5" />
                      <span>{t("tplFeedbackTriggerBtn")}</span>
                    </Button>
                    {connectedCount > 0 ? (
                      <>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`dc-platform-manage-${plat.platform_id}`}
                          onClick={() => scrollToConnectedAppCard(connectedList[0].app_id)}
                          className="flex-1 justify-center"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          <span>{t("ux4ConnManageBtn", { count: connectedCount })}</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          data-testid={`dc-platform-connect-${plat.platform_id}`}
                          disabled={busy}
                          title={t("ux4ConnAddAnotherBtn")}
                          onClick={() => openConnectPlatformModal(plat)}
                        >
                          <Plus className="h-3.5 w-3.5" />
                          <span>{t("ux4ConnAddAnotherBtn")}</span>
                        </Button>
                      </>
                    ) : (
                      <Button
                        size="sm"
                        variant="primary"
                        data-testid={`dc-platform-connect-${plat.platform_id}`}
                        disabled={busy}
                        onClick={() => openConnectPlatformModal(plat)}
                        className="flex-1 justify-center"
                      >
                        <Database className="h-3.5 w-3.5" />
                        <span>{t("ux4ConnConfigureBtn")}</span>
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        {!connectorsOnly && (
        <div
          data-testid="fade-apps-type-filter-tabs"
          className="flex flex-wrap gap-1.5"
        >
          {(
            [
              ["all", "fadeAppTypeAll"],
              ["container_service", "fadeAppTypeContainerService"],
              ["shortcut", "fadeAppTypeShortcut"],
              ["data_connection", "fadeAppTypeDataConnection"],
              ["project_output", "fadeAppTypeProjectOutput"],
            ] as const
          ).map(([filterKey, labelKey]) => (
            <Button
              key={filterKey}
              size="sm"
              data-testid={`fade-apps-filter-${filterKey}`}
              variant={typeFilter === filterKey ? "primary" : "secondary"}
              onClick={() => setTypeFilter(filterKey)}
            >
              <span>
                {t(labelKey)} ({typeCounts[filterKey]})
              </span>
            </Button>
          ))}
        </div>

        )}

        {/* C03: Dedicated installed-application search box (distinct from MCP catalog search) */}
        <div className="relative min-w-[210px]">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
          <input
            type="text"
            data-testid="fade-apps-search-input"
            aria-label={t("fadeAppSearchInstalledPlaceholder")}
            value={appSearch}
            onChange={(e) => setAppSearch(e.target.value)}
            placeholder={t("fadeAppSearchInstalledPlaceholder")}
            className="w-full rounded-lg border border-ink-200 bg-white py-1.5 pl-8 pr-3 text-xs"
          />
        </div>
      </div>

      {/* U08: Real detected Agent selector for application maintenance ops */}
      <div
        data-testid="fade-apps-ops-agent-bar"
        className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-white px-3.5 py-2 text-xs"
      >
        <div className="flex flex-wrap items-center gap-2 text-ink-700">
          <Bot className="h-3.5 w-3.5 text-accent" />
          <span className="font-medium">
            {t("fadeAppOpsAgentLabel")}
          </span>
          {detectedAgents.length > 0 ? (
            <select
              data-testid="fade-apps-ops-agent-select"
              aria-label={t("fadeAppOpsAgentLabel")}
              value={opsTodoOnly ? "__todo_only__" : selectedOpsAgentId}
              onChange={(e) => {
                if (e.target.value === "__todo_only__") {
                  setOpsTodoOnly(true);
                } else {
                  setOpsTodoOnly(false);
                  setSelectedOpsAgentId(e.target.value);
                }
              }}
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
            >
              {detectedAgents.map((ag) => (
                <option key={ag.id} value={ag.id}>
                  {ag.label} ({ag.id})
                </option>
              ))}
              <option value="__todo_only__">
                {t("fadeAppOpsTodoOnlyOpt")}
              </option>
            </select>
          ) : (
            <span className="text-[11px] text-ink-500">
              {t("fadeAppNoAgentTodoModeHint")}
            </span>
          )}
        </div>
        {detectedAgents.length === 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant="secondary"
              data-testid="fade-apps-connect-agent-btn"
              onClick={() => navigateGlobalView("agents")}
            >
              <span>{t("fadeAppConnectAgentBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant={opsTodoOnly ? "primary" : "ghost"}
              data-testid="fade-apps-todo-only-btn"
              onClick={() => setOpsTodoOnly(true)}
            >
              <span>{t("fadeAppCreateTodoOnlyBtn")}</span>
            </Button>
          </div>
        )}
      </div>

      {errorBanner && (
        <div
          data-testid="fade-apps-error-banner"
          role="alert"
          className="space-y-1 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-900"
        >
          <div className="font-medium">{errorBanner}</div>
          {errorTechnicalDetail && (
            <details className="text-[11px] text-rose-700">
              <summary className="cursor-pointer select-none">
                {t("fadeAppViewTechDiagDetails")}
              </summary>
              <div className="mt-1 break-all font-mono text-[10px]">{errorTechnicalDetail}</div>
            </details>
          )}
        </div>
      )}

      {noticeBanner && (
        <div
          data-testid="fade-apps-notice-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-900"
        >
          <div className="space-y-0.5">
            <div className="font-medium">{noticeBanner.summary}</div>
            {(noticeBanner.deploymentId || noticeBanner.backupId) && (
              <div className="font-mono text-[11px] text-emerald-800">
                {noticeBanner.deploymentId ? `deployment=${noticeBanner.deploymentId}` : ""}
                {noticeBanner.deploymentId && noticeBanner.backupId ? " · " : ""}
                {noticeBanner.backupId ? `backup=${noticeBanner.backupId}` : ""}
              </div>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {noticeBanner.appId && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-apps-banner-view-app"
                onClick={() => {
                  setHighlightedAppId(noticeBanner.appId ?? null);
                  if (typeof document !== "undefined") {
                    document
                      .querySelector(`[data-testid="fade-app-card-${noticeBanner.appId}"]`)
                      ?.scrollIntoView({ behavior: "smooth", block: "center" });
                  }
                }}
              >
                <span>{t("fadeAppBannerViewAppBtn")}</span>
              </Button>
            )}
            {noticeBanner.appId && noticeBanner.deploymentId && (
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-apps-banner-view-logs"
                onClick={() =>
                  void handleDeployAction("probe_health", noticeBanner.appId!, {
                    deploymentId: noticeBanner.deploymentId,
                  })
                }
              >
                <span>{t("fadeAppBannerViewLogsBtn")}</span>
              </Button>
            )}
            <Button
              size="sm"
              variant="secondary"
              data-testid="fade-apps-banner-open-tasks"
              onClick={() => navigateGlobalView("tasks")}
            >
              <span>{t("fadeAppBannerOpenTasksBtn")}</span>
            </Button>
          </div>
        </div>
      )}

      {uninstallPreview && (
        <div
          data-testid="fade-apps-uninstall-preview"
          className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950"
        >
          <div className="font-semibold">{uninstallPreview.impact_summary}</div>
          <div className="font-mono text-[11px]">
            {`retained_project=${uninstallPreview.retained_source_project_id ?? "none"} · retained_volumes=${uninstallPreview.retained_data_volume_ids.join(",") || "none"} · released_ports=${uninstallPreview.host_ports_to_release.join(",") || "none"}`}
          </div>
          <div className="flex gap-2">
            <Button
              size="sm"
              data-testid="fade-apps-confirm-uninstall-btn"
              disabled={busy}
              onClick={() => void handleDeployAction("uninstall", uninstallPreview.app_id)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{t("fadeAppsConfirmUninstallBtn")}</span>
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setUninstallPreview(null)}>
              <span>{t("close")}</span>
            </Button>
          </div>
        </div>
      )}

      {filteredApps.length === 0 ? (
        <Panel>
          <div
            data-testid="fade-apps-empty"
            className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-500"
          >
            <LayoutGrid className="h-4 w-4 text-ink-400" />
            <span>{t("fadeAppsEmpty")}</span>
          </div>
        </Panel>
      ) : (
        <div className="space-y-3">
          {filteredApps.map((app) => {
            const appType = resolveAppType(app);
            const appReleases = releases.filter((r) => r.app_id === app.app_id);
            const appDeployments = deployments.filter((d) => d.app_id === app.app_id);
            const appBackups = backups.filter((b) => b.app_id === app.app_id);
            const latestRel = appReleases[appReleases.length - 1] ?? null;
            const latestBak = [...appBackups].reverse().find((backup) => backup.format_version === 1);
            const isWorkflowCapable = app.workflow_node_capable !== false;
            const caps = resolveAppCapabilities(app, appDeployments, appCapabilities[app.app_id]);
            const selectedDepId =
              selectedDepByApp[app.app_id] ?? (appDeployments.length === 1 ? appDeployments[0].deployment_id : "");
            const needsDepPick = caps.requires_deployment_selection && !selectedDepId;
            const appGrants = grantsByAppId[app.app_id] ?? [];
            const moreOpsExpanded = Boolean(moreOpsOpenByApp[app.app_id]);
            const keepSourceActionsPrimary =
              appType === "project_output" && appDeployments.length === 0;
            const hasMoreOpsItems =
              appType !== "shortcut" &&
              appType !== "data_connection" &&
              Boolean(
                caps.can_backup ||
                  latestBak ||
                  (!keepSourceActionsPrimary &&
                    (caps.can_open_source_project || caps.can_derive_project)) ||
                  appDeployments.length > 0 ||
                  true
              );
            return (
              <Panel
                key={app.app_id}
                className={highlightedAppId === app.app_id ? "ring-2 ring-accent" : ""}
              >
                <div
                  data-testid={`fade-app-card-${app.app_id}`}
                  className="space-y-3 px-4 py-3.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 font-semibold text-ink-900">
                        <span>{app.name || app.envelope.display_name}</span>
                        <span data-testid={`fade-app-type-badge-${app.app_id}`}>
                          <Badge tone="accent">
                            {t(APP_TYPE_LABEL_KEYS[appType])}
                          </Badge>
                        </span>
                        <Badge tone="neutral">{app.origin_kind}</Badge>
                        {isWorkflowCapable && (
                          <span data-testid={`fade-app-workflow-badge-${app.app_id}`}>
                            <Badge tone="good">
                              <span className="inline-flex items-center gap-1">
                                <Workflow className="h-3 w-3" />
                                {t("fadeAppWorkflowNodeCapableBadge")}
                              </span>
                            </Badge>
                          </span>
                        )}
                        {appType === "data_connection" && app.data_connection_spec && (
                          <span data-testid={`fade-app-dc-source-badge-${app.app_id}`}>
                            <Badge
                              tone={
                                app.data_connection_spec.source_scope === "org_gateway" ||
                                app.data_connection_spec.transport_kind === "org_mcp_gateway" ||
                                app.data_connection_spec.auth_mode === "org_gateway"
                                  ? "warn"
                                  : "good"
                              }
                            >
                              {app.data_connection_spec.source_scope === "org_gateway" ||
                              app.data_connection_spec.transport_kind === "org_mcp_gateway" ||
                              app.data_connection_spec.auth_mode === "org_gateway"
                                ? t("dataConnSourceOrgGatewayBadge")
                                : t("dataConnSourcePersonalBadge")}
                            </Badge>
                          </span>
                        )}
                        {appType === "data_connection" && dcProbeByApp[app.app_id] && (
                          <Badge tone={dcProbeByApp[app.app_id].ok ? "good" : "danger"}>
                            {`${dcProbeByApp[app.app_id].status}${
                              dcProbeByApp[app.app_id].latency_ms != null
                                ? ` · ${dcProbeByApp[app.app_id].latency_ms}ms`
                                : ""
                            }${
                              dcProbeByApp[app.app_id].tools_count != null
                                ? ` · tools=${dcProbeByApp[app.app_id].tools_count}`
                                : ""
                            }`}
                          </Badge>
                        )}
                        <span className="font-mono text-[11px] text-ink-500">
                          {app.license_spdx}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-ink-500">
                        {`app_id=${app.app_id} · type=${appType} · releases=${appReleases.length} · backups=${appBackups.length} · source=${String(app.has_source_code)}`}
                        {app.workflow_node_descriptor
                          ? ` · node=${app.workflow_node_descriptor.invocation_kind}`
                          : ""}
                      </div>
                      {appType === "shortcut" && app.shortcut_spec && (
                        <div className="font-mono text-[11px] text-ink-700">
                          {`${app.shortcut_spec.target_kind}: ${app.shortcut_spec.target}${
                            app.shortcut_spec.args?.length
                              ? ` ${app.shortcut_spec.args.join(" ")}`
                              : ""
                          }`}
                        </div>
                      )}
                      {appType === "data_connection" && app.data_connection_spec && (
                        <>
                          <div className="font-mono text-[11px] text-ink-700">
                            {`platform=${app.data_connection_spec.platform_id} · transport=${app.data_connection_spec.transport_kind} · auth=${app.data_connection_spec.auth_mode} · scope=${app.data_connection_spec.granted_scopes}${
                              app.data_connection_spec.credential_ref
                                ? ` · ref=${app.data_connection_spec.credential_ref}`
                                : ""
                            }`}
                          </div>
                          <div
                            data-testid={`fade-app-dc-grants-summary-${app.app_id}`}
                            className="flex flex-wrap items-center gap-1 pt-0.5 text-[11px]"
                          >
                            <span className="text-ink-500">
                              {t("ux4ConnActiveGrantsSummaryLabel")}
                            </span>
                            {appGrants.length === 0 ? (
                              <span className="text-ink-400">{t("ux4ConnNoGrantsYetHint")}</span>
                            ) : (
                              appGrants.map((g) => (
                                <span
                                  key={g.grant_id}
                                  className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] text-emerald-900"
                                >
                                  <span>{`${g.subject_type}:${g.subject_id}`}</span>
                                  <span className="text-emerald-700">{`(${g.access_mode})`}</span>
                                </span>
                              ))
                            )}
                          </div>
                        </>
                      )}
                      {caps.requires_deployment_selection && appDeployments.length > 1 && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <label className="inline-flex items-center gap-1.5 text-[11px] text-amber-800">
                            <span>{t("fadeAppMultiDepSelectLabel")}</span>
                            <select
                              data-testid={`fade-app-dep-select-${app.app_id}`}
                              value={selectedDepId}
                              onChange={(e) =>
                                setSelectedDepByApp((prev) => ({
                                  ...prev,
                                  [app.app_id]: e.target.value,
                                }))
                              }
                              className="rounded-lg border border-amber-300 bg-white px-2 py-1 font-mono text-[11px] text-ink-900"
                            >
                              <option value="">
                                {t("fadeAppChooseDepPlaceholderOpt")}
                              </option>
                              {appDeployments.map((d) => (
                                <option key={d.deployment_id} value={d.deployment_id}>
                                  {`${d.target_host_id} · ${d.deployment_id} (:${d.host_port})`}
                                </option>
                              ))}
                            </select>
                          </label>
                        </div>
                      )}
                      {Array.isArray(caps.capability_notes) && caps.capability_notes.length > 0 && (
                        <ul
                          data-testid={`fade-app-capability-notes-${app.app_id}`}
                          className="mt-1 space-y-0.5 rounded-lg border border-ink-100 bg-ink-50/70 px-2.5 py-1.5 text-[11px] text-ink-600"
                        >
                          {caps.capability_notes.map((note, idx) => (
                            <li key={`${app.app_id}-cap-note-${idx}`} className="leading-snug">
                              {note}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {appType === "shortcut" && (
                        <>
                          {app.shortcut_spec?.target && (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`fade-app-shortcut-open-btn-${app.app_id}`}
                              disabled={busy}
                              onClick={() => void handleLaunchShortcut(app)}
                            >
                              <ExternalLink className="h-3.5 w-3.5" />
                              <span>{t("fadeAppShortcutOpenBtn")}</span>
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-shortcut-edit-btn-${app.app_id}`}
                            onClick={() => {
                              setEditingAppId(app.app_id);
                              setRegisterType("shortcut");
                              setRegAppName(app.name || app.envelope.display_name);
                              if (app.shortcut_spec) {
                                setShortcutTargetKind(
                                  app.shortcut_spec.target_kind === "local_binary" ||
                                    app.shortcut_spec.target_kind === "system_app"
                                    ? app.shortcut_spec.target_kind
                                    : "external_url"
                                );
                                setShortcutTarget(app.shortcut_spec.target);
                                setShortcutArgs((app.shortcut_spec.args ?? []).join(" "));
                              }
                              setDrawerOpen(true);
                            }}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                            <span>{t("fadeAppShortcutEditBtn")}</span>
                          </Button>
                        </>
                      )}

                      {appType === "data_connection" && (
                        <>
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-dc-test-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => void handleTestDataConnection(app)}
                          >
                            <Activity className="h-3.5 w-3.5" />
                            <span>{t("fadeAppDcTestBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant={appGrants.length === 0 ? "primary" : "secondary"}
                            data-testid={`fade-app-dc-grant-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => openGrantModal(app)}
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            <span>
                              {t("ux4ConnGrantBtnWithCount", { count: appGrants.length })}
                            </span>
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-uninstall-preview-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => handleRequestDisconnectDataConnection(app)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            <span>{t("ux4ConnDisconnectBtn")}</span>
                          </Button>
                        </>
                      )}

                      {appType !== "shortcut" && appType !== "data_connection" && (
                        <>
                          {appDeployments.length === 0 &&
                            (appType === "project_output" ||
                              (appType === "container_service" && appReleases.length > 0)) && (
                              <div className="inline-flex items-center gap-1.5">
                                <input
                                  type="number"
                                  min={1}
                                  max={65535}
                                  aria-label={t("fadeAppDeployPortLabel")}
                                  data-testid={`fade-app-deploy-port-input-${app.app_id}`}
                                  value={
                                    deployPortByApp[app.app_id] ??
                                    String(latestRel?.default_port || 18080)
                                  }
                                  onChange={(e) =>
                                    setDeployPortByApp((prev) => ({
                                      ...prev,
                                      [app.app_id]: e.target.value,
                                    }))
                                  }
                                  className="w-20 rounded-lg border border-ink-200 bg-white px-2 py-1 font-mono text-xs"
                                />
                                <Button
                                  size="sm"
                                  data-testid={`fade-app-deploy-btn-${app.app_id}`}
                                  disabled={busy}
                                  onClick={() =>
                                    void handleDeployProjectOutputApp(
                                      app,
                                      latestRel?.default_port || 18080
                                    )
                                  }
                                >
                                  <Rocket className="h-3.5 w-3.5" />
                                  <span>{t("fadeAppDeployStartBtn")}</span>
                                </Button>
                              </div>
                            )}
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-tunnel-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => {
                              const primaryDep =
                                appDeployments.find((d) => d.deployment_id === selectedDepId) ??
                                appDeployments[0] ??
                                null;
                              const port =
                                primaryDep?.host_port ?? latestRel?.default_port ?? 18080;
                              setTunnelDrawerTarget({
                                resourceName: app.name || app.envelope.display_name,
                                containerId: primaryDep?.container_id ?? null,
                                projectId: app.source_project_id ?? null,
                                defaultLocalPort: port,
                                defaultLocalUrl:
                                  primaryDep?.access_url ?? `http://127.0.0.1:${port}`,
                              });
                            }}
                          >
                            <Globe className="h-3.5 w-3.5" />
                            <span>{t("extTunnelBtn")}</span>
                          </Button>
                          {keepSourceActionsPrimary && caps.can_open_source_project && (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`fade-app-open-source-btn-${app.app_id}`}
                              disabled={busy}
                              onClick={() => void handleOpenSourceProject(app)}
                            >
                              <FolderOpen className="h-3.5 w-3.5" />
                              <span>{t("fadeAppOpenSourceBtn")}</span>
                            </Button>
                          )}
                          {keepSourceActionsPrimary && caps.can_derive_project && (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`fade-app-convert-btn-${app.app_id}`}
                              disabled={busy}
                              onClick={() => openDeriveModal(app)}
                            >
                              <Code2 className="h-3.5 w-3.5" />
                              <span>{t("fadeAppsConvertDevBtn")}</span>
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`oss-app-feedback-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => {
                              const appTitle = app.name || app.envelope.display_name || app.app_id;
                              if (app.origin_kind === "org_template") {
                                setFeedbackDrawerPayload({
                                  kind: "channel_tpl",
                                  data: {
                                    template_id: app.source_template_id || app.app_id,
                                    name: appTitle,
                                    resource_kind: appType,
                                    version: latestRel?.version,
                                    summary: app.envelope.display_name,
                                  },
                                });
                              } else {
                                setFeedbackDrawerPayload({
                                  kind: "oss",
                                  data: {
                                    id: app.source_template_id || app.app_id,
                                    slug: app.source_template_id || app.app_id,
                                    name: appTitle,
                                    version: latestRel?.version,
                                    delivery_form: "deployable_service",
                                    summary: app.envelope.display_name,
                                    url: "",
                                    license: app.license_spdx,
                                  },
                                });
                              }
                            }}
                          >
                            <MessageSquarePlus className="h-3.5 w-3.5" />
                            <span>{t("tplFeedbackTriggerBtn")}</span>
                          </Button>
                          {hasMoreOpsItems && (
                            <Button
                              size="sm"
                              variant="ghost"
                              data-testid={`fade-app-more-ops-toggle-${app.app_id}`}
                              aria-expanded={moreOpsExpanded}
                              onClick={() =>
                                setMoreOpsOpenByApp((prev) => ({
                                  ...prev,
                                  [app.app_id]: !prev[app.app_id],
                                }))
                              }
                            >
                              {moreOpsExpanded ? (
                                <ChevronUp className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronDown className="h-3.5 w-3.5" />
                              )}
                              <span>
                                {moreOpsExpanded
                                  ? t("ux4AppMoreOpsCollapse")
                                  : t("ux4AppMoreOpsToggle")}
                              </span>
                            </Button>
                          )}
                        </>
                      )}

                      {appType === "shortcut" && (
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`fade-app-uninstall-preview-btn-${app.app_id}`}
                          disabled={busy}
                          onClick={() => void handleDeployAction("uninstall_preview", app.app_id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>{t("fadeAppsUninstallPreviewBtn")}</span>
                        </Button>
                      )}
                    </div>
                  </div>

                  {appType !== "shortcut" &&
                    appType !== "data_connection" &&
                    moreOpsExpanded && (
                      <div
                        data-testid={`fade-app-more-ops-panel-${app.app_id}`}
                        className="flex flex-wrap items-center gap-1.5 rounded-xl border border-ink-200/80 bg-ink-50/70 px-3 py-2"
                      >
                        {caps.can_backup && (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-backup-btn-${app.app_id}`}
                            disabled={busy || needsDepPick}
                            title={needsDepPick ? t("fadeAppBackupPickDepTitle") : undefined}
                            onClick={() =>
                              void handleDeployAction("backup", app.app_id, {
                                deploymentId: selectedDepId || null,
                              })
                            }
                          >
                            <Archive className="h-3.5 w-3.5" />
                            <span>{t("fadeAppsBackupBtn")}</span>
                          </Button>
                        )}
                        {latestBak && (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            onClick={() =>
                              void handleDeployAction("restore", app.app_id, {
                                backupId: latestBak.backup_id,
                              })
                            }
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            <span>{t("fadeAppsRestoreBtn")}</span>
                          </Button>
                        )}
                        {!keepSourceActionsPrimary && caps.can_open_source_project && (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-open-source-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => void handleOpenSourceProject(app)}
                          >
                            <FolderOpen className="h-3.5 w-3.5" />
                            <span>{t("fadeAppOpenSourceBtn")}</span>
                          </Button>
                        )}
                        {!keepSourceActionsPrimary && caps.can_derive_project && (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-app-convert-btn-${app.app_id}`}
                            disabled={busy}
                            onClick={() => openDeriveModal(app)}
                          >
                            <Code2 className="h-3.5 w-3.5" />
                            <span>{t("fadeAppsConvertDevBtn")}</span>
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`fade-app-uninstall-preview-btn-${app.app_id}`}
                          disabled={busy}
                          onClick={() => void handleDeployAction("uninstall_preview", app.app_id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>{t("fadeAppsUninstallPreviewBtn")}</span>
                        </Button>
                      </div>
                    )}

                  {appDeployments.length > 0 && (
                    <div className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-ink-50/50">
                      {appDeployments.map((dep) => {
                        const runtimeUp = dep.runtime_state === "runtime_running";
                        const healthy = dep.business_health_state === "business_healthy";
                        const url = dep.access_url ?? `http://127.0.0.1:${dep.host_port}`;
                        const canUpgrade =
                          latestRel !== null && latestRel.release_id !== dep.release_id;
                        return (
                          <div
                            key={dep.deployment_id}
                            data-testid={`fade-deployment-${dep.deployment_id}`}
                            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                          >
                            <div className="space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-medium text-ink-900">
                                  {`${dep.target_host_id} -> ${url}`}
                                </span>
                                <Badge tone={runtimeUp ? "good" : "warn"}>
                                  {runtimeUp
                                    ? t("fadeAppsRuntimeRunning")
                                    : t("fadeAppsRuntimeStopped")}
                                </Badge>
                                <Badge tone={healthy ? "good" : "warn"}>
                                  {healthy
                                    ? t("fadeAppsHealthHealthy")
                                    : t("fadeAppsHealthUnhealthy")}
                                </Badge>
                                {dep.container_id && (
                                  <Badge tone="accent">
                                    {`${t("fadeAppsBoundContainerPrefix")}: ${dep.container_id}`}
                                  </Badge>
                                )}
                              </div>
                              <div className="font-mono text-[11px] text-ink-500">
                                {`release=${dep.release_id} · driver=${dep.driver_kind} · pid=${dep.runtime_pid ?? "-"} · volumes=${dep.attached_volume_ids.join(",") || "none"}`}
                              </div>
                              {dep.last_error && (
                                <div className="font-mono text-[11px] text-rose-700">
                                  {dep.last_error}
                                </div>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 font-mono text-[11px] text-ink-700 hover:bg-ink-100"
                              >
                                <ExternalLink className="h-3 w-3" />
                                <span>{t("ux4AppOpenHttpBtn")}</span>
                              </a>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() =>
                                  void handleDeployAction(
                                    runtimeUp ? "stop" : "start",
                                    app.app_id,
                                    { deploymentId: dep.deployment_id }
                                  )
                                }
                              >
                                {runtimeUp ? (
                                  <Square className="h-3 w-3" />
                                ) : (
                                  <Play className="h-3 w-3" />
                                )}
                                <span>
                                  {runtimeUp ? t("fadeAppsStopBtn") : t("fadeAppsStartBtn")}
                                </span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() =>
                                  void handleDeployAction("probe_health", app.app_id, {
                                    deploymentId: dep.deployment_id,
                                  })
                                }
                              >
                                <Activity className="h-3 w-3" />
                                <span>{t("fadeAppsProbeBtn")}</span>
                              </Button>
                              {moreOpsExpanded && (
                                <>
                                  <Button
                                    size="sm"
                                    variant="secondary"
                                    data-testid={`fade-app-agent-followup-btn-${dep.deployment_id}`}
                                    disabled={busy}
                                    onClick={() => void handleStatelessAgentFollowup(app, dep)}
                                  >
                                    <Activity className="h-3 w-3" />
                                    <span>{t("fadeAppsAgentFollowupBtn")}</span>
                                  </Button>
                                  {dep.target_host_id === "local" && runtimeUp && targets.length > 0 && (
                                    <>
                                      <select
                                        data-testid={`fade-move-host-${dep.deployment_id}`}
                                        aria-label={t("fadeAppsMigrateBtn")}
                                        value={targets.some((target) => target.target_id === moveHost) ? moveHost : ""}
                                        onChange={(event) => setMoveHost(event.target.value)}
                                        disabled={busy}
                                        className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                                      >
                                        <option value="">{t("fadeAppsTarget")}</option>
                                        {targets.map((target) => (
                                          <option key={target.target_id} value={target.target_id}>
                                            {target.target_id} ({target.env_tier})
                                          </option>
                                        ))}
                                      </select>
                                      <Button
                                        size="sm"
                                        variant="secondary"
                                        disabled={busy || !healthy || !moveHost || !available(moveHost)}
                                        onClick={() =>
                                          void handleDeployAction("migrate", app.app_id, {
                                            deploymentId: dep.deployment_id,
                                          })
                                        }
                                      >
                                        {t("fadeAppsMigrateBtn")}
                                      </Button>
                                    </>
                                  )}
                                  {canUpgrade && latestRel && (
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      disabled={busy}
                                      onClick={() =>
                                        void handleDeployAction("upgrade", app.app_id, {
                                          deploymentId: dep.deployment_id,
                                          releaseId: latestRel.release_id,
                                        })
                                      }
                                    >
                                      <ArrowUpCircle className="h-3 w-3" />
                                      <span>{t("fadeAppsUpgradeBtn")}</span>
                                    </Button>
                                  )}
                                  {dep.previous_release_id && (
                                    <Button
                                      size="sm"
                                      variant="secondary"
                                      disabled={busy}
                                      onClick={() =>
                                        void handleDeployAction("rollback", app.app_id, {
                                          deploymentId: dep.deployment_id,
                                        })
                                      }
                                    >
                                      <RotateCcw className="h-3 w-3" />
                                      <span>{t("fadeAppsRollbackBtn")}</span>
                                    </Button>
                                  )}
                                </>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </Panel>
            );
          })}
        </div>
      )}
      <RiskConfirmModal
        open={pendingRisk !== null}
        risk={pendingRisk?.risk ?? "medium"}
        title={pendingRisk?.title ?? ""}
        summary={pendingRisk?.summary ?? ""}
        impacts={pendingRisk?.impacts ?? []}
        rollbackNote={pendingRisk?.rollbackNote}
        confirmLabel={pendingRisk?.confirmLabel ?? t("fadeAppConfirmExecuteBtn")}
        cancelLabel={t("cancelBtn")}
        busy={busy}
        onCancel={() => setPendingRisk(null)}
        onConfirm={async () => {
          const act = pendingRisk;
          setPendingRisk(null);
          if (act) await act.run();
        }}
      />
      {!connectorsOnly && <FadeRetainedAppDataSection items={retainedAppData} />}

      <ExternalTunnelDrawer
        open={tunnelDrawerTarget !== null}
        workspaceId={activeWorkspace.workspace_id}
        resourceName={tunnelDrawerTarget?.resourceName ?? ""}
        containerId={tunnelDrawerTarget?.containerId ?? null}
        projectId={tunnelDrawerTarget?.projectId ?? null}
        defaultLocalPort={tunnelDrawerTarget?.defaultLocalPort ?? null}
        defaultLocalUrl={tunnelDrawerTarget?.defaultLocalUrl ?? null}
        onClose={() => setTunnelDrawerTarget(null)}
        onChanged={() => void loadApps()}
      />

      {/* Connector Setup Guide / Detail Modal */}
      {detailModalPlatform && (() => {
        const detailTitle = resolvePlatformTitle(detailModalPlatform, lang);
        const detailSummary = resolvePlatformSummary(detailModalPlatform, lang, t);
        const detailEnvSpecs = resolvePlatformEnvSpecs(detailModalPlatform);
        const detailIsRemote =
          detailModalPlatform.transport_priority === "official_remote_http";
        const detailUnverifiedImage =
          detailModalPlatform.transport_priority === "self_hosted_container" &&
          !hasVerifiedContainerImage(detailModalPlatform);
        const detailMdNodes = detailModalPlatform.description_md?.trim()
          ? renderSafeMarkdownLines(detailModalPlatform.description_md, lang)
          : [];
        return (
          <div
            data-testid="data-connection-detail-modal"
            role="dialog"
            aria-modal="true"
            className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
          >
            <div className="max-h-[88vh] w-full max-w-xl space-y-4 overflow-y-auto rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-bold text-ink-900">
                    {t("ux4ConnDetailTitle", { platform: detailTitle })}
                  </h3>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-[10px] text-ink-500">
                      {`${detailModalPlatform.platform_id} · ${detailModalPlatform.region.toUpperCase()}`}
                    </span>
                    <Badge tone="neutral">
                      {t(resolveConnectorCategoryLabelKey(detailModalPlatform))}
                    </Badge>
                    <Badge tone={detailIsRemote ? "good" : "neutral"}>
                      {detailIsRemote
                        ? t("dataConnTransportRemoteHttp")
                        : t("dataConnTransportContainer")}
                    </Badge>
                    <Badge tone="accent">
                      {detailModalPlatform.auth_kind === "oauth2_pkce"
                        ? t("dataConnAuthOAuthPkce")
                        : detailModalPlatform.auth_kind === "bearer_token"
                          ? t("dataConnAuthBearerToken")
                          : t("dataConnAuthApiKey")}
                    </Badge>
                    {detailUnverifiedImage && (
                      <Badge tone="warn">{t("ux4ConnUnverifiedImageBadge")}</Badge>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={t("close")}
                  onClick={() => setDetailModalPlatform(null)}
                  className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {detailUnverifiedImage && (
                <div className="rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-[11px] text-amber-950">
                  <div className="font-semibold">{t("ux4ConnUnverifiedImageTitle")}</div>
                  <p className="mt-0.5 leading-relaxed">
                    {t("ux4ConnUnverifiedImageDesc", {
                      image: detailModalPlatform.container_image ?? "-",
                    })}
                  </p>
                </div>
              )}

              <div className="space-y-1.5 rounded-xl border border-ink-100 bg-ink-50/60 p-3">
                {detailMdNodes.length > 0 ? (
                  detailMdNodes
                ) : (
                  <p className="text-[11px] leading-relaxed text-ink-700">{detailSummary}</p>
                )}
              </div>

              <div className="space-y-1.5">
                <div className="text-[11px] font-semibold text-ink-800">
                  {t("ux4ConnDetailCapabilitiesTitle", {
                    count: detailModalPlatform.capabilities.length,
                  })}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {detailModalPlatform.capabilities.map((cap) => (
                    <span
                      key={cap}
                      className="rounded-md border border-ink-200 bg-ink-50 px-2 py-0.5 font-mono text-[10px] text-ink-700"
                    >
                      {cap}
                    </span>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-[11px] font-semibold text-ink-800">
                  {t("ux4ConnDetailEnvSpecsTitle")}
                </div>
                {detailEnvSpecs.length === 0 ? (
                  <p className="text-[11px] text-ink-500">{t("ux4ConnDetailNoEnvHint")}</p>
                ) : (
                  <div className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
                    {detailEnvSpecs.map((spec) => (
                      <div key={spec.name} className="space-y-0.5 px-3 py-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <code className="font-mono text-[11px] font-semibold text-ink-900">
                            {spec.name}
                          </code>
                          <Badge tone={spec.required !== false ? "warn" : "neutral"}>
                            {spec.required !== false
                              ? t("ux4ConnDetailRequiredBadge")
                              : t("ux4ConnDetailOptionalBadge")}
                          </Badge>
                          {spec.secret !== false && (
                            <Badge tone="good">{t("ux4ConnDetailSecretBadge")}</Badge>
                          )}
                        </div>
                        {spec.description && (lang === "zh" || !CJK_DETECT_RE.test(spec.description)) && (
                          <div className="text-[11px] text-ink-600">{spec.description}</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 pt-3">
                {detailModalPlatform.docs_url?.trim() ? (
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="dc-detail-docs-link"
                    onClick={() => openExternalDocsLink(detailModalPlatform.docs_url!)}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>{t("ux4ConnDetailDocsBtn")}</span>
                  </Button>
                ) : (
                  <span />
                )}
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => setDetailModalPlatform(null)}
                  >
                    <span>{t("close")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="dc-detail-open-connect-btn"
                    onClick={() => openConnectPlatformModal(detailModalPlatform)}
                  >
                    <Database className="h-3.5 w-3.5" />
                    <span>{t("ux4ConnConfigureBtn")}</span>
                  </Button>
                </div>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Connect 39-Platform MCP Data Connection Modal */}
      {connectModalPlatform && (() => {
        const connectPlatformTitle = resolvePlatformTitle(connectModalPlatform, lang);
        const connectEnvSpecs = resolvePlatformEnvSpecs(connectModalPlatform);
        const hasVerifiedImg = hasVerifiedContainerImage(connectModalPlatform);
        const hasDefaultRemoteUrl = Boolean(connectModalPlatform.remote_mcp_url?.trim());
        const showCustomEndpointGuidance =
          connectTransport === "official_remote_http" && !hasDefaultRemoteUrl;
        const enteredImgIsPlaceholder = isUnverifiedPlaceholderImage(connectContainerImage);
        const showUnverifiedContainerWarn =
          connectTransport === "self_hosted_container" &&
          (!hasVerifiedImg || !connectContainerImage.trim() || enteredImgIsPlaceholder);
        const containerSubmitBlocked =
          connectTransport === "self_hosted_container" &&
          (!connectContainerImage.trim() || enteredImgIsPlaceholder);
        const showMultiKeyForm =
          connectTransport !== "org_mcp_gateway" &&
          connectAuthMode === "api_key" &&
          connectEnvSpecs.length > 1;
        const singleSpec =
          connectAuthMode === "api_key" && connectEnvSpecs.length === 1
            ? connectEnvSpecs[0]
            : null;
        const oauthNeedsUserCreds = !connectModalPlatform.oauth_client_id?.trim();
        const docsUrl = connectModalPlatform.docs_url?.trim() ?? "";
        return (
          <div
            data-testid="data-connection-connect-modal"
            role="dialog"
            aria-modal="true"
            className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
          >
            <div className="max-h-[90vh] w-full max-w-xl space-y-3.5 overflow-y-auto rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-bold text-ink-900">
                    {t("dataConnConnectModalTitle", {
                      platform: connectPlatformTitle,
                    })}
                  </h3>
                  <div className="mt-0.5 font-mono text-[10px] text-ink-500">
                    {`${connectModalPlatform.platform_id} · ${connectModalPlatform.region.toUpperCase()}`}
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={t("close")}
                  onClick={() => {
                    setConnectModalError(null);
                    setConnectModalPlatform(null);
                  }}
                  className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {connectModalError && (
                <div
                  role="alert"
                  data-testid="dc-connect-modal-error"
                  className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 break-words"
                >
                  {connectModalError}
                </div>
              )}

              <div className="grid gap-3 md:grid-cols-2">
                <Field label={t("fadeAppsNamePlaceholder")}>
                  <input
                    type="text"
                    data-testid="dc-connect-app-name-input"
                    aria-label={t("fadeAppsNamePlaceholder")}
                    value={connectAppName}
                    onChange={(e) => setConnectAppName(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                  />
                </Field>

                <Field label={t("fadeAppDataTransportLabel")}>
                  <select
                    data-testid="dc-connect-transport-select"
                    aria-label={t("fadeAppDataTransportLabel")}
                    value={connectTransport}
                    onChange={(e) => {
                      const next = e.target.value as
                        | "official_remote_http"
                        | "self_hosted_container"
                        | "org_mcp_gateway";
                      setConnectTransport(next);
                      setConnectModalError(null);
                      if (next === "org_mcp_gateway") {
                        setConnectAuthMode("org_gateway");
                      }
                    }}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="official_remote_http">
                      {t("dataConnTransportRemoteHttp")}
                    </option>
                    <option value="self_hosted_container">
                      {hasVerifiedImg
                        ? t("dataConnTransportContainer")
                        : t("ux4ConnContainerOptNeedsImage")}
                    </option>
                    {activeWorkspace.workspace_type === "organization" && (
                      <option value="org_mcp_gateway">
                        {t("dataConnTransportOrgGateway")}
                      </option>
                    )}
                  </select>
                </Field>

                <Field label={t("fadeAppDataAuthModeLabel")}>
                  <select
                    data-testid="dc-connect-auth-select"
                    aria-label={t("fadeAppDataAuthModeLabel")}
                    value={connectAuthMode}
                    onChange={(e) =>
                      setConnectAuthMode(
                        e.target.value as
                          | "oauth2_pkce"
                          | "bearer_token"
                          | "api_key"
                          | "org_gateway"
                      )
                    }
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="oauth2_pkce">{t("dataConnAuthOAuthPkce")}</option>
                    <option value="bearer_token">{t("dataConnAuthBearerToken")}</option>
                    <option value="api_key">{t("dataConnAuthApiKey")}</option>
                    {activeWorkspace.workspace_type === "organization" && (
                      <option value="org_gateway">{t("dataConnAuthOrgGateway")}</option>
                    )}
                  </select>
                </Field>

                <Field label={t("dataConnGrantAccessModeLabel")}>
                  <select
                    data-testid="dc-connect-scope-select"
                    aria-label={t("dataConnGrantAccessModeLabel")}
                    value={connectScope}
                    onChange={(e) =>
                      setConnectScope(e.target.value as "read_only" | "read_write")
                    }
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="read_only">{t("fadeAppDataScopeReadOnly")}</option>
                    <option value="read_write">{t("fadeAppDataScopeReadWrite")}</option>
                  </select>
                </Field>
              </div>

              {showCustomEndpointGuidance && (
                <div
                  data-testid="dc-connect-custom-endpoint-guidance"
                  className="space-y-1 rounded-xl border border-sky-200 bg-sky-50/80 p-3 text-[11px] text-sky-950"
                >
                  <div className="font-semibold">{t("ux4ConnCustomEndpointGuidanceTitle")}</div>
                  <p className="leading-relaxed">{t("ux4ConnCustomEndpointGuidanceBody")}</p>
                </div>
              )}

              {connectTransport !== "org_mcp_gateway" && (
                <Field label={t("dataConnEndpointLabel")}>
                  <input
                    type="text"
                    data-testid="dc-connect-endpoint-input"
                    aria-label={t("dataConnEndpointLabel")}
                    value={connectEndpointUrl}
                    onChange={(e) => setConnectEndpointUrl(e.target.value)}
                    placeholder="https://mcp.example.com/mcp"
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              )}

              {connectTransport === "self_hosted_container" && (
                <div className="space-y-2.5">
                  {showUnverifiedContainerWarn && (
                    <div
                      data-testid="dc-connect-unverified-image-warning"
                      className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-[11px] text-amber-950"
                    >
                      <div className="flex items-center gap-1.5 font-semibold">
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-700" />
                        <span>{t("ux4ConnUnverifiedImageTitle")}</span>
                      </div>
                      <p className="leading-relaxed">
                        {t("ux4ConnUnverifiedImageDesc", {
                          image: connectContainerImage || connectModalPlatform.container_image || "-",
                        })}
                      </p>
                      <div className="flex flex-wrap gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid="dc-connect-switch-remote-btn"
                          onClick={() => {
                            setConnectTransport("official_remote_http");
                            setConnectModalError(null);
                          }}
                        >
                          <span>{t("ux4ConnSwitchToRemoteHttpBtn")}</span>
                        </Button>
                        {activeWorkspace.workspace_type === "organization" && (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid="dc-connect-switch-org-gw-btn"
                            onClick={() => {
                              setConnectTransport("org_mcp_gateway");
                              setConnectAuthMode("org_gateway");
                              setConnectModalError(null);
                            }}
                          >
                            <span>{t("ux4ConnSwitchToOrgGatewayBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  )}
                  <div className="grid gap-3 md:grid-cols-2">
                    <Field label={t("fadeAppsTarget")}>
                      <select
                        data-testid="dc-connect-host-select"
                        aria-label={t("fadeAppsTarget")}
                        value={connectTargetHost}
                        onChange={(e) => setConnectTargetHost(e.target.value)}
                        className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                      >
                        {hostOptions(connectTargetHost)}
                      </select>
                    </Field>
                    <Field label={t("ux4ConnContainerImageLabel")}>
                      <input
                        type="text"
                        data-testid="dc-connect-image-input"
                        aria-label={t("ux4ConnContainerImageLabel")}
                        value={connectContainerImage}
                        onChange={(e) => {
                          setConnectContainerImage(e.target.value);
                          setConnectModalError(null);
                        }}
                        placeholder="ghcr.io/your-org/mcp-server:latest"
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </div>
                </div>
              )}

              {connectTransport === "org_mcp_gateway" || connectAuthMode === "org_gateway" ? (
                <Field label={t("channelConnectionId")}>
                  <input
                    type="text"
                    data-testid="dc-connect-org-conn-input"
                    aria-label={t("channelConnectionId")}
                    value={connectOrgConnId}
                    onChange={(e) => setConnectOrgConnId(e.target.value)}
                    placeholder="omcp_..."
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              ) : connectAuthMode === "oauth2_pkce" ? (
                <div className="space-y-3 rounded-xl border border-ink-200 bg-ink-50 p-3">
                  {/* Callback Redirect URI + 1-click Copy */}
                  <div className="space-y-1">
                    <div className="text-[11px] font-medium text-ink-700">
                      {t("ux4ConnOAuthRedirectLabel")}
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        readOnly
                        data-testid="dc-connect-oauth-redirect-uri"
                        aria-label={t("ux4ConnOAuthRedirectLabel")}
                        value={OAUTH_REDIRECT_URI_DISPLAY}
                        className="min-w-0 flex-1 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-ink-800"
                      />
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="dc-connect-copy-redirect-btn"
                        onClick={handleCopyOAuthRedirectUri}
                      >
                        {oauthRedirectCopied ? (
                          <Check className="h-3.5 w-3.5 text-emerald-600" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                        <span>
                          {oauthRedirectCopied
                            ? t("ux4ConnCopiedBtn")
                            : t("ux4ConnCopyRedirectBtn")}
                        </span>
                      </Button>
                    </div>
                  </div>

                  {/* OAuth Scopes Chips */}
                  {Array.isArray(connectModalPlatform.oauth_scopes) &&
                    connectModalPlatform.oauth_scopes.length > 0 && (
                      <div data-testid="dc-connect-oauth-scopes" className="space-y-1">
                        <div className="text-[11px] font-medium text-ink-700">
                          {t("ux4ConnOAuthScopesLabel")}
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {connectModalPlatform.oauth_scopes.map((sc) => (
                            <span
                              key={sc}
                              className="rounded border border-ink-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-ink-700"
                            >
                              {sc}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                  {/* Guidance callout when platform has no pre-registered Client ID */}
                  {oauthNeedsUserCreds && (
                    <div className="space-y-2 rounded-lg border border-amber-200 bg-amber-50/90 px-2.5 py-2 text-[11px] text-amber-950">
                      <p className="leading-relaxed">{t("ux4ConnOAuthSetupHint")}</p>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid="dc-connect-switch-bearer-btn"
                          onClick={() => {
                            setConnectAuthMode("bearer_token");
                            setConnectModalError(null);
                          }}
                        >
                          <span>{t("ux4ConnSwitchToBearerBtn")}</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid="dc-connect-switch-apikey-btn"
                          onClick={() => {
                            setConnectAuthMode("api_key");
                            setConnectModalError(null);
                          }}
                        >
                          <span>{t("ux4ConnSwitchToApiKeyBtn")}</span>
                        </Button>
                        {docsUrl && (
                          <button
                            type="button"
                            data-testid="dc-connect-oauth-docs-link"
                            onClick={() => openExternalDocsLink(docsUrl)}
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                          >
                            <span>{t("ux4ConnGetKeysLink")}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  <div className="grid gap-2 md:grid-cols-2">
                    <Field
                      label={`${t("dcOAuthClientIdLabel")}${oauthNeedsUserCreds ? " *" : ""}`}
                    >
                      <input
                        type="text"
                        required={oauthNeedsUserCreds}
                        data-testid="dc-connect-oauth-client-id-input"
                        value={connectOAuthClientId}
                        onChange={(e) => setConnectOAuthClientId(e.target.value)}
                        placeholder="cli_xxx / client_id"
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                    <Field
                      label={`${t("dcOAuthAuthorizeUrlLabel")}${oauthNeedsUserCreds ? " *" : ""}`}
                    >
                      <input
                        type="url"
                        required={oauthNeedsUserCreds}
                        data-testid="dc-connect-oauth-authorize-url-input"
                        value={connectOAuthAuthorizeUrl}
                        onChange={(e) => setConnectOAuthAuthorizeUrl(e.target.value)}
                        placeholder="https://provider.example.com/oauth/authorize"
                        className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
                      />
                    </Field>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid="dc-connect-pkce-start-btn"
                      disabled={busy}
                      onClick={() => void handleStartOAuthPkce()}
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      <span>{t("dataConnOAuthPkceStartBtn")}</span>
                    </Button>
                    {pkceStart && (
                      <span className="font-mono text-[10px] text-emerald-700">
                        {`state=${pkceStart.state}`}
                      </span>
                    )}
                  </div>
                  {oauthCallbackNotice && (
                    <div
                      role="status"
                      data-testid="dc-connect-oauth-callback-notice"
                      className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-800"
                    >
                      {oauthCallbackNotice}
                    </div>
                  )}
                  {pkceStart && (
                    <div className="break-all rounded bg-white p-2 font-mono text-[10px] text-ink-600">
                      {pkceStart.authorize_url}
                    </div>
                  )}
                  <Field label={t("dataConnOAuthPkceCodeLabel")}>
                    <input
                      type="text"
                      data-testid="dc-connect-pkce-code-input"
                      value={pkceCode}
                      onChange={(e) => setPkceCode(e.target.value)}
                      placeholder="auth_code_..."
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </div>
              ) : showMultiKeyForm ? (
                <div
                  data-testid="dc-connect-multikey-section"
                  className="space-y-2.5 rounded-xl border border-ink-200 bg-ink-50/70 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-ink-800">
                      {t("ux4ConnMultiKeySectionTitle")}
                    </span>
                    {docsUrl && (
                      <button
                        type="button"
                        data-testid="dc-connect-docs-link"
                        onClick={() => openExternalDocsLink(docsUrl)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                      >
                        <span>{t("ux4ConnGetKeysLink")}</span>
                      </button>
                    )}
                  </div>
                  <div className="space-y-2.5">
                    {connectEnvSpecs.map((spec) => {
                      const isReq = spec.required !== false;
                      const isSec = spec.secret !== false;
                      return (
                        <div key={spec.name} className="space-y-1">
                          <label className="block text-[11px] font-medium text-ink-800">
                            <span className="font-mono">{spec.name}</span>
                            {isReq && <span className="ml-0.5 text-rose-600">*</span>}
                          </label>
                          <input
                            type={isSec ? "password" : "text"}
                            required={isReq}
                            data-testid={`dc-connect-env-input-${spec.name}`}
                            aria-label={spec.name}
                            value={connectEnvValues[spec.name] ?? ""}
                            onChange={(e) =>
                              setConnectEnvValues((prev) => ({
                                ...prev,
                                [spec.name]: e.target.value,
                              }))
                            }
                            placeholder={spec.name}
                            className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                          />
                          {spec.description &&
                            (lang === "zh" || !CJK_DETECT_RE.test(spec.description)) && (
                              <div className="text-[10px] text-ink-500">{spec.description}</div>
                            )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="text-xs font-medium text-ink-700">
                      {singleSpec ? (
                        <>
                          <span className="font-mono">{singleSpec.name}</span>
                          {singleSpec.required !== false && (
                            <span className="ml-0.5 text-rose-600">*</span>
                          )}
                        </>
                      ) : (
                        t("dataConnSecretLabel")
                      )}
                    </label>
                    {docsUrl && (
                      <button
                        type="button"
                        data-testid="dc-connect-docs-link"
                        onClick={() => openExternalDocsLink(docsUrl)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                      >
                        <span>{t("ux4ConnGetKeysLink")}</span>
                      </button>
                    )}
                  </div>
                  <input
                    type={singleSpec && singleSpec.secret === false ? "text" : "password"}
                    data-testid="dc-connect-secret-input"
                    aria-label={singleSpec?.name ?? t("dataConnSecretLabel")}
                    value={connectSecret}
                    onChange={(e) => setConnectSecret(e.target.value)}
                    placeholder={singleSpec ? singleSpec.name : "sk-... / token..."}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                  {singleSpec?.description &&
                    (lang === "zh" || !CJK_DETECT_RE.test(singleSpec.description)) && (
                      <div className="text-[10px] text-ink-500">{singleSpec.description}</div>
                    )}
                  {connectAuthMode === "bearer_token" && connectEnvSpecs.length > 1 && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-200 bg-ink-50/70 px-2.5 py-1.5 text-[11px] text-ink-600">
                      <span>
                        {t("ux4ConnSwitchToApiKeyHint", {
                          keys: connectEnvSpecs.map((s) => s.name).join(", "),
                        })}
                      </span>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid="dc-connect-switch-multikey-btn"
                        onClick={() => setConnectAuthMode("api_key")}
                      >
                        <span>{t("ux4ConnSwitchToApiKeyBtn")}</span>
                      </Button>
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-1">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setConnectModalError(null);
                    setConnectModalPlatform(null);
                  }}
                >
                  <span>{t("cancelBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="dc-connect-submit-btn"
                  disabled={busy || containerSubmitBlocked}
                  onClick={() => void handleSubmitConnectPlatform()}
                >
                  <Database className="h-3.5 w-3.5" />
                  <span>{t("dataConnConnectBtn")}</span>
                </Button>
              </div>
            </div>
          </div>
        );
      })()}

      {/* Grant Data Connection to Agent / Project / Workflow Modal */}
      {grantModalApp && (() => {
        const matchedPlatform = mcpPlatforms.find(
          (p) =>
            p.platform_id.toLowerCase() ===
            (grantModalApp.data_connection_spec?.platform_id ?? "").toLowerCase()
        );
        const platformCaps = matchedPlatform?.capabilities ?? [];
        const activeAppGrants = grantsByAppId[grantModalApp.app_id] ?? [];
        const effectiveProjects = grantProjects.length > 0 ? grantProjects : projects;
        const subjectChoices: Array<{ id: string; label: string }> =
          grantSubjectType === "agent"
            ? grantAgentChoices.map((a) => ({ id: a.id, label: `${a.name} (${a.id})` }))
            : grantSubjectType === "project"
              ? effectiveProjects.map((p) => ({
                  id: p.project_id,
                  label: `${p.name || p.slug} (${p.project_id})`,
                }))
              : grantWorkflows.map((w) => ({
                  id: w.workflow_id,
                  label: `${w.name} (${w.workflow_id})`,
                }));
        const showSubjectSelect = !grantSubjectCustomMode && subjectChoices.length > 0;
        const subjectTypeLabel =
          grantSubjectType === "agent"
            ? t("dataConnGrantSubjectAgent")
            : grantSubjectType === "project"
              ? t("dataConnGrantSubjectProject")
              : t("dataConnGrantSubjectWorkflow");
        return (
          <div
            data-testid="data-connection-grant-modal"
            role="dialog"
            aria-modal="true"
            className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
          >
            <div className="max-h-[90vh] w-full max-w-lg space-y-3.5 overflow-y-auto rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-bold text-ink-900">
                    {t("dataConnGrantModalTitle", {
                      name: grantModalApp.name || grantModalApp.envelope.display_name,
                    })}
                  </h3>
                  <div className="mt-0.5 font-mono text-[10px] text-ink-500">
                    {grantModalApp.app_id}
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={t("close")}
                  onClick={() => {
                    setGrantModalError(null);
                    setGrantModalApp(null);
                  }}
                  className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {grantModalError && (
                <div
                  role="alert"
                  data-testid="dc-grant-modal-error"
                  className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 break-words"
                >
                  {grantModalError}
                </div>
              )}

              <div className="grid gap-3 md:grid-cols-2">
                <Field label={t("dataConnGrantSubjectTypeLabel")}>
                  <select
                    data-testid="dc-grant-subject-type-select"
                    value={grantSubjectType}
                    onChange={(e) =>
                      handleGrantSubjectTypeChange(
                        e.target.value as "agent" | "project" | "workflow"
                      )
                    }
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="agent">{t("dataConnGrantSubjectAgent")}</option>
                    <option value="project">{t("dataConnGrantSubjectProject")}</option>
                    <option value="workflow">{t("dataConnGrantSubjectWorkflow")}</option>
                  </select>
                </Field>

                <Field label={t("dataConnGrantAccessModeLabel")}>
                  <select
                    data-testid="dc-grant-access-mode-select"
                    value={grantAccessMode}
                    onChange={(e) =>
                      setGrantAccessMode(e.target.value as "read_only" | "read_write")
                    }
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="read_only">{t("fadeAppDataScopeReadOnly")}</option>
                    <option
                      value="read_write"
                      disabled={grantModalApp.data_connection_spec?.granted_scopes === "read_only"}
                    >
                      {t("fadeAppDataScopeReadWrite")}
                    </option>
                  </select>
                </Field>
              </div>

              <Field label={t("dataConnGrantSubjectIdLabel")}>
                {showSubjectSelect ? (
                  <select
                    data-testid="dc-grant-subject-id-input"
                    aria-label={t("dataConnGrantSubjectIdLabel")}
                    value={
                      subjectChoices.some((c) => c.id === grantSubjectId)
                        ? grantSubjectId
                        : subjectChoices[0]?.id ?? ""
                    }
                    onChange={(e) => {
                      if (e.target.value === "__custom__") {
                        setGrantSubjectCustomMode(true);
                        setGrantSubjectId("");
                      } else {
                        setGrantSubjectId(e.target.value);
                      }
                    }}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                  >
                    {subjectChoices.map((choice) => (
                      <option key={choice.id} value={choice.id}>
                        {choice.label}
                      </option>
                    ))}
                    <option value="__custom__">{t("ux4ConnGrantCustomSubjectOpt")}</option>
                  </select>
                ) : (
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        data-testid="dc-grant-subject-id-input"
                        aria-label={t("dataConnGrantSubjectIdLabel")}
                        value={grantSubjectId}
                        onChange={(e) => setGrantSubjectId(e.target.value)}
                        placeholder={
                          grantSubjectType === "agent"
                            ? "claude-code"
                            : grantSubjectType === "project"
                              ? "proj_..."
                              : "wf_..."
                        }
                        className="min-w-0 flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                      {subjectChoices.length > 0 && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            setGrantSubjectCustomMode(false);
                            setGrantSubjectId(subjectChoices[0].id);
                          }}
                        >
                          <span>{t("ux4ConnGrantBackToSelectBtn")}</span>
                        </Button>
                      )}
                    </div>
                    {subjectChoices.length === 0 && (
                      <div className="text-[10px] text-ink-500">
                        {t("ux4ConnGrantNoSubjectsHint", { subjectType: subjectTypeLabel })}
                      </div>
                    )}
                  </div>
                )}
              </Field>

              {platformCaps.length > 0 && (
                <div
                  data-testid="dc-grant-capabilities-picker"
                  className="space-y-2 rounded-xl border border-ink-200 bg-ink-50/60 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold text-ink-800">
                      {t("dataConnGrantAllowedToolsLabel")}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="ghost"
                        data-testid="dc-grant-tools-select-all"
                        onClick={() => setGrantSelectedTools([...platformCaps])}
                      >
                        <span>{t("ux4ConnGrantSelectAllToolsBtn")}</span>
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        data-testid="dc-grant-tools-clear"
                        onClick={() => setGrantSelectedTools([])}
                      >
                        <span>{t("ux4ConnGrantClearToolsBtn")}</span>
                      </Button>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    {platformCaps.map((cap) => {
                      const checked = grantSelectedTools.includes(cap);
                      return (
                        <label
                          key={cap}
                          className={`flex cursor-pointer items-center gap-1.5 rounded-lg border px-2 py-1 font-mono text-[11px] transition ${
                            checked
                              ? "border-accent bg-accent-soft/40 text-ink-900"
                              : "border-ink-200 bg-white text-ink-700 hover:bg-ink-50"
                          }`}
                        >
                          <input
                            type="checkbox"
                            data-testid={`dc-grant-tool-cb-${cap}`}
                            checked={checked}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setGrantSelectedTools((prev) =>
                                  prev.includes(cap) ? prev : [...prev, cap]
                                );
                              } else {
                                setGrantSelectedTools((prev) => prev.filter((x) => x !== cap));
                              }
                            }}
                          />
                          <span className="truncate">{cap}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              <Field
                label={
                  platformCaps.length > 0
                    ? t("ux4ConnGrantCustomToolsLabel")
                    : t("dataConnGrantAllowedToolsLabel")
                }
              >
                <input
                  type="text"
                  data-testid="dc-grant-allowed-tools-input"
                  value={grantAllowedTools}
                  onChange={(e) => setGrantAllowedTools(e.target.value)}
                  placeholder="issues_list, repos_get"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>

              <div className="flex justify-end gap-2 pt-1">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setGrantModalError(null);
                    setGrantModalApp(null);
                  }}
                >
                  <span>{t("cancelBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="dc-grant-submit-btn"
                  disabled={busy || !grantSubjectId.trim()}
                  onClick={() => void handleSubmitDataConnectionGrant()}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{t("dataConnGrantSaveBtn")}</span>
                </Button>
              </div>

              {/* Active Grants List with Revoke */}
              <div
                data-testid="dc-grant-active-list"
                className="space-y-2 border-t border-ink-200 pt-3"
              >
                <div className="text-[11px] font-semibold text-ink-800">
                  {t("ux4ConnGrantActiveListTitle", { count: activeAppGrants.length })}
                </div>
                {activeAppGrants.length === 0 ? (
                  <p className="text-[11px] text-ink-500">
                    {t("ux4ConnGrantActiveListEmpty")}
                  </p>
                ) : (
                  <div className="space-y-1.5">
                    {activeAppGrants.map((grant) => (
                      <div
                        key={grant.grant_id}
                        data-testid={`dc-grant-row-${grant.grant_id}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2"
                      >
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone="neutral">{grant.subject_type}</Badge>
                            <span className="font-mono font-semibold text-ink-900">
                              {grant.subject_id}
                            </span>
                            <Badge tone={grant.access_mode === "read_write" ? "warn" : "good"}>
                              {grant.access_mode === "read_write"
                                ? t("fadeAppDataScopeReadWrite")
                                : t("fadeAppDataScopeReadOnly")}
                            </Badge>
                          </div>
                          <div className="flex flex-wrap gap-1">
                            {Array.isArray(grant.allowed_tools) &&
                            grant.allowed_tools.length > 0 ? (
                              grant.allowed_tools.map((tool) => (
                                <span
                                  key={tool}
                                  className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-ink-600"
                                >
                                  {tool}
                                </span>
                              ))
                            ) : (
                              <span className="text-[10px] text-ink-500">
                                {t("ux4ConnGrantAllToolsBadge")}
                              </span>
                            )}
                          </div>
                        </div>
                        <Button
                          size="sm"
                          variant="danger"
                          data-testid={`dc-grant-revoke-btn-${grant.grant_id}`}
                          disabled={busy || revokingGrantId === grant.grant_id}
                          onClick={() => void handleRevokeDataConnectionGrant(grant)}
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>{t("ux4ConnGrantRevokeBtn")}</span>
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      })()}

      {/* Derive Dev Project Modal (`fade_app_convert_to_project`) */}
      {deriveModalApp && (
        <div
          data-testid="fade-app-derive-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-md space-y-3.5 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-ink-900">
                  {t("fadeAppsDeriveModalTitle", {
                    name: deriveModalApp.name || deriveModalApp.envelope.display_name,
                  })}
                </h3>
                <div className="mt-0.5 font-mono text-[10px] text-ink-500">
                  {deriveModalApp.app_id} · {deriveModalApp.license_spdx}
                </div>
              </div>
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => {
                  setDeriveModalError(null);
                  setDeriveModalApp(null);
                }}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="text-[11px] leading-relaxed text-ink-600">
              {t("fadeAppsDeriveModalDesc")}
            </p>

            {deriveModalError && (
              <div
                role="alert"
                data-testid="fade-app-derive-modal-error"
                className="rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 break-words"
              >
                {deriveModalError}
              </div>
            )}

            <Field label={t("fadeAppsDeriveProjectNameLabel")}>
              <input
                type="text"
                data-testid="fade-app-derive-name-input"
                value={deriveProjectName}
                onChange={(e) => setDeriveProjectName(e.target.value)}
                placeholder={t("fadeAppsDeriveProjectNamePlaceholder")}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              />
            </Field>

            <Field label={t("fadeAppsDeriveTargetDirLabel")}>
              <input
                type="text"
                data-testid="fade-app-derive-target-dir-input"
                value={deriveTargetDir}
                onChange={(e) => setDeriveTargetDir(e.target.value)}
                placeholder={t("fadeAppsDeriveTargetDirPlaceholder")}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
              />
              <p className="mt-1 text-[10px] text-ink-500">{t("fadeAppsDeriveTargetDirHint")}</p>
            </Field>

            <div className="flex justify-end gap-2 pt-1">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  setDeriveModalError(null);
                  setDeriveModalApp(null);
                }}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="fade-app-derive-submit-btn"
                disabled={busy || !deriveProjectName.trim()}
                onClick={() => void handleSubmitDeriveProject()}
              >
                <Code2 className="h-3.5 w-3.5" />
                <span>{t("fadeAppsDeriveConfirmBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      <TemplateDetailDrawer
        open={feedbackDrawerPayload !== null}
        payload={feedbackDrawerPayload}
        onClose={() => setFeedbackDrawerPayload(null)}
        busy={busy}
        dispatch={dispatch}
        workspaceId={activeWorkspace.workspace_id}
        onConnectConnector={(connData) => {
          setFeedbackDrawerPayload(null);
          const found = mcpPlatforms.find((p) => p.platform_id === connData.platform_id);
          if (found) openConnectPlatformModal(found);
        }}
      />
    </div>
  );
}
