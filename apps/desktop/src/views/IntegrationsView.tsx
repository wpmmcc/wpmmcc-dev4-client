import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Cloud,
  Cpu,
  Database,
  FolderOpen,
  GitBranch,
  Globe,
  HardDrive,
  Link2Off,
  Lock,
  Play,
  Plug,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  ShieldCheck,
  Trash2,
  Workflow,
} from "lucide-react";
import type { BackupProviderKind } from "../bindings";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import RemoteDeployPanel from "../components/RemoteDeployPanel";
import {
  PERSONAL_WORKSPACE_ID,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  pickDirectory,
  type IndexedProjectDto,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import FadeAppsCenterView from "./FadeAppsCenterView";
import ServersView from "./ServersView";

export type IntegrationsSubTab =
  | "connectors"
  | "git"
  | "storage"
  | "hosts"
  | "tunnels"
  | "models";

export const INTEGRATIONS_SUBTABS: ReadonlyArray<{
  id: IntegrationsSubTab;
  labelKey: MessageKey;
}> = [
  { id: "connectors", labelKey: "integrationsSubTabConnectors" },
  { id: "git", labelKey: "integrationsSubTabGit" },
  { id: "storage", labelKey: "integrationsSubTabStorage" },
  { id: "hosts", labelKey: "integrationsSubTabHosts" },
  { id: "tunnels", labelKey: "integrationsSubTabTunnels" },
  { id: "models", labelKey: "integrationsSubTabModels" },
];

interface SavedGitPlatformDto {
  platform: string;
  base_url: string;
  username: string;
  token_configured?: boolean;
}

interface BackupPlanRecordDto {
  plan_id: string;
  workspace_id: string;
  name: string;
  scope: string;
  target_id?: string | null;
  project_dir?: string | null;
  target_provider: BackupProviderKind;
  addressing_style: string;
  endpoint: string;
  bucket_or_root: string;
  region: string;
  prefix: string;
  schedule_cron?: string | null;
  retention_count: number;
  encrypt: boolean;
  enabled: boolean;
  ownership_scope: string;
  last_run_at?: string | null;
  last_backup_id?: string | null;
}

interface BackupRecordDto {
  backup_id: string;
  scope: string;
  project_name?: string | null;
  storage_target: string;
  archive_path: string;
  sync_status: string;
  created_at: string;
}

interface TunnelRoute2dDto {
  route_id: string;
  workspace_id: string;
  tunnel_mode: string;
  target_host_id: string;
  tunnel_domain: string;
  local_target_url: string;
  remote_bind_port?: number | null;
  caddy_https_enabled?: boolean;
  enabled: boolean;
  status: string;
  updated_at: string;
}

interface RemoteHostBriefDto {
  server_id: string;
  name: string;
  host?: string;
}

interface ByoModelProviderConfigDto {
  config_id: string;
  name: string;
  provider_kind: string;
  base_url: string;
  model: string;
  api_key_configured: boolean;
  credential_ref?: string | null;
}

interface IntegrationProbeItemDto {
  target: string;
  ok: boolean;
  endpoint: string;
  protocol: string;
  latency_ms: number;
  detail: string;
}

const GIT_DEFAULT_BASE_URLS: Record<string, string> = {
  github: "https://api.github.com",
  gitlab: "https://gitlab.com/api/v4",
  gitee: "https://gitee.com/api/v5",
  gitea: "https://gitea.com/api/v1",
};

const BACKUP_PROVIDER_DEFAULTS: Record<
  BackupProviderKind,
  { addressing: string; region: string; endpointHint: string }
> = {
  oss: { addressing: "virtual_hosted", region: "cn-hangzhou", endpointHint: "https://oss-cn-hangzhou.aliyuncs.com" },
  cos: { addressing: "virtual_hosted", region: "ap-guangzhou", endpointHint: "https://cos.ap-guangzhou.myqcloud.com" },
  obs: { addressing: "virtual_hosted", region: "cn-north-4", endpointHint: "https://obs.cn-north-4.myhuaweicloud.com" },
  r2: { addressing: "path_style", region: "auto", endpointHint: "https://<account_id>.r2.cloudflarestorage.com" },
  s3: { addressing: "virtual_hosted", region: "us-east-1", endpointHint: "https://s3.us-east-1.amazonaws.com" },
  minio: { addressing: "path_style", region: "us-east-1", endpointHint: "http://127.0.0.1:9000" },
  webdav: { addressing: "webdav", region: "webdav", endpointHint: "https://dav.example.com/remote.php/dav/files/user" },
};

const RFC1123_DOMAIN_RE =
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

function isValidRfc1123Domain(raw: string): boolean {
  const clean = raw.trim().toLowerCase();
  return clean.length > 0 && clean.length <= 253 && RFC1123_DOMAIN_RE.test(clean);
}

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  projectDir: string;
  projects: readonly IndexedProjectDto[];
  refreshToken: number;
  initialSubTab?: IntegrationsSubTab;
  onProjectsChanged: () => void;
  onOpenProjectDir: (dir: string) => void;
  onGoContainers?: () => void;
}

export default function IntegrationsView({
  activeWorkspace,
  projectDir,
  projects,
  refreshToken,
  initialSubTab = "connectors",
  onProjectsChanged,
  onOpenProjectDir,
  onGoContainers,
}: Props) {
  const { t, lang } = useI18n();
  const [subTab, setSubTab] = useState<IntegrationsSubTab>(initialSubTab);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const activeWorkspaceId = activeWorkspace?.workspace_id ?? PERSONAL_WORKSPACE_ID;
  const isOrgWorkspace = activeWorkspace?.workspace_type === "organization";

  useEffect(() => {
    setSubTab(initialSubTab);
  }, [initialSubTab]);

  // Shared host inventory
  const [remoteHosts, setRemoteHosts] = useState<RemoteHostBriefDto[]>([]);

  // 2. Git Hosting + Self-Hosted Gitea state
  const [savedGitPlatforms, setSavedGitPlatforms] = useState<SavedGitPlatformDto[]>([]);
  const [gitPlatform, setGitPlatform] = useState("github");
  const [gitBaseUrl, setGitBaseUrl] = useState(GIT_DEFAULT_BASE_URLS.github);
  const [gitUsername, setGitUsername] = useState("");
  const [gitToken, setGitToken] = useState("");
  const [gitProbeResult, setGitProbeResult] = useState<IntegrationProbeItemDto | null>(null);
  const gitPlatformRef = useRef(gitPlatform);
  gitPlatformRef.current = gitPlatform;

  const [giteaTargetHost, setGiteaTargetHost] = useState("local");
  const [giteaContainerName, setGiteaContainerName] = useState("wpmmcc-org-gitea");
  const [giteaHttpPort, setGiteaHttpPort] = useState(3000);
  const [giteaSshPort, setGiteaSshPort] = useState(2222);
  const [giteaRootUrl, setGiteaRootUrl] = useState("http://127.0.0.1:3000");
  const [giteaAdminUser, setGiteaAdminUser] = useState("gitadmin");
  const [giteaDeployConfirmOpen, setGiteaDeployConfirmOpen] = useState(false);

  // 3. Encrypted Backup Plans state
  const [backupPlans, setBackupPlans] = useState<BackupPlanRecordDto[]>([]);
  const [backups, setBackups] = useState<BackupRecordDto[]>([]);
  const [planTestById, setPlanTestById] = useState<
    Record<string, { ok: boolean; detail: string; ms: number }>
  >({});
  const [testingPlanId, setTestingPlanId] = useState<string | null>(null);
  const [planName, setPlanName] = useState("nightly-encrypted-backup");
  const [planScope, setPlanScope] = useState<"project" | "application" | "workspace">("project");
  const [planProvider, setPlanProvider] = useState<BackupProviderKind>("s3");
  const [planAddressing, setPlanAddressing] = useState("virtual_hosted");
  const [planEndpoint, setPlanEndpoint] = useState("https://s3.us-east-1.amazonaws.com");
  const [planBucket, setPlanBucket] = useState("");
  const [planRegion, setPlanRegion] = useState("us-east-1");
  const [planAk, setPlanAk] = useState("");
  const [planSk, setPlanSk] = useState("");
  const [planCron, setPlanCron] = useState("0 2 * * *");
  const [planRetention, setPlanRetention] = useState(7);
  const [planEncrypt, setPlanEncrypt] = useState(true);
  const [planPassphrase, setPlanPassphrase] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [restoreTargetDir, setRestoreTargetDir] = useState("");

  // 5. Tunnels & Cloudflare Tunnel state
  const [cfAccountId, setCfAccountId] = useState("");
  const [cfZone, setCfZone] = useState("dev-tunnel.example.com");
  const [cfTunnelName, setCfTunnelName] = useState("wpmmcc-edge");
  const [cfToken, setCfToken] = useState("");
  const [cfTokenConfigured, setCfTokenConfigured] = useState(false);
  const [cfProbeResult, setCfProbeResult] = useState<IntegrationProbeItemDto | null>(null);

  const [tunnelMode, setTunnelMode] = useState<"cf_tunnel" | "ssh_reverse_caddy">("cf_tunnel");
  const [tunnelHost, setTunnelHost] = useState("local");
  const [tunnelDomain, setTunnelDomain] = useState("app.example.com");
  const [tunnelLocalUrl, setTunnelLocalUrl] = useState("http://127.0.0.1:8080");
  const [tunnelRemotePort, setTunnelRemotePort] = useState("18080");
  const [tunnelHttps, setTunnelHttps] = useState(true);
  const [reverseRoutes, setReverseRoutes] = useState<TunnelRoute2dDto[]>([]);
  const [caddyConfirmOpen, setCaddyConfirmOpen] = useState(false);

  // 6. BYO AI Model Providers state
  const [byoConfigs, setByoConfigs] = useState<ByoModelProviderConfigDto[]>([]);
  const [byoEditId, setByoEditId] = useState<string | null>(null);
  const [byoName, setByoName] = useState("");
  const [byoProviderKind, setByoProviderKind] = useState<"openai" | "anthropic">("openai");
  const [byoBaseUrl, setByoBaseUrl] = useState("");
  const [byoModel, setByoModel] = useState("");
  const [byoApiKey, setByoApiKey] = useState("");
  const [byoTestById, setByoTestById] = useState<
    Record<string, { ok: boolean; detail: string; ms: number }>
  >({});
  const [testingByoId, setTestingByoId] = useState<string | null>(null);
  const [confirmDeleteByoId, setConfirmDeleteByoId] = useState<string | null>(null);

  const loadHubData = useCallback(async () => {
    const [iRes, bpRes, bRes, rRes, byoRes, srvRes, tgtRes] = await Promise.all([
      dispatch(null, { command: "integrations_get" }).catch(() => null),
      dispatch(null, { command: "backup_plan_list", params: { workspace_id: activeWorkspaceId } }).catch(() => null),
      dispatch(null, { command: "backup_list" }).catch(() => null),
      dispatch(null, { command: "tunnel_route_list" }).catch(() => null),
      dispatch(null, { command: "byo_model_config_list", params: { workspace_id: activeWorkspaceId } }).catch(() => null),
      dispatch(null, { command: "server_list" }).catch(() => null),
      dispatch(null, { command: "remote_target_list" }).catch(() => null),
    ]);

    if (iRes?.ok && iRes.data && typeof iRes.data === "object") {
      const d = iRes.data as {
        cf_tunnel?: {
          account_id?: string;
          zone_domain?: string;
          tunnel_name?: string;
          token_configured?: boolean;
        };
        git_platforms?: SavedGitPlatformDto[];
      };
      if (d.cf_tunnel) {
        if (typeof d.cf_tunnel.account_id === "string") setCfAccountId(d.cf_tunnel.account_id);
        if (d.cf_tunnel.zone_domain) setCfZone(d.cf_tunnel.zone_domain);
        if (d.cf_tunnel.tunnel_name) setCfTunnelName(d.cf_tunnel.tunnel_name);
        setCfTokenConfigured(Boolean(d.cf_tunnel.token_configured));
      }
      if (Array.isArray(d.git_platforms)) {
        setSavedGitPlatforms(d.git_platforms);
        const exact = d.git_platforms.find((g) => g.platform === gitPlatformRef.current);
        if (exact) {
          if (exact.base_url) setGitBaseUrl(exact.base_url);
          setGitUsername(exact.username || "");
        }
      }
    }

    if (bpRes?.ok && bpRes.data && typeof bpRes.data === "object") {
      setBackupPlans(((bpRes.data as { plans?: BackupPlanRecordDto[] }).plans) ?? []);
    }
    if (bRes?.ok && bRes.data && typeof bRes.data === "object") {
      setBackups(((bRes.data as { backups?: BackupRecordDto[] }).backups) ?? []);
    }
    if (rRes?.ok && rRes.data && typeof rRes.data === "object") {
      const rData = rRes.data as { routes_2d?: TunnelRoute2dDto[] };
      if (Array.isArray(rData.routes_2d)) setReverseRoutes(rData.routes_2d);
    }
    if (byoRes?.ok && byoRes.data && typeof byoRes.data === "object") {
      setByoConfigs(((byoRes.data as { configs?: ByoModelProviderConfigDto[] }).configs) ?? []);
    }

    const hosts: RemoteHostBriefDto[] = [];
    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      for (const s of ((srvRes.data as { servers?: RemoteHostBriefDto[] }).servers) ?? []) {
        if (s?.server_id && !hosts.some((h) => h.server_id === s.server_id)) hosts.push(s);
      }
    }
    if (tgtRes?.ok && tgtRes.data && typeof tgtRes.data === "object") {
      for (const tgt of ((tgtRes.data as { targets?: Array<{ target_id: string; display_name: string; host: string }> }).targets) ?? []) {
        if (tgt?.target_id && !hosts.some((h) => h.server_id === tgt.target_id)) {
          hosts.push({ server_id: tgt.target_id, name: tgt.display_name || tgt.target_id, host: tgt.host });
        }
      }
    }
    setRemoteHosts(hosts);
  }, [activeWorkspaceId]);

  useEffect(() => {
    void loadHubData();
  }, [loadHubData, refreshToken]);

  const handleSwitchGitPlatform = (next: string) => {
    setGitPlatform(next);
    setGitProbeResult(null);
    const saved = savedGitPlatforms.find((g) => g.platform === next);
    if (saved) {
      setGitBaseUrl(saved.base_url || GIT_DEFAULT_BASE_URLS[next] || "");
      setGitUsername(saved.username || "");
    } else {
      setGitBaseUrl(GIT_DEFAULT_BASE_URLS[next] || "");
      setGitUsername("");
    }
  };

  const handleSaveGitAuth = async () => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "integrations_save",
        params: {
          input: {
            git_platform: gitPlatform,
            git_base_url: gitBaseUrl.trim(),
            git_username: gitUsername.trim(),
            git_token: gitToken.trim() || null,
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setGitToken("");
        setNotice(t("v2SettingsSavedMsg"));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleTestGitConnection = async () => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "integration_verify",
        params: { target: "git" },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const items = ((res.data as { results?: IntegrationProbeItemDto[] }).results) ?? [];
        const matched =
          items.find((it) => it.target.toLowerCase().includes(gitPlatform)) ?? items[0] ?? null;
        setGitProbeResult(matched);
        if (matched?.ok) {
          setNotice(t("gitTestConnOkMsg", { detail: matched.detail || `${matched.latency_ms} ms` }));
        } else {
          setErrorMsg(
            t("gitTestConnFailMsg", {
              detail: matched?.detail ?? t("v2MockVerifyFailedMsg"),
            })
          );
        }
      } else {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDeployGitea = async () => {
    const host = giteaTargetHost.trim() || "local";
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "git_org_gitea_deploy",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            target_host_id: host,
            container_name: giteaContainerName.trim() || "wpmmcc-org-gitea",
            image: "gitea/gitea:1.22.6",
            http_port: giteaHttpPort > 0 ? giteaHttpPort : 3000,
            ssh_port: giteaSshPort > 0 ? giteaSshPort : 2222,
            root_url: giteaRootUrl.trim() || null,
            admin_username: giteaAdminUser.trim() || null,
          },
        },
      });
      setGiteaDeployConfirmOpen(false);
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("gitOrgGiteaDeployedOk", { host }));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveBackupPlan = async () => {
    if (!planName.trim()) return;
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(projectDir || null, {
        command: "backup_plan_upsert",
        params: {
          req: {
            plan_id: null,
            workspace_id: activeWorkspaceId,
            name: planName.trim(),
            scope: planScope,
            target_id: null,
            project_dir: planScope === "project" ? projectDir.trim() || null : null,
            target_provider: planProvider,
            addressing_style: planAddressing.trim() || null,
            endpoint: planEndpoint.trim() || null,
            bucket_or_root: planBucket.trim() || null,
            region: planRegion.trim() || null,
            prefix: "wpmmcc-backups",
            access_key_or_user: planAk.trim() || null,
            secret_key_or_password: planSk || null,
            encryption_passphrase: planPassphrase || null,
            schedule_cron: planCron.trim() || null,
            retention_count: Number.isFinite(planRetention) && planRetention > 0 ? planRetention : 7,
            encrypt: planEncrypt,
            enabled: true,
            storage_mode: isOrgWorkspace ? "org_escrow" : "personal",
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setPlanSk("");
        setPlanPassphrase("");
        setNotice(t("backupPlanSavedOk", { name: planName.trim() }));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleTestBackupPlan = async (planId: string) => {
    setTestingPlanId(planId);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "backup_plan_test",
        params: { plan_id: planId },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const d = res.data as {
          ok?: boolean;
          latency_ms?: number;
          detail?: string;
          message?: string;
        };
        const ok = d.ok !== false;
        const ms = Number(d.latency_ms ?? 0);
        const detail = d.detail || d.message || (ok ? "OK" : "FAIL");
        setPlanTestById((prev) => ({ ...prev, [planId]: { ok, detail, ms } }));
        if (ok) {
          setNotice(t("backupPlanTestOkMsg", { ms, detail }));
        } else {
          setErrorMsg(t("backupPlanTestFailMsg", { detail }));
        }
      } else {
        const detail = formatHumanErrorText(res.error, lang);
        setPlanTestById((prev) => ({ ...prev, [planId]: { ok: false, detail, ms: 0 } }));
        setErrorMsg(t("backupPlanTestFailMsg", { detail }));
      }
    } finally {
      setTestingPlanId(null);
    }
  };

  const handleRunBackupPlan = async (plan: BackupPlanRecordDto) => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(plan.project_dir || projectDir || null, {
        command: "backup_plan_run",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            plan_id: plan.plan_id,
            note: null,
            encryption_passphrase: planPassphrase || null,
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        const d = (res.data ?? {}) as { backup?: { backup_id?: string } };
        setNotice(t("backupPlanRunOk", { id: d.backup?.backup_id ?? plan.plan_id }));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreBackup = async (backup: BackupRecordDto) => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(projectDir || null, {
        command: "backup_restore",
        params: {
          backup_id: backup.backup_id,
          target_dir:
            restoreTargetDir.trim() ||
            (backup.scope === "project" ? projectDir || null : null),
          prefer_remote_download: true,
          passphrase: restorePassphrase.trim() || null,
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        const rep = (res.data as { report?: { backup_id: string; restored_files_count: number } } | null)?.report;
        setNotice(
          t("v2BackupRestoredMsg", {
            id: rep?.backup_id ?? backup.backup_id,
            files: rep?.restored_files_count ?? 0,
          })
        );
        onProjectsChanged();
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveCfTunnel = async () => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "integrations_save",
        params: {
          input: {
            cf_tunnel_enabled: true,
            cf_tunnel_account_id: cfAccountId.trim(),
            cf_tunnel_zone_domain: cfZone.trim(),
            cf_tunnel_name: cfTunnelName.trim(),
            cf_tunnel_token: cfToken.trim() || null,
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setCfToken("");
        setNotice(t("v2SettingsSavedMsg"));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyCfTunnel = async () => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "integration_verify",
        params: { target: "cf_tunnel" },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const items = ((res.data as { results?: IntegrationProbeItemDto[] }).results) ?? [];
        const matched = items[0] ?? null;
        setCfProbeResult(matched);
        if (matched?.ok) {
          setNotice(t("v2MockVerifyPassedMsg", { count: items.length }));
        } else {
          setErrorMsg(matched?.detail ?? t("v2MockVerifyFailedMsg"));
        }
      } else {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleReverseBind = async () => {
    const cleanDomain = tunnelDomain.trim().toLowerCase();
    if (!isValidRfc1123Domain(cleanDomain)) {
      setErrorMsg(t("tunnelInvalidDomainErr"));
      return;
    }
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const parsedPort = Number.parseInt(tunnelRemotePort.trim(), 10);
      const res = await dispatch(null, {
        command: "tunnel_reverse_bind",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            target_host_id: tunnelHost.trim() || "local",
            tunnel_domain: cleanDomain,
            local_target_url: tunnelLocalUrl.trim(),
            remote_bind_port:
              tunnelMode === "ssh_reverse_caddy" && Number.isFinite(parsedPort) && parsedPort > 0
                ? parsedPort
                : null,
            container_id: null,
            project_id: null,
            tunnel_mode: tunnelMode,
            enable_https: tunnelHttps,
            enabled: true,
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("tunnelBindOk", { domain: cleanDomain }));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUnbindTunnel = async (routeId: string) => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "tunnel_reverse_unbind",
        params: { workspace_id: activeWorkspaceId, route_id: routeId },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("extTunnelUnboundOkMsg", { id: routeId }));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDeployCaddy = async () => {
    const cleanDomain = tunnelDomain.trim().toLowerCase();
    if (!isValidRfc1123Domain(cleanDomain)) {
      setCaddyConfirmOpen(false);
      setErrorMsg(t("tunnelInvalidDomainErr"));
      return;
    }
    const host = tunnelHost.trim() || "local";
    const parsedPort = Number.parseInt(tunnelRemotePort.trim(), 10);
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "tunnel_caddy_deploy",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            target_host_id: host,
            admin_listen_addr: "127.0.0.1:2019",
            image: "caddy:2-alpine",
            domains: [cleanDomain],
            upstream_port: Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 8080,
            enable_https: tunnelHttps,
          },
        },
      });
      setCaddyConfirmOpen(false);
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setNotice(t("tunnelCaddyDeployOk", { host }));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveByoModel = async () => {
    if (!byoName.trim() || !byoBaseUrl.trim() || !byoModel.trim()) {
      setErrorMsg(t("wfByoRequiredFieldsErr"));
      return;
    }
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "byo_model_config_upsert",
        params: {
          req: {
            config_id: byoEditId,
            name: byoName.trim(),
            provider_kind: byoProviderKind,
            base_url: byoBaseUrl.trim(),
            model: byoModel.trim(),
            api_key: byoApiKey.trim() || null,
            workspace_id: activeWorkspaceId,
          },
        },
      });
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        setByoEditId(null);
        setByoName("");
        setByoBaseUrl("");
        setByoModel("");
        setByoApiKey("");
        setNotice(t("wfByoSavedOk", { name: byoName.trim() }));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleTestByoModel = async (cfg: ByoModelProviderConfigDto) => {
    setTestingByoId(cfg.config_id);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "byo_model_config_test",
        params: {
          workspace_id: activeWorkspaceId,
          config_id: cfg.config_id,
        },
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
          setErrorMsg(t("byoModelTestFailMsg", { name: cfg.name, detail }));
        }
      } else {
        const detail = formatHumanErrorText(res.error, lang);
        setByoTestById((prev) => ({ ...prev, [cfg.config_id]: { ok: false, detail, ms: 0 } }));
        setErrorMsg(t("byoModelTestFailMsg", { name: cfg.name, detail }));
      }
    } finally {
      setTestingByoId(null);
    }
  };

  const handleDeleteByoModel = async (cfg: ByoModelProviderConfigDto) => {
    setBusy(true);
    setNotice(null);
    setErrorMsg(null);
    try {
      const res = await dispatch(null, {
        command: "byo_model_config_delete",
        params: {
          workspace_id: activeWorkspaceId,
          config_id: cfg.config_id,
        },
      });
      setConfirmDeleteByoId(null);
      if (!res.ok) {
        setErrorMsg(formatHumanErrorText(res.error, lang));
      } else {
        if (byoEditId === cfg.config_id) {
          setByoEditId(null);
          setByoName("");
          setByoBaseUrl("");
          setByoModel("");
          setByoApiKey("");
        }
        setNotice(t("byoModelDeleteOkMsg", { name: cfg.name }));
        await loadHubData();
      }
    } finally {
      setBusy(false);
    }
  };

  const activeGitSaved = savedGitPlatforms.find((g) => g.platform === gitPlatform);

  const navigateGlobal = (view: "mcp" | "agents" | "workflows") => {
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("wpmmcc:navigate-global", { detail: { view } }));
    }
  };

  return (
    <div data-testid="integrations-view" className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="integrations-hub">{t("integrationsDesc")}</TipBanner>

      {/* Ecosystem Quick-Navigation Strip */}
      <div
        data-testid="integrations-ecosystem-nav"
        className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-ink-50/70 px-3.5 py-2.5 text-xs"
      >
        <span className="text-[11px] font-semibold uppercase tracking-wide text-ink-600">
          {t("ux4IntEcoStripLabel")}
        </span>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="integrations-eco-nav-mcp"
            onClick={() => navigateGlobal("mcp")}
            title={t("ux4IntEcoMcpDesc")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs font-medium text-ink-800 transition hover:border-accent hover:text-accent"
          >
            <Plug className="h-3.5 w-3.5 text-accent" />
            <span>{t("shellGlobalMcp")}</span>
            <ArrowRight className="h-3 w-3 text-ink-400" />
          </button>
          <button
            type="button"
            data-testid="integrations-eco-nav-agents"
            onClick={() => navigateGlobal("agents")}
            title={t("ux4IntEcoAgentsDesc")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs font-medium text-ink-800 transition hover:border-accent hover:text-accent"
          >
            <Bot className="h-3.5 w-3.5 text-accent" />
            <span>{t("ux4IntEcoAgentsLabel")}</span>
            <ArrowRight className="h-3 w-3 text-ink-400" />
          </button>
          <button
            type="button"
            data-testid="integrations-eco-nav-workflows"
            onClick={() => navigateGlobal("workflows")}
            title={t("ux4IntEcoWorkflowsDesc")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs font-medium text-ink-800 transition hover:border-accent hover:text-accent"
          >
            <Workflow className="h-3.5 w-3.5 text-accent" />
            <span>{t("ux4IntEcoWorkflowsLabel")}</span>
            <ArrowRight className="h-3 w-3 text-ink-400" />
          </button>
        </div>
      </div>

      <div
        data-testid="integrations-subtabs"
        className="flex flex-wrap items-center gap-2 rounded-xl border border-ink-200 bg-white p-2"
      >
        {INTEGRATIONS_SUBTABS.map((item) => {
          const active = subTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              data-testid={`integrations-subtab-${item.id}`}
              aria-pressed={active}
              onClick={() => {
                setSubTab(item.id);
                setNotice(null);
                setErrorMsg(null);
              }}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                active
                  ? "border-ink-900 bg-ink-900 text-white"
                  : "border-ink-200 bg-white text-ink-700 hover:bg-ink-50"
              }`}
            >
              {item.id === "connectors" && <Database className="h-3.5 w-3.5" />}
              {item.id === "git" && <GitBranch className="h-3.5 w-3.5" />}
              {item.id === "storage" && <HardDrive className="h-3.5 w-3.5" />}
              {item.id === "hosts" && <Server className="h-3.5 w-3.5" />}
              {item.id === "tunnels" && <Globe className="h-3.5 w-3.5" />}
              {item.id === "models" && <Cpu className="h-3.5 w-3.5" />}
              <span>{t(item.labelKey)}</span>
            </button>
          );
        })}
      </div>

      {notice && (
        <div
          role="status"
          data-testid="integrations-notice"
          className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" />
          <span>{notice}</span>
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          data-testid="integrations-error"
          className="flex items-center gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-700" />
          <span className="break-all">{errorMsg}</span>
        </div>
      )}

      {/* Sub-tab 1: SaaS & MCP Platform Connectors */}
      {subTab === "connectors" && (
        <FadeAppsCenterView
          activeWorkspace={activeWorkspace}
          refreshToken={refreshToken}
          connectorsOnly={true}
          onProjectsChanged={onProjectsChanged}
          onOpenProjectDir={onOpenProjectDir}
          projects={projects}
        />
      )}

      {/* Sub-tab 2: Git Hosting & Self-Hosted Gitea */}
      {subTab === "git" && (
        <div data-testid="integrations-git-panel" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("gitPersonalBindTitle")}
              desc={t("v2GitAuthPanelDesc")}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  {activeGitSaved?.token_configured && (
                    <Badge tone="good">{t("wfByoApiKeyConfiguredBadge")}</Badge>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="integrations-git-test-btn"
                    disabled={busy}
                    onClick={() => void handleTestGitConnection()}
                  >
                    <Activity className="h-3.5 w-3.5" />
                    <span>{t("gitTestConnBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="integrations-git-save-btn"
                    disabled={busy}
                    onClick={() => void handleSaveGitAuth()}
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>{t("v2SaveConfigBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-2">
              <Field label={t("v2GitPlatformSelectLabel")}>
                <select
                  data-testid="integrations-git-platform-select"
                  value={gitPlatform}
                  onChange={(e) => handleSwitchGitPlatform(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="github">{t("gitPlatformGithub")}</option>
                  <option value="gitlab">{t("gitPlatformGitlab")}</option>
                  <option value="gitee">{t("gitPlatformGitee")}</option>
                  <option value="gitea">{t("gitPlatformGitea")}</option>
                </select>
              </Field>
              <Field label={t("settingsGitApiUrlLabel")}>
                <input
                  type="text"
                  data-testid="integrations-git-base-url-input"
                  value={gitBaseUrl}
                  onChange={(e) => setGitBaseUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitUsernameLabel")}>
                <input
                  type="text"
                  data-testid="integrations-git-username-input"
                  value={gitUsername}
                  onChange={(e) => setGitUsername(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("settingsGitTokenLabel")}>
                <input
                  type="password"
                  data-testid="integrations-git-token-input"
                  value={gitToken}
                  onChange={(e) => setGitToken(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
            {gitProbeResult && (
              <div
                data-testid="integrations-git-probe-result"
                className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 bg-ink-50/50 px-4 py-2.5 text-xs"
              >
                <span className="font-mono text-[11px] text-ink-700">
                  {`${gitProbeResult.target} · ${gitProbeResult.endpoint} (${gitProbeResult.latency_ms} ms) — ${gitProbeResult.detail}`}
                </span>
                <Badge tone={gitProbeResult.ok ? "good" : "warn"}>
                  {gitProbeResult.ok ? "OK" : "FAIL"}
                </Badge>
              </div>
            )}
          </Panel>

          <Panel data-testid="integrations-gitea-deploy-panel">
            <PanelHeader
              title={t("gitPlatformOrgGitea")}
              desc={t("gitOrgRepoTitle")}
              action={
                <Button
                  size="sm"
                  data-testid="integrations-gitea-deploy-btn"
                  disabled={busy}
                  onClick={() => setGiteaDeployConfirmOpen(true)}
                >
                  <GitBranch className="h-3.5 w-3.5" />
                  <span>{t("gitOrgGiteaDeployBtn")}</span>
                </Button>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("tunnelHostLabel")}>
                <select
                  value={giteaTargetHost}
                  onChange={(e) => setGiteaTargetHost(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="local">local</option>
                  {remoteHosts.map((h) => (
                    <option key={h.server_id} value={h.server_id}>
                      {h.name} ({h.server_id})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("settingsGiteaContainerNameLabel")}>
                <input
                  type="text"
                  value={giteaContainerName}
                  onChange={(e) => setGiteaContainerName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaImageLabel")}>
                <input
                  type="text"
                  readOnly
                  value="gitea/gitea:1.22.6"
                  className="w-full rounded-lg border border-ink-200 bg-ink-50 px-3 py-1.5 font-mono text-xs text-ink-600"
                />
              </Field>
              <Field label={t("settingsGiteaHttpPortLabel")}>
                <input
                  type="number"
                  value={giteaHttpPort}
                  onChange={(e) => setGiteaHttpPort(Number.parseInt(e.target.value, 10) || 3000)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaSshPortLabel")}>
                <input
                  type="number"
                  value={giteaSshPort}
                  onChange={(e) => setGiteaSshPort(Number.parseInt(e.target.value, 10) || 2222)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaRootUrlLabel")}>
                <input
                  type="text"
                  value={giteaRootUrl}
                  onChange={(e) => setGiteaRootUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaAdminUserLabel")}>
                <input
                  type="text"
                  value={giteaAdminUser}
                  onChange={(e) => setGiteaAdminUser(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
          </Panel>
        </div>
      )}

      {/* Sub-tab 3: Cloud Storage & Encrypted Backup Plans */}
      {subTab === "storage" && (
        <div data-testid="integrations-storage-panel" className="space-y-4">
          <Panel>
            <PanelHeader
              title={
                <span className="inline-flex items-center gap-1.5">
                  <Cloud className="h-4 w-4 text-accent" />
                  <span>{t("backupPlanTitle")}</span>
                </span>
              }
              desc={t("backupPlanSubtitle")}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="good">
                    <span className="inline-flex items-center gap-1">
                      <ShieldCheck className="h-3 w-3" />
                      WPMBAK1 · ChaCha20-Poly1305
                    </span>
                  </Badge>
                  <Button
                    size="sm"
                    data-testid="integrations-backup-plan-save-btn"
                    disabled={busy || !planName.trim()}
                    onClick={() => void handleSaveBackupPlan()}
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>{t("backupPlanCreateBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("backupPlanNameLabel")}>
                <input
                  type="text"
                  value={planName}
                  onChange={(e) => setPlanName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("backupPlanProviderLabel")}>
                <select
                  data-testid="integrations-backup-provider-select"
                  value={planProvider}
                  onChange={(e) => {
                    const next = e.target.value as BackupProviderKind;
                    setPlanProvider(next);
                    const def = BACKUP_PROVIDER_DEFAULTS[next];
                    if (def) {
                      setPlanAddressing(def.addressing);
                      setPlanRegion(def.region);
                      setPlanEndpoint(def.endpointHint);
                    }
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="oss">{t("backupProviderOss")}</option>
                  <option value="cos">{t("backupProviderCos")}</option>
                  <option value="obs">{t("backupProviderObs")}</option>
                  <option value="r2">{t("backupProviderR2")}</option>
                  <option value="s3">{t("backupProviderS3")}</option>
                  <option value="minio">{t("backupProviderMinio")}</option>
                  <option value="webdav">{t("backupProviderWebdav")}</option>
                </select>
              </Field>
              <Field label={t("backupPlanAddressingLabel")}>
                <select
                  value={planAddressing}
                  onChange={(e) => setPlanAddressing(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="virtual_hosted">virtual_hosted</option>
                  <option value="path_style">path_style</option>
                  <option value="webdav">webdav</option>
                </select>
              </Field>
              <Field label={t("backupPlanEndpointLabel")}>
                <input
                  type="text"
                  value={planEndpoint}
                  onChange={(e) => setPlanEndpoint(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanBucketLabel")}>
                <input
                  type="text"
                  value={planBucket}
                  onChange={(e) => setPlanBucket(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanRegionLabel")}>
                <input
                  type="text"
                  value={planRegion}
                  onChange={(e) => setPlanRegion(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsBackupScopeLabel")}>
                <select
                  value={planScope}
                  onChange={(e) =>
                    setPlanScope(e.target.value as "project" | "application" | "workspace")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="project">project</option>
                  <option value="application">application</option>
                  <option value="workspace">workspace</option>
                </select>
              </Field>
              <Field label={t("settingsBackupAkLabel")}>
                <input
                  type="text"
                  value={planAk}
                  onChange={(e) => setPlanAk(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsBackupSkLabel")}>
                <input
                  type="password"
                  value={planSk}
                  onChange={(e) => setPlanSk(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanCronLabel")}>
                <input
                  type="text"
                  value={planCron}
                  onChange={(e) => setPlanCron(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanRetentionLabel")}>
                <input
                  type="number"
                  min={1}
                  value={planRetention}
                  onChange={(e) => setPlanRetention(Number.parseInt(e.target.value, 10) || 1)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanPassphraseLabel")}>
                <input
                  type="password"
                  value={planPassphrase}
                  onChange={(e) => setPlanPassphrase(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-3">
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={planEncrypt}
                    onChange={(e) => setPlanEncrypt(e.target.checked)}
                  />
                  <Lock className="h-3.5 w-3.5 text-emerald-700" />
                  <span className="font-semibold text-emerald-950">
                    {t("backupPlanEncryptLabel")}
                  </span>
                </label>
              </div>
            </div>

            <div className="divide-y divide-ink-100 border-t border-ink-100">
              {backupPlans.length === 0 ? (
                <div className="px-4 py-4 text-xs text-ink-500">{t("backupPlanEmpty")}</div>
              ) : (
                backupPlans.map((p) => {
                  const testRes = planTestById[p.plan_id];
                  const isTesting = testingPlanId === p.plan_id;
                  return (
                    <div
                      key={p.plan_id}
                      data-testid={`integrations-backup-plan-row-${p.plan_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-ink-900">{p.name}</span>
                          <Badge tone="neutral">{p.target_provider.toUpperCase()}</Badge>
                          {p.encrypt && <Badge tone="good">WPMBAK1</Badge>}
                          <Badge tone={p.schedule_cron ? "accent" : "neutral"}>
                            {p.schedule_cron
                              ? t("backupPlanCronActiveBadge", { cron: p.schedule_cron })
                              : t("backupPlanManualOnlyBadge")}
                          </Badge>
                          {testRes && (
                            <Badge tone={testRes.ok ? "good" : "warn"}>
                              {testRes.ok ? `OK (${testRes.ms}ms)` : "FAIL"}
                            </Badge>
                          )}
                        </div>
                        <div className="truncate font-mono text-[11px] text-ink-500">
                          {`${p.scope} · ${p.endpoint} / ${p.bucket_or_root || "-"} · retention=${p.retention_count}${p.last_run_at ? ` · last=${p.last_run_at}` : ""}`}
                        </div>
                        {testRes && (
                          <div
                            className={`text-[11px] ${testRes.ok ? "text-emerald-700" : "text-rose-700"}`}
                          >
                            {testRes.detail}
                          </div>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`integrations-backup-plan-test-${p.plan_id}`}
                          disabled={busy || isTesting}
                          onClick={() => void handleTestBackupPlan(p.plan_id)}
                        >
                          <Activity className={`h-3.5 w-3.5 ${isTesting ? "animate-pulse" : ""}`} />
                          <span>
                            {isTesting ? t("backupPlanTestingBtn") : t("backupPlanTestBtn")}
                          </span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`integrations-backup-plan-run-${p.plan_id}`}
                          disabled={busy}
                          onClick={() => void handleRunBackupPlan(p)}
                        >
                          <Play className="h-3.5 w-3.5" />
                          <span>{t("backupPlanRunBtn")}</span>
                        </Button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2BackupCenterTitle")}
              desc={t("v2BackupCenterDesc")}
            />
            <div className="grid gap-2.5 border-b border-ink-100 bg-ink-50/40 px-4 py-3 text-xs md:grid-cols-2">
              <input
                type="password"
                value={restorePassphrase}
                onChange={(e) => setRestorePassphrase(e.target.value)}
                placeholder={t("backupRestorePassphrasePlaceholder")}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
              />
              <div className="flex gap-2">
                <input
                  type="text"
                  value={restoreTargetDir}
                  onChange={(e) => setRestoreTargetDir(e.target.value)}
                  placeholder={t("backupRestoreTargetDirPlaceholder")}
                  className="flex-1 rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    void pickDirectory().then((picked) => {
                      if (picked) setRestoreTargetDir(picked);
                    })
                  }
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t("backupRestorePickDirBtn")}</span>
                </Button>
              </div>
            </div>
            <div className="divide-y divide-ink-100">
              {backups.length === 0 ? (
                <div className="px-4 py-4 text-xs text-ink-500">{t("backupPlanEmpty")}</div>
              ) : (
                backups.map((b) => (
                  <div
                    key={b.backup_id}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0">
                      <span className="font-semibold text-ink-900">
                        {`${b.scope} · ${b.project_name ?? b.backup_id}`}
                      </span>
                      <div className="truncate font-mono text-[11px] text-ink-500">
                        {b.archive_path}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="good">{`${b.storage_target} · ${b.sync_status}`}</Badge>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleRestoreBackup(b)}
                      >
                        <RotateCcw className="h-3 w-3" />
                        <span>{t("v2BackupRestoreBtn")}</span>
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Panel>
        </div>
      )}

      {/* Sub-tab 4: Remote Hosts & 8 Server Panels */}
      {subTab === "hosts" && (
        <div data-testid="integrations-hosts-panel" className="space-y-4">
          <ServersView
            projectDir={projectDir}
            refreshToken={refreshToken}
            activeWorkspace={activeWorkspace}
            onGoContainers={onGoContainers}
            hideAdvancedRemotePanel={true}
          />
          <RemoteDeployPanel projectDir={projectDir} refreshToken={refreshToken} />
        </div>
      )}

      {/* Sub-tab 5: Tunnels & Domains (SSH Reverse + Loopback Caddy + Cloudflare Tunnel with Account ID) */}
      {subTab === "tunnels" && (
        <div data-testid="integrations-tunnels-panel" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("integrationsCfTunnelTitle")}
              desc={t("integrationsCfTunnelDesc")}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  {cfTokenConfigured && (
                    <Badge tone="good">{t("wfByoApiKeyConfiguredBadge")}</Badge>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="integrations-cf-verify-btn"
                    disabled={busy}
                    onClick={() => void handleVerifyCfTunnel()}
                  >
                    <Activity className="h-3.5 w-3.5" />
                    <span>{t("settingsCfVerifyBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="integrations-cf-save-btn"
                    disabled={busy}
                    onClick={() => void handleSaveCfTunnel()}
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>{t("v2SaveConfigBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-2">
              <Field label={t("settingsCfAccountIdLabel")}>
                <input
                  type="text"
                  data-testid="integrations-cf-account-id-input"
                  value={cfAccountId}
                  onChange={(e) => setCfAccountId(e.target.value)}
                  placeholder="0123456789abcdef0123456789abcdef"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2TunnelZoneLabel")}>
                <input
                  type="text"
                  value={cfZone}
                  onChange={(e) => setCfZone(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2TunnelNameLabel")}>
                <input
                  type="text"
                  value={cfTunnelName}
                  onChange={(e) => setCfTunnelName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label="Cloudflare Tunnel Token">
                <input
                  type="password"
                  value={cfToken}
                  onChange={(e) => setCfToken(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
            {cfProbeResult && (
              <div
                data-testid="integrations-cf-probe-result"
                className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 bg-ink-50/50 px-4 py-2.5 text-xs"
              >
                <span className="font-mono text-[11px] text-ink-700">
                  {`${cfProbeResult.target} · ${cfProbeResult.endpoint} (${cfProbeResult.latency_ms} ms) — ${cfProbeResult.detail}`}
                </span>
                <Badge tone={cfProbeResult.ok ? "good" : "warn"}>
                  {cfProbeResult.ok ? "OK" : "FAIL"}
                </Badge>
              </div>
            )}
          </Panel>

          <Panel>
            <PanelHeader
              title={t("tunnelTitle")}
              desc={t("tunnelSubtitle")}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="integrations-tunnel-caddy-deploy-btn"
                    disabled={busy || !isValidRfc1123Domain(tunnelDomain)}
                    onClick={() => setCaddyConfirmOpen(true)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("tunnelCaddyDeployBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="integrations-tunnel-reverse-bind-btn"
                    disabled={busy}
                    onClick={() => void handleReverseBind()}
                  >
                    <Globe className="h-3.5 w-3.5" />
                    <span>{t("tunnelReverseBindBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("tunnelModeLabel")}>
                <select
                  value={tunnelMode}
                  onChange={(e) =>
                    setTunnelMode(e.target.value as "cf_tunnel" | "ssh_reverse_caddy")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="cf_tunnel">{t("tunnelModeCf")}</option>
                  <option value="ssh_reverse_caddy">{t("tunnelModeSshCaddy")}</option>
                </select>
              </Field>
              <Field label={t("tunnelHostLabel")}>
                <select
                  value={tunnelHost}
                  onChange={(e) => setTunnelHost(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="local">local</option>
                  {remoteHosts.map((h) => (
                    <option key={h.server_id} value={h.server_id}>
                      {h.name} ({h.server_id})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("tunnelDomainLabel")}>
                <input
                  type="text"
                  value={tunnelDomain}
                  onChange={(e) => setTunnelDomain(e.target.value)}
                  placeholder={t("tunnelDomainPlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("tunnelLocalTargetLabel")}>
                <input
                  type="text"
                  value={tunnelLocalUrl}
                  onChange={(e) => setTunnelLocalUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("tunnelRemotePortLabel")}>
                <input
                  type="text"
                  value={tunnelRemotePort}
                  onChange={(e) => setTunnelRemotePort(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="flex items-end">
                <label className="flex w-full cursor-pointer items-center gap-2 rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2">
                  <input
                    type="checkbox"
                    checked={tunnelHttps}
                    onChange={(e) => setTunnelHttps(e.target.checked)}
                  />
                  <span className="font-medium text-ink-900">{t("tunnelEnableHttpsLabel")}</span>
                </label>
              </div>
            </div>
            <div className="divide-y divide-ink-100 border-t border-ink-100">
              {reverseRoutes.length === 0 ? (
                <div className="px-4 py-3 text-xs text-ink-500">{t("tunnelEmptyRoutes")}</div>
              ) : (
                reverseRoutes.map((r) => (
                  <div
                    key={r.route_id}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
                  >
                    <span className="font-mono text-ink-800">
                      {`${r.tunnel_mode} · https://${r.tunnel_domain} -> ${r.local_target_url} (host=${r.target_host_id}${r.remote_bind_port ? `:${r.remote_bind_port}` : ""})`}
                    </span>
                    <div className="flex items-center gap-2">
                      <Badge tone={r.status === "active" ? "good" : "warn"}>{r.status}</Badge>
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={busy}
                        onClick={() => void handleUnbindTunnel(r.route_id)}
                      >
                        <Link2Off className="h-3 w-3" />
                        <span>{t("extTunnelUnbindBtn")}</span>
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Panel>
        </div>
      )}

      {/* Sub-tab 6: BYO AI Model Providers */}
      {subTab === "models" && (
        <div data-testid="integrations-models-panel" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("integrationsModelsTitle")}
              desc={t("integrationsModelsDesc")}
              action={
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() => void loadHubData()}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>{t("v2RefreshBtn")}</span>
                </Button>
              }
            />
            <div className="space-y-4 px-4 py-4 text-xs">
              <div className="rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950">
                {t("wfByoZeroBuiltinNotice")}
              </div>

              <div className="space-y-2">
                {byoConfigs.length === 0 ? (
                  <EmptyHint>{t("wfByoEmptyHint")}</EmptyHint>
                ) : (
                  byoConfigs.map((cfg) => {
                    const testRes = byoTestById[cfg.config_id];
                    const isTesting = testingByoId === cfg.config_id;
                    const confirmingDel = confirmDeleteByoId === cfg.config_id;
                    return (
                      <div
                        key={cfg.config_id}
                        data-testid={`integrations-byo-row-${cfg.config_id}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-200 bg-ink-50/50 px-3 py-2.5"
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
                            <Badge tone="neutral">{cfg.provider_kind}</Badge>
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
                            {`${cfg.model} · ${cfg.base_url}`}
                          </div>
                          {testRes && (
                            <div
                              className={`mt-0.5 text-[11px] ${testRes.ok ? "text-emerald-700" : "text-rose-700"}`}
                            >
                              {testRes.detail}
                            </div>
                          )}
                        </button>
                        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`integrations-byo-test-${cfg.config_id}`}
                            disabled={busy || isTesting}
                            onClick={() => void handleTestByoModel(cfg)}
                          >
                            <Activity className={`h-3.5 w-3.5 ${isTesting ? "animate-pulse" : ""}`} />
                            <span>
                              {isTesting ? t("byoModelTestingBtn") : t("byoModelTestBtn")}
                            </span>
                          </Button>
                          {confirmingDel ? (
                            <>
                              <Button
                                size="sm"
                                variant="danger"
                                data-testid={`integrations-byo-delete-confirm-${cfg.config_id}`}
                                disabled={busy}
                                onClick={() => void handleDeleteByoModel(cfg)}
                              >
                                <span>{t("byoModelDeleteConfirmBtn")}</span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                onClick={() => setConfirmDeleteByoId(null)}
                              >
                                <span>{t("cancelBtn")}</span>
                              </Button>
                            </>
                          ) : (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`integrations-byo-delete-${cfg.config_id}`}
                              disabled={busy}
                              onClick={() => setConfirmDeleteByoId(cfg.config_id)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span>{t("byoModelDeleteBtn")}</span>
                            </Button>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              <div className="grid gap-3 border-t border-ink-100 pt-4 md:grid-cols-2">
                <Field label={t("wfByoNameLabel")}>
                  <input
                    data-testid="integrations-byo-name-input"
                    type="text"
                    value={byoName}
                    onChange={(e) => setByoName(e.target.value)}
                    placeholder="My OpenAI / Claude Proxy"
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
                  />
                </Field>
                <Field label={t("wfByoProviderKindLabel")}>
                  <select
                    data-testid="integrations-byo-provider-select"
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
                    data-testid="integrations-byo-baseurl-input"
                    type="url"
                    value={byoBaseUrl}
                    onChange={(e) => setByoBaseUrl(e.target.value)}
                    placeholder="https://api.openai.com/v1"
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label={t("wfByoModelLabel")}>
                  <input
                    data-testid="integrations-byo-model-input"
                    type="text"
                    value={byoModel}
                    onChange={(e) => setByoModel(e.target.value)}
                    placeholder="gpt-4o / claude-sonnet-4-20250514"
                    className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                  />
                </Field>
                <div className="md:col-span-2">
                  <Field label={t("wfByoApiKeyLabel")}>
                    <input
                      data-testid="integrations-byo-apikey-input"
                      type="password"
                      value={byoApiKey}
                      onChange={(e) => setByoApiKey(e.target.value)}
                      placeholder="sk-..."
                      className="w-full rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </div>
              </div>

              <div className="flex justify-end gap-2">
                {byoEditId && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setByoEditId(null);
                      setByoName("");
                      setByoBaseUrl("");
                      setByoModel("");
                      setByoApiKey("");
                    }}
                  >
                    <span>{t("cancelBtn")}</span>
                  </Button>
                )}
                <Button
                  size="sm"
                  data-testid="integrations-byo-save-btn"
                  disabled={busy}
                  onClick={() => void handleSaveByoModel()}
                >
                  <Save className="h-3.5 w-3.5" />
                  <span>{t("wfByoSaveBtn")}</span>
                </Button>
              </div>
            </div>
          </Panel>
        </div>
      )}

      <ConfirmL3Modal
        open={caddyConfirmOpen}
        title={t("tunnelCaddyConfirmTitle")}
        description={t("tunnelCaddyConfirmDesc", { host: tunnelHost.trim() || "local" })}
        targetSummary={`${tunnelHost.trim() || "local"} · 127.0.0.1:2019 · ${tunnelDomain.trim()}`}
        confirmLabel={t("tunnelCaddyDeployBtn")}
        busy={busy}
        onCancel={() => setCaddyConfirmOpen(false)}
        onConfirm={() => void handleConfirmDeployCaddy()}
      />

      <ConfirmL3Modal
        open={giteaDeployConfirmOpen}
        title={t("gitOrgGiteaConfirmTitle")}
        description={t("gitOrgGiteaConfirmDesc", { host: giteaTargetHost.trim() || "local" })}
        targetSummary={`${giteaTargetHost.trim() || "local"} · gitea/gitea:1.22.6 · HTTP:${giteaHttpPort}`}
        confirmLabel={t("gitOrgGiteaDeployBtn")}
        busy={busy}
        onCancel={() => setGiteaDeployConfirmOpen(false)}
        onConfirm={() => void handleConfirmDeployGitea()}
      />
    </div>
  );
}
