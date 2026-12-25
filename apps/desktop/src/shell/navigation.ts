import {
  Bot,
  Boxes,
  Building2,
  Cloud,
  Code2,
  Container,
  FileText,
  KanbanSquare,
  Layers,
  LayoutGrid,
  LayoutTemplate,
  Link2,
  ListChecks,
  PackageCheck,
  Plug,
  Radio,
  Server,
  Settings,
  Shield,
  Terminal,
  TestTube2,
  TriangleAlert,
  UserRound,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import type { MessageKey, TranslateFn } from "../i18n";

export type GlobalViewId =
  | "home"
  | "projects"
  | "apps"
  | "mcp"
  | "agents"
  | "solutions"
  | "channels"
  | "templates"
  | "workflows"
  | "containers"
  | "servers"
  | "integrations"
  | "org_admin"
  | "tasks"
  | "settings"
  | "account"
  | "cli";

export type ProjectViewId =
  | "overview"
  | "environment"
  | "resources"
  | "board"
  | "preview"
  | "issues"
  | "safety"
  | "collab"
  | "delivery";

export type ShellLocation =
  | { kind: "global"; view: GlobalViewId }
  | { kind: "project"; view: ProjectViewId };

export type GlobalNavGroupId = "core" | "secondary" | "org";

export interface GlobalViewDef {
  id: GlobalViewId;
  labelKey: MessageKey;
  descKey: MessageKey;
  icon: LucideIcon;
  navGroup: GlobalNavGroupId;
  orgOnly?: boolean;
}

export interface GlobalNavGroupDef {
  id: GlobalNavGroupId;
  shortLabelKey: MessageKey;
  labelKey: MessageKey;
  items: readonly GlobalViewDef[];
}

export interface ProjectViewDef {
  id: ProjectViewId;
  labelKey: MessageKey;
  icon: LucideIcon;
}

export const GLOBAL_VIEWS: readonly GlobalViewDef[] = [
  { id: "home", labelKey: "shellGlobalWorkbench", descKey: "shellGlobalWorkbenchDesc", icon: Boxes, navGroup: "secondary" },
  { id: "projects", labelKey: "shellGlobalProjects", descKey: "shellGlobalProjectsDesc", icon: Code2, navGroup: "core" },
  { id: "apps", labelKey: "shellGlobalApps", descKey: "shellGlobalAppsDesc", icon: LayoutGrid, navGroup: "core" },
  { id: "containers", labelKey: "shellGlobalContainers", descKey: "shellGlobalContainersDesc", icon: Container, navGroup: "core" },
  { id: "mcp", labelKey: "shellGlobalMcp", descKey: "shellGlobalMcpDesc", icon: Plug, navGroup: "core" },
  { id: "agents", labelKey: "shellGlobalAgents", descKey: "shellGlobalAgentsDesc", icon: Bot, navGroup: "core" },
  { id: "solutions", labelKey: "shellGlobalSolutions", descKey: "shellGlobalSolutionsDesc", icon: Layers, navGroup: "core" },
  { id: "channels", labelKey: "shellGlobalChannels", descKey: "shellGlobalChannelsDesc", icon: Radio, navGroup: "core" },
  { id: "workflows", labelKey: "shellGlobalWorkflows", descKey: "shellGlobalWorkflowsDesc", icon: Workflow, navGroup: "secondary" },
  { id: "tasks", labelKey: "shellGlobalTasks", descKey: "shellGlobalTasksDesc", icon: ListChecks, navGroup: "secondary" },
  { id: "servers", labelKey: "shellGlobalServers", descKey: "shellGlobalServersDesc", icon: Server, navGroup: "secondary" },
  { id: "integrations", labelKey: "shellGlobalIntegrations", descKey: "shellGlobalIntegrationsDesc", icon: Link2, navGroup: "secondary" },
  { id: "settings", labelKey: "shellGlobalSettings", descKey: "shellGlobalSettingsDesc", icon: Settings, navGroup: "secondary" },
  {
    id: "templates",
    labelKey: "shellGlobalTemplates",
    descKey: "shellGlobalTemplatesDesc",
    icon: LayoutTemplate,
    navGroup: "org",
    orgOnly: true,
  },
  {
    id: "org_admin",
    labelKey: "shellGlobalOrgAdmin",
    descKey: "shellGlobalOrgAdminDesc",
    icon: Building2,
    navGroup: "org",
    orgOnly: true,
  },
];

/** Core workbench menus for all users. */
export const CORE_GLOBAL_VIEW_IDS: readonly GlobalViewId[] = [
  "projects",
  "apps",
  "containers",
  "mcp",
  "agents",
  "solutions",
  "channels",
];

/** Secondary navigation order. */
export const SECONDARY_GLOBAL_VIEW_IDS: readonly GlobalViewId[] = [
  "home",
  "workflows",
  "tasks",
  "servers",
  "integrations",
  "settings",
];

/** Channel-only navigation entries (shown strictly in channel workspaces). */
export const ORG_GLOBAL_VIEW_IDS: readonly GlobalViewId[] = ["templates", "org_admin"];

export const TOPBAR_EXTRA_VIEW_DEFS: Record<"account" | "cli", GlobalViewDef> = {
  account: {
    id: "account",
    labelKey: "shellGlobalAccount",
    descKey: "shellGlobalAccountDesc",
    icon: UserRound,
    navGroup: "secondary",
  },
  cli: {
    id: "cli",
    labelKey: "shellGlobalCli",
    descKey: "shellGlobalCliDesc",
    icon: Terminal,
    navGroup: "secondary",
  },
};

export function resolveGlobalViewDef(view: GlobalViewId): GlobalViewDef {
  if (view === "account" || view === "cli") {
    return TOPBAR_EXTRA_VIEW_DEFS[view];
  }
  return GLOBAL_VIEWS.find((g) => g.id === view) ?? GLOBAL_VIEWS[0];
}

export function visibleGlobalViewsForWorkspace(isOrgWorkspace: boolean): readonly GlobalViewDef[] {
  return isOrgWorkspace ? GLOBAL_VIEWS : GLOBAL_VIEWS.filter((v) => !v.orgOnly);
}

export function groupedGlobalViewsForWorkspace(
  isOrgWorkspace: boolean
): readonly GlobalNavGroupDef[] {
  const byId = new Map<GlobalViewId, GlobalViewDef>(GLOBAL_VIEWS.map((v) => [v.id, v]));
  const pick = (ids: readonly GlobalViewId[]) =>
    ids.map((id) => byId.get(id)).filter((v): v is GlobalViewDef => Boolean(v));

  const groups: GlobalNavGroupDef[] = [
    {
      id: "core",
      shortLabelKey: "shellNavGroupCore",
      labelKey: "shellNavGroupCoreFull",
      items: pick(CORE_GLOBAL_VIEW_IDS),
    },
    {
      id: "secondary",
      shortLabelKey: "shellNavGroupSecondary",
      labelKey: "shellNavGroupSecondaryFull",
      items: pick(SECONDARY_GLOBAL_VIEW_IDS),
    },
  ];

  if (isOrgWorkspace) {
    groups.push({
      id: "org",
      shortLabelKey: "shellNavGroupOrg",
      labelKey: "shellNavGroupOrgFull",
      items: pick(ORG_GLOBAL_VIEW_IDS),
    });
  }

  return groups;
}

export const PROJECT_VIEWS: readonly ProjectViewDef[] = [
  { id: "overview", labelKey: "navCharter", icon: FileText },
  { id: "environment", labelKey: "navEnvironment", icon: Container },
  { id: "resources", labelKey: "navResources", icon: Link2 },
  { id: "board", labelKey: "navBoard", icon: KanbanSquare },
  { id: "preview", labelKey: "navPreview", icon: TestTube2 },
  { id: "issues", labelKey: "navIssues", icon: TriangleAlert },
  { id: "safety", labelKey: "navSafety", icon: Shield },
  { id: "collab", labelKey: "navCollab", icon: Cloud },
  { id: "delivery", labelKey: "navDelivery", icon: PackageCheck },
];

export const PROJECT_NAV_ITEMS: readonly ProjectViewDef[] = PROJECT_VIEWS;

export function projectProfileLabelKey(profile: string | null | undefined): MessageKey {
  switch (profile) {
    case "web":
      return "shellModeWeb";
    case "script":
      return "shellModeScript";
    case "ai-llm":
      return "shellModeAi";
    case "monorepo":
      return "shellModeMulti";
    case "app":
      return "shellModeApp";
    case "hardware":
      return "shellModeHardware";
    default:
      return "shellModeWeb";
  }
}

export function projectModeLabelKey(mode: string | null | undefined): MessageKey {
  switch (mode) {
    case "CONTENT_LOCAL":
      return "shellModeContentLocal";
    case "DEPLOY_PROD":
      return "shellModeDeployProd";
    case "DEV_LOCAL":
    default:
      return "shellModeDevLocal";
  }
}

export type PrimaryCtaSpec =
  | { kind: "goto_project_view"; view: ProjectViewId; labelKey: MessageKey }
  | { kind: "open_wizard"; labelKey: MessageKey }
  | { kind: "refresh_doctor"; labelKey: MessageKey };

export function primaryCtaFor(
  location: ShellLocation,
  profile: string | null | undefined
): PrimaryCtaSpec | null {
  if (location.kind === "project") {
    switch (profile) {
      case "web":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenPreview" };
      case "script":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaRunTask" };
      case "ai-llm":
        return { kind: "goto_project_view", view: "preview", labelKey: "shellCtaOpenEval" };
      default:
        return { kind: "goto_project_view", view: "environment", labelKey: "shellCtaManageServices" };
    }
  }

  switch (location.view) {
    case "home":
    case "projects":
      return { kind: "open_wizard", labelKey: "shellCtaNewProject" };
    case "templates":
      return { kind: "open_wizard", labelKey: "shellCtaOpenWizard" };
    case "solutions":
      return null;
    default:
      return null;
  }
}

export interface PaletteProjectBrief {
  root_path: string;
  name: string;
}

export interface PaletteItem {
  id: string;
  groupKey: MessageKey;
  label: string;
  keywords: string;
  action:
    | { kind: "global"; view: GlobalViewId }
    | { kind: "project_view"; view: ProjectViewId }
    | { kind: "select_project"; projectDir: string }
    | { kind: "open_wizard" }
    | { kind: "refresh_doctor" }
    | { kind: "toggle_locale" };
}

export function buildPaletteItems(params: {
  t: TranslateFn;
  hasActiveProject: boolean;
  projects: readonly PaletteProjectBrief[];
  isOrgWorkspace?: boolean;
}): PaletteItem[] {
  const { t, hasActiveProject, projects, isOrgWorkspace = false } = params;
  const items: PaletteItem[] = [];

  for (const g of visibleGlobalViewsForWorkspace(isOrgWorkspace)) {
    items.push({
      id: `global:${g.id}`,
      groupKey: "shellCommandGroupGlobal",
      label: t(g.labelKey),
      keywords: `${g.id} ${t(g.labelKey)} ${t(g.descKey)}`,
      action: { kind: "global", view: g.id },
    });
  }
  for (const extra of Object.values(TOPBAR_EXTRA_VIEW_DEFS)) {
    items.push({
      id: `global:${extra.id}`,
      groupKey: "shellCommandGroupGlobal",
      label: t(extra.labelKey),
      keywords: `${extra.id} ${t(extra.labelKey)} ${t(extra.descKey)}`,
      action: { kind: "global", view: extra.id },
    });
  }

  if (hasActiveProject) {
    for (const p of PROJECT_VIEWS) {
      items.push({
        id: `proj-view:${p.id}`,
        groupKey: "shellCommandGroupProject",
        label: t(p.labelKey),
        keywords: `${p.id} ${t(p.labelKey)}`,
        action: { kind: "project_view", view: p.id },
      });
    }
  }

  for (const proj of projects) {
    items.push({
      id: `project:${proj.root_path}`,
      groupKey: "shellCommandGroupProjects",
      label: proj.name || proj.root_path,
      keywords: `${proj.name} ${proj.root_path}`,
      action: { kind: "select_project", projectDir: proj.root_path },
    });
  }

  items.push(
    {
      id: "action:wizard",
      groupKey: "shellCommandGroupActions",
      label: t("shellNewProjectBtn"),
      keywords: `wizard new create project ${t("shellNewProjectBtn")}`,
      action: { kind: "open_wizard" },
    },
    {
      id: "action:doctor",
      groupKey: "shellCommandGroupActions",
      label: t("shellCtaRefreshDoctor"),
      keywords: `doctor hardware refresh ${t("shellCtaRefreshDoctor")}`,
      action: { kind: "refresh_doctor" },
    },
    {
      id: "action:locale",
      groupKey: "shellCommandGroupActions",
      label: "Switch ZH / EN",
      keywords: "language locale switch zh en",
      action: { kind: "toggle_locale" },
    }
  );

  return items;
}

export function filterPaletteItems(items: readonly PaletteItem[], query: string): PaletteItem[] {
  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return [...items];
  return items.filter(
    (item) =>
      item.label.toLowerCase().includes(trimmed) ||
      item.keywords.toLowerCase().includes(trimmed)
  );
}
