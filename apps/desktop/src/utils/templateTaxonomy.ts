import type { CatalogTaxonomyBundle } from "../bindings";
import type { MessageKey } from "../i18n";

export interface TemplateTaxonomySubItem {
  id: string;
  labelKey: MessageKey;
}

export interface TemplateTaxonomyPrimaryGroup {
  id: string;
  labelKey: MessageKey;
  subcategories: readonly TemplateTaxonomySubItem[];
}

/**
 * Starter-template canonical 9-group / 37-subcategory taxonomy (used by starter creation & pack dialogs).
 */
export const TEMPLATE_CATEGORY_TAXONOMY: readonly TemplateTaxonomyPrimaryGroup[] = [
  {
    id: "web-content",
    labelKey: "tplCatPrimaryWebContent",
    subcategories: [
      { id: "cms", labelKey: "tplCatSubCms" },
      { id: "commerce-cms", labelKey: "tplCatSubCommerceCms" },
      { id: "docs-blog", labelKey: "tplCatSubDocsBlog" },
      { id: "docs", labelKey: "tplCatSubDocs" },
    ],
  },
  {
    id: "app-backend",
    labelKey: "tplCatPrimaryAppBackend",
    subcategories: [
      { id: "fullstack", labelKey: "tplCatSubFullstack" },
      { id: "fullstack-monorepo", labelKey: "tplCatSubFullstackMonorepo" },
      { id: "admin-saas", labelKey: "tplCatSubAdminSaas" },
      { id: "baas", labelKey: "tplCatSubBaas" },
      { id: "api", labelKey: "tplCatSubApi" },
      { id: "lowcode", labelKey: "tplCatSubLowcode" },
    ],
  },
  {
    id: "ai-agents",
    labelKey: "tplCatPrimaryAiAgents",
    subcategories: [
      { id: "rag", labelKey: "tplCatSubRag" },
      { id: "search-rag", labelKey: "tplCatSubSearchRag" },
      { id: "mcp-agent", labelKey: "tplCatSubMcpAgent" },
      { id: "vector-db", labelKey: "tplCatSubVectorDb" },
      { id: "llm-ops", labelKey: "tplCatSubLlmOps" },
    ],
  },
  {
    id: "data-bi",
    labelKey: "tplCatPrimaryDataBi",
    subcategories: [
      { id: "database", labelKey: "tplCatSubDatabase" },
      { id: "data-etl", labelKey: "tplCatSubDataEtl" },
      { id: "bi", labelKey: "tplCatSubBi" },
      { id: "analytics", labelKey: "tplCatSubAnalytics" },
      { id: "data-app", labelKey: "tplCatSubDataApp" },
      { id: "storage", labelKey: "tplCatSubStorage" },
    ],
  },
  {
    id: "automation-ops",
    labelKey: "tplCatPrimaryAutomationOps",
    subcategories: [
      { id: "automation", labelKey: "tplCatSubAutomation" },
      { id: "messaging", labelKey: "tplCatSubMessaging" },
      { id: "observability", labelKey: "tplCatSubObservability" },
      { id: "search", labelKey: "tplCatSubSearch" },
      { id: "growth", labelKey: "tplCatSubGrowth" },
    ],
  },
  {
    id: "client-apps",
    labelKey: "tplCatPrimaryClientApps",
    subcategories: [
      { id: "desktop-app", labelKey: "tplCatSubDesktopApp" },
      { id: "mobile-cross", labelKey: "tplCatSubMobileCross" },
    ],
  },
  {
    id: "hardware-iot",
    labelKey: "tplCatPrimaryHardwareIot",
    subcategories: [
      { id: "embedded-esp32", labelKey: "tplCatSubEmbeddedEsp32" },
      { id: "iot", labelKey: "tplCatSubIot" },
      { id: "telemetry", labelKey: "tplCatSubTelemetry" },
      { id: "iot-logger", labelKey: "tplCatSubIotLogger" },
    ],
  },
  {
    id: "collab-office",
    labelKey: "tplCatPrimaryCollabOffice",
    subcategories: [
      { id: "collab-docs", labelKey: "tplCatSubCollabDocs" },
      { id: "im-bot", labelKey: "tplCatSubImBot" },
      { id: "project-mgmt", labelKey: "tplCatSubProjectMgmt" },
      { id: "crm-erp", labelKey: "tplCatSubCrmErp" },
    ],
  },
  {
    id: "general",
    labelKey: "tplCatPrimaryGeneral",
    subcategories: [{ id: "general", labelKey: "tplCatSubGeneral" }],
  },
];

/**
 * Complete 9-group / 105-subcategory catalog taxonomy mirroring Rust
 * `wpmmcc_protocol::TEMPLATE_CATEGORY_TAXONOMY` (deduplicated superset of starter & canonical catalog slugs).
 */
export const CATALOG_CATEGORY_TAXONOMY: readonly TemplateTaxonomyPrimaryGroup[] = [
  {
    id: "web-content",
    labelKey: "tplCatPrimaryWebContent",
    subcategories: [
      { id: "cms", labelKey: "tplCatSubCms" },
      { id: "commerce-cms", labelKey: "tplCatSubCommerceCms" },
      { id: "docs-blog", labelKey: "tplCatSubDocsBlog" },
      { id: "docs", labelKey: "tplCatSubDocs" },
      { id: "cms-portal", labelKey: "tplCatSubCmsPortal" },
      { id: "publishing-newsletter", labelKey: "tplCatSubPublishingNewsletter" },
      { id: "social-media", labelKey: "tplCatSubSocialMedia" },
      { id: "commerce-retail", labelKey: "tplCatSubCommerceRetail" },
      { id: "payments-billing", labelKey: "tplCatSubPaymentsBilling" },
      { id: "hospitality-booking", labelKey: "tplCatSubHospitalityBooking" },
      { id: "real-estate", labelKey: "tplCatSubRealEstate" },
      { id: "docs-wiki", labelKey: "tplCatSubDocsWiki" },
      { id: "marketing-site", labelKey: "tplCatSubMarketingSite" },
      { id: "elearning", labelKey: "tplCatSubElearning" },
      { id: "web-scraping", labelKey: "tplCatSubWebScraping" },
    ],
  },
  {
    id: "app-backend",
    labelKey: "tplCatPrimaryAppBackend",
    subcategories: [
      { id: "fullstack", labelKey: "tplCatSubFullstack" },
      { id: "fullstack-monorepo", labelKey: "tplCatSubFullstackMonorepo" },
      { id: "admin-saas", labelKey: "tplCatSubAdminSaas" },
      { id: "baas", labelKey: "tplCatSubBaas" },
      { id: "api", labelKey: "tplCatSubApi" },
      { id: "lowcode", labelKey: "tplCatSubLowcode" },
      { id: "crm", labelKey: "tplCatSubCrm" },
      { id: "erp", labelKey: "tplCatSubErp" },
      { id: "erp-suite", labelKey: "tplCatSubErpSuite" },
      { id: "finance-accounting", labelKey: "tplCatSubFinanceAccounting" },
      { id: "hr-payroll", labelKey: "tplCatSubHrPayroll" },
      { id: "pos-retail", labelKey: "tplCatSubPosRetail" },
      { id: "healthcare", labelKey: "tplCatSubHealthcare" },
      { id: "inventory-assets", labelKey: "tplCatSubInventoryAssets" },
      { id: "food-service", labelKey: "tplCatSubFoodService" },
      { id: "baas-auth", labelKey: "tplCatSubBaasAuth" },
      { id: "headless-data", labelKey: "tplCatSubHeadlessData" },
      { id: "lowcode-internal", labelKey: "tplCatSubLowcodeInternal" },
      { id: "fullstack-starter", labelKey: "tplCatSubFullstackStarter" },
    ],
  },
  {
    id: "ai-agents",
    labelKey: "tplCatPrimaryAiAgents",
    subcategories: [
      { id: "rag", labelKey: "tplCatSubRag" },
      { id: "search-rag", labelKey: "tplCatSubSearchRag" },
      { id: "mcp-agent", labelKey: "tplCatSubMcpAgent" },
      { id: "vector-db", labelKey: "tplCatSubVectorDb" },
      { id: "llm-ops", labelKey: "tplCatSubLlmOps" },
      { id: "agent-orchestration", labelKey: "tplCatSubAgentOrchestration" },
      { id: "llm-runtime", labelKey: "tplCatSubLlmRuntime" },
      { id: "rag-knowledge", labelKey: "tplCatSubRagKnowledge" },
      { id: "coding-assistant", labelKey: "tplCatSubCodingAssistant" },
      { id: "mcp-server", labelKey: "tplCatSubMcpServer" },
      { id: "prompt-eval", labelKey: "tplCatSubPromptEval" },
    ],
  },
  {
    id: "data-bi",
    labelKey: "tplCatPrimaryDataBi",
    subcategories: [
      { id: "database", labelKey: "tplCatSubDatabase" },
      { id: "data-etl", labelKey: "tplCatSubDataEtl" },
      { id: "bi", labelKey: "tplCatSubBi" },
      { id: "analytics", labelKey: "tplCatSubAnalytics" },
      { id: "data-app", labelKey: "tplCatSubDataApp" },
      { id: "storage", labelKey: "tplCatSubStorage" },
      { id: "bi-analytics", labelKey: "tplCatSubBiAnalytics" },
      { id: "relational-db", labelKey: "tplCatSubRelationalDb" },
      { id: "cache-kv", labelKey: "tplCatSubCacheKv" },
      { id: "search-engine", labelKey: "tplCatSubSearchEngine" },
      { id: "vector-search", labelKey: "tplCatSubVectorSearch" },
      { id: "object-storage", labelKey: "tplCatSubObjectStorage" },
      { id: "etl-pipeline", labelKey: "tplCatSubEtlPipeline" },
    ],
  },
  {
    id: "automation-ops",
    labelKey: "tplCatPrimaryAutomationOps",
    subcategories: [
      { id: "automation", labelKey: "tplCatSubAutomation" },
      { id: "messaging", labelKey: "tplCatSubMessaging" },
      { id: "observability", labelKey: "tplCatSubObservability" },
      { id: "search", labelKey: "tplCatSubSearch" },
      { id: "growth", labelKey: "tplCatSubGrowth" },
      { id: "workflow-automation", labelKey: "tplCatSubWorkflowAutomation" },
      { id: "git-cicd", labelKey: "tplCatSubGitCicd" },
      { id: "testing-qa", labelKey: "tplCatSubTestingQa" },
      { id: "gateway-proxy", labelKey: "tplCatSubGatewayProxy" },
      { id: "reverse-proxy", labelKey: "tplCatSubReverseProxy" },
      { id: "security-audit", labelKey: "tplCatSubSecurityAudit" },
      { id: "backup-dr", labelKey: "tplCatSubBackupDr" },
      { id: "game-server", labelKey: "tplCatSubGameServer" },
    ],
  },
  {
    id: "client-apps",
    labelKey: "tplCatPrimaryClientApps",
    subcategories: [
      { id: "desktop-app", labelKey: "tplCatSubDesktopApp" },
      { id: "mobile-cross", labelKey: "tplCatSubMobileCross" },
      { id: "desktop-mobile-framework", labelKey: "tplCatSubDesktopMobileFramework" },
      { id: "ui-components", labelKey: "tplCatSubUiComponents" },
      { id: "dev-cli", labelKey: "tplCatSubDevCli" },
      { id: "cli-devtool", labelKey: "tplCatSubCliDevtool" },
      { id: "browser-automation", labelKey: "tplCatSubBrowserAutomation" },
    ],
  },
  {
    id: "hardware-iot",
    labelKey: "tplCatPrimaryHardwareIot",
    subcategories: [
      { id: "embedded-esp32", labelKey: "tplCatSubEmbeddedEsp32" },
      { id: "iot", labelKey: "tplCatSubIot" },
      { id: "telemetry", labelKey: "tplCatSubTelemetry" },
      { id: "iot-logger", labelKey: "tplCatSubIotLogger" },
      { id: "smart-home", labelKey: "tplCatSubSmartHome" },
      { id: "iot-home", labelKey: "tplCatSubIotHome" },
      { id: "mqtt-messaging", labelKey: "tplCatSubMqttMessaging" },
      { id: "fleet-gps", labelKey: "tplCatSubFleetGps" },
      { id: "smart-agriculture", labelKey: "tplCatSubSmartAgriculture" },
      { id: "embedded-firmware", labelKey: "tplCatSubEmbeddedFirmware" },
      { id: "industrial-edge", labelKey: "tplCatSubIndustrialEdge" },
    ],
  },
  {
    id: "collab-office",
    labelKey: "tplCatPrimaryCollabOffice",
    subcategories: [
      { id: "collab-docs", labelKey: "tplCatSubCollabDocs" },
      { id: "im-bot", labelKey: "tplCatSubImBot" },
      { id: "project-mgmt", labelKey: "tplCatSubProjectMgmt" },
      { id: "crm-erp", labelKey: "tplCatSubCrmErp" },
      { id: "knowledge-base", labelKey: "tplCatSubKnowledgeBase" },
      { id: "project-issue", labelKey: "tplCatSubProjectIssue" },
      { id: "helpdesk-ticketing", labelKey: "tplCatSubHelpdeskTicketing" },
      { id: "support-helpdesk", labelKey: "tplCatSubSupportHelpdesk" },
      { id: "im-chat", labelKey: "tplCatSubImChat" },
      { id: "im-meeting", labelKey: "tplCatSubImMeeting" },
      { id: "community-forum", labelKey: "tplCatSubCommunityForum" },
      { id: "calendar-booking", labelKey: "tplCatSubCalendarBooking" },
      { id: "doc-office", labelKey: "tplCatSubDocOffice" },
      { id: "office-suite", labelKey: "tplCatSubOfficeSuite" },
      { id: "esign-contract", labelKey: "tplCatSubEsignContract" },
    ],
  },
  {
    id: "general",
    labelKey: "tplCatPrimaryGeneral",
    subcategories: [{ id: "general", labelKey: "tplCatSubGeneral" }],
  },
];

const LEGACY_SUBCATEGORY_ALIASES: Readonly<Record<string, string>> = {
  "relational-cache": "relational-db",
  "in-memory-cache": "cache-kv",
  "cicd-devops": "git-cicd",
  "desktop-tauri-electron": "desktop-app",
  "cli-tools": "dev-cli",
};

const LEAF_TO_PRIMARY: Readonly<Record<string, string>> = Object.fromEntries([
  ...CATALOG_CATEGORY_TAXONOMY.flatMap((g) => [
    [g.id, g.id],
    ...g.subcategories.map((s) => [s.id, g.id]),
  ]),
  ["frontend", "app-backend"],
  ["backend", "app-backend"],
  ["web", "app-backend"],
  ["starter", "app-backend"],
  ["saas", "app-backend"],
  ["monorepo", "app-backend"],
  ["site", "web-content"],
  ["blog", "web-content"],
  ["ecommerce", "web-content"],
  ["wiki", "web-content"],
  ["ai", "ai-agents"],
  ["llm", "ai-agents"],
  ["agent", "ai-agents"],
  ["agents", "ai-agents"],
  ["data", "data-bi"],
  ["etl", "data-bi"],
  ["db", "data-bi"],
  ["in-memory-cache", "data-bi"],
  ["relational-cache", "data-bi"],
  ["devops", "automation-ops"],
  ["ops", "automation-ops"],
  ["monitoring", "automation-ops"],
  ["workflow", "automation-ops"],
  ["cicd-devops", "automation-ops"],
  ["desktop", "client-apps"],
  ["mobile", "client-apps"],
  ["app", "client-apps"],
  ["client", "client-apps"],
  ["desktop-tauri-electron", "client-apps"],
  ["cli-tools", "client-apps"],
  ["hardware", "hardware-iot"],
  ["embedded", "hardware-iot"],
  ["firmware", "hardware-iot"],
  ["serial", "hardware-iot"],
  ["office", "collab-office"],
  ["collab", "collab-office"],
  ["im", "collab-office"],
]);

const SUB_BY_ID: Readonly<Record<string, TemplateTaxonomySubItem>> = Object.fromEntries(
  CATALOG_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories.map((s) => [s.id, s]))
);

const PRIMARY_BY_ID: Readonly<Record<string, TemplateTaxonomyPrimaryGroup>> = Object.fromEntries(
  TEMPLATE_CATEGORY_TAXONOMY.map((g) => [g.id, g])
);

const CATALOG_PRIMARY_BY_ID: Readonly<Record<string, TemplateTaxonomyPrimaryGroup>> = Object.fromEntries(
  CATALOG_CATEGORY_TAXONOMY.map((g) => [g.id, g])
);

export function normalizeCatalogSubcategory(subcategory?: string | null): string {
  const clean = (subcategory ?? "").trim().toLowerCase();
  if (!clean) return "";
  switch (clean) {
    case "cms":
      return "cms-portal";
    case "commerce-cms":
      return "commerce-retail";
    case "rag":
      return "rag-knowledge";
    case "mcp-agent":
      return "mcp-server";
    case "automation":
      return "workflow-automation";
    case "cicd-devops":
      return "git-cicd";
    case "project-mgmt":
      return "project-issue";
    case "im-bot":
      return "im-meeting";
    case "collab-docs":
      return "knowledge-base";
    case "bi":
      return "bi-analytics";
    case "database":
    case "relational-cache":
      return "relational-db";
    case "baas":
      return "baas-auth";
    case "lowcode":
      return "lowcode-internal";
    case "fullstack":
      return "fullstack-starter";
    case "desktop-tauri-electron":
      return "desktop-app";
    case "crm-erp":
      return "crm";
    default:
      return LEGACY_SUBCATEGORY_ALIASES[clean] ?? clean;
  }
}

export function inferPrimaryCategory(raw?: string | null): string {
  const clean = (raw ?? "").trim().toLowerCase();
  if (!clean) return "general";
  return LEAF_TO_PRIMARY[clean] ?? LEAF_TO_PRIMARY[normalizeCatalogSubcategory(clean)] ?? "general";
}

export function getPrimaryCategoryGroup(primaryId?: string | null): TemplateTaxonomyPrimaryGroup {
  const clean = (primaryId ?? "").trim().toLowerCase();
  return PRIMARY_BY_ID[clean] ?? PRIMARY_BY_ID.general;
}

export function getCatalogCategoryGroup(primaryId?: string | null): TemplateTaxonomyPrimaryGroup {
  const clean = (primaryId ?? "").trim().toLowerCase();
  return CATALOG_PRIMARY_BY_ID[clean] ?? CATALOG_PRIMARY_BY_ID.general;
}

export function resolveCategoryLabelKeys(
  primaryCategory?: string | null,
  category?: string | null
): { primaryId: string; primaryKey: MessageKey; subId: string; subKey: MessageKey | null } {
  const subClean = (category ?? "").trim().toLowerCase();
  const normalizedSub = LEGACY_SUBCATEGORY_ALIASES[subClean] ?? subClean;
  const primaryId =
    primaryCategory && PRIMARY_BY_ID[primaryCategory.trim().toLowerCase()]
      ? primaryCategory.trim().toLowerCase()
      : inferPrimaryCategory(normalizedSub);
  const primaryGroup = PRIMARY_BY_ID[primaryId] ?? PRIMARY_BY_ID.general;
  const subItem = SUB_BY_ID[subClean] ?? SUB_BY_ID[normalizedSub];
  return {
    primaryId,
    primaryKey: primaryGroup.labelKey,
    subId: subClean || primaryGroup.subcategories[0]?.id || "general",
    subKey: subItem?.labelKey ?? null,
  };
}

export function resolveDeliveryFormLabelKey(form?: string | null): MessageKey {
  switch ((form ?? "").trim().toLowerCase()) {
    case "deployable_service":
      return "catDeliveryFormDeployable";
    case "dev_framework_starter":
      return "catDeliveryFormFramework";
    case "cli_desktop_tool":
      return "catDeliveryFormCliDesktop";
    default:
      return "catDeliveryFormUnknown";
  }
}

export function resolvePublisherTypeLabelKey(
  publisherType?: string | null,
  sourceTier?: string | null
): MessageKey {
  const pt = (publisherType ?? "").trim().toLowerCase();
  if (pt === "wpmmcc_official") return "catPublisherWpmmccOfficial";
  if (pt === "vendor_official") return "catPublisherVendorOfficial";
  if (pt === "community_verified") return "catPublisherCommunityVerified";
  const st = (sourceTier ?? "").trim().toLowerCase();
  if (st === "wpmmcc_official" || st === "official" || st === "official_curated") {
    return "catPublisherWpmmccOfficial";
  }
  if (st === "vendor" || st === "vendor_official" || st === "official_vendor") {
    return "catPublisherVendorOfficial";
  }
  return "catPublisherCommunityVerified";
}

export type LicenseRiskTier =
  | "permissive"
  | "weak_copyleft"
  | "strong_copyleft"
  | "source_available"
  | "unknown";

function classifySingleSpdxToken(raw: string): LicenseRiskTier {
  const trimmed = raw.trim().replace(/^\(+/, "").replace(/\)+$/, "").trim();
  const base = trimmed.split(/\s+with\s+/i)[0]?.trim().toLowerCase() ?? "";
  switch (base) {
    case "mit":
    case "apache-2.0":
    case "bsd-2-clause":
    case "bsd-3-clause":
    case "isc":
    case "zlib":
    case "postgresql":
    case "unlicense":
    case "0bsd":
      return "permissive";
    case "mpl-2.0":
    case "lgpl-2.1":
    case "lgpl-2.1-only":
    case "lgpl-2.1-or-later":
    case "lgpl-2.1+":
    case "lgpl-3.0":
    case "lgpl-3.0-only":
    case "lgpl-3.0-or-later":
    case "lgpl-3.0+":
    case "epl-2.0":
      return "weak_copyleft";
    case "gpl-2.0":
    case "gpl-2.0-only":
    case "gpl-2.0-or-later":
    case "gpl-2.0+":
    case "gpl-3.0":
    case "gpl-3.0-only":
    case "gpl-3.0-or-later":
    case "gpl-3.0+":
    case "agpl-3.0":
    case "agpl-3.0-only":
    case "agpl-3.0-or-later":
    case "agpl-3.0+":
    case "osl-3.0":
      return "strong_copyleft";
    case "busl-1.1":
    case "bsl-1.1":
    case "elastic-2.0":
    case "sspl-1.0":
    case "licenseref-rsalv2":
    case "rsalv2":
    case "licenseref-sustainable-use":
    case "sustainable-use":
      return "source_available";
    default:
      return "unknown";
  }
}

const SPDX_RISK_RANK: Readonly<Record<LicenseRiskTier, number>> = {
  permissive: 0,
  weak_copyleft: 1,
  strong_copyleft: 2,
  source_available: 3,
  unknown: 4,
};

function classifySpdxTier(license: string): LicenseRiskTier {
  const trimmed = license.trim();
  if (!trimmed) return "unknown";
  const direct = classifySingleSpdxToken(trimmed);
  if (direct !== "unknown") return direct;

  const orParts = /\s+or\s+/i.test(trimmed)
    ? trimmed.split(/\s+or\s+/i)
    : trimmed.includes("/")
      ? trimmed.split("/")
      : [];
  if (orParts.length > 1) {
    return orParts
      .map(classifySpdxTier)
      .reduce((best, cur) => (SPDX_RISK_RANK[cur] < SPDX_RISK_RANK[best] ? cur : best), "unknown");
  }

  const andParts = /\s+and\s+/i.test(trimmed) ? trimmed.split(/\s+and\s+/i) : [];
  if (andParts.length > 1) {
    return andParts
      .map(classifySpdxTier)
      .reduce((worst, cur) => (SPDX_RISK_RANK[cur] > SPDX_RISK_RANK[worst] ? cur : worst), "permissive");
  }

  return "unknown";
}

export function classifyLicenseRisk(license?: string | null): {
  risk: LicenseRiskTier;
  labelKey: MessageKey;
  promptKey: MessageKey;
} {
  const risk = classifySpdxTier(license ?? "");
  switch (risk) {
    case "permissive":
      return {
        risk,
        labelKey: "catLicensePermissive",
        promptKey: "catLicensePermissivePrompt",
      };
    case "weak_copyleft":
      return {
        risk,
        labelKey: "catLicenseWeakCopyleft",
        promptKey: "catLicenseWeakCopyleftPrompt",
      };
    case "strong_copyleft":
      return {
        risk,
        labelKey: "catLicenseStrongCopyleft",
        promptKey: "catLicenseStrongCopyleftPrompt",
      };
    case "source_available":
      return {
        risk,
        labelKey: "catLicenseSourceAvailable",
        promptKey: "catLicenseSourceAvailablePrompt",
      };
    default:
      return {
        risk: "unknown",
        labelKey: "catLicenseUnknown",
        promptKey: "catLicenseUnknownPrompt",
      };
  }
}

export function resolveRuntimeLabelKey(runtime?: string | null): MessageKey {
  switch ((runtime ?? "").trim().toLowerCase()) {
    case "npx":
    case "node":
    case "nodejs":
      return "catRuntimeNpx";
    case "uvx":
    case "python":
    case "pip":
      return "catRuntimeUvx";
    case "docker":
    case "container":
      return "catRuntimeDocker";
    case "remote":
    case "http":
    case "https":
    case "sse":
    case "mcp_http":
    case "mcp_sse":
      return "catRuntimeRemote";
    case "skill":
    case "skill_md":
      return "catRuntimeSkill";
    case "plugin":
    case "agent_plugin":
      return "catRuntimePlugin";
    default:
      return "catRuntimeOther";
  }
}

export function resolveAccessLabelKey(access?: string | null): MessageKey {
  switch ((access ?? "").trim().toLowerCase()) {
    case "read_only":
    case "readonly":
      return "catAccessReadOnly";
    case "read_write":
    case "readwrite":
    case "write":
      return "catAccessReadWrite";
    default:
      return "catAccessUnspecified";
  }
}

export function resolveTagLabel(
  tagId: string,
  taxonomy?: CatalogTaxonomyBundle | null,
  lang: "zh" | "en" = "zh"
): string {
  const clean = tagId.trim();
  if (!clean) return "";
  if (lang === "en") return clean;
  const lower = clean.toLowerCase();
  const match = taxonomy?.tags?.find((tg) => tg.id.trim().toLowerCase() === lower);
  if (match && match.label_zh) {
    return match.label_zh;
  }
  return clean;
}

export type ConnectorBusinessCategoryId =
  | "collab-im"
  | "docs-knowledge"
  | "code-devops"
  | "cloud-infra"
  | "data-storage"
  | "crm-commerce";

export interface ConnectorBusinessCategoryDef {
  id: ConnectorBusinessCategoryId;
  labelKey: MessageKey;
}

/** 6 canonical business-domain categories matching Rust `wpmmcc_protocol::CONNECTOR_BUSINESS_CATEGORIES`. */
export const CONNECTOR_BUSINESS_CATEGORIES: readonly ConnectorBusinessCategoryDef[] = [
  { id: "collab-im", labelKey: "dcCatCollabIm" },
  { id: "docs-knowledge", labelKey: "dcCatDocsKnowledge" },
  { id: "code-devops", labelKey: "dcCatCodeDevops" },
  { id: "cloud-infra", labelKey: "dcCatCloudInfra" },
  { id: "data-storage", labelKey: "dcCatDataStorage" },
  { id: "crm-commerce", labelKey: "dcCatCrmCommerce" },
];

export function inferConnectorCategory(platformId?: string | null): ConnectorBusinessCategoryId {
  switch ((platformId ?? "").trim().toLowerCase()) {
    case "feishu":
    case "dingding":
    case "wecom":
    case "slack":
    case "discord":
    case "telegram":
    case "google-workspace":
    case "microsoft-365":
      return "collab-im";
    case "yuque":
    case "tencent-docs":
    case "notion":
    case "figma":
      return "docs-knowledge";
    case "github":
    case "gitlab":
    case "atlassian":
    case "linear":
    case "sentry":
      return "code-devops";
    case "aliyun":
    case "tencent-cloud":
    case "huawei-cloud":
    case "cloudflare":
    case "amap":
    case "baidu-maps":
      return "cloud-infra";
    case "supabase":
    case "airtable":
    case "postgres":
    case "mysql":
    case "redis":
    case "mongodb":
    case "sqlite":
    case "minio":
    case "s3":
    case "r2":
      return "data-storage";
    case "alipay":
    case "youzan":
    case "kingdee":
    case "yonyou":
    case "wechat-mp":
    case "douyin-open":
    case "xiaohongshu":
    case "jd-taobao-open":
    case "stripe":
    case "shopify":
    case "salesforce":
    case "hubspot":
    case "zendesk":
    case "paypal":
      return "crm-commerce";
    default:
      return "collab-im";
  }
}
