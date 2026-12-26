import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, waitFor, cleanup, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider, MESSAGES } from "../../src/i18n";
import {
  CONNECTOR_BUSINESS_CATEGORIES,
  TEMPLATE_CATEGORY_TAXONOMY,
  inferConnectorCategory,
  inferPrimaryCategory,
} from "../../src/utils/templateTaxonomy";
import {
  ALL_REGISTERED_AGENTS_FALLBACK,
  isAgentAdapterInstalled,
  mergeRegisteredAgents,
} from "../../src/utils/agentAdapters";
import IntegrationsView, { INTEGRATIONS_SUBTABS } from "../../src/views/IntegrationsView";
import AgentsView from "../../src/views/AgentsView";
import SettingsView from "../../src/views/SettingsView";
import ServersView from "../../src/views/ServersView";
import RemoteDeployPanel from "../../src/components/RemoteDeployPanel";
import WorkflowsView from "../../src/views/WorkflowsView";
import TemplatesView from "../../src/views/TemplatesView";
import TemplateDetailDrawer from "../../src/components/TemplateDetailDrawer";
import FadeAppsCenterView, {
  hasVerifiedContainerImage,
  resolveDefaultConnectorTransport,
} from "../../src/views/FadeAppsCenterView";
import { createDefaultPersonalWorkspace } from "../../src/controllers/fadeWorkspaceController";
import * as bridge from "../../src/services/bridge";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function wrap(ui: React.ReactElement, locale: "zh" | "en" = "zh") {
  return <I18nProvider initialLocale={locale}>{ui}</I18nProvider>;
}

const CJK_RE = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;

describe("Wave 2: Unified 9-Category Taxonomy & 6 Connector Categories", () => {
  it("exposes exactly 9 primary categories and 37 subcategories including collab-office", () => {
    expect(TEMPLATE_CATEGORY_TAXONOMY).toHaveLength(9);
    const collab = TEMPLATE_CATEGORY_TAXONOMY.find((g) => g.id === "collab-office");
    expect(collab).toBeTruthy();
    expect(collab?.subcategories.map((s) => s.id)).toEqual([
      "collab-docs",
      "im-bot",
      "project-mgmt",
      "crm-erp",
    ]);
    const allSubs = TEMPLATE_CATEGORY_TAXONOMY.flatMap((g) => g.subcategories.map((s) => s.id));
    expect(new Set(allSubs).size).toBe(37);
    expect(inferPrimaryCategory("collab-docs")).toBe("collab-office");
    expect(inferPrimaryCategory("crm-erp")).toBe("collab-office");
    expect(inferPrimaryCategory("im-bot")).toBe("collab-office");
  });

  it("maps official MCP platforms into 6 business categories", () => {
    expect(CONNECTOR_BUSINESS_CATEGORIES.map((c) => c.id)).toEqual([
      "collab-im",
      "docs-knowledge",
      "code-devops",
      "cloud-infra",
      "data-storage",
      "crm-commerce",
    ]);
    expect(inferConnectorCategory("feishu")).toBe("collab-im");
    expect(inferConnectorCategory("notion")).toBe("docs-knowledge");
    expect(inferConnectorCategory("github")).toBe("code-devops");
    expect(inferConnectorCategory("aliyun")).toBe("cloud-infra");
    expect(inferConnectorCategory("supabase")).toBe("data-storage");
    expect(inferConnectorCategory("stripe")).toBe("crm-commerce");
  });
});

describe("Wave 2: AgentsView Detection Helper & Full 17-Agent Selector", () => {
  it("treats all non-not_installed statuses as installed/detected", () => {
    expect(isAgentAdapterInstalled({ status: "installed_not_connected" })).toBe(true);
    expect(isAgentAdapterInstalled({ status: "connected_needs_update" })).toBe(true);
    expect(isAgentAdapterInstalled({ status: "guided_manual_ready" })).toBe(true);
    expect(isAgentAdapterInstalled({ status: "connected_healthy" })).toBe(true);
    expect(isAgentAdapterInstalled({ detected: true, status: "not_installed" })).toBe(true);
    expect(isAgentAdapterInstalled({ status: "not_installed" })).toBe(false);
    expect(isAgentAdapterInstalled({ status: "" })).toBe(false);
  });

  it("renders all 17 agents in AgentsView target selector and badges installed_not_connected accurately", async () => {
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "agent_scan") {
        return {
          ok: true,
          data: {
            adapters: [
              { id: "claude-code", name: "Claude Code", status: "installed_not_connected" },
              { id: "gemini-cli", name: "Google Gemini CLI", status: "not_installed" },
            ],
          },
        } as never;
      }
      if (req.command === "agent_tools_probe") {
        return { ok: true, data: { tools: [] } } as never;
      }
      if (req.command === "agent_config_get") {
        return { ok: true, data: { config: null } } as never;
      }
      return { ok: true, data: {} } as never;
    });

    expect(ALL_REGISTERED_AGENTS_FALLBACK).toHaveLength(17);
    expect(mergeRegisteredAgents([]).length).toBe(17);

    render(wrap(<AgentsView projectDir="" refreshToken={0} />, "en"));

    const select = await screen.findByTestId("agent-target-select");
    expect(within(select).getAllByRole("option").length).toBeGreaterThanOrEqual(17);

    const claudeCard = await screen.findByTestId("agent-adapter-card-claude-code");
    expect(claudeCard.textContent).toContain(MESSAGES.en.v2InstalledBadge);
    const geminiCard = await screen.findByTestId("agent-adapter-card-gemini-cli");
    expect(geminiCard.textContent).toContain(MESSAGES.en.v2NotDetectedBadge);
  });
});

describe("Wave 2: IntegrationsView 6 Sub-Tabs & Live Commands", () => {
  it("renders all 6 categorized sub-tabs and dispatches git/storage/tunnel/models actions cleanly in EN with zero CJK", async () => {
    const user = userEvent.setup();
    const calls: Array<{ command: string; params?: unknown }> = [];
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      calls.push({ command: req.command, params: "params" in req ? req.params : undefined });
      if (req.command === "integrations_get") {
        return {
          ok: true,
          data: {
            cf_tunnel: { account_id: "acct_cf_1", zone_domain: "demo.example.com", tunnel_name: "edge", token_configured: true },
            git_platforms: [{ platform: "github", base_url: "https://api.github.com", username: "octo", token_configured: true }],
          },
        } as never;
      }
      if (req.command === "backup_plan_list") {
        return {
          ok: true,
          data: {
            plans: [
              {
                plan_id: "bp_1",
                workspace_id: "personal",
                name: "Nightly R2",
                scope: "project",
                target_provider: "r2",
                addressing_style: "path_style",
                endpoint: "https://r2.example.invalid",
                bucket_or_root: "bak",
                region: "auto",
                prefix: "wpmmcc",
                schedule_cron: "0 2 * * *",
                retention_count: 7,
                encrypt: true,
                enabled: true,
                ownership_scope: "personal",
              },
            ],
          },
        } as never;
      }
      if (req.command === "backup_plan_test") {
        return { ok: true, data: { ok: true, latency_ms: 42, detail: "Bucket reachable" } } as never;
      }
      if (req.command === "byo_model_config_list") {
        return {
          ok: true,
          data: {
            configs: [
              {
                config_id: "byo_1",
                name: "OpenAI Prod",
                provider_kind: "openai",
                base_url: "https://api.openai.com/v1",
                model: "gpt-4o",
                api_key_configured: true,
              },
            ],
          },
        } as never;
      }
      if (req.command === "byo_model_config_test") {
        return { ok: true, data: { ok: true, latency_ms: 88, detail: "200 OK" } } as never;
      }
      if (req.command === "byo_model_config_delete") {
        return { ok: true, data: { ok: true } } as never;
      }
      if (req.command === "integration_verify") {
        return {
          ok: true,
          data: {
            all_ok: true,
            results: [{ target: "cf_tunnel", ok: true, endpoint: "https://api.cloudflare.com", protocol: "https", latency_ms: 35, detail: "Verified" }],
          },
        } as never;
      }
      return { ok: true, data: { applications: [], releases: [], deployments: [], backups: [], items: [], servers: [], targets: [] } } as never;
    });

    const { container } = render(
      wrap(
        <IntegrationsView
          activeWorkspace={createDefaultPersonalWorkspace()}
          projectDir=""
          projects={[]}
          refreshToken={0}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
        />,
        "en"
      )
    );

    expect(INTEGRATIONS_SUBTABS.map((t) => t.id)).toEqual([
      "connectors",
      "git",
      "storage",
      "hosts",
      "tunnels",
      "models",
    ]);
    for (const tab of INTEGRATIONS_SUBTABS) {
      expect(screen.getByTestId(`integrations-subtab-${tab.id}`)).toBeTruthy();
    }

    // Switch to Git tab & verify platform switch keeps /api/v4
    await user.click(screen.getByTestId("integrations-subtab-git"));
    const gitSelect = screen.getByTestId("integrations-git-platform-select");
    await user.selectOptions(gitSelect, "gitlab");
    expect((screen.getByTestId("integrations-git-base-url-input") as HTMLInputElement).value).toBe(
      "https://gitlab.com/api/v4"
    );

    // Switch to Storage tab & test backup_plan_test
    await user.click(screen.getByTestId("integrations-subtab-storage"));
    const testPlanBtn = await screen.findByTestId("integrations-backup-plan-test-bp_1");
    await user.click(testPlanBtn);
    await waitFor(() =>
      expect(calls.some((c) => c.command === "backup_plan_test")).toBe(true)
    );

    // Switch to Tunnels tab & verify cf_tunnel_account_id + verify button
    await user.click(screen.getByTestId("integrations-subtab-tunnels"));
    const cfAcctInput = screen.getByTestId("integrations-cf-account-id-input") as HTMLInputElement;
    expect(cfAcctInput.value).toBe("acct_cf_1");
    await user.click(screen.getByTestId("integrations-cf-verify-btn"));
    await waitFor(() =>
      expect(calls.some((c) => c.command === "integration_verify")).toBe(true)
    );

    // Switch to Models tab & test + delete BYO config
    await user.click(screen.getByTestId("integrations-subtab-models"));
    await user.click(await screen.findByTestId("integrations-byo-test-byo_1"));
    await waitFor(() =>
      expect(calls.some((c) => c.command === "byo_model_config_test")).toBe(true)
    );
    await user.click(screen.getByTestId("integrations-byo-delete-byo_1"));
    await user.click(screen.getByTestId("integrations-byo-delete-confirm-byo_1"));
    await waitFor(() =>
      expect(calls.some((c) => c.command === "byo_model_config_delete")).toBe(true)
    );

    expect(CJK_RE.test(container.textContent || "")).toBe(false);
  });
});

describe("Wave 2: SettingsView, ServersView, RemoteDeployPanel, WorkflowsView, TemplatesView & FadeAppsCenterView", () => {
  it("SettingsView switching gitPlatform never overwrites gitBaseUrl back to GitHub", async () => {
    const user = userEvent.setup();
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if (req.command === "integrations_get") {
        return {
          ok: true,
          data: {
            git_platforms: [
              { platform: "github", base_url: "https://api.github.com", username: "octo", token_configured: true },
            ],
            cf_tunnel: { account_id: "cf_acc_99", zone_domain: "z.example.com", tunnel_name: "t1" },
          },
        } as never;
      }
      return { ok: true, data: {} } as never;
    });

    render(
      wrap(
        <SettingsView
          projectDir=""
          refreshToken={0}
          profileInfo={null}
          activeSettingsTab="gitAuth"
          ownerStatus={null}
          ownerActionBusy={false}
          diagBusy={false}
          diagReport={null}
          onRestartOwner={vi.fn()}
          onExportDiagnostics={vi.fn()}
          onSelectProjectDir={vi.fn()}
          onProjectsChanged={vi.fn()}
          activeWorkspace={createDefaultPersonalWorkspace()}
        />
      )
    );

    const platformSelect = await screen.findByTestId("settings-git-platform-select");
    await user.selectOptions(platformSelect, "gitlab");
    const inputs = screen.getAllByDisplayValue("https://gitlab.com/api/v4");
    expect(inputs.length).toBeGreaterThanOrEqual(1);
    await user.selectOptions(platformSelect, "gitee");
    expect(screen.getAllByDisplayValue("https://gitee.com/api/v5").length).toBeGreaterThanOrEqual(1);
  });

  it("ServersView removes dead ssh_agent option and RemoteDeployPanel enables standalone remote_target_probe without projectDir", async () => {
    const user = userEvent.setup();
    const calls: string[] = [];
    vi.spyOn(bridge, "hasUiBridge").mockReturnValue(true);
    vi.spyOn(bridge, "listRemoteTargets").mockResolvedValue([
      {
        target_id: "panel-1",
        display_name: "1Panel Prod",
        env_tier: "staging",
        connection_kind: "panel_1panel_v2",
        host: "198.51.100.12",
        port: 8443,
        mesh_ip: null,
        os: "linux",
        arch: "amd64",
        ssh: null,
        panel: { api_base: "https://198.51.100.12:8443", has_api_token: true, tls_insecure: false, endpoint_id: null },
        capabilities: [],
        labels: [],
      } as never,
    ]);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      calls.push(req.command);
      if (req.command === "remote_target_probe") {
        return { ok: true, data: { ok: true, reachable: true, detail: "1Panel v2 healthy" } } as never;
      }
      return { ok: true, data: { servers: [] } } as never;
    });

    const { unmount } = render(wrap(<ServersView projectDir="" refreshToken={0} />));
    const authSelect = await screen.findByTestId("server-auth-mode-select");
    const values = within(authSelect)
      .getAllByRole("option")
      .map((opt) => (opt as HTMLOptionElement).value);
    expect(values).not.toContain("ssh_agent");
    unmount();

    render(wrap(<RemoteDeployPanel projectDir="" refreshToken={0} />));
    const probeBtn = await screen.findByTestId("remote-target-probe-btn-panel-1");
    expect((probeBtn as HTMLButtonElement).disabled).toBe(false);
    await user.click(probeBtn);
    await waitFor(() => expect(calls).toContain("remote_target_probe"));
    expect(await screen.findByTestId("remote-target-probe-result-panel-1")).toBeTruthy();
  });

  it("WorkflowsView opens workflow templates modal and instantiates template onto canvas", async () => {
    const user = userEvent.setup();
    const calls: string[] = [];
    vi.spyOn(bridge, "hasUiBridge").mockReturnValue(true);
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      calls.push(req.command);
      if (req.command === "workflow_templates_list") {
        return {
          ok: true,
          data: {
            ok: true,
            items: [
              {
                template_id: "wft_standup",
                slug: "daily-standup",
                name: "Daily Standup Summary",
                primary_category: "collab-office",
                description: "Summarize standup notes",
                tags: ["feishu"],
                version: "1.0.0",
                workflow_json: "{}",
              },
            ],
          },
        } as never;
      }
      if (req.command === "workflow_template_instantiate") {
        return {
          ok: true,
          data: {
            workflow: {
              schema_version: 1,
              workflow_id: "wf_from_tpl",
              workspace_id: "personal",
              name: "Daily Standup Summary",
              description: "",
              nodes: [],
              edges: [],
              triggers: [],
              target_execution_host: "local",
              created_at: "2026-12-25T00:00:00Z",
              updated_at: "2026-12-25T00:00:00Z",
            },
          },
        } as never;
      }
      return { ok: true, data: { workflows: [], runs: [], configs: [], items: [], servers: [], connections: [] } } as never;
    });

    render(wrap(<WorkflowsView activeWorkspace={createDefaultPersonalWorkspace()} refreshToken={0} />));
    await user.click(screen.getByTestId("wf-templates-open-btn"));
    expect(await screen.findByTestId("wf-templates-modal")).toBeTruthy();
    const useBtn = await screen.findByTestId("wf-template-use-btn-wft_standup");
    await user.click(useBtn);
    await waitFor(() => expect(calls).toContain("workflow_template_instantiate"));
  });

  it("TemplatesView MCP tab supports custom MCP modal, 17-agent + scope selectors, and installed extensions ledger", async () => {
    const user = userEvent.setup();
    const calls: Array<{ command: string; params?: unknown }> = [];
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      calls.push({ command: req.command, params: "params" in req ? req.params : undefined });
      if (req.command === "installed_extensions_list") {
        return {
          ok: true,
          data: {
            ok: true,
            items: [
              {
                skill_id: "mcp_demo",
                slug: "mcp-demo",
                name: "Demo MCP",
                kind: "mcp_stdio",
                version: "1.0.0",
                scope: "global",
                target_agents: ["claude-code"],
                mounted_paths: ["/tmp/.claude.json"],
                has_backup: true,
              },
            ],
          },
        } as never;
      }
      if (req.command === "skill_catalog_search") {
        return {
          ok: true,
          data: { total: 0, items: [], sync_source: "local_verified_cache" },
        } as never;
      }
      return { ok: true, data: { ok: true, adapters: [], servers: [], targets: [] } } as never;
    });

    render(
      wrap(
        <TemplatesView
          initialSubTab="mcp"
          projectDir="/tmp/demo-proj"
          refreshToken={0}
          profileInfo={null}
          activeWorkspace={createDefaultPersonalWorkspace()}
          onSelectProjectDir={vi.fn()}
          onProjectsChanged={vi.fn()}
          onOpenWizard={vi.fn()}
        />
      )
    );

    const mountAgentSelect = await screen.findByTestId("ext-mount-agent-select");
    expect(within(mountAgentSelect).getAllByRole("option").length).toBeGreaterThanOrEqual(17);
    expect(screen.getByTestId("ext-mount-scope-select")).toBeTruthy();

    // Installed extensions manager buttons
    expect(await screen.findByTestId("installed-extensions-panel")).toBeTruthy();
    await user.click(await screen.findByTestId("installed-ext-rollback-mcp_demo"));
    await waitFor(() => expect(calls.some((c) => c.command === "skill_rollback")).toBe(true));

    // Open Custom MCP modal & mount
    await user.click(screen.getByTestId("mcp-custom-add-btn"));
    await user.type(screen.getByTestId("mcp-custom-name-input"), "Local FS MCP");
    await user.type(screen.getByTestId("mcp-custom-cmd-input"), "npx");
    await user.click(screen.getByTestId("mcp-custom-submit-btn"));
    await waitFor(() => expect(calls.some((c) => c.command === "custom_mcp_mount")).toBe(true));
  });

  it("FadeAppsCenterView connectorsOnly renders 6 business category pills and handles wpmmcc-oauth-callback", async () => {
    const user = userEvent.setup();
    vi.spyOn(bridge, "dispatch").mockResolvedValue({
      ok: true,
      data: {
        workspace_id: "personal",
        remote_targets_available: true,
        remote_targets: [],
        applications: [],
        releases: [],
        deployments: [],
        backups: [],
        retained_app_data: [],
      },
    } as never);

    render(
      wrap(
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
          connectorsOnly={true}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
          initialMcpPlatforms={[
            {
              platform_id: "feishu",
              region: "cn",
              display_name: "Feishu",
              transport_priority: "official_remote_http",
              remote_mcp_url: "https://open.feishu.cn/mcp",
              oauth_pkce_supported: true,
              auth_kind: "oauth2_pkce",
              capabilities: ["read_docs"],
              category: "collab-im",
            },
            {
              platform_id: "github",
              region: "global",
              display_name: "GitHub",
              transport_priority: "official_remote_http",
              remote_mcp_url: "https://api.githubcopilot.com/mcp/",
              oauth_pkce_supported: true,
              auth_kind: "oauth2_pkce",
              capabilities: ["issues"],
              category: "code-devops",
            },
          ]}
        />
      )
    );

    expect(screen.getByTestId("dc-cat-filter-collab-im")).toBeTruthy();
    expect(screen.getByTestId("dc-cat-filter-code-devops")).toBeTruthy();
    await user.click(screen.getByTestId("dc-cat-filter-code-devops"));
    expect(screen.queryByTestId("dc-platform-card-feishu")).toBeNull();
    expect(screen.getByTestId("dc-platform-card-github")).toBeTruthy();

    await user.click(screen.getByTestId("dc-platform-connect-github"));
    expect(screen.getByTestId("dc-connect-oauth-client-id-input")).toBeTruthy();
    expect(screen.getByTestId("dc-connect-oauth-authorize-url-input")).toBeTruthy();

    window.dispatchEvent(
      new CustomEvent("wpmmcc-oauth-callback", { detail: { code: "oauth_cb_code_999" } })
    );
    await waitFor(() => {
      expect((screen.getByTestId("dc-connect-pkce-code-input") as HTMLInputElement).value).toBe(
        "oauth_cb_code_999"
      );
    });
  });

  it("unverified connector defaults transport to official_remote_http with guidance and blocks unverified container submit", async () => {
    const user = userEvent.setup();
    vi.spyOn(bridge, "dispatch").mockResolvedValue({
      ok: true,
      data: {
        workspace_id: "personal",
        remote_targets_available: true,
        remote_targets: [],
        applications: [],
        releases: [],
        deployments: [],
        backups: [],
        retained_app_data: [],
      },
    } as never);

    const wecomUnverified = {
      platform_id: "wecom",
      region: "cn",
      display_name: "WeCom",
      transport_priority: "self_hosted_container",
      remote_mcp_url: null,
      oauth_pkce_supported: false,
      container_image: "ghcr.io/wpmmcc/mcp-wecom:1.0.0",
      container_image_verified: false,
      auth_kind: "app_credentials",
      capabilities: ["send_message"],
      category: "collab-im",
    };
    const missingImgPlatform = {
      platform_id: "custom-erp",
      region: "global",
      display_name: "Custom ERP",
      transport_priority: "self_hosted_container",
      remote_mcp_url: null,
      oauth_pkce_supported: false,
      container_image: null,
      auth_kind: "api_key",
      capabilities: ["orders"],
      category: "crm-commerce",
    };

    expect(hasVerifiedContainerImage(wecomUnverified)).toBe(false);
    expect(resolveDefaultConnectorTransport(wecomUnverified)).toBe("official_remote_http");
    expect(hasVerifiedContainerImage(missingImgPlatform)).toBe(false);
    expect(resolveDefaultConnectorTransport(missingImgPlatform)).toBe("official_remote_http");

    const { container } = render(
      wrap(
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
          connectorsOnly={true}
          onProjectsChanged={vi.fn()}
          onOpenProjectDir={vi.fn()}
          initialMcpPlatforms={[wecomUnverified, missingImgPlatform]}
        />,
        "en"
      )
    );

    await user.click(screen.getByTestId("dc-platform-connect-wecom"));
    const transportSelect = screen.getByTestId("dc-connect-transport-select") as HTMLSelectElement;
    expect(transportSelect.value).toBe("official_remote_http");
    expect(screen.getByTestId("dc-connect-custom-endpoint-guidance")).toBeTruthy();

    // Switching manually to self_hosted_container must show warning, keep placeholder image cleared, and disable submit
    await user.selectOptions(transportSelect, "self_hosted_container");
    expect(screen.getByTestId("dc-connect-unverified-image-warning")).toBeTruthy();
    const imgInput = screen.getByTestId("dc-connect-image-input") as HTMLInputElement;
    expect(imgInput.value).toBe("");
    const submitBtn = screen.getByTestId("dc-connect-submit-btn") as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);

    // Typing an unverified ghcr.io/wpmmcc/mcp-* image still keeps submit blocked
    await user.type(imgInput, "ghcr.io/wpmmcc/mcp-wecom:1.0.0");
    expect(submitBtn.disabled).toBe(true);

    // Entering a verified custom OCI image unlocks submit
    await user.clear(imgInput);
    await user.type(imgInput, "ghcr.io/my-org/wecom-mcp:2.1.0");
    expect(submitBtn.disabled).toBe(false);
    expect(CJK_RE.test(container.textContent || "")).toBe(false);
  });

  it("TemplateDetailDrawer provides one-click copy for cli_desktop_tool and wires dev_framework_starter CTA to onImportOssDevProject", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const { rerender } = render(
      wrap(
        <TemplateDetailDrawer
          open={true}
          onClose={vi.fn()}
          payload={{
            kind: "oss",
            data: {
              id: 101,
              name: "Ollama CLI",
              url: "https://github.com/ollama/ollama",
              delivery_form: "cli_desktop_tool",
              install_hint: "brew install ollama",
            },
          }}
        />,
        "zh"
      )
    );

    expect(screen.getByTestId("drawer-oss-install-hint-code").textContent).toContain(
      "brew install ollama"
    );
    const copyBtn = screen.getByTestId("drawer-oss-copy-install-cmd-btn");
    expect(copyBtn.textContent).toContain(MESSAGES.zh.drawerOssCopyInstallCmdBtn);
    await user.click(copyBtn);
    expect(writeText).toHaveBeenCalledWith("brew install ollama");
    await waitFor(() => {
      expect(copyBtn.textContent).toContain(MESSAGES.zh.drawerOssCopiedInstallCmdBtn);
    });

    const onImport = vi.fn();
    rerender(
      wrap(
        <TemplateDetailDrawer
          open={true}
          onClose={vi.fn()}
          onImportOssDevProject={onImport}
          payload={{
            kind: "oss",
            data: {
              id: 202,
              name: "Next.js SaaS Starter",
              url: "https://github.com/nextjs/saas-starter",
              delivery_form: "dev_framework_starter",
            },
          }}
        />,
        "en"
      )
    );

    const importBtn = screen.getByTestId("drawer-oss-import-dev-btn");
    await user.click(importBtn);
    expect(onImport).toHaveBeenCalledWith("https://github.com/nextjs/saas-starter");
  });
});
