import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, waitFor, cleanup, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider, MESSAGES } from "../../src/i18n";
import ChannelsView from "../../src/views/ChannelsView";
import AccountView from "../../src/views/AccountView";
import SettingsView from "../../src/views/SettingsView";
import SkillsView from "../../src/views/SkillsView";
import WorkflowsView from "../../src/views/WorkflowsView";
import ConfirmL3Modal from "../../src/components/ConfirmL3Modal";
import { RiskConfirmModal } from "../../src/components/RiskConfirmModal";
import VaultUnlockModal from "../../src/components/VaultUnlockModal";
import BoardTab from "../../src/components/BoardTab";
import AdeProjectBar from "../../src/components/AdeProjectBar";
import { createDefaultPersonalWorkspace } from "../../src/controllers/fadeWorkspaceController";
import * as bridge from "../../src/services/bridge";
import { buildPaletteItems } from "../../src/shell/navigation";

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

function wrap(ui: React.ReactElement) {
  return <I18nProvider>{ui}</I18nProvider>;
}

const dummyProfile = {
  profile_name: "default",
  instance_id: "inst_local",
  data_dir: "/tmp/wpmmcc-test",
  bin_dir: "/tmp/wpmmcc-test/bin",
  runtimes_dir: "/tmp/wpmmcc-test/runtimes",
  logs_dir: "/tmp/wpmmcc-test/logs",
  daemon_file: "/tmp/wpmmcc-test/daemon.json",
  app_version: "0.1.0",
  default_projects_dir: "/tmp/wpmmcc-projects",
  membership_key: "local",
  membership_dir: "/tmp/wpmmcc-test/memberships/local",
  plugins_dir: "/tmp/wpmmcc-test/memberships/local/plugins",
};

describe("ChannelsView interactive flows, RiskConfirmModal & URL normalization", () => {
  const sampleChannel = {
    channel_id: "chn_demo_1",
    profile: {
      name: "开源协作频道",
      summary: "一起开发、测试和分享开源工具。",
      category: "open-community",
      tags: ["Rust", "MCP"],
      homepage_url: "https://channel.example.com/",
      pricing: "free" as const,
      price_label: "",
    },
    can_enter: true,
    application: { status: "approved" as const, review_note: "welcome" },
  };

  it("renders unauthenticated sign-in button and navigates to account on click", async () => {
    const user = userEvent.setup();
    const onAccount = vi.fn();
    const dispatch = vi.fn().mockImplementation(async (_dir, req: { command: string }) => {
      if (req.command === "cloud_session_status") return { ok: true, data: { logged_in: false, email: null } };
      if (req.command === "channel_directory") return { ok: true, data: { channels: [sampleChannel], total: 1 } };
      return { ok: true, data: {} };
    });

    render(wrap(
      <ChannelsView
        dispatch={dispatch as never}
        onEntered={vi.fn().mockResolvedValue(undefined)}
        onConnect={vi.fn()}
        onAccount={onAccount}
      />,
    ));

    const signInBtn = await screen.findByTestId("channels-signin-btn");
    await user.click(signInBtn);
    expect(onAccount).toHaveBeenCalledTimes(1);
  });

  it("enters approved channel, hides misleading bind button, shows quick CTA to channel templates, and hides it when activeUrl clears", async () => {
    const user = userEvent.setup();
    const onEntered = vi.fn().mockResolvedValue(undefined);
    const onOpenChannelTemplates = vi.fn();
    const dispatch = vi.fn().mockImplementation(async (_dir, req: { command: string }) => {
      if (req.command === "cloud_session_status") return { ok: true, data: { logged_in: true, email: "m@example.com" } };
      if (req.command === "channel_directory" || req.command === "channel_joined") {
        return { ok: true, data: { channels: [sampleChannel], total: 1 } };
      }
      if (req.command === "channel_enter") return { ok: true, data: { ok: true } };
      return { ok: true, data: {} };
    });

    const { rerender } = render(wrap(
      <ChannelsView
        dispatch={dispatch as never}
        activeUrl="https://channel.example.com"
        onEntered={onEntered}
        onConnect={vi.fn()}
        onAccount={vi.fn()}
        onOpenChannelTemplates={onOpenChannelTemplates}
      />,
    ));

    await waitFor(() => expect(screen.getByText("开源协作频道")).toBeTruthy());
    expect(screen.queryByRole("button", { name: MESSAGES.zh.channelHubBind })).toBeNull();
    await user.click(screen.getByRole("button", { name: MESSAGES.zh.channelHubEnter }));
    await waitFor(() => expect(onEntered).toHaveBeenCalledTimes(1));

    const openTplBtn = await screen.findByTestId("channels-open-templates-btn");
    await user.click(openTplBtn);
    expect(onOpenChannelTemplates).toHaveBeenCalledTimes(1);

    // Switching back to Personal workspace clears activeUrl -> hides templates CTA and stale notice
    rerender(wrap(
      <ChannelsView
        dispatch={dispatch as never}
        activeUrl={null}
        onEntered={onEntered}
        onConnect={vi.fn()}
        onAccount={vi.fn()}
        onOpenChannelTemplates={onOpenChannelTemplates}
      />,
    ));
    await waitFor(() => expect(screen.queryByTestId("channels-open-templates-btn")).toBeNull());
    expect(screen.queryByTestId("channels-notice")).toBeNull();
  });

  it("normalizes trailing slash on activeUrl for bind and uses RiskConfirmModal (never window.confirm) on unbind", async () => {
    const user = userEvent.setup();
    const confirmSpy = vi.spyOn(window, "confirm");
    const boundRow = {
      ...sampleChannel,
      channel_id: "chn_bound_1",
      application: undefined,
      binding: { login_handle: "admin_old" },
    };
    const unboundRow = {
      ...sampleChannel,
      channel_id: "chn_unbound_1",
      application: undefined,
      can_enter: false,
    };
    const dispatch = vi.fn().mockImplementation(async (_dir, req: { command: string }) => {
      if (req.command === "cloud_session_status") return { ok: true, data: { logged_in: true, email: "b@example.com" } };
      if (req.command === "channel_directory" || req.command === "channel_joined") {
        return { ok: true, data: { channels: [boundRow, unboundRow], total: 2 } };
      }
      if (req.command === "channel_unbind") return { ok: true, data: { ok: true } };
      return { ok: true, data: {} };
    });

    render(wrap(
      <ChannelsView
        dispatch={dispatch as never}
        activeUrl="https://channel.example.com"
        onEntered={vi.fn().mockResolvedValue(undefined)}
        onConnect={vi.fn()}
        onAccount={vi.fn()}
      />,
    ));

    // Normalized URL matches despite trailing slash difference -> shows direct Bind button
    await waitFor(() => expect(screen.getByRole("button", { name: MESSAGES.zh.channelHubBind })).toBeTruthy());

    // Clicking unbind opens RiskConfirmModal, never native window.confirm
    await user.click(screen.getByTestId("channel-unbind-btn-chn_bound_1"));
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(await screen.findByTestId("risk-confirm-modal")).toBeTruthy();

    // Pressing Escape dismisses modal without invoking channel_unbind
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByTestId("risk-confirm-modal")).toBeNull());
    expect(dispatch).not.toHaveBeenCalledWith(null, expect.objectContaining({ command: "channel_unbind" }));

    // Re-open and confirm -> dispatches channel_unbind
    await user.click(screen.getByTestId("channel-unbind-btn-chn_bound_1"));
    await user.click(screen.getByTestId("risk-confirm-submit-btn"));
    await waitFor(() =>
      expect(dispatch).toHaveBeenCalledWith(null, { command: "channel_unbind", params: { channel_id: "chn_bound_1" } }),
    );
  });
});

describe("AccountView, SettingsView, SkillsView & Modal Keyboard UX", () => {
  it("exposes official Cloud sign-in directly on AccountView while keeping legacy migration collapsed", () => {
    render(wrap(
      <AccountView
        refreshToken={0}
        profileInfo={dummyProfile as never}
        onProjectsChanged={vi.fn()}
        onOpenConnectOrgModal={vi.fn()}
      />,
    ));

    expect(screen.getByTestId("account-cloud-signin-section")).toBeTruthy();
    const legacy = screen.getByTestId("account-legacy-migration-details") as HTMLDetailsElement;
    expect(legacy.open).toBe(false);
  });

  it("renders exactly one machine-tab-docker button in Settings -> Local Env (no duplicate tab bar)", async () => {
    const user = userEvent.setup();
    render(wrap(
      <SettingsView
        refreshToken={0}
        profileInfo={dummyProfile as never}
        hwReport={null}
        setupCheck={null}
        setupCheckLoading={false}
        mirrorProbing={false}
        initialSection="localEnv"
        initialMachineTab="docker"
        onRefreshSetupCheck={vi.fn()}
        onProbeMirrors={vi.fn()}
        onNavigateSetupAction={vi.fn()}
        runningServices={[]}
        stoppingServices={false}
        servicesNotice={null}
        servicesError={null}
        onStopAllServices={vi.fn()}
        onSelectProjectDir={vi.fn()}
        onProjectsChanged={vi.fn()}
        onProfileChanged={vi.fn()}
      />,
    ));

    await user.click(screen.getByTestId("settings-tier-local-backup"));
    await user.click(screen.getByTestId("settings-subtab-local-env"));
    const dockerTabs = await screen.findAllByTestId("machine-tab-docker");
    expect(dockerTabs.length).toBe(1);
  });

  it("shows loading state on SkillsView without empty-state flash", () => {
    render(wrap(<SkillsView projectDir="" refreshToken={0} />));
    expect(screen.getByTestId("skills-loading")).toBeTruthy();
    expect(screen.queryByText(MESSAGES.zh.skillsEmpty)).toBeNull();
  });

  it("closes ConfirmL3Modal and RiskConfirmModal on Escape when idle, and ignores Escape when busy", async () => {
    const user = userEvent.setup();
    const onCancelIdle = vi.fn();
    const onCancelBusy = vi.fn();

    const { rerender } = render(wrap(
      <ConfirmL3Modal
        open={true}
        title="Confirm action"
        description="Needs human approval"
        busy={false}
        onCancel={onCancelIdle}
        onConfirm={vi.fn()}
      />,
    ));
    await user.keyboard("{Escape}");
    expect(onCancelIdle).toHaveBeenCalledTimes(1);

    rerender(wrap(
      <RiskConfirmModal
        open={true}
        risk="high"
        title="Busy modal"
        summary="In progress"
        busy={true}
        onCancel={onCancelBusy}
        onConfirm={vi.fn()}
      />,
    ));
    await user.keyboard("{Escape}");
    expect(onCancelBusy).not.toHaveBeenCalled();
  });

  it("includes account and cli in CommandPalette and gates channel-only items strictly to org workspace", () => {
    const t = ((k: keyof typeof MESSAGES.zh) => MESSAGES.zh[k]) as never;
    const personal = buildPaletteItems({ t, hasActiveProject: false, projects: [], isOrgWorkspace: false });
    const personalIds = personal.map((i) => i.id);
    expect(personalIds).toContain("global:account");
    expect(personalIds).toContain("global:cli");
    expect(personalIds).toContain("global:channels");
    expect(personalIds).not.toContain("global:templates");
    expect(personalIds).not.toContain("global:org_admin");

    const channel = buildPaletteItems({ t, hasActiveProject: false, projects: [], isOrgWorkspace: true });
    const channelIds = channel.map((i) => i.id);
    expect(channelIds).toContain("global:templates");
    expect(channelIds).toContain("global:org_admin");
  });

  it("renders inline role=alert error inside wf-byo-modal when required fields are missing", async () => {
    const user = userEvent.setup();
    vi.spyOn(bridge, "dispatch").mockResolvedValue({
      ok: true,
      command_id: "mock",
      project_id: null,
      data: { workflows: [], runs: [], configs: [], apps: [], servers: [], agents: [] },
      advisory_warnings: [],
      error: null,
      meta: { duration_ms: 1 },
    } as never);

    render(wrap(
      <WorkflowsView
        activeWorkspace={createDefaultPersonalWorkspace()}
        refreshToken={0}
      />,
    ));

    await user.click(await screen.findByTestId("wf-byo-open-btn"));
    const modal = await screen.findByTestId("wf-byo-modal");
    await user.click(within(modal).getByTestId("wf-byo-save-btn"));

    const alert = await within(modal).findByRole("alert");
    expect(alert.textContent).toContain(MESSAGES.zh.wfByoRequiredFieldsErr);
  });

  it("dismisses VaultUnlockModal on Escape when idle and ignores Escape while unlock request is busy", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();

    let resolveUnlock!: (v: unknown) => void;
    const unlockPromise = new Promise((resolve) => {
      resolveUnlock = resolve;
    });
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      if ((req as { command?: string }).command === "vault_unlock") {
        return unlockPromise as never;
      }
      return {
        ok: true,
        command_id: "mock",
        project_id: null,
        data: {},
        advisory_warnings: [],
        error: null,
        meta: { duration_ms: 1 },
      } as never;
    });

    const vaultStatus = {
      backend: "profile_file_vault",
      schema_version: 2,
      master_password_configured: true,
      unlocked: false,
      idle_lock_secs: 900,
    };

    const { rerender } = render(wrap(
      <VaultUnlockModal
        open={true}
        vaultStatus={vaultStatus}
        onClose={onClose}
        onSuccess={vi.fn()}
      />,
    ));

    // Idle: Escape dismisses modal
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);

    // Re-render and trigger in-flight unlock -> Escape must be ignored while busy
    onClose.mockClear();
    rerender(wrap(
      <VaultUnlockModal
        open={true}
        vaultStatus={vaultStatus}
        onClose={onClose}
        onSuccess={vi.fn()}
      />,
    ));

    await user.type(screen.getByTestId("vault-unlock-passphrase-input"), "test-pass-123");
    await user.click(screen.getByTestId("vault-unlock-submit-btn"));
    await user.keyboard("{Escape}");
    expect(onClose).not.toHaveBeenCalled();

    resolveUnlock({
      ok: false,
      command_id: "vault.unlock",
      project_id: null,
      data: null,
      advisory_warnings: [],
      error: { code: "VAULT_LOCKED", message: "bad passphrase", hint: "", retryable: false },
      meta: { duration_ms: 1 },
    });
    await waitFor(() =>
      expect((screen.getByTestId("vault-unlock-submit-btn") as HTMLButtonElement).disabled).toBe(false)
    );
  });

  it("preserves BoardTab newTitle on failed add-card and blocks double-submit while in-flight", async () => {
    const user = userEvent.setup();
    let resolveFirstUpsert!: (v: unknown) => void;
    let upsertCalls = 0;

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const cmd = (req as { command?: string }).command;
      if (cmd === "board_upsert") {
        upsertCalls += 1;
        if (upsertCalls === 1) {
          return new Promise((resolve) => {
            resolveFirstUpsert = resolve;
          }) as never;
        }
        return {
          ok: true,
          command_id: "board.upsert",
          project_id: "proj_1",
          data: {},
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      return {
        ok: true,
        command_id: cmd ?? "mock",
        project_id: "proj_1",
        data: [],
        advisory_warnings: [],
        error: null,
        meta: { duration_ms: 1 },
      } as never;
    });
    vi.spyOn(bridge, "listAgentRuns").mockResolvedValue([]);

    render(wrap(
      <BoardTab
        projectDir="/tmp/test-board-proj"
        projectId="proj_1"
        refreshToken={0}
      />,
    ));

    const titleInput = screen.getByPlaceholderText(MESSAGES.zh.boardNewCardPlaceholder) as HTMLInputElement;
    const addBtn = screen.getByRole("button", { name: MESSAGES.zh.boardAddCardBtn }) as HTMLButtonElement;

    await user.type(titleInput, "Preserve me on error");
    await user.click(addBtn);
    // Double-click while first request is still pending must be blocked
    expect(addBtn.disabled).toBe(true);
    await user.click(addBtn);
    expect(upsertCalls).toBe(1);

    // Fail first submit -> input text MUST be preserved
    resolveFirstUpsert({
      ok: false,
      command_id: "board.upsert",
      project_id: "proj_1",
      data: null,
      advisory_warnings: [],
      error: { code: "VALIDATION_FAILED", message: "backend rejected", hint: "", retryable: false },
      meta: { duration_ms: 1 },
    });

    await waitFor(() => expect(addBtn.disabled).toBe(false));
    expect(titleInput.value).toBe("Preserve me on error");

    // Second submit succeeds -> input text is cleared
    await user.click(addBtn);
    await waitFor(() => expect(upsertCalls).toBe(2));
    await waitFor(() => expect(titleInput.value).toBe(""));
  });
});

describe("AdeProjectBar review lock", () => {
  const task = {
    assignment_id: "asg_1", item_kind: "board_task", item_id: "TASK-1", title: "review me",
    assigned_agent_id: "codex", status: "review", interactions: [], worktree_path: "/tmp/wt",
    changed_files: ["src/a.ts"], diff_patch: "+first version", diff_sha256: "sha-listed", base_sha: "base-listed",
  };
  const openReview = async (answers: { diff: unknown[]; review?: unknown[] }) => {
    const sent: Array<{ command: string; params?: Record<string, unknown> }> = [];
    vi.spyOn(bridge, "dispatch").mockImplementation((async (_dir: string, req: { command: string; params?: Record<string, unknown> }) => {
      if (req.command === "ade_task_list") return { ok: true, data: { assignments: [task] } };
      if (!req.command.startsWith("ade_")) return { ok: true, data: {} };
      sent.push(req);
      return req.command === "ade_task_diff" ? answers.diff.shift() : answers.review?.shift();
    }) as never);
    const user = userEvent.setup();
    render(wrap(<AdeProjectBar projectDir="/tmp/p" activeProject={null} refreshToken={0} />));
    await user.click(await screen.findByRole("button", { name: MESSAGES.zh.v2AdeViewDiffBtn.replace("{files}", "1") }));
    await waitFor(() => expect(sent.map((r) => r.command)).toEqual(["ade_task_diff"]));
    return { user, sent };
  };
  const diff = (version: string) => ({
    ok: true,
    data: { diff_sha256: `sha-${version}`, base_sha: `base-${version}`, diff_patch: `+${version} version`, changed_files: ["src/a.ts"] },
  });

  it("approves exactly the diff on screen, and only the refreshed one after a stale rejection", async () => {
    const { user, sent } = await openReview({
      diff: [diff("second"), diff("third")],
      review: [
        { ok: false, error: { code: "ADE_REVIEW_DIFF_STALE", message: "changed" } },
        { ok: true, data: { merged_files: ["src/a.ts"], failed_ops: [] } },
      ],
    });
    const approve = () => screen.getByRole("button", { name: MESSAGES.zh.v2AdeApproveMergeBtn });
    await screen.findByText("+second version");
    await user.click(approve());
    expect(sent[1]).toMatchObject({ command: "ade_task_review", params: {
      assignment_id: "asg_1", decision: "approve_merge", expected_diff_sha256: "sha-second", expected_base_sha: "base-second" } });
    expect((await screen.findByTestId("ade-review-conflict-alert")).textContent).toContain(MESSAGES.zh.adeRevDiffStaleTitle);

    await user.click(screen.getByTestId("ade-conflict-refresh-diff-btn"));
    await screen.findByText("+third version");
    expect(screen.queryByTestId("ade-review-conflict-alert")).toBeNull();
    await user.click(approve());
    expect(sent.at(-1)).toMatchObject({ params: { expected_diff_sha256: "sha-third", expected_base_sha: "base-third" } });
  });

  it("says so when the diff cannot be refreshed and keeps the version already on screen", async () => {
    const { user, sent } = await openReview({
      diff: [{ ok: false, error: { code: "ADE_ASSIGNMENT_NOT_FOUND", message: "gone" } }],
      review: [{ ok: false, error: { code: "ADE_REVIEW_DIFF_STALE", message: "changed" } }],
    });
    expect((await screen.findByTestId("ade-review-conflict-alert")).textContent).toContain(MESSAGES.zh.adeRevGenericFailedTitle);
    expect(screen.getByText("+first version")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: MESSAGES.zh.v2AdeApproveMergeBtn }));
    expect(sent[1].params).toMatchObject({ expected_diff_sha256: "sha-listed", expected_base_sha: "base-listed" });
  });
});
