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
import ManagedEnvPanel from "../../src/components/ManagedEnvPanel";
import DeliveryTab from "../../src/components/DeliveryTab";
import HomeView from "../../src/views/HomeView";
import FadeAppsCenterView from "../../src/views/FadeAppsCenterView";
import AppChrome from "../../src/shell/AppChrome";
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
    const onReviewCompleted = vi.fn();
    const sent: Array<{ command: string; params?: Record<string, unknown> }> = [];
    vi.spyOn(bridge, "dispatch").mockImplementation((async (_dir: string, req: { command: string; params?: Record<string, unknown> }) => {
      if (req.command === "ade_task_list") return { ok: true, data: { assignments: [task] } };
      if (!req.command.startsWith("ade_")) return { ok: true, data: {} };
      sent.push(req);
      return req.command === "ade_task_diff" ? answers.diff.shift() : answers.review?.shift();
    }) as never);
    const user = userEvent.setup();
    render(wrap(<AdeProjectBar projectDir="/tmp/p" activeProject={null} refreshToken={0} onReviewCompleted={onReviewCompleted} />));
    await user.click(await screen.findByRole("button", { name: MESSAGES.zh.v2AdeViewDiffBtn.replace("{files}", "1") }));
    await waitFor(() => expect(sent.map((r) => r.command)).toEqual(["ade_task_diff"]));
    return { user, sent, onReviewCompleted };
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

  it("keeps a merged task pending independent acceptance and refreshes business views", async () => {
    let status = "review";
    const onReviewCompleted = vi.fn();
    vi.spyOn(bridge, "dispatch").mockImplementation((async (_dir: string, req: { command: string }) => {
      if (req.command === "ade_task_list") return { ok: true, data: { assignments: [{ ...task, status }] } };
      if (req.command === "ade_task_diff") return diff("approved");
      if (req.command === "ade_task_review") {
        status = "merged_pending_acceptance";
        return { ok: true, data: { merged_files: ["src/a.ts"], failed_ops: [], business_acceptance_required: true,
          post_merge_test: { executed: false, passed: false } } };
      }
      return { ok: true, data: {} };
    }) as never);
    const user = userEvent.setup();
    render(wrap(<AdeProjectBar projectDir="/tmp/p" activeProject={null} refreshToken={0} onReviewCompleted={onReviewCompleted} />));
    await user.click(await screen.findByRole("button", { name: MESSAGES.zh.v2AdeViewDiffBtn.replace("{files}", "1") }));
    await user.click(await screen.findByRole("button", { name: MESSAGES.zh.v2AdeApproveMergeBtn }));

    expect((await screen.findByTestId("ade-review-notice")).textContent).toContain("任务仍待独立验收");
    expect(onReviewCompleted).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("ade-review-notice").textContent).toContain(MESSAGES.zh.v2AdeTestsSkipped);
    await screen.findByText(MESSAGES.zh.v2AdePendingAcceptance);
    expect(screen.queryByRole("button", { name: MESSAGES.zh.v2AdeRunAgentBtn })).toBeNull();
    await user.click(screen.getByTestId("ade-review-diff-asg_1"));
    for (const name of [MESSAGES.zh.v2AdeRequestChangesBtn, MESSAGES.zh.v2AdeApproveMergeBtn]) {
      expect((screen.getByRole("button", { name }) as HTMLButtonElement).disabled).toBe(true);
    }
  });

  it.each([
    ["ADE_LOCAL_MERGED_BUT_ACCEPTANCE_SYNC_FAILED", MESSAGES.zh.adeRevSyncFailed, true],
    ["ADE_POST_MERGE_TEST_FAILED", MESSAGES.zh.adeRevTestsFailed, true],
    ["ADE_REVIEW_ALREADY_MERGED", MESSAGES.zh.adeRevAlreadyMerged, true],
    ["ADE_REVIEW_ISSUE_UNAVAILABLE", MESSAGES.zh.adeRevIssueUnavailable, false],
  ] as const)("explains %s without encouraging a replay", async (message, title, applied) => {
    const { user, onReviewCompleted } = await openReview({
      diff: [diff("reviewed")],
      review: [{ ok: false, error: { code: "INVALID_PARAMS", message, hint: "raw-hint" } }],
    });
    await user.click(screen.getByRole("button", { name: MESSAGES.zh.v2AdeApproveMergeBtn }));
    const alert = await screen.findByTestId("ade-review-conflict-alert");
    expect(alert.textContent).toContain(title);
    expect(alert.textContent).not.toContain("raw-hint");
    expect(screen.queryByTestId("ade-conflict-refresh-diff-btn")).toBeNull();
    expect(onReviewCompleted).toHaveBeenCalledTimes(applied ? 1 : 0);
    expect(Boolean(screen.queryByRole("button", { name: MESSAGES.zh.v2AdeApproveMergeBtn }))).toBe(!applied);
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

describe("AppChrome simulation mode reset fail-closed", () => {
  const renderChrome = () =>
    render(
      wrap(
        <AppChrome
          activeGlobal="home"
          l3PendingCount={0}
          cloudLoggedIn={false}
          runningServicesCount={0}
          ownerDegraded={false}
          ownerStatusReason={null}
          profileLabel="default"
          onSelectGlobal={vi.fn()}
          onToggleRunningServices={vi.fn()}
          onToggleLocale={vi.fn()}
          sidePanel={<div>side</div>}
          topBar={<div>top</div>}
          simulationMode={{ enabled: true, mock_service_url: "http://127.0.0.1:18999" }}
        >
          <div>body</div>
        </AppChrome>,
      ),
    );

  it("keeps simulation banner visible when Owner refuses simulation_mode_set, and clears only on ok", async () => {
    const spy = vi.spyOn(bridge, "dispatch");
    spy
      .mockResolvedValueOnce({
        ok: false,
        command_id: "simulation_mode.set",
        data: null,
        error: { code: "OWNER_UNAVAILABLE", message: "owner down", hint: "", retryable: true },
        warnings: [],
        meta: { elapsed_ms: 1 },
      } as never)
      .mockResolvedValueOnce({
        ok: true,
        command_id: "simulation_mode.set",
        data: { enabled: false, mock_service_url: "http://127.0.0.1:18999" },
        error: null,
        warnings: [],
        meta: { elapsed_ms: 1 },
      } as never);

    const user = userEvent.setup();
    renderChrome();
    expect(screen.getByTestId("simulation-mode-banner")).toBeTruthy();

    await user.click(screen.getByTestId("simulation-mode-banner-disable-btn"));
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId("simulation-mode-banner")).toBeTruthy();

    await user.click(screen.getByTestId("simulation-mode-banner-disable-btn"));
    await waitFor(() => expect(screen.queryByTestId("simulation-mode-banner")).toBeNull());
    expect(spy).toHaveBeenCalledTimes(2);
  });
});

describe("B03 ManagedEnvPanel project switch reset", () => {
  it("resets env_project_id when switching from Project A to Project B and dispatches bind for Project B only", async () => {
    const user = userEvent.setup();
    const dispatchSpy = vi.spyOn(bridge, "dispatch").mockResolvedValue({
      ok: true,
      command_id: "env.managed.bind",
      project_id: "proj_b",
      data: { env_project_id: "proj_b", project_id: "proj_b" },
      advisory_warnings: [],
      error: null,
      meta: { duration_ms: 1 },
    } as never);

    const { rerender } = render(
      wrap(<ManagedEnvPanel projectDir="/tmp/proj-a" projectId="proj_a" />),
    );
    const input = screen.getByTestId("managed-env-id-input") as HTMLInputElement;
    expect(input.value).toBe("proj_a");

    // Switch from Project A -> Project B
    rerender(wrap(<ManagedEnvPanel projectDir="/tmp/proj-b" projectId="proj_b" />));
    await waitFor(() => expect(input.value).toBe("proj_b"));

    await user.click(screen.getByTestId("managed-env-bind-btn"));
    await waitFor(() => expect(dispatchSpy).toHaveBeenCalledTimes(1));
    expect(dispatchSpy).toHaveBeenCalledWith("/tmp/proj-b", {
      command: "env_managed_bind",
      params: expect.objectContaining({
        env_project_id: "proj_b",
        project_id: "proj_b",
        canonical_root_path: "/tmp/proj-b",
      }),
    });
    expect(dispatchSpy).not.toHaveBeenCalledWith(
      "/tmp/proj-a",
      expect.anything(),
    );
    expect(JSON.stringify(dispatchSpy.mock.calls)).not.toContain("proj_a");
  });
});

describe("B04 DeliveryTab receipt, HomeView publish target filter & FadeAppsCenterView capabilities/derive", () => {
  it("parses application_id cleanly in DeliveryTab publish receipt", async () => {
    const user = userEvent.setup();
    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const cmd = (req as { command?: string }).command;
      if (cmd === "deploy_history_list") {
        return {
          ok: true,
          command_id: "deploy.history.list",
          data: { history: [], existing_versions: [], suggested_next_version: "1.0.0" },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      if (cmd === "project_git_remote_get") {
        return {
          ok: true,
          command_id: "project.git_remote.get",
          data: { url: "" },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      if (cmd === "fade_project_publish_release") {
        return {
          ok: true,
          command_id: "fade.project.publish_release",
          data: {
            application_id: "fapp_published_99",
            release: { release_id: "frel_99", version: "1.0.0" },
          },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      return {
        ok: true,
        command_id: cmd ?? "mock",
        data: {},
        advisory_warnings: [],
        error: null,
        meta: { duration_ms: 1 },
      } as never;
    });

    render(
      wrap(
        <DeliveryTab
          projectDir="/tmp/proj-b04"
          sections={["delivery"]}
          activeWorkspace={createDefaultPersonalWorkspace()}
          activeProject={{
            project_id: "proj_b04",
            slug: "proj-b04",
            name: "Proj B04",
            profile: "web",
            mode: "DEV_LOCAL",
            root_path: "/tmp/proj-b04",
            spec_frozen: false,
            exists_on_disk: true,
            updated_at: "2026-12-25T00:00:00Z",
          }}
        />,
      ),
    );

    await user.click(screen.getByTestId("delivery-publish-app-btn"));
    const feedback = await screen.findByTestId("delivery-publish-app-feedback");
    expect(feedback.textContent).toContain("fapp_published_99");
    expect(feedback.textContent).not.toContain("proj_b04");
    expect(screen.getByTestId("delivery-open-published-app-btn")).toBeTruthy();
  });

  it("filters HomeView publish target dropdown strictly to project_output apps belonging to the active project", async () => {
    const user = userEvent.setup();
    vi.spyOn(bridge, "hasLocalBridgeRuntime").mockReturnValue(true);

    const mkEnvelope = (assetId: string, displayName: string) => ({
      workspace_id: "personal",
      workspace_type: "personal" as const,
      organization_id: null,
      asset_type: "application",
      asset_id: assetId,
      display_name: displayName,
      owner_id: "local_personal",
      created_by: "local_personal",
      policy_version: 1,
      host_id: "local",
      remote_only: false,
      export_allowed: true,
      created_at: "2026-12-25T00:00:00Z",
      updated_at: "2026-12-25T00:00:00Z",
    });

    vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const cmd = (req as { command?: string }).command;
      if (cmd === "fade_app_list") {
        return {
          ok: true,
          command_id: "fade.app.list",
          data: {
            workspace_id: "personal",
            applications: [
              {
                envelope: mkEnvelope("fapp_out_a", "ProjA Output"),
                app_id: "fapp_out_a",
                name: "ProjA Output",
                app_type: "project_output",
                origin_kind: "project_release",
                source_project_id: "proj_a",
                has_source_code: true,
                license_spdx: "MIT",
                license_allows_modification: true,
              },
              {
                envelope: mkEnvelope("fapp_ctr_a", "ProjA Container"),
                app_id: "fapp_ctr_a",
                name: "ProjA Container",
                app_type: "container_service",
                origin_kind: "direct_template",
                source_project_id: "proj_a",
                has_source_code: false,
                license_spdx: "MIT",
                license_allows_modification: true,
              },
              {
                envelope: mkEnvelope("fapp_sc_a", "ProjA Shortcut"),
                app_id: "fapp_sc_a",
                name: "ProjA Shortcut",
                app_type: "shortcut",
                origin_kind: "shortcut",
                source_project_id: "proj_a",
                has_source_code: false,
                license_spdx: "MIT",
                license_allows_modification: false,
              },
              {
                envelope: mkEnvelope("fapp_out_b", "ProjB Output"),
                app_id: "fapp_out_b",
                name: "ProjB Output",
                app_type: "project_output",
                origin_kind: "project_release",
                source_project_id: "proj_b",
                has_source_code: true,
                license_spdx: "MIT",
                license_allows_modification: true,
              },
            ],
          },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      return {
        ok: true,
        command_id: cmd ?? "mock",
        data: {},
        advisory_warnings: [],
        error: null,
        meta: { duration_ms: 1 },
      } as never;
    });

    const projects = [
      {
        project_id: "proj_a",
        slug: "proj-a",
        name: "Project A",
        profile: "web",
        mode: "DEV_LOCAL",
        root_path: "/tmp/proj-a",
        spec_frozen: false,
        exists_on_disk: true,
        updated_at: "2026-12-25T01:00:00Z",
      },
      {
        project_id: "proj_b",
        slug: "proj-b",
        name: "Project B",
        profile: "web",
        mode: "DEV_LOCAL",
        root_path: "/tmp/proj-b",
        spec_frozen: false,
        exists_on_disk: true,
        updated_at: "2026-12-25T00:00:00Z",
      },
    ];

    render(
      wrap(
        <HomeView
          mode="projects"
          activeWorkspace={createDefaultPersonalWorkspace()}
          projects={projects}
          hasActiveProject={true}
          searchHits={[]}
          searchAttempted={false}
          onClearSearch={vi.fn()}
          onOpenProject={vi.fn()}
          onOpenWizard={vi.fn()}
          onAddExisting={vi.fn()}
          onGoGlobal={vi.fn()}
          onOpenProjectSafety={vi.fn()}
        />,
      ),
    );

    const targetSelect = screen.getByTestId("fade-project-publish-target-app-select") as HTMLSelectElement;
    await waitFor(() => {
      const vals = Array.from(targetSelect.options).map((o) => o.value);
      expect(vals).toEqual(["__new__", "fapp_out_a"]);
    });

    // Switch active project to proj_b -> dropdown strictly updates to proj_b's project_output apps only
    await user.selectOptions(screen.getByTestId("fade-project-publish-project-select"), "proj_b");
    await waitFor(() => {
      const vals = Array.from(targetSelect.options).map((o) => o.value);
      expect(vals).toEqual(["__new__", "fapp_out_b"]);
    });
  });

  it("respects caps.can_open_source_project, renders caps.capability_notes, and submits FadeAppsCenterView derive modal with custom name + target_dir", async () => {
    const user = userEvent.setup();
    const onProjectsChanged = vi.fn();
    const onOpenProjectDir = vi.fn();

    const mkEnvelope = (assetId: string, displayName: string) => ({
      workspace_id: "personal",
      workspace_type: "personal" as const,
      organization_id: null,
      asset_type: "application",
      asset_id: assetId,
      display_name: displayName,
      owner_id: "local_personal",
      created_by: "local_personal",
      policy_version: 1,
      host_id: "local",
      remote_only: false,
      export_allowed: true,
      created_at: "2026-12-25T00:00:00Z",
      updated_at: "2026-12-25T00:00:00Z",
    });

    const dispatchSpy = vi.spyOn(bridge, "dispatch").mockImplementation(async (_dir, req) => {
      const cmd = (req as { command?: string }).command;
      if (cmd === "fade_app_list") {
        return {
          ok: true,
          command_id: "fade.app.list",
          data: {
            workspace_id: "personal",
            remote_targets_available: false,
            remote_targets: [],
            applications: [
              {
                envelope: mkEnvelope("fapp_openable", "Alpha Output"),
                app_id: "fapp_openable",
                name: "Alpha Output",
                app_type: "project_output",
                origin_kind: "project_release",
                source_project_id: "proj_alpha",
                source_project_root_path: "/tmp/alpha",
                source_archive_path: "/tmp/alpha.tar.gz",
                has_source_code: true,
                license_spdx: "MIT",
                license_allows_modification: true,
              },
              {
                envelope: mkEnvelope("fapp_no_src", "Beta Service"),
                app_id: "fapp_no_src",
                name: "Beta Service",
                app_type: "container_service",
                origin_kind: "direct_template",
                source_project_id: null,
                source_project_root_path: null,
                source_archive_path: null,
                has_source_code: false,
                license_spdx: "Apache-2.0",
                license_allows_modification: false,
              },
            ],
            releases: [],
            deployments: [],
            backups: [],
            retained_app_data: [],
            app_capabilities: {
              fapp_openable: {
                can_backup: false,
                can_open_source_project: true,
                can_derive_project: true,
                requires_deployment_selection: false,
                deployment_count: 0,
                capability_notes: ["Source project available locally"],
              },
              fapp_no_src: {
                can_backup: false,
                can_open_source_project: false,
                can_derive_project: false,
                requires_deployment_selection: false,
                deployment_count: 0,
                capability_notes: ["No local source repository attached"],
              },
            },
          },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      if (cmd === "fade_template_catalog_query") {
        return {
          ok: true,
          command_id: "fade.template.catalog_query",
          data: { templates: [] },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      if (cmd === "fade_app_convert_to_project") {
        return {
          ok: true,
          command_id: "fade.app.convert_to_project",
          data: { project_root: "/tmp/derived/alpha-custom" },
          advisory_warnings: [],
          error: null,
          meta: { duration_ms: 1 },
        } as never;
      }
      return {
        ok: true,
        command_id: cmd ?? "mock",
        data: {},
        advisory_warnings: [],
        error: null,
        meta: { duration_ms: 1 },
      } as never;
    });

    render(
      wrap(
        <FadeAppsCenterView
          activeWorkspace={createDefaultPersonalWorkspace()}
          refreshToken={0}
          onProjectsChanged={onProjectsChanged}
          onOpenProjectDir={onOpenProjectDir}
        />,
      ),
    );

    // Capabilities gating & capability_notes rendering
    await screen.findByTestId("fade-app-open-source-btn-fapp_openable");
    expect(screen.queryByTestId("fade-app-open-source-btn-fapp_no_src")).toBeNull();
    expect(screen.getByTestId("fade-app-capability-notes-fapp_openable").textContent).toContain(
      "Source project available locally",
    );
    expect(screen.getByTestId("fade-app-capability-notes-fapp_no_src").textContent).toContain(
      "No local source repository attached",
    );

    // Open derive modal, fill custom name + target_dir, and submit
    await user.click(screen.getByTestId("fade-app-convert-btn-fapp_openable"));
    const modal = await screen.findByTestId("fade-app-derive-modal");
    const nameInput = within(modal).getByTestId("fade-app-derive-name-input") as HTMLInputElement;
    const dirInput = within(modal).getByTestId("fade-app-derive-target-dir-input") as HTMLInputElement;

    await user.clear(nameInput);
    await user.type(nameInput, "alpha-custom");
    await user.type(dirInput, "/tmp/derived/alpha-custom");
    await user.click(within(modal).getByTestId("fade-app-derive-submit-btn"));

    await waitFor(() =>
      expect(dispatchSpy).toHaveBeenCalledWith(null, {
        command: "fade_app_convert_to_project",
        params: {
          workspace_id: "personal",
          app_id: "fapp_openable",
          new_project_name: "alpha-custom",
          target_dir: "/tmp/derived/alpha-custom",
        },
      }),
    );
    expect(onProjectsChanged).toHaveBeenCalledTimes(1);
    expect(onOpenProjectDir).toHaveBeenCalledWith("/tmp/derived/alpha-custom");
  });
});

describe("C03 ChannelsView Discover merges channel_joined membership state", () => {
  it("merges channel_joined into Discover so an approved channel shows Enter instead of Apply/Bind, and allows Bind in Joined when unbound", async () => {
    const user = userEvent.setup();
    const discoverBareApproved = {
      channel_id: "chn_c03_approved",
      profile: {
        name: "Enterprise R&D Channel",
        summary: "Official approved channel.",
        category: "enterprise",
        tags: ["Rust"],
        homepage_url: "https://enterprise.example.com/",
        pricing: "free" as const,
        price_label: "",
      },
    };
    const joinedApproved = {
      ...discoverBareApproved,
      can_enter: true,
      application: { status: "approved" as const, review_note: "welcome aboard" },
    };
    const joinedUnboundPending = {
      channel_id: "chn_c03_pending",
      profile: {
        name: "Pending Team Channel",
        summary: "Waiting for approval or existing-account bind.",
        category: "team",
        tags: ["Ops"],
        homepage_url: "https://enterprise.example.com",
        pricing: "free" as const,
        price_label: "",
      },
      can_enter: false,
      application: { status: "pending" as const, review_note: "under review" },
    };

    const dispatch = vi.fn().mockImplementation(async (_dir, req: { command: string }) => {
      if (req.command === "cloud_session_status") {
        return { ok: true, data: { logged_in: true, email: "member@example.com" } };
      }
      if (req.command === "channel_directory") {
        return { ok: true, data: { channels: [discoverBareApproved], total: 1 } };
      }
      if (req.command === "channel_joined") {
        return {
          ok: true,
          data: { channels: [joinedApproved, joinedUnboundPending], total: 2 },
        };
      }
      return { ok: true, data: {} };
    });

    render(
      wrap(
        <ChannelsView
          dispatch={dispatch as never}
          activeUrl="https://enterprise.example.com/"
          onEntered={vi.fn().mockResolvedValue(undefined)}
          onConnect={vi.fn()}
          onAccount={vi.fn()}
        />,
      ),
    );

    // Discover tab merges channel_joined -> shows Enter and hides misleading Apply/Bind
    await screen.findByText("Enterprise R&D Channel");
    expect(screen.getByRole("button", { name: MESSAGES.zh.channelHubEnter })).toBeTruthy();
    expect(screen.queryByRole("button", { name: MESSAGES.zh.channelHubApply })).toBeNull();
    expect(screen.queryByRole("button", { name: MESSAGES.zh.channelHubBind })).toBeNull();
    expect(screen.queryByRole("button", { name: MESSAGES.zh.channelHubConnectFirst })).toBeNull();

    // Joined tab allows Bind for an unbound pending channel (not approved/revoked)
    await user.click(screen.getByRole("button", { name: MESSAGES.zh.channelHubJoined }));
    await screen.findByText("Pending Team Channel");
    expect(screen.getByRole("button", { name: MESSAGES.zh.channelHubBind })).toBeTruthy();
  });
});
