import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider, MESSAGES } from "../../src/i18n";
import ChannelsView from "../../src/views/ChannelsView";
import AccountView from "../../src/views/AccountView";
import SettingsView from "../../src/views/SettingsView";
import SkillsView from "../../src/views/SkillsView";
import ConfirmL3Modal from "../../src/components/ConfirmL3Modal";
import { RiskConfirmModal } from "../../src/components/RiskConfirmModal";
import { buildPaletteItems } from "../../src/shell/navigation";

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

  it("enters approved channel, hides misleading bind button, and shows quick CTA to channel templates", async () => {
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

    render(wrap(
      <ChannelsView
        dispatch={dispatch as never}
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
});
