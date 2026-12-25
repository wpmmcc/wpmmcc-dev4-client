(async () => {
  const jsErrors = [];
  window.addEventListener("error", (ev) => {
    jsErrors.push(`error: ${ev.message || String(ev.error || ev)}`);
  });
  window.addEventListener("unhandledrejection", (ev) => {
    jsErrors.push(`unhandledrejection: ${String(ev.reason || ev)}`);
  });

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const waitUntil = async (predicate, timeoutMs, intervalMs = 100) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const val = predicate();
      if (val) return val;
      await sleep(intervalMs);
    }
    return predicate();
  };

  const setReactInputValue = (el, value) => {
    const proto =
      el.tagName === "TEXTAREA"
        ? window.HTMLTextAreaElement.prototype
        : window.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) {
      desc.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const findSectionByHeading = (needle) => {
    const h2 = Array.from(document.querySelectorAll("h2")).find((h) =>
      (h.textContent || "").includes(needle)
    );
    return h2 ? h2.closest("section") : null;
  };
  const CONFIRM_L3_SELECTOR = '[role="dialog"][data-testid="confirm-l3-modal"]';
  const findConfirmL3Dialog = (needle) =>
    Array.from(document.querySelectorAll(CONFIRM_L3_SELECTOR)).find(
      (dlg) => !needle || (dlg.innerText || "").includes(needle)
    ) || null;
  const hasOpenConfirmL3Dialog = () => Boolean(document.querySelector(CONFIRM_L3_SELECTOR));

  const isTauriRuntime = Boolean(
    window.__TAURI_INTERNALS__ && typeof window.__TAURI_INTERNALS__.invoke === "function"
  );
  const invoke = (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  const e2eConfig = window.__WPMMCC_E2E_CONFIG__ || {};
  const helperUrl =
    typeof e2eConfig.helper_url === "string" ? e2eConfig.helper_url.replace(/\/+$/, "") : "";
  const registryPubkey =
    typeof e2eConfig.registry_pubkey === "string" ? e2eConfig.registry_pubkey.trim() : "";

  const report = {
    ok: false,
    is_tauri_runtime: isTauriRuntime,
    profile_name: null,
    default_projects_dir: null,
    hw_doctor_ok: false,
    hw_os: null,
    updater_check: null,
    i18n_toggled: false,
    deeplink_received: false,
    bus_event_received: false,
    wizard_project_created: false,
    created_project_dir: null,
    tabs_verified: 0,
    tabs: [],
    global_views: [],
    board_audit_rendered: false,
    preview_proxy_url: null,
    preview_telemetry_count: 0,
    issue_created_from_preview: false,
    l3_cancel_worked: false,
    l3_cancel_kept_file: false,
    checkpoint_id: null,
    checkpoint_restored: false,
    checkpoint_file_restored: false,
    export_l3_cancel_worked: false,
    export_cancel_no_archive: false,
    manual_issue_id: null,
    manual_issue_retest_ran: false,
    manual_issue_closed_without_agent: false,
    manual_board_title: null,
    manual_board_card_created: false,
    cli_view_verified: false,
    cloud_logged_out_verified: false,
    preview_issue_id: null,
    ade_board_title: null,
    ade_stale_review_rejected: false,
    ade_review_merged: false,
    ade_board_pending_acceptance: false,
    ade_issue_pending_retest: false,
    ade_issue_verified_explicitly: false,
    ade_review_l3_cleared: false,
    tarball_exported: false,
    exported_tarball_path: null,
    registry_refreshed: false,
    safety_scope_aligned: false,
    machine_ui_aligned: false,
    templates_global_scoped: false,
    project_reindexed: false,
    completed_operations: [],
    project_deleted_safe: false,
    js_errors: jsErrors,
    error: null,
  };

  const waitForProjectIdle = async (projectDir, action) => {
    const deadline = Date.now() + 25000;
    const observed = new Set();
    const seenIds = new Set();
    let pending = [];
    let idleSamples = 0;
    const activity = report.project_drain_activity ??= {};
    while (Date.now() < deadline) {
      const ops = await invoke("list_operations", { projectDir, activeOnly: true });
      const sampledAt = Date.now();
      for (const op of ops) {
        observed.add(`${op.command_id}:${op.state}`);
        seenIds.add(op.operation_id);
      }
      pending = ops.slice(0, 20).map((op) => ({
        command_id: op.command_id,
        state: op.state,
        age_ms: Number.isFinite(op.created_at_ms) ? Math.max(0, sampledAt - op.created_at_ms) : null,
      }));
      activity[action] = Array.from(observed).slice(0, 20);
      idleSamples = ops.length === 0 ? idleSamples + 1 : 0;
      if (idleSamples === 2) return;
      await sleep(100);
    }
    report.project_drain_pending = { action, distinct_operations: seenIds.size, pending };
    throw new Error(`Project did not become idle before ${action}: ${activity[action].join(", ")}`);
  };

  try {
    if (!isTauriRuntime) {
      throw new Error("window.__TAURI_INTERNALS__.invoke is unavailable");
    }

    // TipBanner dismiss state lives in shared WKWebView localStorage (not profile-scoped).
    try {
      window.localStorage.removeItem("wpmmcc_dismissed_tips");
    } catch (_) {
      /* ignore */
    }

    // 1. Wait up to 12s for React root & shell activity buttons to mount (slow arm64 CI)
    const mounted = await waitUntil(() => {
      const root = document.getElementById("root");
      const activityBtns = document.querySelectorAll('[data-testid^="activity-btn-"]');
      return root && root.innerText.trim().length > 40 && activityBtns.length >= 5;
    }, 12000, 120);
    if (!mounted) {
      throw new Error("React root or navigation tabs did not mount within 12s");
    }

    // 1b. Wait for Owner supervisor Ready before IPC-heavy steps (catalog / hw.doctor).
    // On Error/Stopped (auto-restart budget exhausted), call restart_owner once to reset.
    let ownerReady = false;
    let lastOwnerState = null;
    let lastOwnerErr = null;
    let didManualRestart = false;
    {
      const deadline = Date.now() + 45000;
      while (Date.now() < deadline) {
        try {
          const st = await invoke("get_owner_status");
          lastOwnerState = st && st.state;
          lastOwnerErr = st && st.last_error;
          if (lastOwnerState === "ready" || lastOwnerState === "Ready") {
            ownerReady = true;
            break;
          }
          if (
            !didManualRestart &&
            (lastOwnerState === "error" ||
              lastOwnerState === "Error" ||
              lastOwnerState === "stopped" ||
              lastOwnerState === "Stopped")
          ) {
            didManualRestart = true;
            try {
              await invoke("restart_owner", { safeMode: false });
            } catch (_) {
              try {
                await invoke("restart_owner", { safe_mode: false });
              } catch (_) {
                /* keep polling */
              }
            }
          }
        } catch (_) {
          /* retry */
        }
        await sleep(250);
      }
    }
    if (!ownerReady) {
      throw new Error(
        `Owner not ready within 45s (state=${lastOwnerState}, last_error=${lastOwnerErr || ""})`
      );
    }

    // 2. Real Tauri IPC checks
    const profileInfo = await invoke("get_profile_info");
    report.profile_name = profileInfo?.profile_name ?? null;
    report.default_projects_dir = profileInfo?.default_projects_dir ?? null;

    let hwRes = null;
    for (let i = 0; i < 6; i++) {
      try {
        hwRes = await invoke("run_hardware_doctor");
      } catch (_) {
        hwRes = null;
      }
      if (hwRes && hwRes.data && hwRes.data.os) break;
      await sleep(500);
    }
    report.hw_doctor_ok = Boolean(hwRes && hwRes.data && hwRes.data.os);
    report.hw_os = hwRes?.data?.os ?? null;

    const updateCheck = await invoke("check_desktop_update");
    report.updater_check = updateCheck ?? null;

    // 3. Emit & verify wpmmcc://deeplink-auth (K30 confirmation modal gate!) & wpmmcc://bus-event AFTER React mount
    await sleep(350);
    await invoke("emit_e2e_native_probes");
    let authDlg = await waitUntil(() => findConfirmL3Dialog("127.0.0.1:18999"), 3000, 100);
    if (!authDlg) {
      await invoke("emit_e2e_native_probes");
      authDlg = await waitUntil(() => findConfirmL3Dialog("127.0.0.1:18999"), 4000, 100);
    }
    const deeplinkModalOpened = Boolean(authDlg);
    if (authDlg) {
      const cancelAuthBtn = Array.from(authDlg.querySelectorAll("button")).find(
        (b) => (b.textContent || "").trim() === "取消"
      );
      if (cancelAuthBtn) {
        cancelAuthBtn.click();
        await waitUntil(() => !hasOpenConfirmL3Dialog(), 2000, 80);
      }
    }
    report.deeplink_received = deeplinkModalOpened;

    // Re-emit bus ping after deeplink UI settles — the first ping can be overwritten by
    // Owner traffic during the auth modal window, leaving status-last-bus-event empty of
    // e2e.native.ping by the time we sample it.
    await invoke("e2e_emit_bus_ping");
    const busSeen = await waitUntil(() => {
      const statusEl = document.querySelector('[data-testid="status-last-bus-event"]');
      const statusText =
        statusEl?.getAttribute("title") ||
        statusEl?.textContent ||
        document.body.innerText ||
        "";
      return statusText.includes("e2e.native.ping") || statusText.includes("native-window-ok");
    }, 5000, 80);
    report.bus_event_received = Boolean(busSeen);

    // 4. Test real DOM language toggle (ensure ZH -> EN -> ZH)
    const langBtn = document.querySelector('button[title="Switch ZH / EN"]');
    if (!langBtn) {
      throw new Error("Language toggle button not found");
    }
    if ((langBtn.textContent || "").includes("中文")) {
      langBtn.click();
      await sleep(150);
    }
    const homeNavLabel = () =>
      document.querySelector('[data-testid="activity-btn-home"]')?.getAttribute("aria-label") || "";
    const zhBefore = homeNavLabel() === "工作台";
    langBtn.click();
    const switchedToEn = await waitUntil(
      () => homeNavLabel() === "Workbench",
      2000,
      80
    );
    langBtn.click();
    const switchedBackToZh = await waitUntil(
      () => homeNavLabel() === "工作台",
      2000,
      80
    );
    report.i18n_toggled = Boolean(zhBefore && switchedToEn && switchedBackToZh);
    const vaultSelector = '[data-testid="vault-unlock-modal"]';
    document.querySelector(`${vaultSelector} button[aria-label="关闭"]`)?.click();
    if (!(await waitUntil(() => !document.querySelector(vaultSelector), 2000))) {
      throw new Error("Startup vault dialog is still open");
    }

    // 5. Open Project Creation Wizard from Home rail and run real DOM 3-step Wizard
    const PROJECT_NAV_BY_LABEL = {
      "概览与规范": "overview",
      "项目环境": "environment",
      "关联映射": "resources",
      "任务看板": "board",
      "测试与预览": "preview",
      "问题与 Agent": "issues",
      "安全与密钥": "safety",
      "项目协同": "collab",
      "交付导出": "delivery",
    };
    const clickNavTab = (label) => {
      const navId = PROJECT_NAV_BY_LABEL[label];
      const byTestId = navId
        ? document.querySelector(`[data-testid="project-nav-${navId}"]`)
        : null;
      if (byTestId) {
        byTestId.click();
        return byTestId;
      }
      const btn = Array.from(document.querySelectorAll("aside nav button")).find((b) => {
        const span = b.querySelector("[data-label]");
        return (span ? span.textContent : b.textContent || "").trim() === label;
      });
      if (!btn) {
        throw new Error(`Navigation tab not found: ${label}`);
      }
      btn.click();
      return btn;
    };

    const homeBtn = document.querySelector('[data-testid="activity-btn-home"]');
    if (!homeBtn) {
      throw new Error("Home activity button not found");
    }
    homeBtn.click();
    const newProjBtn = await waitUntil(
      () => document.querySelector('[data-testid="rail-new-project-btn"]'),
      3000,
      80
    );
    if (!newProjBtn) {
      throw new Error("ProjectRail new project button not found");
    }
    newProjBtn.click();
    const wizardReady = await waitUntil(
      () => (document.body.innerText || "").includes("向导式初始化项目"),
      4000,
      100
    );
    if (!wizardReady) {
      throw new Error("OverviewTab project creation wizard did not render");
    }

    const wizardSection = findSectionByHeading("向导式初始化项目") || document;

    // Step 1 (U02): Select Official Template source card & click Next
    const officialSourceCard = await waitUntil(
      () => document.querySelector('[data-testid="wizard-source-official"]'),
      3000,
      80
    );
    if (!officialSourceCard) {
      throw new Error("Wizard Step 1 official source card not found");
    }
    officialSourceCard.click();
    await sleep(120);
    const nextBtn1 =
      document.querySelector('[data-testid="wizard-step1-next-btn"]') ||
      Array.from(wizardSection.querySelectorAll("button")).find(
        (b) => (b.textContent || "").trim() === "下一步"
      );
    if (!nextBtn1) {
      throw new Error("Wizard Step 1 Next button not found");
    }
    nextBtn1.click();

    // Step 2 (U02): Select Web profile card, fill project name & verify isolated default_projects_dir
    const step2Ready = await waitUntil(
      () =>
        Boolean(document.querySelector('[data-testid="wizard-step2-config"]')) &&
        (wizardSection.innerText || "").includes("目标本地目录"),
      3000,
      80
    );
    if (!step2Ready) {
      throw new Error("Wizard Step 2 did not render");
    }
    const webCard = await waitUntil(
      () =>
        Array.from(wizardSection.querySelectorAll("button")).find((b) =>
          (b.textContent || "").includes("Web 全栈 / CMS")
        ),
      3000,
      80
    );
    if (!webCard) {
      throw new Error("Wizard Step 2 Web profile card not found");
    }
    webCard.click();
    await sleep(120);
    const suffix = Date.now().toString().slice(-5);
    const step2Inputs = Array.from(wizardSection.querySelectorAll("input"));
    if (step2Inputs.length >= 2) {
      setReactInputValue(step2Inputs[0], `Native E2E Web ${suffix}`);
      await sleep(150);
      const currentDirVal = (step2Inputs[1].value || "").trim();
      const expectedBase = (report.default_projects_dir || "").replace(/\/+$/, "");
      if (expectedBase && !currentDirVal.startsWith(expectedBase)) {
        setReactInputValue(step2Inputs[1], `${expectedBase}/native-e2e-web-${suffix}`);
        await sleep(100);
      }
    }
    const nextBtn2 =
      document.querySelector('[data-testid="wizard-step2-next-btn"]') ||
      Array.from(wizardSection.querySelectorAll("button")).find(
        (b) => (b.textContent || "").trim() === "下一步"
      );
    if (!nextBtn2) {
      throw new Error("Wizard Step 2 Next button not found");
    }
    nextBtn2.click();

    const normalizePath = (path) => path.replaceAll("\\", "/").replace(/\/+$/, "");
    const create = await waitUntil(() => {
      const button = document.querySelector(
        '[data-testid="wizard-use-builtin-official-web-vite-api"]'
      );
      const destination = document.querySelector('[data-testid="wizard-step3-dir-input"]')
        ?.value.trim();
      const base = normalizePath(report.default_projects_dir || "");
      return button && !button.disabled && destination && base &&
        normalizePath(destination).startsWith(`${base}/`) ? { button, destination } : null;
    }, 32000, 150);
    if (!create) {
      const step3 = document.querySelector('[data-testid="wizard-step3-project-target"]');
      const diag = ((step3 && step3.parentElement) || wizardSection || document).innerText || "";
      throw new Error(
        `Wizard Step 3 official Web template or isolated destination not ready (diag=${diag.slice(0, 240)})`
      );
    }
    create.button.click();
    const createdDir = await waitUntil(() => {
      const headerDirInput = document.querySelector('[data-testid="topbar-project-dir"]');
      const val = (headerDirInput && headerDirInput.value ? headerDirInput.value : "").trim();
      return normalizePath(val) === normalizePath(create.destination) ? val : null;
    }, 40000, 150);
    report.wizard_project_created = Boolean(createdDir);
    report.created_project_dir = createdDir || null;
    if (!createdDir) {
      const diag = (wizardSection.innerText || "").slice(-240);
      throw new Error(
        `Wizard did not select the created project within 40s (diag=${diag})`
      );
    }

    // 6. Click through ALL 9 project views + global views in the real DOM
    const expectedTabs = Object.keys(PROJECT_NAV_BY_LABEL);
    for (const tabLabel of expectedTabs) {
      clickNavTab(tabLabel);
      const id = PROJECT_NAV_BY_LABEL[tabLabel];
      const marker = { environment: "environment-view", resources: "project-resources-view", board: "board-audit-feed" }[id];
      const contentEl = await waitUntil(() => {
        const active = document.querySelector(`[data-testid="project-nav-${id}"][aria-current="page"]`);
        const main = document.querySelector("main > div");
        if (!active || !main || (marker && !main.querySelector(`[data-testid="${marker}"]`))) return null;
        return main.innerText.trim().length > 20 ? main : null;
      }, 4000, 100);
      const textLen = contentEl ? contentEl.innerText.trim().length : 0;
      if (id === "board") report.board_audit_rendered = Boolean(contentEl);
      report.tabs.push({ id, label: tabLabel, tab_text_length: textLen, ok: Boolean(contentEl) });
    }
    report.tabs_verified = report.tabs.filter((t) => t.ok).length;

    for (const gid of ["projects", "apps", "containers", "mcp", "agents", "solutions", "channels", "workflows", "servers", "tasks", "settings"]) {
      const gBtn = document.querySelector(`[data-testid="activity-btn-${gid}"]`);
      if (!gBtn) {
        throw new Error(`Global activity button not found: ${gid}`);
      }
      gBtn.click();
      const globalContent = await waitUntil(() => {
        const mainEl = document.querySelector("main");
        const active = document.querySelector(`[data-testid="activity-btn-${gid}"][aria-current="page"]`);
        return active && mainEl && mainEl.innerText.trim().length > 20 ? mainEl : null;
      }, 4000, 100);
      if (!globalContent) {
        throw new Error(`Global view did not become active with content: ${gid}`);
      }
      report.global_views.push(gid);
    }
    for (const orgOnlyId of ["templates", "org_admin"]) {
      if (document.querySelector(`[data-testid="activity-btn-${orgOnlyId}"]`)) {
        throw new Error(`Channel-only activity button must be hidden in personal workspace: ${orgOnlyId}`);
      }
    }

    // Owner returns only the newest 200 records. Keep observations from earlier
    // pages and replace in-flight states when the same operation finishes.
    const observedOperations = new Map();
    const sampleProjectOperations = async () => {
      const ops = await invoke("list_operations", { projectDir: createdDir, activeOnly: false });
      for (const op of ops) observedOperations.set(op.operation_id, `${op.command_id}:${op.state}`);
      report.operation_count = observedOperations.size;
      report.completed_operations = Array.from(new Set(observedOperations.values())).sort();
    };
    await sampleProjectOperations();

    // Re-enter the created project via Home rail before project workflows
    const homeReenterBtn = document.querySelector('[data-testid="activity-btn-home"]');
    if (!homeReenterBtn) {
      throw new Error("Home activity button not found when returning to project");
    }
    homeReenterBtn.click();
    const firstProjBtn = await waitUntil(
      () => document.querySelector('[data-testid="rail-project-item"]'),
      4000,
      100
    );
    if (!firstProjBtn) {
      throw new Error("Created project item not found in ProjectRail");
    }
    firstProjBtn.click();
    const projectMenuReady = await waitUntil(
      () => document.querySelector('[data-testid="project-nav-preview"]'),
      4000,
      100
    );
    if (!projectMenuReady) {
      throw new Error("Project menu rail did not render after selecting project");
    }

    // 7. Deep Interactive Flow #1: TestingTab Preview Proxy Error -> One-Click Issue
    if (!helperUrl) {
      throw new Error("WPMMCC_E2E_HELPER_URL missing from window.__WPMMCC_E2E_CONFIG__");
    }
    clickNavTab("测试与预览");
    const previewSection = await waitUntil(
      () => findSectionByHeading("Web 反代预览与探针抓错"),
      4000,
      100
    );
    if (!previewSection) {
      throw new Error("TestingTab preview section did not render");
    }
    const upstreamInput = Array.from(previewSection.querySelectorAll("input")).find((inp) =>
      (inp.getAttribute("placeholder") || "").includes("上游站点地址")
    );
    if (!upstreamInput) {
      throw new Error("TestingTab upstream URL input not found");
    }
    setReactInputValue(upstreamInput, `${helperUrl}/buggy-app`);
    await sleep(120);
    // Prove helper is reachable from Rust before starting the proxy (records /buggy-app hit).
    try {
      await invoke("e2e_loopback_get", { url: `${helperUrl}/buggy-app` });
    } catch (helperProbeErr) {
      throw new Error(`mock helper /buggy-app unreachable: ${helperProbeErr}`);
    }
    const startProxyBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("启动本地反代")
    );
    if (!startProxyBtn) {
      throw new Error("TestingTab start preview proxy button not found");
    }
    startProxyBtn.click();

    const proxyUrl = await waitUntil(() => {
      const code = Array.from(previewSection.querySelectorAll("code")).find((c) =>
        (c.textContent || "").trim().startsWith("http://127.0.0.1:")
      );
      return code ? (code.textContent || "").trim() : null;
    }, 10000, 100);
    if (!proxyUrl) {
      throw new Error("PreviewProxyServer did not publish proxy_url within 10s");
    }
    report.preview_proxy_url = proxyUrl;

    // Prefer Rust loopback GET: WKWebView on macOS CI raises TypeError: Load failed
    // for page-origin fetch() to freshly bound 127.0.0.1 PreviewProxy ports.
    let proxyStatus = 0;
    let proxyHtml = "";
    let lastProxyFetchErr = null;
    for (let attempt = 0; attempt < 12; attempt++) {
      try {
        const got = await invoke("e2e_loopback_get", { url: `${proxyUrl}/` });
        proxyStatus = Number(got?.status ?? 0);
        proxyHtml = String(got?.body ?? "");
        lastProxyFetchErr = null;
        break;
      } catch (fetchErr) {
        lastProxyFetchErr = fetchErr;
        await sleep(300);
      }
    }
    if (!proxyHtml && lastProxyFetchErr) {
      throw lastProxyFetchErr;
    }
    const proxyProbeInjected =
      proxyStatus >= 200 &&
      proxyStatus < 400 &&
      proxyHtml.includes("__wpmmccProbe") &&
      proxyHtml.includes("Buggy Preview Target");

    // Seed telemetry via Rust when the iframe cannot reach loopback (macOS CI privacy).
    if (proxyProbeInjected) {
      try {
        await invoke("e2e_seed_preview_telemetry", { proxyUrl });
      } catch (_) {
        /* iframe path may still populate telemetry */
      }
    }

    // Poll UI refresh telemetry button while the live iframe executes buggy-app's probe/telemetry POST
    let telemetryCount = 0;
    const telemetryDeadline = Date.now() + 5000;
    while (Date.now() < telemetryDeadline) {
      const refreshTelBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("拉取捕获报错")
      );
      if (refreshTelBtn) {
        refreshTelBtn.click();
      }
      await sleep(220);
      const latestBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("拉取捕获报错")
      );
      const m = (latestBtn?.textContent || "").match(/\((\d+)\)/);
      telemetryCount = m ? Number(m[1]) : 0;
      if (telemetryCount >= 1) {
        break;
      }
    }
    report.preview_telemetry_count = telemetryCount;

    const createIssueBtn = Array.from(previewSection.querySelectorAll("button")).find(
      (b) =>
        (b.textContent || "").includes("一键转为 Issue") ||
        (b.textContent || "").includes("一键生成 Issue")
    );
    if (!createIssueBtn) {
      throw new Error("TestingTab one-click create Issue button not found");
    }
    createIssueBtn.click();
    const issueNoticeShown = await waitUntil(
      () => (document.querySelector("main")?.innerText || "").includes("已携带脱敏现场日志一键生成 Issue"),
      5000,
      100
    );
    report.issue_created_from_preview = Boolean(
      proxyProbeInjected && telemetryCount >= 1 && issueNoticeShown
    );
    const stopProxyBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("停止代理")
    );
    if (!stopProxyBtn) {
      throw new Error("TestingTab stop preview proxy button not found");
    }
    stopProxyBtn.click();
    const proxyStopped = await waitUntil(() =>
      Array.from(previewSection.querySelectorAll("button")).some((b) =>
        (b.textContent || "").includes("启动本地反代")
      ), 10000);
    if (!proxyStopped) {
      throw new Error("Preview proxy did not stop");
    }

    // 8. Deep Interactive Flow #2: WorkspaceSafetyTab Checkpoint + ConfirmL3Modal Cancel & Confirm
    clickNavTab("安全与密钥");
    const cpSection = await waitUntil(
      () => findSectionByHeading("影子时光机快照与还原"),
      4000,
      100
    );
    if (!cpSection) {
      throw new Error("WorkspaceSafetyTab checkpoint section did not render");
    }
    const projectFile = async (content, file = "native-e2e-restore.txt") => {
      const query = new URLSearchParams({ dir: createdDir, file });
      if (content !== undefined) query.set("content", content);
      const got = await invoke("e2e_loopback_get", { url: `${helperUrl}/project-file?${query}` });
      if (Number(got?.status) !== 200) {
        throw new Error(`project-file helper failed (${got?.status}): ${String(got?.body).slice(0, 200)}`);
      }
      return String(got?.body ?? "");
    };
    const countProjectTarballs = async () => {
      const query = new URLSearchParams({ dir: createdDir, check_tarball: "1" });
      const got = await invoke("e2e_loopback_get", { url: `${helperUrl}/project-file?${query}` });
      if (Number(got?.status) !== 200) {
        throw new Error(`check_tarball helper failed (${got?.status})`);
      }
      return Number(String(got?.body ?? "0").trim());
    };
    await projectFile("before-checkpoint");
    const checkpointNote = `Native E2E ${Date.now()}`;
    const checkpointInput = cpSection.querySelector('[data-testid="checkpoint-note"]');
    if (!checkpointInput) {
      throw new Error("WorkspaceSafetyTab checkpoint note input not found");
    }
    setReactInputValue(checkpointInput, checkpointNote);
    const createCpBtn = Array.from(cpSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("立即打快照")
    );
    if (!createCpBtn) {
      throw new Error("WorkspaceSafetyTab create checkpoint button not found");
    }
    createCpBtn.click();

    const checkpointFeedback = () =>
      document.querySelector('[data-testid="checkpoint-feedback"]')?.textContent.trim() || "";
    const createdCheckpoint = await waitUntil(() =>
      Array.from(document.querySelectorAll("[data-checkpoint-id]")).find(
        (row) => (row.textContent || "").includes(checkpointNote)
      ), 10000, 120);
    if (!createdCheckpoint) {
      report.checkpoint_restore_diagnostic = checkpointFeedback();
      throw new Error("Newly created checkpoint row did not appear");
    }
    const checkpointId = createdCheckpoint.dataset.checkpointId;
    report.checkpoint_id = checkpointId;
    await projectFile("after-checkpoint");
    const restoreButton = () =>
      document.querySelector(`[data-checkpoint-id="${CSS.escape(checkpointId)}"] [data-testid="checkpoint-restore"]`);
    const restoreBtn1 = restoreButton();
    if (!restoreBtn1) {
      throw new Error("Restore button for the newly created checkpoint not found");
    }
    restoreBtn1.click();

    const l3Dialog1 = await waitUntil(
      () => findConfirmL3Dialog("确认还原时光机快照"),
      3000,
      80
    );
    if (!l3Dialog1) {
      throw new Error("ConfirmL3Modal did not open on checkpoint restore click");
    }
    const cancelL3Btn = Array.from(l3Dialog1.querySelectorAll("button")).find(
      (b) => (b.textContent || "").trim() === "取消"
    );
    if (!cancelL3Btn) {
      throw new Error("ConfirmL3Modal cancel button not found");
    }
    cancelL3Btn.click();
    const l3ClosedAfterCancel = await waitUntil(
      () => !hasOpenConfirmL3Dialog(),
      2500,
      80
    );
    const notRestoredYet = !checkpointFeedback().includes("已恢复");
    report.l3_cancel_worked = Boolean(l3ClosedAfterCancel && notRestoredYet);
    report.l3_cancel_kept_file = (await projectFile()) === "after-checkpoint";

    const restoreBtn2 = restoreButton();
    if (!restoreBtn2) {
      throw new Error("Checkpoint restore button disappeared after L3 cancel");
    }
    restoreBtn2.click();
    const l3Dialog2 = await waitUntil(
      () => findConfirmL3Dialog("确认还原时光机快照"),
      3000,
      80
    );
    if (!l3Dialog2) {
      throw new Error("ConfirmL3Modal did not reopen on second restore click");
    }
    const confirmL3Btn = Array.from(l3Dialog2.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("确认执行")
    );
    if (!confirmL3Btn) {
      throw new Error("ConfirmL3Modal confirm button not found");
    }
    await waitForProjectIdle(createdDir, "checkpoint restore");
    confirmL3Btn.click();
    const restoredFeedback = await waitUntil(() => {
      if (hasOpenConfirmL3Dialog()) return null;
      const feedback = checkpointFeedback();
      return feedback.includes(`已恢复 ${checkpointId}`) || feedback.includes("回滚失败") ? feedback : null;
    }, 12000, 120);
    report.checkpoint_restored = Boolean(restoredFeedback?.includes(`已恢复 ${checkpointId}`));
    report.checkpoint_file_restored = (await projectFile()) === "before-checkpoint";
    if (!report.checkpoint_restored) {
      report.checkpoint_restore_diagnostic =
        `${l3Dialog2.isConnected ? "confirmation still open" : "confirmation closed"}: ${checkpointFeedback() || "no checkpoint feedback"}`;
    }

    const safetyScopeOk = await waitUntil(() => {
      const gitBox = document.querySelector('[data-testid="safety-git-remote-box"]');
      const lineageBox = document.querySelector('[data-testid="project-template-lineage-card"]');
      const primaryCatSel = document.querySelector('[data-testid="template-pack-primary-category"]');
      const subCatSel = document.querySelector('[data-testid="template-pack-subcategory"]');
      const publishBox = document.querySelector('[data-testid="template-cloud-publish-panel"]');
      const txt = document.body.innerText || "";
      const lineageTxt = lineageBox ? lineageBox.innerText || "" : "";
      return (
        Boolean(gitBox) &&
        Boolean(lineageBox) &&
        Boolean(primaryCatSel) &&
        Boolean(subCatSel) &&
        Boolean(publishBox) &&
        lineageTxt.includes("official-web-vite-api") &&
        txt.includes("接管绑定模板基线") &&
        txt.includes("活体项目模板包")
      );
    }, 3000, 100);
    report.safety_scope_aligned = Boolean(safetyScopeOk);

    // 9. Deep Interactive Flow #3: DeliveryTab Preflight + Prepare + L3 Export .tar.gz + registry_refresh
    clickNavTab("交付导出");
    const deliverySection = await waitUntil(
      () => findSectionByHeading("标准交付打包与 5 项安全门禁"),
      4000,
      100
    );
    if (!deliverySection) {
      throw new Error("DeliveryTab delivery section did not render");
    }
    const preflightBtn = Array.from(deliverySection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("运行发版体检")
    );
    if (!preflightBtn) {
      throw new Error("DeliveryTab preflight button not found");
    }
    preflightBtn.click();
    const preflightPassed = await waitUntil(
      () => (deliverySection.innerText || "").includes("安全门禁通过"),
      5000,
      100
    );
    if (!preflightPassed) {
      throw new Error("DeliveryTab preflight did not pass");
    }

    const prepareBtn = Array.from(deliverySection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("生成标准交付包")
    );
    if (!prepareBtn) {
      throw new Error("DeliveryTab release_prepare button not found");
    }
    prepareBtn.click();
    const preparedOk = await waitUntil(() => {
      const pre = deliverySection.querySelector('[data-testid="delivery-bundle-output"]');
      const txt = (pre?.textContent || "").trim();
      return txt.length > 10 && !txt.includes("打包被门禁拦截");
    }, 5000, 100);
    if (!preparedOk) {
      throw new Error("DeliveryTab release_prepare output did not appear");
    }

    const exportBtn = Array.from(deliverySection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("导出交付包 .tar.gz（需人工确认）")
    );
    if (!exportBtn) {
      throw new Error("DeliveryTab L3 export button not found");
    }
    // B02/J01 negative: cancel L3 export confirmation -> modal closes and ZERO .tar.gz archive is written
    exportBtn.click();
    const exportDialogCancel = await waitUntil(
      () => findConfirmL3Dialog("确认导出交付包 .tar.gz"),
      3000,
      80
    );
    if (!exportDialogCancel) {
      throw new Error("DeliveryTab export ConfirmL3Modal did not open for cancel check");
    }
    const exportCancelBtn = Array.from(exportDialogCancel.querySelectorAll("button")).find(
      (b) => (b.textContent || "").trim() === "取消"
    );
    if (!exportCancelBtn) {
      throw new Error("DeliveryTab export ConfirmL3Modal cancel button not found");
    }
    exportCancelBtn.click();
    const exportClosedAfterCancel = await waitUntil(
      () => !hasOpenConfirmL3Dialog(),
      2500,
      80
    );
    report.export_l3_cancel_worked = Boolean(exportClosedAfterCancel);
    report.export_cancel_no_archive = (await countProjectTarballs()) === 0;

    exportBtn.click();
    const exportDialog = await waitUntil(
      () => findConfirmL3Dialog("确认导出交付包 .tar.gz"),
      3000,
      80
    );
    if (!exportDialog) {
      throw new Error("DeliveryTab export ConfirmL3Modal did not open");
    }
    const exportConfirmBtn = Array.from(exportDialog.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("确认执行")
    );
    if (!exportConfirmBtn) {
      throw new Error("DeliveryTab export ConfirmL3Modal confirm button not found");
    }
    exportConfirmBtn.click();
    const exportOutputText = await waitUntil(() => {
      if (hasOpenConfirmL3Dialog()) return null;
      const pre = deliverySection.querySelector('[data-testid="delivery-bundle-output"]');
      const txt = pre?.textContent || "";
      return txt.includes(".tar.gz") && !txt.includes("导出 .tar.gz 失败") ? txt : null;
    }, 8000, 120);
    report.tarball_exported = Boolean(exportOutputText);
    if (exportOutputText) {
      const m1 = exportOutputText.match(/归档路径:\s*([^\r\n]+\.tar\.gz)/);
      const m2 = exportOutputText.match(/"(?:archive_path|output_path|tarball_path)"\s*:\s*"([^"]+\.tar\.gz)"/);
      report.exported_tarball_path = (m1 && m1[1]) || (m2 && m2[1]) || null;
    }

    await sampleProjectOperations();

    // B02/J01: Confirm unauthenticated local free mode (no cloud login required)
    const cloudStatusRes = await invoke("dispatch_command", {
      projectDir: null,
      request: { command: "cloud_session_status" },
    });
    report.cloud_logged_out_verified = Boolean(
      cloudStatusRes?.ok === true && cloudStatusRes?.data?.logged_in === false
    );

    // B02/J01: Pure-human (no-Agent) board card creation on 任务看板
    clickNavTab("任务看板");
    const boardTitleInput = await waitUntil(
      () => document.querySelector('main input[placeholder*="输入新任务标题"]'),
      4000,
      100
    );
    const boardAddBtn = await waitUntil(
      () =>
        Array.from(document.querySelectorAll("main button")).find(
          (b) => !b.disabled && (b.textContent || "").includes("新建卡片")
        ),
      4000,
      100
    );
    if (!boardTitleInput || !boardAddBtn) {
      throw new Error("BoardTab manual card input or add button not found");
    }
    const manualBoardTitle = `Manual Offline Card ${suffix}`;
    report.manual_board_title = manualBoardTitle;
    setReactInputValue(boardTitleInput, manualBoardTitle);
    await sleep(100);
    boardAddBtn.click();
    const manualBoardCard = await waitUntil(
      () =>
        Array.from(document.querySelectorAll('[data-testid^="board-card-"]')).find((row) =>
          (row.innerText || "").includes(manualBoardTitle)
        ) || null,
      8000,
      100
    );
    report.manual_board_card_created = Boolean(manualBoardCard);

    // B02/J01: Pure-human (no-Agent) issue creation, manual fix, inline test_run retest, and explicit close
    clickNavTab("问题与 Agent");
    const newIssueToggleBtn = await waitUntil(
      () =>
        Array.from(document.querySelectorAll("main button")).find((b) =>
          (b.textContent || "").includes("新建问题反馈")
        ),
      5000,
      100
    );
    if (!newIssueToggleBtn) {
      throw new Error("IssuesAgentsTab new issue toggle button not found");
    }
    newIssueToggleBtn.click();
    const manualFormSubmitBtn = await waitUntil(
      () =>
        Array.from(document.querySelectorAll("main button")).find((b) =>
          (b.textContent || "").includes("提交问题给 AI")
        ),
      4000,
      80
    );
    if (!manualFormSubmitBtn) {
      throw new Error("IssuesAgentsTab direct issue form did not open");
    }
    const manualFormContainer = manualFormSubmitBtn.closest("div.rounded-xl");
    if (!manualFormContainer) {
      throw new Error("IssuesAgentsTab direct issue form container not found");
    }
    const manualTitle = `Manual Offline Issue ${suffix}`;
    const manualTitleInput = manualFormContainer.querySelector("input");
    const manualDescInput = manualFormContainer.querySelector("textarea");
    const manualTargetSelect = await waitUntil(() => {
      const sel = manualFormContainer.querySelector("select");
      return sel && Array.from(sel.options).some((o) => o.value === "api_check") ? sel : null;
    }, 5000, 100);
    if (!manualTitleInput || !manualDescInput || !manualTargetSelect) {
      throw new Error("IssuesAgentsTab direct issue form controls or api_check target missing");
    }
    setReactInputValue(manualTitleInput, manualTitle);
    setReactInputValue(manualDescInput, "Offline pure-human issue handled without any Agent");
    manualTargetSelect.value = "api_check";
    manualTargetSelect.dispatchEvent(new Event("change", { bubbles: true }));
    await sleep(120);
    manualFormSubmitBtn.click();

    const manualCreatedRow = await waitUntil(
      () =>
        Array.from(document.querySelectorAll('[data-testid^="issue-row-"]')).find((row) =>
          (row.innerText || "").includes(manualTitle)
        ) || null,
      8000,
      100
    );
    if (!manualCreatedRow) {
      throw new Error("Manually created issue did not appear in IssuesAgentsTab");
    }
    const manualIssueId = manualCreatedRow.dataset.testid.slice("issue-row-".length);
    report.manual_issue_id = manualIssueId;
    const manualRow = () => document.querySelector(`[data-testid="issue-row-${manualIssueId}"]`);

    const manualClaimBtn = await waitUntil(
      () => document.querySelector(`[data-testid="issue-claim-btn-${manualIssueId}"]`),
      4000,
      80
    );
    if (!manualClaimBtn) {
      throw new Error("Manual issue claim button not found");
    }
    manualClaimBtn.click();
    if (!(await waitUntil(() => manualRow()?.dataset.issueStatus === "in_progress", 6000, 100))) {
      throw new Error("Manual issue did not transition to in_progress after claim");
    }

    // Pure human file edit without spawning or assigning any Agent
    const manualFixedContent = await projectFile("human-fixed-v1", "native-e2e-manual-fix.txt");
    if (manualFixedContent !== "human-fixed-v1") {
      throw new Error("Manual fix file write did not persist");
    }

    const manualResolveInput = await waitUntil(
      () => manualRow()?.querySelector("input"),
      4000,
      80
    );
    const manualResolveBtn = await waitUntil(
      () => document.querySelector(`[data-testid="issue-resolve-btn-${manualIssueId}"]`),
      4000,
      80
    );
    if (!manualResolveInput || !manualResolveBtn) {
      throw new Error("Manual issue resolve controls not found");
    }
    setReactInputValue(manualResolveInput, "Manual human fix verified offline without Agent");
    await sleep(100);
    manualResolveBtn.click();
    if (!(await waitUntil(() => manualRow()?.dataset.issueStatus === "ready_for_retest", 8000, 100))) {
      throw new Error("Manual issue did not transition to ready_for_retest after resolve");
    }

    const manualRetestBtn = await waitUntil(
      () =>
        Array.from(manualRow()?.querySelectorAll("button") || []).find(
          (b) => !b.disabled && (b.textContent || "").includes("一键重跑验证")
        ),
      5000,
      100
    );
    if (!manualRetestBtn) {
      throw new Error("Manual issue inline retest button (api_check) not found");
    }
    manualRetestBtn.click();
    const retestPassedInRow = await waitUntil(() => {
      const row = manualRow();
      const txt = row?.innerText || "";
      return (
        row?.dataset.issueStatus === "ready_for_retest" &&
        txt.includes("重跑通过") &&
        txt.includes("api_check") &&
        /退出码\s*0/.test(txt)
      );
    }, 15000, 150);
    report.manual_issue_retest_ran = Boolean(retestPassedInRow);
    if (!report.manual_issue_retest_ran) {
      throw new Error(
        `Manual inline retest did not pass while staying ready_for_retest: ${(manualRow()?.innerText || "").slice(0, 400)}`
      );
    }

    const manualApproveBtn = await waitUntil(
      () => document.querySelector(`[data-testid="issue-verify-approve-${manualIssueId}"]`),
      4000,
      80
    );
    if (!manualApproveBtn) {
      throw new Error("Manual issue verify-approve button not found");
    }
    manualApproveBtn.click();
    const manualClosedOk = await waitUntil(
      () => manualRow()?.dataset.issueStatus === "closed",
      8000,
      100
    );
    report.manual_issue_closed_without_agent = Boolean(
      manualClosedOk &&
        (await projectFile(undefined, "native-e2e-manual-fix.txt")) === "human-fixed-v1"
    );
    await sampleProjectOperations();

    // Human review of agent work: the helper plays the agent through the CLI, the page plays the reviewer.
    const agentStep = async (step, itemId = null) => {
      const query = new URLSearchParams({ dir: createdDir, step });
      if (itemId) query.set("item_id", itemId);
      const got = await invoke("e2e_loopback_get", { url: `${helperUrl}/ade-agent?${query}` });
      if (Number(got?.status) !== 200) {
        throw new Error(`Agent step ${step} failed: ${String(got?.body).slice(0, 300)}`);
      }
      return String(got?.body ?? "");
    };
    const buttonWith = (text) =>
      Array.from(document.querySelectorAll("main button")).find(
        (b) => !b.disabled && (b.textContent || "").includes(text)
      );
    const shownDiffSha = () =>
      document.querySelector('[data-testid="ade-diff-sha-lock-bar"] span[title]')?.getAttribute("title") || "";
    const adeAssignmentRow = (title) =>
      Array.from(document.querySelectorAll('[data-testid^="ade-assignment-row-"]')).find(
        (row) => (row.innerText || "").includes(title)
      ) || null;
    const adeReviewButton = (title) => {
      const button = adeAssignmentRow(title)?.querySelector('[data-testid^="ade-review-diff-"]');
      return button && !button.disabled ? button : null;
    };
    const pendingReviews = async () =>
      (await invoke("list_pending_l3_cli_requests")).filter((req) => req.command_id === "ade.task.review");
    const submitForReview = async (itemId) => {
      const requestId = await agentStep("submit", itemId);
      if (!(await pendingReviews()).some((req) => req.request_id === requestId)) {
        throw new Error("Submitted review did not reach the L3 queue");
      }
    };
    const checkReviewCleared = async () => {
      if ((await pendingReviews()).length || hasOpenConfirmL3Dialog()) {
        throw new Error("A completed ADE review still has a pending confirmation");
      }
    };
    const clickVisible = async (button) => {
      if (!button || button.disabled) throw new Error("Review action unavailable");
      button.scrollIntoView({ block: "center" });
      await sleep(150);
      const rect = button.getBoundingClientRect();
      if (!button.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2))) {
        throw new Error(`Review action is obscured: ${button.innerText}`);
      }
      button.click();
    };
    clickNavTab("任务看板");
    const adeTitleInput = await waitUntil(
      () => document.querySelector('[data-testid="ade-title-input"]'),
      4000,
      100
    );
    if (!adeTitleInput) {
      throw new Error("ADE assignment title input not found");
    }
    const adeTitle = `Native E2E ADE ${suffix}`;
    report.ade_board_title = adeTitle;
    setReactInputValue(adeTitleInput, adeTitle);
    await sleep(120);
    await clickVisible(buttonWith("指派 Agent"));
    if (!(await waitUntil(() => document.querySelector("main")?.innerText.includes(adeTitle), 8000, 120))) {
      throw new Error("Assigned ADE task did not appear");
    }
    await submitForReview();
    const reviewBtn = await waitUntil(() => buttonWith("审查 Diff (1)"), 10000, 150);
    if (!reviewBtn) {
      throw new Error("Agent submission did not appear for review");
    }
    await clickVisible(reviewBtn);
    const firstSha = await waitUntil(shownDiffSha, 6000, 100);
    if (!firstSha) {
      throw new Error("Review did not show a diff version");
    }
    await agentStep("change");
    await clickVisible(buttonWith("审查通过并合并"));
    const staleAlert = await waitUntil(() => {
      const alert = document.querySelector('[data-testid="ade-review-conflict-alert"]');
      return alert?.innerText.includes("ADE_REVIEW_DIFF_STALE") ? alert : null;
    }, 8000, 100);
    report.ade_stale_review_rejected = Boolean(staleAlert) && (await agentStep("merged-file")) === "";
    await clickVisible(document.querySelector('[data-testid="ade-conflict-refresh-diff-btn"]'));
    const secondSha = await waitUntil(() => {
      const sha = shownDiffSha();
      return sha && sha !== firstSha ? sha : null;
    }, 6000, 100);
    if (!secondSha) {
      throw new Error("Refreshing the review did not show the changed diff");
    }
    await clickVisible(buttonWith("审查通过并合并"));
    const mergedNotice = await waitUntil(
      () => document.querySelector('[data-testid="ade-review-notice"]')?.innerText.includes("任务仍待独立验收"),
      12000,
      120
    );
    report.ade_review_merged = Boolean(mergedNotice) && (await agentStep("merged-file")) === "second version";

    const pendingBoardCard = await waitUntil(() => {
      const card = Array.from(document.querySelectorAll('[data-testid^="board-card-"]')).find(
        (row) => (row.innerText || "").includes(adeTitle)
      );
      return card?.getAttribute("data-board-column") === "testing" && /验收\s*0\/3/.test(card.innerText || "")
        ? card
        : null;
    }, 10000, 120);
    report.ade_board_pending_acceptance = Boolean(pendingBoardCard);
    document.querySelector('[data-testid="ade-review-notice"]')?.scrollIntoView({ block: "start" });
    await checkReviewCleared();
    await sleep(250);

    clickNavTab("问题与 Agent");
    const claimBtn = await waitUntil(
      () => document.querySelector('[data-testid^="issue-claim-btn-"]'), 6000
    );
    if (!claimBtn || !report.issue_created_from_preview) {
      throw new Error("Preview issue not available to claim");
    }
    const bugId = claimBtn.dataset.testid.slice("issue-claim-btn-".length);
    report.preview_issue_id = bugId;
    const issueRow = () => document.querySelector(`[data-testid="issue-row-${bugId}"]`);
    await clickVisible(claimBtn);
    if (!(await waitUntil(() => issueRow()?.dataset.issueStatus === "in_progress", 6000))) {
      throw new Error("Preview issue was not claimed");
    }
    const bugTitle = `Native E2E issue ${suffix}`;
    const kindSelect = document.querySelector('[data-testid="ade-kind-select"]');
    const bugIdInput = document.querySelector('[data-testid="ade-item-id-input"]');
    const bugTitleInput = document.querySelector('[data-testid="ade-title-input"]');
    if (!kindSelect || !bugIdInput || !bugTitleInput) {
      throw new Error("ADE issue assignment controls not found");
    }
    kindSelect.scrollIntoView({ block: "center" });
    kindSelect.value = "test_bug";
    kindSelect.dispatchEvent(new Event("change", { bubbles: true }));
    setReactInputValue(bugIdInput, bugId);
    setReactInputValue(bugTitleInput, bugTitle);
    await sleep(150);
    await clickVisible(buttonWith("指派 Agent"));
    if (!(await waitUntil(() => adeAssignmentRow(bugTitle), 8000, 120))) {
      throw new Error("Issue-linked ADE assignment did not appear");
    }
    await submitForReview(bugId);
    const bugReviewBtn = await waitUntil(() => adeReviewButton(bugTitle), 10000, 150);
    if (!bugReviewBtn) {
      throw new Error("Issue agent submission did not appear for review");
    }
    await clickVisible(bugReviewBtn);
    if (!(await waitUntil(shownDiffSha, 6000, 100))) {
      throw new Error("Issue review did not show a diff version");
    }
    const issueApproveBtn = await waitUntil(() => buttonWith("审查通过并合并"), 6000, 100);
    await clickVisible(issueApproveBtn);
    const issueMergedNotice = await waitUntil(
      () => document.querySelector('[data-testid="ade-review-notice"]')?.innerText.includes("任务仍待独立验收"),
      12000,
      120
    );
    if (!issueMergedNotice || (await agentStep("merged-file", bugId)) !== "first version") {
      throw new Error("Issue merge did not apply the reviewed file and report pending acceptance");
    }
    await checkReviewCleared();
    report.ade_review_l3_cleared = true;

    const pendingIssue = await waitUntil(() => {
      const row = issueRow();
      return row?.getAttribute("data-issue-status") === "ready_for_retest" &&
        (row.innerText || "").includes("待你复测")
        ? row
        : null;
    }, 10000, 120);
    report.ade_issue_pending_retest = Boolean(pendingIssue);
    pendingIssue?.scrollIntoView({ block: "center" });
    if (!pendingIssue || adeAssignmentRow(bugTitle)?.dataset.adeStatus !== "merged_pending_acceptance") {
      throw new Error("Issue or assignment skipped independent retest");
    }
    await clickVisible(pendingIssue.querySelector(`[data-testid="issue-verify-approve-${bugId}"]`));
    report.ade_issue_verified_explicitly = await waitUntil(
      () => issueRow()?.dataset.issueStatus === "closed" &&
        adeAssignmentRow(bugTitle)?.dataset.adeStatus === "resolved" &&
        !document.querySelector('[data-testid="ade-review-notice"]'),
      8000
    );

    // Track-B Signed Registry Hot-Update via Settings > MachineView UI
    if (!registryPubkey) {
      throw new Error("WPMMCC_E2E_REGISTRY_PUBKEY missing from window.__WPMMCC_E2E_CONFIG__");
    }
    for (const railId of ["home", "projects", "apps", "containers", "mcp", "agents", "solutions", "channels", "workflows", "servers", "tasks", "settings"]) {
      if (!document.querySelector(`[data-testid="activity-btn-${railId}"]`)) {
        throw new Error(`Missing left-rail activity button: activity-btn-${railId}`);
      }
    }
    const settingsBtn = document.querySelector('[data-testid="activity-btn-settings"]');
    if (!settingsBtn) {
      throw new Error("Settings activity button not found");
    }
    settingsBtn.click();
    // Phase 3 U13: Settings uses 3-tier navigation -> Tier 2 (Local & Backup) -> Local Env & Runtimes (MachineView)
    const tierLocalBackupBtn = await waitUntil(
      () => document.querySelector('[data-testid="settings-tier-local-backup"]'),
      3000,
      80
    );
    if (tierLocalBackupBtn) {
      tierLocalBackupBtn.click();
      const subLocalEnvBtn = await waitUntil(
        () => document.querySelector('[data-testid="settings-subtab-local-env"]'),
        3000,
        80
      );
      if (subLocalEnvBtn) {
        subLocalEnvBtn.click();
      }
    }
    const dockerTabBtn = await waitUntil(
      () => document.querySelector('[data-testid="machine-tab-docker"]'),
      3000,
      80
    );
    if (document.querySelectorAll('[data-testid="machine-tab-docker"]').length !== 1) {
      throw new Error(`Expected exactly 1 machine-tab-docker button, found ${document.querySelectorAll('[data-testid="machine-tab-docker"]').length}`);
    }
    if (dockerTabBtn) {
      dockerTabBtn.click();
    }
    const dockerCardOk = await waitUntil(() => {
      const card = document.querySelector('[data-testid="docker-engine-status-card"]');
      if (!card) return false;
      const txt = card.innerText || "";
      return txt.includes("docker.m.daocloud.io") && Boolean(card.querySelector("select"));
    }, 6000, 120);
    const regSectionReady = await waitUntil(
      () => document.querySelector('[data-testid="registry-refresh-btn"]'),
      4000,
      100
    );
    if (!regSectionReady) {
      throw new Error("MachineView Track-B registry refresh section did not render");
    }
    const regUrlInput = document.querySelector('[data-testid="registry-url-input"]');
    const regPubkeyInput = document.querySelector('[data-testid="registry-pubkey-input"]');
    const regBtn = document.querySelector('[data-testid="registry-refresh-btn"]');
    if (!regUrlInput || !regPubkeyInput || !regBtn) {
      throw new Error("MachineView Track-B registry refresh inputs/button not found");
    }
    setReactInputValue(regUrlInput, `${helperUrl}/signed-mirrors.json`);
    setReactInputValue(regPubkeyInput, registryPubkey);
    await sleep(120);
    // Warm helper so /signed-mirrors.json is observed even if UI refresh races.
    try {
      await invoke("e2e_loopback_get", { url: `${helperUrl}/signed-mirrors.json` });
    } catch (regProbeErr) {
      throw new Error(`mock helper /signed-mirrors.json unreachable: ${regProbeErr}`);
    }
    regBtn.click();
    const regVerified = await waitUntil(() => {
      const box = document.querySelector('[data-testid="registry-refresh-result"]');
      const txt = box?.innerText || "";
      return (
        (txt.includes("mirrors.json") || txt.includes("asset_kind")) &&
        txt.includes("verified_ed25519") &&
        txt.includes("true")
      );
    }, 12000, 120);
    report.registry_refreshed = Boolean(regVerified);

    const catalogTabBtn = document.querySelector('[data-testid="machine-tab-catalog"]');
    if (catalogTabBtn) {
      catalogTabBtn.click();
    }
    const orphanPanelOk = await waitUntil(
      () => Boolean(document.querySelector('[data-testid="machine-orphan-volumes-panel"]')),
      3000,
      100
    );
    const runtimesTabBtn = document.querySelector('[data-testid="machine-tab-runtimes"]');
    if (runtimesTabBtn) {
      runtimesTabBtn.click();
    }
    const runtimesPanelOk = await waitUntil(
      () =>
        Boolean(document.querySelector('[data-testid="runtime-offline-toggle-btn"]')) &&
        Boolean(document.querySelector('[data-testid="agent-adapters-section"]')),
      4000,
      100
    );
    report.machine_ui_aligned = Boolean(dockerCardOk && orphanPanelOk && runtimesPanelOk);

    // B02/J19: Verify Advanced Diagnostics -> CLI view (`VIEW:desktop.global:cli`) renders cleanly
    const tierAdvDiagBtn = await waitUntil(
      () => document.querySelector('[data-testid="settings-tier-advanced-diag"]'),
      3000,
      80
    );
    if (tierAdvDiagBtn) {
      tierAdvDiagBtn.click();
      const cliSubTabBtn = await waitUntil(
        () => document.querySelector('[data-testid="settings-tab-advanced-cli"]'),
        3000,
        80
      );
      if (cliSubTabBtn) {
        cliSubTabBtn.click();
        const cliRendered = await waitUntil(() => {
          const mainTxt = document.querySelector("main")?.innerText || "";
          return mainTxt.includes("wpmmcc-dev") && mainTxt.length > 80;
        }, 5000, 100);
        report.cli_view_verified = Boolean(cliRendered);
      }
    }

    // 10. Deep Interactive Flow #4: ProjectRail project_reindex + safe project_delete (purge_files=false)
    const homeCleanupBtn = document.querySelector('[data-testid="activity-btn-home"]');
    if (!homeCleanupBtn) {
      throw new Error("Home activity button not found before reindex/delete");
    }
    homeCleanupBtn.click();
    const reindexBtn = await waitUntil(
      () => document.querySelector('[data-testid="project-reindex-btn"]'),
      4000,
      100
    );
    if (!reindexBtn) {
      throw new Error("ProjectRail project-reindex-btn not found");
    }
    reindexBtn.click();
    const reindexOk = await waitUntil(() => {
      const msg = document.querySelector('[data-testid="diag-message"]')?.innerText || "";
      return msg.includes("项目本地索引已重建");
    }, 5000, 100);
    report.project_reindexed = Boolean(reindexOk);
    await sampleProjectOperations();

    const deleteBtn = await waitUntil(() => {
      const btn = document.querySelector('[data-testid="project-delete-btn"]');
      return btn && !btn.disabled ? btn : null;
    }, 4000, 100);
    if (!deleteBtn) {
      throw new Error("ProjectRail project-delete-btn not enabled for active project");
    }
    deleteBtn.click();

    const deleteModal = await waitUntil(
      () => document.querySelector('[data-testid="project-delete-modal"]'),
      3000,
      80
    );
    if (!deleteModal) {
      throw new Error("project-delete-modal did not open");
    }
    const purgeCheckbox = deleteModal.querySelector('[data-testid="project-delete-purge-checkbox"]');
    const purgeDefaultUnchecked = Boolean(purgeCheckbox && purgeCheckbox.checked === false);
    const deleteConfirmBtn = deleteModal.querySelector('[data-testid="project-delete-confirm-btn"]');
    if (!deleteConfirmBtn) {
      throw new Error("project-delete-confirm-btn not found");
    }
    await waitForProjectIdle(createdDir, "safe project removal");
    deleteConfirmBtn.click();

    const deleteState = () => {
      const modalGone = !document.querySelector('[data-testid="project-delete-modal"]');
      const topbarInp = document.querySelector('[data-testid="topbar-project-dir"]');
      const dirCleared = !topbarInp || (topbarInp.value || "").trim() === "";
      const asideTxt = document.querySelector("aside")?.innerText || "";
      const removedFromList = asideTxt.includes("暂无索引项目");
      const diagTxt = document.querySelector('[data-testid="diag-message"]')?.innerText || "";
      const hasDoneMsg = diagTxt.includes("已移除项目");
      return { modalGone, dirCleared, removedFromList, hasDoneMsg };
    };
    const deletedSafeOk = await waitUntil(() =>
      Object.values(deleteState()).every(Boolean), 6000, 120);
    report.project_deleted_safe = Boolean(purgeDefaultUnchecked && deletedSafeOk);
    if (!report.project_deleted_safe) {
      report.project_delete_state = { purgeDefaultUnchecked, ...deleteState() };
      report.project_delete_error = document.querySelector('[data-testid="project-delete-error"]')?.textContent.trim() || null;
    }

    const projectsGlobalBtn = document.querySelector('[data-testid="activity-btn-projects"]');
    if (projectsGlobalBtn) {
      projectsGlobalBtn.click();
    }
    const projTplSubBtn = await waitUntil(
      () => document.querySelector('[data-testid="projects-subtab-projectTemplates"]'),
      3000,
      80
    );
    if (projTplSubBtn) {
      projTplSubBtn.click();
    }
    // Prefer testids over TipBanner copy — dismissed tips hide Chinese hint text.
    const templatesState = () => {
      const l1Ai = document.querySelector('[data-testid="tpl-l1-filter-ai-agents"]');
      const tip = document.querySelector('[data-testid="tip-banner-templates-project-hint"]');
      const txt = document.body.innerText || "";
      const hintVisible =
        Boolean(tip) ||
        txt.includes("当前未选中本地项目") ||
        txt.includes("No active project selected");
      const noProjectPackUi = !document.querySelector(
        '[data-testid="template-pack-primary-category"]'
      );
      return { aiFilterVisible: Boolean(l1Ai), hintVisible, noProjectPackUi };
    };
    const templatesGlobalOk = await waitUntil(() =>
      Object.values(templatesState()).every(Boolean), 8000, 100);
    let twoTierAndHandoffOk = false;
    if (templatesGlobalOk) {
      const l1Ai = document.querySelector('[data-testid="tpl-l1-filter-ai-agents"]');
      l1Ai?.click();
      const l2Rag = await waitUntil(
        () => document.querySelector('[data-testid="tpl-l2-filter-rag"]'),
        4000,
        80
      );
      l2Rag?.click();
      const useBtn = await waitUntil(
        () => document.querySelector('[data-testid="use-template-wizard-official-ai-llm-rag"]'),
        5000,
        80
      );
      if (l2Rag && useBtn) {
        useBtn.click();
        const handoffOk = await waitUntil(() => {
          const modal = document.querySelector('[data-testid="wizard-modal"]');
          const pinnedCard = document.querySelector('[data-testid="wizard-pinned-card-official-ai-llm-rag"]');
          const nameInp = document.querySelector('[data-testid="wizard-step3-name-input"]');
          const dirInp = document.querySelector('[data-testid="wizard-step3-dir-input"]');
          return Boolean(modal && pinnedCard && nameInp && dirInp);
        }, 6000, 80);
        twoTierAndHandoffOk = Boolean(handoffOk);
      }
    }
    report.templates_global_scoped = Boolean(templatesGlobalOk && twoTierAndHandoffOk);
    if (!report.templates_global_scoped) {
      report.templates_global_state = { ...templatesState(), twoTierAndHandoffOk };
    }

    report.ok = Boolean(
      report.is_tauri_runtime &&
        Boolean(report.profile_name) &&
        report.hw_doctor_ok &&
        report.updater_check !== null &&
        report.i18n_toggled &&
        report.deeplink_received &&
        report.bus_event_received &&
        report.wizard_project_created &&
        report.tabs_verified === expectedTabs.length &&
        report.board_audit_rendered &&
        report.issue_created_from_preview &&
        report.l3_cancel_worked &&
        report.l3_cancel_kept_file &&
        report.checkpoint_restored &&
        report.checkpoint_file_restored &&
        report.export_l3_cancel_worked &&
        report.export_cancel_no_archive &&
        report.cloud_logged_out_verified &&
        report.manual_board_card_created &&
        report.manual_issue_retest_ran &&
        report.manual_issue_closed_without_agent &&
        report.cli_view_verified &&
        report.safety_scope_aligned &&
        report.ade_stale_review_rejected &&
        report.ade_review_merged &&
        report.ade_board_pending_acceptance &&
        report.ade_issue_pending_retest &&
        report.ade_issue_verified_explicitly &&
        report.ade_review_l3_cleared &&
        report.tarball_exported &&
        report.registry_refreshed &&
        report.machine_ui_aligned &&
        report.project_reindexed &&
        report.project_deleted_safe &&
        report.templates_global_scoped &&
        report.js_errors.length === 0
    );
  } catch (err) {
    report.ok = false;
    // WKWebView eval stacks are often just "@tauri://localhost:LINE:COL" — keep message first.
    const msg = err && err.message ? String(err.message) : "";
    const stack = err && err.stack ? String(err.stack) : "";
    report.error = msg ? (stack && stack !== msg ? `${msg} | ${stack}` : msg) : stack || String(err);
  } finally {
    try {
      if (isTauriRuntime) {
        await invoke("finish_ui_e2e", { report });
      }
    } catch (_ignore) {
      // Rust 120s watchdog will write timeout report and exit non-zero
    }
  }
})();