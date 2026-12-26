import React from "react";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { CatalogTaxonomyBundle } from "../bindings";
import { I18nProvider, MESSAGES } from "../i18n";
import type { dispatch as bridgeDispatch } from "../services/bridge";
import TemplateVoteAndFeedbackPanel, {
  normalizeVoteSummary,
  type NormalizedVoteSummary,
} from "./TemplateVoteAndFeedbackPanel";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function wrap(ui: React.ReactElement, locale: "zh" | "en" = "en") {
  return <I18nProvider initialLocale={locale}>{ui}</I18nProvider>;
}

describe("TemplateVoteAndFeedbackPanel", () => {
  it("auto-fetches official summary and supports cast -> switch -> clear (none) vote transitions", async () => {
    const user = userEvent.setup();
    const calls: Array<{ command: string; params: Record<string, unknown> }> = [];

    const mockDispatch = vi.fn(async (_projectDir, req: { command: string; params?: Record<string, unknown> }) => {
      calls.push({ command: req.command, params: req.params ?? {} });
      if (req.command === "template_feedback_summary") {
        return {
          ok: true,
          data: {
            ok: true,
            items: {
              "oss-dify": {
                helpful_count: 5,
                not_helpful_count: 1,
                inaccurate_count: 0,
                viewer_vote: null,
                open_feedback_count: 2,
              },
            },
          },
        };
      }
      if (req.command === "template_vote_submit") {
        const vote = req.params?.vote;
        if (vote === "helpful") {
          return {
            ok: true,
            data: {
              ok: true,
              vote: "helpful",
              vote_summary: {
                helpful_count: 6,
                not_helpful_count: 1,
                inaccurate_count: 0,
                viewer_vote: "helpful",
                open_feedback_count: 2,
              },
            },
          };
        }
        if (vote === "inaccurate") {
          return {
            ok: true,
            data: {
              ok: true,
              vote: "inaccurate",
              vote_summary: {
                helpful_count: 5,
                not_helpful_count: 1,
                inaccurate_count: 1,
                viewer_vote: "inaccurate",
                open_feedback_count: 2,
              },
            },
          };
        }
        return {
          ok: true,
          data: {
            ok: true,
            vote: "none",
            vote_summary: {
              helpful_count: 5,
              not_helpful_count: 1,
              inaccurate_count: 0,
              viewer_vote: null,
              open_feedback_count: 2,
            },
          },
        };
      }
      return { ok: true, data: {} };
    }) as unknown as typeof bridgeDispatch;

    const onVoteUpdated = vi.fn<(s: NormalizedVoteSummary) => void>();

    render(
      wrap(
        <TemplateVoteAndFeedbackPanel
          scope="official"
          templateKind="oss"
          templateId="oss-dify"
          templateTitle="Dify"
          dispatch={mockDispatch}
          onVoteUpdated={onVoteUpdated}
        />
      )
    );

    const helpfulBtn = screen.getByTestId("tpl-vote-helpful");
    const inaccurateBtn = screen.getByTestId("tpl-vote-inaccurate");

    await waitFor(() => {
      expect(helpfulBtn.textContent).toContain("(5)");
    });

    // 1) Cast helpful vote
    await user.click(helpfulBtn);
    await waitFor(() => {
      expect(helpfulBtn.textContent).toContain("(6)");
      expect(helpfulBtn.getAttribute("aria-pressed")).toBe("true");
    });

    // 2) Switch to inaccurate vote
    await user.click(inaccurateBtn);
    await waitFor(() => {
      expect(helpfulBtn.textContent).toContain("(5)");
      expect(inaccurateBtn.textContent).toContain("(1)");
      expect(inaccurateBtn.getAttribute("aria-pressed")).toBe("true");
    });

    // 3) Click active inaccurate vote again -> clears to "none"
    await user.click(inaccurateBtn);
    await waitFor(() => {
      expect(inaccurateBtn.textContent).toContain("(0)");
      expect(inaccurateBtn.getAttribute("aria-pressed")).toBe("false");
    });

    const voteCalls = calls.filter((c) => c.command === "template_vote_submit");
    expect(voteCalls.map((c) => c.params.vote)).toEqual(["helpful", "inaccurate", "none"]);
    expect(voteCalls[0].params.scope).toBe("official");
    expect(voteCalls[0].params.template_kind).toBe("oss");
    expect(onVoteUpdated).toHaveBeenCalledTimes(3);
  });

  it("handles channel scope normalization and wrong_category cascading L1/L2 feedback submission", async () => {
    const user = userEvent.setup();
    const submittedPayloads: Array<Record<string, unknown>> = [];

    const mockDispatch = vi.fn(async (_projectDir, req: { command: string; params?: Record<string, unknown> }) => {
      if (req.command === "template_feedback_submit") {
        submittedPayloads.push(req.params ?? {});
        return {
          ok: true,
          data: {
            ok: true,
            feedback_id: "fb-9001",
            status: "open",
            vote_summary: {
              helpful: 2,
              not_helpful: 0,
              inaccurate: 1,
              my_vote: "inaccurate",
              open_feedback_count: 1,
            },
          },
        };
      }
      return { ok: true, data: {} };
    }) as unknown as typeof bridgeDispatch;

    const dynamicTaxonomy: CatalogTaxonomyBundle = {
      categories: [
        {
          id: "custom-ops",
          label_zh: "Custom Ops ZH",
          label_en: "Custom Ops EN",
          sort_order: 0,
          enabled: true,
        },
      ],
      subcategories: [
        {
          id: "release-gate",
          primary_id: "custom-ops",
          label_zh: "Release Gate ZH",
          label_en: "Release Gate EN",
          sort_order: 0,
          enabled: true,
        },
      ],
      tags: [],
    };

    const initialChannelSummary = normalizeVoteSummary({
      helpful: 2,
      not_helpful: 0,
      inaccurate: 0,
      my_vote: "helpful",
    });

    render(
      wrap(
        <TemplateVoteAndFeedbackPanel
          scope="channel"
          templateKind="channel_template"
          templateId="org-tpl-42"
          templateTitle="Org Starter"
          templateVersion="1.2.0"
          workspaceId="ws-org-alpha"
          dynamicTaxonomy={dynamicTaxonomy}
          initialSummary={initialChannelSummary}
          dispatch={mockDispatch}
        />
      )
    );

    expect(screen.getByTestId("tpl-vote-helpful").textContent).toContain("(2)");
    expect(screen.getByTestId("tpl-vote-helpful").getAttribute("aria-pressed")).toBe("true");

    // Open feedback form
    await user.click(screen.getByTestId("tpl-feedback-toggle-btn"));
    expect(screen.getByTestId("tpl-feedback-form")).toBeTruthy();

    // Validate short summary (<4 chars) is blocked cleanly
    await user.type(screen.getByTestId("tpl-feedback-summary-input"), "bad");
    await user.click(screen.getByTestId("tpl-feedback-submit-btn"));
    expect(screen.getByTestId("tpl-feedback-error").textContent).toBe(
      MESSAGES.en.tplFbSummaryValidationErr
    );
    expect(submittedPayloads.length).toBe(0);

    // Select wrong_category -> cascading dynamic L1 & L2 appear
    await user.selectOptions(screen.getByTestId("tpl-feedback-issue-type"), "wrong_category");
    const l1Select = screen.getByTestId("tpl-feedback-suggested-l1") as HTMLSelectElement;
    const l2Select = screen.getByTestId("tpl-feedback-suggested-l2") as HTMLSelectElement;
    expect(l2Select.disabled).toBe(true);

    await user.selectOptions(l1Select, "custom-ops");
    expect(l2Select.disabled).toBe(false);
    await user.selectOptions(l2Select, "release-gate");

    await user.selectOptions(screen.getByTestId("tpl-feedback-inline-vote"), "inaccurate");
    await user.clear(screen.getByTestId("tpl-feedback-summary-input"));
    await user.type(
      screen.getByTestId("tpl-feedback-summary-input"),
      "Belongs in Custom Ops / Release Gate"
    );
    await user.type(
      screen.getByTestId("tpl-feedback-details-input"),
      "Verified during internal org rollout"
    );

    await user.click(screen.getByTestId("tpl-feedback-submit-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("tpl-feedback-success").textContent).toContain("fb-9001");
    });

    expect(submittedPayloads.length).toBe(1);
    expect(submittedPayloads[0]).toMatchObject({
      scope: "channel",
      template_kind: "channel_template",
      template_id: "org-tpl-42",
      workspace_id: "ws-org-alpha",
      issue_type: "wrong_category",
      vote: "inaccurate",
      suggested_primary_category: "custom-ops",
      suggested_subcategory: "release-gate",
      summary: "Belongs in Custom Ops / Release Gate",
      details: "Verified during internal org rollout",
    });
  });
});
