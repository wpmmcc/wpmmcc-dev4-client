import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  MessageSquarePlus,
  Send,
  ThumbsDown,
  ThumbsUp,
} from "lucide-react";
import type { CatalogTaxonomyBundle } from "../bindings";
import { useI18n, type MessageKey } from "../i18n";
import { dispatch as bridgeDispatch } from "../services/bridge";
import { Badge, Button, Field } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";
import { mergeDynamicCatalogTaxonomy } from "../utils/templateTaxonomy";

export type VoteVerdict = "helpful" | "not_helpful" | "inaccurate";
export type VoteInput = VoteVerdict | "none";

export type FeedbackIssueType =
  | "install_or_run_failed"
  | "inaccurate_info"
  | "wrong_category"
  | "outdated_or_deprecated"
  | "security_or_license"
  | "feature_suggestion";

export interface NormalizedVoteSummary {
  helpful: number;
  not_helpful: number;
  inaccurate: number;
  total: number;
  viewer_vote: VoteVerdict | null;
  open_feedback_count: number;
}

export const EMPTY_VOTE_SUMMARY: NormalizedVoteSummary = {
  helpful: 0,
  not_helpful: 0,
  inaccurate: 0,
  total: 0,
  viewer_vote: null,
  open_feedback_count: 0,
};

function toNonNegInt(val: unknown): number {
  if (typeof val === "number" && Number.isFinite(val) && val > 0) {
    return Math.floor(val);
  }
  if (typeof val === "string" && val.trim() !== "") {
    const parsed = Number.parseInt(val.trim(), 10);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return 0;
}

export function normalizeVoteVerdict(raw: unknown): VoteVerdict | null {
  if (typeof raw !== "string") return null;
  const clean = raw.trim().toLowerCase();
  if (clean === "helpful" || clean === "not_helpful" || clean === "inaccurate") {
    return clean;
  }
  return null;
}

/**
 * Normalize Official or Channel vote summary payloads accepting both
 * `helpful_count`/`not_helpful_count`/`inaccurate_count`/`viewer_vote`
 * and `helpful`/`not_helpful`/`inaccurate`/`my_vote`.
 */
export function normalizeVoteSummary(raw: unknown): NormalizedVoteSummary {
  if (!raw || typeof raw !== "object") {
    return { ...EMPTY_VOTE_SUMMARY };
  }
  const obj = raw as Record<string, unknown>;
  const helpful = toNonNegInt(obj.helpful_count ?? obj.helpful);
  const not_helpful = toNonNegInt(obj.not_helpful_count ?? obj.not_helpful);
  const inaccurate = toNonNegInt(obj.inaccurate_count ?? obj.inaccurate);
  const totalRaw = toNonNegInt(obj.total);
  const total = totalRaw > 0 ? totalRaw : helpful + not_helpful + inaccurate;
  const viewer_vote = normalizeVoteVerdict(obj.viewer_vote ?? obj.my_vote);
  const open_feedback_count = toNonNegInt(obj.open_feedback_count);
  return {
    helpful,
    not_helpful,
    inaccurate,
    total,
    viewer_vote,
    open_feedback_count,
  };
}

function hasVoteSummaryFields(raw: unknown): boolean {
  if (!raw || typeof raw !== "object") return false;
  const obj = raw as Record<string, unknown>;
  return (
    "helpful_count" in obj ||
    "helpful" in obj ||
    "not_helpful_count" in obj ||
    "not_helpful" in obj ||
    "inaccurate_count" in obj ||
    "inaccurate" in obj ||
    "viewer_vote" in obj ||
    "my_vote" in obj ||
    "open_feedback_count" in obj
  );
}

/**
 * Extract `template_id -> NormalizedVoteSummary` map from `template_feedback_summary` response data.
 */
export function extractVoteSummariesMap(data: unknown): Record<string, NormalizedVoteSummary> {
  const out: Record<string, NormalizedVoteSummary> = {};
  if (!data || typeof data !== "object") return out;
  const obj = data as Record<string, unknown>;
  const items = obj.items ?? obj.summaries;
  if (Array.isArray(items)) {
    for (const row of items) {
      if (!row || typeof row !== "object") continue;
      const rec = row as Record<string, unknown>;
      const id = String(rec.template_id ?? rec.id ?? "").trim();
      if (!id) continue;
      out[id] = normalizeVoteSummary(rec);
    }
    return out;
  }
  if (items && typeof items === "object") {
    for (const [id, val] of Object.entries(items as Record<string, unknown>)) {
      const cleanId = id.trim();
      if (!cleanId) continue;
      out[cleanId] = normalizeVoteSummary(val);
    }
  }
  return out;
}

function applyOptimisticVoteTransition(
  prev: NormalizedVoteSummary,
  nextVote: VoteInput
): NormalizedVoteSummary {
  let { helpful, not_helpful, inaccurate } = prev;
  if (prev.viewer_vote === "helpful") helpful = Math.max(0, helpful - 1);
  if (prev.viewer_vote === "not_helpful") not_helpful = Math.max(0, not_helpful - 1);
  if (prev.viewer_vote === "inaccurate") inaccurate = Math.max(0, inaccurate - 1);

  const normalizedNext = nextVote === "none" ? null : nextVote;
  if (normalizedNext === "helpful") helpful += 1;
  if (normalizedNext === "not_helpful") not_helpful += 1;
  if (normalizedNext === "inaccurate") inaccurate += 1;

  return {
    helpful,
    not_helpful,
    inaccurate,
    total: helpful + not_helpful + inaccurate,
    viewer_vote: normalizedNext,
    open_feedback_count: prev.open_feedback_count,
  };
}

function extractSummaryFromVoteResponse(
  data: unknown,
  prev: NormalizedVoteSummary,
  submittedVote: VoteInput
): NormalizedVoteSummary {
  if (data && typeof data === "object") {
    const obj = data as Record<string, unknown>;
    const candidate = obj.vote_summary ?? obj.summary ?? (hasVoteSummaryFields(obj) ? obj : null);
    if (candidate && hasVoteSummaryFields(candidate)) {
      const parsed = normalizeVoteSummary(candidate);
      const explicitVote =
        "viewer_vote" in (candidate as Record<string, unknown>) ||
        "my_vote" in (candidate as Record<string, unknown>);
      return {
        ...parsed,
        viewer_vote: explicitVote
          ? parsed.viewer_vote
          : submittedVote === "none"
            ? null
            : submittedVote,
      };
    }
  }
  return applyOptimisticVoteTransition(prev, submittedVote);
}

const FEEDBACK_ISSUE_OPTIONS: ReadonlyArray<{ value: FeedbackIssueType; labelKey: MessageKey }> = [
  { value: "install_or_run_failed", labelKey: "tplFbIssueInstallFailed" },
  { value: "inaccurate_info", labelKey: "tplFbIssueInaccurateInfo" },
  { value: "wrong_category", labelKey: "tplFbIssueWrongCategory" },
  { value: "outdated_or_deprecated", labelKey: "tplFbIssueOutdated" },
  { value: "security_or_license", labelKey: "tplFbIssueSecurityLicense" },
  { value: "feature_suggestion", labelKey: "tplFbIssueFeatureSuggestion" },
];

export interface TemplateVoteAndFeedbackPanelProps {
  scope: "official" | "channel";
  templateKind: string;
  templateId: string;
  templateTitle?: string;
  templateVersion?: string;
  apiBaseUrl?: string | null;
  workspaceId?: string | null;
  dynamicTaxonomy?: CatalogTaxonomyBundle | null;
  initialSummary?: NormalizedVoteSummary | null;
  onVoteUpdated?: (summary: NormalizedVoteSummary) => void;
  dispatch?: typeof bridgeDispatch;
}

export default function TemplateVoteAndFeedbackPanel({
  scope,
  templateKind,
  templateId,
  templateTitle,
  templateVersion,
  apiBaseUrl = null,
  workspaceId = null,
  dynamicTaxonomy = null,
  initialSummary,
  onVoteUpdated,
  dispatch = bridgeDispatch,
}: TemplateVoteAndFeedbackPanelProps) {
  const { lang, t } = useI18n();
  const [summary, setSummary] = useState<NormalizedVoteSummary>(() =>
    initialSummary ? normalizeVoteSummary(initialSummary) : { ...EMPTY_VOTE_SUMMARY }
  );
  const [loadingSummary, setLoadingSummary] = useState(false);
  const [voting, setVoting] = useState(false);
  const [voteNotice, setVoteNotice] = useState<string | null>(null);
  const [voteError, setVoteError] = useState<string | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [issueType, setIssueType] = useState<FeedbackIssueType>("inaccurate_info");
  const [suggestedL1, setSuggestedL1] = useState("");
  const [suggestedL2, setSuggestedL2] = useState("");
  const [inlineVote, setInlineVote] = useState<"" | VoteVerdict>("");
  const [fbSummary, setFbSummary] = useState("");
  const [fbDetails, setFbDetails] = useState("");
  const [submittingFb, setSubmittingFb] = useState(false);
  const [fbSuccess, setFbSuccess] = useState<string | null>(null);
  const [fbError, setFbError] = useState<string | null>(null);

  const taxonomyGroups = useMemo(
    () => mergeDynamicCatalogTaxonomy(dynamicTaxonomy, lang, t),
    [dynamicTaxonomy, lang, t]
  );

  const selectedL1Group = useMemo(
    () => taxonomyGroups.find((g) => g.id === suggestedL1) ?? null,
    [taxonomyGroups, suggestedL1]
  );

  // Keep local summary synced when caller passes an updated initialSummary
  useEffect(() => {
    if (initialSummary) {
      setSummary(normalizeVoteSummary(initialSummary));
    }
  }, [initialSummary]);

  // Reset form state & auto-fetch summary when target changes and initialSummary is not already loaded
  useEffect(() => {
    setFormOpen(false);
    setIssueType("inaccurate_info");
    setSuggestedL1("");
    setSuggestedL2("");
    setInlineVote("");
    setFbSummary("");
    setFbDetails("");
    setVoteNotice(null);
    setVoteError(null);
    setFbSuccess(null);
    setFbError(null);

    if (initialSummary !== undefined && initialSummary !== null) {
      setSummary(normalizeVoteSummary(initialSummary));
      return;
    }

    if (!templateId.trim()) return;
    let cancelled = false;
    setLoadingSummary(true);
    void dispatch(null, {
      command: "template_feedback_summary",
      params: {
        scope,
        template_kind: templateKind,
        template_ids: [templateId],
        api_base_url: apiBaseUrl ?? null,
        workspace_id: workspaceId ?? null,
      },
    })
      .then((res) => {
        if (cancelled) return;
        if (res.ok && res.data) {
          const map = extractVoteSummariesMap(res.data);
          const found = map[templateId];
          if (found) {
            setSummary(found);
          } else {
            setSummary({ ...EMPTY_VOTE_SUMMARY });
          }
        }
      })
      .catch(() => {
        // Offline / unsupported server: leave default zero summary without blocking UX
      })
      .finally(() => {
        if (!cancelled) setLoadingSummary(false);
      });

    return () => {
      cancelled = true;
    };
  }, [scope, templateKind, templateId, apiBaseUrl, workspaceId, dispatch]);

  const handleVoteClick = async (clicked: VoteVerdict) => {
    if (voting || !templateId.trim()) return;
    const nextVote: VoteInput = summary.viewer_vote === clicked ? "none" : clicked;
    setVoting(true);
    setVoteError(null);
    setVoteNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_vote_submit",
        params: {
          scope,
          template_kind: templateKind,
          template_id: templateId,
          vote: nextVote,
          api_base_url: apiBaseUrl ?? null,
          workspace_id: workspaceId ?? null,
        },
      });
      if (!res.ok) {
        setVoteError(
          t("tplVoteErrorMsg", { detail: formatHumanErrorText(res.error ?? "VOTE_FAILED", lang) })
        );
        return;
      }
      const nextSummary = extractSummaryFromVoteResponse(res.data, summary, nextVote);
      setSummary(nextSummary);
      setVoteNotice(nextVote === "none" ? t("tplVoteClearedNotice") : t("tplVoteSavedNotice"));
      onVoteUpdated?.(nextSummary);
    } catch (err) {
      setVoteError(
        t("tplVoteErrorMsg", {
          detail: err instanceof Error ? err.message : String(err),
        })
      );
    } finally {
      setVoting(false);
    }
  };

  const handleFeedbackSubmit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    if (submittingFb || !templateId.trim()) return;

    const trimmedSummary = fbSummary.trim();
    if (trimmedSummary.length < 4 || trimmedSummary.length > 200) {
      setFbError(t("tplFbSummaryValidationErr"));
      setFbSuccess(null);
      return;
    }

    setSubmittingFb(true);
    setFbError(null);
    setFbSuccess(null);
    try {
      const res = await dispatch(null, {
        command: "template_feedback_submit",
        params: {
          scope,
          template_kind: templateKind,
          template_id: templateId,
          template_title: templateTitle?.trim() || null,
          template_version: templateVersion?.trim() || null,
          issue_type: issueType,
          vote: inlineVote || null,
          suggested_primary_category:
            issueType === "wrong_category" && suggestedL1.trim() ? suggestedL1.trim() : null,
          suggested_subcategory:
            issueType === "wrong_category" && suggestedL2.trim() ? suggestedL2.trim() : null,
          summary: trimmedSummary,
          details: fbDetails.trim(),
          api_base_url: apiBaseUrl ?? null,
          workspace_id: workspaceId ?? null,
        },
      });
      if (!res.ok) {
        setFbError(
          t("tplFbSubmitFailed", {
            detail: formatHumanErrorText(res.error ?? "FEEDBACK_FAILED", lang),
          })
        );
        return;
      }
      const dataObj =
        res.data && typeof res.data === "object" ? (res.data as Record<string, unknown>) : {};
      const feedbackId = String(dataObj.feedback_id ?? "ok");
      setFbSuccess(t("tplFbSubmitSuccess", { id: feedbackId }));
      setFbSummary("");
      setFbDetails("");

      const rawSummary = dataObj.vote_summary ?? dataObj.summary;
      if (rawSummary && hasVoteSummaryFields(rawSummary)) {
        const nextSummary = normalizeVoteSummary(rawSummary);
        setSummary(nextSummary);
        onVoteUpdated?.(nextSummary);
      } else {
        const updatedBase = inlineVote
          ? applyOptimisticVoteTransition(summary, inlineVote)
          : { ...summary };
        const nextSummary: NormalizedVoteSummary = {
          ...updatedBase,
          open_feedback_count: updatedBase.open_feedback_count + 1,
        };
        setSummary(nextSummary);
        onVoteUpdated?.(nextSummary);
      }
    } catch (err) {
      setFbError(
        t("tplFbSubmitFailed", {
          detail: err instanceof Error ? err.message : String(err),
        })
      );
    } finally {
      setSubmittingFb(false);
    }
  };

  return (
    <div
      data-testid="template-vote-feedback-panel"
      className="space-y-3 rounded-xl border border-ink-200 bg-ink-50/50 p-3.5 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-ink-900">{t("tplVoteSectionTitle")}</span>
          {loadingSummary && (
            <span className="text-[11px] text-ink-500">{t("tplVoteLoadingHint")}</span>
          )}
          {summary.open_feedback_count > 0 && (
            <Badge tone="warn">
              {t("tplVoteOpenFeedbackBadge", { count: summary.open_feedback_count })}
            </Badge>
          )}
        </div>
        <Button
          size="sm"
          variant="secondary"
          data-testid="tpl-feedback-toggle-btn"
          aria-expanded={formOpen}
          onClick={() => {
            setFormOpen((v) => !v);
            setFbError(null);
            setFbSuccess(null);
          }}
        >
          <MessageSquarePlus className="h-3.5 w-3.5" />
          <span>{formOpen ? t("tplFbToggleCloseBtn") : t("tplFbToggleOpenBtn")}</span>
        </Button>
      </div>

      {/* 3-State Vote Bar */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          data-testid="tpl-vote-helpful"
          aria-pressed={summary.viewer_vote === "helpful"}
          aria-label={t("tplVoteHelpfulAria", { count: summary.helpful })}
          disabled={voting}
          onClick={() => void handleVoteClick("helpful")}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
            summary.viewer_vote === "helpful"
              ? "border-emerald-500 bg-emerald-600 text-white shadow-xs"
              : "border-ink-200 bg-white text-ink-700 hover:border-emerald-300 hover:bg-emerald-50"
          }`}
        >
          <ThumbsUp className="h-3.5 w-3.5" />
          <span>{`${t("tplVoteHelpfulBtn")} (${summary.helpful})`}</span>
        </button>

        <button
          type="button"
          data-testid="tpl-vote-not-helpful"
          aria-pressed={summary.viewer_vote === "not_helpful"}
          aria-label={t("tplVoteNotHelpfulAria", { count: summary.not_helpful })}
          disabled={voting}
          onClick={() => void handleVoteClick("not_helpful")}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
            summary.viewer_vote === "not_helpful"
              ? "border-slate-600 bg-slate-700 text-white shadow-xs"
              : "border-ink-200 bg-white text-ink-700 hover:border-slate-300 hover:bg-slate-50"
          }`}
        >
          <ThumbsDown className="h-3.5 w-3.5" />
          <span>{`${t("tplVoteNotHelpfulBtn")} (${summary.not_helpful})`}</span>
        </button>

        <button
          type="button"
          data-testid="tpl-vote-inaccurate"
          aria-pressed={summary.viewer_vote === "inaccurate"}
          aria-label={t("tplVoteInaccurateAria", { count: summary.inaccurate })}
          disabled={voting}
          onClick={() => void handleVoteClick("inaccurate")}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
            summary.viewer_vote === "inaccurate"
              ? "border-amber-500 bg-amber-600 text-white shadow-xs"
              : "border-ink-200 bg-white text-ink-700 hover:border-amber-300 hover:bg-amber-50"
          }`}
        >
          <AlertTriangle className="h-3.5 w-3.5" />
          <span>{`${t("tplVoteInaccurateBtn")} (${summary.inaccurate})`}</span>
        </button>
      </div>

      {voteNotice && (
        <div
          data-testid="tpl-vote-notice"
          className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-700"
        >
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          <span>{voteNotice}</span>
        </div>
      )}

      {voteError && (
        <div
          role="alert"
          data-testid="tpl-vote-error"
          className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800"
        >
          {voteError}
        </div>
      )}

      {/* Expandable Structured Feedback Form */}
      {formOpen && (
        <form
          data-testid="tpl-feedback-form"
          onSubmit={(ev) => void handleFeedbackSubmit(ev)}
          className="space-y-3 rounded-xl border border-ink-200 bg-white p-3.5"
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t("tplFbIssueTypeLabel")}>
              <select
                data-testid="tpl-feedback-issue-type"
                aria-label={t("tplFbIssueTypeLabel")}
                value={issueType}
                onChange={(ev) => {
                  const next = ev.target.value as FeedbackIssueType;
                  setIssueType(next);
                  if (next !== "wrong_category") {
                    setSuggestedL1("");
                    setSuggestedL2("");
                  }
                }}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              >
                {FEEDBACK_ISSUE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {t(opt.labelKey)}
                  </option>
                ))}
              </select>
            </Field>

            <Field label={t("tplFbInlineVoteLabel")}>
              <select
                data-testid="tpl-feedback-inline-vote"
                aria-label={t("tplFbInlineVoteLabel")}
                value={inlineVote}
                onChange={(ev) => setInlineVote(ev.target.value as "" | VoteVerdict)}
                className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">{t("tplFbInlineVoteNone")}</option>
                <option value="helpful">{t("tplVoteHelpfulBtn")}</option>
                <option value="not_helpful">{t("tplVoteNotHelpfulBtn")}</option>
                <option value="inaccurate">{t("tplVoteInaccurateBtn")}</option>
              </select>
            </Field>
          </div>

          {issueType === "wrong_category" && (
            <div className="grid gap-3 rounded-lg border border-amber-200 bg-amber-50/50 p-2.5 sm:grid-cols-2">
              <Field label={t("tplFbSuggestedL1Label")}>
                <select
                  data-testid="tpl-feedback-suggested-l1"
                  aria-label={t("tplFbSuggestedL1Label")}
                  value={suggestedL1}
                  onChange={(ev) => {
                    setSuggestedL1(ev.target.value);
                    setSuggestedL2("");
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="">{t("tplFbSuggestedSelectPlaceholder")}</option>
                  {taxonomyGroups.map((grp) => (
                    <option key={grp.id} value={grp.id}>
                      {grp.label}
                    </option>
                  ))}
                </select>
              </Field>

              <Field label={t("tplFbSuggestedL2Label")}>
                <select
                  data-testid="tpl-feedback-suggested-l2"
                  aria-label={t("tplFbSuggestedL2Label")}
                  value={suggestedL2}
                  disabled={!selectedL1Group}
                  onChange={(ev) => setSuggestedL2(ev.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs disabled:opacity-50"
                >
                  <option value="">{t("tplFbSuggestedSelectPlaceholder")}</option>
                  {(selectedL1Group?.subcategories ?? []).map((sub) => (
                    <option key={sub.id} value={sub.id}>
                      {sub.label}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          )}

          <Field label={t("tplFbSummaryLabel")}>
            <input
              type="text"
              data-testid="tpl-feedback-summary-input"
              aria-label={t("tplFbSummaryLabel")}
              value={fbSummary}
              maxLength={200}
              onChange={(ev) => setFbSummary(ev.target.value)}
              placeholder={t("tplFbSummaryPlaceholder")}
              className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            />
          </Field>

          <Field label={t("tplFbDetailsLabel")}>
            <textarea
              rows={3}
              data-testid="tpl-feedback-details-input"
              aria-label={t("tplFbDetailsLabel")}
              value={fbDetails}
              onChange={(ev) => setFbDetails(ev.target.value)}
              placeholder={t("tplFbDetailsPlaceholder")}
              className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-xs"
            />
          </Field>

          {fbError && (
            <div
              role="alert"
              data-testid="tpl-feedback-error"
              className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800"
            >
              {fbError}
            </div>
          )}

          {fbSuccess && (
            <div
              data-testid="tpl-feedback-success"
              className="flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] font-medium text-emerald-900"
            >
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
              <span>{fbSuccess}</span>
            </div>
          )}

          <div className="flex justify-end">
            <Button
              type="submit"
              size="sm"
              data-testid="tpl-feedback-submit-btn"
              disabled={submittingFb}
            >
              <Send className="h-3.5 w-3.5" />
              <span>{submittingFb ? t("tplFbSubmittingBtn") : t("tplFbSubmitBtn")}</span>
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
