import { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { dispatch as send, CloudSessionInfoDto } from "../services/bridge";
import { RiskConfirmModal } from "../components/RiskConfirmModal";

interface Channel {
  channel_id: string;
  profile: {
    name: string;
    summary: string;
    category: string;
    tags: string[];
    homepage_url: string;
    pricing: "paid" | "free";
    price_label: string;
  };
  can_enter?: boolean;
  application?: { status: "pending" | "approved" | "rejected" | "revoked"; review_note: string };
  binding?: { login_handle: string };
}
type Props = {
  dispatch: typeof send;
  onEntered: () => Promise<void>;
  onConnect: (url: string) => void;
  activeUrl?: string | null;
  onAccount: () => void;
  onOpenChannelTemplates?: () => void;
};

function normalizeOrigin(raw: string | null | undefined): string {
  return (raw ?? "").trim().replace(/\/+$/, "").toLowerCase();
}

const button = "rounded-lg border border-ink-200 bg-white px-3 py-2 text-sm font-medium text-ink-800 hover:bg-ink-50 disabled:opacity-50";
const primary = "rounded-lg bg-ink-900 px-3 py-2 text-sm font-semibold text-white disabled:opacity-50";
const input = "min-w-0 rounded-lg border border-ink-200 bg-white px-3 py-2 text-sm";

export default function ChannelsView({ dispatch, onEntered, onConnect, activeUrl, onAccount, onOpenChannelTemplates }: Props) {
  const { t } = useI18n();
  const [mine, setMine] = useState(false);
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const [rows, setRows] = useState<Channel[]>([]);
  const [email, setEmail] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [justEntered, setJustEntered] = useState(false);
  const [revision, setRevision] = useState(0);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [form, setForm] = useState<{ id: string; bind: boolean } | null>(null);
  const [unbindTarget, setUnbindTarget] = useState<Channel | null>(null);
  const pending = useRef(false);

  async function call<T>(request: Parameters<typeof send>[1]) {
    const result = await dispatch(null, request);
    if (!result.ok) throw new Error(result.error?.message || t("channelHubOffline"));
    return result.data as T;
  }

  useEffect(() => {
    if (!activeUrl) {
      setJustEntered(false);
      setNotice("");
    }
  }, [activeUrl]);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setForm(null);
    setError("");
    setEmail("");
    setRows([]);
    setTotal(0);
    void (async () => {
      const session = await call<CloudSessionInfoDto>({ command: "cloud_session_status" });
      if (!current) return;
      if (session.logged_in) setEmail(session.email || "");
      if (mine && !session.logged_in) return;
      const [data, joinedData] = mine
        ? [await call<{ channels: Channel[]; total?: number }>({ command: "channel_joined" }), null]
        : await Promise.all([
            call<{ channels: Channel[]; total?: number }>({
              command: "channel_directory",
              params: { query: search, offset },
            }),
            session.logged_in
              ? call<{ channels?: Channel[] }>({ command: "channel_joined" }).catch(() => null)
              : Promise.resolve(null),
          ]);
      if (!current) return;
      const joinedList = Array.isArray(joinedData?.channels) ? joinedData.channels : [];
      const joinedById = new Map(joinedList.map(c => [c.channel_id, c]));
      const mergedRows = !mine && joinedById.size > 0
        ? data.channels.map(row => {
            const joined = joinedById.get(row.channel_id);
            if (!joined) return row;
            return {
              ...row,
              can_enter: joined.can_enter ?? row.can_enter,
              application: joined.application ?? row.application,
              binding: joined.binding ?? row.binding,
            };
          })
        : data.channels;
      setRows(mergedRows);
      setTotal(data.total ?? mergedRows.length);
    })().catch(e => { if (current) setError(String(e.message ?? e)); })
      .finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [mine, offset, search, revision, activeUrl]);

  async function act(row: Channel, action: "apply" | "bind" | "enter" | "unbind", values?: FormData) {
    if (pending.current) return;
    pending.current = true;
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const channel_id = row.channel_id;
      const homepage_url = row.profile.homepage_url;
      if (action === "apply") {
        const cleanHandle = String(values?.get("handle") ?? "").trim();
        const cleanNote = String(values?.get("note") ?? "").trim();
        await call({ command: "channel_apply", params: { channel_id, login_handle: cleanHandle, note: cleanNote } });
        setForm(null);
        setJustEntered(false);
        setNotice(t("channelHubSubmitted"));
      } else if (action === "enter") {
        await call({ command: "channel_enter", params: { channel_id, homepage_url } });
        await onEntered();
        setJustEntered(true);
        setNotice(t("channelHubEntered"));
      } else if (action === "bind") {
        const session = await call<CloudSessionInfoDto>({ command: "cloud_session_status" });
        if (!email || session.email !== email || !session.logged_in) throw new Error(t("channelHubAccountChanged"));
        await call({ command: "channel_bind", params: { channel_id, homepage_url, password: String(values?.get("password")) } });
        setForm(null);
        setJustEntered(false);
        setNotice(t("channelHubLinked"));
      } else {
        await call({ command: "channel_unbind", params: { channel_id } });
        setUnbindTarget(null);
        setJustEntered(false);
        setNotice(t("channelHubUnlinked"));
      }
      setMine(true);
      setRevision(n => n + 1);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      pending.current = false;
      setSaving(false);
    }
  }

  const status = {
    pending: t("channelHubPending"), approved: t("channelHubApproved"),
    rejected: t("channelHubRejected"), revoked: t("channelHubRevoked"),
  };
  return (
    <section className="mx-auto max-w-6xl space-y-4" data-testid="channels-view">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold text-ink-900">{t("channelHubTitle")}</h1>
        <button className={button} disabled={saving} onClick={() => onConnect("")}>{t("channelHubDirect")}</button>
      </header>
      <fieldset disabled={saving} className="space-y-4">
        <div className="flex flex-wrap gap-2">
          {[t("channelHubDiscover"), t("channelHubJoined")].map((label, i) =>
            <button key={label} className={mine === !!i ? primary : button} aria-pressed={mine === !!i} onClick={() => {
              setMine(!!i); setOffset(0); setNotice(""); setRevision(n => n + 1);
            }}>{label}</button>)}
          <button className={button} onClick={() => setRevision(n => n + 1)}>{t("channelHubRefresh")}</button>
        </div>
        {!mine && <form className="flex gap-2" onSubmit={e => { e.preventDefault(); setSearch(query.trim()); setOffset(0); setRevision(n => n + 1); }}>
          <input className={`${input} flex-1`} placeholder={t("channelHubSearchHint")} value={query} onChange={e => setQuery(e.target.value)} />
          <button className={button}>{t("channelHubSearch")}</button>
        </form>}
        {!loading && !email && <button type="button" data-testid="channels-signin-btn" className={button} onClick={onAccount}>{t("channelHubSignIn")}</button>}
        {error && <div role="alert" data-testid="channels-error" className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800 break-words">{error}</div>}
        {notice && (
          <div role="status" data-testid="channels-notice" className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-900">
            <span>{notice}</span>
            {justEntered && Boolean(activeUrl) && onOpenChannelTemplates && (
              <button type="button" data-testid="channels-open-templates-btn" className={primary} onClick={onOpenChannelTemplates}>
                {t("shellGlobalTemplates")}
              </button>
            )}
          </div>
        )}
        {loading ? <p>{t("channelHubLoading")}</p> : !error && !rows.length && (!mine || email) &&
          <p className="rounded-xl border border-ink-200 bg-white p-6 text-sm text-ink-600">{mine ? t("channelHubEmptyMine") : t("channelHubEmptyDirectory")}</p>}
        <div className="grid gap-4 lg:grid-cols-2">
          {rows.map(row => {
            const { channel_id: id, profile: p, application: app } = row;
            const active = form?.id === id;
            return <article key={id} className="min-w-0 space-y-3 rounded-2xl border border-ink-200 bg-white p-5">
              <h2 className="break-words font-semibold text-ink-900">{p.name}</h2>
              <p className="break-all text-xs text-ink-500">{p.homepage_url} · {p.category}</p>
              <p className="break-words text-sm text-ink-700">{p.summary}</p>
              <div className="flex flex-wrap gap-2 text-xs text-ink-600">
                {[p.pricing === "paid" ? `${p.price_label} · ${t("channelHubPricing")}` : t("channelHubFree"), ...p.tags].map((s, i) =>
                  <span key={i} className="rounded-md bg-ink-50 px-2 py-1">{s}</span>)}
              </div>
              {app && <p className="text-sm">{status[app.status]} {app.review_note}</p>}
              <div className="flex flex-wrap gap-2">
                {row.can_enter && <button type="button" className={primary} onClick={() => void act(row, "enter")}>{t("channelHubEnter")}</button>}
                {email && (!mine || app?.status === "rejected") && app?.status !== "approved" && app?.status !== "pending" && <button type="button" className={primary} onClick={() => setForm({ id, bind: false })}>{t("channelHubApply")}</button>}
                {row.binding ? <button type="button" data-testid={`channel-unbind-btn-${id}`} className={button} onClick={() => setUnbindTarget(row)}>{t("channelHubUnbind")} · {row.binding.login_handle}</button>
                  : email && app?.status !== "approved" && app?.status !== "revoked" && <button type="button" className={button} onClick={() => normalizeOrigin(activeUrl) === normalizeOrigin(p.homepage_url) ? setForm({ id, bind: true }) : onConnect(p.homepage_url)}>
                    {normalizeOrigin(activeUrl) === normalizeOrigin(p.homepage_url) ? t("channelHubBind") : t("channelHubConnectFirst")}</button>}
              </div>
              {active && <form key={String(form.bind)} className="grid gap-2" onSubmit={e => {
                e.preventDefault();
                const values = new FormData(e.currentTarget);
                if (form.bind) e.currentTarget.reset();
                void act(row, form.bind ? "bind" : "apply", values);
              }}>
                {form.bind ? <label className="grid gap-2 text-sm">{t("channelHubConfirmEmail")}: {email}
                  <input className={input} required type="password" name="password" autoComplete="current-password" placeholder={t("channelHubPassword")} />
                </label> : <>
                  <input className={input} name="handle" pattern="[a-zA-Z0-9_.\-]{2,32}" required placeholder={t("channelHubHandle")} />
                  <span className="text-[11px] text-ink-500">2–32: a-z, 0-9, ., _, -</span>
                  <textarea className={input} name="note" maxLength={300} placeholder={t("channelHubNote")} />
                </>}
                <div className="flex gap-2"><button className={primary}>{t("channelHubConfirm")}</button>
                  <button className={button} type="button" onClick={() => setForm(null)}>{t("channelHubCancel")}</button></div>
              </form>}
            </article>;
          })}
        </div>
        {!mine && (total > 20 || offset > 0) && <div className="flex gap-2">
          <button type="button" className={button} disabled={loading || !offset} onClick={() => setOffset(n => Math.max(n - 20, 0))}>{t("channelHubPrev")}</button>
          <button type="button" className={button} disabled={loading || offset + 20 >= total} onClick={() => setOffset(n => n + 20)}>{t("channelHubNext")}</button>
        </div>}
      </fieldset>
      <RiskConfirmModal
        open={unbindTarget !== null}
        risk="medium"
        title={t("channelHubUnbind")}
        summary={t("channelHubUnlinkConfirm")}
        impacts={unbindTarget ? [
          { label: t("channelHubTitle"), value: unbindTarget.profile.name },
          { label: t("channelHubHandle"), value: unbindTarget.binding?.login_handle ?? "-" },
        ] : []}
        confirmLabel={t("channelHubUnbind")}
        busy={saving}
        onCancel={() => setUnbindTarget(null)}
        onConfirm={async () => {
          if (unbindTarget) await act(unbindTarget, "unbind");
        }}
      />
    </section>
  );
}
