/**
 * Canonical 17 registered AI Agent adapters (mirrors `registry/agent-adapters.json`)
 * and shared installation-detection helpers for `AgentsView`, `TemplatesView`, and `WorkflowsView`.
 */

export interface AgentAdapterChoice {
  id: string;
  name: string;
  region?: string;
}

export const ALL_REGISTERED_AGENTS_FALLBACK: readonly AgentAdapterChoice[] = [
  { id: "codebuddy", name: "CodeBuddy / WorkBuddy", region: "cn" },
  { id: "trae", name: "TRAE", region: "cn" },
  { id: "qoder", name: "Qoder", region: "cn" },
  { id: "kimi-code", name: "Kimi Code", region: "cn" },
  { id: "antigravity", name: "Google Antigravity (agy)", region: "global" },
  { id: "claude-code", name: "Claude Code", region: "global" },
  { id: "codex", name: "OpenAI Codex CLI", region: "global" },
  { id: "factory-droid", name: "Factory Droid", region: "global" },
  { id: "grok", name: "Grok Build CLI", region: "global" },
  { id: "opencode", name: "OpenCode", region: "global" },
  { id: "cursor", name: "Cursor", region: "global" },
  { id: "vscode", name: "VS Code", region: "global" },
  { id: "windsurf", name: "Windsurf", region: "global" },
  { id: "cline", name: "Cline (VS Code Extension)", region: "global" },
  { id: "claude-desktop", name: "Claude Desktop", region: "global" },
  { id: "gemini-cli", name: "Google Gemini CLI", region: "global" },
  { id: "github-copilot", name: "GitHub Copilot", region: "global" },
];

export interface AgentAdapterLike {
  agent_id?: string | null;
  id?: string | null;
  display_name?: string | null;
  name?: string | null;
  region?: string | null;
  detected?: boolean | null;
  status?: string | null;
}

/**
 * Determine whether an Agent adapter is installed/detected locally.
 * Properly recognizes `installed_not_connected`, `connected_needs_update`,
 * `guided_manual_ready`, `connected_healthy`, `detected_not_configured`, etc.
 * Only `not_installed` / `not_detected` / `missing` / empty (when `detected !== true`) count as not detected.
 */
export function isAgentAdapterInstalled(ag: Pick<AgentAdapterLike, "detected" | "status">): boolean {
  if (ag.detected === true) return true;
  const st = (ag.status ?? "").trim().toLowerCase();
  if (!st) return false;
  return st !== "not_installed" && st !== "not_detected" && st !== "missing";
}

/**
 * Merge live `agent_scan` results with the canonical 17-agent fallback list so
 * selectors never shrink to a hardcoded 4- or 6-agent subset even when offline.
 */
export function mergeRegisteredAgents(
  scanned: readonly AgentAdapterLike[] | null | undefined
): AgentAdapterChoice[] {
  const byId = new Map<string, AgentAdapterChoice>();
  for (const ag of scanned ?? []) {
    const id = String(ag.agent_id ?? ag.id ?? "").trim();
    if (!id || id === "wpmmcc-mock-agent" || byId.has(id)) continue;
    const name = String(ag.display_name ?? ag.name ?? id).trim() || id;
    byId.set(id, { id, name, region: ag.region ?? undefined });
  }
  for (const fallback of ALL_REGISTERED_AGENTS_FALLBACK) {
    if (!byId.has(fallback.id)) {
      byId.set(fallback.id, fallback);
    }
  }
  return Array.from(byId.values());
}
