import { ALGORITHM_CATALOG } from "./catalog.js";

export interface TraceEntry {
  id: string;
  name: string;
  tier: string;
  channel?: number;
  ran: boolean;
  skipped?: string;
  summary: string;
}

let active: TraceEntry[] | null = null;
const seen = new Set<string>();

export function beginTrace(): void {
  active = [];
  seen.clear();
}

export function mark(id: string, summary: string): void {
  if (!active || seen.has(id)) return;
  seen.add(id);
  const meta = ALGORITHM_CATALOG.find((a) => a.id === id);
  active.push({
    id,
    name: meta?.name || id,
    tier: meta?.tier || "",
    channel: meta?.channel,
    ran: true,
    summary,
  });
}

export function skip(id: string, reason: string): void {
  if (!active || seen.has(id)) return;
  seen.add(id);
  const meta = ALGORITHM_CATALOG.find((a) => a.id === id);
  active.push({
    id,
    name: meta?.name || id,
    tier: meta?.tier || "",
    channel: meta?.channel,
    ran: false,
    skipped: reason,
    summary: reason,
  });
}

export function endTrace(): TraceEntry[] {
  const out = active ? [...active] : [];
  for (const algo of ALGORITHM_CATALOG) {
    if (!seen.has(algo.id)) {
      out.push({
        id: algo.id,
        name: algo.name,
        tier: algo.tier,
        channel: algo.channel,
        ran: false,
        skipped: "not reached on this path",
        summary: "not reached on this path",
      });
    }
  }
  active = null;
  seen.clear();
  return out.sort((a, b) => catalogOrder(a.id) - catalogOrder(b.id));
}

function catalogOrder(id: string): number {
  const idx = ALGORITHM_CATALOG.findIndex((a) => a.id === id);
  return idx < 0 ? 999 : idx;
}

export function traceCoverage(trace: TraceEntry[]): { ran: number; skipped: number; missing: string[] } {
  const ran = trace.filter((t) => t.ran).length;
  const skipped = trace.filter((t) => !t.ran).length;
  const missing = ALGORITHM_CATALOG.filter((a) => !trace.some((t) => t.id === a.id)).map((a) => a.id);
  return { ran, skipped, missing };
}
