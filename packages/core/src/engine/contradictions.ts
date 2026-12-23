import { internalNumericConflicts } from "./pairs.js";
import type { Element, PairFeatures, PairMap } from "./types.js";

export function isStructural(a: Element, b: Element): boolean {
  if (a.parent === b.id || b.parent === a.id) return true;
  for (const [x, y] of [
    [a, b],
    [b, a],
  ] as const) {
    if (x.kind === "entity" && y.text.toLowerCase().includes(x.text.toLowerCase())) return true;
  }
  return false;
}

export interface PairRow extends PairFeatures {
  a: string;
  b: string;
  a_text: string;
  b_text: string;
  structural: boolean;
}

export function pairRows(elements: Element[], pairs: PairMap): PairRow[] {
  const byid = new Map(elements.map((e) => [e.id, e]));
  const rows: PairRow[] = [];
  for (const [key, p] of pairs) {
    const [x, y] = key.split("|");
    const a = byid.get(x)!;
    const b = byid.get(y)!;
    rows.push({ a: x, b: y, a_text: a.text, b_text: b.text, structural: isStructural(a, b), ...p });
  }
  return rows;
}

export function findContradictions(elements: Element[], pairs: PairMap): Array<Record<string, unknown>> {
  const rows = pairRows(elements, pairs).filter((r) => r.contradiction && !r.structural);
  const byid = new Map(elements.map((e) => [e.id, e]));
  const root = (eid: string) => byid.get(eid)?.parent || eid;
  const seen = new Set<string>();
  const out: Array<Record<string, unknown>> = [];
  for (const el of elements) {
    const ic = el.kind !== "entity" && el.kind !== "clause" ? internalNumericConflicts(el) : [];
    if (ic.length) {
      seen.add(`${el.id}|${el.id}|numeric conflict`);
      out.push({
        a: el.id,
        b: el.id,
        a_text: el.text,
        b_text: el.text,
        reasons: ["numeric conflict within one statement: " + ic.map((c) => `${c.a} vs ${c.b}`).join(", ")],
        conflict: 0.5,
        correlation: 1,
      });
    }
  }
  rows.sort((a, b) => b.conflict - a.conflict || b.correlation - a.correlation || a.a.localeCompare(b.a) || a.b.localeCompare(b.b));
  for (const r of rows) {
    const key = `${[root(r.a), root(r.b)].sort().join("|")}|${r.contradiction_reasons.map((x) => x.split(":")[0]).sort().join(",")}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      a: r.a,
      b: r.b,
      a_text: r.a_text,
      b_text: r.b_text,
      reasons: r.contradiction_reasons,
      conflict: r.conflict,
      correlation: r.correlation,
    });
  }
  out.sort(
    (a, b) =>
      Number(b.conflict) - Number(a.conflict) ||
      Number(b.correlation) - Number(a.correlation) ||
      String(a.a).localeCompare(String(b.a)) ||
      String(a.b).localeCompare(String(b.b)),
  );
  return out;
}

export function disparities(elements: Element[], pairs: PairMap, topK = 8): PairRow[] {
  return pairRows(elements, pairs)
    .filter((r) => !r.structural)
    .sort((a, b) => b.conflict - a.conflict || b.disparity - a.disparity || a.a.localeCompare(b.a))
    .slice(0, topK);
}
