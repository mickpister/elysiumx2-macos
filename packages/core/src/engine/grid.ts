import {
  CONTEXT_WORDS,
  DIMENSIONS,
  RELATION_WORDS,
  STAGES,
  STOPWORDS,
  mod,
  roundTo,
} from "./constants.js";
import { getPair } from "./pairs.js";
import type { Assignment, Element, GridCell, PairMap } from "./types.js";
import { cellKey } from "./types.js";

export function norm(v: number[]): number[] {
  const s = v.reduce((a, b) => a + b, 0);
  return s > 0 ? v.map((x) => x / s) : v.map(() => 1 / v.length);
}

export function stageAffinity(el: Element): number[] {
  const toks = new Set(el.tokens);
  const roles = new Set(el.roles);
  const kind = el.kind;
  const p =
    0.3 +
    (kind === "entity" ? 0.6 : 0) +
    (kind === "claim" || kind === "context" ? 0.3 : 0) +
    (roles.has("question") ? 0.2 : 0) +
    0.1 * el.entities.size;
  const integ =
    0.2 +
    (kind === "clause" ? 0.4 : 0) +
    (el.source === "context" ? 0.4 : 0) +
    (["and", "also", "both", "together", "including", "plus", "along"].some((w) => toks.has(w)) ? 0.3 : 0);
  const reason =
    0.2 +
    (roles.has("causal") ? 0.6 : 0) +
    (roles.has("negated") ? 0.4 : 0) +
    (["if", "then", "unless"].some((w) => toks.has(w)) ? 0.3 : 0) +
    (roles.has("numeric") ? 0.2 : 0);
  const gen =
    0.15 +
    (kind === "candidate" ? 0.9 : 0) +
    (roles.has("question") ? 0.5 : 0) +
    (["propose", "suggest", "option", "options", "recommend", "plan", "could", "would", "alternative"].some((w) => toks.has(w))
      ? 0.3
      : 0);
  const refl =
    0.15 +
    (roles.has("constraint") ? 0.7 : 0) +
    (roles.has("hedged") ? 0.5 : 0) +
    (["check", "verify", "review", "risk", "evaluate", "ensure", "confirm"].some((w) => toks.has(w)) ? 0.3 : 0);
  return norm([p, integ, reason, gen, refl]);
}

export function dimensionAffinity(el: Element): number[] {
  const toks = new Set(el.tokens);
  const roles = new Set(el.roles);
  const sem = 0.4 + 0.05 * Math.min(el.terms.size, 8);
  const tmp = 0.05 + (el.time.has_time ? 0.9 : 0);
  const ctx =
    0.15 +
    (el.source === "context" ? 0.5 : 0) +
    ([...CONTEXT_WORDS].some((w) => toks.has(w)) ? 0.4 : 0) +
    (roles.has("clause") ? 0.2 : 0);
  const rel =
    0.1 +
    0.3 * Math.min(el.entities.size, 3) +
    ([...RELATION_WORDS].some((w) => toks.has(w)) ? 0.4 : 0) +
    (el.kind === "entity" ? 0.2 : 0);
  const unc =
    0.05 +
    (roles.has("hedged") ? 0.6 : 0) +
    (roles.has("question") ? 0.5 : 0) +
    (roles.has("negated") ? 0.3 : 0) +
    (["risk", "chance", "probability", "unknown"].some((w) => toks.has(w)) ? 0.3 : 0);
  return norm([sem, tmp, ctx, rel, unc]);
}

export function assign(affS: number[], affD: number[], rot = 0): Assignment {
  const cells = new Map<string, number>();
  const all = new Map<string, number>();
  for (let s = 0; s < 5; s++) {
    for (let d = 0; d < 5; d++) {
      const dist = Math.min(mod(s - rot, 5), mod(rot - s, 5));
      const lead = dist < 2 ? 1 + 0.5 * (1 - dist / 2) : 1;
      const w = affS[s] * affD[d] * lead;
      all.set(cellKey(s, d), w);
      if (w >= 0.06) cells.set(cellKey(s, d), w);
    }
  }
  let topS = 0;
  let topD = 0;
  for (let i = 1; i < 5; i++) {
    if (affS[i] > affS[topS] || (affS[i] === affS[topS] && i < topS)) topS = i;
  }
  // Python max with key (aff, -i): higher affinity wins; ties go to lower index because -i is larger for smaller i
  topS = 0;
  for (let i = 1; i < 5; i++) {
    if (affS[i] > affS[topS] || (affS[i] === affS[topS] && -i > -topS)) topS = i;
  }
  topD = 0;
  for (let i = 1; i < 5; i++) {
    if (affD[i] > affD[topD] || (affD[i] === affD[topD] && -i > -topD)) topD = i;
  }
  cells.set(cellKey(topS, topD), all.get(cellKey(topS, topD))!);
  return { cells, primary: [topS, topD], all };
}

export function cellName(s: number, d: number): string {
  return `${STAGES[s]}·${DIMENSIONS[d]}`;
}

function microScores(members: Array<[Element, number]>, pairs: PairMap): GridCell["micro"] {
  if (!members.length) return { Feature: 0, Function: 0, Weight: 0 };
  const wsum = members.reduce((s, [, w]) => s + w, 0) || 1;
  const feature = members.reduce((s, [el, w]) => s + w * Math.min(1, el.terms.size / 8), 0) / wsum;
  const kinds = new Set(members.map(([el]) => el.kind));
  let fn = kinds.size / 6;
  const roles = new Set(members.flatMap(([el]) => el.roles));
  fn = Math.min(1, fn + (0.1 * roles.size) / 3);
  const ids = members.map(([el]) => el.id);
  const cors: number[] = [];
  for (let i = 0; i < ids.length; i++) {
    for (let j = i + 1; j < ids.length; j++) {
      const p = getPair(pairs, ids[i], ids[j]);
      if (p) cors.push(p.correlation);
    }
  }
  const weight = cors.length ? cors.reduce((a, b) => a + b, 0) / cors.length : wsum / members.length;
  return { Feature: roundTo(feature), Function: roundTo(fn), Weight: roundTo(weight) };
}

export function scoreCell(members: Array<[Element, number]>, pairs: PairMap): Omit<GridCell, "cell"> {
  const ids = members.map(([el]) => el.id);
  const wmap = new Map(members.map(([el, w]) => [el.id, w]));
  let cw = 0;
  let cc = 0;
  let dd = 0;
  let npairs = 0;
  let ncontra = 0;
  for (let i = 0; i < ids.length; i++) {
    for (let j = i + 1; j < ids.length; j++) {
      const p = getPair(pairs, ids[i], ids[j]);
      if (!p) continue;
      const w = (wmap.get(ids[i]) || 0) * (wmap.get(ids[j]) || 0);
      cw += w;
      cc += w * p.correlation;
      dd += w * p.disparity;
      npairs++;
      if (p.contradiction) ncontra++;
    }
  }
  const mass = [...wmap.values()].reduce((a, b) => a + b, 0);
  return {
    elements: ids,
    pairs: npairs,
    correlation: cw > 0 ? roundTo(cc / cw) : 0,
    disparity: cw > 0 ? roundTo(dd / cw) : 0,
    contradictions: ncontra,
    mass: roundTo(mass),
    micro: microScores(members, pairs),
  };
}

export function subAffinity(el: Element, depth: number): [number[], number[]] {
  const s = stageAffinity(el);
  const d = dimensionAffinity(el);
  const toks = el.tokens;
  const gearS = [0, 0, 0, 0, 0];
  const gearD = [0, 0, 0, 0, 0];
  toks.forEach((t, i) => {
    if (STOPWORDS.has(t)) return;
    gearS[t.length % 5] += 1;
    gearD[(i + t.length) % 5] += 1;
  });
  const gs = norm(gearS);
  const gd = norm(gearD);
  const mix = 0.5;
  const s2 = norm(Array.from({ length: 5 }, (_, i) => mix * s[mod(i + depth, 5)] + (1 - mix) * gs[i]));
  const d2 = norm(Array.from({ length: 5 }, (_, i) => mix * d[i] + (1 - mix) * gd[mod(i + depth, 5)]));
  return [s2, d2];
}

export function buildGrid(
  elements: Element[],
  pairs: PairMap,
  depth: number,
  rot: number,
  level = 0,
  assignments: Map<string, Assignment> | null = null,
  prefix = "",
): { cells: Map<string, GridCell> } {
  if (!assignments) {
    assignments = new Map();
    for (const el of elements) assignments.set(el.id, assign(stageAffinity(el), dimensionAffinity(el), rot));
  }
  const grid = new Map<string, GridCell>();
  for (let s = 0; s < 5; s++) {
    for (let d = 0; d < 5; d++) {
      const key = cellKey(s, d);
      const members: Array<[Element, number]> = [];
      for (const el of elements) {
        const a = assignments.get(el.id)!;
        if (a.cells.has(key)) members.push([el, a.cells.get(key) || 0]);
      }
      const cell: GridCell = { ...scoreCell(members, pairs), cell: prefix + cellName(s, d) };
      if (level + 1 < depth && members.length >= 3) {
        const sub = new Map<string, Assignment>();
        for (const [el] of members) {
          const [sa, da] = subAffinity(el, level + 1);
          sub.set(el.id, assign(sa, da, rot));
        }
        const child = buildGrid(
          members.map(([el]) => el),
          pairs,
          depth,
          rot,
          level + 1,
          sub,
          prefix + cellName(s, d) + "/",
        );
        const children: Record<string, GridCell> = {};
        for (const [ck, cv] of child.cells) children[ck] = cv;
        cell.children = children;
        const kids = Object.values(children).filter((c) => c.pairs > 0);
        if (kids.length) {
          const kc = kids.reduce((s, c) => s + c.correlation, 0) / kids.length;
          const kd = kids.reduce((s, c) => s + c.disparity, 0) / kids.length;
          if (cell.pairs > 0) {
            cell.correlation = roundTo(0.7 * cell.correlation + 0.3 * kc);
            cell.disparity = roundTo(0.7 * cell.disparity + 0.3 * kd);
          }
        }
      }
      grid.set(key, cell);
    }
  }
  return { cells: grid };
}

export function countSub(cell: GridCell): number {
  if (!cell.children) return 0;
  const kids = Object.values(cell.children);
  return kids.length + kids.reduce((s, k) => s + countSub(k), 0);
}
