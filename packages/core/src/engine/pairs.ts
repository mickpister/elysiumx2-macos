import {
  ANTONYMS,
  GENERIC_UNITS,
  MONEY_WORDS,
  PROPOSAL_WORDS,
} from "./constants.js";
import { roundTo } from "./constants.js";
import { stem as nlpStem } from "./nlp.js";
import type { Element, NumberHit, PairFeatures, PairMap } from "./types.js";
import { pairKey } from "./types.js";

export function tfidfVectors(elements: Element[]): Array<Record<string, number>> {
  const n = elements.length;
  const df = new Map<string, number>();
  for (const el of elements) {
    for (const t of el.terms) df.set(t, (df.get(t) || 0) + 1);
  }
  return elements.map((el) => {
    const tf = new Map<string, number>();
    for (const t of el.tokens) {
      const s = nlpStem(t);
      if (el.terms.has(s)) tf.set(s, (tf.get(s) || 0) + 1);
    }
    const v: Record<string, number> = {};
    for (const [t, c] of tf) {
      v[t] = (1 + Math.log(c)) * (Math.log((1 + n) / (1 + (df.get(t) || 0))) + 1);
    }
    const norm = Math.sqrt(Object.values(v).reduce((s, x) => s + x * x, 0)) || 1;
    const out: Record<string, number> = {};
    for (const [t, x] of Object.entries(v)) out[t] = x / norm;
    return out;
  });
}

export function cosine(a: Record<string, number>, b: Record<string, number>): number {
  if (Object.keys(a).length > Object.keys(b).length) [a, b] = [b, a];
  let s = 0;
  for (const [t, x] of Object.entries(a)) s += x * (b[t] || 0);
  return s;
}

export function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

function moneyStems(): Set<string> {
  return new Set([...MONEY_WORDS].map((w) => nlpStem(w)));
}

export function unitsCompatible(na: NumberHit, nb: NumberHit, a: Element, b: Element): boolean {
  let ua = na.unit;
  let ub = nb.unit;
  if (ua === ub) return true;
  const moneyUnits = moneyStems();
  if ((moneyUnits.has(ua) || ua.startsWith("money")) && (moneyUnits.has(ub) || ub.startsWith("money"))) return true;
  if (moneyUnits.has(ua)) ua = "money" + ua;
  if (moneyUnits.has(ub)) ub = "money" + ub;
  const terms = new Set([...a.terms, ...b.terms]);
  const moneyCtx = [...moneyUnits].some((w) => terms.has(w)) || ua.startsWith("money") || ub.startsWith("money");
  if (GENERIC_UNITS.has(ua) && (GENERIC_UNITS.has(ub) || ub.startsWith("money") || moneyCtx)) return true;
  if (GENERIC_UNITS.has(ub) && (ua.startsWith("money") || moneyCtx)) return true;
  return false;
}

function sharedTerms(a: Element, b: Element): string[] {
  return [...a.terms].filter((t) => b.terms.has(t)).sort();
}

export function numericConflicts(a: Element, b: Element): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  for (const na of a.numbers) {
    for (const nb of b.numbers) {
      if (na.year !== nb.year) continue;
      if (na.date || nb.date) continue;
      if (!unitsCompatible(na, nb, a, b)) continue;
      if (Math.abs(na.value - nb.value) > 1e-9) {
        const shared = sharedTerms(a, b);
        if (shared.length || na.unit) {
          out.push({ a: na.text, b: nb.text, unit: na.unit || "number", shared_terms: shared.slice(0, 5) });
        }
      }
    }
  }
  return out;
}

export function internalNumericConflicts(el: Element): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  const nums = el.numbers.filter((n) => !n.year && !n.date);
  for (let i = 0; i < nums.length; i++) {
    for (let j = i + 1; j < nums.length; j++) {
      if (unitsCompatible(nums[i], nums[j], el, el) && Math.abs(nums[i].value - nums[j].value) > 1e-9) {
        out.push({ a: nums[i].text, b: nums[j].text, unit: nums[i].unit || nums[j].unit || "number" });
      }
    }
  }
  return out;
}

function setEqDisjoint(a: number[], b: number[]): boolean {
  const sb = new Set(b);
  return a.length > 0 && b.length > 0 && !a.some((x) => sb.has(x));
}

export function temporalConflicts(a: Element, b: Element): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  const ta = a.time;
  const tb = b.time;
  const shared = sharedTerms(a, b);
  if (!shared.length) return out;
  for (const [key, label] of [
    ["months", "month"],
    ["weekdays", "weekday"],
    ["years", "year"],
    ["quarters", "quarter"],
  ] as const) {
    const va = ta[key] as number[];
    const vb = tb[key] as number[];
    if (setEqDisjoint(va, vb)) out.push({ type: label, a: va, b: vb, shared_terms: shared.slice(0, 5) });
  }
  if (ta.month_days.length && tb.month_days.length) {
    const tbSet = new Set(tb.month_days.map((p) => `${p[0]}-${p[1]}`));
    const overlap = ta.month_days.some((p) => tbSet.has(`${p[0]}-${p[1]}`));
    if (!overlap) {
      const monthsA = new Set(ta.month_days.map((p) => p[0]));
      if (tb.month_days.some((p) => monthsA.has(p[0]))) {
        out.push({ type: "day", a: ta.month_days, b: tb.month_days, shared_terms: shared.slice(0, 5) });
      }
    }
  }
  if (
    (ta.markers.includes("before") && tb.markers.includes("after")) ||
    (ta.markers.includes("after") && tb.markers.includes("before"))
  ) {
    out.push({ type: "ordering", a: ta.markers, b: tb.markers, shared_terms: shared.slice(0, 5) });
  }
  return out;
}

export function antonymHits(a: Element, b: Element): string[][] {
  const ta = new Set([...a.tokens, ...a.tokens.map(nlpStem)]);
  const tb = new Set([...b.tokens, ...b.tokens.map(nlpStem)]);
  const hits: string[][] = [];
  for (const [x, y] of ANTONYMS) {
    const xs = new Set([x, nlpStem(x)]);
    const ys = new Set([y, nlpStem(y)]);
    const aHasX = [...xs].some((t) => ta.has(t));
    const aHasY = [...ys].some((t) => ta.has(t));
    const bHasX = [...xs].some((t) => tb.has(t));
    const bHasY = [...ys].some((t) => tb.has(t));
    if ((aHasX && bHasY) || (aHasY && bHasX)) {
      if ((aHasX && aHasY) || (bHasX && bHasY)) continue;
      hits.push([x, y]);
    }
  }
  return hits;
}

export function isProposal(el: Element): boolean {
  return el.source === "candidate" || el.kind === "question" || el.tokens.some((t) => PROPOSAL_WORDS.has(t));
}

export function disputedValues(elements: Element[]): Set<number> {
  const vals = new Set<number>();
  const roots = new Map<string, Element[]>();
  for (const el of elements) {
    if (el.kind === "clause" && el.parent) {
      if (!roots.has(el.parent)) roots.set(el.parent, []);
      roots.get(el.parent)!.push(el);
    }
  }
  const groups: Element[][] = elements
    .filter((el) => el.kind !== "entity" && el.kind !== "clause" && internalNumericConflicts(el).length)
    .map((el) => [el]);
  for (const clauses of roots.values()) {
    const nums = clauses.flatMap((c) => c.numbers.filter((n) => !n.year && !n.date));
    let conflict = false;
    for (let i = 0; i < nums.length; i++) {
      for (let j = i + 1; j < nums.length; j++) {
        if (Math.abs(nums[i].value - nums[j].value) > 1e-9 && unitsCompatible(nums[i], nums[j], clauses[0], clauses[0])) {
          conflict = true;
        }
      }
    }
    if (conflict) groups.push(clauses);
  }
  for (const g of groups) {
    for (const el of g) {
      for (const n of el.numbers) {
        if (!n.year && !n.date) vals.add(roundTo(n.value, 6));
      }
    }
  }
  return vals;
}

export function pairFeatures(
  a: Element,
  b: Element,
  va: Record<string, number>,
  vb: Record<string, number>,
  disputed: Set<number> | null = null,
): PairFeatures {
  const shared_terms = sharedTerms(a, b);
  const shared_ents = [...a.entities].filter((e) => b.entities.has(e)).sort();
  const jac = jaccard(a.terms, b.terms);
  const cos = Math.max(0, cosine(va, vb));
  const ent = jaccard(a.entities, b.entities);
  let cont = 0;
  if (a.terms.size && b.terms.size) cont = shared_terms.length / Math.min(a.terms.size, b.terms.size);
  const topical = Math.max(cos, jac, Math.min(a.terms.size, b.terms.size) >= 1 ? 0.6 * cont : 0);
  const related = topical >= 0.2 || shared_ents.length > 0 || shared_terms.length > 0;
  const assertive = a.kind !== "entity" && b.kind !== "entity";
  const bothStatements = assertive && a.kind !== "question" && b.kind !== "question";

  let numConf = related && assertive ? numericConflicts(a, b) : [];
  let tmpConf = related && assertive ? temporalConflicts(a, b) : [];
  const ants = related && bothStatements ? antonymHits(a, b) : [];
  const negMismatch = a.negated !== b.negated;
  const contradiction_reasons: string[] = [];
  const differences: string[] = [];
  if (bothStatements && negMismatch && (topical >= 0.3 || cont >= 0.6) && (shared_terms.length || shared_ents.length)) {
    contradiction_reasons.push("negation mismatch on shared content");
  }
  if (numConf.length && disputed && (a.source === "candidate" || b.source === "candidate")) {
    const cand = a.source === "candidate" ? a : b;
    const other = a.source === "candidate" ? b : a;
    if (other.source !== "candidate") {
      const kept = numConf.filter(
        (c) =>
          !cand.numbers.some((n) => [...disputed].some((v) => Math.abs(n.value - v) < 1e-6)),
      );
      if (kept.length < numConf.length) differences.push("numeric difference on a value the input itself disputes");
      numConf = kept;
    }
  }
  if (numConf.length) contradiction_reasons.push("numeric conflict");
  const ordering = (el: Element) =>
    el.source !== "candidate" && el.kind !== "question" && (el.time.markers.includes("before") || el.time.markers.includes("after"));
  let tmpConfConflict = tmpConf;
  if (tmpConf.length && (isProposal(a) || isProposal(b)) && !(ordering(a) || ordering(b))) {
    differences.push("temporal difference (proposal or question, not an assertion)");
    tmpConfConflict = [];
  }
  if (tmpConfConflict.length) contradiction_reasons.push("temporal conflict");
  if (ants.length && topical >= 0.15) contradiction_reasons.push("antonym pair: " + ants.map((h) => h.join("/")).join(", "));

  let corr = 0.4 * cos + 0.25 * jac + 0.15 * ent + 0.2 * (related ? cont : 0);
  if (a.parent === b.id || b.parent === a.id) corr = Math.max(corr, 0.5 + 0.5 * cont);
  const sharedTime =
    a.time.months.some((m) => b.time.months.includes(m)) || a.time.years.some((y) => b.time.years.includes(y));
  if (sharedTime) corr += 0.05;
  corr = Math.min(1, corr);

  let conflict = 0;
  if (contradiction_reasons.includes("negation mismatch on shared content")) conflict += 0.6;
  if (numConf.length) conflict += 0.5;
  if (tmpConfConflict.length) conflict += 0.5;
  if (ants.length && topical >= 0.15) conflict += 0.4;
  conflict = Math.min(1, conflict);
  const unrelated = !shared_ents.length ? 1 - topical : Math.max(0, 0.7 - topical);
  const structural = a.parent === b.id || b.parent === a.id;
  const disp = Math.min(1, Math.max(conflict, structural ? 0 : 0.5 * unrelated));
  return {
    correlation: roundTo(corr),
    disparity: roundTo(disp),
    conflict: roundTo(conflict),
    tfidf_cosine: roundTo(cos),
    term_jaccard: roundTo(jac),
    entity_overlap: roundTo(ent),
    containment: roundTo(cont),
    shared_terms: shared_terms.slice(0, 8),
    shared_entities: shared_ents.slice(0, 5),
    negation_mismatch: negMismatch,
    numeric_conflicts: numConf,
    temporal_conflicts: tmpConf,
    antonyms: ants,
    contradiction: contradiction_reasons.length > 0,
    contradiction_reasons,
    differences,
  };
}

export function buildPairs(elements: Element[]): PairMap {
  const vecs = tfidfVectors(elements);
  const disputed = disputedValues(elements);
  const pairs: PairMap = new Map();
  for (let i = 0; i < elements.length; i++) {
    for (let j = i + 1; j < elements.length; j++) {
      pairs.set(pairKey(elements[i].id, elements[j].id), pairFeatures(elements[i], elements[j], vecs[i], vecs[j], disputed));
    }
  }
  return pairs;
}

export function getPair(pairs: PairMap, x: string, y: string): PairFeatures | null {
  if (x === y) return null;
  return pairs.get(pairKey(x, y)) || null;
}

export function correlationMatrix(elements: Element[], pairs: PairMap): number[][] {
  const n = elements.length;
  const matrix = Array.from({ length: n }, () => Array(n).fill(0));
  for (let i = 0; i < n; i++) {
    matrix[i][i] = 1;
    for (let j = i + 1; j < n; j++) {
      const p = getPair(pairs, elements[i].id, elements[j].id);
      const v = p?.correlation || 0;
      matrix[i][j] = v;
      matrix[j][i] = v;
    }
  }
  return matrix;
}
