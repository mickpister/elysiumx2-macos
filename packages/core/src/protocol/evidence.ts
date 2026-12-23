import { contentTerms, tokenize } from "../engine/nlp.js";
import { jaccard, pairFeatures, tfidfVectors } from "../engine/pairs.js";
import { extractEntities, extractNumbers, extractTime } from "../engine/nlp.js";
import { NEGATIONS } from "../engine/constants.js";
import type { Element, EvidenceItem } from "../engine/types.js";

export function normalizeEvidence(evidence: unknown): EvidenceItem[] {
  if (evidence == null) return [];
  let items: unknown = evidence;
  if (typeof items === "string") {
    try {
      items = JSON.parse(items);
    } catch {
      items = [items];
    }
  }
  if (items && typeof items === "object" && !Array.isArray(items)) {
    const obj = items as { evidence?: unknown };
    items = obj.evidence ?? [items];
  }
  const out: EvidenceItem[] = [];
  for (const raw of items as unknown[]) {
    const item = typeof raw === "string" ? { text: raw } : (raw as Record<string, unknown>);
    if (!item || !String(item.text || "").trim()) continue;
    const lst = (v: unknown): string[] => (v == null ? [] : Array.isArray(v) ? v.map(String) : [String(v)]);
    out.push({
      id: `V${String(out.length + 1).padStart(2, "0")}`,
      text: String(item.text).trim(),
      field: String(item.field || "unspecified").trim().toLowerCase(),
      source: String(item.source || ""),
      kind: String(item.kind || "fact"),
      supports: lst(item.supports),
      contradicts: lst(item.contradicts),
      date: String(item.date || ""),
    });
  }
  return out;
}

function terms(text: string): Set<string> {
  return contentTerms(tokenize(text));
}

export function coverage(query: string, text: string): number {
  const tq = terms(query);
  const tt = terms(text);
  if (!tq.size) return 0;
  let hit = 0;
  for (const t of tq) if (tt.has(t)) hit++;
  return hit / tq.size;
}

export function sim(a: string, b: string): number {
  return jaccard(terms(a), terms(b));
}

function asElement(id: string, text: string): Element {
  const toks = tokenize(text);
  return {
    id,
    text,
    kind: "claim",
    source: "inquiry",
    roles: [],
    parent: null,
    tokens: toks,
    terms: terms(text),
    entities: extractEntities(text),
    numbers: extractNumbers(text),
    time: extractTime(text),
    negated: toks.some((t) => NEGATIONS.has(t) || t.endsWith("n't")),
  };
}

export function pairText(a: string, b: string) {
  const ea = asElement("A", a);
  const eb = asElement("B", b);
  const vecs = tfidfVectors([ea, eb]);
  return pairFeatures(ea, eb, vecs[0], vecs[1]);
}

function matchesOption(label: string, option: string): boolean {
  if (!label) return false;
  if (option.toLowerCase().includes(label.trim().toLowerCase()) || label.toLowerCase().includes(option.trim().toLowerCase())) return true;
  return sim(label, option) >= 0.5;
}

const TIME_NAME =
  /\b(january|february|march|april|may|june|july|august|september|october|november|december|spring|summer|autumn|fall|winter|monday|tuesday|wednesday|thursday|friday|saturday|sunday|morning|afternoon|evening|night|weekend|weekdays)\b/i;

export function scoreEvidence(
  inquiry: string,
  params: Record<string, unknown>,
  evidence: EvidenceItem[],
  options: string[],
): Array<Record<string, unknown>> {
  const qText = inquiry + " " + [...((params.requirements as string[]) || []), ...((params.constraints as string[]) || [])].join(" ");
  const scored = evidence.map((ev) => {
    const relevance = Math.max(coverage(inquiry, ev.text), sim(qText, ev.text));
    const supports = options.filter((o) => ev.supports.some((s) => matchesOption(s, o)));
    const contradicts = options.filter((o) => ev.contradicts.some((s) => matchesOption(s, o)));
    for (const o of options) {
      if (supports.includes(o) || contradicts.includes(o)) continue;
      if (!ev.supports.length && !ev.contradicts.length && coverage(o, ev.text) >= 0.5) supports.push(o);
    }
    const score = Math.min(
      1,
      0.6 * relevance + (ev.source ? 0.2 : 0) + (["statistic", "report", "study"].includes(ev.kind) ? 0.1 : 0),
    );
    return {
      id: ev.id,
      text: ev.text,
      field: ev.field,
      source: ev.source,
      kind: ev.kind,
      date: ev.date,
      relevance: Math.round(relevance * 10000) / 10000,
      supports_options: supports,
      contradicts_options: contradicts,
      score: Math.round(score * 10000) / 10000,
    };
  });
  scored.sort((a, b) => Number(b.score) - Number(a.score) || String(a.id).localeCompare(String(b.id)));
  scored.forEach((s, i) => {
    (s as Record<string, unknown>).rank = i + 1;
  });
  return scored;
}

export function evidenceRelations(scored: Array<Record<string, unknown>>) {
  const pairs: Array<Record<string, unknown>> = [];
  for (let i = 0; i < scored.length; i++) {
    for (let j = i + 1; j < scored.length; j++) {
      const a = scored[i];
      const b = scored[j];
      const pf = pairText(String(a.text), String(b.text));
      const disagree =
        (a.supports_options as string[]).some((o) => (b.contradicts_options as string[]).includes(o)) ||
        (b.supports_options as string[]).some((o) => (a.contradicts_options as string[]).includes(o));
      pairs.push({
        a: a.id,
        b: b.id,
        a_field: a.field,
        b_field: b.field,
        cross_field: a.field !== b.field,
        correlation: pf.correlation,
        disparity: Math.max(pf.disparity, disagree ? 0.7 : 0),
        conflict: Math.max(pf.conflict, disagree ? 0.7 : 0),
        reasons: [...pf.contradiction_reasons, ...(disagree ? ["support opposite options"] : [])],
      });
    }
  }
  return {
    pairs,
    top_correlations: pairs.filter((p) => Number(p.correlation) > 0).sort((a, b) => Number(b.correlation) - Number(a.correlation)).slice(0, 8),
    top_disparities: pairs.filter((p) => Number(p.disparity) > 0).sort((a, b) => Number(b.conflict) - Number(a.conflict)).slice(0, 8),
    fields: [...new Set(scored.map((s) => String(s.field)))].sort(),
    cross_field_conflicts: pairs.filter((p) => p.cross_field && Number(p.conflict) > 0),
  };
}

export function timeOptionsFromEvidence(inquiry: string, evidence: EvidenceItem[]): string[] {
  if (!/\b(when|time|month|season|day)\b/i.test(inquiry)) return [];
  const found: string[] = [];
  for (const ev of evidence) {
    for (const m of ev.text.matchAll(new RegExp(TIME_NAME.source, "gi"))) {
      const w = m[1][0].toUpperCase() + m[1].slice(1).toLowerCase();
      if (!found.includes(w)) found.push(w);
    }
  }
  return found;
}

export function timeStance(inquiry: string, evidence: EvidenceItem[]): { stance: string; windows: string[]; support: Record<string, number> } {
  const windows = timeOptionsFromEvidence(inquiry, evidence);
  const support: Record<string, number> = {};
  for (const w of windows) {
    support[w] = evidence.filter((ev) => ev.text.toLowerCase().includes(w.toLowerCase())).length;
  }
  const ranked = Object.entries(support).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const stance = ranked.length
    ? `Evidence mentions ${ranked.map(([w, n]) => `${w} (${n})`).join(", ")}.`
    : "No time window is established by the evidence.";
  return { stance, windows, support };
}

export function evaluateEvidence(inquiry: string, params: Record<string, unknown>, evidence: EvidenceItem[], options: string[]) {
  const scored = scoreEvidence(inquiry, params, evidence, options);
  return { ranked: scored, relations: evidenceRelations(scored) };
}

export function optionsFromQuestion(inquiry: string): string[] {
  const m = inquiry.match(/\b(?:between\s+)?([^,?]+?)\s+(?:or|versus|vs\.?)\s+([^,?]+)/i);
  if (!m) return [];
  const left = m[1].replace(/^.*\b(?:best|better|choose|pick|use|prefer)\b\s*/i, "").trim();
  const right = m[2].replace(/[ ?.]+$/, "").trim();
  return [left, right].map((o) => o.replace(/[ ?.]+$/, "")).filter((o) => o && o.split(/\s+/).length <= 8);
}

export function asksBest(inquiry: string, params: Record<string, unknown>): boolean {
  return Boolean(params.asks_for_best) || params.question_type === "choice";
}
