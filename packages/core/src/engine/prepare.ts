import { classify, contentTerms, extractEntities, extractNumbers, extractTime, tokenize } from "./nlp.js";
import { NEGATIONS } from "./constants.js";
import { decompose } from "./decompose.js";
import { buildPairs } from "./pairs.js";
import type { Element, EvidenceItem, PairMap } from "./types.js";

export function evidenceElements(elements: Element[], evidence: EvidenceItem[] | null | undefined): void {
  for (const ev of evidence || []) {
    const text = ev.text;
    const toks = tokenize(text);
    const [, roles] = classify(text, "context");
    elements.push({
      id: `E${String(elements.length + 1).padStart(2, "0")}`,
      text,
      kind: "evidence",
      source: "evidence",
      roles: [...new Set([...roles, "evidence", "field:" + (ev.field || "unspecified")])].sort(),
      parent: null,
      tokens: toks,
      terms: contentTerms(toks),
      entities: extractEntities(text),
      numbers: extractNumbers(text),
      time: extractTime(text),
      negated: toks.some((t) => NEGATIONS.has(t) || t.endsWith("n't")),
      evidence_id: ev.id,
      field: ev.field || "unspecified",
    });
  }
}

export function prepare(
  inquiry: string,
  context = "",
  candidates: string[] | null = null,
  evidence: EvidenceItem[] | null = null,
): { elements: Element[]; pairs: PairMap; candidates: string[] } {
  if (!inquiry || !inquiry.trim()) throw new Error("inquiry must be a non-empty string");
  const cands = (candidates || []).filter((c) => c && c.trim());
  let elements = decompose(inquiry, context || "", cands);
  if (elements.length > 120) elements = elements.slice(0, 120);
  evidenceElements(elements, evidence);
  if (elements.length > 160) elements = elements.slice(0, 160);
  return { elements, pairs: buildPairs(elements), candidates: cands };
}
