import { stem, tokenize, extractNumbers } from "../engine/nlp.js";
import { NUM_LIMIT, NUM_MIN, numValue } from "./parameters.js";
import { coverage, pairText, sim } from "./evidence.js";

export function checkConstraints(option: string, constraints: string[]): { violations: Array<{ constraint: string; reason: string }>; satisfies: boolean } {
  const violations: Array<{ constraint: string; reason: string }> = [];
  const ot = new Set(tokenize(option));
  const optNums = extractNumbers(option).filter((n) => !n.date && !n.year);
  for (const c of constraints) {
    const cl = c.toLowerCase();
    const limitRe = new RegExp(NUM_LIMIT.source, "gi");
    let m: RegExpExecArray | null;
    while ((m = limitRe.exec(c))) {
      const lim = numValue(m[1]);
      const money = /[$€£]|budget|cost|price|dollar|usd|euro/i.test(c) || m[1].includes("$");
      for (const n of optNums) {
        if (lim != null && n.value > lim && (!money || n.unit !== "time")) {
          violations.push({ constraint: c, reason: `value ${n.text} exceeds limit ${m[1].trim()}` });
        }
      }
    }
    const minRe = new RegExp(NUM_MIN.source, "gi");
    while ((m = minRe.exec(c))) {
      const lim = numValue(m[1]);
      for (const n of optNums) {
        if (lim != null && n.value < lim) {
          violations.push({ constraint: c, reason: `value ${n.text} is below minimum ${m[1].trim()}` });
        }
      }
    }
    const only = cl.match(/\bonly\s+(?:available\s+(?:on|in)?\s*)?(?:on\s+)?([a-z0-9\- ]+?)(?:\.|,|$|\s+(?:and|but)\b)/);
    if (only) {
      const allowed = only[1].trim();
      const allowedTerms = new Set(allowed.split(/\s+/).map(stem).filter((t) => t.length > 1));
      const optTerms = new Set([...ot].map(stem));
      if (allowedTerms.size && ![...allowedTerms].some((t) => optTerms.has(t))) {
        violations.push({ constraint: c, reason: `option does not match the 'only ${allowed}' restriction` });
      }
    }
    for (const hit of cl.matchAll(/\b(?:must not|cannot|can't|may not|never|avoid|no)\s+(?:use\s+|be\s+)?([a-z][a-z\-]+)/g)) {
      const term = stem(hit[1]);
      if (["more", "less", "later", "earlier"].includes(term)) continue;
      if ([...ot].map(stem).includes(term)) violations.push({ constraint: c, reason: `option includes prohibited '${hit[1]}'` });
    }
    for (const hit of cl.matchAll(/\b(?:must|shall|has to|have to|needs? to)\s+(?:be\s+|use\s+|include\s+|support\s+|run\s+on\s+)?([a-z][a-z0-9\-]+)/g)) {
      const term = hit[1];
      if (["not", "be", "have"].includes(term)) continue;
      if (coverage(term, option) === 0 && sim(c, option) > 0) {
        violations.push({ constraint: c, reason: `option does not show required '${term}'` });
      }
    }
    const pf = pairText(option, c);
    if (pf.contradiction && !violations.some((v) => v.constraint === c)) {
      violations.push({ constraint: c, reason: pf.contradiction_reasons.join("; ") });
    }
  }
  const uniq: Array<{ constraint: string; reason: string }> = [];
  for (const v of violations) {
    if (!uniq.some((u) => u.constraint === v.constraint && u.reason === v.reason)) uniq.push(v);
  }
  return { violations: uniq, satisfies: uniq.length === 0 };
}
