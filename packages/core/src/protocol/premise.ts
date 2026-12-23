import { lemmaVerb, singular } from "../engine/nlp.js";
import { findContradictions } from "../engine/contradictions.js";
import { prepare } from "../engine/prepare.js";
import { loadFacts, type CapabilityFact, type FactStore } from "./facts.js";

const CAPABILITY_PATTERNS = [
  /\bfor\s+(?:a|an|the)?\s*(?<subj>[a-z0-9][a-z0-9\- ]{1,48}?)\s+to\s+(?<verb>[a-z]+(?:\s+[a-z]+){0,4})/gi,
  /\b(?:can|could|do|does|will|would)\s+(?:a|an|the)?\s*(?<subj>[a-z0-9][a-z0-9\- ]{1,48}?)\s+(?<verb>[a-z]+(?:\s+[a-z]+){0,4})/gi,
  /\bhow\s+(?:do|does|can|could|would)\s+(?:a|an|the)?\s*(?<subj>[a-z0-9][a-z0-9\- ]{1,48}?)\s+(?<verb>[a-z]+(?:\s+[a-z]+){0,4})/gi,
];

const PRESUPPOSING = /\b(when|best time|what time|how often|schedule|fastest|quickest|where)\b/i;

export function cleanSubject(s: string): string {
  return s
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => !["a", "an", "the", "best", "time", "good"].includes(w))
    .join(" ");
}

export function extractCapabilityClaims(text: string): Array<{ subject: string; verb_phrase: string; match: string }> {
  const claims: Array<{ subject: string; verb_phrase: string; match: string }> = [];
  const seen = new Set<string>();
  for (const pat of CAPABILITY_PATTERNS) {
    const re = new RegExp(pat.source, pat.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      const subj = cleanSubject(m.groups!.subj);
      const verb = m.groups!.verb.toLowerCase().replace(/[ ?.,]+$/, "");
      if (!subj || ["i", "you", "we", "it", "they", "there", "be", "the", "this", "that", "what", "when", "which", "best", "time", "is", "are"].includes(subj.split(" ")[0])) {
        continue;
      }
      const key = `${subj}|${verb}`;
      if (seen.has(key)) continue;
      seen.add(key);
      claims.push({ subject: subj, verb_phrase: verb, match: m[0].trim() });
    }
  }
  return claims;
}

export function matchFact(claim: { subject: string; verb_phrase: string }, facts: FactStore): CapabilityFact | null {
  const subjWords = claim.subject.split(/\s+/);
  const subjForms = new Set([claim.subject, singular(claim.subject), ...subjWords, ...subjWords.map(singular)]);
  const vpWords = claim.verb_phrase.split(/\s+/);
  const verbForms = new Set<string>([claim.verb_phrase]);
  if (vpWords.length) {
    verbForms.add([lemmaVerb(vpWords[0]), ...vpWords.slice(1)].join(" "));
    verbForms.add(lemmaVerb(vpWords[0]));
  }
  let best: [number, CapabilityFact] | null = null;
  for (const f of facts.capabilities) {
    if (!f.subjects.some((s) => subjForms.has(s))) continue;
    const caps = new Set([...f.capability, ...f.capability.map(lemmaVerb)]);
    const capOk = [...caps].some((c) => verbForms.has(c)) || f.capability.some((c) => c.includes(" ") && claim.verb_phrase.includes(c));
    if (!capOk) continue;
    const specificity = Math.max(...f.capability.map((c) => c.split(/\s+/).length));
    if (!best || specificity > best[0]) best = [specificity, f];
  }
  return best ? best[1] : null;
}

export function checkPremise(inquiry: string, context = "", facts = loadFacts()): Record<string, unknown> {
  if (!inquiry || !inquiry.trim()) throw new Error("inquiry must be a non-empty string");
  const text = inquiry.trim();
  const claims = extractCapabilityClaims(text);
  const yesNo = /^(can|could|is it possible|do|does|will)\b/i.test(text) && !PRESUPPOSING.test(text);
  const presupposes = !yesNo;
  const checked: Array<Record<string, unknown>> = [];
  const failed: Array<Record<string, unknown>> = [];
  const toVerify: Array<Record<string, unknown>> = [];
  for (const c of claims) {
    const f = matchFact(c, facts);
    const row: Record<string, unknown> = { subject: c.subject, capability: c.verb_phrase, matched_text: c.match };
    if (!f) {
      row.status = "unknown";
      checked.push(row);
      if (/\b(can|could|resolve|bind|encode|invert|travel|complete|load|carry)\b/.test(c.verb_phrase + " " + c.match)) {
        toVerify.push({
          fact: `Whether ${c.subject} can ${c.verb_phrase}`,
          queries: [`can ${c.subject} ${c.verb_phrase}`, `${c.subject} ${c.verb_phrase} specification constraint`],
        });
      }
      continue;
    }
    row.fact_id = f.id;
    row.fact = f.fact;
    row.field = f.field;
    if (!f.possible) {
      row.status = "impossible";
      row.presupposed = presupposes;
      failed.push(row);
    } else {
      row.status = "consistent";
    }
    checked.push(row);
  }

  const { elements, pairs } = prepare(text, context || "", []);
  const contradictions = findContradictions(elements, pairs);
  const premiseStatements = elements
    .filter((e) => (e.source === "inquiry" || e.source === "context") && ["claim", "constraint", "context"].includes(e.kind) && !e.parent)
    .map((e) => e.text);

  let status: string;
  let reasons: string[];
  if (failed.length && failed.some((r) => r.presupposed)) {
    status = "premise_fails";
    reasons = failed.map((r) => `${r.fact} (asked: "${r.matched_text}")`);
  } else if (failed.length) {
    status = "capability_ruled_out";
    reasons = failed.map((r) => `${r.fact} (asked: "${r.matched_text}")`);
  } else if (contradictions.length) {
    status = "premise_contradictory";
    reasons = contradictions.map((c) => `"${c.a_text}" vs "${c.b_text}": ${(c.reasons as string[]).join("; ")}`);
  } else if (toVerify.length) {
    status = "premise_unverified";
    reasons = ["The premise relies on capability facts that are not in the built-in facts base."];
  } else {
    status = "premise_ok";
    reasons = [];
  }
  return {
    inquiry: text,
    status,
    premise_holds: status === "premise_ok" || status === "premise_unverified",
    answer_if_ruled_out: status === "capability_ruled_out" ? "No. " + failed.map((r) => r.fact).join(" ") : null,
    reasons,
    capability_claims_checked: checked,
    premise_statements: premiseStatements,
    contradictions_in_premise: contradictions,
    facts_to_verify: toVerify,
    facts_base: { loaded_from: facts.loaded_from, entries: facts.capabilities.length },
  };
}
