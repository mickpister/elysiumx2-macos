import { NEGATIONS } from "./constants.js";
import { classify, contentTerms, extractEntities, extractNumbers, extractTime, splitClauses, splitSentences, tokenize } from "./nlp.js";
import type { Element } from "./types.js";

export function decompose(inquiry: string, context = "", candidates: string[] | null = null): Element[] {
  const elements: Element[] = [];
  const seen = new Map<string, number>();

  const add = (
    text: string,
    kind: string,
    source: string,
    parent: string | null = null,
    roles: string[] | null = null,
  ): string | null => {
    text = text.trim();
    if (!text) return null;
    const key = `${text.toLowerCase()}||${source}`;
    if (seen.has(key) && kind !== "entity") {
      const el = elements[seen.get(key)!];
      if (roles) el.roles = [...new Set([...el.roles, ...roles])].sort();
      return el.id;
    }
    const eid = `E${String(elements.length + 1).padStart(2, "0")}`;
    const toks = tokenize(text);
    const el: Element = {
      id: eid,
      text,
      kind,
      source,
      roles: [...new Set(roles || [])].sort(),
      parent,
      tokens: toks,
      terms: contentTerms(toks),
      entities: kind !== "entity" ? extractEntities(text) : new Set([text.toLowerCase()]),
      numbers: extractNumbers(text),
      time: extractTime(text),
      negated: toks.some((t) => NEGATIONS.has(t) || t.endsWith("n't")),
    };
    elements.push(el);
    if (kind !== "entity") seen.set(key, elements.length - 1);
    return eid;
  };

  for (const [source, block] of [
    ["inquiry", inquiry || ""],
    ["context", context || ""],
  ] as const) {
    for (const sent of splitSentences(block)) {
      const [kind, roles] = classify(sent, source);
      const sid = add(sent, kind, source, null, roles);
      for (const cl of splitClauses(sent)) {
        let [ckind, croles] = classify(cl, source);
        if (ckind === "context") ckind = "clause";
        else if (ckind === "claim") ckind = croles.length ? ckind : "clause";
        add(cl, ckind === "claim" || ckind === "context" ? "clause" : ckind, source, sid, [...croles, "clause"]);
      }
    }
  }
  (candidates || []).forEach((cand, k) => {
    cand = cand.trim();
    if (!cand) return;
    const [, roles] = classify(cand, "candidate");
    const eid = add(cand, "candidate", "candidate", null, [...roles, "candidate"]);
    if (eid) {
      const el = elements.find((e) => e.id === eid);
      if (el) el.candidate_index = k;
    }
  });

  const entSources = new Map<string, Set<string>>();
  for (const el of [...elements]) {
    if (el.kind === "entity") continue;
    for (const ent of el.entities) {
      if (!entSources.has(ent)) entSources.set(ent, new Set());
      entSources.get(ent)!.add(el.source);
    }
  }
  for (const ent of [...entSources.keys()].sort()) {
    const srcs = entSources.get(ent)!;
    const src = srcs.has("inquiry") ? "inquiry" : [...srcs].sort()[0];
    add(ent, "entity", src, null, ["entity"]);
  }
  return elements;
}
