import { IMPERATIVE_START, roundTo } from "./constants.js";
import { contentTerms, extractEntities, tokenize } from "./nlp.js";
import { getPair, jaccard } from "./pairs.js";
import type { Element, PairMap } from "./types.js";

export interface Interpretation {
  id: string;
  kind: string;
  text: string;
  candidate_index?: number;
}

export function buildInterpretations(
  elements: Element[],
  candidates: string[] | null,
  contradictions: Array<Record<string, unknown>>,
): Interpretation[] {
  const interps: Interpretation[] = [];
  if (candidates && candidates.length) {
    candidates.forEach((c, k) => interps.push({ id: `C${k + 1}`, kind: "candidate", text: c.trim(), candidate_index: k }));
    return interps;
  }
  const questions = elements.filter((e) => e.kind === "question" && e.source === "inquiry" && !e.parent);
  const claims = elements.filter(
    (e) =>
      ((e.kind === "claim" || e.kind === "clause") && e.source === "inquiry" && !e.roles.includes("clause")) ||
      (e.kind === "clause" && e.source === "inquiry"),
  );
  const constraints = elements.filter((e) => e.roles.includes("constraint") && e.source === "inquiry");
  interps.push({
    id: "I1",
    kind: "direct",
    text: "Direct reading: answer the inquiry as stated, taking every statement at face value.",
  });
  for (const q of questions.slice(0, 3)) {
    interps.push({ id: `I${interps.length + 1}`, kind: "question-focus", text: `Focus on answering: ${q.text}` });
  }
  if (constraints.length) {
    interps.push({
      id: `I${interps.length + 1}`,
      kind: "constraint-led",
      text: "Constraint-led reading: any answer must satisfy: " + constraints.slice(0, 3).map((c) => c.text).join(" | "),
    });
  }
  if (contradictions.length) {
    const c = contradictions[0];
    interps.push({
      id: `I${interps.length + 1}`,
      kind: "conflict-resolution",
      text: `Conflict-resolution reading: reconcile "${c.a_text}" with "${c.b_text}" (${(c.reasons as string[]).join("; ")}).`,
    });
    if (claims.length >= 1) {
      interps.push({
        id: `I${interps.length + 1}`,
        kind: "skeptical",
        text: "Skeptical reading: treat the conflicting statements as unresolved and answer conditionally.",
      });
    }
  }
  const hedged = elements.filter((e) => e.roles.includes("hedged"));
  if (hedged.length) {
    interps.push({
      id: `I${interps.length + 1}`,
      kind: "uncertainty-led",
      text: `Uncertainty-led reading: foreground the hedged statement "${hedged[0].text}".`,
    });
  }
  const requests = elements.filter(
    (e) => e.source === "inquiry" && !e.parent && e.kind !== "question" && IMPERATIVE_START.test(e.text),
  );
  for (const rq of requests.slice(0, 2)) {
    interps.push({ id: `I${interps.length + 1}`, kind: "request-focus", text: `Focus on fulfilling the request: ${rq.text}` });
  }
  if (interps.length === 1 && claims.length) {
    interps.push({
      id: "I2",
      kind: "claim-check",
      text: `Claim-check reading: verify the claim "${claims[0].text}" before answering.`,
    });
  }
  return interps;
}

function interpTerms(text: string): [Set<string>, Set<string>] {
  return [contentTerms(tokenize(text)), extractEntities(text)];
}

export function quantumLike(
  interps: Interpretation[],
  elements: Element[],
  pairs: PairMap,
  stageScores: Record<string, number>,
  contradictions: Array<Record<string, unknown>>,
): Record<string, unknown> {
  const k = interps.length;
  const base = elements.filter((e) => e.source !== "candidate");
  const candElems = new Map<number, Element>();
  for (const e of elements) if (e.source === "candidate" && e.candidate_index !== undefined) candElems.set(e.candidate_index, e);
  const support: number[] = [];
  const conflictWithInput: number[] = [];
  for (const it of interps) {
    const [terms] = interpTerms(it.text);
    const ce = it.candidate_index !== undefined ? candElems.get(it.candidate_index) : undefined;
    let sup = 0;
    let con = 0;
    if (ce) {
      const cors: number[] = [];
      const cons: number[] = [];
      const parents = new Set(base.filter((b) => b.parent).map((b) => b.parent));
      for (const b of base) {
        if (parents.has(b.id)) continue;
        const p = getPair(pairs, ce.id, b.id);
        if (p) {
          cors.push(p.correlation);
          cons.push(p.conflict + (p.contradiction && b.kind === "constraint" ? 0.5 : 0));
        }
      }
      const top = [...cors].sort((a, b) => b - a).slice(0, 5);
      sup = cors.length ? top.reduce((a, b) => a + b, 0) / Math.max(1, Math.min(5, cors.length)) : 0;
      con = cons.length ? Math.max(...cons) : 0;
    } else {
      const inqTerms = new Set<string>();
      for (const b of base) for (const t of b.terms) inqTerms.add(t);
      const cover = terms.size ? [...terms].filter((t) => inqTerms.has(t)).length / terms.size : 0;
      sup = 0.3 + 0.4 * cover;
      con = 0;
      if (it.kind === "direct") sup += 0.1;
      if (it.kind === "conflict-resolution" && contradictions.length) sup += 0.25;
      if (it.kind === "constraint-led") sup += 0.15;
      if (it.kind === "question-focus" || it.kind === "request-focus") sup += 0.15;
    }
    if (it.kind === "skeptical" || it.kind === "uncertainty-led" || it.kind === "conflict-resolution") {
      sup += 0.2 * (stageScores.Reflect || 0) + 0.1 * Math.min(1, contradictions.length / 2);
    }
    support.push(Math.max(0.01, sup));
    conflictWithInput.push(Math.min(1, con));
  }
  const tot = support.reduce((a, b) => a + b, 0);
  const probs0 = support.map((s) => s / tot);
  let amp = probs0.map((p) => Math.sqrt(p));
  const H = Array.from({ length: k }, () => Array(k).fill(0));
  for (let i = 0; i < k; i++) {
    const [ti] = interpTerms(interps[i].text);
    for (let j = 0; j < k; j++) {
      if (i === j) {
        H[i][j] = support[i] - conflictWithInput[i];
        continue;
      }
      const [tj] = interpTerms(interps[j].text);
      H[i][j] = jaccard(ti, tj) - 0.5 * (conflictWithInput[i] + conflictWithInput[j]);
    }
  }
  const steps = 3;
  const beta = 0.35;
  for (let step = 0; step < steps; step++) {
    const next = amp.map((_, i) => amp[i] + beta * H[i].reduce((s, h, j) => s + h * amp[j], 0));
    const nrm = Math.sqrt(next.reduce((s, x) => s + x * x, 0)) || 1;
    amp = next.map((x) => x / nrm);
  }
  const phase = amp.map((a) => (a >= 0 ? 0 : Math.PI));
  let probs = amp.map((a) => a * a);
  const psum = probs.reduce((a, b) => a + b, 0) || 1;
  probs = probs.map((p) => p / psum);
  const order = [...Array(k).keys()].sort((i, j) => probs[j] - probs[i] || i - j);
  const best = order[0];
  const entropy = -probs.reduce((s, p) => s + (p > 0 ? p * Math.log(p) : 0), 0);
  const maxEnt = k > 1 ? Math.log(k) : 1;
  return {
    method:
      "classical simulation inspired by quantum superposition/interference (real amplitudes, linear coupling); not quantum computing",
    interpretations: interps.map((it, i) => ({
      id: it.id,
      kind: it.kind,
      text: it.text,
      weight_before: roundTo(probs0[i]),
      amplitude_after: roundTo(amp[i]),
      phase_after: phase[i],
      weight_after: roundTo(probs[i]),
      support: roundTo(support[i]),
      conflict_with_input: roundTo(conflictWithInput[i]),
    })),
    collapsed_to: interps[best].id,
    collapsed_text: interps[best].text,
    margin: roundTo(probs[order[0]] - (k > 1 ? probs[order[1]] : 0)),
    normalized_entropy: k > 1 ? roundTo(entropy / maxEnt) : 0,
    interference_steps: steps,
  };
}
