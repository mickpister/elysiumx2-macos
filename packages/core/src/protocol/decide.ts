import type { EvidenceItem } from "../engine/types.js";
import { checkConstraints } from "./constraints.js";
import { asksBest, coverage, optionsFromQuestion, scoreEvidence, timeOptionsFromEvidence } from "./evidence.js";

export function decide(
  inquiry: string,
  _context: string,
  candidates: string[],
  premise: Record<string, unknown>,
  params: Record<string, unknown>,
  evidence: EvidenceItem[],
  ql: Record<string, unknown>,
): Record<string, unknown> {
  if (premise.status === "capability_ruled_out") {
    return {
      status: "settled_by_facts",
      settled: true,
      settled_answer: premise.answer_if_ruled_out,
      options: [],
      missing: [],
      why: premise.reasons,
    };
  }
  if (premise.status === "premise_fails") {
    const failed = ((premise.capability_claims_checked as Array<Record<string, unknown>>) || []).filter((r) => r.status === "impossible");
    const why = failed.map((r) => r.fact).join("; ");
    return {
      status: "premise_fails",
      settled: true,
      settled_answer: `The premise fails: ${why} The question presupposes something that is not possible, so there is no option or time that satisfies it.`,
      options: [],
      missing: [],
      why: premise.reasons,
    };
  }

  let options = candidates.filter((c) => c && c.trim()).map((c) => c.trim());
  let source = "candidates";
  if (!options.length) {
    options = optionsFromQuestion(inquiry);
    source = "alternatives named in the question";
  }
  if (!options.length) {
    const labels: string[] = [];
    for (const ev of evidence) {
      for (const s of [...ev.supports, ...ev.contradicts]) if (!labels.includes(s)) labels.push(s);
    }
    if (asksBest(inquiry, params)) {
      for (const t of timeOptionsFromEvidence(inquiry, evidence)) if (!labels.includes(t)) labels.push(t);
    }
    options = labels;
    source = "options named by the evidence";
  }

  const constraints = (params.constraints as string[]) || [];
  const scoredEv = scoreEvidence(inquiry, params, evidence, options);
  const weights = new Map(((ql.interpretations as Array<Record<string, unknown>>) || []).map((i) => [String(i.text), i]));
  const optRows = options.map((o) => {
    const cc = checkConstraints(o, constraints);
    const sup = scoredEv.filter((s) => (s.supports_options as string[]).includes(o));
    const con = scoredEv.filter((s) => (s.contradicts_options as string[]).includes(o));
    const evScore = sup.reduce((s, x) => s + Number(x.score), 0) - con.reduce((s, x) => s + Number(x.score), 0);
    const w = weights.get(o) || {};
    const fit = coverage(inquiry, o);
    let score = 0.35 * fit + 0.35 * Math.max(-1, Math.min(1, evScore)) + 0.3 * Number(w.weight_after || 0);
    if (!cc.satisfies) score -= 1;
    const tradeoffs: string[] = [];
    if (sup.length) tradeoffs.push("supported by " + sup.map((s) => s.id).join(", "));
    if (con.length) tradeoffs.push("argued against by " + con.map((s) => s.id).join(", "));
    if (!cc.satisfies) tradeoffs.push("violates: " + cc.violations.map((v) => v.reason).join("; "));
    return {
      option: o,
      score: Math.round(score * 10000) / 10000,
      question_fit: Math.round(fit * 10000) / 10000,
      evidence_support: Math.round(evScore * 10000) / 10000,
      five_stage_weight: w.weight_after ?? null,
      satisfies_constraints: cc.satisfies,
      violations: cc.violations,
      supporting_evidence: sup.map((s) => ({ id: s.id, text: s.text, source: s.source })),
      opposing_evidence: con.map((s) => ({ id: s.id, text: s.text, source: s.source })),
      trade_offs: tradeoffs,
    };
  });
  optRows.sort((a, b) => b.score - a.score || a.option.localeCompare(b.option));
  const feasible = optRows.filter((r) => r.satisfies_constraints);
  const asks =
    Boolean(params.asks_for_best) ||
    params.question_type === "choice" ||
    /^\s*which\b|\bshould (i|we) (buy|choose|pick|use|go|select)\b/i.test(inquiry);

  if (options.length && constraints.length && feasible.length === 1 && optRows.length > 1) {
    const chosen = feasible[0];
    return {
      status: "settled_by_constraints",
      settled: true,
      settled_answer: chosen.option,
      options: optRows,
      option_source: source,
      missing: [],
      why: [
        `Only '${chosen.option}' satisfies the stated constraints.`,
        ...optRows.filter((r) => !r.satisfies_constraints).map((r) => `'${r.option}' violates: ` + r.violations.map((v) => v.reason).join("; ")),
      ],
    };
  }
  if (options.length && constraints.length && feasible.length === 0) {
    return {
      status: "no_option_satisfies_constraints",
      settled: true,
      settled_answer: "None of the options satisfies the stated constraints.",
      options: optRows,
      option_source: source,
      missing: ["an option that meets the constraints, or relaxed constraints"],
      why: ["Every option violates at least one constraint."],
    };
  }
  if (asks || (feasible.length > 1 && params.question_type === "best/choice")) {
    const missing: string[] = [];
    if (!((params.criteria as string[]) || []).length) missing.push("the criteria that define 'best' (e.g. latency, durability, privacy, cost) and their priority");
    if (/\bwhen\b|\btime\b/i.test(inquiry) && !((params.time as string[]) || []).length) missing.push("the time window and whose schedule or availability matters");
    if (!evidence.length) missing.push("evidence (facts, statistics, reports) for each option");
    if (feasible.length <= 1 && !options.length) missing.push("the set of options to compare");
    const pool = feasible.length ? feasible : optRows;
    for (const r of pool) {
      const others = pool.filter((x) => x !== r);
      const cond: string[] = [];
      if (r.supporting_evidence.length) cond.push("evidence favours it (" + r.supporting_evidence.map((e) => e.id).join(", ") + ")");
      if (others.length && r.evidence_support >= Math.max(...others.map((x) => x.evidence_support))) {
        cond.push("the evidence-weighted score is the deciding criterion");
      }
      cond.push(
        "preferred if the user's priorities match its strengths: " +
          (((params.criteria as string[]) || []).length ? (params.criteria as string[]).join(", ") : "criteria not stated"),
      );
      (r as Record<string, unknown>).preferred_when = cond;
    }
    return {
      status: "options",
      settled: false,
      settled_answer: null,
      options: pool,
      excluded_options: optRows.filter((r) => !r.satisfies_constraints),
      option_source: source,
      missing,
      why: ["'Best' depends on preferences or information not given, so options are returned instead of a single choice."],
    };
  }
  if (premise.status === "premise_contradictory") {
    return {
      status: "premise_contradictory",
      settled: false,
      settled_answer: null,
      options: optRows,
      option_source: source,
      missing: ["which of the conflicting premise statements is correct"],
      why: premise.reasons,
    };
  }
  return {
    status: "evidence_brief",
    settled: false,
    settled_answer: null,
    options: optRows,
    option_source: options.length ? source : null,
    missing: evidence.length ? [] : ["evidence: run the local search plan and feed findings back"],
    why: ["Not a 'best' question and nothing settles a single answer; the brief supplies evidence, correlations and disparities."],
  };
}

export function guidance(decision: Record<string, unknown>): string[] {
  const g: string[] = [];
  const st = decision.status;
  if (st === "premise_fails") g.push("Explain that the premise fails and why, citing the fact given; do not offer options or times.");
  else if (st === "options") {
    g.push("Present the options with their evidence, trade-offs and preferred_when conditions; do not declare one best.");
    if ((decision.missing as string[])?.length) g.push("State the missing preferences or parameters: " + (decision.missing as string[]).join("; "));
  } else if (st === "settled_by_constraints") g.push(`The constraints settle it: ${decision.settled_answer}.`);
  else if (st === "no_option_satisfies_constraints") g.push("Say that no option meets the constraints and show the violations.");
  else if (st === "premise_contradictory") g.push("Point out the conflicting statements in the premise and ask which holds.");
  else g.push("Write the answer from the ranked evidence, correlations and disparities; flag gaps.");
  g.push("Cite evidence sources where available and keep uncertainty explicit.");
  return g;
}
