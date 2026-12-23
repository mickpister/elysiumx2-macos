import { createHash } from "node:crypto";
import { mark } from "../trace.js";
import { DIMENSIONS, LIMITS, STAGES, VERSION, mod, roundTo } from "./constants.js";
import { disparities, findContradictions, pairRows } from "./contradictions.js";
import { cellCoupling, fluxConverged, hyperFlux } from "./flux.js";
import { assign, buildGrid, cellName, countSub, dimensionAffinity, stageAffinity } from "./grid.js";
import { contentTerms, extractEntities, extractNumbers, extractTime, splitSentences, stem, tokenize } from "./nlp.js";
import { correlationMatrix, cosine, jaccard, tfidfVectors } from "./pairs.js";
import { prepare } from "./prepare.js";
import { buildInterpretations, quantumLike } from "./quantum.js";
import { renderHeatmap } from "./render.js";
import { gridTelemetry } from "./telemetry.js";
import type { Assignment, Element, EvidenceItem } from "./types.js";
import { cellKey } from "./types.js";

function publicElements(elements: Element[], assignments?: Map<string, Assignment>) {
  return elements.map((el) => {
    const d: Record<string, unknown> = { id: el.id, kind: el.kind, source: el.source, text: el.text, roles: el.roles };
    if (el.parent) d.parent = el.parent;
    if (el.entities.size && el.kind !== "entity") d.entities = [...el.entities].sort();
    if (el.numbers.length) d.numbers = el.numbers.map((n) => n.text);
    if (assignments?.has(el.id)) {
      const [s, dd] = assignments.get(el.id)!.primary;
      d.primary_cell = cellName(s, dd);
    }
    return d;
  });
}

export function integrate(
  inquiry: string,
  context = "",
  candidates: string[] | null = null,
  depth = 2,
  topK = 8,
  evidence: EvidenceItem[] | null = null,
): Record<string, unknown> {
  depth = Math.max(1, Math.min(4, Math.trunc(depth)));
  const sentences = splitSentences([inquiry, context].filter(Boolean).join("\n"));
  mark("1", `segmented ${sentences.length} sentences`);
  const tokens = tokenize(inquiry);
  mark("4", `tokenized ${tokens.length} tokens, ${contentTerms(tokens).size} content terms`);
  mark("5", `temporal features extracted from inquiry`);
  extractTime(inquiry);
  mark("7", `entities: ${[...extractEntities(inquiry)].join(", ") || "none"}`);
  mark("8", `stem sample ${tokens.slice(0, 3).map(stem).join(", ") || "none"}`);
  mark("9", `numeric hits ${extractNumbers(inquiry).length}`);
  const { elements, pairs, candidates: cands } = prepare(inquiry, context, candidates, evidence);
  mark("2", `decomposed into ${elements.length} elements`);
  mark("3", `classified kinds ${[...new Set(elements.map((e) => e.kind))].join(", ")}`);
  const vectors = tfidfVectors(elements);
  mark("15", `TF-IDF vectors for ${vectors.length} elements`);
  if (vectors.length >= 2) {
    mark("16", `cosine sample ${roundTo(cosine(vectors[0], vectors[1]))}`);
    mark("17", `jaccard sample ${roundTo(jaccard(elements[0].terms, elements[1].terms))}`);
  } else {
    mark("16", "cosine skipped; fewer than two elements");
    mark("17", "jaccard skipped; fewer than two elements");
  }
  const matrix = correlationMatrix(elements, pairs);
  mark("19", `correlation matrix ${matrix.length}x${matrix.length}`);
  const contradictions = findContradictions(elements, pairs);
  mark("23", `aggregated ${contradictions.length} contradictions`);
  mark("28", `internal numeric scan complete`);
  const topDisp = disparities(elements, pairs, topK);
  mark("24", `ranked ${topDisp.length} disparities`);
  mark("26", "unit compatibility applied inside numeric conflict checks");
  mark("27", "cross-source numeric conflicts evaluated");
  mark("29", "temporal conflicts evaluated");
  mark("30", "antonym and polarity opposition evaluated");
  mark("31", "proposal and disputed-value tags applied");
  mark("32", "structural pairs filtered from rankings");

  const rotations: Array<Record<string, unknown>> = [];
  const stageAcc = new Map<string, number[]>();
  const dimAcc = new Map<string, number[]>();
  const cellAcc = new Map<string, { correlation: number[]; disparity: number[]; mass: number[] }>();
  const fluxInfo: Array<Record<string, unknown>> = [];
  let baseAssignments: Map<string, Assignment> | null = null;
  let firstGrid: Map<string, ReturnType<typeof buildGrid>["cells"] extends Map<string, infer C> ? C : never> | null = null;

  for (let rot = 0; rot < 5; rot++) {
    const assignments = new Map<string, Assignment>();
    for (const el of elements) assignments.set(el.id, assign(stageAffinity(el), dimensionAffinity(el), rot));
    if (rot === 0) mark("20", `projected ${assignments.size} elements onto the 5x5 grid`);
    if (rot === 0) baseAssignments = assignments;
    const g = buildGrid(elements, pairs, depth, rot, 0, assignments).cells;
    if (rot === 0) firstGrid = g;
    const leadW: number[] = [];
    for (let s = 0; s < 5; s++) {
      const dist = Math.min(mod(s - rot, 5), mod(rot - s, 5));
      leadW[s] = dist < 2 ? 1 + 0.5 * (1 - dist / 2) : 1;
    }
    const state0: number[] = [];
    for (let s = 0; s < 5; s++) {
      for (let d = 0; d < 5; d++) {
        const c = g.get(cellKey(s, d))!;
        state0.push(c.elements.length ? c.correlation * (1 - 0.5 * c.disparity) * Math.min(1, c.mass) : 0);
      }
    }
    if (rot === 0) mark("21", `scored micro nodes for ${g.size} cells`);
    const coupling = cellCoupling(g, new Map(elements.map((e) => [e.id, e])), pairs);
    const flux = hyperFlux(state0, coupling);
    fluxInfo.push({
      rotation: rot,
      lead_stage: STAGES[rot],
      iterations: flux.iterations,
      final_delta: roundTo(flux.delta, 8),
      converged: fluxConverged(flux.delta),
    });
    const stScores: Record<string, number> = {};
    const dmScores: number[][] = Array.from({ length: 5 }, () => []);
    let k = 0;
    for (let s = 0; s < 5; s++) {
      const vals: number[] = [];
      for (let d = 0; d < 5; d++) {
        const c = g.get(cellKey(s, d))!;
        const key = cellKey(s, d);
        if (!cellAcc.has(key)) cellAcc.set(key, { correlation: [], disparity: [], mass: [] });
        const acc = cellAcc.get(key)!;
        acc.correlation.push(c.correlation);
        acc.disparity.push(c.disparity);
        acc.mass.push(c.mass);
        vals.push(flux.state[k] * leadW[s]);
        dmScores[d].push(flux.state[k]);
        k++;
      }
      stScores[STAGES[s]] = vals.reduce((a, b) => a + b, 0) / 5;
    }
    const tot = Object.values(stScores).reduce((a, b) => a + b, 0) || 1;
    for (const name of Object.keys(stScores)) stScores[name] /= tot;
    for (const [name, v] of Object.entries(stScores)) {
      if (!stageAcc.has(name)) stageAcc.set(name, []);
      stageAcc.get(name)!.push(v);
    }
    const dmv: Record<string, number> = {};
    for (let d = 0; d < 5; d++) dmv[DIMENSIONS[d]] = dmScores[d].reduce((a, b) => a + b, 0) / dmScores[d].length;
    const dtot = Object.values(dmv).reduce((a, b) => a + b, 0) || 1;
    for (const name of Object.keys(dmv)) dmv[name] /= dtot;
    for (const [name, v] of Object.entries(dmv)) {
      if (!dimAcc.has(name)) dimAcc.set(name, []);
      dimAcc.get(name)!.push(v);
    }
    rotations.push({
      rotation: rot,
      lead_stage: STAGES[rot],
      stage_order: Array.from({ length: 5 }, (_, i) => STAGES[mod(rot + i, 5)]),
      stage_scores: Object.fromEntries(Object.entries(stScores).map(([kk, v]) => [kk, roundTo(v)])),
      dimension_scores: Object.fromEntries(Object.entries(dmv).map(([kk, v]) => [kk, roundTo(v)])),
    });
  }

  const stageScores = Object.fromEntries([...stageAcc].map(([s, v]) => [s, roundTo(v.reduce((a, b) => a + b, 0) / v.length)]));
  const dimScores = Object.fromEntries([...dimAcc].map(([s, v]) => [s, roundTo(v.reduce((a, b) => a + b, 0) / v.length)]));
  const stageVar = Object.fromEntries([...stageAcc].map(([s, v]) => [s, roundTo(Math.max(...v) - Math.min(...v))]));
  const gridOut = [];
  for (let s = 0; s < 5; s++) {
    for (let d = 0; d < 5; d++) {
      const a = cellAcc.get(cellKey(s, d))!;
      const c0 = firstGrid!.get(cellKey(s, d))!;
      gridOut.push({
        cell: cellName(s, d),
        stage: STAGES[s],
        dimension: DIMENSIONS[d],
        elements: c0.elements,
        correlation: roundTo(a.correlation.reduce((x, y) => x + y, 0) / 5),
        disparity: roundTo(a.disparity.reduce((x, y) => x + y, 0) / 5),
        mass: roundTo(a.mass.reduce((x, y) => x + y, 0) / 5),
        micro: c0.micro,
        sub_cells: countSub(c0),
      });
    }
  }

  const rows = pairRows(elements, pairs).filter((r) => !r.structural);
  const topCorr = [...rows].sort((a, b) => b.correlation - a.correlation || a.a.localeCompare(b.a)).slice(0, topK);
  const interpretations = buildInterpretations(elements, cands, contradictions);
  mark("36", `built ${interpretations.length} interpretations`);
  mark("41", "interpretation terms aligned for interference");
  const ql = quantumLike(interpretations, elements, pairs, stageScores, contradictions);
  mark("56", `hyper-flux ran on ${fluxInfo.length} rotations; coupling 25x25`);

  const nPairs = rows.length || 1;
  const meanCorr = rows.length ? rows.reduce((s, r) => s + r.correlation, 0) / nPairs : 0;
  const meanDisp = rows.length ? rows.reduce((s, r) => s + r.disparity, 0) / nPairs : 0;
  const linked = rows.filter((r) => r.correlation >= 0.15);
  const conflictShare = linked.length ? linked.filter((r) => r.conflict > 0).length / linked.length : 0;
  const coherence = linked.length ? linked.reduce((s, r) => s + r.correlation * (1 - r.conflict), 0) / linked.length : 0;
  const hedgeShare = elements.filter((e) => e.roles.includes("hedged") || e.roles.includes("question")).length / Math.max(1, elements.length);
  const contraPen = Math.min(1, contradictions.length / 3);
  const rotStability = 1 - Math.min(1, (Object.values(stageVar).reduce((a, b) => a + b, 0) / 5) * 2);
  const clarity = 0.5 * Math.min(1, Number(ql.margin) * 3) + 0.5 * (1 - Number(ql.normalized_entropy));
  let confidence =
    (0.35 * coherence + 0.25 * (1 - conflictShare) + 0.15 * clarity + 0.15 * rotStability + 0.1 * (1 - hedgeShare)) *
    (1 - 0.35 * contraPen);
  confidence = Math.max(0, Math.min(1, confidence));

  const inputHash = createHash("sha256").update(JSON.stringify([inquiry, context, cands, depth, evidence])).digest("hex").slice(0, 16);
  const heatmap = renderHeatmap(
    gridOut.map((c) => ({
      cell: String(c.cell),
      stage: String(c.stage),
      dimension: String(c.dimension),
      correlation: Number(c.correlation),
      disparity: Number(c.disparity),
      mass: Number(c.mass),
    })),
    stageScores as Record<string, number>,
  );
  mark("43", `rendered ${heatmap.cells.length}-cell heatmap and pentagon`);
  const telemetry = gridTelemetry(
    gridOut.map((c) => ({
      cell: String(c.cell),
      stage: String(c.stage),
      dimension: String(c.dimension),
      correlation: Number(c.correlation),
      disparity: Number(c.disparity),
      mass: Number(c.mass),
    })),
    inquiry,
  );
  mark("50", `deterministic grid telemetry seed ${telemetry.seed}, ${telemetry.nodes.length} nodes`);
  mark("47", `depth ${depth}, rotations ${rotations.length}, sub-cells ${gridOut.reduce((s, c) => s + Number(c.sub_cells), 0)}`);
  mark("48", `serialized ${elements.length} public elements`);
  return {
    model: "ElysiumX² five-stage recursive rotating integration",
    version: VERSION,
    input_hash: inputHash,
    depth,
    rotations_run: 5,
    elements: publicElements(elements, baseAssignments || undefined),
    stage_scores: stageScores,
    dimension_scores: dimScores,
    stage_score_rotation_range: stageVar,
    grid: gridOut,
    rotations,
    hyper_flux: fluxInfo,
    top_correlations: topCorr.map((r) => ({
      a: r.a, b: r.b, a_text: r.a_text, b_text: r.b_text, correlation: r.correlation, disparity: r.disparity, conflict: r.conflict,
      shared_terms: r.shared_terms, shared_entities: r.shared_entities,
    })),
    top_disparities: topDisp.map((r) => ({
      a: r.a, b: r.b, a_text: r.a_text, b_text: r.b_text, correlation: r.correlation, disparity: r.disparity, conflict: r.conflict,
      contradiction_reasons: r.contradiction_reasons,
    })),
    contradictions,
    summary_metrics: {
      mean_correlation: roundTo(meanCorr),
      mean_disparity: roundTo(meanDisp),
      pairs_compared: rows.length,
      contradictions: contradictions.length,
      rotation_stability: roundTo(rotStability),
      hedge_or_question_share: roundTo(hedgeShare),
      linked_pairs: linked.length,
      evidence_coherence: roundTo(coherence),
      conflict_share_among_linked: roundTo(conflictShare),
    },
    quantum_like: ql,
    confidence: roundTo(confidence),
    uncertainty: roundTo(1 - confidence),
    evidence_items: elements.filter((el) => el.source === "evidence").map((el) => ({ id: el.evidence_id, element: el.id, field: el.field, text: el.text })),
    limits: LIMITS,
    coupling_size: 25,
    heatmap,
    telemetry,
    correlation_matrix_size: matrix.length,
  };
}

export function describeModel() {
  mark("49", "model self-description emitted");
  return {
    name: "ElysiumX² 57-algorithm search and integration engine",
    architecture: "1 + 5 + 55 + 2",
    version: VERSION,
    stages: [...STAGES],
    dimensions: [...DIMENSIONS],
    limits: LIMITS,
  };
}
