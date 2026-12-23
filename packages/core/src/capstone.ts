import { hyperFlux } from "./engine/flux.js";
import { contentTerms, tokenize } from "./engine/nlp.js";
import { coverage } from "./protocol/evidence.js";
import type { EvidenceItem } from "./engine/types.js";
import type { SearchHit } from "./search/types.js";
import { shardScoreVector, type ShardQueryResult } from "./search/shards.js";
import { mark } from "./trace.js";

export interface ShardCompression {
  shard_count: number;
  iterations: number;
  delta: number;
  converged: boolean;
  compressed: number[];
  weights: Record<string, number>;
}

export function compressShards(shardResults: ShardQueryResult[]): ShardCompression {
  const n = Math.max(1, shardResults.length);
  const raw = shardScoreVector(shardResults, 1);
  const state = shardResults.map((s) => s.top_score);
  while (state.length < n) state.push(0);
  const coupling = Array.from({ length: n }, (_, i) =>
    Array.from({ length: n }, (_, j) => {
      if (i === j) return 1;
      const a = new Set(shardResults[i]?.hits.map((h) => h.field) || []);
      const b = shardResults[j]?.hits.map((h) => h.field) || [];
      const overlap = b.filter((f) => a.has(f)).length;
      return 0.1 + 0.05 * overlap;
    }),
  );
  const flux = hyperFlux(state.length ? state : [0], coupling.length ? coupling : [[1]]);
  const weights: Record<string, number> = {};
  shardResults.forEach((s, i) => {
    weights[s.shard] = flux.state[i] || 0;
  });
  // Non-starving per-shard Capstone 56 compression: every shard that returned hits keeps at least
  // 35% of the strongest shard weight (and a small positive floor), so no shard's documents are
  // starved out of Capstone 56 compression or the Capstone 57 reverse-coordination ranking.
  let strongest = 0;
  for (const s of shardResults) strongest = Math.max(strongest, weights[s.shard] || 0);
  shardResults.forEach((s) => {
    if (s.hits.length > 0) {
      weights[s.shard] = Math.max(weights[s.shard] || 0, strongest * 0.35, 0.02);
    }
  });
  const result = {
    shard_count: shardResults.length,
    iterations: flux.iterations,
    delta: flux.delta,
    converged: flux.delta < 1e-6,
    compressed: flux.state,
    weights,
  };
  mark("56", `shard compression over ${shardResults.length} shards, delta ${flux.delta.toExponential(2)}, raw ${raw.length}`);
  return result;
}

export interface RewriteDecision {
  needed: boolean;
  reasons: string[];
  query: string | null;
  terms: string[];
}

export function reverseRewrite(
  inquiry: string,
  hits: SearchHit[],
  evidence: EvidenceItem[],
  decision: Record<string, unknown>,
  quantum: Record<string, unknown>,
  gopherPath: string | null,
  contradictions: unknown[],
): RewriteDecision {
  const reasons: string[] = [];
  if (!hits.length) reasons.push("no local hits");
  const meanCoverage = evidence.length
    ? evidence.reduce((s, e) => s + coverage(inquiry, e.text), 0) / evidence.length
    : 0;
  if (meanCoverage < 0.35) reasons.push("low query-to-evidence coverage");
  if (contradictions.length) reasons.push("unresolved contradictions");
  const missing = (decision.missing as string[]) || [];
  if (missing.length) reasons.push("missing information");
  if (decision.status === "evidence_brief" && !decision.settled) reasons.push("answer not settled");
  if (!reasons.length) {
    mark("57", "second-pass rewrite skipped; evidence settled the inquiry");
    return { needed: false, reasons, query: null, terms: [] };
  }
  const interps = ((quantum.interpretations as Array<{ text: string; weight_after: number }>) || [])
    .slice()
    .sort((a, b) => b.weight_after - a.weight_after);
  const evidenceTerms = new Set(hits.flatMap((h) => [...contentTerms(tokenize(h.title + " " + h.snippet))]));
  const weighted = interps
    .slice(0, 2)
    .flatMap((i) => [...contentTerms(tokenize(i.text))])
    .filter((t) => evidenceTerms.has(t));
  const hitTerms = hits.slice(0, 3).flatMap((h) => [...contentTerms(tokenize(h.title))]);
  const pathTerms = gopherPath ? gopherPath.toLowerCase().split(/[\/\s]+/) : [];
  const base = [...contentTerms(tokenize(inquiry))];
  const terms = [...new Set([...base, ...hitTerms, ...pathTerms, ...weighted])].filter((t) => t.length > 2).slice(0, 12);
  const query = terms.join(" ");
  mark("57", `second-pass rewrite because ${reasons.join("; ")} -> ${query}`);
  return { needed: true, reasons, query: query && query !== inquiry ? query : `${inquiry} specification`, terms };
}
