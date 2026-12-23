/**
 * Phase 3 IR Core: field-weighted BM25F, Reciprocal Rank Fusion, and safe numeric helpers.
 */
import { contentTerms, tokenize } from "../engine/nlp.js";
import type { CorpusDocument } from "./types.js";

export type Bm25Field = "title" | "slug" | "headings" | "metaDescription" | "body";

export const BM25F_FIELD_WEIGHTS: Record<Bm25Field, number> = {
  title: 3.2,
  slug: 2.0,
  headings: 1.8,
  metaDescription: 1.5,
  body: 1.0,
};

export const BM25F_FIELD_B: Record<Bm25Field, number> = {
  title: 0.6,
  slug: 0.5,
  headings: 0.65,
  metaDescription: 0.7,
  body: 0.75,
};

const FIELDS: Bm25Field[] = ["title", "slug", "headings", "metaDescription", "body"];

/** Loop-based max that never overflows the call stack on very large arrays (unlike Math.max(...arr)). */
export function safeMax(values: Iterable<number>, fallback = 0): number {
  let m = -Infinity;
  let seen = false;
  for (const v of values) {
    if (!Number.isFinite(v)) continue;
    if (!seen || v > m) m = v;
    seen = true;
  }
  return seen ? m : fallback;
}

export function slugTermsFromUrl(url: string, path = ""): string {
  try {
    const u = new URL(url);
    return decodeURIComponent(u.hostname.replace(/^www\./, "") + " " + u.pathname)
      .replace(/[^\p{L}\p{N}]+/gu, " ")
      .trim();
  } catch {
    return (path || "").replace(/[^\p{L}\p{N}]+/gu, " ");
  }
}

export interface Bm25FFields {
  title: string;
  slug: string;
  headings: string;
  metaDescription: string;
  body: string;
}

/** Splits a corpus document into the five BM25F fields. */
export function documentFields(doc: CorpusDocument): Bm25FFields {
  const headings = [...(doc.headings || []), ...(doc.meta_keywords || [])].join(" ");
  return {
    title: doc.title || "",
    slug: slugTermsFromUrl(doc.url || "", doc.path || ""),
    headings: headings || (doc.path || "").replace(/\//g, " "),
    metaDescription: doc.meta_description || "",
    body: doc.text || "",
  };
}

interface FieldStats {
  tf: Map<Bm25Field, Map<string, number>>;
  len: Record<Bm25Field, number>;
}

/**
 * True field-weighted BM25F with per-field length normalization.
 * Incremental: add/remove touch only the document's own postings (O(doc terms)),
 * with running per-field length sums, so indexing scales to 50k+ documents.
 */
export class Bm25FIndex {
  readonly k1: number;
  private docs = new Map<string, FieldStats>();
  private postings = new Map<string, Map<string, Partial<Record<Bm25Field, number>>>>();
  private totalLen: Record<Bm25Field, number> = { title: 0, slug: 0, headings: 0, metaDescription: 0, body: 0 };

  constructor(k1 = 1.2) {
    this.k1 = k1;
  }

  clear(): void {
    this.docs.clear();
    this.postings.clear();
    this.totalLen = { title: 0, slug: 0, headings: 0, metaDescription: 0, body: 0 };
  }

  size(): number {
    return this.docs.size;
  }

  has(id: string): boolean {
    return this.docs.has(id);
  }

  add(doc: CorpusDocument): void {
    if (this.docs.has(doc.id)) this.remove(doc.id);
    const fields = documentFields(doc);
    const stats: FieldStats = {
      tf: new Map(),
      len: { title: 0, slug: 0, headings: 0, metaDescription: 0, body: 0 },
    };
    for (const f of FIELDS) {
      const terms = [...contentTerms(tokenize(fields[f]))];
      const tf = new Map<string, number>();
      for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
      stats.tf.set(f, tf);
      stats.len[f] = terms.length;
      this.totalLen[f] += terms.length;
      for (const [term, freq] of tf) {
        let p = this.postings.get(term);
        if (!p) {
          p = new Map();
          this.postings.set(term, p);
        }
        const entry = p.get(doc.id) || {};
        entry[f] = freq;
        p.set(doc.id, entry);
      }
    }
    this.docs.set(doc.id, stats);
  }

  remove(id: string): void {
    const stats = this.docs.get(id);
    if (!stats) return;
    for (const f of FIELDS) {
      this.totalLen[f] -= stats.len[f];
      for (const term of stats.tf.get(f)!.keys()) {
        const p = this.postings.get(term);
        if (!p) continue;
        const entry = p.get(id);
        if (!entry) continue;
        delete entry[f];
        if (Object.keys(entry).length === 0) p.delete(id);
        if (p.size === 0) this.postings.delete(term);
      }
    }
    this.docs.delete(id);
  }

  search(query: string, limit = 12): Array<{ id: string; score: number }> {
    const qTerms = [...contentTerms(tokenize(query))];
    const N = this.docs.size || 1;
    const scores = new Map<string, number>();
    for (const term of qTerms) {
      const posting = this.postings.get(term);
      if (!posting) continue;
      const df = posting.size;
      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      for (const [id, entry] of posting) {
        const w = this.weightedTf(entry, id);
        if (w <= 0) continue;
        const add = idf * ((w * (this.k1 + 1)) / (this.k1 + w));
        scores.set(id, (scores.get(id) || 0) + add);
      }
    }
    return [...scores.entries()]
      .map(([id, score]) => ({ id, score }))
      .sort((a, b) => b.score - a.score || a.id.localeCompare(b.id))
      .slice(0, limit);
  }

  /** Per-field weighted term frequency contribution for a posting (exposed for tests). */
  weightedTf(entry: Partial<Record<Bm25Field, number>>, id: string): number {
    const stats = this.docs.get(id);
    if (!stats) return 0;
    const n = this.docs.size || 1;
    let w = 0;
    for (const f of FIELDS) {
      const tf = entry[f] || 0;
      if (!tf) continue;
      const avg = this.totalLen[f] / n || 1;
      const b = BM25F_FIELD_B[f];
      const norm = 1 - b + b * (stats.len[f] / avg);
      w += (BM25F_FIELD_WEIGHTS[f] * tf) / (norm || 1);
    }
    return w;
  }
}

export interface RankedList {
  name: string;
  weight?: number;
  ids: string[];
}

/**
 * Reciprocal Rank Fusion: score(d) = sum_lists w_l / (k + rank_l(d)).
 * Rank-based, so heterogeneous score scales (BM25F, cosine, PageRank, correlation) fuse
 * without BM25 score saturation or domination by one unbounded signal.
 */
export function reciprocalRankFusion(lists: RankedList[], k = 60): Map<string, number> {
  const fused = new Map<string, number>();
  for (const list of lists) {
    const w = list.weight ?? 1;
    const seen = new Set<string>();
    let rank = 0;
    for (const id of list.ids) {
      if (seen.has(id)) continue;
      seen.add(id);
      rank++;
      fused.set(id, (fused.get(id) || 0) + w / (k + rank));
    }
  }
  return fused;
}

/** Normalizes a score map to [0, 1] by its maximum (safe loop). */
export function normalizeScores(scores: Map<string, number>): Map<string, number> {
  const max = safeMax(scores.values(), 0);
  const out = new Map<string, number>();
  for (const [id, s] of scores) out.set(id, max > 0 ? Math.max(0, s) / max : 0);
  return out;
}
