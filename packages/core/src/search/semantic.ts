import { contentTerms, tokenize } from "../engine/nlp.js";
import type { CorpusDocument } from "./types.js";

/**
 * Incremental inverted TF-IDF semantic index.
 * add/remove update document-frequency counts incrementally (O(doc terms)); document
 * vectors are normalized lazily against the current df at query time and cached per
 * df-epoch, eliminating the previous O(N^2) full-corpus rebuild on every insert.
 */
export class SemanticIndex {
  private docs = new Map<string, CorpusDocument>();
  private termCounts = new Map<string, Map<string, number>>();
  private postings = new Map<string, Set<string>>();
  private df = new Map<string, number>();
  private cache = new Map<string, { epoch: number; vec: Record<string, number> }>();
  private epoch = 0;
  rebuildCount = 0;

  clear(): void {
    this.docs.clear();
    this.termCounts.clear();
    this.postings.clear();
    this.df.clear();
    this.cache.clear();
    this.epoch++;
  }

  size(): number {
    return this.docs.size;
  }

  add(doc: CorpusDocument): void {
    if (this.docs.has(doc.id)) this.remove(doc.id);
    const terms = [...contentTerms(tokenize(doc.title + " " + (doc.meta_description || "") + " " + (doc.headings || []).join(" ") + " " + doc.text))];
    const tf = new Map<string, number>();
    for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
    this.docs.set(doc.id, doc);
    this.termCounts.set(doc.id, tf);
    for (const t of tf.keys()) {
      this.df.set(t, (this.df.get(t) || 0) + 1);
      let p = this.postings.get(t);
      if (!p) {
        p = new Set();
        this.postings.set(t, p);
      }
      p.add(doc.id);
    }
    this.epoch++;
  }

  remove(id: string): void {
    const tf = this.termCounts.get(id);
    if (!tf) return;
    for (const t of tf.keys()) {
      const next = (this.df.get(t) || 1) - 1;
      if (next <= 0) this.df.delete(t);
      else this.df.set(t, next);
      const p = this.postings.get(t);
      if (p) {
        p.delete(id);
        if (p.size === 0) this.postings.delete(t);
      }
    }
    this.termCounts.delete(id);
    this.docs.delete(id);
    this.cache.delete(id);
    this.epoch++;
  }

  private weight(count: number, term: string, n: number): number {
    return (1 + Math.log(count)) * (Math.log((1 + n) / (1 + (this.df.get(term) || 0))) + 1);
  }

  private docVector(id: string): Record<string, number> {
    const cached = this.cache.get(id);
    if (cached && cached.epoch === this.epoch) return cached.vec;
    const tf = this.termCounts.get(id);
    if (!tf) return {};
    const n = this.docs.size || 1;
    const v: Record<string, number> = {};
    let sq = 0;
    for (const [t, c] of tf) {
      const w = this.weight(c, t, n);
      v[t] = w;
      sq += w * w;
    }
    const norm = Math.sqrt(sq) || 1;
    for (const t of Object.keys(v)) v[t] = v[t] / norm;
    this.cache.set(id, { epoch: this.epoch, vec: v });
    return v;
  }

  vectorize(text: string): Record<string, number> {
    const terms = [...contentTerms(tokenize(text))];
    const n = this.docs.size || 1;
    const tf = new Map<string, number>();
    for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
    const v: Record<string, number> = {};
    let sq = 0;
    for (const [t, c] of tf) {
      const w = this.weight(c, t, n);
      v[t] = w;
      sq += w * w;
    }
    const norm = Math.sqrt(sq) || 1;
    for (const t of Object.keys(v)) v[t] = v[t] / norm;
    return v;
  }

  cosine(a: Record<string, number>, b: Record<string, number>): number {
    let s = 0;
    const [small, large] = Object.keys(a).length < Object.keys(b).length ? [a, b] : [b, a];
    for (const [t, x] of Object.entries(small)) s += x * (large[t] || 0);
    return Math.max(0, s);
  }

  search(query: string, limit = 12): Array<{ id: string; score: number }> {
    const q = this.vectorize(query);
    // Candidate generation via inverted postings: only docs sharing a query term are scored.
    const candidates = new Set<string>();
    for (const t of Object.keys(q)) {
      const p = this.postings.get(t);
      if (p) for (const id of p) candidates.add(id);
    }
    const out: Array<{ id: string; score: number }> = [];
    for (const id of candidates) {
      const score = this.cosine(q, this.docVector(id));
      if (score > 0) out.push({ id, score });
    }
    return out.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).slice(0, limit);
  }
}

export function hybridFuse(bm25: number, semantic: number, authority: number, alpha = 0.55): number {
  const bm = bm25 / (1 + bm25);
  return alpha * bm + (1 - alpha) * semantic + 0.08 * authority;
}
