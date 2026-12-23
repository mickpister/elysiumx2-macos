import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { contentTerms, tokenize } from "../engine/nlp.js";
import { dataDir, type FactStore } from "../protocol/facts.js";
import { mark } from "../trace.js";
import { PrefixTrie, NgramPredictor } from "./autocomplete.js";
import { CitationGraph } from "./authority.js";
import { Bm25Index } from "./bm25.js";
import { GopherDirectory } from "./gopher.js";
import { SemanticIndex } from "./semantic.js";
import { normalizeScores, reciprocalRankFusion } from "./ir.js";
import { mergeShardHits, partition, shardId, type ShardQueryResult } from "./shards.js";
import type { CorpusDocument, GopherNode, SearchHit } from "./types.js";

export interface FeedbackEvent {
  query: string;
  document_id: string;
  useful: boolean;
}

export class LocalSearchEngine {
  readonly bm25 = new Bm25Index();
  readonly semantic = new SemanticIndex();
  readonly trie = new PrefixTrie();
  readonly ngrams = new NgramPredictor();
  gopher: GopherDirectory;
  private docs = new Map<string, CorpusDocument>();
  private fieldPriors = new Map<string, number>();
  private feedback: FeedbackEvent[] = [];
  private authority = new Map<string, number>();
  private graph = new CitationGraph([]);
  factStore: FactStore | null = null;

  constructor(docs: CorpusDocument[], root: GopherNode) {
    this.gopher = new GopherDirectory(root, this.docs);
    for (const d of docs) this.upsert(d);
    this.recomputeAuthority();
  }

  static loadDefault(): LocalSearchEngine {
    const dir = dataDir();
    const corpus = JSON.parse(readFileSync(join(dir, "corpus.json"), "utf8")) as { documents: CorpusDocument[] };
    const gopher = JSON.parse(readFileSync(join(dir, "gopher.json"), "utf8")) as { root: GopherNode };
    return new LocalSearchEngine(corpus.documents, gopher.root);
  }

  upsert(doc: CorpusDocument): void {
    const stamped = { ...doc, indexed_at: doc.indexed_at || new Date().toISOString() };
    this.docs.set(stamped.id, stamped);
    this.bm25.add(stamped);
    this.semantic.add(stamped);
    this.trie.insert(stamped.title, 3);
    this.trie.insert(stamped.path.replace(/\//g, " "), 2);
    for (const word of stamped.title.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)) this.trie.insert(word, 2);
    for (const term of contentTerms(tokenize(stamped.title + " " + stamped.text))) this.trie.insert(term, 1);
    this.ngrams.observe(tokenize(stamped.title + " " + stamped.text));
  }

  setFactStore(store: FactStore): void {
    this.factStore = store;
  }

  expireStale(now = Date.now()): string[] {
    const removed: string[] = [];
    for (const doc of [...this.docs.values()]) {
      if (doc.expires_at && Date.parse(doc.expires_at) < now) {
        this.docs.delete(doc.id);
        this.bm25.remove(doc.id);
        this.semantic.remove(doc.id);
        removed.push(doc.id);
      }
    }
    if (removed.length) this.recomputeAuthority();
    mark("52", `expired ${removed.length} stale index entries`);
    return removed;
  }

  refresh(deltas: CorpusDocument[]): { upserted: number; expired: string[] } {
    for (const d of deltas) this.upsert(d);
    const expired = this.expireStale();
    this.recomputeAuthority();
    mark("52", `incremental refresh upserted ${deltas.length}, expired ${expired.length}`);
    return { upserted: deltas.length, expired };
  }

  private recomputeAuthority(): void {
    this.graph = new CitationGraph([...this.docs.values()]);
    this.authority = this.graph.scores();
  }

  citationGraph(): CitationGraph {
    return this.graph;
  }

  shards() {
    const shards = partition([...this.docs.values()]);
    mark("55", `index partitioned into ${shards.size} shards`);
    return shards;
  }

  fieldPrior(field: string): number {
    return this.fieldPriors.get(field) || 1;
  }

  feedbackLog(): FeedbackEvent[] {
    return [...this.feedback];
  }

  recordFeedback(event: FeedbackEvent): void {
    this.feedback.push(event);
    const doc = this.docs.get(event.document_id);
    if (!doc) return;
    const delta = event.useful ? 0.08 : -0.05;
    this.fieldPriors.set(doc.field, Math.max(0.1, (this.fieldPriors.get(doc.field) || 1) + delta));
    if (event.useful) {
      this.trie.insert(event.query, 2);
      this.ngrams.observe(tokenize(event.query + " " + doc.title));
    }
    mark("54", `feedback ${event.useful ? "useful" : "not useful"} on ${event.document_id}; field ${doc.field} prior ${this.fieldPrior(doc.field)}`);
  }

  autocomplete(prefix: string): { completions: string[]; expansions: string[]; gopher_path: string | null } {
    const completions = this.trie.complete(prefix, 8);
    const expansions = this.ngrams.expand(prefix);
    const route = this.gopher.route(prefix);
    mark("11", `completions ${completions.length}, expansions ${expansions.length}, gopher ${route?.path || "none"}`);
    return { completions, expansions, gopher_path: route?.path || null };
  }

  expandQuery(query: string): string {
    const ac = this.autocomplete(query);
    const extra = [...ac.completions, ...ac.expansions]
      .flatMap((p) => tokenize(p))
      .filter((t) => t.length > 2 && !query.toLowerCase().includes(t));
    const path = ac.gopher_path ? ac.gopher_path.replace(/\//g, " ") : "";
    return [query, ...extra.slice(0, 4), path].join(" ").replace(/\s+/g, " ").trim();
  }

  search(query: string, limit = 10): SearchHit[] {
    return this.searchShards(query, limit).hits;
  }

  searchShards(query: string, limit = 10): { hits: SearchHit[]; shards: ShardQueryResult[] } {
    const shards = partition([...this.docs.values()]);
    const shardResults: ShardQueryResult[] = [];
    for (const [shard, docs] of shards) {
      const ids = new Set(docs.map((d) => d.id));
      const hits = this.rankWithin(query, ids, Math.max(limit, 8));
      shardResults.push({ shard, hits, top_score: hits[0]?.hybrid || 0 });
    }
    const merged = mergeShardHits(shardResults, limit);
    mark("22", `hybrid retrieval returned ${merged.length} hits across ${shardResults.length} shards`);
    mark("55", `fan-out searched ${shardResults.length} shards and merged ${merged.length} hits`);
    mark("33", `authority graph scored ${this.authority.size} documents`);
    return { hits: merged, shards: shardResults };
  }

  private rankWithin(query: string, allowed: Set<string>, limit: number): SearchHit[] {
    const cap = Math.max(limit * 2, 120);
    const bm = this.bm25.search(query, cap).filter((x) => allowed.has(x.id));
    const sem = this.semantic.search(query, cap).filter((x) => allowed.has(x.id));
    const bmMax = bm[0]?.score || 1;
    const ids = new Set([...bm.map((x) => x.id), ...sem.map((x) => x.id)]);
    const bmMap = new Map(bm.map((x) => [x.id, x.score]));
    const semMap = new Map(sem.map((x) => [x.id, x.score]));
    // Phase 3: Reciprocal Rank Fusion of BM25F, semantic similarity and normalized PageRank authority.
    const authOf = (id: string) => this.authority.get(id) || this.docs.get(id)?.authority || 0.5;
    const byScoreDesc = (m: Map<string, number>) =>
      [...ids].filter((id) => (m.get(id) || 0) > 0).sort((a, b) => (m.get(b) || 0) - (m.get(a) || 0) || a.localeCompare(b));
    const authMap = new Map([...ids].map((id) => [id, authOf(id)]));
    const fused = normalizeScores(
      reciprocalRankFusion([
        { name: "bm25f", weight: 1.0, ids: byScoreDesc(bmMap) },
        { name: "semantic", weight: 0.8, ids: byScoreDesc(semMap) },
        { name: "pagerank", weight: 0.35, ids: [...ids].sort((a, b) => (authMap.get(b) || 0) - (authMap.get(a) || 0) || a.localeCompare(b)) },
      ]),
    );
    const hits: SearchHit[] = [];
    for (const id of ids) {
      const doc = this.docs.get(id);
      if (!doc) continue;
      const bm25 = (bmMap.get(id) || 0) / bmMax;
      const semantic = semMap.get(id) || 0;
      const authority = authOf(id);
      const prior = this.fieldPriors.get(doc.field) || 1;
      const hybrid = (fused.get(id) || 0) * prior;
      hits.push({
        id,
        title: doc.title,
        path: doc.path,
        url: doc.url,
        field: doc.field,
        source: doc.source,
        snippet: predictiveSnippet(doc.text, query),
        bm25: round(bm25),
        semantic: round(semantic),
        hybrid: round(hybrid),
        authority: round(authority),
        shard: shardId(doc),
      });
    }
    return hits.sort((a, b) => b.hybrid - a.hybrid || a.id.localeCompare(b.id)).slice(0, limit);
  }

  document(id: string): CorpusDocument | undefined {
    return this.docs.get(id);
  }

  documents(): CorpusDocument[] {
    return [...this.docs.values()];
  }
}

export function predictiveSnippet(text: string, query: string): string {
  const terms = [...contentTerms(tokenize(query))];
  const sentences = text.split(/(?<=[.!?])\s+/);
  const ranked = sentences
    .map((s) => ({ s, n: terms.filter((t) => s.toLowerCase().includes(t)).length }))
    .sort((a, b) => b.n - a.n || a.s.length - b.s.length);
  const best = ranked[0]?.s || text;
  const missing = terms.filter((t) => !best.toLowerCase().includes(t)).slice(0, 3);
  const hint = missing.length ? ` Next terms: ${missing.join(", ")}.` : "";
  return (best + hint).slice(0, 280);
}

function round(n: number): number {
  return Math.round(n * 10000) / 10000;
}

export function corpusExists(): boolean {
  return existsSync(join(dataDir(), "corpus.json"));
}
