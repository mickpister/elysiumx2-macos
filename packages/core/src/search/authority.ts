import type { CorpusDocument } from "./types.js";
import { safeMax } from "./ir.js";

export interface CitationEdge {
  from: string;
  to: string;
}

export interface ProvenancePath {
  document_id: string;
  source: string;
  path: string[];
  independent_sources: string[];
}

export class CitationGraph {
  readonly nodes: CorpusDocument[];
  readonly edges: CitationEdge[];
  private incoming = new Map<string, string[]>();
  private outgoing = new Map<string, string[]>();

  constructor(docs: CorpusDocument[]) {
    this.nodes = docs;
    this.edges = [];
    for (const d of docs) {
      this.incoming.set(d.id, []);
      this.outgoing.set(d.id, []);
    }
    for (const d of docs) {
      for (const cited of d.citations || []) {
        if (!this.incoming.has(cited)) continue;
        this.edges.push({ from: d.id, to: cited });
        this.outgoing.get(d.id)!.push(cited);
        this.incoming.get(cited)!.push(d.id);
      }
    }
  }

  pagerank(iterations = 20, damping = 0.85): Map<string, number> {
    const n = this.nodes.length || 1;
    let rank = new Map(this.nodes.map((d) => [d.id, 1 / n]));
    for (let i = 0; i < iterations; i++) {
      const next = new Map<string, number>();
      let dangling = 0;
      for (const d of this.nodes) {
        if (!(this.outgoing.get(d.id) || []).length) dangling += rank.get(d.id) || 0;
      }
      for (const d of this.nodes) {
        let sum = 0;
        for (const src of this.incoming.get(d.id) || []) {
          const outDeg = (this.outgoing.get(src) || []).length || 1;
          sum += (rank.get(src) || 0) / outDeg;
        }
        const prior = d.authority || 0.5;
        next.set(d.id, (1 - damping) * prior + damping * (sum + dangling / n));
      }
      const total = [...next.values()].reduce((a, b) => a + b, 0) || 1;
      rank = new Map([...next].map(([id, v]) => [id, v / total]));
    }
    return rank;
  }

  provenance(documentId: string, maxDepth = 4): ProvenancePath | null {
    const doc = this.nodes.find((d) => d.id === documentId);
    if (!doc) return null;
    const path: string[] = [documentId];
    const sources = new Set<string>([doc.source]);
    const walk = (id: string, depth: number) => {
      if (depth >= maxDepth) return;
      for (const cited of this.outgoing.get(id) || []) {
        if (path.includes(cited)) continue;
        path.push(cited);
        const citedDoc = this.nodes.find((d) => d.id === cited);
        if (citedDoc) sources.add(citedDoc.source);
        walk(cited, depth + 1);
      }
    };
    walk(documentId, 0);
    return {
      document_id: documentId,
      source: doc.source,
      path,
      independent_sources: [...sources].sort(),
    };
  }

  independent(a: string, b: string): boolean {
    const citesAB = (this.outgoing.get(a) || []).includes(b) || (this.outgoing.get(b) || []).includes(a);
    const docA = this.nodes.find((d) => d.id === a);
    const docB = this.nodes.find((d) => d.id === b);
    if (!docA || !docB) return false;
    return !citesAB && docA.source !== docB.source;
  }

  scores(): Map<string, number> {
    const pr = this.pagerank();
    const maxPr = Math.max(1e-9, safeMax(pr.values(), 0));
    const out = new Map<string, number>();
    for (const d of this.nodes) {
      const cite = (this.incoming.get(d.id) || []).length;
      const citeNorm = cite / Math.max(1, safeMax(this.nodes.map((n) => (this.incoming.get(n.id) || []).length), 1));
      const blended = Math.min(1, 0.45 * (d.authority || 0.5) + 0.35 * ((pr.get(d.id) || 0) / maxPr) + 0.2 * citeNorm);
      out.set(d.id, blended);
    }
    return out;
  }
}

export function authorityScores(docs: CorpusDocument[]): Map<string, number> {
  return new CitationGraph(docs).scores();
}

export function provenanceGraph(docs: CorpusDocument[]) {
  const graph = new CitationGraph(docs);
  return {
    nodes: docs.map((d) => d.id),
    edges: graph.edges,
    scores: Object.fromEntries(graph.scores()),
    provenance: docs.map((d) => graph.provenance(d.id)).filter(Boolean),
  };
}
