/**
 * BM25-compatible facade over the Phase 3 field-weighted BM25F index
 * (title, url/slug, headings/meta keywords, meta description, body).
 */
import { Bm25FIndex } from "./ir.js";
import type { CorpusDocument } from "./types.js";

export class Bm25Index extends Bm25FIndex {
  readonly b: number;

  constructor(k1 = 1.2, b = 0.75) {
    super(k1);
    this.b = b;
  }

  document(_id: string): CorpusDocument | undefined {
    return undefined;
  }
}
