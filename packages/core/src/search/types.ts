export interface CorpusDocument {
  id: string;
  title: string;
  path: string;
  url: string;
  field: string;
  source: string;
  authority: number;
  citations: string[];
  text: string;
  headings?: string[];
  meta_description?: string;
  meta_keywords?: string[];
  indexed_at?: string;
  expires_at?: string;
}

export interface SearchHit {
  id: string;
  title: string;
  path: string;
  url: string;
  field: string;
  source: string;
  snippet: string;
  bm25: number;
  semantic: number;
  hybrid: number;
  authority: number;
  shard: string;
}

export interface GopherNode {
  name: string;
  path: string;
  children?: GopherNode[];
  documents?: string[];
}
