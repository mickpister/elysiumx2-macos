export interface NumberHit {
  value: number;
  text: string;
  unit: string;
  year: boolean;
  date: boolean;
}

export interface TimeFeatures {
  months: number[];
  weekdays: number[];
  years: number[];
  markers: string[];
  quarters: number[];
  month_days: Array<[number, number]>;
  has_time: boolean;
}

export interface Element {
  id: string;
  text: string;
  kind: string;
  source: string;
  roles: string[];
  parent: string | null;
  tokens: string[];
  terms: Set<string>;
  entities: Set<string>;
  numbers: NumberHit[];
  time: TimeFeatures;
  negated: boolean;
  candidate_index?: number;
  evidence_id?: string;
  field?: string;
}

export interface PairFeatures {
  correlation: number;
  disparity: number;
  conflict: number;
  tfidf_cosine: number;
  term_jaccard: number;
  entity_overlap: number;
  containment: number;
  shared_terms: string[];
  shared_entities: string[];
  negation_mismatch: boolean;
  numeric_conflicts: Array<Record<string, unknown>>;
  temporal_conflicts: Array<Record<string, unknown>>;
  antonyms: string[][];
  contradiction: boolean;
  contradiction_reasons: string[];
  differences: string[];
}

export type PairMap = Map<string, PairFeatures>;

export interface Assignment {
  cells: Map<string, number>;
  primary: [number, number];
  all: Map<string, number>;
}

export interface MicroScores {
  Feature: number;
  Function: number;
  Weight: number;
}

export interface GridCell {
  elements: string[];
  pairs: number;
  correlation: number;
  disparity: number;
  contradictions: number;
  mass: number;
  micro: MicroScores;
  cell: string;
  children?: Record<string, GridCell>;
}

export interface EvidenceItem {
  id: string;
  text: string;
  field: string;
  source: string;
  kind: string;
  supports: string[];
  contradicts: string[];
  date: string;
}

export function pairKey(a: string, b: string): string {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

export function cellKey(s: number, d: number): string {
  return `${s},${d}`;
}
