/**
 * 100%-Local Real-Time Predictive Text & Auto-Refining Omnibox engine.
 *
 * PrefixTrie + bigram/trigram phrase completion + fuzzy prefix matching over:
 *   - harvested metadata keywords, titles, h1/h2 headings and correlated keyphrases
 *     (local sharded .json.gz Organic index + keyword-correlation-ledger.json.gz)
 *   - non-private search history and visited URLs/domains
 *   - high-signal query-refinement completions
 *
 * Strictly local: this module performs ZERO network calls. Private Mode queries are never
 * recorded into the trie or persisted.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { atomicWriteFileSync, canonicalizeUrl, normalizedHost } from "./organic-utils.js";
import { getOrganicIndex, type OrganicIndex } from "./organic.js";
import { getKeywordCorrelationLedger, normalizeKeyword, type KeywordCorrelationLedger } from "./metadata-correlation.js";

export type PredictiveType = "query" | "url" | "metadata";

export interface PredictiveSuggestion {
  text: string;
  inlineSuffix: string;
  type: PredictiveType;
  score: number;
  sourceDomain?: string;
}

export interface PredictiveResult {
  input: string;
  suggestions: PredictiveSuggestion[];
  ghost: string;
  inlineSuffix: string;
  elapsedMs: number;
  localOnly: true;
  networkCalls: 0;
}

type Source = "history" | "visit" | "metadata" | "correlation" | "corpus";

const SOURCE_WEIGHT: Record<Source, number> = {
  history: 3.0,
  visit: 2.2,
  metadata: 1.8,
  correlation: 1.6,
  corpus: 1.0,
};

interface PhraseEntry {
  text: string;
  display: string;
  type: PredictiveType;
  weight: number;
  source: Source;
  domain?: string;
}

interface PTrieNode {
  children: Map<string, PTrieNode>;
  entries: Set<string>;
}

const MAX_HISTORY = 2000;

function normPhrase(s: string): string {
  return s.toLowerCase().normalize("NFKC").replace(/\s+/g, " ").trim();
}

function editDistanceAtMostOne(a: string, b: string): boolean {
  if (a === b) return true;
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  let j = 0;
  let edits = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      i++;
      j++;
      continue;
    }
    if (++edits > 1) return false;
    if (a.length > b.length) i++;
    else if (b.length > a.length) j++;
    else {
      // transposition counts as one edit
      if (i + 1 < a.length && j + 1 < b.length && a[i] === b[j + 1] && a[i + 1] === b[j]) {
        i += 2;
        j += 2;
      } else {
        i++;
        j++;
      }
    }
  }
  if (i < a.length || j < b.length) edits++;
  return edits <= 1;
}

export class PredictiveTextEngine {
  private root: PTrieNode = { children: new Map(), entries: new Set() };
  private phrases = new Map<string, PhraseEntry>();
  private wordIndex = new Map<string, Set<string>>();
  private bigrams = new Map<string, Map<string, number>>();
  private trigrams = new Map<string, Map<string, number>>();
  private history: Array<{ q: string; count: number; at: string }> = [];
  private historyPath: string | null = null;
  private historyLoaded = false;
  private builtSignature = "";

  get size(): number {
    return this.phrases.size;
  }

  clear(): void {
    this.root = { children: new Map(), entries: new Set() };
    this.phrases.clear();
    this.wordIndex.clear();
    this.bigrams.clear();
    this.trigrams.clear();
    this.builtSignature = "";
  }

  private insertTrie(key: string, id: string): void {
    let node = this.root;
    node.entries.add(id);
    for (const ch of key) {
      let next = node.children.get(ch);
      if (!next) {
        next = { children: new Map(), entries: new Set() };
        node.children.set(ch, next);
      }
      node = next;
      node.entries.add(id);
    }
  }

  private nodeFor(prefix: string): PTrieNode | null {
    let node = this.root;
    for (const ch of prefix) {
      const next = node.children.get(ch);
      if (!next) return null;
      node = next;
    }
    return node;
  }

  addPhrase(display: string, opts: { weight?: number; source?: Source; type?: PredictiveType; domain?: string } = {}): void {
    const text = normPhrase(display);
    if (!text || text.length < 2 || text.length > 120) return;
    if (/^(javascript|data|file|vbscript):/i.test(text)) return;
    const source = opts.source || "corpus";
    const weight = (opts.weight ?? 1) * SOURCE_WEIGHT[source];
    const prev = this.phrases.get(text);
    if (prev) {
      prev.weight += weight;
      if (SOURCE_WEIGHT[source] > SOURCE_WEIGHT[prev.source]) prev.source = source;
      if (opts.type === "url") prev.type = "url";
      if (opts.domain && !prev.domain) prev.domain = opts.domain;
      return;
    }
    const entry: PhraseEntry = {
      text,
      display: display.trim().replace(/\s+/g, " "),
      type: opts.type || (source === "metadata" || source === "correlation" ? "metadata" : "query"),
      weight,
      source,
      domain: opts.domain,
    };
    this.phrases.set(text, entry);
    this.insertTrie(text, text);
    const words = text.split(" ");
    // Word-boundary prefixes: index each word start so "money" completes "how to make money".
    for (let i = 1; i < words.length; i++) {
      const suffix = words.slice(i).join(" ");
      if (suffix.length >= 2) this.insertTrie(suffix, text);
    }
    for (const w of new Set(words)) {
      if (w.length < 2) continue;
      let set = this.wordIndex.get(w);
      if (!set) {
        set = new Set();
        this.wordIndex.set(w, set);
      }
      set.add(text);
    }
    for (let i = 0; i < words.length - 1; i++) {
      let m = this.bigrams.get(words[i]);
      if (!m) {
        m = new Map();
        this.bigrams.set(words[i], m);
      }
      m.set(words[i + 1], (m.get(words[i + 1]) || 0) + 1);
      if (i < words.length - 2) {
        const key = words[i] + " " + words[i + 1];
        let t = this.trigrams.get(key);
        if (!t) {
          t = new Map();
          this.trigrams.set(key, t);
        }
        t.set(words[i + 2], (t.get(words[i + 2]) || 0) + 1);
      }
    }
  }

  // ---- Non-private search history -------------------------------------------------
  configureHistoryPath(path: string): void {
    this.historyPath = path;
    this.historyLoaded = false;
    this.history = [];
  }

  private loadHistory(): void {
    if (this.historyLoaded) return;
    this.historyLoaded = true;
    if (!this.historyPath) return;
    try {
      if (!existsSync(this.historyPath)) return;
      const arr = JSON.parse(gunzipSync(readFileSync(this.historyPath)).toString("utf8")) as Array<{ q: string; count: number; at: string }>;
      if (Array.isArray(arr)) this.history = arr.filter((h) => h && typeof h.q === "string").slice(-MAX_HISTORY);
    } catch {
      /* ignore corrupt history */
    }
  }

  private saveHistory(): void {
    if (!this.historyPath) return;
    try {
      atomicWriteFileSync(this.historyPath, gzipSync(Buffer.from(JSON.stringify(this.history.slice(-MAX_HISTORY)), "utf8"), { level: 6 }));
    } catch {
      /* ignore */
    }
  }

  /** Records a submitted non-private search query. Private Mode never records or persists. */
  recordQuery(query: string, isPrivate = false): boolean {
    if (isPrivate) return false;
    const q = normPhrase(query);
    if (!q || q.length < 2 || /^(https?|gopher|elysium):\/\//.test(q)) return false;
    this.loadHistory();
    const prev = this.history.find((h) => h.q === q);
    if (prev) {
      prev.count++;
      prev.at = new Date().toISOString();
    } else {
      this.history.push({ q, count: 1, at: new Date().toISOString() });
    }
    if (this.history.length > MAX_HISTORY) this.history = this.history.slice(-MAX_HISTORY);
    this.addPhrase(q, { source: "history", weight: 1 + Math.log2((prev?.count || 1) + 1), type: "query" });
    this.saveHistory();
    return true;
  }

  historyQueries(): string[] {
    this.loadHistory();
    return this.history.map((h) => h.q);
  }

  /** Rebuilds the corpus portion from the local index + correlation ledger + history. */
  rebuildFromLocalSources(index: OrganicIndex, ledger: KeywordCorrelationLedger): void {
    this.loadHistory();
    const docs = index.getAll();
    const signature = `${index.path}|${docs.length}|${ledger.size}|${this.history.length}`;
    if (signature === this.builtSignature) return;
    this.clear();
    for (const h of this.history) this.addPhrase(h.q, { source: "history", weight: 1 + Math.log2(h.count + 1), type: "query" });
    for (const d of docs) {
      const host = normalizedHost(d.url);
      const visited = d.source === "visited-organic";
      const harvested = d.source === "harvested-metadata";
      const src: Source = visited ? "visit" : harvested ? "metadata" : "corpus";
      if (d.title) {
        const cleanTitle = d.title.replace(/\s+[|\-–—:]\s+[^|\-–—:]{2,40}$/, "").trim() || d.title;
        this.addPhrase(cleanTitle, { source: src, weight: 1.4, domain: host, type: harvested ? "metadata" : "query" });
      }
      for (const h of (d.headings || []).slice(0, 6)) this.addPhrase(h, { source: harvested ? "metadata" : src, weight: 0.9, domain: host });
      for (const k of (d.metaKeywords || []).slice(0, 8)) this.addPhrase(k, { source: "metadata", weight: 1.0, domain: host, type: "metadata" });
      for (const k of (d.keyphrases || []).slice(0, 6)) this.addPhrase(k, { source: "metadata", weight: 0.8, domain: host, type: "metadata" });
      if (host && /^https?:\/\//i.test(d.url)) {
        let path = "";
        try {
          path = new URL(d.url).pathname.replace(/\/$/, "");
        } catch {
          /* ignore */
        }
        this.addPhrase(host + path, { source: visited ? "visit" : "corpus", weight: visited ? 1.6 : 0.7, type: "url", domain: host });
        this.addPhrase(host, { source: visited ? "visit" : "corpus", weight: visited ? 1.4 : 0.6, type: "url", domain: host });
      }
    }
    for (const e of ledger.entries()) {
      this.addPhrase(e.keyword, { source: "correlation", weight: 1 + Math.log2(e.hits + 1), type: "metadata" });
      const topCo = Object.entries(e.coTerms)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3);
      // Only offer co-term refinements that read as natural phrases: "<keyword> <co-term>" is kept
      // when the co-term is a content word not already contained in the keyword.
      for (const [co, strength] of topCo) {
        if (co.includes(" ") || e.keyword.includes(co) || co.length < 3 || strength < 1) continue;
        this.addPhrase(`${e.keyword} ${co}`, { source: "correlation", weight: 0.5, type: "metadata" });
      }
    }
    this.builtSignature = signature;
  }

  private scoreEntry(entry: PhraseEntry, matchQuality: number): number {
    return Math.round((entry.weight * matchQuality + Math.log2(entry.weight + 1) * 0.1) * 10000) / 10000;
  }

  /** Ranked local completions for the current omnibox input. */
  suggest(input: string, limit = 8): PredictiveResult {
    const started = performance.now();
    const raw = input ?? "";
    const q = normPhrase(raw);
    const result: PredictiveResult = {
      input: raw,
      suggestions: [],
      ghost: "",
      inlineSuffix: "",
      elapsedMs: 0,
      localOnly: true,
      networkCalls: 0,
    };
    if (!q || /^(javascript|data|file|vbscript):/i.test(q)) {
      result.elapsedMs = performance.now() - started;
      return result;
    }
    const scores = new Map<string, number>();
    const bump = (id: string, s: number) => scores.set(id, Math.max(scores.get(id) || 0, s));

    // URL-like input: prefer URL suggestions by host/path prefix.
    const urlLike = /^(https?:\/\/|www\.)/.test(q) || (/^[^\s]+\.[^\s]*$/.test(q) && !q.includes(" "));
    const urlKey = q.replace(/^https?:\/\//, "").replace(/^www\./, "");

    const prefixNode = this.nodeFor(urlLike ? urlKey : q);
    if (prefixNode) {
      for (const id of prefixNode.entries) {
        const e = this.phrases.get(id);
        if (!e) continue;
        const exactPrefix = e.text.startsWith(urlLike ? urlKey : q) || (urlLike && e.text.replace(/^www\./, "").startsWith(urlKey));
        const quality = exactPrefix ? 3.0 : 0.8;
        bump(id, this.scoreEntry(e, quality) + (urlLike && e.type === "url" ? 4 : 0));
      }
    }

    // Fuzzy prefix matching on the last token (typo tolerance, edit distance <= 1).
    const words = q.split(" ");
    const last = words[words.length - 1];
    const strongPrefixHits = [...scores.keys()].filter((id) => {
      const e = this.phrases.get(id);
      return Boolean(e && (e.text.startsWith(q) || e.text.split(" ").some((w) => w.startsWith(last))));
    }).length;
    if (last.length >= 3 && strongPrefixHits === 0) {
      let checked = 0;
      for (const w of this.wordIndex.keys()) {
        if (++checked > 20000) break;
        if (w === last || w.startsWith(last)) continue;
        if (w[0] !== last[0]) continue;
        // Typo tolerance compares against the word or its same-length prefix, and only for words of
        // comparable length so short inputs never fuzzy-match unrelated longer words.
        const sameLenPrefix = w.length > last.length ? w.slice(0, last.length) : w;
        if (Math.abs(sameLenPrefix.length - last.length) > 1) continue;
        if (w.length > last.length + 1) continue;
        if (!editDistanceAtMostOne(last, sameLenPrefix)) continue;
        for (const id of this.wordIndex.get(w) || []) {
          const e = this.phrases.get(id);
          if (e) bump(id, this.scoreEntry(e, 0.9));
        }
      }
    }

    // Bigram/trigram next-word phrase completion when the user finished a word (trailing space)
    // or to refine the finalized search term.
    const completedWords = /\s$/.test(raw) ? words : words.slice(0, -1);
    if (completedWords.length) {
      const lastDone = completedWords[completedWords.length - 1];
      const triKey = completedWords.length >= 2 ? completedWords[completedWords.length - 2] + " " + lastDone : "";
      const base = /\s$/.test(raw) ? q : words.slice(0, -1).join(" ");
      const partial = /\s$/.test(raw) ? "" : last;
      const candidates = new Map<string, number>();
      if (triKey) for (const [w, c] of this.trigrams.get(triKey) || []) candidates.set(w, (candidates.get(w) || 0) + c * 1.6);
      for (const [w, c] of this.bigrams.get(lastDone) || []) candidates.set(w, (candidates.get(w) || 0) + c);
      for (const [w, c] of candidates) {
        if (partial && !w.startsWith(partial)) continue;
        const phrase = `${base} ${w}`;
        const node = this.nodeFor(phrase);
        if (!node) continue;
        for (const id of node.entries) {
          const e = this.phrases.get(id);
          if (e && e.text.startsWith(phrase)) bump(id, this.scoreEntry(e, 2.0) + Math.log2(c + 1) * 0.3);
        }
      }
    }

    const typedLower = raw.toLowerCase();
    const ranked = [...scores.entries()]
      .map(([id, score]) => ({ e: this.phrases.get(id)!, score }))
      .filter((x) => x.e && x.e.text !== q)
      .sort((a, b) => b.score - a.score || a.e.text.length - b.e.text.length || a.e.text.localeCompare(b.e.text));

    const seen = new Set<string>();
    for (const { e, score } of ranked) {
      const text = e.type === "url" ? e.text : e.display;
      const key = normalizeKeyword(text);
      if (seen.has(key)) continue;
      seen.add(key);
      const lowerText = text.toLowerCase();
      const inlineSuffix = lowerText.startsWith(typedLower.trimStart()) && lowerText.length > typedLower.trimStart().length
        ? text.slice(typedLower.trimStart().length)
        : "";
      result.suggestions.push({
        text,
        inlineSuffix,
        type: e.type,
        score,
        ...(e.domain ? { sourceDomain: e.domain } : {}),
      });
      if (result.suggestions.length >= limit) break;
    }
    // Inline ghost auto-adjustment: best suggestion that extends exactly what the user typed.
    const ghostCandidate = result.suggestions.find((s) => s.inlineSuffix && s.type !== "url") || result.suggestions.find((s) => s.inlineSuffix);
    if (ghostCandidate) {
      result.inlineSuffix = ghostCandidate.inlineSuffix;
      result.ghost = raw + ghostCandidate.inlineSuffix;
    }
    result.elapsedMs = Math.round((performance.now() - started) * 1000) / 1000;
    return result;
  }
}

let sharedPredictive: PredictiveTextEngine | null = null;
let predictiveHistoryConfigured = false;

export function getPredictiveEngine(): PredictiveTextEngine {
  if (!sharedPredictive) sharedPredictive = new PredictiveTextEngine();
  const index = getOrganicIndex();
  if (!predictiveHistoryConfigured) {
    sharedPredictive.configureHistoryPath(join(dirname(index.path), "search-history.json.gz"));
    predictiveHistoryConfigured = true;
  }
  sharedPredictive.rebuildFromLocalSources(index, getKeywordCorrelationLedger());
  return sharedPredictive;
}

/** 100%-local omnibox prediction entry point (no network). */
export function predictOmnibox(input: string, limit = 8): PredictiveResult {
  return getPredictiveEngine().suggest(input, limit);
}

export function recordSearchQuery(query: string, isPrivate = false): boolean {
  if (isPrivate) return false;
  return getPredictiveEngine().recordQuery(query, false);
}

export { canonicalizeUrl as _canonicalizeForPredictive };
