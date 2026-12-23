/**
 * Web-to-Organic Metadata Harvesting & Keyword Correlation.
 *
 * Whenever Web Compare (compareExternalWeb) or an open-web Organic crawl returns external web URLs,
 * their structured page metadata (title, meta description, og:title, og:description, meta keywords,
 * h1/h2 headings, canonical URL, domain, top keyphrases) is harvested statelessly and cookie-free
 * (2.5 s per-host timeout, 256 KB byte cap) and persisted into:
 *   - the compressed 16-shard .json.gz local Organic index (harvested metadata documents), and
 *   - keyword-correlation-ledger.json.gz (atomic writes, LRU/quality bounded), mapping normalized
 *     keywords/phrases <-> correlated URLs, co-occurring terms, domains and affinity scores.
 *
 * Strict Private Mode firewall: when Private Mode is active nothing is written to disk and nothing
 * is merged into the shared in-memory index or ledger.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import {
  atomicWriteFileSync,
  canonicalizeUrl,

  normalizedHost,
  sanitizeExternalUrl,
} from "./organic-utils.js";
import {
  decodeHtmlEntities,
  isForbiddenScraperUrl,
  defaultOrganicHttpsFetcher,
  getOrganicIndex,
  sanitizeText,
  type OrganicDocument,
  type OrganicHttpsFetcher,
  type OrganicIndex,
} from "./organic.js";

export const METADATA_FETCH_TIMEOUT_MS = 2500;
export const METADATA_MAX_BYTES = 256 * 1024;
export const METADATA_MAX_URLS_PER_HARVEST = 12;
export const METADATA_HARVEST_CONCURRENCY = 6;
const MAX_LEDGER_KEYWORDS = 6000;
const MAX_URLS_PER_KEYWORD = 40;
const MAX_COTERMS_PER_KEYWORD = 24;
const MAX_DOMAINS_PER_KEYWORD = 16;

export interface HarvestedMetadata {
  url: string;
  canonicalUrl: string;
  domain: string;
  title: string;
  metaDescription: string;
  ogTitle: string;
  ogDescription: string;
  metaKeywords: string[];
  headings: string[];
  keyphrases: string[];
  harvestedAt: string;
  origin: string;
}

export interface CorrelationUrlRef {
  url: string;
  domain: string;
  affinity: number;
  hits: number;
  lastSeen: string;
}

export interface KeywordCorrelationEntry {
  keyword: string;
  hits: number;
  lastSeen: string;
  urls: CorrelationUrlRef[];
  coTerms: Record<string, number>;
  domains: Record<string, number>;
}

export interface KeywordCorrelationLedgerData {
  version: number;
  updatedAt: string;
  keywords: Record<string, KeywordCorrelationEntry>;
}

export interface CorrelationLookup {
  query: string;
  matchedKeywords: string[];
  relatedKeywords: string[];
  correlatedUrls: Array<{ url: string; domain: string; score: number }>;
  correlatedDomains: Array<{ domain: string; score: number }>;
}

const CORRELATION_STOP = new Set(
  "a an the and or but of to in on at for from by with without about into over after is are was were be been being it its this that these those as if then than so such can could should would will just do does did how what when where who why which you your we our they their i me my he she his her not no yes www com org net http https html htm php asp aspx index home page".split(
    /\s+/,
  ),
);

export function normalizeKeyword(raw: string): string {
  return raw
    .toLowerCase()
    .normalize("NFKC")
    .replace(/[^\p{L}\p{N}\s'-]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function keywordTokens(text: string): string[] {
  return normalizeKeyword(text)
    .split(" ")
    .map((t) => t.replace(/^['-]+|['-]+$/g, ""))
    .filter((t) => t.length >= 2 && !CORRELATION_STOP.has(t) && !/^\d{1,2}$/.test(t));
}

/** Normalized unigram + bigram + full-phrase keywords for a query or phrase. */
export function correlationKeywords(text: string, maxKeywords = 24): string[] {
  const toks = keywordTokens(text);
  const out: string[] = [];
  const seen = new Set<string>();
  const push = (k: string) => {
    if (k && !seen.has(k)) {
      seen.add(k);
      out.push(k);
    }
  };
  if (toks.length >= 2 && toks.length <= 6) push(toks.join(" "));
  for (const t of toks) push(t);
  for (let i = 0; i < toks.length - 1; i++) push(toks[i] + " " + toks[i + 1]);
  return out.slice(0, maxKeywords);
}

function metaContent(html: string, attr: "name" | "property", value: string): string {
  const esc = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re1 = new RegExp("<meta\\b[^>]*" + attr + "=[\"']" + esc + "[\"'][^>]*content=[\"']([\\s\\S]*?)[\"'][^>]*>", "i");
  const re2 = new RegExp("<meta\\b[^>]*content=[\"']([\\s\\S]*?)[\"'][^>]*" + attr + "=[\"']" + esc + "[\"'][^>]*>", "i");
  const m = html.match(re1) || html.match(re2);
  return m ? sanitizeText(decodeHtmlEntities(m[1]), 400) : "";
}

/** Extracts top keyphrases (frequent content unigrams + bigrams) from metadata text. */
export function extractKeyphrases(texts: string[], limit = 12): string[] {
  const counts = new Map<string, number>();
  for (const text of texts) {
    const toks = keywordTokens(text || "");
    for (const t of toks) counts.set(t, (counts.get(t) || 0) + 1);
    for (let i = 0; i < toks.length - 1; i++) {
      const bg = toks[i] + " " + toks[i + 1];
      counts.set(bg, (counts.get(bg) || 0) + 1.5);
    }
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([k]) => k);
}

/** Parses structured page metadata from HTML (bounded to METADATA_MAX_BYTES). */
export function extractHarvestedMetadata(htmlRaw: string, url: string, origin = "web-compare"): HarvestedMetadata | null {
  const html = htmlRaw.length > METADATA_MAX_BYTES ? htmlRaw.slice(0, METADATA_MAX_BYTES) : htmlRaw;
  const safeUrl = canonicalizeUrl(sanitizeExternalUrl(url) || "");
  if (!safeUrl || !/^https?:\/\//i.test(safeUrl) || isForbiddenScraperUrl(safeUrl)) return null;
  const titleTag = sanitizeText(html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i)?.[1] || "", 200);
  const metaDescription = metaContent(html, "name", "description");
  const ogTitle = metaContent(html, "property", "og:title") || metaContent(html, "name", "og:title");
  const ogDescription = metaContent(html, "property", "og:description") || metaContent(html, "name", "og:description");
  const metaKeywords = metaContent(html, "name", "keywords")
    .split(/[,;|]/)
    .map((k) => normalizeKeyword(k))
    .filter((k) => k.length >= 2 && k.length <= 60)
    .slice(0, 15);
  const headings = [...html.matchAll(/<h([12])\b[^>]*>([\s\S]*?)<\/h\1>/gi)]
    .map((m) => sanitizeText(m[2], 140))
    .filter((h) => h.length >= 3)
    .slice(0, 12);
  let canonicalUrl = safeUrl;
  const canonMatch =
    html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["'][^>]*>/i) ||
    html.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']canonical["'][^>]*>/i);
  if (canonMatch?.[1]) {
    try {
      const resolved = canonicalizeUrl(new URL(canonMatch[1].trim(), safeUrl).toString());
      if (resolved && /^https?:\/\//i.test(resolved) && !isForbiddenScraperUrl(resolved)) {
        // Only accept same-site canonicals to avoid cross-domain canonical hijacking.
        const a = normalizedHost(resolved);
        const b = normalizedHost(safeUrl);
        if (a && b && (a === b || a.endsWith("." + b) || b.endsWith("." + a))) canonicalUrl = resolved;
      }
    } catch {
      /* ignore */
    }
  }
  const title = titleTag || ogTitle;
  if (!title && !metaDescription && !ogDescription && headings.length === 0) return null;
  const keyphrases = extractKeyphrases([title, ogTitle, metaDescription, ogDescription, ...headings, metaKeywords.join(" ")]);
  return {
    url: safeUrl,
    canonicalUrl,
    domain: normalizedHost(canonicalUrl) || normalizedHost(safeUrl),
    title,
    metaDescription,
    ogTitle,
    ogDescription,
    metaKeywords,
    headings,
    keyphrases,
    harvestedAt: new Date().toISOString(),
    origin,
  };
}

/** Builds harvested metadata from an already-crawled Organic document (no extra network). */
export function metadataFromOrganicDocument(doc: OrganicDocument, origin = "organic-crawl"): HarvestedMetadata | null {
  const url = canonicalizeUrl(doc.canonicalUrl || doc.url);
  if (!url || !/^https?:\/\//i.test(url) || isForbiddenScraperUrl(url)) return null;
  const headings = (doc.headings || []).slice(0, 12);
  const metaDescription = doc.snippet || "";
  const metaKeywords = (doc.metaKeywords || []).slice(0, 15);
  if (!doc.title) return null;
  return {
    url,
    canonicalUrl: url,
    domain: normalizedHost(url),
    title: doc.title,
    metaDescription,
    ogTitle: doc.ogTitle || "",
    ogDescription: doc.ogDescription || "",
    metaKeywords,
    headings,
    keyphrases: extractKeyphrases([doc.title, metaDescription, ...headings, metaKeywords.join(" "), (doc.text || "").slice(0, 600)]),
    harvestedAt: new Date().toISOString(),
    origin,
  };
}

export function harvestedMetadataToOrganicDocument(meta: HarvestedMetadata): OrganicDocument {
  const text = [meta.metaDescription, meta.ogDescription, ...meta.headings, meta.metaKeywords.join(", "), meta.keyphrases.join(" ")]
    .filter(Boolean)
    .join(" ")
    .slice(0, 1800);
  return {
    id: "meta-" + Buffer.from(meta.canonicalUrl).toString("base64url").slice(0, 24),
    url: meta.canonicalUrl,
    title: meta.title || meta.ogTitle || meta.canonicalUrl,
    snippet: (meta.metaDescription || meta.ogDescription || meta.headings[0] || meta.title).slice(0, 240),
    text: text || meta.title,
    outLinks: [],
    headings: meta.headings,
    canonicalUrl: meta.canonicalUrl,
    protocol: "https",
    source: "harvested-metadata",
    field: "web",
    crawledAt: meta.harvestedAt,
    metaDescription: meta.metaDescription,
    ogTitle: meta.ogTitle,
    ogDescription: meta.ogDescription,
    metaKeywords: meta.metaKeywords,
    keyphrases: meta.keyphrases,
  };
}

function trimRecord(rec: Record<string, number>, max: number): Record<string, number> {
  const entries = Object.entries(rec);
  if (entries.length <= max) return rec;
  return Object.fromEntries(entries.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, max));
}

/**
 * Compressed keyword-correlation ledger (keyword-correlation-ledger.json.gz).
 * Atomic writes, LRU + quality bounded.
 */
export class KeywordCorrelationLedger {
  readonly path: string;
  private keywords = new Map<string, KeywordCorrelationEntry>();
  private loaded = false;
  diskWrites = 0;

  constructor(filePath: string) {
    this.path = filePath;
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    try {
      if (!existsSync(this.path)) return;
      const parsed = JSON.parse(gunzipSync(readFileSync(this.path)).toString("utf8")) as Partial<KeywordCorrelationLedgerData>;
      if (!parsed || typeof parsed.keywords !== "object" || !parsed.keywords) return;
      for (const [k, e] of Object.entries(parsed.keywords)) {
        if (!e || typeof e !== "object" || !Array.isArray(e.urls)) continue;
        this.keywords.set(k, {
          keyword: k,
          hits: Number.isFinite(e.hits) ? e.hits : 1,
          lastSeen: typeof e.lastSeen === "string" ? e.lastSeen : new Date().toISOString(),
          urls: e.urls.filter((u) => u && typeof u.url === "string"),
          coTerms: e.coTerms && typeof e.coTerms === "object" ? e.coTerms : {},
          domains: e.domains && typeof e.domains === "object" ? e.domains : {},
        });
      }
    } catch {
      /* corrupt ledger starts clean */
    }
  }

  save(): void {
    try {
      if (this.keywords.size > MAX_LEDGER_KEYWORDS) {
        const now = Date.now();
        const keep = [...this.keywords.entries()]
          .map(([k, e]) => {
            const ageDays = Math.max(0, (now - (Date.parse(e.lastSeen) || now)) / 86400000);
            return { k, e, score: (Math.log2(e.hits + 1) * e.urls.length) / (1 + ageDays * 0.1) };
          })
          .sort((a, b) => b.score - a.score)
          .slice(0, MAX_LEDGER_KEYWORDS);
        this.keywords = new Map(keep.map((x) => [x.k, x.e]));
      }
      const payload: KeywordCorrelationLedgerData = {
        version: 1,
        updatedAt: new Date().toISOString(),
        keywords: Object.fromEntries(this.keywords.entries()),
      };
      atomicWriteFileSync(this.path, gzipSync(Buffer.from(JSON.stringify(payload), "utf8"), { level: 6 }));
      this.diskWrites++;
    } catch {
      /* ignore read-only fs */
    }
  }

  get size(): number {
    this.load();
    return this.keywords.size;
  }

  entries(): KeywordCorrelationEntry[] {
    this.load();
    return [...this.keywords.values()];
  }

  get(keyword: string): KeywordCorrelationEntry | undefined {
    this.load();
    return this.keywords.get(normalizeKeyword(keyword));
  }

  /**
   * Records harvested metadata for a query. Returns number of keyword edges updated.
   * Strictly no-ops in Private Mode.
   */
  recordHarvest(query: string, metas: HarvestedMetadata[], isPrivate = false): number {
    if (isPrivate || metas.length === 0) return 0;
    this.load();
    const now = new Date().toISOString();
    const queryKeywords = correlationKeywords(query, 16);
    let updated = 0;
    metas.forEach((meta, idx) => {
      const docTerms = [
        ...new Set([
          ...keywordTokens([meta.title, meta.ogTitle].join(" ")),
          ...meta.metaKeywords.flatMap((k) => keywordTokens(k)),
          ...meta.headings.flatMap((h) => keywordTokens(h)),
          ...meta.keyphrases,
        ]),
      ].slice(0, 30);
      const rankAffinity = 1 / (1 + idx * 0.15);
      const richness =
        (meta.metaDescription ? 0.15 : 0) + (meta.ogDescription ? 0.1 : 0) + Math.min(0.2, meta.headings.length * 0.04);
      const pageKeywords = [...new Set([...queryKeywords, ...meta.keyphrases.slice(0, 8), ...meta.metaKeywords.slice(0, 6)])];
      const docTermSet = new Set(docTerms.flatMap((t) => t.split(" ")));
      for (const kw of pageKeywords) {
        const key = normalizeKeyword(kw);
        if (!key) continue;
        const kwParts = key.split(" ");
        const overlap = kwParts.filter((p) => docTermSet.has(p)).length / kwParts.length;
        const fromQuery = queryKeywords.includes(key);
        const affinity = Math.min(1, (fromQuery ? 0.45 + 0.35 * overlap : 0.3 + 0.3 * overlap) * rankAffinity + richness);
        const entry: KeywordCorrelationEntry = this.keywords.get(key) || {
          keyword: key,
          hits: 0,
          lastSeen: now,
          urls: [],
          coTerms: {},
          domains: {},
        };
        entry.hits += 1;
        entry.lastSeen = now;
        const existing = entry.urls.find((u) => u.url === meta.canonicalUrl);
        if (existing) {
          existing.hits += 1;
          existing.affinity = Math.round(Math.min(1, existing.affinity * 0.7 + affinity * 0.3 + 0.03) * 10000) / 10000;
          existing.lastSeen = now;
        } else {
          entry.urls.push({ url: meta.canonicalUrl, domain: meta.domain, affinity: Math.round(affinity * 10000) / 10000, hits: 1, lastSeen: now });
        }
        entry.urls.sort((a, b) => b.affinity * Math.log2(b.hits + 1) - a.affinity * Math.log2(a.hits + 1));
        if (entry.urls.length > MAX_URLS_PER_KEYWORD) entry.urls = entry.urls.slice(0, MAX_URLS_PER_KEYWORD);
        for (const t of docTerms) {
          if (t === key) continue;
          entry.coTerms[t] = Math.round(((entry.coTerms[t] || 0) + affinity) * 1000) / 1000;
        }
        entry.coTerms = trimRecord(entry.coTerms, MAX_COTERMS_PER_KEYWORD);
        if (meta.domain) entry.domains[meta.domain] = Math.round(((entry.domains[meta.domain] || 0) + affinity) * 1000) / 1000;
        entry.domains = trimRecord(entry.domains, MAX_DOMAINS_PER_KEYWORD);
        this.keywords.set(key, entry);
        updated++;
      }
    });
    if (updated > 0) this.save();
    return updated;
  }

  /** Looks up correlated URLs, domains and related keywords for a query (read-only). */
  lookup(query: string): CorrelationLookup {
    this.load();
    const kws = correlationKeywords(query, 16);
    const urlScores = new Map<string, { url: string; domain: string; score: number }>();
    const domainScores = new Map<string, number>();
    const related = new Map<string, number>();
    const matched: string[] = [];
    for (const kw of kws) {
      const entry = this.keywords.get(kw);
      if (!entry) continue;
      matched.push(kw);
      const kwWeight = kw.includes(" ") ? 1.4 : 1.0;
      const confidence = Math.min(1.5, 0.6 + Math.log2(entry.hits + 1) / 4);
      for (const ref of entry.urls) {
        const prev = urlScores.get(ref.url);
        const add = ref.affinity * kwWeight * confidence * Math.min(1.5, 1 + Math.log2(ref.hits + 1) / 5);
        if (prev) prev.score += add;
        else urlScores.set(ref.url, { url: ref.url, domain: ref.domain, score: add });
      }
      for (const [d, s] of Object.entries(entry.domains)) domainScores.set(d, (domainScores.get(d) || 0) + s * kwWeight);
      for (const [t, s] of Object.entries(entry.coTerms)) {
        if (kws.includes(t)) continue;
        related.set(t, (related.get(t) || 0) + s * kwWeight);
      }
    }
    const qTokens = keywordTokens(query);
    if (qTokens.length) {
      for (const entry of this.keywords.values()) {
        if (matched.includes(entry.keyword)) continue;
        let s = 0;
        for (const t of qTokens) s += entry.coTerms[t] || 0;
        if (s > 0) related.set(entry.keyword, (related.get(entry.keyword) || 0) + s * 0.5);
      }
    }
    const maxOf = (vals: Iterable<number>) => {
      let m = 0;
      for (const v of vals) if (v > m) m = v;
      return m || 1;
    };
    const uMax = maxOf([...urlScores.values()].map((v) => v.score));
    const dMax = maxOf(domainScores.values());
    return {
      query,
      matchedKeywords: matched,
      relatedKeywords: [...related.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, 12)
        .map(([k]) => k),
      correlatedUrls: [...urlScores.values()]
        .map((v) => ({ ...v, score: Math.round((v.score / uMax) * 10000) / 10000 }))
        .sort((a, b) => b.score - a.score || a.url.localeCompare(b.url))
        .slice(0, 30),
      correlatedDomains: [...domainScores.entries()]
        .map(([domain, score]) => ({ domain, score: Math.round((score / dMax) * 10000) / 10000 }))
        .sort((a, b) => b.score - a.score || a.domain.localeCompare(b.domain))
        .slice(0, 12),
    };
  }
}

let sharedLedger: KeywordCorrelationLedger | null = null;
const harvestedMemory = new Map<string, HarvestedMetadata>();

export function getKeywordCorrelationLedger(): KeywordCorrelationLedger {
  const dir = dirname(getOrganicIndex().path);
  const path = join(dir, "keyword-correlation-ledger.json.gz");
  if (!sharedLedger || sharedLedger.path !== path) {
    sharedLedger = new KeywordCorrelationLedger(path);
    sharedLedger.load();
  }
  return sharedLedger;
}

export function getHarvestedMetadataMemory(): HarvestedMetadata[] {
  return [...harvestedMemory.values()];
}

export interface HarvestOptions {
  isPrivate?: boolean;
  fetcher?: OrganicHttpsFetcher;
  index?: OrganicIndex;
  ledger?: KeywordCorrelationLedger;
  maxUrls?: number;
  timeoutMs?: number;
  origin?: string;
  concurrency?: number;
}

export interface HarvestReport {
  query: string;
  requested: number;
  fetched: number;
  harvested: number;
  persistedDocs: number;
  correlationEdges: number;
  privateMode: boolean;
  elapsedMs: number;
  metadata: HarvestedMetadata[];
}

async function mapBounded<T, R>(items: T[], concurrency: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  });
  await Promise.all(workers);
  return out;
}

async function fetchMetadataPage(
  url: string,
  fetcher: OrganicHttpsFetcher,
  timeoutMs: number,
): Promise<{ status: number; body: string } | null> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      fetcher(url, { Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5" }),
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
      }),
    ]);
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Persists harvested metadata into the sharded Organic index + correlation ledger.
 * Private Mode: returns immediately with zero writes (disk or shared memory).
 */
export function persistHarvestedMetadata(
  query: string,
  metas: HarvestedMetadata[],
  opts: { isPrivate?: boolean; index?: OrganicIndex; ledger?: KeywordCorrelationLedger } = {},
): { persistedDocs: number; correlationEdges: number } {
  if (opts.isPrivate || metas.length === 0) return { persistedDocs: 0, correlationEdges: 0 };
  const index = opts.index || getOrganicIndex();
  const ledger = opts.ledger || getKeywordCorrelationLedger();
  const docs = metas.map(harvestedMetadataToOrganicDocument);
  // Do not clobber richer previously crawled full-page documents with metadata-only records.
  const existing = new Map(index.getAll().map((d) => [d.url, d]));
  const toUpsert: OrganicDocument[] = [];
  for (const d of docs) {
    const prev = existing.get(d.url);
    if (prev && prev.source !== "harvested-metadata" && (prev.text || "").length >= (d.text || "").length) {
      toUpsert.push({
        ...prev,
        metaDescription: prev.metaDescription || d.metaDescription,
        ogTitle: prev.ogTitle || d.ogTitle,
        ogDescription: prev.ogDescription || d.ogDescription,
        metaKeywords: prev.metaKeywords && prev.metaKeywords.length ? prev.metaKeywords : d.metaKeywords,
        keyphrases: d.keyphrases,
        headings: prev.headings && prev.headings.length ? prev.headings : d.headings,
      });
    } else {
      toUpsert.push(d);
    }
  }
  const before = index.size;
  index.upsertMany(toUpsert, { isPrivate: false });
  for (const m of metas) {
    harvestedMemory.delete(m.canonicalUrl);
    harvestedMemory.set(m.canonicalUrl, m);
  }
  while (harvestedMemory.size > 3000) {
    const first = harvestedMemory.keys().next().value;
    if (first === undefined) break;
    harvestedMemory.delete(first);
  }
  const correlationEdges = ledger.recordHarvest(query, metas, false);
  return { persistedDocs: Math.max(0, index.size - before), correlationEdges };
}

/**
 * Stateless, cookie-free metadata harvest for external URLs returned by Web Compare or open-web crawls.
 */
export async function harvestMetadataForUrls(query: string, urls: string[], opts: HarvestOptions = {}): Promise<HarvestReport> {
  const started = Date.now();
  const isPrivate = opts.isPrivate === true;
  const fetcher = opts.fetcher || defaultOrganicHttpsFetcher;
  const timeoutMs = Math.min(Math.max(300, opts.timeoutMs ?? METADATA_FETCH_TIMEOUT_MS), METADATA_FETCH_TIMEOUT_MS);
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of urls) {
    const canon = canonicalizeUrl(sanitizeExternalUrl(raw) || "");
    if (!canon || !/^https?:\/\//i.test(canon) || isForbiddenScraperUrl(canon) || seen.has(canon)) continue;
    seen.add(canon);
    unique.push(canon);
    if (unique.length >= (opts.maxUrls ?? METADATA_MAX_URLS_PER_HARVEST)) break;
  }
  let fetched = 0;
  const results = await mapBounded(unique, opts.concurrency ?? METADATA_HARVEST_CONCURRENCY, async (url) => {
    const res = await fetchMetadataPage(url, fetcher, timeoutMs);
    if (!res || res.status < 200 || res.status >= 300 || !res.body) return null;
    fetched++;
    return extractHarvestedMetadata(res.body, url, opts.origin || "web-compare");
  });
  const metadata = results.filter((m): m is HarvestedMetadata => Boolean(m));
  const persisted = persistHarvestedMetadata(query, metadata, { isPrivate, index: opts.index, ledger: opts.ledger });
  return {
    query,
    requested: unique.length,
    fetched,
    harvested: metadata.length,
    persistedDocs: persisted.persistedDocs,
    correlationEdges: persisted.correlationEdges,
    privateMode: isPrivate,
    elapsedMs: Date.now() - started,
    metadata: isPrivate ? [] : metadata,
  };
}

/** Harvests metadata from already-fetched open-web Organic crawl documents (no extra network). */
export function harvestOrganicCrawlDocuments(
  query: string,
  docs: OrganicDocument[],
  opts: { isPrivate?: boolean; index?: OrganicIndex; ledger?: KeywordCorrelationLedger } = {},
): { harvested: number; correlationEdges: number } {
  if (opts.isPrivate) return { harvested: 0, correlationEdges: 0 };
  const metas = docs
    .filter((d) => d.protocol === "https")
    .map((d) => metadataFromOrganicDocument(d))
    .filter((m): m is HarvestedMetadata => Boolean(m))
    .slice(0, 60);
  if (!metas.length) return { harvested: 0, correlationEdges: 0 };
  const ledger = opts.ledger || getKeywordCorrelationLedger();
  const edges = ledger.recordHarvest(query, metas, false);
  for (const m of metas) harvestedMemory.set(m.canonicalUrl, m);
  return { harvested: metas.length, correlationEdges: edges };
}

const pendingHarvests = new Set<Promise<unknown>>();
let lastHarvest: HarvestReport | null = null;

/** Schedules background metadata enrichment without blocking the caller's response. */
export function scheduleMetadataHarvest(query: string, urls: string[], opts: HarvestOptions = {}): void {
  if (opts.isPrivate || urls.length === 0) return;
  const p = harvestMetadataForUrls(query, urls, opts)
    .then((r) => {
      lastHarvest = r;
    })
    .catch(() => undefined)
    .finally(() => pendingHarvests.delete(p));
  pendingHarvests.add(p);
}

export async function flushMetadataHarvests(): Promise<void> {
  while (pendingHarvests.size) await Promise.allSettled([...pendingHarvests]);
}

export function lastMetadataHarvestReport(): HarvestReport | null {
  return lastHarvest;
}

/**
 * Cross-comparative correlation scores for Organic hits: compares each organic open-web hit against
 * harvested website metadata & keyword co-occurrence from prior Web Compare / crawl harvests.
 * Returns url -> score in [0, 1]. Pure scoring signal — never filters or bans any domain.
 */
export function crossComparativeCorrelationScores(
  query: string,
  hits: Array<{ url: string; title: string; snippet: string }>,
  opts: { ledger?: KeywordCorrelationLedger; index?: OrganicIndex } = {},
): { scores: Map<string, number>; lookup: CorrelationLookup } {
  const ledger = opts.ledger || getKeywordCorrelationLedger();
  const lookup = ledger.lookup(query);
  const scores = new Map<string, number>();
  if (!lookup.matchedKeywords.length && !lookup.correlatedUrls.length) return { scores, lookup };
  const urlAffinity = new Map(lookup.correlatedUrls.map((u) => [u.url, u.score]));
  const domainAffinity = new Map(lookup.correlatedDomains.map((d) => [d.domain, d.score]));
  const related = new Set(lookup.relatedKeywords.flatMap((k) => k.split(" ")));
  const qTokens = keywordTokens(query);
  const index = opts.index || getOrganicIndex();
  const metaByUrl = new Map<string, OrganicDocument>();
  for (const d of index.getAll()) metaByUrl.set(d.url, d);

  for (const hit of hits) {
    const canon = canonicalizeUrl(hit.url) || hit.url;
    let score = urlAffinity.get(canon) || 0;
    const host = normalizedHost(canon);
    if (host) {
      let dScore = domainAffinity.get(host) || 0;
      if (!dScore) {
        for (const [d, s] of domainAffinity) {
          if (host.endsWith("." + d)) dScore = Math.max(dScore, s * 0.8);
        }
      }
      score = Math.max(score, dScore * 0.55) + (urlAffinity.has(canon) ? dScore * 0.15 : 0);
    }
    const doc = metaByUrl.get(canon);
    const metaText = [
      hit.title,
      hit.snippet,
      doc?.metaDescription || "",
      doc?.ogTitle || "",
      doc?.ogDescription || "",
      (doc?.headings || []).join(" "),
      (doc?.metaKeywords || []).join(" "),
      (doc?.keyphrases || []).join(" "),
    ]
      .join(" ")
      .toLowerCase();
    if (related.size) {
      let rel = 0;
      for (const t of related) if (t.length >= 3 && metaText.includes(t)) rel++;
      score += 0.35 * Math.min(1, rel / Math.min(related.size, 5));
    }
    if (doc && (doc.source === "harvested-metadata" || doc.metaDescription || doc.keyphrases?.length)) {
      const covered = qTokens.length ? qTokens.filter((t) => metaText.includes(t)).length / qTokens.length : 0;
      score += 0.25 * covered;
    }
    if (score > 0) scores.set(hit.url, Math.round(Math.min(1, score) * 10000) / 10000);
  }
  return { scores, lookup };
}

/** Correlated crawl seeds (URLs + related keywords) used to expand Organic open-web discovery. */
export function correlationCrawlSeeds(
  query: string,
  ledger?: KeywordCorrelationLedger,
): { urls: string[]; domains: string[]; relatedKeywords: string[] } {
  const l = ledger || getKeywordCorrelationLedger();
  const lookup = l.lookup(query);
  // Prefer phrase-level correlations (full query phrase / bigrams) for crawl seeds so a single
  // generic token (e.g. "make") cannot seed unrelated domains; fall back to token matches only
  // when no phrase-level correlation exists yet.
  const phraseKeys = correlationKeywords(query, 16).filter((k) => k.includes(" "));
  const phraseUrls = new Map<string, number>();
  const phraseDomains = new Map<string, number>();
  for (const pk of phraseKeys) {
    const entry = l.get(pk);
    if (!entry) continue;
    for (const ref of entry.urls) phraseUrls.set(ref.url, (phraseUrls.get(ref.url) || 0) + ref.affinity * Math.log2(ref.hits + 1));
    for (const [d, v] of Object.entries(entry.domains)) phraseDomains.set(d, (phraseDomains.get(d) || 0) + v);
  }
  const top = (m: Map<string, number>, n: number) =>
    [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n).map(([k]) => k);
  if (phraseUrls.size || phraseDomains.size) {
    return {
      urls: top(phraseUrls, 6),
      domains: top(phraseDomains, 4),
      relatedKeywords: lookup.relatedKeywords.filter((k) => k.includes(" ") || k.length >= 4).slice(0, 3),
    };
  }
  return {
    urls: lookup.correlatedUrls.slice(0, 6).map((u) => u.url),
    domains: lookup.correlatedDomains.slice(0, 4).map((d) => d.domain),
    relatedKeywords: lookup.relatedKeywords.slice(0, 3),
  };
}
