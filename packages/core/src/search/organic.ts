import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { gunzipSync, gzipSync } from "node:zlib";
import type { DnsEngine } from "../dns/engine.js";
import { parseRobots, parseRssOrAtom } from "./crawler.js";
import { CapstoneRankingLedger } from "./organic-ledger.js";
import {
  DomainRateLimiter,
  MAX_ORGANIC_BODY_BYTES,
  adaptiveRecrawlIntervalMs,
  atomicWriteFileSync,
  canonicalizeUrl,
  computeFreshnessFactor,
  expandQueryTerms,
  extractPrimarySourceLinks,
  extractQueryAwareSnippet,
  isAllowedTextContentType,
  isThinOrSpamContent,
  normalizeTitleKey,
  normalizedHost,
  parseSitemapXml,
  sanitizeExternalUrl,
  shouldRecrawlDocument,
  stemToken,
} from "./organic-utils.js";
import { buildPrivacyHeaders, fetchViaProxy, getSearchProxy } from "./privacy.js";
import type { CorpusDocument } from "./types.js";

export {
  CapstoneRankingLedger,
  DomainRateLimiter,
  MAX_ORGANIC_BODY_BYTES,
  adaptiveRecrawlIntervalMs,
  atomicWriteFileSync,
  canonicalizeUrl,
  computeFreshnessFactor,
  expandQueryTerms,
  extractPrimarySourceLinks,
  extractQueryAwareSnippet,
  isAllowedTextContentType,
  isThinOrSpamContent,
  normalizeTitleKey,
  normalizedHost,
  parseSitemapXml,
  sanitizeExternalUrl,
  shouldRecrawlDocument,
  stemToken,
};

export const ORGANIC_SHARD_COUNT = 16;

export interface OrganicDocument {
  id: string;
  url: string;
  title: string;
  snippet: string;
  text: string;
  outLinks: string[];
  protocol: "https" | "gopher";
  source: string;
  field: string;
  crawledAt: string;
  lastCrawledAt?: string;
  publishedAt?: string;
  headings?: string[];
  canonicalUrl?: string;
  metaDescription?: string;
  ogTitle?: string;
  ogDescription?: string;
  metaKeywords?: string[];
  keyphrases?: string[];
}

export interface OrganicSourceStatus {
  name: string;
  protocol: "https" | "gopher";
  ok: boolean;
  status: number;
  ms: number;
  count: number;
  error?: string;
}

export interface OrganicDnsSample {
  hostname: string;
  chosen: string | null;
  latencyMs: number;
  records: string[];
  resolvers: number;
}

export interface OrganicCrawlReport {
  query: string;
  documents: OrganicDocument[];
  totalIndexed: number;
  gopherCount: number;
  httpsCount: number;
  linkEdges: number;
  sources: OrganicSourceStatus[];
  dns: OrganicDnsSample[];
  elapsedMs: number;
  indexPath: string;
  externalScrapersUsed: false;
  rotatedDohResolver?: string | null;
}

export interface GopherFetchResult {
  host: string;
  port: number;
  selector: string;
  ok: boolean;
  body: string;
  ms: number;
  error?: string;
}

export type OrganicHttpsFetcher = (
  url: string,
  headers: Record<string, string>,
) => Promise<{ status: number; body: string; contentType?: string }>;

export type OrganicGopherFetcher = (
  host: string,
  port: number,
  selector: string,
  timeoutMs?: number,
) => Promise<GopherFetchResult>;

export const ORGANIC_USER_AGENT = "ElysiumX2-OrganicCrawler/1.0 (+https://elysium.local)";

export const PUBLIC_GOPHERHOLES: ReadonlyArray<{ host: string; port: number; selector: string; name: string }> = [
  { host: "gopher.floodgap.com", port: 70, selector: "", name: "Floodgap Gopher" },
  { host: "sdf.org", port: 70, selector: "", name: "SDF Public Access Gopher" },
  { host: "tilde.club", port: 70, selector: "", name: "Tilde.club Gopher" },
  { host: "gopher.quux.org", port: 70, selector: "", name: "Quux.org Gopher" },
];

const FORBIDDEN_SCRAPER_HOSTS = [
  "duckduckgo.com",
  "html.duckduckgo.com",
  "mojeek.com",
  "www.mojeek.com",
  "google.com",
  "www.google.com",
  "bing.com",
  "www.bing.com",
  "search.yahoo.com",
  "search.brave.com",
];

const DIRECT_DOMAIN_SEEDS: Record<string, Array<{ url: string; field: string }>> = {
  nasa: [
    { url: "https://www.nasa.gov/", field: "science" },
    { url: "https://science.nasa.gov/", field: "science" },
  ],
  linux: [
    { url: "https://www.kernel.org/", field: "technology" },
    { url: "https://www.linuxfoundation.org/", field: "technology" },
  ],
  rust: [{ url: "https://www.rust-lang.org/", field: "technology" }],
  python: [{ url: "https://www.python.org/", field: "technology" }],
  mozilla: [{ url: "https://developer.mozilla.org/en-US/", field: "technology" }],
  weather: [{ url: "https://open-meteo.com/", field: "weather" }],
  gopher: [{ url: "https://gopher.floodgap.com/gopher/", field: "protocol" }],
  ietf: [{ url: "https://www.ietf.org/", field: "standards" }],
  w3c: [{ url: "https://www.w3.org/", field: "standards" }],
};

const OPEN_RSS_FEEDS: ReadonlyArray<{ name: string; url: string; field: string }> = [
  { name: "nasa-rss", url: "https://www.nasa.gov/rss/dyn/breaking_news.rss", field: "science" },
  { name: "hn-rss", url: "https://news.ycombinator.com/rss", field: "technology" },
  { name: "bbc-tech-rss", url: "https://feeds.bbci.co.uk/news/technology/rss.xml", field: "technology" },
  { name: "npr-rss", url: "https://feeds.npr.org/1001/rss.xml", field: "general" },
];

const COMMON_CRAWL_FALLBACK_INDEX = "CC-MAIN-2025-18-index";
let cachedCommonCrawlIndex: { id: string; fetchedAt: number } | null = null;

async function resolveLatestCommonCrawlIndex(fetcher: OrganicHttpsFetcher): Promise<string> {
  if (cachedCommonCrawlIndex && Date.now() - cachedCommonCrawlIndex.fetchedAt < 6 * 60 * 60 * 1000) {
    return cachedCommonCrawlIndex.id;
  }
  try {
    const res = await Promise.race([
      fetcher("https://index.commoncrawl.org/collinfo.json", { Accept: "application/json" }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("cc-collinfo timeout")), 1800)),
    ]);
    if (res.status === 200 && res.body) {
      const list = JSON.parse(res.body) as Array<{ id?: string }>;
      const latest = list?.[0]?.id?.trim();
      if (latest && /^CC-MAIN-[A-Za-z0-9-]+$/.test(latest)) {
        const id = latest.endsWith("-index") ? latest : `${latest}-index`;
        cachedCommonCrawlIndex = { id, fetchedAt: Date.now() };
        return id;
      }
    }
  } catch {
    /* fall back cleanly to known-good index */
  }
  cachedCommonCrawlIndex = { id: COMMON_CRAWL_FALLBACK_INDEX, fetchedAt: Date.now() };
  return COMMON_CRAWL_FALLBACK_INDEX;
}

export function isForbiddenScraperUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return FORBIDDEN_SCRAPER_HOSTS.some((h) => host === h || host.endsWith("." + h));
  } catch {
    return false;
  }
}

export function decodeHtmlEntities(input: string): string {
  return input
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, "$1")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/gi, "'")
    .replace(/&mdash;/gi, "—")
    .replace(/&ndash;/gi, "–")
    .replace(/&hellip;/gi, "…")
    .replace(/&laquo;/gi, "«")
    .replace(/&raquo;/gi, "»")
    .replace(/&#(\d+);/g, (_, code) => {
      const n = Number(code);
      return Number.isFinite(n) && n >= 32 && n < 0x10ffff ? String.fromCodePoint(n) : " ";
    })
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const n = parseInt(hex, 16);
      return Number.isFinite(n) && n >= 32 && n < 0x10ffff ? String.fromCodePoint(n) : " ";
    })
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">");
}

export function sanitizeText(raw: string, maxLen = 1800): string {
  const noBlocks = raw
    .replace(/<!--([\s\S]*?)-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, " ")
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, " ");
  const decoded = decodeHtmlEntities(noBlocks);
  const stripped = decoded
    .replace(/<[^>]*>/g, " ")
    .replace(/[<>]/g, " ")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return stripped.length > maxLen ? stripped.slice(0, maxLen).trim() : stripped;
}

export function sanitizeSnippet(raw: string, maxLen = 240): string {
  const clean = sanitizeText(raw, maxLen + 40);
  if (clean.length <= maxLen) return clean;
  const cut = clean.slice(0, maxLen);
  const lastSpace = cut.lastIndexOf(" ");
  return (lastSpace > 80 ? cut.slice(0, lastSpace) : cut).trim() + "…";
}

export function isErrorPageText(title: string, text: string): boolean {
  const t = title.toLowerCase();
  const body = text.toLowerCase();
  if (!title.trim() || title.trim().length < 2) return true;
  if (/\b(404 not found|403 forbidden|500 internal server error|502 bad gateway|503 service unavailable|access denied|just a moment|attention required|enable javascript and cookies)\b/i.test(t)) {
    return true;
  }
  if (text.trim().length < 24) return true;
  if (body.includes("checking if the site connection is secure") && text.length < 300) return true;
  return false;
}

export interface ExtractedHtmlPage {
  title: string;
  snippet: string;
  text: string;
  outLinks: string[];
  headings: string[];
  publishedAt?: string;
  canonicalUrl?: string;
  ok: boolean;
}

function extractMetaContent(html: string, attr: "name" | "property", value: string): string {
  const escaped = value.replace(/[.*+?^$()|[\]\\]/g, "\\$&");
  const re1 = new RegExp(`<meta\\b[^>]*${attr}=["']${escaped}["'][^>]*content=["']([\\s\\S]*?)["'][^>]*>`, "i");
  const re2 = new RegExp(`<meta\\b[^>]*content=["']([\\s\\S]*?)["'][^>]*${attr}=["']${escaped}["'][^>]*>`, "i");
  const m = html.match(re1) || html.match(re2);
  return m ? sanitizeText(m[1], 320) : "";
}

export function extractCleanHtml(html: string, baseUrl: string): ExtractedHtmlPage {
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const ogTitle = extractMetaContent(html, "property", "og:title");
  const metaDesc =
    extractMetaContent(html, "name", "description") ||
    extractMetaContent(html, "property", "og:description") ||
    extractMetaContent(html, "name", "twitter:description");

  const publishedAtRaw =
    extractMetaContent(html, "property", "article:published_time") ||
    extractMetaContent(html, "name", "pubdate") ||
    extractMetaContent(html, "name", "publishdate") ||
    (html.match(/<time\b[^>]*datetime=["']([^"']{8,40})["'][^>]*>/i)?.[1] || "") ||
    (html.match(/"datePublished"\s*:\s*"([^"]{8,40})"/i)?.[1] || "");
  const publishedAt = publishedAtRaw && !Number.isNaN(Date.parse(publishedAtRaw)) ? new Date(publishedAtRaw).toISOString() : undefined;

  // #4 Extract <link rel="canonical">
  let canonicalUrl: string | undefined;
  const canonMatch =
    html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["'][^>]*>/i) ||
    html.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']canonical["'][^>]*>/i);
  if (canonMatch?.[1]) {
    try {
      const resolvedCanon = new URL(canonMatch[1].trim(), baseUrl).toString();
      const safeCanon = canonicalizeUrl(resolvedCanon);
      if (safeCanon && !isForbiddenScraperUrl(safeCanon)) {
        canonicalUrl = safeCanon;
      }
    } catch {
      /* ignore invalid canonical href */
    }
  }

  const rawTitle = sanitizeText(titleMatch?.[1] || "", 160);
  const title = rawTitle || ogTitle.slice(0, 160);

  const outLinks: string[] = [];
  const seenLinks = new Set<string>();
  const normalizedBase = canonicalizeUrl(baseUrl) || baseUrl;
  const linkRe = /<a\b[^>]*href=["']([^"'#]+)["'][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = linkRe.exec(html)) !== null && outLinks.length < 50) {
    const rawHref = m[1].trim();
    if (!rawHref || /^(javascript:|mailto:|tel:|data:|file:|vbscript:|blob:)/i.test(rawHref)) continue;
    try {
      const resolved = new URL(rawHref, baseUrl);
      const safe = canonicalizeUrl(resolved.toString());
      if (!safe || (!safe.startsWith("https://") && !safe.startsWith("http://"))) continue;
      if (isForbiddenScraperUrl(safe)) continue;
      if (!seenLinks.has(safe) && safe !== normalizedBase) {
        seenLinks.add(safe);
        outLinks.push(safe);
      }
    } catch {
      /* ignore invalid href */
    }
  }

  const bodyMatch = html.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  const bodyHtml = bodyMatch ? bodyMatch[1] : html;
  const headings = [...bodyHtml.matchAll(/<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]>/gi)]
    .map((h) => sanitizeText(h[1], 140))
    .filter((h) => h.length >= 3)
    .slice(0, 10);

  const paragraphs = [...bodyHtml.matchAll(/<(?:p|article|main|h1|h2|h3|li)\b[^>]*>([\s\S]*?)<\/(?:p|article|main|h1|h2|h3|li)>/gi)]
    .map((p) => sanitizeText(p[1], 400))
    .filter((p) => p.length >= 25);

  const text = sanitizeText(
    [metaDesc, ...headings.slice(0, 4), ...paragraphs.slice(0, 12)].filter(Boolean).join(" ") || bodyHtml,
    2000,
  );
  const snippet = sanitizeSnippet(metaDesc || paragraphs[0] || text, 220);
  const ok = !isErrorPageText(title, text);
  return { title, snippet, text, outLinks, headings, publishedAt, canonicalUrl, ok };
}

export function fetchGopherTcp(
  host: string,
  port = 70,
  selector = "",
  timeoutMs = 2500,
): Promise<GopherFetchResult> {
  return new Promise((resolve) => {
    const start = Date.now();
    let settled = false;
    let body = "";
    const done = (ok: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.destroy();
      } catch {
        /* ignore */
      }
      resolve({ host, port, selector, ok, body, ms: Date.now() - start, error });
    };
    const sock = createConnection({ host, port });
    const timer = setTimeout(() => done(body.length > 0, body.length > 0 ? undefined : "timeout"), timeoutMs);
    sock.on("connect", () => {
      try {
        sock.write(`${selector}\r\n`);
      } catch (err) {
        done(false, err instanceof Error ? err.message : String(err));
      }
    });
    sock.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
      if (body.length >= MAX_ORGANIC_BODY_BYTES) {
        done(true);
      }
    });
    sock.on("end", () => done(body.length > 0, body.length > 0 ? undefined : "empty"));
    sock.on("error", (err) => done(false, err.message));
  });
}

export function gopherUrlFor(host: string, port: number, type: string, selector: string): string {
  const portPart = port === 70 ? "" : `:${port}`;
  const cleanSel = selector.startsWith("/") ? selector : `/${selector}`;
  return `gopher://${host}${portPart}/${type}${cleanSel}`;
}

export function parseGopherToOrganicDocs(
  rawBody: string,
  host: string,
  port = 70,
  parentSelector = "",
): OrganicDocument[] {
  const items: Array<{ type: string; display: string; selector: string; host: string; port: number }> = [];
  for (const line of rawBody.split(/\r?\n/)) {
    if (!line || line === ".") continue;
    const type = line[0];
    const parts = line.slice(1).split("\t");
    if (parts.length < 3) continue;
    items.push({
      type,
      display: parts[0] || "",
      selector: parts[1] || "",
      host: parts[2] || host,
      port: Number(parts[3]) || port,
    });
  }
  const now = new Date().toISOString();
  const docs: OrganicDocument[] = [];
  const infoLines: string[] = [];
  const outLinks: string[] = [];

  for (const item of items) {
    if (item.type === "i") {
      const clean = sanitizeText(item.display, 180);
      if (clean) infoLines.push(clean);
      continue;
    }
    if (item.type === "h" && item.selector.startsWith("URL:")) {
      const httpUrl = canonicalizeUrl(item.selector.slice(4).trim());
      if (httpUrl && /^https?:\/\//i.test(httpUrl) && !isForbiddenScraperUrl(httpUrl)) {
        outLinks.push(httpUrl);
      }
      continue;
    }
    if (!["0", "1", "7", "h"].includes(item.type)) continue;
    const display = sanitizeText(item.display, 140);
    if (!display || display.length < 3) continue;
    const rawUrl =
      item.type === "h" && item.selector.startsWith("URL:")
        ? item.selector.slice(4).trim()
        : gopherUrlFor(item.host || host, item.port || port, item.type, item.selector);
    const url = canonicalizeUrl(rawUrl);
    if (!url || isForbiddenScraperUrl(url)) continue;
    outLinks.push(url);
    docs.push({
      id: `gopher-${Buffer.from(url).toString("base64url").slice(0, 24)}`,
      url,
      title: display,
      snippet: sanitizeSnippet(`Gopher ${item.type === "1" ? "directory" : "document"} on ${item.host || host}: ${display}`, 200),
      text: sanitizeText(`${display}. Gopherhole ${item.host || host} selector ${item.selector}. ${infoLines.slice(-3).join(" ")}`, 900),
      outLinks: [],
      protocol: url.startsWith("http") ? "https" : "gopher",
      source: `gopher:${host}`,
      field: "gopher",
      crawledAt: now,
    });
  }

  const rootUrl = gopherUrlFor(host, port, "1", parentSelector);
  const summary = infoLines.slice(0, 8).join(" ");
  if (docs.length > 0 || summary.length > 20) {
    docs.unshift({
      id: `gopher-root-${host.replace(/[^a-z0-9]/gi, "-")}`,
      url: rootUrl,
      title: `${host} — Gopherhole Directory`,
      snippet: sanitizeSnippet(summary || `Public RFC 1436 Gopher directory on ${host} with ${docs.length} entries.`, 220),
      text: sanitizeText(`${host} Gopherhole directory. ${summary} ${docs.slice(0, 12).map((d) => d.title).join(". ")}`, 1800),
      outLinks: outLinks.slice(0, 30),
      protocol: "gopher",
      source: `gopher:${host}`,
      field: "gopher",
      crawledAt: now,
    });
  }

  return docs;
}

/**
 * #8 Content-type & byte-cap guard (256 KB max, skips non-text/binary, cookie-free, <= 3.5s timeout).
 */
const politeDomainLimiter = new DomainRateLimiter(200);

export async function defaultOrganicHttpsFetcher(
  url: string,
  headers: Record<string, string>,
  timeoutMs = 3000,
): Promise<{ status: number; body: string; contentType?: string }> {
  const safe = sanitizeExternalUrl(url);
  if (!safe || isForbiddenScraperUrl(safe)) {
    throw new Error(`Organic crawler refuses unsafe or scraper URL: ${url}`);
  }
  await politeDomainLimiter.waitForSlot(safe);

  // Enforce cookie-free, Client-Hints-stripped, no-cache, gzip-enabled headers
  const cleanHeaders = buildPrivacyHeaders(headers || {}, { mode: "crawler" });
  const boundedTimeout = Math.min(Math.max(500, timeoutMs), 3500);
  const proxyUrl = getSearchProxy();
  if (proxyUrl) {
    const proxied = await fetchViaProxy(safe, proxyUrl, cleanHeaders, boundedTimeout, MAX_ORGANIC_BODY_BYTES);
    return { status: proxied.status, body: proxied.body, contentType: proxied.contentType };
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), boundedTimeout);
  try {
    const res = await fetch(safe, {
      headers: cleanHeaders,
      redirect: "follow",
      credentials: "omit",
      signal: ctrl.signal,
    });
    const contentType = res.headers.get("content-type") || "";
    if (!isAllowedTextContentType(contentType)) {
      try {
        await res.body?.cancel();
      } catch {
        /* ignore */
      }
      return { status: 415, body: "", contentType };
    }

    // Stream-read safely up to MAX_ORGANIC_BODY_BYTES (256 KB)
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (total < MAX_ORGANIC_BODY_BYTES) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          const remaining = MAX_ORGANIC_BODY_BYTES - total;
          if (value.byteLength > remaining) {
            chunks.push(value.subarray(0, remaining));
            total += remaining;
            try {
              await reader.cancel();
            } catch {
              /* ignore */
            }
            break;
          }
          chunks.push(value);
          total += value.byteLength;
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {
          /* ignore */
        }
      }
      const body = Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString("utf8");
      return { status: res.status, body, contentType };
    }

    const text = await res.text();
    const capped = text.length > MAX_ORGANIC_BODY_BYTES ? text.slice(0, MAX_ORGANIC_BODY_BYTES) : text;
    return { status: res.status, body: capped, contentType };
  } finally {
    clearTimeout(timer);
  }
}

function shardIndexForUrl(url: string): number {
  let hash = 2166136261;
  for (let i = 0; i < url.length; i++) {
    hash ^= url.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0) % ORGANIC_SHARD_COUNT;
}

function shardName(idx: number): string {
  return String(idx).padStart(2, "0");
}

interface OrganicManifest {
  version: number;
  shardCount: number;
  totalDocs: number;
  shards: Record<string, number>;
  updatedAt: string;
}

/**
 * #11 Sharded .json.gz compressed on-disk index (16 shards + manifest)
 * #14 Persistent compressed learned Capstone 56 and Capstone 57 weight ledger (ranking-ledger.json.gz)
 * #15 LRU + quality-weighted eviction cap (default 4,000 docs)
 * #16 Atomic crash-safe shard writes (.tmp -> renameSync)
 * #18 Strict Private Mode firewall
 */
export class OrganicIndex {
  private readonly docs = new Map<string, OrganicDocument>();
  readonly path: string;
  readonly dir: string;
  readonly manifestPath: string;
  readonly ledger: CapstoneRankingLedger;
  private readonly maxDocs: number;
  private loaded = false;
  private dirtyShards = new Set<number>();

  constructor(filePath?: string, maxDocs = 4000) {
    this.path = filePath || join(tmpdir(), "elysiumx2-organic-index.json");
    this.dir = dirname(this.path);
    this.manifestPath = join(this.dir, "organic-manifest.json");
    this.ledger = new CapstoneRankingLedger(join(this.dir, "ranking-ledger.json.gz"));
    this.maxDocs = maxDocs;
  }

  shardPath(index: number): string {
    return join(this.dir, `organic-shard-${shardName(index)}.json.gz`);
  }

  private retentionScore(doc: OrganicDocument, nowMs: number): number {
    const crawledMs = Date.parse(doc.crawledAt || "");
    const ageDays = Number.isFinite(crawledMs) ? Math.max(0, (nowMs - crawledMs) / (24 * 60 * 60 * 1000)) : 30;
    const recency = 1 / (1 + ageDays * 0.15);
    const textQuality = Math.min(1, (doc.text || "").length / 1000);
    const linkQuality = Math.min(0.4, (doc.outLinks?.length || 0) * 0.03);
    const hostAuth = this.ledger.getHostWeight(doc.url);
    const thinPenalty = isThinOrSpamContent(doc.title, doc.text, doc.snippet) ? 0.45 : 1.0;
    return (recency * 0.5 + textQuality * 0.35 + linkQuality) * hostAuth * thinPenalty;
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    this.ledger.load();
    try {
      // 1. Prefer sharded .json.gz format when manifest exists
      if (existsSync(this.manifestPath)) {
        const manifest = JSON.parse(readFileSync(this.manifestPath, "utf8")) as Partial<OrganicManifest>;
        const count = typeof manifest.shardCount === "number" ? manifest.shardCount : ORGANIC_SHARD_COUNT;
        for (let i = 0; i < count; i++) {
          const sp = this.shardPath(i);
          if (!existsSync(sp)) continue;
          try {
            const gz = readFileSync(sp);
            const arr = JSON.parse(gunzipSync(gz).toString("utf8")) as OrganicDocument[];
            if (!Array.isArray(arr)) continue;
            for (const doc of arr) {
              if (!doc || typeof doc.url !== "string" || typeof doc.title !== "string") continue;
              const canon = canonicalizeUrl(doc.url);
              if (!canon || isForbiddenScraperUrl(canon)) continue;
              this.docs.set(canon, { ...doc, url: canon });
            }
          } catch {
            /* skip corrupt shard */
          }
        }
        return;
      }

      // 2. Backward-compatible migration from legacy plain organic-index.json
      if (existsSync(this.path)) {
        const raw = JSON.parse(readFileSync(this.path, "utf8")) as OrganicDocument[];
        if (!Array.isArray(raw)) return;
        for (const doc of raw) {
          if (!doc || typeof doc.url !== "string" || typeof doc.title !== "string") continue;
          const canon = canonicalizeUrl(doc.url);
          if (!canon || isForbiddenScraperUrl(canon)) continue;
          this.docs.set(canon, { ...doc, url: canon });
          this.dirtyShards.add(shardIndexForUrl(canon));
        }
      }
    } catch {
      /* corrupt or missing index starts fresh */
    }
  }

  save(forceAllShards = false): void {
    try {
      mkdirSync(this.dir, { recursive: true });
      const buckets: OrganicDocument[][] = Array.from({ length: ORGANIC_SHARD_COUNT }, () => []);
      for (const doc of this.docs.values()) {
        buckets[shardIndexForUrl(doc.url)].push(doc);
      }
      const writeAll = forceAllShards || !existsSync(this.manifestPath);
      const shardCounts: Record<string, number> = {};
      for (let i = 0; i < ORGANIC_SHARD_COUNT; i++) {
        const key = shardName(i);
        const list = buckets[i].sort((a, b) => (b.crawledAt || "").localeCompare(a.crawledAt || ""));
        shardCounts[key] = list.length;
        if (writeAll || this.dirtyShards.has(i)) {
          const gz = gzipSync(Buffer.from(JSON.stringify(list), "utf8"), { level: 6 });
          atomicWriteFileSync(this.shardPath(i), gz);
        }
      }
      this.dirtyShards.clear();
      const manifest: OrganicManifest = {
        version: 2,
        shardCount: ORGANIC_SHARD_COUNT,
        totalDocs: this.docs.size,
        shards: shardCounts,
        updatedAt: new Date().toISOString(),
      };
      atomicWriteFileSync(this.manifestPath, JSON.stringify(manifest));
    } catch {
      /* ignore read-only fs */
    }
  }

  upsertMany(items: OrganicDocument[], opts: { isPrivate?: boolean } = {}): number {
    this.load();
    if (opts.isPrivate) return 0;
    let added = 0;
    const seenTitleKeys = new Map<string, string>();
    for (const [url, existing] of this.docs.entries()) {
      const tk = normalizeTitleKey(existing.title);
      if (tk.length >= 12) seenTitleKeys.set(tk, url);
    }

    for (const item of items) {
      if (!item.url || !item.title) continue;
      const canon = canonicalizeUrl(item.canonicalUrl || item.url);
      if (!canon || isForbiddenScraperUrl(canon)) continue;
      const normalizedItem: OrganicDocument = { ...item, url: canon };

      // #5 Near-duplicate title deduplication (keep richer doc)
      const titleKey = normalizeTitleKey(normalizedItem.title);
      const dupUrl = titleKey.length >= 12 ? seenTitleKeys.get(titleKey) : undefined;
      if (dupUrl && dupUrl !== canon) {
        const prev = this.docs.get(dupUrl);
        if (prev && (prev.text || "").length >= (normalizedItem.text || "").length) {
          continue;
        }
        if (prev) {
          this.docs.delete(dupUrl);
          this.dirtyShards.add(shardIndexForUrl(dupUrl));
        }
      }

      if (!this.docs.has(canon)) added++;
      this.docs.set(canon, normalizedItem);
      if (titleKey.length >= 12) seenTitleKeys.set(titleKey, canon);
      this.dirtyShards.add(shardIndexForUrl(canon));
    }

    // #15 LRU + quality-weighted eviction cap
    if (this.docs.size > this.maxDocs) {
      const nowMs = Date.now();
      const ranked = [...this.docs.values()]
        .map((doc) => ({ doc, score: this.retentionScore(doc, nowMs) }))
        .sort((a, b) => b.score - a.score);
      const keep = ranked.slice(0, this.maxDocs);
      const evicted = ranked.slice(this.maxDocs);
      for (const e of evicted) {
        this.docs.delete(e.doc.url);
        this.dirtyShards.add(shardIndexForUrl(e.doc.url));
      }
      if (keep.length !== this.docs.size) {
        this.docs.clear();
        for (const k of keep) this.docs.set(k.doc.url, k.doc);
      }
    }

    if (items.length > 0 && this.dirtyShards.size > 0) this.save();
    return added;
  }

  indexVisitedPage(
    url: string,
    title: string,
    htmlOrText: string,
    outLinks: string[] = [],
    opts: { isPrivate?: boolean } = {},
  ): OrganicDocument | null {
    // #18 Strict Private Mode firewall
    if (opts.isPrivate) return null;
    const canon = canonicalizeUrl(url);
    if (!canon || !/^https?:\/\//i.test(canon) || isForbiddenScraperUrl(canon)) return null;
    const isHtml = /<[a-z][\s\S]*>/i.test(htmlOrText);
    const extracted = isHtml
      ? extractCleanHtml(htmlOrText, canon)
      : {
          title: sanitizeText(title, 160),
          snippet: sanitizeSnippet(htmlOrText, 220),
          text: sanitizeText(htmlOrText, 1800),
          outLinks: outLinks.map((u) => canonicalizeUrl(u)).filter((u) => Boolean(u) && !isForbiddenScraperUrl(u)),
          headings: [] as string[],
          publishedAt: undefined,
          canonicalUrl: undefined,
          ok: !isErrorPageText(title, htmlOrText),
        };
    if (!extracted.ok) return null;
    const finalUrl = extracted.canonicalUrl || canon;
    const doc: OrganicDocument = {
      id: `visited-${Buffer.from(finalUrl).toString("base64url").slice(0, 24)}`,
      url: finalUrl,
      title: extracted.title || sanitizeText(title, 160) || finalUrl,
      snippet: extracted.snippet,
      text: extracted.text,
      outLinks: extracted.outLinks.length ? extracted.outLinks : outLinks.map((u) => canonicalizeUrl(u)).filter(Boolean),
      headings: extracted.headings,
      publishedAt: extracted.publishedAt,
      canonicalUrl: extracted.canonicalUrl,
      protocol: "https",
      source: "visited-organic",
      field: "web",
      crawledAt: new Date().toISOString(),
    };
    this.upsertMany([doc], { isPrivate: false });
    this.ledger.recordObservation(finalUrl, isThinOrSpamContent(doc.title, doc.text, doc.snippet) ? 0.35 : 0.75, false);
    return doc;
  }

  getAll(): OrganicDocument[] {
    this.load();
    return [...this.docs.values()];
  }

  get size(): number {
    this.load();
    return this.docs.size;
  }
}

let sharedIndex = new OrganicIndex();
let lastOrganicCrawl: OrganicCrawlReport | null = null;
let lastGopherCrawlAt = 0;

export function configureOrganicIndexPath(filePath: string): OrganicIndex {
  sharedIndex = new OrganicIndex(filePath);
  sharedIndex.load();
  return sharedIndex;
}

export function getOrganicIndex(): OrganicIndex {
  sharedIndex.load();
  return sharedIndex;
}

export function lastOrganicReport(): OrganicCrawlReport | null {
  return lastOrganicCrawl;
}

export function organicDocsToCorpusDocs(docs: OrganicDocument[]): CorpusDocument[] {
  const urlToId = new Map<string, string>();
  for (const d of docs) urlToId.set(d.url, d.id);
  const expires = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  return docs.map((d) => {
    const host = (() => {
      try {
        return new URL(d.url).hostname;
      } catch {
        return d.source;
      }
    })();
    const citations = d.outLinks
      .map((link) => urlToId.get(link) || link)
      .slice(0, 20);
    const headingBlock = d.headings && d.headings.length ? ` ${d.headings.join(" ")}` : "";
    const harvestedBlock = [d.ogTitle || "", d.ogDescription || "", (d.keyphrases || []).join(" ")].filter(Boolean).join(" ");
    return {
      id: d.id,
      title: d.title,
      path: d.protocol === "gopher" ? `Gopher/${host}` : `Organic/${host}`,
      url: d.url,
      field: d.field || "web",
      source: d.source,
      authority: d.protocol === "gopher" ? 0.78 : d.source === "direct-domain-organic" ? 0.85 : 0.72,
      citations,
      text: `${d.title}.${headingBlock} ${d.snippet} ${d.text} ${harvestedBlock}`.trim(),
      headings: d.headings,
      meta_description: d.metaDescription || d.snippet,
      meta_keywords: [...(d.metaKeywords || []), ...(d.keyphrases || [])].slice(0, 20),
      indexed_at: d.crawledAt,
      expires_at: expires,
    };
  });
}

function extractWeatherLocation(query: string): string | null {
  const m = query.match(/\b(?:weather|forecast|temperature)\s+(?:in\s+|for\s+)?([a-z][a-z\s.-]{1,40})$/i) ||
    query.match(/^([a-z][a-z\s.-]{1,40})\s+(?:weather|forecast|temperature)\b/i);
  return m ? m[1].trim() : null;
}

/**
 * #1 Common Crawl CDX open-web discovery (cookie-free, timeout <= 3.5s).
 */
async function queryCommonCrawlCdx(
  query: string,
  fetcher: OrganicHttpsFetcher,
): Promise<{ urls: string[]; status: number; ms: number; error?: string }> {
  const t0 = Date.now();
  const terms = [
    ...new Set(
      query
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((t) => t.length >= 3 && !["the", "and", "for", "how", "what", "with", "from", "that", "this", "make"].includes(t)),
    ),
  ];
  const keywords = terms.length > 0 ? terms.slice(0, 2) : [query.toLowerCase().replace(/[^a-z0-9]+/g, "")].filter((k) => k.length >= 3);
  if (keywords.length === 0) {
    return { urls: [], status: 0, ms: Date.now() - t0 };
  }
  try {
    const ccIndex = await resolveLatestCommonCrawlIndex(fetcher);
    const responses = await Promise.all(
      keywords.map(async (keyword) => {
        const cdxUrl = `https://index.commoncrawl.org/${ccIndex}?url=*${encodeURIComponent(keyword)}*&output=json&limit=20&filter=status:200&filter=mime:text/html`;
        try {
          return await Promise.race([
            fetcher(cdxUrl, { Accept: "application/json" }),
            new Promise<never>((_, reject) => setTimeout(() => reject(new Error("cc-cdx timeout")), 2600)),
          ]);
        } catch {
          return { status: 0, body: "" };
        }
      }),
    );
    const urls: string[] = [];
    const seenHosts = new Set<string>();
    let bestStatus = 0;
    for (const res of responses) {
      if (res.status > bestStatus) bestStatus = res.status;
      if (res.status !== 200 || !res.body) continue;
      for (const line of res.body.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed.startsWith("{")) continue;
        try {
          const rec = JSON.parse(trimmed) as { url?: string };
          const canon = canonicalizeUrl(rec.url || "");
          if (!canon || !canon.startsWith("https://") || isForbiddenScraperUrl(canon)) continue;
          const host = normalizedHost(canon);
          if (!host || seenHosts.has(host)) continue;
          seenHosts.add(host);
          urls.push(canon);
          if (urls.length >= 12) break;
        } catch {
          /* ignore malformed NDJSON line */
        }
      }
      if (urls.length >= 12) break;
    }
    return { urls, status: bestStatus, ms: Date.now() - t0 };
  } catch (err) {
    return { urls: [], status: 0, ms: Date.now() - t0, error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * #3 Robots-compliant sitemap.xml discovery (capped & timeout-guarded).
 */
async function discoverSitemapUrls(
  originUrl: string,
  query: string,
  fetcher: OrganicHttpsFetcher,
): Promise<string[]> {
  try {
    const origin = new URL(originUrl).origin;
    let sitemapUrl = `${origin}/sitemap.xml`;
    let robotsBody = "";
    try {
      const robotsRes = await Promise.race([
        fetcher(`${origin}/robots.txt`, { Accept: "text/plain" }),
        new Promise<never>((_, reject) => setTimeout(() => reject(new Error("robots timeout")), 1500)),
      ]);
      if (robotsRes.status === 200 && robotsRes.body) {
        robotsBody = robotsRes.body;
        const smMatch = robotsBody.match(/^\s*Sitemap:\s*(https?:\/\/\S+)/im);
        if (smMatch?.[1]) {
          const safeSm = sanitizeExternalUrl(smMatch[1].trim());
          if (safeSm && !isForbiddenScraperUrl(safeSm)) sitemapUrl = safeSm;
        }
      }
    } catch {
      /* robots.txt unavailable; proceed with default sitemap.xml */
    }

    const smRes = await Promise.race([
      fetcher(sitemapUrl, { Accept: "application/xml,text/xml" }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("sitemap timeout")), 2000)),
    ]);
    if (smRes.status !== 200 || !smRes.body || !smRes.body.includes("<loc")) return [];
    const candidates = parseSitemapXml(smRes.body, query, isForbiddenScraperUrl, 6);
    if (!robotsBody) return candidates;
    return candidates.filter((u) => {
      try {
        const path = new URL(u).pathname;
        return parseRobots(robotsBody, path).allowed;
      } catch {
        return false;
      }
    });
  } catch {
    return [];
  }
}

export async function crawlOrganicWeb(
  query: string,
  opts: {
    dns?: DnsEngine;
    fetcher?: OrganicHttpsFetcher;
    gopherFetcher?: OrganicGopherFetcher;
    index?: OrganicIndex;
    deepCrawl?: boolean;
    isPrivate?: boolean;
    /** Correlated primary URLs/domains/keywords harvested from prior Web Compare metadata. */
    correlationSeeds?: { urls: string[]; domains: string[]; relatedKeywords: string[] };
  } = {},
): Promise<OrganicCrawlReport> {
  const started = Date.now();
  const fetcher = opts.fetcher || defaultOrganicHttpsFetcher;
  const gopherFetcher = opts.gopherFetcher || fetchGopherTcp;
  const index = opts.index || getOrganicIndex();
  const isPrivate = opts.isPrivate === true;
  const rotatedDohResolver = opts.dns?.nextSearchResolver().id || null;
  index.load();

  const sources: OrganicSourceStatus[] = [];
  const dnsSamples: OrganicDnsSample[] = [];
  const newlyCrawled: OrganicDocument[] = [];
  const outboundCandidates: string[] = [];
  const primaryDomainsForSitemap = new Set<string>();
  const now = new Date().toISOString();

  // 15-DNS resolution race for key organic hosts
  if (opts.dns) {
    const hosts = ["en.wikipedia.org", "gopher.floodgap.com", "index.commoncrawl.org"];
    await Promise.all(
      hosts.map(async (hostname) => {
        try {
          const r = await opts.dns!.lookup(hostname, "race");
          const fastest = r.results.filter((x) => x.ok).sort((a, b) => a.latencyMs - b.latencyMs)[0];
          dnsSamples.push({
            hostname,
            chosen: r.chosen,
            latencyMs: fastest ? fastest.latencyMs : 0,
            records: r.addresses,
            resolvers: r.results.length,
          });
        } catch {
          /* non-fatal */
        }
      }),
    );
  }

  const terms = query
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2);

  const tasks: Array<Promise<void>> = [];

  // 1. Live RFC 1436 Gopher TCP crawl (cached for 10 min unless deepCrawl or empty)
  const existingGopher = index.getAll().filter((d) => d.protocol === "gopher").length;
  const shouldCrawlGopher = opts.deepCrawl || existingGopher < 5 || Date.now() - lastGopherCrawlAt > 10 * 60 * 1000;
  if (shouldCrawlGopher) {
    lastGopherCrawlAt = Date.now();
    for (const hole of PUBLIC_GOPHERHOLES.slice(0, opts.deepCrawl ? 4 : 2)) {
      tasks.push(
        (async () => {
          const res = await gopherFetcher(hole.host, hole.port, hole.selector, 2200);
          if (res.ok && res.body) {
            const docs = parseGopherToOrganicDocs(res.body, hole.host, hole.port, hole.selector);
            newlyCrawled.push(...docs);
            sources.push({ name: `gopher:${hole.host}`, protocol: "gopher", ok: true, status: 200, ms: res.ms, count: docs.length });
          } else {
            sources.push({ name: `gopher:${hole.host}`, protocol: "gopher", ok: false, status: 0, ms: res.ms, count: 0, error: res.error });
          }
        })(),
      );
    }
  }

  // #1 Common Crawl CDX open-web discovery (timeout <= 3.5s, cookie-free)
  tasks.push(
    (async () => {
      const cc = await queryCommonCrawlCdx(query, fetcher);
      for (const u of cc.urls) {
        outboundCandidates.push(u);
        try {
          primaryDomainsForSitemap.add(new URL(u).origin);
        } catch {
          /* ignore */
        }
      }
      sources.push({
        name: "common-crawl-cdx",
        protocol: "https",
        ok: cc.urls.length > 0,
        status: cc.status,
        ms: cc.ms,
        count: cc.urls.length,
        error: cc.error,
      });
    })(),
  );

  // 2. Direct Wikipedia REST summary + MediaWiki encyclopedia corpus + #2 primary-source external link extraction
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const slug = encodeURIComponent(query.trim().replace(/\s+/g, "_"));
        const summaryUrl = `https://en.wikipedia.org/api/rest_v1/page/summary/${slug}`;
        const res = await fetcher(summaryUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as {
            title?: string;
            extract?: string;
            description?: string;
            content_urls?: { desktop?: { page?: string } };
          };
          const pageUrl = canonicalizeUrl(json.content_urls?.desktop?.page || "");
          if (json.title && pageUrl && json.extract) {
            let outLinks: string[] = [];
            try {
              const pageRes = await fetcher(pageUrl, {});
              if (pageRes.status === 200) {
                const parsed = extractCleanHtml(pageRes.body, pageUrl);
                outLinks = parsed.outLinks;
                // #2 Extract real primary-source external https:// URLs from Wikipedia references
                const primaryRefs = extractPrimarySourceLinks(outLinks, pageUrl, isForbiddenScraperUrl, 6);
                for (const ref of primaryRefs) {
                  outboundCandidates.push(ref);
                  try {
                    primaryDomainsForSitemap.add(new URL(ref).origin);
                  } catch {
                    /* ignore */
                  }
                }
              }
            } catch {
              /* summary is still valid */
            }
            newlyCrawled.push({
              id: `wiki-direct-${Buffer.from(pageUrl).toString("base64url").slice(0, 24)}`,
              url: pageUrl,
              title: sanitizeText(json.title, 160),
              snippet: sanitizeSnippet(json.extract, 220),
              text: sanitizeText(`${json.title}. ${json.description || ""} ${json.extract}`, 1800),
              outLinks,
              protocol: "https",
              source: "wikipedia-organic",
              field: "encyclopedia",
              crawledAt: now,
            });
            sources.push({ name: "wikipedia-direct", protocol: "https", ok: true, status: 200, ms: Date.now() - t0, count: 1 });
            return;
          }
        }
        sources.push({ name: "wikipedia-direct", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "wikipedia-direct", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const limit = opts.deepCrawl ? 14 : 8;
        const apiUrl = `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(query)}&format=json&srlimit=${limit}`;
        const res = await fetcher(apiUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { query?: { search?: Array<{ title: string; snippet?: string }> } };
          const rows = json.query?.search || [];
          let added = 0;
          for (const row of rows) {
            const title = sanitizeText(row.title, 160);
            const snippet = sanitizeSnippet(row.snippet || row.title, 220);
            const pageUrl = canonicalizeUrl(`https://en.wikipedia.org/wiki/${encodeURIComponent(row.title.replace(/ /g, "_"))}`);
            if (!title || !pageUrl) continue;
            newlyCrawled.push({
              id: `wiki-art-${Buffer.from(pageUrl).toString("base64url").slice(0, 24)}`,
              url: pageUrl,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: "wikipedia-organic",
              field: "encyclopedia",
              crawledAt: now,
            });
            added++;
          }
          // #2 Harvest primary-source external https:// links via MediaWiki prop=extlinks&ellimit=40 on top matches
          try {
            const extApiUrl = `https://en.wikipedia.org/w/api.php?action=query&generator=search&gsrsearch=${encodeURIComponent(query)}&gsrlimit=4&prop=extlinks&ellimit=40&format=json`;
            const extRes = await Promise.race([
              fetcher(extApiUrl, { Accept: "application/json" }),
              new Promise<never>((_, reject) => setTimeout(() => reject(new Error("extlinks timeout")), 2800)),
            ]);
            if (extRes.status === 200 && extRes.body) {
              const extJson = JSON.parse(extRes.body) as {
                query?: { pages?: Record<string, { extlinks?: Array<{ "*"?: string; url?: string }> }> };
              };
              const rawExtUrls: string[] = [];
              for (const page of Object.values(extJson.query?.pages || {})) {
                for (const link of page.extlinks || []) {
                  const u = link.url || link["*"] || "";
                  if (/^https?:\/\//i.test(u)) rawExtUrls.push(u.replace(/^http:\/\//i, "https://"));
                }
              }
              const primaryRefs = extractPrimarySourceLinks(rawExtUrls, "https://en.wikipedia.org/", isForbiddenScraperUrl, 14);
              for (const ref of primaryRefs) {
                outboundCandidates.push(ref);
                try {
                  primaryDomainsForSitemap.add(new URL(ref).origin);
                } catch {
                  /* ignore */
                }
              }
            }
          } catch {
            /* non-fatal */
          }
          sources.push({ name: "wikipedia-corpus", protocol: "https", ok: added > 0, status: 200, ms: Date.now() - t0, count: added });
          return;
        }
        sources.push({ name: "wikipedia-corpus", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "wikipedia-corpus", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 3. Direct Wikidata open knowledge graph entities
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const wdUrl = `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${encodeURIComponent(query)}&language=en&format=json&limit=6`;
        const res = await fetcher(wdUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { search?: Array<{ id?: string; label?: string; description?: string }> };
          const rows = (json.search || []).filter((r) => r.id && r.label);
          for (const row of rows) {
            const url = `https://www.wikidata.org/wiki/${row.id}`;
            const title = sanitizeText(row.label!, 160);
            const snippet = sanitizeSnippet(row.description || `Wikidata open knowledge graph entity ${row.id}`, 220);
            newlyCrawled.push({
              id: `wikidata-${row.id}`,
              url,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 900),
              outLinks: [],
              protocol: "https",
              source: "wikidata-organic",
              field: "reference",
              crawledAt: now,
            });
          }
          sources.push({ name: "wikidata", protocol: "https", ok: rows.length > 0, status: 200, ms: Date.now() - t0, count: rows.length });
          return;
        }
        sources.push({ name: "wikidata", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "wikidata", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 4. Direct Open RSS/Atom Feeds (NASA, Hacker News, BBC Tech, NPR)
  for (const feed of OPEN_RSS_FEEDS) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        try {
          const res = await fetcher(feed.url, {});
          if (res.status === 200) {
            const items = parseRssOrAtom(res.body, feed.url).slice(0, 18);
            let count = 0;
            for (const item of items) {
              const canon = canonicalizeUrl(item.link);
              if (!canon || !/^https?:\/\//i.test(canon) || isForbiddenScraperUrl(canon)) continue;
              const title = sanitizeText(item.title, 160);
              const snippet = sanitizeSnippet(item.text || item.title, 220);
              if (!title || isErrorPageText(title, `${title} ${snippet} ${feed.name}`)) continue;
              newlyCrawled.push({
                id: `rss-${Buffer.from(canon).toString("base64url").slice(0, 24)}`,
                url: canon,
                title,
                snippet,
                text: sanitizeText(`${title}. ${item.text}`, 1400),
                outLinks: [feed.url],
                protocol: "https",
                source: `rss:${feed.name}`,
                field: feed.field,
                crawledAt: now,
              });
              count++;
            }
            sources.push({ name: feed.name, protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
            return;
          }
          sources.push({ name: feed.name, protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
        } catch (err) {
          sources.push({ name: feed.name, protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
        }
      })(),
    );
  }

  // 5. Direct Open-Meteo geocoding + live weather forecast for weather queries
  const weatherPlace = extractWeatherLocation(query);
  if (weatherPlace) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        try {
          const geoUrl = `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(weatherPlace)}&count=3&language=en&format=json`;
          const geoRes = await fetcher(geoUrl, {});
          if (geoRes.status === 200) {
            const geoJson = JSON.parse(geoRes.body) as {
              results?: Array<{ name: string; admin1?: string; country?: string; latitude: number; longitude: number }>;
            };
            const places = geoJson.results || [];
            let count = 0;
            for (const p of places.slice(0, 2)) {
              const fcUrl = `https://api.open-meteo.com/v1/forecast?latitude=${p.latitude}&longitude=${p.longitude}&current=temperature_2m,relative_humidity_2m,wind_speed_10m&temperature_unit=fahrenheit&wind_speed_unit=mph`;
              const fcRes = await fetcher(fcUrl, {});
              let summary = `Live weather coordinates (${p.latitude.toFixed(2)}, ${p.longitude.toFixed(2)}) for ${p.name}${p.admin1 ? ", " + p.admin1 : ""}${p.country ? ", " + p.country : ""}.`;
              if (fcRes.status === 200) {
                const fcJson = JSON.parse(fcRes.body) as {
                  current?: { temperature_2m?: number; relative_humidity_2m?: number; wind_speed_10m?: number };
                };
                if (fcJson.current) {
                  summary = `Current weather in ${p.name}${p.admin1 ? ", " + p.admin1 : ""}: ${fcJson.current.temperature_2m ?? "—"}°F, humidity ${fcJson.current.relative_humidity_2m ?? "—"}%, wind ${fcJson.current.wind_speed_10m ?? "—"} mph (Open-Meteo live meteorological data).`;
                }
              }
              const pageUrl = `https://open-meteo.com/en/docs?latitude=${p.latitude}&longitude=${p.longitude}`;
              newlyCrawled.push({
                id: `meteo-${p.name.toLowerCase().replace(/[^a-z0-9]/g, "")}-${count}`,
                url: pageUrl,
                title: `Weather Forecast for ${p.name}${p.admin1 ? ", " + p.admin1 : ""}${p.country ? " (" + p.country + ")" : ""}`,
                snippet: sanitizeSnippet(summary, 220),
                text: sanitizeText(`Weather forecast ${p.name} ${p.admin1 || ""} ${p.country || ""}. ${summary}`, 1200),
                outLinks: ["https://open-meteo.com/", "https://www.weather.gov/"],
                protocol: "https",
                source: "open-meteo-organic",
                field: "weather",
                crawledAt: now,
              });
              count++;
            }
            sources.push({ name: "open-meteo", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
            return;
          }
          sources.push({ name: "open-meteo", protocol: "https", ok: false, status: geoRes.status, ms: Date.now() - t0, count: 0 });
        } catch (err) {
          sources.push({ name: "open-meteo", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
        }
      })(),
    );
  }

  // 6. Direct official HTTPS domain crawl when query matches known open orgs/projects
  const directSeeds: Array<{ url: string; field: string }> = [];
  for (const term of terms) {
    const matched = DIRECT_DOMAIN_SEEDS[term];
    if (matched) directSeeds.push(...matched);
  }
  const urlMatch = query.match(/https?:\/\/\S+/i);
  if (urlMatch) {
    const canonMatch = canonicalizeUrl(urlMatch[0]);
    if (canonMatch && !isForbiddenScraperUrl(canonMatch)) {
      directSeeds.push({ url: canonMatch, field: "web" });
    }
  }

  for (const seed of directSeeds.slice(0, 3)) {
    tasks.push(
      (async () => {
        const t0 = Date.now();
        try {
          const res = await fetcher(seed.url, {});
          if (res.status >= 200 && res.status < 300) {
            const parsed = extractCleanHtml(res.body, seed.url);
            if (parsed.ok) {
              const finalUrl = parsed.canonicalUrl || canonicalizeUrl(seed.url) || seed.url;
              newlyCrawled.push({
                id: `direct-${Buffer.from(finalUrl).toString("base64url").slice(0, 24)}`,
                url: finalUrl,
                title: parsed.title,
                snippet: parsed.snippet,
                text: parsed.text,
                outLinks: parsed.outLinks,
                headings: parsed.headings,
                publishedAt: parsed.publishedAt,
                canonicalUrl: parsed.canonicalUrl,
                protocol: "https",
                source: "direct-domain-organic",
                field: seed.field,
                crawledAt: now,
              });
              try {
                primaryDomainsForSitemap.add(new URL(finalUrl).origin);
              } catch {
                /* ignore */
              }
              sources.push({ name: `direct:${new URL(finalUrl).hostname}`, protocol: "https", ok: true, status: res.status, ms: Date.now() - t0, count: 1 });
              return;
            }
          }
          sources.push({ name: `direct:${seed.url}`, protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
        } catch (err) {
          sources.push({ name: `direct:${seed.url}`, protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
        }
      })(),
    );
  }

  // 7. Hacker News Algolia API — real external web article https:// URLs
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const limit = opts.deepCrawl ? 35 : 25;
        const apiUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(query)}&tags=story&hitsPerPage=${limit}`;
        const res = await fetcher(apiUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as {
            hits?: Array<{ title?: string; url?: string; objectID?: string; points?: number; num_comments?: number; story_text?: string }>;
          };
          let count = 0;
          for (const h of json.hits || []) {
            const title = sanitizeText(h.title || "", 160);
            const rawUrl = (h.url || "").trim();
            const articleUrl = canonicalizeUrl(
              /^https?:\/\//i.test(rawUrl)
                ? rawUrl
                : h.objectID
                  ? `https://news.ycombinator.com/item?id=${h.objectID}`
                  : "",
            );
            if (!title || !articleUrl || isForbiddenScraperUrl(articleUrl)) continue;
            let host = "web";
            try { host = new URL(articleUrl).hostname; } catch { /* ignore */ }
            const snippet = sanitizeSnippet(
              h.story_text || `${title} — published on ${host} (${h.points || 0} points, ${h.num_comments || 0} comments).`,
              220,
            );
            newlyCrawled.push({
              id: `hn-${Buffer.from(articleUrl).toString("base64url").slice(0, 24)}`,
              url: articleUrl,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1400),
              outLinks: [],
              protocol: "https",
              source: "hn-algolia-organic",
              field: "web",
              crawledAt: now,
            });
            if (/^https:\/\//i.test(articleUrl) && !host.includes("ycombinator.com") && outboundCandidates.length < 28) {
              outboundCandidates.push(articleUrl);
              try {
                primaryDomainsForSitemap.add(new URL(articleUrl).origin);
              } catch {
                /* ignore */
              }
            }
            count++;
          }
          sources.push({ name: "hn-algolia", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "hn-algolia", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "hn-algolia", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 8. StackExchange Search API (finance/money + stackoverflow)
  tasks.push(
    (async () => {
      const t0 = Date.now();
      const ql = query.toLowerCase();
      const sites: string[] = [];
      if (/\b(money|invest|income|finance|tax|budget|salary|stock|wealth|earn)\b/.test(ql)) sites.push("money");
      sites.push("stackoverflow");
      let count = 0;
      for (const site of sites) {
        try {
          const apiUrl = `https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q=${encodeURIComponent(query)}&site=${site}&pagesize=15`;
          const res = await fetcher(apiUrl, {});
          if (res.status !== 200) continue;
          const json = JSON.parse(res.body) as {
            items?: Array<{ title?: string; link?: string; tags?: string[]; score?: number; answer_count?: number }>;
          };
          for (const item of json.items || []) {
            const title = sanitizeText(item.title || "", 160);
            const link = canonicalizeUrl(item.link || "");
            if (!title || !link || !/^https?:\/\//i.test(link) || isForbiddenScraperUrl(link)) continue;
            const tags = (item.tags || []).join(", ");
            const snippet = sanitizeSnippet(
              `${title} — StackExchange (${site}): ${item.answer_count || 0} answers, score ${item.score || 0}${tags ? " · tags: " + tags : ""}.`,
              220,
            );
            newlyCrawled.push({
              id: `se-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: `stackexchange-${site}`,
              field: site === "money" ? "finance" : "technology",
              crawledAt: now,
            });
            count++;
          }
        } catch { /* ignore */ }
      }
      sources.push({ name: "stackexchange", protocol: "https", ok: count > 0, status: count > 0 ? 200 : 0, ms: Date.now() - t0, count });
    })(),
  );

  // 9. Wikibooks & Wiktionary OpenSearch
  tasks.push(
    (async () => {
      const t0 = Date.now();
      let count = 0;
      for (const [host, srcName] of [["en.wikibooks.org", "wikibooks"], ["en.wiktionary.org", "wiktionary"]] as const) {
        try {
          const osUrl = `https://${host}/w/api.php?action=opensearch&search=${encodeURIComponent(query)}&limit=10&format=json`;
          const res = await fetcher(osUrl, {});
          if (res.status !== 200) continue;
          const arr = JSON.parse(res.body) as [string, string[], string[], string[]];
          const titles = arr[1] || [];
          const descs = arr[2] || [];
          const urls = arr[3] || [];
          for (let i = 0; i < Math.min(titles.length, urls.length); i++) {
            const title = sanitizeText(titles[i] || "", 160);
            const link = canonicalizeUrl(urls[i] || "");
            if (!title || !link || !/^https?:\/\//i.test(link)) continue;
            const snippet = sanitizeSnippet(descs[i] || `${title} — ${srcName} open reference`, 220);
            newlyCrawled.push({
              id: `${srcName}-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1000),
              outLinks: [],
              protocol: "https",
              source: `${srcName}-organic`,
              field: "reference",
              crawledAt: now,
            });
            count++;
          }
        } catch { /* ignore */ }
      }
      sources.push({ name: "wikibooks-wiktionary", protocol: "https", ok: count > 0, status: count > 0 ? 200 : 0, ms: Date.now() - t0, count });
    })(),
  );

  // 10. Archive.org Advanced Search JSON
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const archUrl = `https://archive.org/advancedsearch.php?q=${encodeURIComponent(query)}&fl[]=identifier&fl[]=title&fl[]=description&rows=15&output=json`;
        const res = await fetcher(archUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { response?: { docs?: Array<{ identifier?: string; title?: string; description?: string | string[] }> } };
          let count = 0;
          for (const row of json.response?.docs || []) {
            const id = (row.identifier || "").trim();
            const title = sanitizeText(row.title || id, 160);
            if (!id || !title) continue;
            const rawDesc = Array.isArray(row.description) ? row.description.join(" ") : (row.description || "");
            const snippet = sanitizeSnippet(rawDesc || `Internet Archive open resource: ${title}`, 220);
            const link = `https://archive.org/details/${encodeURIComponent(id)}`;
            newlyCrawled.push({
              id: `arch-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1200),
              outLinks: [],
              protocol: "https",
              source: "archive-org",
              field: "archive",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "archive.org", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "archive.org", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "archive.org", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 11. OpenLibrary Search JSON
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const olUrl = `https://openlibrary.org/search.json?q=${encodeURIComponent(query)}&limit=15`;
        const res = await fetcher(olUrl, {});
        if (res.status === 200) {
          const json = JSON.parse(res.body) as { docs?: Array<{ key?: string; title?: string; author_name?: string[]; first_publish_year?: number }> };
          let count = 0;
          for (const row of json.docs || []) {
            const key = (row.key || "").trim();
            const title = sanitizeText(row.title || "", 160);
            if (!key || !title) continue;
            const author = (row.author_name || []).slice(0, 2).join(", ");
            const year = row.first_publish_year ? ` (${row.first_publish_year})` : "";
            const snippet = sanitizeSnippet(`${title}${author ? " by " + author : ""}${year} — Open Library open book record.`, 220);
            const link = `https://openlibrary.org${key}`;
            newlyCrawled.push({
              id: `ol-${Buffer.from(link).toString("base64url").slice(0, 24)}`,
              url: link,
              title,
              snippet,
              text: sanitizeText(`${title}. ${snippet}`, 1000),
              outLinks: [],
              protocol: "https",
              source: "openlibrary-organic",
              field: "books",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "openlibrary", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "openlibrary", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "openlibrary", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 12. DOAJ Open Access Journals API — diverse independent academic & publisher domains
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const doajUrl = `https://doaj.org/api/search/articles/${encodeURIComponent(query)}?pageSize=6`;
        const res = await Promise.race([
          fetcher(doajUrl, { Accept: "application/json" }),
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("doaj timeout")), 3000)),
        ]);
        if (res.status === 200 && res.body) {
          const json = JSON.parse(res.body) as {
            results?: Array<{
              id?: string;
              bibjson?: {
                title?: string;
                abstract?: string;
                year?: string;
                journal?: { title?: string };
                link?: Array<{ url?: string; type?: string }>;
              };
            }>;
          };
          let count = 0;
          for (const item of json.results || []) {
            const bj = item.bibjson;
            const rawUrl = bj?.link?.find((l) => l.type === "fulltext" && l.url)?.url || bj?.link?.[0]?.url || "";
            const url = canonicalizeUrl(rawUrl.replace(/^http:\/\//i, "https://"));
            if (!url || !url.startsWith("https://") || isForbiddenScraperUrl(url)) continue;
            const title = sanitizeText(bj?.title || "", 160);
            if (!title) continue;
            const journal = bj?.journal?.title ? ` (${bj.journal.title})` : "";
            const abstractText = sanitizeText(bj?.abstract || `${title}${journal}`, 1400);
            const snippet = sanitizeSnippet(abstractText, 220);
            newlyCrawled.push({
              id: `doaj-${item.id || count}`,
              url,
              title,
              snippet,
              text: sanitizeText(`${title}${journal}. ${abstractText}`, 1800),
              outLinks: [],
              publishedAt: bj?.year ? `${bj.year}-01-01T00:00:00Z` : undefined,
              protocol: "https",
              source: "doaj-organic",
              field: "research",
              crawledAt: now,
            });
            outboundCandidates.push(url);
            try {
              primaryDomainsForSitemap.add(new URL(url).origin);
            } catch {
              /* ignore */
            }
            count++;
          }
          sources.push({ name: "doaj", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "doaj", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "doaj", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 13. arXiv Open Research Atom API
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const arxivUrl = `https://export.arxiv.org/api/query?search_query=all:${encodeURIComponent(query)}&max_results=8`;
        const res = await Promise.race([
          fetcher(arxivUrl, { Accept: "application/atom+xml,application/xml" }),
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("arxiv timeout")), 3000)),
        ]);
        if (res.status === 200 && res.body && res.body.includes("<entry")) {
          const entries = res.body.match(/<entry\b[^>]*>[\s\S]*?<\/entry>/gi) || [];
          let count = 0;
          for (const entry of entries) {
            const idMatch = entry.match(/<id>([^<]+)<\/id>/i);
            const titleMatch = entry.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
            const summaryMatch = entry.match(/<summary[^>]*>([\s\S]*?)<\/summary>/i);
            const pubMatch = entry.match(/<published>([^<]+)<\/published>/i);
            const url = canonicalizeUrl((idMatch?.[1] || "").trim().replace(/^http:\/\//i, "https://"));
            const title = sanitizeText(decodeHtmlEntities(titleMatch?.[1] || ""), 160);
            const summary = sanitizeText(decodeHtmlEntities(summaryMatch?.[1] || title), 1400);
            if (!url || !title) continue;
            newlyCrawled.push({
              id: `arxiv-${Buffer.from(url).toString("base64url").slice(0, 20)}`,
              url,
              title,
              snippet: sanitizeSnippet(summary, 220),
              text: sanitizeText(`${title}. ${summary}`, 1800),
              outLinks: [],
              publishedAt: pubMatch?.[1]?.trim(),
              protocol: "https",
              source: "arxiv-organic",
              field: "research",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "arxiv", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "arxiv", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "arxiv", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 14. GitHub Repositories API — open-source projects + external homepage crawling
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const ghUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(query)}&sort=stars&per_page=8`;
        const res = await Promise.race([
          fetcher(ghUrl, { Accept: "application/vnd.github+json" }),
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("github timeout")), 3000)),
        ]);
        if (res.status === 200 && res.body) {
          const json = JSON.parse(res.body) as {
            items?: Array<{
              id?: number;
              full_name?: string;
              html_url?: string;
              homepage?: string;
              description?: string;
              stargazers_count?: number;
              topics?: string[];
              pushed_at?: string;
            }>;
          };
          let count = 0;
          for (const repo of json.items || []) {
            const url = canonicalizeUrl(repo.html_url || "");
            if (!url || !repo.full_name) continue;
            const desc = sanitizeText(repo.description || repo.full_name, 1000);
            const topics = (repo.topics || []).slice(0, 6).join(", ");
            const text = sanitizeText(`${repo.full_name}. ${desc}${topics ? " Topics: " + topics : ""} (${repo.stargazers_count || 0} stars).`, 1400);
            const outLinks: string[] = [];
            if (repo.homepage && /^https?:\/\//i.test(repo.homepage)) {
              const hp = canonicalizeUrl(repo.homepage.replace(/^http:\/\//i, "https://"));
              if (hp && hp.startsWith("https://") && !isForbiddenScraperUrl(hp)) {
                outLinks.push(hp);
                outboundCandidates.push(hp);
                try {
                  primaryDomainsForSitemap.add(new URL(hp).origin);
                } catch {
                  /* ignore */
                }
              }
            }
            newlyCrawled.push({
              id: `gh-${repo.id || count}`,
              url,
              title: sanitizeText(repo.full_name, 160),
              snippet: sanitizeSnippet(text, 220),
              text,
              outLinks,
              publishedAt: repo.pushed_at,
              protocol: "https",
              source: "github-organic",
              field: "code",
              crawledAt: now,
            });
            count++;
          }
          sources.push({ name: "github", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "github", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "github", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // 15. Reddit Open JSON (opportunistic on residential IPs, graceful fallback on 403/rate-limit)
  tasks.push(
    (async () => {
      const t0 = Date.now();
      try {
        const rdUrl = `https://www.reddit.com/search.json?q=${encodeURIComponent(query)}&sort=relevance&limit=12`;
        const res = await Promise.race([
          fetcher(rdUrl, { Accept: "application/json" }),
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("reddit timeout")), 2500)),
        ]);
        if (res.status === 200 && res.body && res.body.trim().startsWith("{")) {
          const json = JSON.parse(res.body) as {
            data?: {
              children?: Array<{
                data?: {
                  id?: string;
                  title?: string;
                  selftext?: string;
                  permalink?: string;
                  url?: string;
                  subreddit?: string;
                  created_utc?: number;
                };
              }>;
            };
          };
          let count = 0;
          for (const child of json.data?.children || []) {
            const p = child.data;
            if (!p?.title || !p?.permalink) continue;
            const extUrl = p.url && /^https?:\/\//i.test(p.url) && !p.url.includes("reddit.com") && !p.url.includes("redd.it")
              ? canonicalizeUrl(p.url.replace(/^http:\/\//i, "https://"))
              : "";
            const url = extUrl || canonicalizeUrl(`https://www.reddit.com${p.permalink}`);
            if (!url || isForbiddenScraperUrl(url)) continue;
            const body = sanitizeText(p.selftext || `r/${p.subreddit || "reddit"} discussion: ${p.title}`, 1400);
            newlyCrawled.push({
              id: `reddit-${p.id || count}`,
              url,
              title: sanitizeText(p.title, 160),
              snippet: sanitizeSnippet(body, 220),
              text: sanitizeText(`${p.title}. ${body}`, 1600),
              outLinks: extUrl ? [extUrl] : [],
              publishedAt: p.created_utc ? new Date(p.created_utc * 1000).toISOString() : undefined,
              protocol: "https",
              source: "reddit-organic",
              field: "community",
              crawledAt: now,
            });
            if (extUrl && extUrl.startsWith("https://")) {
              outboundCandidates.push(extUrl);
            }
            count++;
          }
          sources.push({ name: "reddit-json", protocol: "https", ok: count > 0, status: 200, ms: Date.now() - t0, count });
          return;
        }
        sources.push({ name: "reddit-json", protocol: "https", ok: false, status: res.status, ms: Date.now() - t0, count: 0 });
      } catch (err) {
        sources.push({ name: "reddit-json", protocol: "https", ok: false, status: 0, ms: Date.now() - t0, count: 0, error: err instanceof Error ? err.message : String(err) });
      }
    })(),
  );

  // Web-to-Organic correlation seeding: expand open-web discovery with correlated primary URLs,
  // domains and related keywords learned from previously harvested website metadata (additive only).
  const seeds = opts.correlationSeeds;
  if (seeds && (seeds.urls.length || seeds.domains.length || seeds.relatedKeywords.length)) {
    const tSeed = Date.now();
    let seeded = 0;
    for (const u of seeds.urls) {
      const canon = canonicalizeUrl(u);
      if (canon && canon.startsWith("https://") && !isForbiddenScraperUrl(canon)) {
        outboundCandidates.push(canon);
        seeded++;
        try {
          primaryDomainsForSitemap.add(new URL(canon).origin);
        } catch {
          /* ignore */
        }
      }
    }
    for (const d of seeds.domains) {
      if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d)) {
        primaryDomainsForSitemap.add(`https://${d}`);
        seeded++;
      }
    }
    const relatedTasks = seeds.relatedKeywords.slice(0, 2).map(async (kw) => {
      const related = `${query} ${kw}`.trim();
      try {
        const cc = await queryCommonCrawlCdx(related, fetcher);
        for (const u of cc.urls.slice(0, 6)) {
          outboundCandidates.push(u);
          seeded++;
        }
      } catch {
        /* non-fatal */
      }
    });
    tasks.push(
      Promise.all(relatedTasks).then(() => {
        sources.push({ name: "metadata-correlation-seeds", protocol: "https", ok: seeded > 0, status: seeded > 0 ? 200 : 0, ms: Date.now() - tSeed, count: seeded });
      }),
    );
  }

  await Promise.all(tasks);

  // #3 Robots-compliant sitemap.xml discovery for up to 2 discovered primary domains
  const sitemapDomains = [...primaryDomainsForSitemap].slice(0, 3);
  if (sitemapDomains.length > 0) {
    const tSm = Date.now();
    const smArrays = await Promise.all(sitemapDomains.map((origin) => discoverSitemapUrls(origin, query, fetcher)));
    const smUrls = [...new Set(smArrays.flat())].slice(0, 6);
    for (const u of smUrls) outboundCandidates.push(u);
    sources.push({
      name: "sitemap-discovery",
      protocol: "https",
      ok: smUrls.length > 0,
      status: smUrls.length > 0 ? 200 : 0,
      ms: Date.now() - tSm,
      count: smUrls.length,
    });
  }

  // #2 + #1 + #3 Multi-hop outbound crawl on primary-source external URLs (Common Crawl, Wikipedia refs, sitemaps, HN)
  const seenOutbound = new Set<string>(newlyCrawled.map((d) => d.url));
  for (const doc of newlyCrawled) {
    for (const link of extractPrimarySourceLinks(doc.outLinks, doc.url, isForbiddenScraperUrl, 4)) {
      if (seenOutbound.has(link)) continue;
      outboundCandidates.push(link);
      seenOutbound.add(link);
    }
  }
  // Deduplicate hop targets by host for maximum open-web breadth
  const hopTargets: string[] = [];
  const hopHosts = new Set<string>();
  for (const rawTarget of outboundCandidates) {
    const canon = canonicalizeUrl(rawTarget);
    if (!canon || !canon.startsWith("https://") || isForbiddenScraperUrl(canon)) continue;
    const host = normalizedHost(canon);
    if (!host || hopHosts.has(host)) continue;
    hopHosts.add(host);
    hopTargets.push(canon);
    if (hopTargets.length >= (opts.deepCrawl ? 20 : 14)) break;
  }

  if (hopTargets.length > 0) {
    const tHop = Date.now();
    let hopCount = 0;
    await Promise.all(
      hopTargets.map(async (targetUrl) => {
        try {
          const res = await Promise.race([
            fetcher(targetUrl, {}),
            new Promise<never>((_, reject) => setTimeout(() => reject(new Error("hop timeout")), 3500)),
          ]);
          if (res.status >= 200 && res.status < 300) {
            const parsed = extractCleanHtml(res.body, targetUrl);
            if (parsed.ok) {
              const finalUrl = parsed.canonicalUrl || targetUrl;
              newlyCrawled.push({
                id: `hop-${Buffer.from(finalUrl).toString("base64url").slice(0, 24)}`,
                url: finalUrl,
                title: parsed.title,
                snippet: parsed.snippet,
                text: parsed.text,
                outLinks: parsed.outLinks,
                headings: parsed.headings,
                publishedAt: parsed.publishedAt,
                canonicalUrl: parsed.canonicalUrl,
                protocol: "https",
                source: "outbound-crawl",
                field: "web",
                crawledAt: now,
              });
              hopCount++;
            }
          }
        } catch { /* ignore */ }
      }),
    );
    sources.push({ name: "outbound-hop", protocol: "https", ok: hopCount > 0, status: hopCount > 0 ? 200 : 0, ms: Date.now() - tHop, count: hopCount });
  }

  // #5 Deduplicate newlyCrawled by canonical URL & normalized title
  const dedupedNew: OrganicDocument[] = [];
  const seenUrls = new Set<string>();
  const seenTitles = new Set<string>();
  for (const doc of newlyCrawled) {
    const canon = canonicalizeUrl(doc.canonicalUrl || doc.url);
    if (!canon || isForbiddenScraperUrl(canon) || seenUrls.has(canon)) continue;
    const tk = normalizeTitleKey(doc.title);
    if (tk.length >= 12 && seenTitles.has(tk)) continue;
    seenUrls.add(canon);
    if (tk.length >= 12) seenTitles.add(tk);
    dedupedNew.push({ ...doc, url: canon });
  }

  // #18 Strict Private Mode firewall: skip disk & ledger persistence when isPrivate === true
  if (!isPrivate) {
    index.upsertMany(dedupedNew, { isPrivate: false });
  }

  const allIndexed = isPrivate ? [...index.getAll(), ...dedupedNew] : index.getAll();
  const gopherCount = allIndexed.filter((d) => d.protocol === "gopher").length;
  const httpsCount = allIndexed.filter((d) => d.protocol === "https").length;
  const linkEdges = allIndexed.reduce((sum, d) => sum + d.outLinks.length, 0);

  const report: OrganicCrawlReport = {
    query,
    documents: dedupedNew,
    totalIndexed: allIndexed.length,
    gopherCount,
    httpsCount,
    linkEdges,
    sources,
    dns: dnsSamples,
    elapsedMs: Date.now() - started,
    indexPath: index.path,
    externalScrapersUsed: false,
    rotatedDohResolver,
  };
  lastOrganicCrawl = report;
  return report;
}

export interface IdleSpiderReport {
  crawled: number;
  refreshed: number;
  skippedFresh: number;
  skippedPrivate: boolean;
  urls: string[];
  elapsedMs: number;
}

/**
 * Background idle spidering with per-domain polite rate limiting and adaptive recrawl intervals.
 * Strictly no-ops in Private Mode.
 */
export async function runIdleSpiderPass(opts: {
  index?: OrganicIndex;
  fetcher?: OrganicHttpsFetcher;
  maxUrls?: number;
  minDomainIntervalMs?: number;
  isPrivate?: boolean;
} = {}): Promise<IdleSpiderReport> {
  const started = Date.now();
  if (opts.isPrivate) {
    return { crawled: 0, refreshed: 0, skippedFresh: 0, skippedPrivate: true, urls: [], elapsedMs: 0 };
  }
  const index = opts.index || getOrganicIndex();
  const fetcher = opts.fetcher || defaultOrganicHttpsFetcher;
  const maxUrls = Math.max(1, Math.min(opts.maxUrls ?? 4, 12));
  const limiter = new DomainRateLimiter(opts.minDomainIntervalMs ?? 250);
  index.load();

  const existing = index.getAll();
  const existingByUrl = new Map(existing.map((d) => [d.url, d]));
  const candidates: Array<{ url: string; refresh: boolean }> = [];
  let skippedFresh = 0;

  // 1. Stale documents due for adaptive recrawl
  for (const doc of existing) {
    if (doc.protocol !== "https") continue;
    if (shouldRecrawlDocument(doc)) {
      candidates.push({ url: doc.url, refresh: true });
    } else {
      skippedFresh++;
    }
    if (candidates.length >= maxUrls * 2) break;
  }

  // 2. Unindexed primary-source outLinks discovered during previous crawls
  const seenCand = new Set(candidates.map((c) => c.url));
  for (const doc of existing) {
    for (const link of doc.outLinks || []) {
      const canon = canonicalizeUrl(link);
      if (!canon || !canon.startsWith("https://") || isForbiddenScraperUrl(canon)) continue;
      if (existingByUrl.has(canon) || seenCand.has(canon)) continue;
      seenCand.add(canon);
      candidates.push({ url: canon, refresh: false });
      if (candidates.length >= maxUrls * 3) break;
    }
    if (candidates.length >= maxUrls * 3) break;
  }

  const crawledDocs: OrganicDocument[] = [];
  const crawledUrls: string[] = [];
  let refreshed = 0;
  const nowIso = new Date().toISOString();

  for (const cand of candidates) {
    if (crawledDocs.length >= maxUrls) break;
    await limiter.waitForSlot(cand.url);
    try {
      const res = await fetcher(cand.url, { Accept: "text/html,application/xhtml+xml,*/*;q=0.8" }, 2500);
      if (res.status < 200 || res.status >= 400 || !res.body) continue;
      const extracted = extractCleanHtml(res.body, cand.url);
      if (!extracted.ok || !extracted.title || isThinOrSpamContent(extracted.title, extracted.text, extracted.snippet)) continue;
      const finalUrl = canonicalizeUrl(extracted.canonicalUrl || cand.url);
      if (!finalUrl || isForbiddenScraperUrl(finalUrl)) continue;
      crawledDocs.push({
        id: `idle-${Buffer.from(finalUrl).toString("base64url").slice(0, 24)}`,
        url: finalUrl,
        title: extracted.title,
        snippet: extracted.snippet,
        text: extracted.text,
        outLinks: extracted.outLinks,
        headings: extracted.headings,
        publishedAt: extracted.publishedAt,
        canonicalUrl: extracted.canonicalUrl,
        protocol: "https",
        source: cand.refresh ? "idle-recrawl" : "idle-spider",
        field: "web",
        crawledAt: nowIso,
        lastCrawledAt: nowIso,
      });
      crawledUrls.push(finalUrl);
      if (cand.refresh) refreshed++;
    } catch {
      /* polite skip on network error */
    }
  }

  if (crawledDocs.length > 0) {
    index.upsertMany(crawledDocs, { isPrivate: false });
  }

  return {
    crawled: crawledDocs.length,
    refreshed,
    skippedFresh,
    skippedPrivate: false,
    urls: crawledUrls,
    elapsedMs: Date.now() - started,
  };
}
