import { mkdirSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const TRACKING_PARAM_PREFIXES = ["utm_"];
const TRACKING_PARAMS = new Set([
  "fbclid",
  "gclid",
  "dclid",
  "gbraid",
  "wbraid",
  "mc_cid",
  "mc_eid",
  "msclkid",
  "msockid",
  "igshid",
  "yclid",
  "ved",
  "ei",
  "srsltid",
  "sxsrf",
  "opi",
  "sca_esv",
  "usg",
  "ref_src",
  "ref_url",
  "_hsenc",
  "_hsmi",
  "mkt_tok",
  "si",
]);

const FORBIDDEN_SCHEMES = /^(?:javascript|data|file|vbscript|blob|about|mailto|tel):/i;

const BINARY_EXTENSIONS = /.(?:pdf|png|jpe?g|gif|webp|svg|ico|bmp|tiff|mp4|mp3|wav|ogg|webm|avi|mov|zip|gz|tar|tgz|rar|7z|exe|dmg|pkg|deb|rpm|apk|ipa|wasm|woff2?|ttf|otf|eot)$/i;

const DIRECTORY_OR_WIKI_HOSTS = new Set([
  "wikipedia.org",
  "wikimedia.org",
  "wikidata.org",
  "wiktionary.org",
  "wikibooks.org",
  "wikiquote.org",
  "wikisource.org",
  "wikiversity.org",
  "wikivoyage.org",
  "mediawiki.org",
  "creativecommons.org",
  "web.archive.org",
  "archive.org",
  "doi.org",
  "worldcat.org",
  "isbnsearch.org",
  "facebook.com",
  "twitter.com",
  "x.com",
  "instagram.com",
  "linkedin.com",
  "pinterest.com",
  "reddit.com",
  "news.ycombinator.com",
]);

export const MAX_ORGANIC_BODY_BYTES = 256 * 1024;

/**
 * #45 Hardened URL sanitizer: allows only https:, http:, and gopher: URLs.
 * Rejects javascript:, data:, file:, vbscript:, blob:, control chars, and embedded credentials.
 */
export function sanitizeExternalUrl(rawUrl: string): string | null {
  if (typeof rawUrl !== "string") return null;
  // Strip ASCII control characters and surrounding whitespace before scheme check
  const cleaned = rawUrl.replace(/[\u0000-\u001f\u007f]+/g, "").trim();
  if (!cleaned || FORBIDDEN_SCHEMES.test(cleaned)) return null;
  try {
    const parsed = new URL(cleaned);
    const proto = parsed.protocol.toLowerCase();
    if (proto !== "https:" && proto !== "http:" && proto !== "gopher:") return null;
    if (!parsed.hostname || parsed.username || parsed.password) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * #4 Canonical URL normalization:
 * Strips utm_*, fbclid, gclid, mc_cid, mc_eid, fragment noise, default ports,
 * lowercases host, and normalizes trailing slashes on non-root paths.
 */
export function canonicalizeUrl(rawUrl: string): string {
  const unwrapped = unwrapSearchRedirect(rawUrl);
  const safe = sanitizeExternalUrl(unwrapped || rawUrl);
  if (!safe) return "";
  try {
    const parsed = new URL(safe);
    parsed.hash = "";
    const proto = parsed.protocol.toLowerCase();
    if (proto === "gopher:") {
      return parsed.toString();
    }
    parsed.hostname = parsed.hostname.toLowerCase();
    if ((proto === "https:" && parsed.port === "443") || (proto === "http:" && parsed.port === "80")) {
      parsed.port = "";
    }
    const keys = [...parsed.searchParams.keys()];
    for (const key of keys) {
      const lower = key.toLowerCase();
      if (TRACKING_PARAMS.has(lower) || TRACKING_PARAM_PREFIXES.some((p) => lower.startsWith(p))) {
        parsed.searchParams.delete(key);
      }
    }
    // Sort remaining query params for deterministic canonical keys
    parsed.searchParams.sort();
    // Normalize trailing slashes on non-root paths
    if (parsed.pathname.length > 1 && parsed.pathname.endsWith("/")) {
      parsed.pathname = parsed.pathname.replace(/\/+$/, "") || "/";
    }
    return parsed.toString();
  } catch {
    return "";
  }
}

/**
 * #5 Near-duplicate title normalization key.
 */
export function normalizeTitleKey(title: string): string {
  let clean = title
    .toLowerCase()
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[^a-z0-9\s]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  // Strip common trailing encyclopedic suffixes if a substantial core remains
  const stripped = clean.replace(/\s+(?:wikipedia|wikidata|wikibooks|wiktionary)$/i, "").trim();
  if (stripped.length >= 12) clean = stripped;
  return clean.slice(0, 120);
}

/**
 * #8 Content-type pre-flight guard: skips non-text / binary responses.
 */
export function isAllowedTextContentType(contentType: string | null | undefined): boolean {
  if (!contentType || !contentType.trim()) return true;
  const mime = contentType.split(";")[0].trim().toLowerCase();
  if (!mime) return true;
  if (mime.startsWith("text/")) return true;
  if (
    mime === "application/json" ||
    mime === "application/xml" ||
    mime === "application/xhtml+xml" ||
    mime === "application/rss+xml" ||
    mime === "application/atom+xml" ||
    mime === "application/ld+json" ||
    mime.endsWith("+xml") ||
    mime.endsWith("+json")
  ) {
    return true;
  }
  return false;
}

/**
 * #16 Atomic crash-safe file write (write .tmp then renameSync).
 */
export function atomicWriteFileSync(targetPath: string, data: Buffer | string): void {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`;
  try {
    writeFileSync(tmpPath, data);
    renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      /* ignore cleanup error */
    }
    throw err;
  }
}

/**
 * #27 Thin-content & spam detector for ranking demotion.
 */
export function isThinOrSpamContent(title: string, text: string, snippet = ""): boolean {
  const combined = (text || snippet || "").trim();
  if (combined.length < 55) return true;
  const words = combined.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 3);
  if (words.length < 8) return true;
  const counts = new Map<string, number>();
  let maxFreq = 0;
  for (const w of words) {
    const c = (counts.get(w) || 0) + 1;
    counts.set(w, c);
    if (c > maxFreq) maxFreq = c;
  }
  // Excessive keyword stuffing (single word > 35% of all tokens in a substantial snippet)
  if (words.length >= 12 && maxFreq / words.length > 0.35) return true;
  // Excessive punctuation / doorway patterns in title
  if ((title.match(/[|!$\u2605]/g) || []).length >= 5) return true;
  if (/\b(?:buy cheap|click here now|free download crack|casino bonus|viagra|payday loan)\b/i.test(title + " " + combined)) {
    return true;
  }
  return false;
}

/**
 * #28 Query-aware snippet windowing: extracts a clean sentence/window around matched query terms.
 */
export function extractQueryAwareSnippet(text: string, query: string, maxLen = 220): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (!clean) return "";
  if (clean.length <= maxLen) return clean;

  const qLower = query.toLowerCase().trim();
  const qTerms = [...new Set(qLower.split(/[^a-z0-9]+/).filter((t) => t.length >= 2))];
  if (qTerms.length === 0) {
    const cut = clean.slice(0, maxLen);
    const sp = cut.lastIndexOf(" ");
    return (sp > 80 ? cut.slice(0, sp) : cut).trim() + "…";
  }

  // Split into sentence-like segments
  const sentences = clean.split(/(?<=[.!?])\s+/).filter((s) => s.length >= 20);
  if (sentences.length > 1) {
    let bestScore = -1;
    let bestIdx = 0;
    for (let i = 0; i < sentences.length; i++) {
      const sLower = sentences[i].toLowerCase();
      let score = 0;
      if (qLower.length >= 4 && sLower.includes(qLower)) score += 6;
      for (const t of qTerms) {
        if (sLower.includes(t)) score += 2;
      }
      // Slight preference for earlier sentences on ties
      score -= i * 0.05;
      if (score > bestScore) {
        bestScore = score;
        bestIdx = i;
      }
    }
    if (bestScore > 0) {
      let window = sentences[bestIdx];
      if (window.length < maxLen - 40 && bestIdx + 1 < sentences.length) {
        window = window + " " + sentences[bestIdx + 1];
      }
      if (window.length <= maxLen) return window;
      const cut = window.slice(0, maxLen);
      const sp = cut.lastIndexOf(" ");
      return (sp > 80 ? cut.slice(0, sp) : cut).trim() + "…";
    }
  }

  // Fallback: center window around first matching query term
  const lower = clean.toLowerCase();
  let matchPos = qLower.length >= 4 ? lower.indexOf(qLower) : -1;
  if (matchPos < 0) {
    for (const t of qTerms) {
      const p = lower.indexOf(t);
      if (p >= 0 && (matchPos < 0 || p < matchPos)) matchPos = p;
    }
  }
  if (matchPos < 0) {
    const cut = clean.slice(0, maxLen);
    const sp = cut.lastIndexOf(" ");
    return (sp > 80 ? cut.slice(0, sp) : cut).trim() + "…";
  }

  const startRaw = Math.max(0, matchPos - Math.floor(maxLen * 0.3));
  const start = startRaw > 0 ? Math.max(startRaw, clean.indexOf(" ", startRaw) + 1) : 0;
  const endRaw = Math.min(clean.length, start + maxLen);
  let slice = clean.slice(start, endRaw);
  if (endRaw < clean.length) {
    const sp = slice.lastIndexOf(" ");
    if (sp > 60) slice = slice.slice(0, sp);
    slice = slice.trim() + "…";
  }
  if (start > 0) slice = "…" + slice;
  return slice.trim();
}

/**
 * #2 Primary-source external link extraction from Wikipedia/directory pages.
 */
export function extractPrimarySourceLinks(
  outLinks: string[],
  sourceUrl: string,
  isForbidden: (u: string) => boolean,
  maxLinks = 8,
): string[] {
  let sourceHost = "";
  try {
    sourceHost = new URL(sourceUrl).hostname.toLowerCase();
  } catch {
    /* ignore */
  }
  const results: string[] = [];
  const seenHosts = new Set<string>();
  for (const raw of outLinks) {
    const canon = canonicalizeUrl(raw);
    if (!canon || !canon.startsWith("https://") || isForbidden(canon)) continue;
    try {
      const parsed = new URL(canon);
      const host = parsed.hostname.toLowerCase();
      if (!host || host === sourceHost) continue;
      if (BINARY_EXTENSIONS.test(parsed.pathname)) continue;
      const isDirOrWiki = [...DIRECTORY_OR_WIKI_HOSTS].some((d) => host === d || host.endsWith("." + d));
      if (isDirOrWiki) continue;
      if (seenHosts.has(host)) continue;
      seenHosts.add(host);
      results.push(canon);
      if (results.length >= maxLinks) break;
    } catch {
      continue;
    }
  }
  return results;
}

/**
 * #3 Parse <loc> entries from a sitemap.xml or sitemap index, prioritizing query-relevant URLs.
 */
export function parseSitemapXml(
  xml: string,
  query: string,
  isForbidden: (u: string) => boolean,
  maxUrls = 10,
): string[] {
  const locs: string[] = [];
  const seen = new Set<string>();
  const locRe = /<loc\b[^>]*>([\s\S]*?)<\/loc>/gi;
  let m: RegExpExecArray | null;
  while ((m = locRe.exec(xml)) !== null && locs.length < 200) {
    const raw = m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, "$1").trim();
    const canon = canonicalizeUrl(raw);
    if (!canon || !canon.startsWith("https://") || isForbidden(canon)) continue;
    if (BINARY_EXTENSIONS.test(canon) || canon.endsWith(".xml") || canon.endsWith(".xml.gz")) continue;
    if (seen.has(canon)) continue;
    seen.add(canon);
    locs.push(canon);
  }
  const qTerms = query.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length >= 2);
  if (qTerms.length === 0) return locs.slice(0, maxUrls);
  return locs
    .map((u) => {
      const lower = u.toLowerCase();
      let score = 0;
      for (const t of qTerms) {
        if (lower.includes(t)) score += 1;
      }
      return { u, score };
    })
    .sort((a, b) => b.score - a.score)
    .slice(0, maxUrls)
    .map((x) => x.u);
}

/**
 * Extract normalized hostname (strip leading www.) for domain-diversity & ledger tracking.
 */
export function normalizedHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

function decodeBingRedirectParam(uParam: string): string | null {
  if (!uParam) return null;
  if (/^https?:\/\//i.test(uParam)) return uParam;
  if (uParam.startsWith("a1") && uParam.length > 6) {
    try {
      const b64 = uParam.slice(2).replace(/-/g, "+").replace(/_/g, "/");
      const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
      const decoded = Buffer.from(b64 + pad, "base64").toString("utf8");
      if (/^https?:\/\//i.test(decoded)) return decoded;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Unwraps Google (/url?q=), DuckDuckGo (/l/?uddg=), Bing (/ck/a?u=a1..., r.bing.com),
 * Yahoo (r.search.yahoo.com/.../RU=.../), and Facebook (l.facebook.com/l.php?u=) redirect URLs.
 */
export function unwrapSearchRedirect(rawUrl: string): string {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  let current = rawUrl.trim();
  if (current.startsWith("//")) current = "https:" + current;
  for (let depth = 0; depth < 3; depth++) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      break;
    }
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();
    let unwrapped: string | null = null;
    if ((host === "google.com" || host.endsWith(".google.com")) && (path === "/url" || path === "/imgres")) {
      unwrapped = parsed.searchParams.get("q") || parsed.searchParams.get("url") || parsed.searchParams.get("imgrefurl");
    } else if (host.endsWith("duckduckgo.com") && parsed.searchParams.has("uddg")) {
      unwrapped = parsed.searchParams.get("uddg");
    } else if ((host === "bing.com" || host.endsWith(".bing.com")) && (path.startsWith("/ck/") || host === "r.bing.com")) {
      const uVal = parsed.searchParams.get("u") || parsed.searchParams.get("url") || parsed.searchParams.get("r");
      if (uVal) unwrapped = decodeBingRedirectParam(uVal);
    } else if (host.endsWith("search.yahoo.com") || host === "r.search.yahoo.com") {
      const ruMatch = parsed.pathname.match(/\/RU=([^/]+)/i);
      if (ruMatch) {
        try {
          unwrapped = decodeURIComponent(ruMatch[1]);
        } catch {
          unwrapped = ruMatch[1];
        }
      } else if (parsed.searchParams.has("u")) {
        unwrapped = parsed.searchParams.get("u");
      }
    } else if ((host === "l.facebook.com" || host === "lm.facebook.com") && parsed.searchParams.has("u")) {
      unwrapped = parsed.searchParams.get("u");
    } else if (parsed.searchParams.has("uddg")) {
      unwrapped = parsed.searchParams.get("uddg");
    }
    if (!unwrapped) break;
    let decoded = unwrapped.trim();
    if (decoded.startsWith("//")) decoded = "https:" + decoded;
    const safe = sanitizeExternalUrl(decoded);
    if (!safe || safe === current) break;
    current = safe;
  }
  return current;
}

/**
 * Deterministic lightweight English stemmer for query-term normalization.
 */
export function stemToken(token: string): string {
  const w = token.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (w.length <= 3) return w;
  if (w.endsWith("ies") && w.length > 4) return w.slice(0, -3) + "y";
  if (w.endsWith("ational") && w.length > 8) return w.slice(0, -5) + "e";
  if (w.endsWith("tion") && w.length > 6) return w.slice(0, -3);
  if (w.endsWith("ment") && w.length > 6) return w.slice(0, -4);
  if (w.endsWith("ness") && w.length > 6) return w.slice(0, -4);
  if (w.endsWith("ing") && w.length > 5) {
    const base = w.slice(0, -3);
    return base.length >= 3 && base[base.length - 1] === base[base.length - 2] ? base.slice(0, -1) : base;
  }
  if (w.endsWith("ed") && w.length > 4) {
    const base = w.slice(0, -2);
    return base.length >= 3 && base[base.length - 1] === base[base.length - 2] ? base.slice(0, -1) : base;
  }
  if (w.endsWith("er") && w.length > 4) return w.slice(0, -2);
  if (w.endsWith("ly") && w.length > 4) return w.slice(0, -2);
  if (w.endsWith("es") && w.length > 4) return w.slice(0, -2);
  if (w.endsWith("s") && !w.endsWith("ss") && !w.endsWith("us") && w.length > 3) return w.slice(0, -1);
  return w;
}

const QUERY_SYNONYMS: Record<string, string[]> = {
  money: ["income", "earn", "earnings", "cash", "finance"],
  income: ["money", "earnings", "revenue", "salary"],
  privacy: ["anonymity", "private", "confidential"],
  security: ["protection", "cybersecurity", "encryption"],
  crypto: ["cryptography", "encryption", "cipher"],
  browser: ["web", "navigator", "client"],
  guide: ["tutorial", "handbook", "howto"],
  tutorial: ["guide", "walkthrough", "howto"],
  fast: ["quick", "rapid", "speed"],
  code: ["programming", "coding", "software"],
  programming: ["coding", "development", "software"],
  free: ["gratis", "open", "zero-cost"],
  best: ["top", "recommended", "leading"],
  buy: ["purchase", "shop", "order"],
  fix: ["repair", "solve", "troubleshoot"],
};

/**
 * Expands query terms with stemmed roots and bounded synonyms for recall without noise.
 */
export function expandQueryTerms(query: string): { tokens: string[]; stems: string[]; synonyms: string[] } {
  const tokens = query
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2);
  const stems = [...new Set(tokens.map(stemToken).filter((s) => s.length >= 2))];
  const synSet = new Set<string>();
  for (const t of [...tokens, ...stems]) {
    const syns = QUERY_SYNONYMS[t];
    if (syns) {
      for (const s of syns) {
        if (!tokens.includes(s)) synSet.add(s);
      }
    }
  }
  return { tokens, stems, synonyms: [...synSet].slice(0, 8) };
}

/**
 * Bounded freshness decay multiplier [0.92, 1.12] based on publishedAt or crawledAt timestamp.
 */
export function computeFreshnessFactor(publishedAt?: string, crawledAt?: string, nowMs = Date.now()): number {
  const raw = publishedAt || crawledAt;
  if (!raw) return 1.0;
  const ts = Date.parse(raw);
  if (!Number.isFinite(ts) || ts <= 0) return 1.0;
  const ageDays = Math.max(0, (nowMs - ts) / 86_400_000);
  if (ageDays <= 7) return 1.12;
  if (ageDays <= 30) return 1.08;
  if (ageDays <= 90) return 1.04;
  if (ageDays <= 365) return 1.0;
  if (ageDays <= 365 * 3) return 0.96;
  return 0.92;
}

/**
 * Per-domain polite rate limiter to prevent hammering any host during organic crawling or idle spidering.
 */
export class DomainRateLimiter {
  private readonly lastRequestByHost = new Map<string, number>();
  readonly minIntervalMs: number;

  constructor(minIntervalMs = 250) {
    this.minIntervalMs = Math.max(0, minIntervalMs);
  }

  canRequestNow(urlOrHost: string, nowMs = Date.now()): boolean {
    const host = urlOrHost.includes("://") ? normalizedHost(urlOrHost) : urlOrHost.toLowerCase();
    if (!host) return true;
    const prev = this.lastRequestByHost.get(host) || 0;
    return nowMs - prev >= this.minIntervalMs;
  }

  async waitForSlot(urlOrHost: string): Promise<void> {
    const host = urlOrHost.includes("://") ? normalizedHost(urlOrHost) : urlOrHost.toLowerCase();
    if (!host || this.minIntervalMs <= 0) return;
    const now = Date.now();
    const prev = this.lastRequestByHost.get(host) || 0;
    const waitMs = prev + this.minIntervalMs - now;
    if (waitMs > 0) {
      await new Promise((r) => setTimeout(r, Math.min(waitMs, 2000)));
    }
    this.lastRequestByHost.set(host, Date.now());
  }

  markRequested(urlOrHost: string, nowMs = Date.now()): void {
    const host = urlOrHost.includes("://") ? normalizedHost(urlOrHost) : urlOrHost.toLowerCase();
    if (host) this.lastRequestByHost.set(host, nowMs);
  }
}

/**
 * Adaptive recrawl interval in milliseconds based on source category & protocol.
 */
export function adaptiveRecrawlIntervalMs(source: string, protocol: "https" | "gopher" = "https"): number {
  if (protocol === "gopher") return 72 * 3600_000;
  const s = (source || "").toLowerCase();
  if (s.includes("news") || s.includes("rss") || s.includes("feed")) return 6 * 3600_000;
  if (s.includes("sitemap") || s.includes("primary") || s.includes("visited")) return 24 * 3600_000;
  return 48 * 3600_000;
}

export function shouldRecrawlDocument(
  doc: { crawledAt?: string; lastCrawledAt?: string; source?: string; protocol?: "https" | "gopher" },
  nowMs = Date.now(),
): boolean {
  const ts = Date.parse(doc.lastCrawledAt || doc.crawledAt || "");
  if (!Number.isFinite(ts) || ts <= 0) return true;
  const interval = adaptiveRecrawlIntervalMs(doc.source || "", doc.protocol || "https");
  return nowMs - ts >= interval;
}
