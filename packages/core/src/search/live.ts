import type { DnsEngine } from "../dns/engine.js";
import type { CorpusDocument } from "./types.js";
import { scheduleMetadataHarvest, type HarvestOptions } from "./metadata-correlation.js";
import { canonicalizeUrl, sanitizeExternalUrl } from "./organic-utils.js";
import {
  buildPrivacyHeaders,
  enforceWikipediaCap,
  fetchViaProxy,
  getSearchProxy,
  unwrapRedirectUrl,
} from "./privacy.js";

export interface LiveHit {
  title: string;
  url: string;
  snippet: string;
  source: string;
}

export interface LiveSourceStatus {
  name: string;
  ok: boolean;
  status: number;
  ms: number;
  count: number;
  error?: string;
}

export interface LiveDnsSample {
  hostname: string;
  chosen: string | null;
  latencyMs: number;
  records: string[];
  resolvers: number;
}

export interface LiveScourReport {
  query: string;
  hits: LiveHit[];
  sources: LiveSourceStatus[];
  dns: LiveDnsSample[];
  elapsedMs: number;
  cookieFreeSession?: boolean;
  setCookieDiscarded?: number;
  rotatedDohResolver?: string | null;
}

export type LiveFetcher = (
  url: string,
  headers: Record<string, string>,
) => Promise<{ status: number; body: string; headers?: Record<string, string> }>;

const ELYSIUM_UA = "ElysiumX2/1.2 (live search; +https://elysium.local)";

const ENGINE_INTERNAL_HOSTS = [
  "duckduckgo.com",
  "bing.com",
  "r.bing.com",
  "go.microsoft.com",
  "yahoo.com",
  "search.yahoo.com",
  "r.search.yahoo.com",
  "google.com",
  "gstatic.com",
  "googleusercontent.com",
  "accounts.google.com",
  "support.google.com",
  "policies.google.com",
  "maps.google.com",
  "brave.com",
  "search.brave.com",
  "mojeek.com",
  "w3.org",
  "schema.org",
];

let lastReport: LiveScourReport | null = null;

export function lastLiveReport(): LiveScourReport | null {
  return lastReport;
}

export async function defaultLiveFetcher(
  url: string,
  headers: Record<string, string>,
): Promise<{ status: number; body: string; headers?: Record<string, string> }> {
  const safeHeaders = buildPrivacyHeaders(headers, { mode: "compare" });
  const proxyUrl = getSearchProxy();
  if (proxyUrl) {
    const proxied = await fetchViaProxy(url, proxyUrl, safeHeaders, 4000);
    return { status: proxied.status, body: proxied.body, headers: proxied.headers };
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    const res = await fetch(url, {
      headers: safeHeaders,
      credentials: "omit",
      redirect: "follow",
      signal: ctrl.signal,
    });
    // Explicitly strip/discard any incoming Set-Cookie headers so external engines never persist state
    const cleanResHeaders: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      if (k.toLowerCase() !== "set-cookie") cleanResHeaders[k] = v;
    });
    return { status: res.status, body: await res.text(), headers: cleanResHeaders };
  } finally {
    clearTimeout(timer);
  }
}

function decodeEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code) => String.fromCharCode(Number(code)))
    .replace(/&#x([0-9a-f]+);/gi, (_, code) => String.fromCharCode(parseInt(code, 16)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function isEngineInternalHost(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return ENGINE_INTERNAL_HOSTS.some((h) => host === h || host.endsWith("." + h));
  } catch {
    return true;
  }
}

function cleanExternalHitUrl(rawHref: string, baseOrigin = "https://duckduckgo.com"): string | null {
  if (!rawHref) return null;
  let candidate = rawHref.replace(/&amp;/g, "&").trim();
  if (candidate.startsWith("//")) candidate = "https:" + candidate;
  else if (candidate.startsWith("/")) {
    try {
      candidate = new URL(candidate, baseOrigin).toString();
    } catch {
      return null;
    }
  }
  const unwrapped = unwrapRedirectUrl(candidate);
  const safe = sanitizeExternalUrl(unwrapped || candidate);
  if (!safe) return null;
  const canon = canonicalizeUrl(safe);
  if (!canon || !/^https?:\/\//i.test(canon)) return null;
  if (isEngineInternalHost(canon)) return null;
  return canon;
}

export function parseHnAlgolia(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { hits?: Array<{ title?: string; url?: string; points?: number; author?: string }> };
    return (json.hits || [])
      .filter((item) => item.url && item.url.startsWith("http") && item.title)
      .map((item) => ({
        title: item.title!,
        url: canonicalizeUrl(item.url!) || item.url!,
        snippet: item.points ? `Discussion on Hacker News · ${item.points} points${item.author ? " by " + item.author : ""}` : item.title!,
        source: "hackernews",
      }));
  } catch {
    return [];
  }
}

export function parseWikidataSearch(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { search?: Array<{ id?: string; label?: string; description?: string }> };
    return (json.search || [])
      .filter((item) => item.id && item.label)
      .map((item) => ({
        title: item.label!,
        url: `https://www.wikidata.org/wiki/${item.id}`,
        snippet: item.description || `Wikidata entity ${item.id}`,
        source: "wikidata",
      }));
  } catch {
    return [];
  }
}

export function parseWikipediaSearch(body: string): LiveHit[] {
  try {
    const json = JSON.parse(body) as { query?: { search?: Array<{ title: string; snippet?: string }> } };
    return (json.query?.search || []).map((row) => ({
      title: row.title,
      url: "https://en.wikipedia.org/wiki/" + encodeURIComponent(row.title.replace(/ /g, "_")),
      snippet: decodeEntities(row.snippet || row.title),
      source: "wikipedia",
    }));
  } catch {
    return [];
  }
}

export function parseDuckDuckGoHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const re =
    /class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>[\s\S]*?(?:class="result__snippet"[^>]*>([\s\S]*?)<\/(?:a|td|div)>)?/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = cleanExternalHitUrl(match[1], "https://html.duckduckgo.com");
    if (!url || seen.has(url)) continue;
    seen.add(url);
    hits.push({
      title: decodeEntities(match[2]) || url,
      url,
      snippet: decodeEntities(match[3] || ""),
      source: "duckduckgo",
    });
    if (hits.length >= 15) break;
  }
  if (!hits.length) {
    for (const raw of body.match(/uddg=([^&"]+)/g) || []) {
      const url = cleanExternalHitUrl("https://duckduckgo.com/l/?" + raw, "https://duckduckgo.com");
      if (url && !seen.has(url)) {
        seen.add(url);
        hits.push({ title: url, url, snippet: "", source: "duckduckgo" });
        if (hits.length >= 15) break;
      }
    }
  }
  return hits;
}

export function parseDuckDuckGoLite(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const re =
    /<a[^>]+class=['"][^'"]*result-link[^'"]*['"][^>]*href=['"]([^'"]+)['"][^>]*>([\s\S]*?)<\/a>(?:[\s\S]{0,600}?class=['"][^'"]*result-snippet[^'"]*['"][^>]*>([\s\S]*?)<\/td>)?/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = cleanExternalHitUrl(match[1], "https://lite.duckduckgo.com");
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 3) continue;
    seen.add(url);
    hits.push({
      title,
      url,
      snippet: decodeEntities(match[3] || "") || title,
      source: "duckduckgo",
    });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseBingRss(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const itemRe = /<item>([\s\S]*?)<\/item>/gi;
  let match: RegExpExecArray | null;
  while ((match = itemRe.exec(body))) {
    const block = match[1];
    const titleMatch = block.match(/<title>([\s\S]*?)<\/title>/i);
    const linkMatch = block.match(/<link>([\s\S]*?)<\/link>/i);
    const descMatch = block.match(/<description>([\s\S]*?)<\/description>/i);
    if (!linkMatch) continue;
    const url = cleanExternalHitUrl(decodeEntities(linkMatch[1]), "https://www.bing.com");
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(titleMatch?.[1] || "") || url;
    seen.add(url);
    hits.push({
      title,
      url,
      snippet: decodeEntities(descMatch?.[1] || "") || title,
      source: "bing",
    });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseBingHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const blockRe = /<li[^>]+class="[^"]*b_algo[^"]*"[^>]*>([\s\S]*?)<\/li>/gi;
  let match: RegExpExecArray | null;
  while ((match = blockRe.exec(body))) {
    const block = match[1];
    const linkMatch = block.match(/<h2[^>]*>[\s\S]*?<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i);
    if (!linkMatch) continue;
    const url = cleanExternalHitUrl(linkMatch[1], "https://www.bing.com");
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(linkMatch[2]);
    if (title.length < 3) continue;
    const pMatch = block.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
    seen.add(url);
    hits.push({
      title,
      url,
      snippet: decodeEntities(pMatch?.[1] || "") || title,
      source: "bing",
    });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseYahooHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const linkRe = /<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = linkRe.exec(body))) {
    const rawHref = match[1];
    if (!rawHref.includes("/RU=") && !/^https?:\/\//i.test(rawHref)) continue;
    const url = cleanExternalHitUrl(rawHref, "https://search.yahoo.com");
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 5 || title.length > 180) continue;
    seen.add(url);
    hits.push({
      title,
      url,
      snippet: title,
      source: "yahoo",
    });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseGoogleHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const re = /<a[^>]+href="(\/url\?[^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = cleanExternalHitUrl(match[1], "https://www.google.com");
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 4) continue;
    seen.add(url);
    hits.push({
      title,
      url,
      snippet: title,
      source: "google",
    });
    if (hits.length >= 15) break;
  }
  return hits;
}

export function parseBraveHtml(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const re = /<a[^>]+href="(https?:\/\/[^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const url = cleanExternalHitUrl(match[1], "https://search.brave.com");
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 6 || title.length > 180) continue;
    seen.add(url);
    hits.push({
      title,
      url,
      snippet: title,
      source: "brave",
    });
    if (hits.length >= 12) break;
  }
  return hits;
}

export function parseGenericLinks(body: string, source: string, hostHint: string): LiveHit[] {
  const hits: LiveHit[] = [];
  const seen = new Set<string>();
  const re = /<a[^>]+href="(https?:\/\/[^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(body))) {
    const raw = match[1].replace(/&amp;/g, "&");
    if (raw.includes(hostHint)) continue;
    const url = cleanExternalHitUrl(raw, "https://" + hostHint);
    if (!url || seen.has(url)) continue;
    const title = decodeEntities(match[2]);
    if (title.length < 4) continue;
    seen.add(url);
    hits.push({ title, url, snippet: title, source });
    if (hits.length >= 10) break;
  }
  return hits;
}

export function parseGopherMenu(body: string): LiveHit[] {
  const hits: LiveHit[] = [];
  for (const line of body.split(/\r?\n/)) {
    if (!line || line.startsWith("i") || line.startsWith(".")) continue;
    const parts = line.slice(1).split("\t");
    if (parts.length < 3) continue;
    const title = parts[0].trim();
    const selector = parts[1];
    const host = parts[2];
    const port = parts[3] || "70";
    if (!title || !host) continue;
    hits.push({
      title,
      url: `https://gopher.floodgap.com/gopher/gw?a=gopher://${host}:${port}/${line[0]}${selector}`,
      snippet: `Gopher ${host}${selector}`,
      source: "gopher",
    });
    if (hits.length >= 6) break;
  }
  return hits;
}

function hashId(url: string): string {
  let h = 2166136261;
  for (let i = 0; i < url.length; i++) h = Math.imul(h ^ url.charCodeAt(i), 16777619);
  return "live-" + (h >>> 0).toString(16);
}

export function liveHitsToDocs(hits: LiveHit[]): CorpusDocument[] {
  return hits.map((hit) => ({
    id: hashId(hit.url),
    title: hit.title,
    path: "Live/" + hit.source,
    url: hit.url,
    field: "web",
    source: hit.source,
    authority: hit.source === "wikipedia" ? 0.86 : 0.72,
    citations: [],
    text: `${hit.title}. ${hit.snippet}`,
  }));
}

async function probe(
  name: string,
  url: string,
  headers: Record<string, string>,
  fetcher: LiveFetcher,
  parse: (body: string) => LiveHit[],
): Promise<{ status: LiveSourceStatus; hits: LiveHit[] }> {
  const started = Date.now();
  try {
    const res = await fetcher(url, headers);
    const hits = res.status >= 200 && res.status < 400 ? parse(res.body) : [];
    return {
      status: { name, ok: hits.length > 0, status: res.status, ms: Date.now() - started, count: hits.length },
      hits,
    };
  } catch (error) {
    return {
      status: {
        name,
        ok: false,
        status: 0,
        ms: Date.now() - started,
        count: 0,
        error: error instanceof Error ? error.message : String(error),
      },
      hits: [],
    };
  }
}

async function sampleDns(dns: DnsEngine | undefined, hosts: string[]): Promise<LiveDnsSample[]> {
  if (!dns) return [];
  const unique = [...new Set(hosts.filter(Boolean))].slice(0, 8);
  return Promise.all(
    unique.map(async (hostname) => {
      const started = Date.now();
      try {
        const lookup = await dns.lookup(hostname);
        return {
          hostname,
          chosen: lookup.chosen,
          latencyMs: Date.now() - started,
          records: lookup.addresses,
          resolvers: lookup.results.length,
        };
      } catch {
        return { hostname, chosen: null, latencyMs: Date.now() - started, records: [], resolvers: 0 };
      }
    }),
  );
}

export async function scourWeb(
  query: string,
  opts: { fetcher?: LiveFetcher; dns?: DnsEngine } = {},
): Promise<LiveScourReport> {
  const started = Date.now();
  const fetcher = opts.fetcher || defaultLiveFetcher;
  const q = encodeURIComponent(query);
  const wikiHeaders = buildPrivacyHeaders({ Accept: "application/json" }, { mode: "crawler" });
  const webHeaders = buildPrivacyHeaders({ Accept: "text/html,application/json" }, { mode: "compare" });
  const jobs = await Promise.all([
    probe(
      "wikipedia",
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${q}&utf8=&format=json&srlimit=8`,
      wikiHeaders,
      fetcher,
      parseWikipediaSearch,
    ),
    probe(
      "wikidata",
      `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${q}&language=en&format=json&limit=6`,
      wikiHeaders,
      fetcher,
      parseWikidataSearch,
    ),
    probe("hackernews", `https://hn.algolia.com/api/v1/search?query=${q}&hitsPerPage=8`, wikiHeaders, fetcher, parseHnAlgolia),
    probe("duckduckgo-html", `https://html.duckduckgo.com/html/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoHtml),
    probe("bing-rss", `https://www.bing.com/search?q=${q}&format=rss`, webHeaders, fetcher, parseBingRss),
    probe("mojeek", `https://www.mojeek.com/search?q=${q}`, webHeaders, fetcher, (body) =>
      parseGenericLinks(body, "mojeek", "mojeek.com"),
    ),
  ]);
  const seen = new Set<string>();
  const hits: LiveHit[] = [];
  for (const job of jobs) {
    for (const hit of job.hits) {
      if (seen.has(hit.url)) continue;
      seen.add(hit.url);
      hits.push(hit);
    }
  }
  const hosts = hits
    .map((h) => {
      try {
        return new URL(h.url).hostname;
      } catch {
        return "";
      }
    })
    .filter(Boolean);
  const dns = await sampleDns(opts.dns, hosts);
  const report: LiveScourReport = {
    query,
    hits,
    sources: jobs.map((j) => j.status),
    dns,
    elapsedMs: Date.now() - started,
    cookieFreeSession: true,
    rotatedDohResolver: opts.dns?.nextSearchResolver().id || null,
  };
  lastReport = report;
  return report;
}

let lastCompareSession: LiveScourReport | null = null;

export function lastCompareReport(): LiveScourReport | null {
  return lastCompareSession;
}

/**
 * Ephemeral, stateless, cookie-free multi-engine Web Compare scraper.
 * Scrapes DuckDuckGo (HTML & Lite), Bing (RSS & HTML), Yahoo, Google (non-JS HTML),
 * plus Brave Search & Mojeek as resilient fallbacks.
 * - Unwraps all redirect wrappers and strips click-tracking params.
 * - Strips all Client-Hints (Sec-CH-UA*), sends zero cookies, discards every Set-Cookie, disables cache.
 * - Strictly caps Wikipedia to max 2 URLs total per query (never falls back to Wikipedia flooding).
 * - Rotates per-search DoH resolver across the 15 built-in resolvers.
 */
export async function compareExternalWeb(
  query: string,
  opts: {
    fetcher?: LiveFetcher;
    dns?: DnsEngine;
    isPrivate?: boolean;
    /** Background Web-to-Organic metadata harvesting (default on; never in Private Mode). */
    harvestMetadata?: boolean;
    metadataFetcher?: HarvestOptions["fetcher"];
  } = {},
): Promise<LiveScourReport> {
  lastCompareSession = null;
  const started = Date.now();
  const rotatedResolver = opts.dns?.nextSearchResolver() || null;
  const baseFetcher = opts.fetcher || defaultLiveFetcher;

  // Stateless, cookie-free, Client-Hints-stripped ephemeral wrapper
  let setCookieDiscarded = 0;
  const fetcher: LiveFetcher = async (url, headers) => {
    const cleanHeaders = buildPrivacyHeaders(headers, { mode: "compare" });
    const res = await baseFetcher(url, cleanHeaders);
    if (res.headers) {
      const stripped: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (k.toLowerCase() === "set-cookie") {
          setCookieDiscarded += 1;
        } else {
          stripped[k] = v;
        }
      }
      return { status: res.status, body: res.body, headers: stripped };
    }
    return { status: res.status, body: res.body };
  };

  const q = encodeURIComponent(query);
  const webHeaders = buildPrivacyHeaders({}, { mode: "compare" });
  const rssHeaders = buildPrivacyHeaders({ Accept: "application/rss+xml,application/xml,text/xml;q=0.9,*/*;q=0.8" }, { mode: "compare" });

  // Primary mainstream engines in parallel
  const primaryJobs = await Promise.all([
    probe("bing-rss", `https://www.bing.com/search?q=${q}&format=rss`, rssHeaders, fetcher, parseBingRss),
    probe("bing-news-rss", `https://www.bing.com/news/search?q=${q}&format=rss`, rssHeaders, fetcher, parseBingRss),
    probe("duckduckgo-html", `https://html.duckduckgo.com/html/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoHtml),
    probe("duckduckgo-lite", `https://lite.duckduckgo.com/lite/?q=${q}`, webHeaders, fetcher, parseDuckDuckGoLite),
    probe("bing-html", `https://www.bing.com/search?q=${q}`, webHeaders, fetcher, parseBingHtml),
    probe("yahoo", `https://search.yahoo.com/search?p=${q}`, webHeaders, fetcher, parseYahooHtml),
    probe("google-html", `https://www.google.com/search?gbv=1&num=20&q=${q}`, webHeaders, fetcher, parseGoogleHtml),
  ]);

  const primaryCount = primaryJobs.reduce((acc, j) => acc + j.hits.length, 0);
  const fallbackJobs =
    primaryCount < 10
      ? await Promise.all([
          probe("brave", `https://search.brave.com/search?q=${q}`, webHeaders, fetcher, parseBraveHtml),
          probe("mojeek", `https://www.mojeek.com/search?q=${q}`, webHeaders, fetcher, (body) =>
            parseGenericLinks(body, "mojeek", "mojeek.com"),
          ),
        ])
      : [];

  const allJobs = [...primaryJobs, ...fallbackJobs];

  // Round-robin interleave across engines so results represent diverse mainstream sources
  const seen = new Set<string>();
  const interleaved: LiveHit[] = [];
  const maxLen = Math.max(0, ...allJobs.map((j) => j.hits.length));
  for (let i = 0; i < maxLen; i++) {
    for (const job of allJobs) {
      const hit = job.hits[i];
      if (!hit) continue;
      const cleanUrl = cleanExternalHitUrl(hit.url) || canonicalizeUrl(hit.url);
      if (!cleanUrl || seen.has(cleanUrl)) continue;
      seen.add(cleanUrl);
      interleaved.push({ ...hit, url: cleanUrl });
    }
  }

  // Strict Wikipedia cap: max 2 Wikipedia URLs total per query
  const hits = enforceWikipediaCap(interleaved, 2);

  const dns = await sampleDns(opts.dns, ["www.bing.com", "html.duckduckgo.com", "search.yahoo.com", "www.google.com"]);
  const report: LiveScourReport = {
    query,
    hits,
    sources: allJobs.map((j) => j.status),
    dns,
    elapsedMs: Date.now() - started,
    cookieFreeSession: true,
    setCookieDiscarded,
    rotatedDohResolver: rotatedResolver?.id || null,
  };
  lastCompareSession = report;
  // Web-to-Organic metadata harvesting: background, bounded (2.5 s/host, 256 KB), cookie-free,
  // never blocking the Web Compare response and never persisting in Private Mode.
  if (opts.harvestMetadata !== false && opts.isPrivate !== true && hits.length) {
    scheduleMetadataHarvest(
      query,
      hits.map((h) => h.url),
      { isPrivate: false, fetcher: opts.metadataFetcher, origin: "web-compare" },
    );
  }
  return report;
}

export { ELYSIUM_UA };
