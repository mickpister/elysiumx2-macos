import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  Bm25FIndex,
  KeywordCorrelationLedger,
  OrganicIndex,
  PredictiveTextEngine,
  buildRankedOrganic,
  compareExternalWeb,
  compressShards,
  configureOrganicIndexPath,
  correlationCrawlSeeds,
  crossComparativeCorrelationScores,
  extractHarvestedMetadata,
  flushMetadataHarvests,
  harvestMetadataForUrls,
  reciprocalRankFusion,
  runSearchAsync,
  safeMax,
  type OrganicDocument,
} from "../src/index.js";
import { SemanticIndex } from "../src/search/semantic.js";
import { CitationGraph } from "../src/search/authority.js";
import { shardId } from "../src/search/shards.js";
import type { CorpusDocument, SearchHit } from "../src/search/types.js";

const dirs: string[] = [];
function freshIndex(): { dir: string; index: OrganicIndex } {
  const dir = mkdtempSync(join(tmpdir(), "elysium-phase3-"));
  dirs.push(dir);
  const index = configureOrganicIndexPath(join(dir, "organic-index.json"));
  return { dir, index };
}
afterEach(() => {
  vi.restoreAllMocks();
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function page(title: string, desc: string, extra = ""): string {
  return `<!doctype html><html><head><title>${title}</title>
<meta name="description" content="${desc}">
<meta property="og:title" content="${title} OG">
<meta property="og:description" content="${desc} OG">
<meta name="keywords" content="side hustle, passive income, freelance">
${extra}</head><body><h1>${title}</h1><h2>Side hustle ideas for beginners</h2>
<p>${desc} Many people start a side hustle, freelance work, or passive income stream to earn extra money online from home every month.</p></body></html>`;
}

const PAGES: Record<string, string> = {
  "https://www.nerdwallet.com/article/finance/make-money": page("How to Make Money: 25 Ways", "Practical ways to make money online and offline with side hustles."),
  "https://www.investopedia.com/make-money": page("Make Money Online: Side Hustles", "Side hustle and passive income ideas to make extra money."),
  "https://www.forbes.com/make-money": page("Best Side Hustles To Make Money", "The best side hustles to make money this year.", '<link rel="canonical" href="https://www.forbes.com/make-money">'),
};

function metadataFetcher(calls: string[] = []) {
  return async (url: string) => {
    calls.push(url);
    const body = PAGES[url];
    if (!body) return { status: 404, body: "", contentType: "text/html" };
    return { status: 200, body, contentType: "text/html; charset=utf-8" };
  };
}

describe("Web-to-Organic metadata harvesting & keyword correlation", () => {
  it("extracts structured metadata: title, description, og, keywords, h1/h2, canonical, domain, keyphrases", () => {
    const m = extractHarvestedMetadata(PAGES["https://www.forbes.com/make-money"], "https://www.forbes.com/make-money");
    expect(m).not.toBeNull();
    expect(m!.title).toContain("Best Side Hustles");
    expect(m!.metaDescription).toContain("side hustles");
    expect(m!.ogTitle).toContain("OG");
    expect(m!.ogDescription).toContain("OG");
    expect(m!.metaKeywords).toContain("passive income");
    expect(m!.headings.length).toBeGreaterThanOrEqual(2);
    expect(m!.canonicalUrl).toBe("https://www.forbes.com/make-money");
    expect(m!.domain).toBe("forbes.com");
    expect(m!.keyphrases.length).toBeGreaterThan(0);
  });

  it("harvests Web Compare URLs into the sharded .json.gz index and keyword-correlation-ledger.json.gz", async () => {
    const { dir, index } = freshIndex();
    const calls: string[] = [];
    const report = await harvestMetadataForUrls("how to make money", Object.keys(PAGES), {
      index,
      fetcher: metadataFetcher(calls),
    });
    expect(report.harvested).toBe(3);
    expect(report.correlationEdges).toBeGreaterThan(0);
    expect(calls.length).toBe(3);
    const shards = readdirSync(dir).filter((f) => /^organic-shard-\d+\.json\.gz$/.test(f));
    expect(shards.length).toBeGreaterThan(0);
    const stored = shards.flatMap((f) => JSON.parse(gunzipSync(readFileSync(join(dir, f))).toString("utf8")) as OrganicDocument[]);
    expect(stored.some((d) => d.source === "harvested-metadata" && (d.metaKeywords || []).includes("passive income"))).toBe(true);
    const ledgerPath = join(dir, "keyword-correlation-ledger.json.gz");
    expect(existsSync(ledgerPath)).toBe(true);
    const ledger = JSON.parse(gunzipSync(readFileSync(ledgerPath)).toString("utf8"));
    expect(ledger.keywords["make money"]).toBeTruthy();
    expect(ledger.keywords["make money"].urls.length).toBe(3);
    expect(Object.keys(ledger.keywords["money"].domains).length).toBe(3);
    // Reload from disk round-trip
    const reloaded = new KeywordCorrelationLedger(ledgerPath);
    reloaded.load();
    expect(reloaded.lookup("make money").correlatedUrls.length).toBe(3);
    const seeds = correlationCrawlSeeds("how to make money");
    expect(seeds.urls.length).toBeGreaterThan(0);
    expect(seeds.domains).toContain("nerdwallet.com");
  });

  it("enforces the strict Private Mode firewall: zero disk writes and zero shared-memory merges", async () => {
    const { dir, index } = freshIndex();
    const before = index.size;
    const report = await harvestMetadataForUrls("private query money", Object.keys(PAGES), {
      index,
      fetcher: metadataFetcher(),
      isPrivate: true,
    });
    expect(report.privateMode).toBe(true);
    expect(report.persistedDocs).toBe(0);
    expect(report.correlationEdges).toBe(0);
    expect(index.size).toBe(before);
    expect(existsSync(join(dir, "keyword-correlation-ledger.json.gz"))).toBe(false);
    expect(existsSync(join(dir, "organic-manifest.json"))).toBe(false);

    // Private Web Compare never schedules a harvest.
    const cmp = await compareExternalWeb("private compare", {
      isPrivate: true,
      fetcher: async () => ({ status: 200, body: "", headers: {} }),
      metadataFetcher: metadataFetcher(),
    });
    await flushMetadataHarvests();
    expect(cmp.cookieFreeSession).toBe(true);
    expect(existsSync(join(dir, "keyword-correlation-ledger.json.gz"))).toBe(false);
  });

  it("Web Compare schedules background metadata harvesting without blocking the response", async () => {
    const { dir } = freshIndex();
    const rss = `<?xml version="1.0"?><rss><channel>${Object.keys(PAGES)
      .map((u) => `<item><title>Make money</title><link>${u}</link><description>Ways to make money</description></item>`)
      .join("")}</channel></rss>`;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => (release = r));
    const t0 = Date.now();
    const cmp = await compareExternalWeb("how to make money", {
      fetcher: async (url: string) => ({ status: 200, body: url.includes("format=rss") ? rss : "", headers: {} }),
      metadataFetcher: async (url: string) => {
        await gate;
        return metadataFetcher()(url);
      },
    });
    expect(cmp.hits.length).toBeGreaterThan(0);
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(existsSync(join(dir, "keyword-correlation-ledger.json.gz"))).toBe(false);
    release();
    await flushMetadataHarvests();
    expect(existsSync(join(dir, "keyword-correlation-ledger.json.gz"))).toBe(true);
  });

  it("boosts cross-comparative Organic ranking on repeat/related keyword searches without dropping domains", async () => {
    const { index } = freshIndex();
    const hits: SearchHit[] = [
      {
        id: "a",
        title: "General finance blog",
        path: "Organic/example-finance.test",
        url: "https://example-finance.test/blog",
        field: "web",
        source: "outbound-crawl",
        snippet: "General finance tips and budgeting.",
        bm25: 0.6,
        semantic: 0.6,
        hybrid: 0.6,
        authority: 0.5,
        shard: "shard-0",
      },
      {
        id: "b",
        title: "Make Money Online: Side Hustles",
        path: "Organic/investopedia.com",
        url: "https://www.investopedia.com/make-money",
        field: "web",
        source: "outbound-crawl",
        snippet: "Side hustle and passive income ideas.",
        bm25: 0.6,
        semantic: 0.6,
        hybrid: 0.6,
        authority: 0.5,
        shard: "shard-1",
      },
    ];
    const before = buildRankedOrganic("earn extra money side hustle", hits, [], { weights: {} }, 0.6, null);
    await harvestMetadataForUrls("how to make money", Object.keys(PAGES), { index, fetcher: metadataFetcher() });
    const corr = crossComparativeCorrelationScores(
      "earn extra money side hustle",
      hits.map((h) => ({ url: h.url, title: h.title, snippet: h.snippet })),
    );
    expect(corr.scores.get("https://www.investopedia.com/make-money") || 0).toBeGreaterThan(0);
    const after = buildRankedOrganic("earn extra money side hustle", hits, [], { weights: {} }, 0.6, null);
    expect(after.length).toBe(before.length);
    expect(after[0].url).toBe("https://www.investopedia.com/make-money");
    const repeat = buildRankedOrganic("how to make money", hits, [], { weights: {} }, 0.6, null);
    expect(repeat.find((c) => c.url === "https://www.investopedia.com/make-money")).toBeTruthy();
    expect(repeat.length).toBe(2);
  });

  it("runs an offline Organic search end-to-end with all 63 algorithms after harvesting", async () => {
    const { index } = freshIndex();
    await harvestMetadataForUrls("how to make money", Object.keys(PAGES), { index, fetcher: metadataFetcher() });
    const result = await runSearchAsync({ inquiry: "how to make money" }, { online: false, index });
    const ids = new Set(result.trace.map((t) => t.id));
    expect(result.ranked_organic.length).toBeGreaterThan(0);
    expect(ids.has("56")).toBe(true);
    expect(ids.has("57")).toBe(true);
  });
});

describe("100%-local real-time predictive text", () => {
  function engine(): PredictiveTextEngine {
    const e = new PredictiveTextEngine();
    e.addPhrase("how to make money online", { source: "metadata", domain: "nerdwallet.com" });
    e.addPhrase("how to make money fast", { source: "correlation" });
    e.addPhrase("how to make money from home", { source: "history" });
    e.addPhrase("best side hustles", { source: "metadata" });
    e.addPhrase("nerdwallet.com", { source: "visit", type: "url", domain: "nerdwallet.com" });
    e.addPhrase("investopedia.com/make-money", { source: "corpus", type: "url", domain: "investopedia.com" });
    return e;
  }

  it("completes prefixes with an inline ghost suffix and ranks refinements", () => {
    const e = engine();
    const r = e.suggest("how to make mon");
    expect(r.suggestions.length).toBeGreaterThan(0);
    expect(r.ghost.startsWith("how to make mon")).toBe(true);
    expect(r.inlineSuffix.length).toBeGreaterThan(0);
    expect(r.ghost).toBe("how to make mon" + r.inlineSuffix);
    expect(r.localOnly).toBe(true);
    expect(r.networkCalls).toBe(0);
    for (const s of r.suggestions) {
      expect(["query", "url", "metadata"]).toContain(s.type);
      expect(typeof s.score).toBe("number");
    }
  });

  it("uses bigram/trigram phrase completion for next-word refinement", () => {
    const e = engine();
    const r = e.suggest("how to make ");
    expect(r.suggestions.some((s) => s.text.startsWith("how to make money"))).toBe(true);
  });

  it("tolerates typos with fuzzy prefix matching", () => {
    const e = engine();
    const r = e.suggest("how to mkae");
    expect(r.suggestions.some((s) => s.text.includes("make money"))).toBe(true);
  });

  it("returns URL suggestions for URL-like input and query suggestions otherwise", () => {
    const e = engine();
    const u = e.suggest("nerd");
    expect(u.suggestions.some((s) => s.type === "url" && s.text === "nerdwallet.com")).toBe(true);
    const u2 = e.suggest("investop");
    expect(u2.suggestions.find((s) => s.type === "url")?.sourceDomain).toBe("investopedia.com");
  });

  it("answers in under 5 ms and never performs network calls", () => {
    const e = engine();
    for (let i = 0; i < 500; i++) {
      e.addPhrase(`sample phrase number ${i} about topic ${i % 17}`, { source: "corpus" });
    }
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    e.suggest("sample ph");
    const times: number[] = [];
    for (let i = 0; i < 50; i++) {
      const t0 = performance.now();
      e.suggest(i % 2 ? "how to make m" : "sample phrase num");
      times.push(performance.now() - t0);
    }
    times.sort((a, b) => a - b);
    expect(times[Math.floor(times.length / 2)]).toBeLessThan(5);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("never records Private Mode queries into history or the trie", () => {
    const { dir } = freshIndex();
    const e = new PredictiveTextEngine();
    e.configureHistoryPath(join(dir, "search-history.json.gz"));
    expect(e.recordQuery("secret private search", true)).toBe(false);
    expect(e.historyQueries()).not.toContain("secret private search");
    expect(existsSync(join(dir, "search-history.json.gz"))).toBe(false);
    expect(e.recordQuery("public search term", false)).toBe(true);
    expect(existsSync(join(dir, "search-history.json.gz"))).toBe(true);
    expect(e.suggest("public sea").suggestions.some((s) => s.text === "public search term")).toBe(true);
  });
});

function doc(id: string, title: string, text: string, extra: Partial<CorpusDocument> = {}): CorpusDocument {
  return {
    id,
    title,
    path: `Organic/${id}.test`,
    url: `https://${id}.test/page`,
    field: "web",
    source: "test",
    authority: 0.5,
    citations: [],
    text,
    ...extra,
  };
}

describe("Phase 3 IR core upgrades", () => {
  it("BM25F weights title matches above body-only matches", () => {
    const idx = new Bm25FIndex();
    idx.add(doc("tit", "Quantum computing", "Unrelated body text about cooking recipes and travel guides."));
    idx.add(doc("bod", "Cooking recipes", "A long body discussing quantum computing briefly among many other cooking topics and recipes."));
    const hits = idx.search("quantum computing", 5);
    expect(hits[0].id).toBe("tit");
  });

  it("BM25F indexes incrementally and supports removal without full rebuilds", () => {
    const idx = new Bm25FIndex();
    const N = 20000;
    const t0 = Date.now();
    for (let i = 0; i < N; i++) idx.add(doc(`d${i}`, `Document ${i} solar ${i % 7}`, `Body text ${i} panels energy solar wind hydro storage ${i % 13}`));
    const buildMs = Date.now() - t0;
    expect(idx.size()).toBe(N);
    const t1 = Date.now();
    for (let i = N; i < N + 500; i++) idx.add(doc(`d${i}`, `Document ${i} solar`, `Body ${i} solar`));
    expect(Date.now() - t1).toBeLessThan(Math.max(400, buildMs));
    idx.remove("d1");
    expect(idx.size()).toBe(N + 499);
    expect(idx.search("solar panels", 5).length).toBeGreaterThan(0);
  });

  it("semantic inverted TF-IDF index is incremental (no O(N^2) rebuild) and scales", () => {
    const idx = new SemanticIndex();
    const N = 20000;
    const t0 = Date.now();
    for (let i = 0; i < N; i++) idx.add(doc(`s${i}`, `Topic ${i % 50} garden`, `Plants soil water sunlight garden flowers trees ${i}`));
    const elapsed = Date.now() - t0;
    expect(idx.rebuildCount).toBe(0);
    expect(elapsed).toBeLessThan(15000);
    const hits = idx.search("garden flowers", 5);
    expect(hits.length).toBeGreaterThan(0);
    idx.remove("s0");
    expect(idx.size()).toBe(N - 1);
  });

  it("Reciprocal Rank Fusion combines heterogeneous rankings without score saturation", () => {
    const fused = reciprocalRankFusion([
      { name: "bm25f", weight: 1, ids: ["a", "b", "c"] },
      { name: "semantic", weight: 1, ids: ["b", "c", "a"] },
      { name: "correlation", weight: 0.5, ids: ["b"] },
    ]);
    expect(fused.get("b")!).toBeGreaterThan(fused.get("a")!);
    expect(fused.get("b")!).toBeGreaterThan(fused.get("c")!);
    const only = reciprocalRankFusion([{ name: "x", ids: ["z"] }]);
    expect(only.get("z")).toBeCloseTo(1 / 61, 6);
  });

  it("normalizes PageRank safely on very large graphs (no Math.max spread overflow)", () => {
    const big = Array.from({ length: 150000 }, (_, i) => (i * 7919) % 1000);
    expect(safeMax(big, 0)).toBe(999);
    expect(safeMax([], -1)).toBe(-1);
    const docs: CorpusDocument[] = [];
    for (let i = 0; i < 5000; i++) docs.push(doc(`n${i}`, `Node ${i}`, "text", { citations: i > 0 ? [`n${i - 1}`] : [] }));
    const g = new CitationGraph(docs);
    const scores = g.scores();
    expect(scores.size).toBe(5000);
    for (const v of scores.values()) expect(Number.isFinite(v)).toBe(true);
  });

  it("spreads open-web Organic documents across shards and keeps Capstone 56 compression non-starving", () => {
    const shards = new Set<string>();
    for (const host of ["a.com", "b.org", "c.net", "d.io", "e.dev", "f.co", "g.me", "h.us"]) {
      shards.add(shardId(doc(host, host, "x", { path: `Organic/${host}`, url: `https://${host}/` })));
    }
    expect(shards.size).toBeGreaterThan(1);
    const comp = compressShards([
      { shard: "shard-0", hits: [{ hybrid: 0.9 } as SearchHit], top_score: 0.9 },
      { shard: "shard-1", hits: [{ hybrid: 0.01 } as SearchHit], top_score: 0.01 },
      { shard: "shard-2", hits: [], top_score: 0 },
    ]);
    let strongest = 0;
    for (const v of Object.values(comp.weights)) strongest = Math.max(strongest, v);
    expect(comp.weights["shard-1"]).toBeGreaterThanOrEqual(Math.min(strongest * 0.35, 0.02) - 1e-9);
    expect(comp.weights["shard-1"]).toBeGreaterThan(0);
  });
});
