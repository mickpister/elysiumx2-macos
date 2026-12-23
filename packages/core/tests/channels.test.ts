import { describe, expect, it } from "vitest";
import { ALGORITHM_CATALOG } from "../src/catalog.js";
import { compressShards, reverseRewrite } from "../src/capstone.js";
import { CitationGraph } from "../src/search/authority.js";
import { parseGopherMenu, parseRobots, parseRssOrAtom, crawlSeeds } from "../src/search/crawler.js";
import { LocalSearchEngine } from "../src/search/engine.js";
import { getSearchEngine, recordResultFeedback, runSearch, runSearchAsync } from "../src/orchestrator.js";
import { factsFromCorpus } from "../src/maintenance.js";

const QUERY = "How does BM25 rank documents in an inverted index?";

describe("live 1+5+55+2 execution trace", () => {
  it("runs every catalogued algorithm on a normal inquiry", () => {
    const result = runSearch({ inquiry: QUERY });
    expect(result.trace).toHaveLength(ALGORITHM_CATALOG.length);
    expect(result.trace_coverage.missing).toEqual([]);
    const skipped = result.trace.filter((t) => !t.ran);
    expect(skipped, skipped.map((s) => `${s.id}:${s.skipped}`).join(", ")).toEqual([]);
    expect(result.trace.find((t) => t.id === "56")?.ran).toBe(true);
    expect(result.trace.find((t) => t.id === "57")?.ran).toBe(true);
    expect(result.shard_compression).toBeTruthy();
  });

  it("short-circuits an impossible premise and records the abstain", () => {
    const result = runSearch({ inquiry: "When is the best time for a packet to travel faster than light?" });
    expect(result.decision.status).toBe("premise_fails");
    expect(result.decision.options).toEqual([]);
    expect(result.trace.find((t) => t.id === "10")?.ran).toBe(true);
    expect(result.trace.find((t) => t.id === "46")?.ran).toBe(true);
    expect(result.trace.find((t) => t.id === "57")?.ran).toBe(false);
  });
});

describe("capstone 56 and 57", () => {
  it("compresses shard scores until hyper-flux converges", () => {
    const compressed = compressShards([
      { shard: "shard-0", hits: [], top_score: 0.8 },
      { shard: "shard-1", hits: [], top_score: 0.2 },
      { shard: "shard-2", hits: [], top_score: 0.4 },
      { shard: "shard-3", hits: [], top_score: 0.1 },
    ]);
    expect(compressed.converged).toBe(true);
    expect(compressed.compressed).toHaveLength(4);
  });

  it("rewrites the query when evidence coverage is low", () => {
    const rewrite = reverseRewrite(
      "obscure token xyzzy",
      [],
      [],
      { status: "evidence_brief", settled: false, missing: ["evidence"] },
      { interpretations: [{ text: "Direct reading of BM25 ranking", weight_after: 0.7 }] },
      "Search/Ranking",
      [],
    );
    expect(rewrite.needed).toBe(true);
    expect(rewrite.query).toBeTruthy();
    expect(rewrite.query).not.toBe("obscure token xyzzy");
  });

  it("runs a second pass on the live search path when gaps remain", () => {
    const result = runSearch({ inquiry: QUERY });
    expect(result.second_pass.reasons.length).toBeGreaterThan(0);
    expect(result.second_pass.query).toBeTruthy();
  });
});

describe("authority, crawler, feedback, facts", () => {
  it("scores citation provenance with a local graph", () => {
    const engine = LocalSearchEngine.loadDefault();
    const graph = new CitationGraph(engine.documents());
    const scores = graph.scores();
    expect(scores.get("std-http-9110") || 0).toBeGreaterThan(0.5);
    const prov = graph.provenance("std-http-9110");
    expect(prov?.path).toContain("std-http-9110");
    expect(graph.independent("std-http-9110", "store-sqlite")).toBe(true);
  });

  it("honors robots rules and parses RSS, Atom, and Gopher menus", async () => {
    expect(parseRobots("User-agent: *\nDisallow: /private\n", "/private/x").allowed).toBe(false);
    expect(parseRobots("User-agent: *\nDisallow: /private\n", "/public").allowed).toBe(true);
    const rss = parseRssOrAtom(
      "<rss><channel><item><title>Cache</title><link>https://example.test/cache</link><description>HTTP cache freshness</description></item></channel></rss>",
      "https://example.test/feed",
    );
    expect(rss[0].title).toBe("Cache");
    const atom = parseRssOrAtom(
      `<feed><entry><title>TLS</title><link href="https://example.test/tls"/><summary>TLS 1.3 handshake</summary></entry></feed>`,
      "https://example.test/atom",
    );
    expect(atom[0].link).toContain("tls");
    const menu = parseGopherMenu("0About\t/about\tgopher.example\t70\r\n1Dir\t/dir\tgopher.example\t70\r\n", "gopher.example");
    expect(menu).toHaveLength(2);

    const docs = await crawlSeeds([{ url: "https://example.test/page", field: "web" }], async (url) => {
      if (url.endsWith("/robots.txt")) return { url, status: 200, body: "User-agent: *\nDisallow: /private\n", contentType: "text/plain" };
      return { url, status: 200, body: "<html><title>Fetched</title><body>BM25 inverted index document</body></html>", contentType: "text/html" };
    });
    expect(docs[0].text).toMatch(/BM25/);
  });

  it("reweights field priors from result feedback", () => {
    const engine = getSearchEngine();
    const before = engine.fieldPrior("information retrieval");
    recordResultFeedback("bm25", "ir-bm25", true);
    expect(engine.fieldPrior("information retrieval")).toBeGreaterThan(before);
    const result = runSearch({ inquiry: QUERY });
    expect(result.trace.find((t) => t.id === "54")?.ran).toBe(true);
  });

  it("proposes fact-store expansions from high-authority corpus sentences", () => {
    const engine = LocalSearchEngine.loadDefault();
    const proposed = factsFromCorpus(engine);
    expect(Array.isArray(proposed)).toBe(true);
  });

  it("keeps the local index searchable when live crawl is offline", async () => {
    const result = await runSearchAsync({ inquiry: QUERY }, { online: false });
    expect(result.results.length).toBeGreaterThan(0);
  });
});
