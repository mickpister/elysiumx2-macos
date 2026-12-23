import { describe, expect, it } from "vitest";
import { catalogSummary } from "../src/catalog.js";
import { integrate } from "../src/engine/integrate.js";
import { checkPremise } from "../src/protocol/premise.js";
import { extractParameters } from "../src/protocol/parameters.js";
import { runSearch } from "../src/orchestrator.js";
import { LocalSearchEngine } from "../src/search/engine.js";
import { hyperFlux } from "../src/engine/flux.js";

const IMPOSSIBLE = "When is the best time for a packet to travel faster than light?";
const BEST = "Which storage engine is best for the write-heavy ledger?";

describe("57-algorithm catalog", () => {
  it("contains 1 + 5 + 55 + 2 algorithms", () => {
    const c = catalogSummary();
    expect(c.total).toBe(63);
    expect(c.formula).toBe("1 + 5 + 55 + 2");
    expect(c.algorithms.filter((a) => a.channel).length).toBe(55);
  });
});

describe("premise gate", () => {
  it("short-circuits an impossible transport premise with zero options", () => {
    const pc = checkPremise(IMPOSSIBLE);
    expect(pc.status).toBe("premise_fails");
    const result = runSearch({ inquiry: IMPOSSIBLE });
    expect(result.decision.status).toBe("premise_fails");
    expect(result.decision.options).toEqual([]);
    expect(result.decision.settled).toBe(true);
  });

  it("returns options and missing information for a preference-dependent best question", () => {
    const params = extractParameters(BEST);
    expect(params.asks_for_best).toBe(true);
    const result = runSearch({ inquiry: BEST });
    expect(result.decision.status).toBe("options");
    expect(result.decision.settled).toBe(false);
    expect((result.decision.missing as string[]).length).toBeGreaterThan(0);
  });
});

describe("five-stage integration and capstones", () => {
  it("builds a 25-cell grid and converges hyper-flux", () => {
    const r = integrate("TLS 1.3 reduces handshake latency. The API must use TLS 1.3. Should the public endpoint require TLS 1.3?");
    expect((r.grid as unknown[]).length).toBe(25);
    expect((r.hyper_flux as Array<{ converged: boolean }>).every((h) => h.converged)).toBe(true);
    expect((r.rotations as unknown[]).length).toBe(5);
  });

  it("detects numeric and negation contradictions", () => {
    const r = integrate("The cache TTL is 30 seconds. The cache TTL is 300 seconds. The cache is enabled. The cache is not enabled.");
    const reasons = (r.contradictions as Array<{ reasons: string[] }>).flatMap((c) => c.reasons).join(" ");
    expect(reasons).toMatch(/numeric conflict|negation mismatch/);
  });

  it("runs reverse coordination on a second-pass rewrite", () => {
    const r = runSearch({ inquiry: "How does BM25 rank documents in an inverted index?" });
    expect(r.second_pass.reasons.length).toBeGreaterThan(0);
    expect(r.second_pass.query).toBeTruthy();
    expect(r.results.length).toBeGreaterThan(0);
    expect(r.architecture).toBe("1 + 5 + 55 + 2");
    expect(r.trace.filter((t) => t.ran).length).toBe(63);
  });
});

describe("local search stack", () => {
  const engine = LocalSearchEngine.loadDefault();

  it("ranks BM25 and semantic hybrid hits for a keyword query", () => {
    const hits = engine.search("BM25 inverted index term frequency", 5);
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0].hybrid).toBeGreaterThan(0);
    expect(hits.some((h) => h.id === "ir-bm25" || h.title.toLowerCase().includes("bm25"))).toBe(true);
  });

  it("navigates the Gopher directory", () => {
    const listing = engine.gopher.list("Standards/DNS");
    expect(listing.documents.map((d) => d.id)).toContain("std-dns-1034");
    expect(engine.gopher.list("").menus.map((m) => m.name)).toContain("Standards");
  });

  it("completes predictive prefixes and expands the next phrase", () => {
    const ac = engine.autocomplete("bm");
    expect(ac.completions.some((c) => c.includes("bm25"))).toBe(true);
    const more = engine.autocomplete("domain name");
    expect(more.completions.length + more.expansions.length).toBeGreaterThan(0);
  });

  it("refreshes the index and shards documents", () => {
    const before = engine.bm25.size();
    engine.refresh([
      {
        id: "tmp-refresh",
        title: "Temporary refresh document",
        path: "Search/Index",
        url: "elysium://gopher/Search/Index/tmp",
        field: "retrieval",
        source: "test",
        authority: 0.4,
        citations: [],
        text: "Incremental index refresh replaces a document and expires stale facts.",
        expires_at: "2000-01-01T00:00:00.000Z",
      },
    ]);
    expect(engine.bm25.size()).toBe(before);
    expect(engine.shards().size).toBe(4);
  });
});

describe("capstone 56 math", () => {
  it("converges anchored hyper-flux", () => {
    const state = Array.from({ length: 25 }, (_, i) => (i % 5) / 10);
    const coupling = Array.from({ length: 25 }, (_, i) => Array.from({ length: 25 }, (_, j) => (i === j ? 1 : 0.1)));
    const flux = hyperFlux(state, coupling);
    expect(flux.delta).toBeLessThan(1e-6);
  });
});
