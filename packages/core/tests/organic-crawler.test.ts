import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DnsEngine } from "../src/dns/engine.js";
import {
  OrganicIndex,
  extractCleanHtml,
  buildRankedOrganic,
  compareExternalWeb,
  lastCompareReport,
  isForbiddenScraperUrl,
  runSearchAsync,
} from "../src/index.js";

const RAW_HTML_TAG = /<(?:script|style|div|span|p|a|br|table|html|head|body|img|svg|iframe)\b/i;

describe("organic Gopher + HTTPS crawler & 1+5+55+2 integration", () => {
  it("strips scripts, styles, tags, and entities with zero HTML leakage and extracts outbound links", () => {
    const html = `<!doctype html><html><head><title>NASA &amp; Space Exploration</title>
      <meta name="description" content="Official NASA missions &mdash; Artemis &amp; Mars."/>
      <style>body{color:red}</style><script>alert("xss")</script></head>
      <body><h1>NASA Missions</h1><p>Exploring the universe &amp; <b>deep space</b> since 1958.</p>
      <a href="/missions">Missions</a><a href="https://science.nasa.gov/earth">Earth Science</a>
      <a href="https://html.duckduckgo.com/html/?q=nasa">Blocked Scraper</a></body></html>`;
    const parsed = extractCleanHtml(html, "https://www.nasa.gov/");
    expect(parsed.ok).toBe(true);
    expect(parsed.title).toBe("NASA & Space Exploration");
    expect(parsed.snippet).not.toMatch(RAW_HTML_TAG);
    expect(parsed.text).not.toContain("alert(");
    expect(parsed.text).not.toContain("color:red");
    expect(parsed.outLinks).toContain("https://www.nasa.gov/missions");
    expect(parsed.outLinks).toContain("https://science.nasa.gov/earth");
    expect(parsed.outLinks.some((u) => isForbiddenScraperUrl(u))).toBe(false);
  });

  it("refuses forbidden search-engine scraper hosts in the organic pipeline", () => {
    expect(isForbiddenScraperUrl("https://html.duckduckgo.com/html/?q=nasa")).toBe(true);
    expect(isForbiddenScraperUrl("https://www.mojeek.com/search?q=nasa")).toBe(true);
    expect(isForbiddenScraperUrl("https://www.google.com/search?q=nasa")).toBe(true);
    expect(isForbiddenScraperUrl("https://www.bing.com/search?q=nasa")).toBe(true);
    expect(isForbiddenScraperUrl("https://www.nasa.gov/")).toBe(false);
    expect(isForbiddenScraperUrl("gopher://gopher.floodgap.com/1/")).toBe(false);
  });

  it("runs live standalone organic crawl + 1+5+55+2 ranking for nasa, hello, linux, weather chicago with zero scraping", async () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-organic-test-"));
    try {
      const index = new OrganicIndex(join(dir, "organic-index.json"));
      const dns = new DnsEngine();
      const queries = ["nasa", "hello", "linux", "weather chicago"];
      for (const q of queries) {
        const result = await runSearchAsync({ inquiry: q }, { online: true, dns, index });
        expect(result.organic).toBeTruthy();
        expect(result.organic!.externalScrapersUsed).toBe(false);
        // Zero orphan algorithms: all 63 entries (1 main + 5 second-tier + 55 channels + Capstone 56 + Capstone 57) must execute
        expect(result.trace).toHaveLength(63);
        expect(result.trace.filter((t) => t.ran)).toHaveLength(63);

        // Must have real clickable organic results ranked by 1+5+55+2
        expect(result.ranked_organic.length).toBeGreaterThan(0);
        for (let i = 0; i < result.ranked_organic.length; i++) {
          const card = result.ranked_organic[i];
          expect(card.url).toMatch(/^(https?|gopher):\/\//i);
          expect(isForbiddenScraperUrl(card.url)).toBe(false);
          expect(card.title.length).toBeGreaterThan(0);
          expect(card.title).not.toMatch(RAW_HTML_TAG);
          expect(card.snippet).not.toMatch(RAW_HTML_TAG);
          // Every front-page organic result must have real non-zero 1+5+55+2 & Capstone scores
          expect(card.scores.hybrid).toBeGreaterThan(0);
          expect(card.scores.mesh).toBeGreaterThan(0);
          expect(card.scores.capstone).toBeGreaterThan(0);
          // Strictly ordered by Capstone 56/57 ranked score
          if (i > 0) {
            expect(result.ranked_organic[i - 1].scores.capstone).toBeGreaterThanOrEqual(card.scores.capstone);
          }
        }
        console.log(
          `[ORGANIC LIVE] q="${q}" -> ${result.ranked_organic.length} ranked results (index=${result.organic!.totalIndexed}, gopher=${result.organic!.gopherCount}, https=${result.organic!.httpsCount}, links=${result.organic!.linkEdges}, ${result.organic!.elapsedMs}ms) top="${result.ranked_organic[0].title}" (${result.ranked_organic[0].url}) capstone=${result.ranked_organic[0].scores.capstone}`,
        );
      }
      // Persistent index must have saved both HTTPS and Gopher documents on disk
      const reloaded = new OrganicIndex(join(dir, "organic-index.json"));
      expect(reloaded.size).toBeGreaterThan(20);
      expect(reloaded.getAll().some((d) => d.protocol === "gopher")).toBe(true);
      expect(reloaded.getAll().some((d) => d.protocol === "https")).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 240000);
});

describe("1+5+55+2 Capstone ranking governance", () => {
  it("directly governs front-page Organic ranking order via shard compression weights and 5-stage coherence", () => {
    const baseHits = [
      {
        id: "doc-a",
        title: "Alpha Research",
        url: "https://alpha.example.org/",
        path: "Web/Alpha",
        snippet: "Alpha research overview",
        bm25: 0.7,
        semantic: 0.7,
        hybrid: 0.7,
        authority: 0.5,
        shard: "shard-a",
        field: "science",
        source: "organic-https",
      },
      {
        id: "doc-b",
        title: "Beta Research",
        url: "https://beta.example.org/",
        path: "Web/Beta",
        snippet: "Beta research overview",
        bm25: 0.65,
        semantic: 0.65,
        hybrid: 0.65,
        authority: 0.5,
        shard: "shard-b",
        field: "science",
        source: "organic-https",
      },
    ];
    const rankedA = buildRankedOrganic("research", baseHits, [], { weights: { "shard-a": 0.4, "shard-b": 0.05 } }, 0.8);
    expect(rankedA[0].id).toBe("doc-a");
    const rankedB = buildRankedOrganic("research", baseHits, [], { weights: { "shard-a": 0.05, "shard-b": 0.6 } }, 0.8);
    expect(rankedB[0].id).toBe("doc-b");
    expect(rankedB[0].scores.capstone).toBeGreaterThan(rankedB[1].scores.capstone);
  });
});

describe("ephemeral Web Compare cookie isolation", () => {
  it("sends zero Cookie headers, discards incoming Set-Cookie headers, and wipes prior scrape session before each query", async () => {
    const seenHeaders: Array<Record<string, string>> = [];
    let sessionStateDuringSecondFetch: ReturnType<typeof lastCompareReport> = undefined as unknown as null;
    let callNum = 0;
    const mockFetcher = async (_url: string, headers: Record<string, string>) => {
      callNum += 1;
      seenHeaders.push(headers);
      if (callNum >= 3) {
        // Prior session must already be wiped before the second query completes
        sessionStateDuringSecondFetch = lastCompareReport();
      }
      return {
        status: 200,
        body: '<a class="result__a" href="https://example.org/test">Example</a>',
        headers: { "Set-Cookie": "track_id=abc123; Path=/; HttpOnly", "Content-Type": "text/html" },
      };
    };
    const first = await compareExternalWeb("first query", { fetcher: mockFetcher });
    expect(first.cookieFreeSession).toBe(true);
    expect(first.setCookieDiscarded).toBeGreaterThanOrEqual(2);
    expect(lastCompareReport()?.query).toBe("first query");

    const second = await compareExternalWeb("second query", { fetcher: mockFetcher });
    expect(sessionStateDuringSecondFetch).toBeNull();
    expect(second.cookieFreeSession).toBe(true);
    expect(second.setCookieDiscarded).toBeGreaterThanOrEqual(2);
    expect(lastCompareReport()?.query).toBe("second query");

    expect(seenHeaders.length).toBeGreaterThanOrEqual(4);
    for (const h of seenHeaders) {
      const keys = Object.keys(h).map((k) => k.toLowerCase());
      expect(keys).not.toContain("cookie");
    }
    expect(second.hits.length).toBeGreaterThan(0);
  });
});

describe("desktop UI compliance (compact header, ⋮ menu, Wiki, zero protocol pills)", () => {
  it("enforces ElysiumX² branding, pagination, ⋮ settings, and clean Wiki with zero forbidden terms", async () => {
    const { readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const pagesSrc = readFileSync(join(__dirname, "..", "..", "..", "apps/desktop/src/main/pages.ts"), "utf8");
    expect(pagesSrc).toContain("elysium://wiki");
    expect(pagesSrc).toContain("ElysiumX² Only");
    expect(pagesSrc).toContain("Mix Scraped Engines");
    expect(pagesSrc).toContain("Web Compare");
    expect(pagesSrc).toContain("Results per page");
    expect(pagesSrc).toContain("Tier-2 Encrypted Cookie Vault");
    expect(pagesSrc).not.toMatch(/\b(ACME|SHA-512|50 rounds|MD6-128)\b/i);
    expect(pagesSrc).not.toContain('badge: "GOPHER"');
    expect(pagesSrc).not.toContain('badge: "HTTPS"');
  });
});
