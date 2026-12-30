import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { DnsEngine } from "../src/dns/engine.js";
import {
  CapstoneRankingLedger,
  ORGANIC_SHARD_COUNT,
  OrganicIndex,
  buildRankedOrganic,
  compareExternalWeb,
  canonicalizeUrl,
  extractCleanHtml,
  extractPrimarySourceLinks,
  extractQueryAwareSnippet,
  isAllowedTextContentType,
  isForbiddenScraperUrl,
  isThinOrSpamContent,
  normalizedHost,
  parseSitemapXml,
  runSearchAsync,
  sanitizeExternalUrl,
  type OrganicDocument,
} from "../src/index.js";

describe("Safe Top-20 Optimizations — Storage, Ledger, Sanitization & Ranking", () => {
  it("performs sharded .json.gz round-trip, backward-compatible migration, eviction cap, and Private Mode firewall", () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-shards-test-"));
    try {
      const legacyPath = join(dir, "organic-index.json");
      // Seed a legacy plain JSON index to verify backward-compatible migration
      const legacyDocs: OrganicDocument[] = [
        {
          id: "legacy-1",
          url: "https://example.org/guide/?utm_source=test&fbclid=123#top",
          title: "Legacy Open Web Guide",
          snippet: "Migrated from plain organic-index.json into compressed shards.",
          text: "Migrated from plain organic-index.json into compressed shards with full content quality.",
          outLinks: ["https://example.org/about"],
          protocol: "https",
          source: "direct-domain-organic",
          field: "web",
          crawledAt: new Date().toISOString(),
        },
      ];
      writeFileSync(legacyPath, JSON.stringify(legacyDocs), "utf8");

      const idx = new OrganicIndex(legacyPath, 5);
      expect(idx.size).toBe(1);
      expect(idx.getAll()[0].url).toBe("https://example.org/guide");

      // Private Mode firewall: must NOT persist visited pages or upserts
      const privDoc = idx.indexVisitedPage(
        "https://secret.example.net/private",
        "Private Tab Page",
        "This private browsing page must never be written to persistent storage.",
        [],
        { isPrivate: true },
      );
      expect(privDoc).toBeNull();
      expect(idx.size).toBe(1);

      // Upsert 6 more docs -> triggers compressed shard save + LRU/quality eviction cap at 5
      const batch: OrganicDocument[] = [];
      for (let i = 0; i < 6; i++) {
        batch.push({
          id: `doc-${i}`,
          url: `https://site${i}.example.com/article-${i}`,
          title: `Unique Open Web Article Number ${i} About Investing`,
          snippet: `Detailed article ${i} explaining long-term financial literacy and budgeting strategies.`,
          text: `Detailed article ${i} explaining long-term financial literacy, savings accounts, and practical budgeting strategies for households.`,
          outLinks: [],
          protocol: "https",
          source: "outbound-crawl",
          field: "finance",
          crawledAt: new Date(Date.now() - i * 3600_000).toISOString(),
        });
      }
      idx.upsertMany(batch);
      expect(idx.size).toBe(5);

      // Manifest + 16 gzip-compressed shard files must exist on disk
      expect(existsSync(idx.manifestPath)).toBe(true);
      const manifest = JSON.parse(readFileSync(idx.manifestPath, "utf8")) as { version: number; shardCount: number; totalDocs: number };
      expect(manifest.version).toBe(2);
      expect(manifest.shardCount).toBe(ORGANIC_SHARD_COUNT);
      expect(manifest.totalDocs).toBe(5);

      let gunzippedTotal = 0;
      for (let s = 0; s < ORGANIC_SHARD_COUNT; s++) {
        const sp = idx.shardPath(s);
        expect(existsSync(sp)).toBe(true);
        const parsed = JSON.parse(gunzipSync(readFileSync(sp)).toString("utf8")) as OrganicDocument[];
        gunzippedTotal += parsed.length;
      }
      expect(gunzippedTotal).toBe(5);

      // Fresh reload from compressed shards must match exactly
      const reloaded = new OrganicIndex(legacyPath, 5);
      expect(reloaded.size).toBe(5);
      expect(reloaded.getAll().some((d) => d.url.includes("secret.example.net"))).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("persists compressed learned Capstone 56 and Capstone 57 ranking ledger and respects Private Mode", () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-ledger-test-"));
    try {
      const ledgerPath = join(dir, "ranking-ledger.json.gz");
      const ledger = new CapstoneRankingLedger(ledgerPath);
      ledger.recordObservation("https://private.example.org/doc", 1.5, true);
      expect(ledger.size).toBe(0);
      expect(existsSync(ledgerPath)).toBe(false);

      ledger.recordBatch([
        { url: "https://trusted.gov/guide", qualityScore: 1.4 },
        { url: "https://trusted.gov/finance", qualityScore: 1.3 },
        { url: "https://trusted.gov/taxes", qualityScore: 1.35 },
      ]);
      expect(existsSync(ledgerPath)).toBe(true);
      const rawGz = gunzipSync(readFileSync(ledgerPath)).toString("utf8");
      expect(rawGz).toContain("trusted.gov");

      const reloaded = new CapstoneRankingLedger(ledgerPath);
      expect(reloaded.getHostWeight("https://trusted.gov/anything")).toBeGreaterThan(1.0);
      expect(reloaded.getHostWeight("https://unseen.example.org/")).toBe(1.0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("strips tracking params in canonicalizeUrl and blocks javascript:/data:/file: in sanitizeExternalUrl", () => {
    expect(
      canonicalizeUrl("https://Example.COM:443/guide/money/?utm_source=x&utm_medium=y&fbclid=abc&gclid=def&mc_cid=1&mc_eid=2&keep=1#section"),
    ).toBe("https://example.com/guide/money?keep=1");
    expect(canonicalizeUrl("https://example.com/")).toBe("https://example.com/");

    expect(sanitizeExternalUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeExternalUrl("  java\tscript:alert(1)")).toBeNull();
    expect(sanitizeExternalUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(sanitizeExternalUrl("file:///etc/passwd")).toBeNull();
    expect(sanitizeExternalUrl("vbscript:msgbox(1)")).toBeNull();
    expect(sanitizeExternalUrl("https://www.sba.gov/business-guide")).toBe("https://www.sba.gov/business-guide");
    expect(sanitizeExternalUrl("gopher://gopher.floodgap.com/1/")).toBe("gopher://gopher.floodgap.com/1/");

    // Content-type guard
    expect(isAllowedTextContentType("text/html; charset=utf-8")).toBe(true);
    expect(isAllowedTextContentType("application/json")).toBe(true);
    expect(isAllowedTextContentType("application/pdf")).toBe(false);
    expect(isAllowedTextContentType("image/png")).toBe(false);
    expect(isAllowedTextContentType("video/mp4")).toBe(false);
  });

  it("extracts structured metadata, primary-source links, sitemap URLs, and query-aware snippets", () => {
    const html = `<!doctype html><html><head>
      <title>Small Business Guide</title>
      <link rel="canonical" href="https://www.sba.gov/business-guide/?utm_campaign=launch"/>
      <meta property="og:description" content="Official guide to starting and funding a small business."/>
      <meta property="article:published_time" content="2026-05-10T12:00:00Z"/>
    </head><body>
      <h1>Plan Your Business</h1><h2>Fund Your Business</h2>
      <p>Introductory overview of general topics.</p>
      <p>To make money sustainably, build a clear business plan, manage cash flow, and validate customer demand early.</p>
      <a href="https://www.irs.gov/businesses?utm_source=wiki">IRS</a>
      <a href="https://en.wikipedia.org/wiki/Business">Wiki</a>
      <a href="javascript:alert(1)">Bad</a>
    </body></html>`;

    const extracted = extractCleanHtml(html, "https://en.wikipedia.org/wiki/Small_business");
    expect(extracted.ok).toBe(true);
    expect(extracted.canonicalUrl).toBe("https://www.sba.gov/business-guide");
    expect(extracted.publishedAt).toContain("2026-05-10");
    expect(extracted.headings).toContain("Plan Your Business");
    expect(extracted.outLinks.some((u) => u.startsWith("javascript:"))).toBe(false);

    const primary = extractPrimarySourceLinks(extracted.outLinks, "https://en.wikipedia.org/wiki/Small_business", isForbiddenScraperUrl, 5);
    expect(primary).toContain("https://www.irs.gov/businesses");
    expect(primary.some((u) => u.includes("wikipedia.org"))).toBe(false);

    const xml = `<?xml version="1.0"?><urlset>
      <url><loc>https://www.sba.gov/about</loc></url>
      <url><loc>https://www.sba.gov/how-to-make-money-small-business?utm_source=map</loc></url>
      <url><loc>https://www.sba.gov/report.pdf</loc></url>
    </urlset>`;
    const smUrls = parseSitemapXml(xml, "how to make money", isForbiddenScraperUrl, 5);
    expect(smUrls[0]).toBe("https://www.sba.gov/how-to-make-money-small-business");
    expect(smUrls.some((u) => u.endsWith(".pdf"))).toBe(false);

    const snippet = extractQueryAwareSnippet(
      "Welcome to our site navigation menu with links. Many people ask how to make money online through freelancing, consulting, and digital products. Footer copyright 2026.",
      "how to make money",
      140,
    );
    expect(snippet.toLowerCase()).toContain("how to make money");
    expect(isThinOrSpamContent("Hi", "Too short")).toBe(true);
  });

  it("enforces Capstone 56 and Capstone 57 domain-diversity cap (<= 3 per host per 50-result page) and monotonic Capstone ordering", () => {
    const hits = [];
    // 10 high-scoring Wikipedia hits + 50 diverse external host hits
    for (let i = 0; i < 10; i++) {
      hits.push({
        id: `wiki-${i}`,
        title: `Personal Finance Topic ${i} Overview`,
        url: `https://en.wikipedia.org/wiki/Topic_${i}`,
        path: "Organic/en.wikipedia.org",
        snippet: `Comprehensive encyclopedia article ${i} about how to make money and build savings responsibly.`,
        bm25: 0.9 - i * 0.01,
        semantic: 0.9 - i * 0.01,
        hybrid: 0.9 - i * 0.01,
        authority: 0.8,
        shard: "s0",
        field: "finance",
        source: "wikipedia-organic",
      });
    }
    for (let i = 0; i < 50; i++) {
      hits.push({
        id: `ext-${i}`,
        title: `Practical Guide ${i} to Earning Income`,
        url: `https://domain${i}.example.org/how-to-make-money-${i}`,
        path: `Organic/domain${i}.example.org`,
        snippet: `Step-by-step guide ${i} covering how to make money through skills, investing, and small business operations.`,
        bm25: 0.7 - i * 0.005,
        semantic: 0.7 - i * 0.005,
        hybrid: 0.7 - i * 0.005,
        authority: 0.7,
        shard: "s1",
        field: "finance",
        source: "outbound-crawl",
      });
    }
    // Also inject a dangerous javascript: URL to ensure buildRankedOrganic rejects it
    hits.push({
      id: "xss-bad",
      title: "Malicious Link",
      url: "javascript:alert(1)",
      path: "Organic/bad",
      snippet: "Should never appear in ranked organic results.",
      bm25: 0.99,
      semantic: 0.99,
      hybrid: 0.99,
      authority: 0.99,
      shard: "s0",
      field: "web",
      source: "untrusted",
    });

    const ranked = buildRankedOrganic("how to make money", hits, [], { weights: { s0: 0.1, s1: 0.1 } }, 0.7, null);
    expect(ranked.some((r) => r.url.startsWith("javascript:"))).toBe(false);
    expect(ranked.length).toBe(56);

    // Every 50-result page must have <= 3 results per host
    for (let start = 0; start < ranked.length; start += 50) {
      const page = ranked.slice(start, start + 50);
      const counts = new Map<string, number>();
      for (const card of page) {
        const h = normalizedHost(card.url);
        counts.set(h, (counts.get(h) || 0) + 1);
      }
      for (const [host, count] of counts.entries()) {
        expect(count, `page starting at ${start} had ${count} items for ${host}`).toBeLessThanOrEqual(3);
      }
    }

    // Strict non-increasing Capstone order across the entire array
    for (let i = 1; i < ranked.length; i++) {
      expect(ranked[i - 1].scores.capstone).toBeGreaterThanOrEqual(ranked[i].scores.capstone);
    }
  });

  it("verifies strict CSP, inline expanding-crawl state, Wiki search box, and zero forbidden compliance terms in desktop UI", () => {
    const pagesSrc = readFileSync(join(__dirname, "..", "..", "..", "apps/desktop/src/main/pages.ts"), "utf8");
    const mainSrc = readFileSync(join(__dirname, "..", "..", "..", "apps/desktop/src/main/main.ts"), "utf8");
    expect(pagesSrc).toContain("Content-Security-Policy");
    expect(mainSrc).toContain("content-security-policy");
    expect(pagesSrc).toContain("No exact match yet — expanding crawl");
    expect(pagesSrc).toContain("wikiSearchInput");
    expect(pagesSrc).toContain("sanitizeExternalUrl");
    expect(pagesSrc).not.toMatch(/\b(ACME|SHA-512|50 rounds|MD6-128)\b/i);
    expect(mainSrc).not.toMatch(/\b(ACME|SHA-512|50 rounds|MD6-128)\b/i);
  });

  it("runs live standalone organic search for 'how to make money' with 0 elysium:// leaks, 63/63 algorithms, and <= 3 per host per page", async () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-live-money-"));
    try {
      const index = new OrganicIndex(join(dir, "organic-index.json"));
      const dns = new DnsEngine();
      const result = await runSearchAsync({ inquiry: "how to make money" }, { online: true, dns, index });
      expect(result.organic).toBeTruthy();
      expect(result.organic!.externalScrapersUsed).toBe(false);
      expect(result.trace).toHaveLength(63);
      expect(result.trace.filter((t) => t.ran)).toHaveLength(63);
      expect(result.ranked_organic.length).toBeGreaterThan(0);

      for (const card of result.ranked_organic) {
        expect(card.url).toMatch(/^(https?|gopher):\/\//i);
        expect(card.url.toLowerCase().startsWith("elysium://")).toBe(false);
        expect(isForbiddenScraperUrl(card.url)).toBe(false);
      }

      const page1 = result.ranked_organic.slice(0, 50);
      const hostCounts = new Map<string, number>();
      for (const card of page1) {
        const h = normalizedHost(card.url);
        hostCounts.set(h, (hostCounts.get(h) || 0) + 1);
      }
      for (const [host, count] of hostCounts.entries()) {
        expect(count, `page 1 had ${count} results for ${host}`).toBeLessThanOrEqual(3);
      }

      // Hybrid open-web crawler must naturally produce diverse open-web domains on Page 1 with zero artificial domain bans
      // (CI runners share egress IPs that can be rate-limited by some public feeds, so allow >= 5 distinct domains on CI)
      expect(hostCounts.size).toBeGreaterThanOrEqual(process.env.CI ? 5 : 8);

      // Sharded .json.gz index and compressed ranking ledger must be persisted
      expect(existsSync(index.manifestPath)).toBe(true);
      expect(existsSync(index.ledger.path)).toBe(true);

      // Dual regression check: Web Compare must also remain stateless, cookie-free, and diverse (>= 8 unique domains)
      const webCompare = await compareExternalWeb("how to make money", { dns });
      expect(webCompare.cookieFreeSession).toBe(true);
      const wcHosts = new Set(webCompare.hits.map((h) => normalizedHost(h.url)).filter(Boolean));
      expect(wcHosts.size).toBeGreaterThanOrEqual(process.env.CI ? 4 : 8);

      console.log(
        `[LIVE HYBRID] Organic: ${result.ranked_organic.length} ranked URLs, ${hostCounts.size} unique hosts on page 1 (${result.organic!.elapsedMs}ms) | Web Compare: ${webCompare.hits.length} hits, ${wcHosts.size} unique hosts (${webCompare.elapsedMs}ms)`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 180000);
});
