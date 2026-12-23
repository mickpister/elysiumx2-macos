import { readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import {
  CapstoneRankingLedger,
  DnsEngine,
  DomainRateLimiter,
  OrganicIndex,
  ShieldEngine,
  adaptiveRecrawlIntervalMs,
  buildPrivacyHeaders,
  canonicalizeUrl,
  classifyAddress,
  classifyInput,
  compareExternalWeb,
  computeFreshnessFactor,
  configureSearchProxy,
  enforceWikipediaCap,
  expandQueryTerms,
  getSearchProxy,
  isWikipediaHost,
  parseBingHtml,
  parseBingRss,
  parseBraveHtml,
  parseDuckDuckGoHtml,
  parseDuckDuckGoLite,
  parseGoogleHtml,
  parseYahooHtml,
  resolveOmniboxInput,
  runIdleSpiderPass,
  shouldRecrawlDocument,
  stemToken,
  stripClickTrackers,
  unwrapRedirectUrl,
  validateProxyUrl,
} from "../src/index.js";

const REPO_ROOT = join(__dirname, "..", "..", "..");

describe("Phase 2 — Universal Omnibox Classifier", () => {
  it("auto-detects every valid web address variation with HTTPS-first upgrade", () => {
    expect(classifyAddress("anysite.com")).toMatchObject({ kind: "navigate", url: "https://anysite.com" });
    expect(classifyInput("www.anysite.com")).toMatchObject({ kind: "navigate", url: "https://www.anysite.com" });
    expect(resolveOmniboxInput("https://anysite.com/docs?q=1#top")).toMatchObject({
      kind: "navigate",
      url: "https://anysite.com/docs?q=1#top",
    });
    expect(classifyAddress("http://anysite.com/plain")).toMatchObject({
      kind: "navigate",
      url: "http://anysite.com/plain",
    });
    // Protocol-relative -> HTTPS-first
    expect(classifyAddress("//anysite.com/path?a=2")).toMatchObject({
      kind: "navigate",
      url: "https://anysite.com/path?a=2",
    });
    // Long TLDs
    expect(classifyAddress("future.technology/ai")).toMatchObject({
      kind: "navigate",
      url: "https://future.technology/ai",
    });
    expect(classifyAddress("louvre.museum")).toMatchObject({
      kind: "navigate",
      url: "https://louvre.museum",
    });
  });

  it("handles localhost, IPv4 LAN/public, bracketed IPv6, and Unicode/IDN domains", () => {
    expect(classifyAddress("localhost")).toMatchObject({ kind: "navigate", url: "http://localhost" });
    expect(classifyAddress("localhost:3000/api")).toMatchObject({ kind: "navigate", url: "http://localhost:3000/api" });
    expect(classifyAddress("127.0.0.1:8080")).toMatchObject({ kind: "navigate", url: "http://127.0.0.1:8080" });
    expect(classifyAddress("192.168.1.1")).toMatchObject({ kind: "navigate", url: "http://192.168.1.1" });
    expect(classifyAddress("10.0.0.4:9000")).toMatchObject({ kind: "navigate", url: "http://10.0.0.4:9000" });
    expect(classifyAddress("1.1.1.1")).toMatchObject({ kind: "navigate", url: "https://1.1.1.1" });
    expect(classifyAddress("[::1]:8080")).toMatchObject({ kind: "navigate", url: "http://[::1]:8080/" });
    expect(classifyAddress("[2606:4700:4700::1111]:443/dns-query")).toMatchObject({
      kind: "navigate",
      url: "https://[2606:4700:4700::1111]/dns-query",
    });
    // Unicode / IDN -> punycode-safe ASCII URL
    const idn = classifyAddress("münchen.de/info");
    expect(idn.kind).toBe("navigate");
    expect(idn.url).toBe("https://xn--mnchen-3ya.de/info");
  });

  it("blocks dangerous executable schemes and routes non-URL dotted text directly to Organic search", () => {
    for (const bad of ["javascript:alert(1)", "data:text/html,<script>1</script>", "vbscript:msgbox(1)", "file:///etc/passwd"]) {
      const res = classifyAddress(bad);
      expect(res.kind, bad).toBe("blocked");
      expect(res.url, bad).toBe("");
    }
    for (const query of ["v2.1", "3.14", "Mr. Smith", "how to make money"]) {
      const res = classifyAddress(query);
      expect(res.kind, query).toBe("search");
      expect(res.query, query).toBe(query);
    }
  });
});

describe("Phase 2 — Anti-Metadata Privacy Pack", () => {
  it("unwraps Google, DDG, Bing, and Yahoo redirects and strips click trackers", () => {
    expect(
      unwrapRedirectUrl("https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fguide%3Fved%3D123%26ei%3Dabc%26srsltid%3Dxyz%26keep%3D1&sa=U"),
    ).toBe("https://example.org/guide?keep=1");

    expect(
      unwrapRedirectUrl("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fnerdwallet.com%2Farticle%3Fmsclkid%3D999%26yclid%3D888%26igshid%3D777"),
    ).toBe("https://nerdwallet.com/article");

    const bingEncoded = "a1" + Buffer.from("https://forbes.com/money?msockid=abc123&utm_source=bing", "utf8").toString("base64url");
    expect(unwrapRedirectUrl(`https://www.bing.com/ck/a?u=${bingEncoded}`)).toBe("https://forbes.com/money");

    expect(
      unwrapRedirectUrl("https://r.search.yahoo.com/_ylt=Awr/RV=2/RE=1/RO=10/RU=https%3a%2f%2fshopify.com%2fblog%3futm_medium%3dcpc/RK=2/RS=abc"),
    ).toBe("https://shopify.com/blog");

    expect(stripClickTrackers("https://site.org/p?ved=1&ei=2&srsltid=3&msclkid=4&yclid=5&igshid=6&msockid=7&page=2")).toBe(
      "https://site.org/p?page=2",
    );
    expect(canonicalizeUrl("https://www.google.com/url?q=https%3A%2F%2Fsite.org%2Fp%3Fved%3D1%26page%3D2")).toBe(
      "https://site.org/p?page=2",
    );
  });

  it("strips Cookie, Referer, and Sec-CH-UA* Client-Hints and enforces no-store & gzip", () => {
    const h = buildPrivacyHeaders(
      {
        Cookie: "session=secret",
        Referer: "https://google.com/search?q=private",
        "Sec-CH-UA": '"Chromium";v="131"',
        "Sec-CH-UA-Platform": '"macOS"',
        "Sec-CH-UA-Mobile": "?0",
        "User-Agent": "CustomFingerprint/9.9",
        "Accept-Language": "fr-FR,fr;q=0.9",
      },
      { mode: "compare" },
    );
    const keys = Object.keys(h).map((k) => k.toLowerCase());
    expect(keys).not.toContain("cookie");
    expect(keys).not.toContain("referer");
    expect(keys.some((k) => k.startsWith("sec-ch-"))).toBe(false);
    expect(h["Accept-Language"]).toBe("en-US,en;q=0.9");
    expect(h["Cache-Control"]).toBe("no-store");
    expect(h["Accept-Encoding"]).toContain("gzip");

    const shield = new ShieldEngine();
    const sanitized = shield.sanitizeHeaders(
      { Referer: "elysium://search?q=secret", "Sec-CH-UA": '"Chrome"', Accept: "text/html" },
      "https://example.org/",
      "elysium://search?q=secret",
    );
    expect(sanitized.Referer).toBeUndefined();
    expect(sanitized["Sec-CH-UA"]).toBeUndefined();
    expect(sanitized.Accept).toBe("text/html");
  });

  it("rotates DoH resolvers across the 15-resolver pool per search and validates proxy relay URLs", () => {
    const dns = new DnsEngine();
    const seen = new Set<string>();
    for (let i = 0; i < 6; i++) {
      seen.add(dns.nextSearchResolver().id);
    }
    expect(seen.size).toBe(6);

    expect(validateProxyUrl("socks5://127.0.0.1:9050")).toBe("socks5://127.0.0.1:9050");
    expect(validateProxyUrl("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(validateProxyUrl("javascript:alert(1)")).toBeNull();
    configureSearchProxy("socks5://127.0.0.1:9050");
    expect(getSearchProxy()).toBe("socks5://127.0.0.1:9050");
    configureSearchProxy(null);
    expect(getSearchProxy()).toBeNull();
  });
});

describe("Phase 2 — Multi-Engine Web Compare & Strict Wikipedia Cap", () => {
  it("parses Bing RSS, Bing HTML, DDG Lite, Yahoo, Google non-JS, and Brave HTML and caps Wikipedia at <= 2", async () => {
    expect(
      parseBingRss(
        "<rss><channel><item><title>Side Hustles</title><link>https://www.nerdwallet.com/make-money</link><description>Guide</description></item></channel></rss>",
      )[0]?.url,
    ).toBe("https://www.nerdwallet.com/make-money");

    expect(
      parseBingHtml('<li class="b_algo"><h2><a href="https://www.forbes.com/money?msockid=123">Forbes Guide</a></h2><p>Tips</p></li>')[0]?.url,
    ).toBe("https://www.forbes.com/money");

    expect(
      parseDuckDuckGoLite(
        '<a class="result-link" href="https://duckduckgo.com/l/?uddg=https%3A%2F%2Fshopify.com%2Fblog">Shopify Blog</a><td class="result-snippet">Online income</td>',
      )[0]?.url,
    ).toBe("https://shopify.com/blog");

    expect(
      parseYahooHtml('<a href="https://r.search.yahoo.com/RU=https%3a%2f%2findeed.com%2fjobs/RK=2">Indeed Career Guide</a>')[0]?.url,
    ).toBe("https://indeed.com/jobs");

    expect(
      parseGoogleHtml('<a href="/url?q=https%3A%2F%2Fthepennyhoarder.com%2Fmoney&amp;ved=abc">Penny Hoarder</a>')[0]?.url,
    ).toBe("https://thepennyhoarder.com/money");

    expect(
      parseBraveHtml('<a href="https://millennialmoney.com/ways">Millennial Money Ways</a>')[0]?.url,
    ).toBe("https://millennialmoney.com/ways");

    const wikiFlood = Array.from({ length: 8 }, (_, i) => ({
      title: `Wiki ${i}`,
      url: `https://en.wikipedia.org/wiki/Topic_${i}`,
      snippet: "Wiki",
      source: "bing",
    }));
    const mixed = [
      ...wikiFlood,
      { title: "Forbes", url: "https://forbes.com/money", snippet: "Real web", source: "bing" },
    ];
    const capped = enforceWikipediaCap(mixed, 2);
    expect(capped.filter((h) => isWikipediaHost(h.url)).length).toBe(2);
    expect(capped.some((h) => h.url === "https://forbes.com/money")).toBe(true);

    const dns = new DnsEngine();
    const report = await compareExternalWeb("how to make money", {
      dns,
      fetcher: async (url, headers) => {
        expect(headers.Cookie).toBeUndefined();
        expect(headers["Cache-Control"]).toBe("no-store");
        if (url.includes("format=rss")) {
          return {
            status: 200,
            headers: { "set-cookie": "track=1" },
            body:
              "<rss><channel>" +
              [1, 2, 3, 4]
                .map((i) => `<item><title>Wiki ${i}</title><link>https://en.wikipedia.org/wiki/Money_${i}</link><description>W</description></item>`)
                .join("") +
              "<item><title>NerdWallet</title><link>https://www.nerdwallet.com/finance/how-to-make-money</link><description>Guide</description></item>" +
              "</channel></rss>",
          };
        }
        if (url.includes("google.com")) {
          return {
            status: 200,
            body: '<a href="/url?q=https%3A%2F%2Fwww.forbes.com%2Fadvisor%2Fmake-money%3Fved%3D99">Forbes Make Money</a>',
          };
        }
        return { status: 200, body: "" };
      },
    });
    expect(report.cookieFreeSession).toBe(true);
    expect(report.setCookieDiscarded).toBeGreaterThanOrEqual(1);
    expect(report.rotatedDohResolver).toBeTruthy();
    expect(report.hits.filter((h) => isWikipediaHost(h.url)).length).toBeLessThanOrEqual(2);
    expect(report.hits.some((h) => h.url.includes("nerdwallet.com"))).toBe(true);
    expect(report.hits.some((h) => h.url.includes("forbes.com"))).toBe(true);
  });
});

describe("Phase 2 — 50-Point Search Upgrades (Stemming, Freshness, Rate Limit, Idle Spider, Click Feedback)", () => {
  it("stems tokens, expands synonyms, computes bounded freshness, and enforces polite rate limits & adaptive recrawl", async () => {
    expect(stemToken("running")).toBe("run");
    expect(stemToken("tutorials")).toBe("tutorial");
    const exp = expandQueryTerms("making money privacy");
    expect(exp.synonyms).toContain("income");
    expect(exp.synonyms).toContain("anonymity");

    const now = Date.now();
    expect(computeFreshnessFactor(new Date(now - 2 * 86_400_000).toISOString(), undefined, now)).toBe(1.12);
    expect(computeFreshnessFactor(new Date(now - 1500 * 86_400_000).toISOString(), undefined, now)).toBe(0.92);

    const limiter = new DomainRateLimiter(50);
    expect(limiter.canRequestNow("https://example.org/a", 1000)).toBe(true);
    limiter.markRequested("https://example.org/a", 1000);
    expect(limiter.canRequestNow("https://example.org/b", 1020)).toBe(false);
    expect(limiter.canRequestNow("https://example.org/b", 1060)).toBe(true);

    expect(adaptiveRecrawlIntervalMs("rss-feed", "https")).toBe(6 * 3600_000);
    expect(shouldRecrawlDocument({ crawledAt: new Date(now - 1000).toISOString(), source: "visited-organic", protocol: "https" }, now)).toBe(false);
    expect(shouldRecrawlDocument({ crawledAt: new Date(now - 72 * 3600_000).toISOString(), source: "visited-organic", protocol: "https" }, now)).toBe(true);
  });

  it("records click feedback into compressed Capstone 56 & 57 ledger and respects Private Mode firewall", async () => {
    const tmpDir = join(tmpdir(), `elysium-phase2-${Date.now()}`);
    const ledger = new CapstoneRankingLedger(join(tmpDir, "ranking-ledger.json.gz"));
    expect(ledger.recordClickFeedback("https://private-only.org/page", "secret", true)).toBe(false);
    expect(ledger.getEntry("private-only.org")).toBeNull();

    expect(ledger.recordClickFeedback("https://trusted-guide.org/article", "make money", false)).toBe(true);
    expect(ledger.getHostWeight("https://trusted-guide.org/article")).toBeGreaterThan(1.0);
    expect(ledger.getEntry("trusted-guide.org")?.clicks).toBe(1);

    // Idle spider respects Private Mode and crawls unindexed outLinks in normal mode
    const index = new OrganicIndex(join(tmpDir, "organic-index.json"));
    index.indexVisitedPage(
      "https://seed-site.org/start",
      "Seed Guide",
      "This is a comprehensive independent guide covering practical personal finance strategies and savings habits.",
      ["https://linked-primary.org/deep-guide"],
    );
    const privReport = await runIdleSpiderPass({ index, isPrivate: true });
    expect(privReport.skippedPrivate).toBe(true);
    expect(privReport.crawled).toBe(0);

    const spiderReport = await runIdleSpiderPass({
      index,
      maxUrls: 2,
      minDomainIntervalMs: 0,
      fetcher: async (u) => ({
        status: 200,
        body: `<html><head><title>Deep Primary Guide</title></head><body><main><p>Comprehensive independent guide to building long-term financial resilience with diversified income streams and practical budgeting tips for households.</p></main></body></html>`,
        contentType: "text/html",
      }),
    });
    expect(spiderReport.crawled).toBe(1);
    expect(spiderReport.urls[0]).toBe("https://linked-primary.org/deep-guide");
  });
});

describe("Phase 2 — macOS GUI Audit, CSP Nonce, Developer Mode & Zero Dead Controls", () => {
  it("enforces dynamic overlay height, responsive CSS, 16px favicon + lock, CSP nonce, and zero dead controls", () => {
    const chromeJs = readFileSync(join(REPO_ROOT, "apps/desktop/src/renderer/chrome.js"), "utf8");
    const chromeCss = readFileSync(join(REPO_ROOT, "apps/desktop/src/renderer/chrome.css"), "utf8");
    const indexHtml = readFileSync(join(REPO_ROOT, "apps/desktop/src/renderer/index.html"), "utf8");
    const pagesTs = readFileSync(join(REPO_ROOT, "apps/desktop/src/main/pages.ts"), "utf8");
    const mainTs = readFileSync(join(REPO_ROOT, "apps/desktop/src/main/main.ts"), "utf8");

    // Dynamic menu overlay height (no hardcoded 280)
    expect(chromeJs).not.toContain("setOverlay(280)");
    expect(chromeJs).toContain("menuPanel.scrollHeight");

    // Exact GUI consultant CSS checks
    expect(chromeCss).toContain("max-height: calc(100vh - 70px)");
    expect(chromeCss).toContain("overflow-y: auto");
    expect(chromeCss).toContain("height: 26px");
    expect(chromeCss).toContain("font-size: 12px");
    expect(chromeCss).toContain("min-height: 36px");
    expect(chromeCss).toContain("@media (max-width: 640px)");
    expect(chromeCss).toContain(".site-favicon");

    // Favicon slot & Maroon/Green lock preserved
    expect(indexHtml).toContain('id="favicon"');
    expect(mainTs).toContain("page-favicon-updated");
    expect(chromeCss).toContain("#lock.maroon");
    expect(chromeCss).toContain("#lock.green");

    // Per-render CSP nonce & no-referrer & #wikiSearch
    expect(mainTs).toContain("script-src 'nonce-");
    expect(mainTs).toContain("referrer-policy");
    expect(pagesTs).toContain('<meta name="referrer" content="no-referrer"/>');
    expect(pagesTs).toContain('referrerpolicy="no-referrer"');
    expect(pagesTs).toContain('id="wikiSearch"');
    expect(pagesTs).toContain('<script nonce="');

    // Developer Mode default-hidden in chrome & pages
    expect(mainTs).toContain("let developerMode = false;");
    expect(indexHtml).toContain('id="menuDevMode"');
    expect(indexHtml).toContain('id="menuEngine" data-go="elysium://model" hidden');
    expect(chromeJs).toContain("if (!developerMode)");

    // Zero dead controls: every data-go="elysium://<host>" in index.html is handled in pages.ts
    const routes = [...indexHtml.matchAll(/data-go="elysium:\/\/([a-z0-9-]+)"/gi)].map((m) => m[1]);
    expect(routes.length).toBeGreaterThanOrEqual(8);
    for (const route of routes) {
      expect(pagesTs.includes(`url.hostname === "${route}"`), `Route elysium://${route} must exist in pages.ts`).toBe(true);
    }

    // Zero mentions of forbidden legacy tokens in modified Phase 2 sources
    for (const src of [chromeJs, chromeCss, indexHtml, pagesTs, mainTs]) {
      for (const bad of ["ACME", "SHA-512", "50 rounds", "MD6-128"]) {
        expect(src.includes(bad), `Forbidden token ${bad} found`).toBe(false);
      }
    }
  });
});
