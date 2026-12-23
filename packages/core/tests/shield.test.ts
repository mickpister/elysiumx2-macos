import { describe, expect, it } from "vitest";
import { ShieldEngine } from "../src/shield/blocker.js";
import { DomainSuffixTrie } from "../src/shield/trie.js";

describe("domain suffix trie", () => {
  it("matches registrable suffixes in constant-style lookup", () => {
    const trie = new DomainSuffixTrie();
    trie.add("doubleclick.net");
    expect(trie.matches("ad.doubleclick.net")).toBe(true);
    expect(trie.matches("doubleclick.net")).toBe(true);
    expect(trie.matches("example.com")).toBe(false);
  });
});

describe("network-layer shield", () => {
  const shield = new ShieldEngine();

  it("blocks tracker domains and URL patterns", () => {
    expect(shield.decide("https://googleads.g.doubleclick.net/pagead/id").blocked).toBe(true);
    expect(shield.decide("https://cdn.example.com/pixel?id=1").blocked).toBe(true);
    expect(shield.decide("https://developer.mozilla.org/en-US/docs/Web/HTTP").blocked).toBe(false);
  });

  it("strips tracking parameters and cross-origin referer", () => {
    const cleaned = shield.stripTracking("https://docs.example/path?utm_source=news&gclid=abc&q=tls");
    expect(cleaned).toContain("q=tls");
    expect(cleaned).not.toContain("utm_source");
    expect(cleaned).not.toContain("gclid");
    const headers = shield.sanitizeHeaders(
      { Referer: "https://news.example/story", "X-Client-Data": "abc", Accept: "text/html" },
      "https://cdn.other/app.js",
      "https://news.example/story",
    );
    expect(headers.Referer).toBeUndefined();
    expect(headers["X-Client-Data"]).toBeUndefined();
    expect(headers.Accept).toBe("text/html");
  });

  it("honors per-site disable and custom allow rules", () => {
    shield.setSiteEnabled("news.example", false);
    expect(shield.decide("https://google-analytics.com/collect", "news.example").blocked).toBe(false);
    shield.setSiteEnabled("news.example", true);
    shield.allowHost("google-analytics.com");
    expect(shield.decide("https://google-analytics.com/collect").blocked).toBe(false);
  });
});
