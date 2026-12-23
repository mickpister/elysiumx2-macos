import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DnsEngine } from "../src/dns/engine.js";
import { classifyAddress } from "../src/search/address.js";
import { runSearchAsync } from "../src/orchestrator.js";

const root = join(__dirname, "..", "..", "..");

describe("live web search", () => {
  it("classifies URLs, localhost, and search queries", () => {
    expect(classifyAddress("https://example.com").kind).toBe("navigate");
    expect(classifyAddress("example.com").url).toBe("https://example.com");
    expect(classifyAddress("localhost:8080").url).toBe("http://localhost:8080");
    expect(classifyAddress("rust memory safety").kind).toBe("search");
  });

  it("returns real clickable live web URLs scored through 1+5+55+2 with 15-DNS telemetry", async () => {
    const dns = new DnsEngine();
    const result = await runSearchAsync({ inquiry: "rust memory safety" }, { online: true, dns });
    const live = result.live;
    expect(live?.hits.length || 0).toBeGreaterThan(0);
    expect(live?.hits.every((hit) => /^(https?|gopher):\/\//.test(hit.url))).toBe(true);
    expect(live?.dns.length || 0).toBeGreaterThan(0);
    expect(live?.dns[0].resolvers).toBe(15);
    expect(result.trace).toHaveLength(63);
    const urls = [
      ...(live?.hits || []).map((hit) => hit.url),
      ...((result.results as Array<{ url: string }>) || []).map((card) => card.url),
    ];
    expect(urls.some((url) => /^https?:\/\//.test(url))).toBe(true);
  }, 90000);

  it("live organic query 'how to make money' returns only real external web URLs with zero elysium:// docs and 63/63 algorithms", async () => {
    const dns = new DnsEngine();
    const result = await runSearchAsync({ inquiry: "how to make money", limit: 250 }, { online: true, dns });
    expect(result.organic?.externalScrapersUsed).toBe(false);
    expect(result.ranked_organic.length).toBeGreaterThanOrEqual(10);
    expect(result.ranked_organic.every((c) => /^(https?|gopher):\/\//i.test(c.url))).toBe(true);
    expect(result.ranked_organic.some((c) => c.url.toLowerCase().startsWith("elysium://"))).toBe(false);
    expect(result.trace).toHaveLength(63);
    expect(result.trace.filter((t) => !t.ran)).toHaveLength(0);
    console.log("LIVE DESKTOP 'how to make money' -> results=" + result.ranked_organic.length + ", sources=" + JSON.stringify(result.organic?.sources.map((s) => ({ name: s.name, count: s.count }))));
    for (const [idx, card] of result.ranked_organic.slice(0, 5).entries()) {
      console.log(`  TOP ${idx + 1}: ${card.title} | ${card.url}`);
    }
  }, 90000);
});

describe("chrome layout and home page", () => {
  it("keeps the Android omnibox flexible with the lock inside the pill", () => {
    const xml = readFileSync(join(root, "apps/android/app/src/main/res/layout/activity_main.xml"), "utf8");
    expect(xml).toContain('android:id="@+id/omnibox"');
    expect(xml).toMatch(/android:id="@\+id\/omnibox"[\s\S]*android:layout_width="0dp"/);
    expect(xml).toMatch(/android:id="@\+id\/omnibox"[\s\S]*android:layout_weight="1"/);
    expect(xml).toContain('android:id="@+id/omniboxPill"');
    expect(xml).toContain('android:minWidth="200dp"');
    expect(xml).toContain('android:id="@+id/lock"');
    expect(xml).not.toContain('android:id="@+id/go"');
    expect(xml).not.toContain('android:id="@+id/vault"');
    const pill = xml.slice(xml.indexOf("omniboxPill"), xml.indexOf('android:id="@+id/menu"'));
    expect(pill).toContain('android:id="@+id/lock"');
  });

  it("embeds the home logo and omits engine link lists and broken asset images", () => {
    const desktop = readFileSync(join(root, "apps/desktop/src/main/pages.ts"), "utf8");
    const android = readFileSync(join(root, "apps/android/app/src/main/java/org/elysiumx2/browser/InternalPages.kt"), "utf8");
    const ios = readFileSync(join(root, "apps/ios/ElysiumX2/BrowserView.swift"), "utf8");
    for (const source of [desktop, android, ios]) {
      expect(source).toContain("ElysiumX² Browser");
      expect(source).not.toContain("file:///android_asset");
      expect(source).not.toContain('href="elysium://gopher">Gopher directory');
    }
    expect(desktop).toContain("LOGO_DATA_URI");
    expect(android).toContain("LogoAsset.DATA_URI");
    expect(ios).toContain("LogoAsset.dataURI");
    const logo = readFileSync(join(root, "packages/core/src/logo.ts"), "utf8");
    expect(logo.startsWith("export const LOGO_DATA_URI = \"data:image/png;base64,")).toBe(true);
  });
});
