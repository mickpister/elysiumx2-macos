import { describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isSearchLoadingUrl, navigationTarget } from "../../../apps/desktop/src/main/search-indicator.js";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const read = (rel: string) => readFileSync(join(REPO_ROOT, rel), "utf8");

describe("Spinning eX² search-loading indicator (macOS chrome)", () => {
  it("treats Organic and Web Compare searches, pagination and re-runs as search loads", () => {
    for (const url of [
      "elysium://search?q=hello",
      "elysium://search/?q=hello",
      "elysium://search?q=hello&tab=organic",
      "elysium://search?q=hello&tab=compare",
      "elysium://search/?q=hello&tab=compare&page=2",
      "elysium://search?q=hello&page=3&per=25",
      "elysium://search?q=hello&mix=1",
      "elysium://search?q=hello&deep=1",
      "elysium://search?q=hello%20kitty",
    ]) {
      expect(isSearchLoadingUrl(url), url).toBe(true);
    }
  });

  it("does not spin for home, non-search pages, web navigations or address-bar URL entries", () => {
    for (const url of [
      "",
      "elysium://newtab",
      "elysium://search",
      "elysium://search?q=",
      "elysium://search?q=%20%20",
      "elysium://wiki",
      "elysium://search?q=https%3A%2F%2Fexample.com",
      "https://example.com/",
      "not a url",
    ]) {
      expect(isSearchLoadingUrl(url), url).toBe(false);
    }
    expect(isSearchLoadingUrl(undefined)).toBe(false);
    expect(isSearchLoadingUrl(null)).toBe(false);
  });

  it("normalizes Electron did-start-navigation arguments", () => {
    expect(navigationTarget({ url: "elysium://search?q=a", isMainFrame: true, isSameDocument: false })).toEqual({
      url: "elysium://search?q=a",
      isMainFrame: true,
    });
    expect(navigationTarget({ url: "elysium://search?q=a", isMainFrame: false }).isMainFrame).toBe(false);
    expect(navigationTarget({ url: "elysium://search?q=a#x", isMainFrame: true, isSameDocument: true }).isMainFrame).toBe(false);
    expect(navigationTarget({}, "elysium://search?q=b", true, true)).toEqual({ url: "elysium://search?q=b", isMainFrame: true });
    expect(navigationTarget({}, "https://example.com/", false, false).isMainFrame).toBe(false);
  });

  it("renders the eX² logo directly left of the search bar with the tiny searching... caption", () => {
    const html = read("apps/desktop/src/renderer/index.html");
    expect(html).toContain('id="brandSpin"');
    expect(html).toContain('id="brandIcon" class="brand-icon" src="icons/elysiumx2-icon-transparent.svg"');
    expect(html).toContain('<span class="searching-word">searching</span>');
    expect(html).toContain('<span class="searching-dots" aria-hidden="true"><span>.</span><span>.</span><span>.</span></span>');
    expect(html.indexOf('id="brandSpin"')).toBeLessThan(html.indexOf('id="omniboxWrap"'));
    expect(html.indexOf('id="reload"')).toBeLessThan(html.indexOf('id="brandSpin"'));
    // Home behaviour of the logo button is preserved
    expect(read("apps/desktop/src/renderer/chrome.js")).toContain(
      'document.getElementById("home").onclick = () => window.elysium.navigate("elysium://newtab");',
    );
  });

  it("spins rapidly with GPU transform, alternates fixed dot slots, and hides cleanly when idle", () => {
    const css = read("apps/desktop/src/renderer/chrome.css");
    expect(css).toContain(".brand-spin.is-searching .brand-icon");
    expect(css).toContain("animation: ex2-search-spin 700ms linear infinite;");
    expect(css).toContain("will-change: transform;");
    expect(css).toContain("to { transform: rotate(360deg); }");
    expect(css).toContain("font-size: 8.5px;");
    for (const n of [1, 2, 3]) expect(css).toContain(`@keyframes ex2-search-dot-${n}`);
    expect(css).toMatch(/\.searching-dots span \{[^}]*width: 0\.34em;/);
    expect(css).toMatch(/\.searching-label \{[^}]*opacity: 0;[^}]*visibility: hidden;/);
    expect(css).not.toContain("prefers-reduced-motion");
    const js = read("apps/desktop/src/renderer/chrome.js");
    expect(js).toContain("applySearchIndicator(state.searching === true);");
    expect(js).toContain('wrap.classList.toggle("is-searching", active);');
  });

  it("tracks per-tab search loading in the main process and publishes it to the chrome", () => {
    const main = read("apps/desktop/src/main/main.ts");
    expect(main).toContain('view.webContents.on("did-start-navigation"');
    expect(main).toContain('view.webContents.on("did-stop-loading", () => endSearching());');
    expect(main).toContain("searching: Boolean(tab?.searching),");
    expect(main).toContain("tab.searching = isSearchLoadingUrl(next);");
    expect(main).toContain("if (isSearchLoadingUrl(tab.url)) {");
  });

  it("loads the compiled helper when the desktop build is present", () => {
    const compiled = join(REPO_ROOT, "apps/desktop/dist/main/search-indicator.js");
    if (!existsSync(compiled)) return;
    const mod = createRequire(import.meta.url)(compiled) as { isSearchLoadingUrl: (u: string) => boolean };
    expect(mod.isSearchLoadingUrl("elysium://search?q=hello&tab=compare")).toBe(true);
  });
});
