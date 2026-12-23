import { describe, expect, it } from "vitest";
import { DnisBrowserController } from "@elysiumx2/dnis";
import {
  DnisActionTokenGuard,
  isDnisActionUrl,
  pageNavigationToDnisActionBlocked,
} from "../src/main/dnis-action-guard.js";
import { renderDnisOnboardingBody } from "../src/main/dnis-pages.js";
import { genesisSelfCheck } from "@elysiumx2/dnis";

/** Mirrors the main-process elysium://dnis-action gate: authorize first, change state only if allowed. */
function runAction(guard: DnisActionTokenGuard, controller: DnisBrowserController, actionUrl: string, info: { method?: string; referrer?: string; headers?: Record<string, string> } = {}) {
  const url = new URL(actionUrl);
  const decision = guard.authorize(url.searchParams.get("token"), { method: info.method ?? "GET", referrer: info.referrer ?? "", headers: info.headers ?? {} });
  if (!decision.allowed) return decision;
  const op = url.searchParams.get("op");
  if (op === "daemon") controller.setDaemonEnabled(url.searchParams.get("enabled") === "1");
  if (op === "onboard") controller.runOnboarding({ label: url.searchParams.get("label") || "x", tierMb: 250, flavor: "alpine" });
  return decision;
}

function tokenFromPage(html: string): string {
  const m = html.match(/elysium:\/\/dnis-action\?op=daemon&amp;enabled=1&amp;token=([^"&]+)/);
  if (!m) throw new Error("no token in daemon button");
  return decodeURIComponent(m[1]);
}

describe("T11 DNIS action guard", () => {
  it("embeds the one-time token only in the internal DNIS page buttons and form", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    const html = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token());
    expect(tokenFromPage(html)).toBe(guard.token());
    expect(html).toContain(`<input type="hidden" name="token" value="${guard.token()}"/>`);
    c.setDaemonEnabled(true);
    const on = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token());
    for (const op of ["op=daemon&amp;enabled=0", "op=idle", "op=resume"]) {
      expect(on).toContain(`elysium://dnis-action?${op}&amp;token=${guard.token()}`);
    }
  });

  it("refuses external page, missing-token and invalid-token actions without changing DNIS state", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    const token = guard.token();
    // External website link / redirect carrying a stolen valid token.
    expect(runAction(guard, c, `elysium://dnis-action?op=daemon&enabled=1&token=${token}`, { referrer: "https://evil.example/" }).allowed).toBe(false);
    expect(runAction(guard, c, `elysium://dnis-action?op=daemon&enabled=1&token=${token}`, { headers: { Origin: "https://evil.example" } }).allowed).toBe(false);
    // Embedded content: image / iframe / fetch.
    expect(runAction(guard, c, `elysium://dnis-action?op=daemon&enabled=1&token=${token}`, { headers: { "Sec-Fetch-Dest": "image" } }).allowed).toBe(false);
    expect(runAction(guard, c, `elysium://dnis-action?op=daemon&enabled=1&token=${token}`, { headers: { "sec-fetch-dest": "iframe" } }).allowed).toBe(false);
    expect(runAction(guard, c, `elysium://dnis-action?op=daemon&enabled=1&token=${token}`, { headers: { "sec-fetch-mode": "cors" } }).allowed).toBe(false);
    expect(runAction(guard, c, `elysium://dnis-action?op=daemon&enabled=1&token=${token}`, { method: "POST" }).allowed).toBe(false);
    // Missing and invalid tokens.
    expect(runAction(guard, c, "elysium://dnis-action?op=daemon&enabled=1").reason).toBe("missing-token");
    expect(runAction(guard, c, "elysium://dnis-action?op=onboard&label=evil").allowed).toBe(false);
    expect(runAction(guard, c, "elysium://dnis-action?op=daemon&enabled=1&token=not-the-token").reason).toBe("invalid-token");
    expect(c.isDaemonEnabled()).toBe(false);
    expect(c.getOnboarding()).toBeFalsy();
    // Failures do not rotate the legitimate token.
    expect(guard.token()).toBe(token);
  });

  it("accepts a valid one-time token from the internal page, then rotates it so replay is rejected", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    const page = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token());
    const token = tokenFromPage(page);
    const action = `elysium://dnis-action?op=daemon&enabled=1&token=${token}`;
    const ok = runAction(guard, c, action, { headers: { "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" } });
    expect(ok.allowed).toBe(true);
    expect(c.isDaemonEnabled()).toBe(true);
    expect(guard.token()).not.toBe(token);
    // Replay of the same URL cannot turn the daemon back on after the user turned it off.
    c.setDaemonEnabled(false);
    expect(runAction(guard, c, action).allowed).toBe(false);
    expect(c.isDaemonEnabled()).toBe(false);
    // Registration with the fresh token from the re-rendered page succeeds once.
    c.setDaemonEnabled(true);
    const fresh = guard.token();
    const onboard = `elysium://dnis-action?op=onboard&label=desktop&token=${fresh}`;
    expect(runAction(guard, c, onboard).allowed).toBe(true);
    expect(c.getOnboarding()).toBeTruthy();
    expect(runAction(guard, c, onboard).allowed).toBe(false);
  });

  it("blocks website navigation and popups to DNIS actions while internal pages still work", () => {
    expect(isDnisActionUrl("elysium://dnis-action?op=daemon&enabled=1")).toBe(true);
    expect(isDnisActionUrl("elysium://dnis")).toBe(false);
    expect(pageNavigationToDnisActionBlocked("https://evil.example/", "elysium://dnis-action?op=daemon&enabled=1")).toBe(true);
    expect(pageNavigationToDnisActionBlocked("http://evil.example/", "elysium://dnis-action?op=onboard")).toBe(true);
    expect(pageNavigationToDnisActionBlocked("", "elysium://dnis-action?op=idle")).toBe(true);
    expect(pageNavigationToDnisActionBlocked("elysium://dnis", "elysium://dnis-action?op=idle&token=x")).toBe(false);
    expect(pageNavigationToDnisActionBlocked("https://evil.example/", "elysium://dnis")).toBe(false);
  });
});
