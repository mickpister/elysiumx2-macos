import { describe, it, expect } from "vitest";
import { DnisBrowserController, genesisSelfCheck, resolveDnisRoute } from "@elysiumx2/dnis";
import {
  DnisActionTokenGuard,
  classifyExternalDnisNavigation,
  isDnisActionUrl,
  isDnisExportUrl,
  pageNavigationToDnisActionBlocked,
} from "../src/main/dnis-action-guard.js";
import { renderDnisOnboardingBody } from "../src/main/dnis-pages.js";

function tokenFromPage(html: string): string {
  const m = html.match(/token=([A-Za-z0-9_-]+)/);
  if (!m) throw new Error("expected token in rendered DNIS page");
  return m[1];
}

function runAction(
  guard: DnisActionTokenGuard,
  controller: DnisBrowserController,
  rawUrl: string,
  info: Parameters<DnisActionTokenGuard["authorize"]>[1] = {},
) {
  const url = new URL(rawUrl);
  const decision = guard.authorize(url.searchParams.get("token"), info);
  if (!decision.allowed) return decision;
  const op = url.searchParams.get("op");
  if (op === "daemon") controller.setDaemonEnabled(url.searchParams.get("enabled") === "1");
  else if (op === "idle") controller.goIdle();
  else if (op === "resume") controller.resume();
  else if (op === "onboard") controller.runOnboarding({ label: url.searchParams.get("label") || "", tierMb: 250, flavor: "alpine" });
  return decision;
}

describe("T11: DNIS session action guard & confirmation / prompt rules", () => {
  it("embeds the browser-session token into every action link and form on elysium://dnis", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    const html = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token());
    expect(html).toContain(`token=${guard.token()}`);
    for (const m of html.matchAll(/href="(elysium:\/\/dnis-action\?[^"]+)"/g)) { expect(m[1]).toContain(`token=${guard.token()}`); }
    expect(html).toContain(`name="token" value="${guard.token()}"`);
  });

  it("keeps one token per browser session so Back and a second tab work without refusal", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    const page = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token());
    const token = tokenFromPage(page);
    const onUrl = `elysium://dnis-action?op=daemon&enabled=1&token=${token}`;
    const offUrl = `elysium://dnis-action?op=daemon&enabled=0&token=${token}`;

    const first = runAction(guard, c, onUrl, { headers: { "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" } });
    expect(first.allowed).toBe(true);
    expect(c.isDaemonEnabled()).toBe(true);
    expect(guard.token()).toBe(token);

    // Clicking another button after Back or in a second tab with the same session token still succeeds
    const second = runAction(guard, c, offUrl, { headers: { "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" } });
    expect(second.allowed).toBe(true);
    expect(c.isDaemonEnabled()).toBe(false);
  });

  it("rejects missing and wrong tokens with zero state change", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    expect(runAction(guard, c, "elysium://dnis-action?op=daemon&enabled=1").allowed).toBe(false);
    expect(runAction(guard, c, "elysium://dnis-action?op=daemon&enabled=1&token=wrong").allowed).toBe(false);
    expect(c.isDaemonEnabled()).toBe(false);
  });

  it("shows an Allow prompt for visible top-level external website actions while blocking hidden requests and key export", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();

    // Top-level external website action -> Allow prompt (never auto-executes)
    const ext = guard.authorize(null, {
      method: "GET",
      referrer: "https://partner.example/page",
      headers: { "sec-fetch-dest": "document", "sec-fetch-mode": "navigate" },
    });
    expect(ext.allowed).toBe(false);
    expect(ext.needsPrompt).toBe(true);
    expect(ext.requestingOrigin).toBe("https://partner.example");
    expect(c.isDaemonEnabled()).toBe(false);

    // Hidden / subresource / non-GET requests are always hard-blocked with no prompt
    const img = guard.authorize(guard.token(), {
      method: "GET",
      referrer: "https://evil.example/",
      headers: { "sec-fetch-dest": "image", "sec-fetch-mode": "no-cors" },
    });
    expect(img.allowed).toBe(false);
    expect(img.needsPrompt).toBe(false);

    const post = guard.authorize(guard.token(), { method: "POST" });
    expect(post.allowed).toBe(false);
    expect(post.needsPrompt).toBe(false);

    // Website key export is ALWAYS hard-blocked with no prompt
    const exp = guard.authorizeReadOnly(guard.token(), {
      method: "GET",
      referrer: "https://evil.example/",
    });
    expect(exp.allowed).toBe(false);
    expect(exp.needsPrompt).toBe(false);
    expect(classifyExternalDnisNavigation("https://evil.example/", "elysium://dnis-export?kind=private")).toBe("block");
    expect(classifyExternalDnisNavigation("https://partner.example/", "elysium://dnis-action?op=daemon&enabled=1")).toBe("prompt");
  });

  it("renders confirmation with key export offer before replacing or resetting an existing identity", () => {
    const guard = new DnisActionTokenGuard();
    const c = new DnisBrowserController();
    c.setDaemonEnabled(true);
    c.runOnboarding({ label: "alice", tierMb: 250, flavor: "alpine" });
    const html = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token(), {
      pendingConfirmation: { op: "onboard", label: "bob", tierMb: 250, flavor: "alpine" },
    });
    expect(html).toContain("dnis-replace-confirm");
    expect(html).toContain("Export Private Key");
    expect(html).toContain("confirmed=1");
    expect(html).toContain("op=cancel-confirm");

    const promptHtml = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, guard.token(), {
      pendingExternalPrompt: { origin: "https://partner.example", op: "daemon", url: "elysium://dnis-action?op=daemon&enabled=1" },
    });
    expect(promptHtml).toContain("dnis-external-prompt");
    expect(promptHtml).toContain("https://partner.example");
    expect(promptHtml).toContain("op=approve-external");
    expect(promptHtml).toContain("op=deny-external");
  });

  it("never restricts hosted website URLs or buttons and resolves clicked dnis:// and elysium-irc:// links", () => {
    expect(isDnisActionUrl("https://example.com/form?op=reset")).toBe(false);
    expect(isDnisExportUrl("https://example.com/export")).toBe(false);
    expect(classifyExternalDnisNavigation("https://example.com/", "https://example.com/submit")).toBe("allow");
    expect(classifyExternalDnisNavigation("https://example.com/", "dnis://alice.23456789abcdef/form")).toBe("allow");
    expect(pageNavigationToDnisActionBlocked("elysium://dnis", "elysium://dnis-action?op=idle&token=x")).toBe(false);
    expect(pageNavigationToDnisActionBlocked("https://evil.example/", "elysium://dnis")).toBe(false);

    // Item 3: clicked dnis:// and elysium-irc:// links resolve to internal DNIS routes
    const dnisRoute = resolveDnisRoute("dnis://alice.23456789abcdef/about");
    const ircRoute = resolveDnisRoute("elysium-irc://alice.23456789abcdef/#general");
    expect(dnisRoute?.canonical).toBe("alice.23456789abcdef");
    expect(ircRoute?.canonical).toBe("alice.23456789abcdef");
  });
});
