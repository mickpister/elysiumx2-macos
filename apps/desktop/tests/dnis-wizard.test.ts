import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DnisBrowserController, genesisSelfCheck } from "@elysiumx2/dnis";
import { renderDnisOnboardingBody } from "../src/main/dnis-pages.js";
import { buildDnisWizardBundle, dnisExportFile } from "../src/main/dnis-wizard-ui.js";
import { DnisActionTokenGuard, isDnisExportUrl, pageNavigationToDnisActionBlocked } from "../src/main/dnis-action-guard.js";

function onboarded(label = "mickpister") {
  const c = new DnisBrowserController();
  c.setDaemonEnabled(true);
  c.runOnboarding({ label, flavor: "devuan", tierMb: 250 });
  return c;
}

const WARNING =
  "Security Warning: This script auto-installs your private and public SSH key pair. Before copying and pasting, please go offline (or use the Export button instead of the clipboard), and immediately clear your clipboard cache after pasting into your terminal.";

describe("DNIS SSH & local container auto-config wizard page", () => {
  it("shows the upfront banner that nothing is installed or running until the script runs", () => {
    const html = renderDnisOnboardingBody(new DnisBrowserController(), genesisSelfCheck());
    expect(html).toContain("Parameters prepared by the browser — not yet built on this device.");
    expect(html).toContain("Nothing is installed or running yet.");
    expect(html).not.toContain("Wizard Complete Script · run this in");
  });

  it("uses preparation-only wording for steps 4, 5 and 6", () => {
    const html = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "tok");
    expect(html).toContain("Step 4 · Container repo descriptor prepared");
    expect(html).toContain("Parameters prepared — not yet built on device");
    expect(html).toContain("Container repo descriptor prepared — run the Wizard Complete Script below in Terminal/PowerShell to actually install, build, and start 127.0.0.1:2222");
    expect(html).toContain("Step 5 · SSH keys &amp; config prepared");
    expect(html).not.toContain("Signed in-browser import of the DNIS container");
    expect(html).not.toContain("Imported: yes");
    expect(html).not.toContain("Register &amp; import container");
    expect(html).not.toMatch(/onion/i);
  });

  it("renders Export Private Key next to the private key plus public key and script exports with the token", () => {
    const html = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "tok123");
    expect(html).toContain('id="dnis-export-private-inline"');
    expect(html).toContain("elysium://dnis-export?kind=private&amp;token=tok123");
    expect(html).toContain("elysium://dnis-export?kind=public&amp;token=tok123");
    expect(html).toContain("Export Private Key");
    expect(html).toContain('download="elysium_mickpister_ed25519"');
    expect(html).toContain("Export Complete Script");
  });

  it("shows the key placement guide with exact paths and permissions per host platform", () => {
    const mac = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "t", { hostPlatform: "darwin" });
    expect(mac).toContain("Where your public/private key pair goes (macOS");
    expect(mac).toContain("~/.ssh/elysium_mickpister_ed25519");
    expect(mac).toContain("~/.ssh/elysium_mickpister_ed25519.pub");
    expect(mac).toContain("~/.elysiumx2-dnis/mickpister/authorized_keys");
    expect(mac).toContain("~/.ssh/config.d/elysium-mickpister.conf");
    expect(mac).toContain("Include config.d/*.conf");
    expect(mac).toContain("chmod 600");
    const win = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "t", { hostPlatform: "win32" });
    expect(win).toContain("Where your public/private key pair goes (Windows - PowerShell)");
    expect(win).toContain("%USERPROFILE%\\.ssh\\elysium_mickpister_ed25519");
    expect(win).toContain("icacls");
  });

  it("renders the checkmarked All Modules Go connect gate", () => {
    const html = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "t");
    expect((html.match(/class="dnis-mod dnis-mod-toggle"/g) || []).length).toBe(6);
    expect(html).toContain("Connect (locked — 0/6 modules checked)");
    expect(html).toContain('id="dnis-connect-disabled"');
    const liveHtml = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "t", { liveHealth: { ok: true, service: "dnis", port: 17777, statusCode: 200, payload: { ok: true }, checkedAt: Date.now() } });
    // INT-GUI2: Connect unlocks on the user's checkmarks (Android/iOS parity), not on live /health alone.
    expect(liveHtml).toContain('id="dnis-connect-disabled"');
    expect(html).not.toContain("dnis-connect-on");
    expect(html).toContain("op=module&amp;m=1&amp;checked=1");
    expect(html.indexOf('id="dnis-connect-gate"')).toBeLessThan(html.indexOf('id="dnis-wizard-complete"'));
  });

  it("puts the Wizard Complete Script at the very bottom with the clipboard security warning", () => {
    const mac = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "t", { hostPlatform: "darwin", cspNonce: "abc" });
    expect(mac).toContain(WARNING.replace(/&/g, "&amp;"));
    expect(mac).toContain("clipboard history");
    expect(mac.indexOf('id="dnis-wizard-complete"')).toBeGreaterThan(mac.indexOf("Step 6"));
    expect(mac).toContain("Wizard Complete Script · run this in Terminal");
    expect(mac).toContain('<script nonce="abc">');
    expect(mac).toContain("Copy Complete Script");
    expect(mac).toMatch(/name="dnis-platform" value="macos" checked/);
    const win = renderDnisOnboardingBody(onboarded(), genesisSelfCheck(), undefined, "t", { hostPlatform: "win32" });
    expect(win).toContain("Wizard Complete Script · run this in PowerShell (or WSL2 Bash)");
    expect(win).toMatch(/name="dnis-platform" value="windows-ps" checked/);
    expect(win).toContain("Windows - WSL2 Bash");
    for (const p of ["termux", "ish", "macos", "windows-ps", "windows-wsl"]) expect(win).toContain(`data-platform="${p}"`);
    // The wizard section is the last card on the page.
    const tail = mac.slice(mac.indexOf('id="dnis-wizard-complete"'));
    expect(tail).not.toContain('class="card');
  });

  it("builds export files: private key PEM, OpenSSH public key, and platform scripts", () => {
    const c = onboarded();
    const done = c.getOnboarding()!;
    const mac = buildDnisWizardBundle(done, "darwin");
    expect(dnisExportFile(mac, "private", null)?.filename).toBe("elysium_mickpister_ed25519");
    expect(dnisExportFile(mac, "private", null)?.body).toContain("BEGIN PRIVATE KEY");
    expect(dnisExportFile(mac, "public", null)?.body.startsWith("ssh-ed25519 ")).toBe(true);
    expect(dnisExportFile(mac, "script", null)?.filename).toBe("elysium-macos-setup-mickpister.sh");
    const win = buildDnisWizardBundle(done, "win32");
    expect(dnisExportFile(win, "script", null)?.filename).toBe("elysium-windows-setup-mickpister.ps1");
    expect(dnisExportFile(win, "script", "windows-wsl")?.filename).toBe("elysium-wsl-setup-mickpister.sh");
    expect(dnisExportFile(win, "script", "termux")?.filename).toBe("elysium-termux-setup-mickpister.sh");
    expect(dnisExportFile(win, "bogus", null)).toBeNull();
    expect(dnisExportFile(mac, "script", null)?.body).toContain("elysium-local-sshd.sh");
  });

  it("protects export downloads with the page token without consuming it, and refuses external initiators", () => {
    const guard = new DnisActionTokenGuard();
    const token = guard.token();
    expect(guard.authorizeReadOnly(null, {}).allowed).toBe(false);
    expect(guard.authorizeReadOnly("wrong", {}).allowed).toBe(false);
    expect(guard.authorizeReadOnly(token, { referrer: "https://evil.example/" }).allowed).toBe(false);
    expect(guard.authorizeReadOnly(token, { headers: { "sec-fetch-dest": "image" } }).allowed).toBe(false);
    expect(guard.authorizeReadOnly(token, { referrer: "elysium://dnis" }).allowed).toBe(true);
    expect(guard.token()).toBe(token);
    // The state-changing action token still works afterwards and still rotates.
    expect(guard.authorize(token, {}).allowed).toBe(true);
    expect(guard.token()).toBe(token);
    expect(isDnisExportUrl("elysium://dnis-export?kind=private")).toBe(true);
    expect(pageNavigationToDnisActionBlocked("https://evil.example/", "elysium://dnis-export?kind=private")).toBe(true);
    expect(pageNavigationToDnisActionBlocked("elysium://dnis", "elysium://dnis-export?kind=private")).toBe(false);
  });

  it("wires the export route, Save dialog and T11 guards in main.ts", () => {
    const main = readFileSync(join(__dirname, "..", "src", "main", "main.ts"), "utf8");
    expect(main).toContain('url.hostname === "dnis-export"');
    expect(main).toContain("dnisActionGuard.authorizeReadOnly(");
    expect(main).toContain("content-disposition");
    expect(main).toContain("setSaveDialogOptions");
    expect(main).toContain("isDnisActionUrl(details.url) || isDnisExportUrl(details.url)");
    expect(main).toContain("Parameters prepared — not yet built on device: ");
  });
});
