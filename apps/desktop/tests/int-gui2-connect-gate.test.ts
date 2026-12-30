import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DnisBrowserController, genesisSelfCheck } from "@elysiumx2/dnis";
import { renderDnisOnboardingBody } from "../src/main/dnis-pages.js";
import {
  allModulesChecked,
  loadModuleChecks,
  moduleChecksPath,
  resetModuleChecksForTests,
  setModuleCheck,
} from "../src/main/dnis-wizard-ui.js";

let dir = "";
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "int-gui2-mods-"));
  process.env.ELYSIUMX2_DNIS_UI_DIR = dir;
  resetModuleChecksForTests();
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
  delete process.env.ELYSIUMX2_DNIS_UI_DIR;
});

function page(): string {
  const c = new DnisBrowserController();
  c.setDaemonEnabled(true);
  c.runOnboarding({ label: "alice", flavor: "alpine", tierMb: 150 });
  return renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, "tok");
}

describe("INT-GUI2 desktop Connect-gate module checkmarks", () => {
  it("renders six real checkmark controls that navigate to the token-guarded module action", () => {
    const html = page();
    expect((html.match(/role="checkbox"/g) || []).length).toBe(6);
    for (let i = 1; i <= 6; i++) expect(html).toContain("op=module&amp;m=" + i + "&amp;checked=1&amp;token=tok");
    expect(html).not.toContain('type="checkbox" class="dnis-mod"');
    expect(html).toContain("Connect (locked — 0/6 modules checked)");
  });

  it("checking modules updates the count and unlocks Connect only when all six are checked", () => {
    for (let i = 1; i <= 5; i++) expect(setModuleCheck(i, true).ok).toBe(true);
    let html = page();
    expect(html).toContain("Connect (locked — 5/6 modules checked)");
    expect(html).not.toContain('id="dnis-connect-live"');
    expect(html).toContain("op=module&amp;m=1&amp;checked=0");
    expect(setModuleCheck(6, true).ok).toBe(true);
    html = page();
    expect(html).toContain('id="dnis-connect-live"');
    expect(html).toContain("All Modules Go — Connect");
    expect(html).toContain("op=connect&amp;token=tok");
    expect(setModuleCheck(3, false).ok).toBe(true);
    expect(page()).toContain("Connect (locked — 5/6 modules checked)");
  });

  it("persists checkmarks across a simulated browser restart", () => {
    for (let i = 1; i <= 6; i++) setModuleCheck(i, true);
    expect(JSON.parse(readFileSync(moduleChecksPath(), "utf8")).checks).toEqual([true, true, true, true, true, true]);
    resetModuleChecksForTests(); // restart: in-memory cache dropped
    expect(allModulesChecked()).toBe(true);
  });

  it("refuses invalid module numbers and changes nothing", () => {
    setModuleCheck(2, true);
    for (const bad of [0, 7, -1, 1.5, Number.NaN, Number("abc")]) {
      const r = setModuleCheck(bad, true);
      expect(r.ok).toBe(false);
    }
    expect(loadModuleChecks()).toEqual([false, true, false, false, false, false]);
  });

  it("resets safely with a visible notice when the saved file is corrupt or tampered", () => {
    setModuleCheck(1, true);
    writeFileSync(moduleChecksPath(), "{not json");
    resetModuleChecksForTests();
    expect(loadModuleChecks()).toEqual([false, false, false, false, false, false]);
    expect(page()).toContain("Saved module checkmarks were unreadable and were reset");
    writeFileSync(moduleChecksPath(), JSON.stringify({ version: 1, checks: [true, true, "yes", true, true, true] }));
    resetModuleChecksForTests();
    expect(allModulesChecked()).toBe(false);
    writeFileSync(moduleChecksPath(), JSON.stringify({ version: 1, checks: [true, true] }));
    resetModuleChecksForTests();
    expect(loadModuleChecks().length).toBe(6);
  });

  it("reports a save failure instead of pretending the checkmark stuck", () => {
    const blocker = join(dir, "file-not-dir");
    writeFileSync(blocker, "x");
    process.env.ELYSIUMX2_DNIS_UI_DIR = join(blocker, "sub");
    resetModuleChecksForTests();
    const r = setModuleCheck(1, true);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/Could not save/);
    expect(loadModuleChecks()[0]).toBe(false);
  });

  it("wires op=module and op=connect in the protocol handler behind the DNIS action token guard", () => {
    const main = readFileSync(new URL("../src/main/main.ts", import.meta.url), "utf8");
    const guardAt = main.indexOf("dnisActionGuard.authorize(url.searchParams.get(\"token\")");
    const moduleAt = main.indexOf('actionOp === "module"');
    const connectAt = main.indexOf('actionOp === "connect"');
    expect(guardAt).toBeGreaterThan(0);
    expect(moduleAt).toBeGreaterThan(guardAt);
    expect(connectAt).toBeGreaterThan(guardAt);
    expect(main).toContain("Check off every module first.");
  });
});
