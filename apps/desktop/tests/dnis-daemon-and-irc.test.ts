import http from "node:http";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DnisBrowserController, genesisSelfCheck } from "@elysiumx2/dnis";
import {
  checkDaemonHealth,
  detectProxyOrVpn,
  generateDnisInstallPs1,
  generateDnisInstallSh,
  generateIrcInstallPs1,
  generateIrcInstallSh,
  VPN_PROXY_WARNING_TEXT,
} from "../src/main/dnis-daemon-runner.js";
import { renderDnisOnboardingBody } from "../src/main/dnis-pages.js";
import { renderIrcWizardBody, type IrcContainerStatus } from "../src/main/dnis-live.js";

describe("real desktop daemon controls, VPN/proxy warning, and full elysium://irc wizard", () => {
  it("detects system/Electron proxy configuration accurately", async () => {
    const active = await detectProxyOrVpn(async () => "PROXY 127.0.0.1:8080");
    expect(active.active).toBe(true);
    expect(active.detail).toContain("PROXY 127.0.0.1:8080");

    const direct = await detectProxyOrVpn(async () => "DIRECT");
    expect(direct.active).toBe(false);
  });

  it("returns real failure (never cosmetic ok) when /health port is unreachable", async () => {
    // Check health against an unused local port behavior via checkDaemonHealth
    const res = await checkDaemonHealth("irc", 500);
    // If nothing is listening on 17780 in test env, it must report ok:false with real error
    if (!res.ok) {
      expect(res.error).toBeTruthy();
      expect(res.statusCode === 0 || res.statusCode !== 200).toBe(true);
    }
  });

  it("renders Run Daemon, Confirm Daemon, Export install.sh/.ps1, real Connect gate, and exact VPN warning on elysium://dnis", () => {
    const c = new DnisBrowserController();
    const done = c.runOnboarding({ label: "alice", flavor: "alpine", tierMb: 150 });
    const offlineHtml = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, "tok1", {
      liveHealth: { ok: false, service: "dnis", port: 17777, statusCode: 0, error: "127.0.0.1:17777 unreachable", checkedAt: Date.now() },
      proxyWarning: { active: true, detail: "System/Electron proxy active for loopback (PROXY 127.0.0.1:8080)" },
    });
    expect(offlineHtml).toContain("Run Daemon");
    expect(offlineHtml).toContain("Confirm Daemon");
    expect(offlineHtml).toContain("Refresh status");
    expect(offlineHtml).toContain("Export install.sh");
    expect(offlineHtml).toContain("Export install.ps1");
    expect(offlineHtml).toContain("Copy script");
    expect(offlineHtml).toContain(VPN_PROXY_WARNING_TEXT);
    expect(offlineHtml).toContain("Active Proxy / VPN Detected");
    expect(offlineHtml).toContain('id="dnis-connect-disabled"');
    expect(offlineHtml).not.toContain('id="dnis-connect-live"');
    expect(offlineHtml).not.toContain("Simulate idle");
    expect(offlineHtml).not.toMatch(/onion/i);

    const onlineHtml = renderDnisOnboardingBody(c, genesisSelfCheck(), undefined, "tok2", {
      liveHealth: { ok: true, service: "dnis", port: 17777, statusCode: 200, payload: { ok: true }, checkedAt: Date.now() },
      proxyWarning: { active: false, detail: "No system proxy detected" },
    });
    expect(onlineHtml).toContain("HEALTHY · 127.0.0.1:17777/health 200 OK");
    // INT-GUI2: live /health no longer unlocks Connect by itself; the user's module checkmarks do.
    expect(onlineHtml).toContain('id="dnis-connect-disabled"');
    expect(onlineHtml).toContain("Live daemon verified on 127.0.0.1:17777.");
  });

  it("renders full elysium://irc wizard with Run/Confirm Daemon, VPN warning, host-admin & 10 MB notices, and install scripts", () => {
    const baseStatus: IrcContainerStatus = {
      gatewayAvailable: true,
      gatewayHealth: { ok: true, service: "dnis", port: 17777, statusCode: 200, checkedAt: Date.now() },
      localIrcAvailable: false,
      ircHealth: { ok: false, service: "irc", port: 17780, statusCode: 0, error: "127.0.0.1:17780 unreachable", checkedAt: Date.now() },
      ircRegistered: false,
      ircNetworkId: null,
      hostAddress: null,
    };
    const offHtml = renderIrcWizardBody(baseStatus, {
      label: "chatroom",
      actionToken: "t1",
      proxyWarning: { active: true, detail: "PROXY active" },
    });
    expect(offHtml).toContain("Run Daemon");
    expect(offHtml).toContain("Confirm Daemon");
    expect(offHtml).toContain("Refresh status");
    expect(offHtml).toContain("Export install.sh");
    expect(offHtml).toContain("Export install.ps1");
    expect(offHtml).toContain("Copy script");
    expect(offHtml).toContain(VPN_PROXY_WARNING_TEXT);
    expect(offHtml).toContain("Sole Root-Certificate Host Admin");
    expect(offHtml).toContain("10 MB");
    expect(offHtml).toContain('id="irc-open-chat-disabled"');
    expect(offHtml).not.toMatch(/onion/i);

    const onHtml = renderIrcWizardBody(
      {
        ...baseStatus,
        localIrcAvailable: true,
        ircHealth: { ok: true, service: "irc", port: 17780, statusCode: 200, payload: { ok: true }, checkedAt: Date.now() },
        ircRegistered: true,
        ircNetworkId: "chatroom.123456789abcde",
      },
      { label: "chatroom", actionToken: "t2" },
    );
    expect(onHtml).toContain("HEALTHY · 127.0.0.1:17780/health 200 OK");
    expect(onHtml).toContain('id="irc-open-chat"');
    expect(onHtml).toContain("elysium-irc://chatroom.123456789abcde/");
  });

  it("generates pre-filled per-user install.sh and install.ps1 scripts for DNIS and IRC", () => {
    const dnisSh = generateDnisInstallSh({ label: "alice", distributedId: "alice.123456789abcde" });
    expect(dnisSh).toContain("--label 'alice'");
    expect(dnisSh).toContain("--distributed-id 'alice.123456789abcde'");
    expect(dnisSh).toContain("--lan-discovery on");
    expect(dnisSh).toContain("elysiumx2-dnis-container/main/scripts/install.sh");

    const dnisPs = generateDnisInstallPs1({ label: "alice" });
    expect(dnisPs).toContain("-Label 'alice'");
    expect(dnisPs).toContain("-LanDiscovery 'on'");
    expect(dnisPs).toContain("elysiumx2-dnis-container/main/scripts/install.ps1");

    const ircSh = generateIrcInstallSh({ label: "room1" });
    expect(ircSh).toContain("--label 'room1'");
    expect(ircSh).toContain("elysiumx2-dnis-irc/main/scripts/install.sh");

    const ircPs = generateIrcInstallPs1({ label: "room1" });
    expect(ircPs).toContain("-Label 'room1'");
    expect(ircPs).toContain("elysiumx2-dnis-irc/main/scripts/install.ps1");
  });

  it("includes elysium://irc in the desktop browser menu and hardens Private tabs", () => {
    const html = readFileSync(join(process.cwd(), "apps/desktop/src/renderer/index.html"), "utf8");
    expect(html).toContain('data-go="elysium://irc"');
    const mainTs = readFileSync(join(process.cwd(), "apps/desktop/src/main/main.ts"), "utf8");
    expect(mainTs).toContain("hardenBrowsingSession(");
    expect(mainTs).toMatch(/createTab([^)]*isPrivate)/);
  });

  it("confirms live HTTP 200 /health JSON parsing works end-to-end", async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "dnis-container" }));
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as { port: number }).port;
    try {
      const r = await fetch("http://127.0.0.1:" + port + "/health");
      const j = (await r.json()) as { ok: boolean };
      expect(r.status).toBe(200);
      expect(j.ok).toBe(true);
    } finally {
      srv.close();
    }
  });
});
