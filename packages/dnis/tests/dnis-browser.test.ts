import { describe, expect, it } from "vitest";
import {
  DnisBrowserController,
  GENESIS_ANCHOR_HEX,
  GENESIS_STATEMENT,
  MERKLE_GENESIS_ROOT_HEX,
  computeJitteredBackoffMs,
  deriveSwarmGenesisAnchor,
  genesisSelfCheck,
  resolveDnisRoute,
  routeFromInternalUrl,
  verifyGenesisAnchor,
} from "../src/index.js";
import { computePchGlobal, PUBLIC_SWARM_CONFIG } from "../src/crypto/pch-magic.js";

const ID = "7Xk9fPq2LmN4rT";

describe("Genesis Anchor (offline, zero persistent nodes)", () => {
  it("matches the canonical Dec 23, 2026 constants", () => {
    expect(GENESIS_STATEMENT).toBe("The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs");
    expect(GENESIS_ANCHOR_HEX).toBe(
      "758f9ff3fe21303b1648d8915d4a2d53df997897338aa77034feeaee24fc3d166fedd5823dcb4eb2772636e42dd62de6bf8145316a6b7509821cae5120a76adf",
    );
    expect(MERKLE_GENESIS_ROOT_HEX).toBe("244c56e91ed646f48a0dc4e945d8cfd1c68ea9e67f1ba660d71028a6c1709eae");
    const derived = deriveSwarmGenesisAnchor(PUBLIC_SWARM_CONFIG, GENESIS_STATEMENT);
    expect(derived.genesisAnchorHex).toBe(GENESIS_ANCHOR_HEX);
    expect(derived.merkleGenesisRootHex).toBe(MERKLE_GENESIS_ROOT_HEX);
    expect(genesisSelfCheck().valid).toBe(true);
  });

  it("fails closed on a tampered statement or anchor", () => {
    const pch = computePchGlobal(PUBLIC_SWARM_CONFIG, "dnis-rollup");
    expect(
      verifyGenesisAnchor({ pchGlobal: pch, presentedGenesisAnchorHex: GENESIS_ANCHOR_HEX, statement: GENESIS_STATEMENT + "!" }).valid,
    ).toBe(false);
    const flipped = (GENESIS_ANCHOR_HEX[0] === "0" ? "1" : "0") + GENESIS_ANCHOR_HEX.slice(1);
    expect(verifyGenesisAnchor({ pchGlobal: pch, presentedGenesisAnchorHex: flipped }).valid).toBe(false);
  });
});

describe("Distributed Address Network ID parser", () => {
  it("accepts bare IDs and https/gopher/elysium-irc/dnis schemes", () => {
    for (const [input, scheme] of [
      [`johnsmith.${ID}`, "dnis"],
      [`https://johnsmith.${ID}/index.html`, "https"],
      [`gopher://johnsmith.${ID}/1/`, "gopher"],
      [`elysium-irc://johnsmith.${ID}`, "elysium-irc"],
      [`dnis://JohnSmith.${ID}?a=b`, "dnis"],
    ] as const) {
      const route = resolveDnisRoute(input);
      expect(route, input).not.toBeNull();
      expect(route!.canonical).toBe(`johnsmith.${ID}`);
      expect(route!.scheme).toBe(scheme);
      expect(route!.internalUrl.startsWith("elysium://dnis-site?address=")).toBe(true);
      expect(routeFromInternalUrl(route!.internalUrl)!.canonical).toBe(`johnsmith.${ID}`);
    }
  });

  it("leaves normal ICANN web addresses and non-DNIS input untouched", () => {
    for (const input of [
      "example.com",
      "https://example.com/",
      "https://www.nbcnews.com/news",
      "gopher://gopher.floodgap.com",
      "foo.elysium",
      `johnsmith.${ID}.elysium`,
      `johnsmith.${ID}.com`,
      "johnsmith.short",
      `mailto:johnsmith.${ID}`,
      `ftp://johnsmith.${ID}`,
      "john smith.7Xk9fPq2LmN4rT",
      `johnsmith.0OIl${ID.slice(4)}`,
      "elysium://dnis",
      "",
    ]) {
      expect(resolveDnisRoute(input), input).toBeNull();
    }
  });
});

describe("Native High-Level ZK-TLS padlock", () => {
  it("is green for the locally imported container certificate", () => {
    const c = new DnisBrowserController();
    const done = c.runOnboarding({ label: "greenpad", flavor: "alpine", tierMb: 150 });
    const lock = c.padlockFor(resolveDnisRoute("https://" + done.step3.distributedId)!);
    expect(lock.lock).toBe("green");
    expect(lock.dnis).toBe(true);
    expect(lock.checks).toMatchObject({
      ecdsaP384Valid: true,
      hybridBindingValid: true,
      dualMatchValid: true,
      icPinValid: true,
      timeWindowValid: true,
      zkRollupSettled: true,
      genesisAnchorValid: true,
    });
  });

  it("is amber when no certificate is available locally", () => {
    const c = new DnisBrowserController();
    const lock = c.padlockFor(resolveDnisRoute(`unknown.${ID}`)!);
    expect(lock.lock).toBe("amber");
  });

  it("is red when the certificate binding is tampered", () => {
    const c = new DnisBrowserController();
    const done = c.runOnboarding({ label: "redpad", flavor: "alpine", tierMb: 150 });
    const saved = c.exportState();
    const site = saved.sites[0]!;
    site.certificate = { ...site.certificate, dualBindHex: "00".repeat(32) };
    const c2 = new DnisBrowserController();
    c2.load(saved);
    expect(c2.padlockFor(resolveDnisRoute(done.step3.distributedId)!).lock).toBe("red");
  });

  it("stays green after persisting and reloading state", () => {
    const c = new DnisBrowserController();
    const done = c.runOnboarding({ label: "persist", flavor: "void", tierMb: 150 });
    const c2 = new DnisBrowserController();
    c2.load(JSON.parse(JSON.stringify(c.exportState())));
    expect(c2.padlockFor(resolveDnisRoute(done.step3.distributedId)!).lock).toBe("green");
  });
});

describe("Optional daemon + zero-IP-leak reconnect", () => {
  it("is off by default", () => {
    const s = new DnisBrowserController().daemonStatus();
    expect(s.enabled).toBe(false);
    expect(s.state).toBe("DISABLED");
  });

  it("fails closed when idle and resumes local-first with fresh hops", () => {
    const c = new DnisBrowserController();
    c.runOnboarding({ label: "resume", flavor: "alpine", tierMb: 150 });
    c.setDaemonEnabled(true);
    expect(c.daemonStatus().enabled).toBe(true);
    c.goIdle();
    expect(c.daemonStatus().state).toBe("OFFLINE");

    c.setOnlinePeerCount(3);
    const online = c.resume(3, 0.5)!;
    expect(online.localValidationPassed).toBe(true);
    expect(online.state).toBe("ONLINE");
    expect(online.stateHistory.slice(0, 3)).toEqual(["OFFLINE", "VALIDATING_LOCAL", "REBUILDING_CLOVES"]);
    expect(online.socketsOpenedBeforeValidation).toBe(0);
    expect(online.clearnetProbesAttempted).toBe(0);
    expect(online.clearnetFallbackUsed).toBe(false);
    expect(online.freshHopIds.length).toBeGreaterThan(0);
    expect(online.epochBroadcast!.epoch).toBeGreaterThan(1);
    expect(online.epochBroadcast!.genesisAnchorHex).toBe(GENESIS_ANCHOR_HEX);
    expect(online.localhostSsh!.bindHost).toBe("127.0.0.1");
    expect(online.localhostSsh!.port).toBeGreaterThanOrEqual(2222);
    const firstEpoch = online.epochBroadcast!.epoch;
    const firstHops = online.freshHopIds;

    c.goIdle();
    const again = c.resume(3, 0.5)!;
    expect(again.epochBroadcast!.epoch).toBe(firstEpoch + 1);
    expect(again.freshHopIds).not.toEqual(firstHops);

    c.goIdle();
    const solo = c.resume(0, 0.5)!;
    expect(solo.state).toBe("SOLO_LOCAL");
    expect(solo.soloBootstrapOperational).toBe(true);
    expect(solo.backoffMs).toBeGreaterThan(0);
    expect(solo.clearnetProbesAttempted).toBe(0);
  });

  it("computes bounded jittered exponential backoff", () => {
    expect(computeJitteredBackoffMs(0, 1000, 60000, 0.5)).toBe(1000);
    expect(computeJitteredBackoffMs(3, 1000, 60000, 0)).toBe(6000);
    expect(computeJitteredBackoffMs(20, 1000, 60000, 1)).toBeLessThanOrEqual(60000);
  });

  it("turning the daemon off returns to DISABLED without affecting identities", () => {
    const c = new DnisBrowserController();
    const done = c.runOnboarding({ label: "toggle", flavor: "alpine", tierMb: 150 });
    c.setDaemonEnabled(true);
    c.setDaemonEnabled(false);
    expect(c.daemonStatus().state).toBe("DISABLED");
    expect(c.padlockFor(resolveDnisRoute(done.step3.distributedId)!).lock).toBe("green");
  });
});

describe("Guided 6-step BusyBox onboarding", () => {
  it("produces all six steps bound to one self-unique distributed ID", () => {
    const c = new DnisBrowserController();
    c.setDaemonEnabled(true);
    const done = c.runOnboarding({ label: "Alice-Node", flavor: "debian", tierMb: 250 });
    expect(done.step1.enabledByUser).toBe(true);
    expect(done.step1.running).toBe(true);
    expect(done.step2.verified).toBe(true);
    expect(done.step3.distributedId).toMatch(/^alice-node\.[1-9A-HJ-NP-Za-km-z]{14}$/);
    expect(done.step3.centralRegistryQueried).toBe(false);
    expect(done.step3.persistentNodesRequired).toBe(false);
    expect(done.step3.genesisAnchorHex).toBe(GENESIS_ANCHOR_HEX);
    expect(done.step4.repository).toBe("mickpister/elysiumx2-dnis-container");
    expect(done.step4.distributedId).toBe(done.step3.distributedId);
    expect(done.step4.imported).toBe(true);
    expect(done.step4.padlock).toBe("green");
    expect(done.step5.clientPrivateKeyPem).toContain("PRIVATE KEY");
    expect(done.step5.clientPublicKeyPem).toContain("PUBLIC KEY");
    expect(done.step5.pinnedHostKeyFingerprint.startsWith("SHA256:")).toBe(true);
    expect(done.step5.binding.bindHost).toBe("127.0.0.1");
    expect(done.step5.binding.port).toBeGreaterThanOrEqual(2222);
    expect(done.step5.sshConfigSnippet).toContain("PasswordAuthentication no");
    expect(done.step5.nameCard.distributedId).toBe(done.step3.distributedId);
    expect(done.step6.command).toBe("./scripts/elysium-install.sh debian-slim nginx none");
    expect(done.step6.aliases).toEqual(["alpine", "void", "debian", "ubuntu", "devuan"]);
  });

  it("gives two registrations of the same label different cryptographic suffixes", () => {
    const a = new DnisBrowserController().runOnboarding({ label: "same", flavor: "alpine" });
    const b = new DnisBrowserController().runOnboarding({ label: "same", flavor: "alpine" });
    expect(a.step3.distributedId).not.toBe(b.step3.distributedId);
  });

  it("rejects invalid labels and tiers that cannot hold the flavor", () => {
    const c = new DnisBrowserController();
    expect(() => c.runOnboarding({ label: "bad label!" })).toThrow();
    expect(() => c.runOnboarding({ label: "ok", flavor: "ubuntu", tierMb: 150 })).toThrow(/larger container tier/);
  });
});
