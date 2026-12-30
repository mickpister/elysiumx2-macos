import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  GENESIS_ANCHOR_HEX,
  MERKLE_GENESIS_ROOT_HEX,
  DnisBrowserController,
  domainHash,
  generateHybridSigningKeyPair,
  parseElysiumAddress as parseFromPkg,
  resolveDnisRoute,
  signEpochHeader,
} from "@elysiumx2/dnis";
import {
  DnisNetworkIdIsolation,
  openPrivateViewSession,
  parseElysiumAddress,
  searchGopherRelay,
  sendPrivateViewInput,
  verifyContainerization,
  verifyRemoteEpochHeader,
  type FetchLike,
} from "../src/main/dnis-live.js";
import { DnisContainersStore } from "../src/main/dnis-containers-store.js";
import {
  renderDnisFavicon,
  renderDnisSiteBody,
  renderOwnerPrivateViewerHtml,
} from "../src/main/dnis-pages.js";

const REPO_ROOT = resolve(__dirname, "../../..");

function mockFetchJson(routes: Record<string, { status?: number; body: unknown }>): FetchLike {
  return async (url) => {
    const match = Object.entries(routes).find(([k]) => url.includes(k));
    if (!match) {
      return {
        status: 404,
        headers: { get: () => "application/json" },
        arrayBuffer: async () => new TextEncoder().encode(JSON.stringify({ ok: false })).buffer,
      };
    }
    const status = match[1].status ?? 200;
    const bodyText = JSON.stringify(match[1].body);
    return {
      status,
      headers: { get: (n) => (n.toLowerCase() === "content-type" ? "application/json" : null) },
      arrayBuffer: async () => new TextEncoder().encode(bodyText).buffer,
    };
  };
}

function allTenSteps(override?: Partial<Record<string, { passed: boolean; detail?: string }>>) {
  const base: Record<string, { passed: boolean; detail?: string }> = {
    normalization: { passed: true },
    networkId: { passed: true },
    identityBinding: { passed: true },
    mlDsa: { passed: true },
    zkLiveness: { passed: true },
    role: { passed: true },
    lease: { passed: true },
    garlicPath: { passed: true },
    padlock: { passed: true },
    failClosedScope: { passed: true },
  };
  return { ...base, ...(override ?? {}) };
}

describe("Desktop v2: Canonical Address Parser (48 vectors byte-identical)", () => {
  it("matches test-vectors/elysium-address-v1.json sha256 84be0e3b and all 48 vectors", () => {
    const vecPath = join(REPO_ROOT, "test-vectors", "elysium-address-v1.json");
    const rawBytes = readFileSync(vecPath);
    const sha256 = createHash("sha256").update(rawBytes).digest("hex");
    expect(sha256.startsWith("84be0e3b")).toBe(true);

    const file = JSON.parse(rawBytes.toString("utf8")) as {
      vectors: Array<{ id: string; input: string; expected: Record<string, unknown> }>;
    };
    expect(file.vectors.length).toBe(48);

    // Exported identically from both @elysiumx2/dnis and dnis-live.ts (interop harness requirement)
    expect(parseElysiumAddress).toBe(parseFromPkg);

    for (const v of file.vectors) {
      const actual = parseElysiumAddress(v.input);
      expect(actual, "vector " + v.id + " (" + v.input + ")").toMatchObject(v.expected);
    }
  });

  it("registers elysium and elysium-irc protocols in desktop package.json", () => {
    const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "apps/desktop/package.json"), "utf8")) as {
      build: { protocols?: Array<{ schemes: string[] }> };
    };
    const schemes = (pkg.build.protocols ?? []).flatMap((p) => p.schemes);
    expect(schemes).toContain("elysium");
    expect(schemes).toContain("elysium-irc");
  });

  it("preserves case-sensitive Base58 nodeId in resolveDnisRoute and isolation keys", () => {
    const r1 = resolveDnisRoute("elysium://MySite.2a3b4c5d6e7f8g.elysium/hello");
    const r2 = resolveDnisRoute("elysium://MySite.2A3B4C5D6E7F8G.elysium/hello");
    expect(r1?.canonical).toBe("mysite.2a3b4c5d6e7f8g");
    expect(r2?.canonical).toBe("mysite.2A3B4C5D6E7F8G");

    const iso = new DnisNetworkIdIsolation();
    iso.recordFailure({ scheme: "dnis", canonical: r1!.canonical, rest: "" }, "failed");
    expect(iso.lastFailure({ scheme: "dnis", canonical: r1!.canonical, rest: "" })).not.toBeNull();
    // Case-distinct nodeId must NOT be affected (no cascade!)
    expect(iso.lastFailure({ scheme: "dnis", canonical: r2!.canonical, rest: "" })).toBeNull();
  });
});

describe("Desktop v2: verify-node 10-step padlock & per-target fail-closed", () => {
  const addrA = "alice.2a3b4c5d6e7f8g";
  const addrB = "bob.9x8y7z6w5v4u3t";

  it("grants green padlock ONLY when all 10 steps pass for the exact target", async () => {
    const f = mockFetchJson({
      "/api/verify-node": {
        body: {
          ok: true,
          verified: true,
          padlock: "green",
          status: "verified",
          canonicalAddress: addrA,
          failClosedScope: "target-only",
          role: "linux-kernel",
          mode: "web-server",
          steps: allTenSteps(),
        },
      },
    });
    const res = await verifyContainerization({ scheme: "dnis", canonical: addrA, rest: "" }, f);
    expect(res.verified).toBe(true);
    expect(res.padlock).toBe("green");
    expect(res.endUserStatusLabel).toBe("Verified");
    expect(renderDnisFavicon("green")).toContain("dnis-favicon-ring green");
  });

  it("refuses green padlock if ANY single step fails or canonicalAddress is replayed (attack)", async () => {
    const fStepFail = mockFetchJson({
      "/api/verify-node": {
        body: {
          ok: true,
          verified: true,
          padlock: "green",
          status: "verified",
          canonicalAddress: addrA,
          failClosedScope: "target-only",
          steps: allTenSteps({ mlDsa: { passed: false, detail: "bad ML-DSA signature" } }),
        },
      },
    });
    const res1 = await verifyContainerization({ scheme: "dnis", canonical: addrA, rest: "" }, fStepFail);
    expect(res1.verified).toBe(false);
    expect(res1.padlock).not.toBe("green");

    // Attack: replay addrA's valid response when querying addrB
    const fReplay = mockFetchJson({
      "/api/verify-node": {
        body: {
          ok: true,
          verified: true,
          padlock: "green",
          status: "verified",
          canonicalAddress: addrA,
          failClosedScope: "target-only",
          steps: allTenSteps(),
        },
      },
    });
    const res2 = await verifyContainerization({ scheme: "dnis", canonical: addrB, rest: "" }, fReplay);
    expect(res2.verified).toBe(false);
    expect(res2.padlock).toBe("red");
    expect(res2.endUserStatusLabel).toBe("Blocked for this node only");
  });
});

describe("Desktop v2: Signed roles, 1b persistence, auto-restart, Delete + signed tombstone", () => {
  it("autosaves roles, detects already-assigned, reformats with challenge, auto-restarts with isolation, deletes with tombstone & cleans up", async () => {
    const dir = mkdtempSync(join(tmpdir(), "elysium-v2-store-"));
    try {
      const store1 = new DnisContainersStore(dir);
      const addr1 = "site1.2a3b4c5d6e7f8g";
      const addr2 = "forum2.3b4c5d6e7f8g9h";

      const c1 = store1.assignContainerRole({
        address: addr1,
        role: "linux-kernel",
        mode: "web-server",
        visibility: "public",
        discoverable: false,
      });
      expect(c1.roleRecord.sequence).toBe(1);

      const c2 = store1.assignContainerRole({
        address: addr2,
        role: "irc-forum",
        mode: "irc-forum",
        visibility: "public",
        discoverable: true,
      });
      expect(c2.role).toBe("irc-forum");

      // Already-assigned cryptographic detection
      const detected = store1.detectAssignedContainer(addr1);
      expect(detected.assigned).toBe(true);
      expect(detected.notice).toContain("cryptographically already assigned");
      expect(() =>
        store1.assignContainerRole({ address: addr1, role: "linux-kernel", mode: "private-desktop", visibility: "private" }),
      ).toThrow(/cryptographically already assigned/);

      // Reformat with single-use challenge -> sequence 2
      const refChal = store1.requestReformatChallenge(addr1, {
        newRole: "linux-kernel",
        newMode: "private-desktop",
        newVisibility: "private",
      });
      const updated = store1.confirmReformatContainer({
        address: addr1,
        challengeId: refChal.challengeId,
        newRole: "linux-kernel",
        newMode: "private-desktop",
        newVisibility: "private",
        confirmReformat: true,
      });
      expect(updated.roleRecord.sequence).toBe(2);
      expect(updated.mode).toBe("private-desktop");

      // Replay of consumed reformat challenge must fail
      expect(() =>
        store1.confirmReformatContainer({
          address: addr1,
          challengeId: refChal.challengeId,
          newRole: "linux-kernel",
          newMode: "web-server",
          newVisibility: "public",
          confirmReformat: true,
        }),
      ).toThrow(/Invalid or already-used/);

      // Simulated browser relaunch: new store instance loads persisted containers & auto-restarts with per-container isolation
      const store2 = new DnisContainersStore(dir);
      expect(store2.listContainers().length).toBe(2);
      const restarted = await store2.autoRestartAssignedContainers({
        startContainer: async (c) =>
          c.canonicalAddress === addr1 ? { ok: false, error: "port busy" } : { ok: true },
      });
      const r1 = restarted.find((x) => x.canonicalAddress === addr1)!;
      const r2 = restarted.find((x) => x.canonicalAddress === addr2)!;
      expect(r1.autoRestartStatus).toBe("failed");
      expect(r1.autoRestartError).toBe("port busy");
      // Sibling container MUST NOT cascade-fail
      expect(r2.autoRestartStatus).toBe("running");

      // Delete container 1 with challenge -> writes signed tombstone, stops ONLY container 1, leaves container 2 intact
      let stoppedAddr = "";
      const delChal = store2.requestDeleteChallenge(addr1);
      const tomb = await store2.deleteContainerPermanently({
        address: addr1,
        challengeId: delChal.challengeId,
        confirmDelete: true,
        stopContainer: async (c) => {
          stoppedAddr = c.canonicalAddress;
        },
      });
      expect(stoppedAddr).toBe(addr1);
      expect(tomb.nodeAddress).toBe(addr1);
      expect(store2.isTombstoned(addr1).tombstoned).toBe(true);
      expect(store2.getContainer(addr1)).toBeNull();
      // Sibling container untouched!
      expect(store2.getContainer(addr2)).not.toBeNull();
      // Refuses silently reviving tombstoned container
      expect(() =>
        store2.assignContainerRole({ address: addr1, role: "linux-kernel", mode: "web-server", visibility: "public" }),
      ).toThrow(/permanently deleted/);

      // Reinstall cleanup removes stale leftover files for valid tombstones
      writeFileSync(join(c1.stateDir, "issuer-keys.json"), "{}");
      const clean = store2.cleanupTombstonedLeftovers();
      expect(clean.cleaned).toContain(addr1);
      expect(existsSync(join(c1.stateDir, "issuer-keys.json"))).toBe(false);

      // Attack: forged tombstone placed in sibling container 2's dir must be REJECTED (never deletes container 2!)
      const forged = { ...tomb, nodeAddress: addr2 };
      writeFileSync(join(c2.stateDir, "container-tombstone.json"), JSON.stringify(forged));
      const clean2 = store2.cleanupTombstonedLeftovers();
      expect(clean2.rejectedForged).toContain(addr2);
      expect(store2.getContainer(addr2)).not.toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Desktop v2: Gopher relay search, Private VNC view, Developer Mode gating & Amendment 3", () => {
  it("searches Gopher relays and isolates failed peers", async () => {
    const f = mockFetchJson({
      "/api/gopher/search": {
        body: {
          ok: true,
          results: [
            { canonicalAddress: "docs.2a3b4c5d6e7f8g", title: "DNIS Docs", selector: "/index", itemType: "1", verified: true },
          ],
          failedPeers: [{ peer: "bad.9x8y7z6w5v4u3t", reason: "garlic timeout" }],
        },
      },
    });
    const res = await searchGopherRelay("docs", f);
    expect(res.ok).toBe(true);
    expect(res.results.length).toBe(1);
    expect(res.results[0]!.displayAddress).toBe("elysium://docs.2a3b4c5d6e7f8g.elysium");
    expect(res.failedPeers.length).toBe(1);
  });

  it("enforces owner-only Private VNC-style viewer and honest headless fallback", async () => {
    const addr = "desk.2a3b4c5d6e7f8g";
    // Non-owner blocked
    const denied = await openPrivateViewSession(addr, null);
    expect(denied.ownerOnlyBlocked).toBe(true);
    const deniedHtml = renderOwnerPrivateViewerHtml(addr, denied);
    expect(deniedHtml).toContain("Private container");
    expect(deniedHtml).toContain("Blocked for this node only");
    expect(deniedHtml).not.toContain("<canvas");

    // Owner authorized + live stream + input
    const fOk = mockFetchJson({
      "/api/private-view/session": { body: { ok: true, authorized: true, desktopAvailable: true, sessionId: "s1" } },
      "/api/private-view/": { body: { ok: true } },
    });
    const sess = await openPrivateViewSession(addr, "owner-digest-token", fOk);
    expect(sess.authorized).toBe(true);
    expect(sess.desktopAvailable).toBe(true);
    const ownerHtml = renderOwnerPrivateViewerHtml(addr, sess, { cspNonce: "n1" });
    expect(ownerHtml).toContain('id="private-view-canvas"');
    expect(ownerHtml).toContain("/stream");
    expect(ownerHtml).toContain("/input");
    const inp = await sendPrivateViewInput(addr, "owner-digest-token", { type: "key", action: "down", key: "Enter" }, fOk);
    expect(inp.ok).toBe(true);

    // Headless container -> honest unavailable message
    const fHeadless = mockFetchJson({
      "/api/private-view/session": { body: { ok: true, authorized: true, desktopAvailable: false, reason: "Headless container" } },
    });
    const headless = await openPrivateViewSession(addr, "owner-digest-token", fHeadless);
    expect(headless.desktopAvailable).toBe(false);
    expect(renderOwnerPrivateViewerHtml(addr, headless)).toContain("Graphical desktop stream unavailable");
  });

  it("gates technical details strictly behind Developer Mode", () => {
    const ctl = new DnisBrowserController();
    const route = resolveDnisRoute("elysium://alice.2a3b4c5d6e7f8g.elysium")!;
    const padlock = ctl.padlockFor(route);
    const endUserHtml = renderDnisSiteBody(route, padlock, route.canonical, { developerMode: false });
    expect(endUserHtml).not.toContain("IC_container (512-bit)");
    expect(endUserHtml).not.toContain("Developer Mode · Per-Node Verification");

    const devHtml = renderDnisSiteBody(route, padlock, route.canonical, { developerMode: true });
    expect(devHtml).toContain("Developer Mode · Per-Node Verification");
  });

  it("verifies Amendment 3 SignedEpochHeader sync & rejects tampered / wrong-key / rollback headers", () => {
    const kp = generateHybridSigningKeyPair();
    const attacker = generateHybridSigningKeyPair();
    const now = Date.now();
    const sr1 = "11".repeat(32);
    const acc1 = domainHash(
      "ElysiumX2/Rollup/RecursiveEpoch/v1",
      GENESIS_ANCHOR_HEX.toLowerCase(),
      MERKLE_GENESIS_ROOT_HEX.toLowerCase(),
      sr1,
      "1",
    ).toString("hex");
    const h1 = signEpochHeader({
      header: {
        epochNumber: 1,
        genesisLeaf0Hex: MERKLE_GENESIS_ROOT_HEX,
        prevEpochRootHex: MERKLE_GENESIS_ROOT_HEX,
        stateRootHex: sr1,
        recursiveAccumulatorHex: acc1,
        operationCount: 1,
        settledAt: now - 1000,
      },
      issuerDistributedId: "node1.2a3b4c5d6e7f8g",
      issuerKeyPair: kp,
    });
    const v1 = verifyRemoteEpochHeader(h1, {
      pinnedIssuerClassicalPublicKeyPem: kp.classicalPublicKeyPem,
      pinnedIssuerPqcPublicKeyHex: kp.pqcPublicKeyHex,
      nowMs: now,
    });
    expect(v1.valid).toBe(true);

    const sr2 = "33".repeat(32);
    const acc2 = domainHash(
      "ElysiumX2/Rollup/RecursiveEpoch/v1",
      acc1,
      sr1,
      sr2,
      "2",
    ).toString("hex");
    const h2 = signEpochHeader({
      header: {
        epochNumber: 2,
        genesisLeaf0Hex: MERKLE_GENESIS_ROOT_HEX,
        prevEpochRootHex: h1.stateRootHex,
        stateRootHex: sr2,
        recursiveAccumulatorHex: acc2,
        operationCount: 2,
        settledAt: now,
      },
      issuerDistributedId: "node1.2a3b4c5d6e7f8g",
      issuerKeyPair: kp,
    });
    const v2 = verifyRemoteEpochHeader(h2, {
      previousHeader: h1,
      pinnedIssuerClassicalPublicKeyPem: kp.classicalPublicKeyPem,
      pinnedIssuerPqcPublicKeyHex: kp.pqcPublicKeyHex,
      nowMs: now,
    });
    expect(v2.valid).toBe(true);

    // Attack 1: tampered stateRootHex
    const tampered = { ...h2, stateRootHex: "ff".repeat(32) };
    expect(verifyRemoteEpochHeader(tampered, { previousHeader: h1, nowMs: now }).valid).toBe(false);

    // Attack 2: wrong issuer key (attacker trying to inject header)
    const forged = signEpochHeader({
      header: {
        epochNumber: 2,
        genesisLeaf0Hex: MERKLE_GENESIS_ROOT_HEX,
        prevEpochRootHex: h1.stateRootHex,
        stateRootHex: "55".repeat(32),
        recursiveAccumulatorHex: "66".repeat(32),
        operationCount: 2,
        settledAt: now,
      },
      issuerDistributedId: "node1.2a3b4c5d6e7f8g",
      issuerKeyPair: attacker,
    });
    expect(
      verifyRemoteEpochHeader(forged, {
        previousHeader: h1,
        pinnedIssuerClassicalPublicKeyPem: kp.classicalPublicKeyPem,
        pinnedIssuerPqcPublicKeyHex: kp.pqcPublicKeyHex,
        nowMs: now,
      }).valid,
    ).toBe(false);

    // Attack 3: rollback (epoch 1 replayed after epoch 2)
    expect(verifyRemoteEpochHeader(h1, { previousHeader: h2, nowMs: now }).valid).toBe(false);
  });
});
