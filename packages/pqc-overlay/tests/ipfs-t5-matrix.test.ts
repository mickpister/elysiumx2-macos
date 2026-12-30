import { describe, expect, it } from "vitest";
import { canonicalJson } from "../src/canonical.js";
import { generateParentEcdsa, signEcdsaP256, signMlDsa65 } from "../src/hybrid-sig.js";
import { buildAnchorEnvelope, completePayload, memoryAnchorCache, ROGUE_REINSTALL, verifyIpfsLock } from "../src/ipfs-lock.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/**
 * Shared 10-scenario IPFS T5 rotation matrix (S1, S1b, S2, R1-R7).
 * macOS ipfs-lock.ts is authoritative and matches Certbot; this matrix pins those outcomes so
 * cross-platform drift (Windows too loose on R2, Android too strict on S1b) is caught automatically.
 */

function makeParent() {
  return { ecdsa: generateParentEcdsa(), ml: ml_dsa65.keygen() };
}
type HybridParent = ReturnType<typeof makeParent>;

function anchor(epoch: number, prevCid: string | null, declaredParent: HybridParent, signer: HybridParent = declaredParent) {
  const issued = 1_700_000_000;
  const payload = completePayload({
    domain: "example.com",
    parentPub: declaredParent.ecdsa.publicKey,
    parentMlDsa: declaredParent.ml.publicKey,
    childPubFp: "bb".repeat(32),
    epSha3: "cc".repeat(32),
    epoch,
    issuedAt: issued + epoch,
    expiresAt: issued + 100_000,
    prevCid,
  });
  const message = new TextEncoder().encode(canonicalJson(payload));
  const built = buildAnchorEnvelope(payload, signEcdsaP256(signer.ecdsa.privateKey, message), signMlDsa65(signer.ml.secretKey, message));
  return { ...built, payload };
}
type Anchor = ReturnType<typeof anchor>;

function cacheFor(first: Anchor, parent: HybridParent) {
  const cache = memoryAnchorCache();
  cache.set("example.com", {
    cid: first.cid,
    parent_pub_fp: first.payload.parent_pub_fp,
    epoch: first.payload.epoch,
    expires_at: 1_700_000_100_000 / 1000,
    issued_at: 1_700_000_001,
    parent_ecdsa_pk: Buffer.from(first.payload.parent_pub_b64, "base64").toString("hex"),
    parent_mldsa_pk: Buffer.from(parent.ml.publicKey).toString("hex"),
  });
  return cache;
}

type Fetcher = (url: string) => Promise<Uint8Array | null>;

/** CID-addressed sources hold the stored anchors; the website well-known path serves the live anchor. */
function cidFetcher(live: Anchor, store: Anchor[] = []): Fetcher {
  return async (url) => {
    if (url.includes(live.cid)) return live.bytes;
    for (const a of store) if (url.includes(a.cid)) return a.bytes;
    if (url.includes("/.well-known/")) return live.bytes;
    return null;
  };
}

/** Every older-CID lookup returns the CURRENT live anchor (non-matching CID), as real origins do. */
function originServesCurrentOnly(live: Anchor, stored: Array<{ anchor: Anchor; onlyOn?: string }> = []): Fetcher {
  return async (url) => {
    if (url.includes(live.cid)) return live.bytes;
    for (const s of stored) if (url.includes(s.anchor.cid) && (!s.onlyOn || url.includes(s.onlyOn))) return s.anchor.bytes;
    if (url.includes("/.well-known/")) return live.bytes;
    return live.bytes;
  };
}

function verify(live: Anchor, liveParent: HybridParent, cache: ReturnType<typeof memoryAnchorCache>, fetchBytes: Fetcher) {
  return verifyIpfsLock({
    dns: { ipfsCid: live.cid, ipfsExp: live.payload.expires_at, ipfsEpoch: live.payload.epoch },
    live: {
      domain: "example.com",
      parentPubFp: live.payload.parent_pub_fp,
      childPubFp: live.payload.child_pub_fp,
      epSha3: live.payload.ep_sha3,
      parent: { ecdsaPk: liveParent.ecdsa.publicKey, mldsaPk: liveParent.ml.publicKey },
      port: 443,
    },
    cache,
    now: 1_700_000_100,
    fetchBytes,
  });
}

describe("Shared IPFS T5 matrix (10 scenarios)", () => {
  it("S1: same parent epoch 1 -> 3, intermediate anchors unreachable -> verified", async () => {
    const p = makeParent();
    const e1 = anchor(1, null, p);
    const e3 = anchor(3, "b" + "f".repeat(58), p);
    const cache = cacheFor(e1, p);
    const r = await verify(e3, p, cache, cidFetcher(e3));
    expect(r.outcome).toBe("verified");
    expect(cache.get("example.com")?.cid).toBe(e3.cid);
  });

  it("S1b: same parent epoch 1 -> 3, older-CID lookups answered with the current anchor (first-URL CID mismatch) -> verified", async () => {
    const p = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, p);
    const e3 = anchor(3, e2.cid, p);
    const r = await verify(e3, p, cacheFor(e1, p), originServesCurrentOnly(e3));
    expect(r.reason).toBeNull();
    expect(r.outcome).toBe("verified");
  });

  it("S2: same parent epoch 1 -> 3, intermediate anchors reachable -> verified", async () => {
    const p = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, p);
    const e3 = anchor(3, e2.cid, p);
    const r = await verify(e3, p, cacheFor(e1, p), cidFetcher(e3, [e2]));
    expect(r.outcome).toBe("verified");
  });

  it("R1: direct parent rotation epoch 1 -> 2 signed by the cached parent -> verified", async () => {
    const p = makeParent();
    const n = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, n, p);
    const r = await verify(e2, n, cacheFor(e1, p), cidFetcher(e2));
    expect(r.outcome).toBe("verified");
  });

  it("R2: skipped rotation epoch 1 -> 3 by a changed parent with no reachable chain -> rejected (rogue reinstall)", async () => {
    const p = makeParent();
    const rogue = makeParent();
    const e1 = anchor(1, null, p);
    const e3 = anchor(3, "b" + "f".repeat(58), rogue);
    const cache = cacheFor(e1, p);
    const r = await verify(e3, rogue, cache, cidFetcher(e3));
    expect(r.outcome).toBe("failed");
    expect(r.reason).toBe(ROGUE_REINSTALL);
    expect(cache.get("example.com")?.cid).toBe(e1.cid);
  });

  it("R3: skipped rotation epoch 1 -> 3 whose reachable chain is self-signed by the new parent (not authorized) -> rejected", async () => {
    const p = makeParent();
    const rogue = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, rogue);
    const e3 = anchor(3, e2.cid, rogue);
    const r = await verify(e3, rogue, cacheFor(e1, p), cidFetcher(e3, [e2]));
    expect(r.outcome).toBe("failed");
    expect(r.reason).toBe(ROGUE_REINSTALL);
  });

  it("R4: skipped rotation epoch 1 -> 3 with chain reaching cached CID and rotation signed by cached parent -> verified", async () => {
    const p = makeParent();
    const n = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, n, p);
    const e3 = anchor(3, e2.cid, n);
    const r = await verify(e3, n, cacheFor(e1, p), cidFetcher(e3, [e2]));
    expect(r.reason).toBeNull();
    expect(r.outcome).toBe("verified");
  });

  it("R5: rotated parent epoch 1 -> 3, earlier sources return the current anchor, later source holds the intermediate -> verified", async () => {
    const p = makeParent();
    const n = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, n, p);
    const e3 = anchor(3, e2.cid, n);
    const r = await verify(e3, n, cacheFor(e1, p), originServesCurrentOnly(e3, [{ anchor: e2, onlyOn: "ipfs.io" }]));
    expect(r.reason).toBeNull();
    expect(r.outcome).toBe("verified");
  });

  it("R6: rotated parent epoch 1 -> 3, intermediate anchor nowhere available -> rejected (rogue reinstall)", async () => {
    const p = makeParent();
    const n = makeParent();
    const e1 = anchor(1, null, p);
    const e2 = anchor(2, e1.cid, n, p);
    const e3 = anchor(3, e2.cid, n);
    const cache = cacheFor(e1, p);
    const r = await verify(e3, n, cache, originServesCurrentOnly(e3));
    expect(r.outcome).toBe("failed");
    expect(r.reason).toBe(ROGUE_REINSTALL);
    expect(cache.get("example.com")?.cid).toBe(e1.cid);
  });

  it("R7: epoch rollback and same-epoch equivocation -> rejected", async () => {
    const p = makeParent();
    const e1 = anchor(1, null, p);
    const e3 = anchor(3, e1.cid, p);
    const rollback = await verify(e1, p, cacheFor(e3, p), cidFetcher(e1));
    expect(rollback.outcome).toBe("failed");
    expect(rollback.reason).toBe("IPFS anchor epoch rollback rejected");
    const e2a = anchor(2, null, p);
    const e2b = anchor(2, "b" + "a".repeat(58), p);
    const equiv = await verify(e2b, p, cacheFor(e2a, p), cidFetcher(e2b));
    expect(equiv.outcome).toBe("failed");
    expect(equiv.reason).toBe("IPFS anchor epoch equivocation rejected");
  });
});
