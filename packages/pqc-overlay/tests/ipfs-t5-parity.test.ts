import { describe, expect, it } from "vitest";
import { canonicalJson } from "../src/canonical.js";
import { generateParentEcdsa, signEcdsaP256, signMlDsa65 } from "../src/hybrid-sig.js";
import {
  buildAnchorEnvelope,
  completePayload,
  memoryAnchorCache,
  ROGUE_REINSTALL,
  verifyIpfsLock,
} from "../src/ipfs-lock.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

function makeParent() {
  return { ecdsa: generateParentEcdsa(), ml: ml_dsa65.keygen() };
}
type HybridParent = ReturnType<typeof makeParent>;

function anchor(epoch: number, prevCid: string | null, declaredParent: HybridParent, signer: HybridParent = declaredParent, issued = 1_700_000_000) {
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
    expires_at: 1_700_000_000 + 100_000,
    issued_at: 1_700_000_000 + 1,
    parent_ecdsa_pk: Buffer.from(first.payload.parent_pub_b64, "base64").toString("hex"),
    parent_mldsa_pk: Buffer.from(parent.ml.publicKey).toString("hex"),
  });
  return cache;
}

/** Gateways answer nothing; the website well-known path always serves the CURRENT (live) anchor, as real origins do. */
function originServesCurrentOnly(live: Anchor, stored: Anchor[] = []) {
  return async (url: string) => {
    if (url.includes(live.cid)) return live.bytes;
    if (url.includes("/.well-known/")) return live.bytes;
    for (const a of stored) if (url.includes(a.cid)) return a.bytes;
    return null;
  };
}

function verify(live: Anchor, liveParent: HybridParent, cache: ReturnType<typeof memoryAnchorCache>, fetchBytes: (url: string) => Promise<Uint8Array | null>) {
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

describe("T5 parity: older-anchor lookup skips replies that do not match the requested CID", () => {
  it("same parent epoch 1 -> 3 passes when the website returns the current anchor for older CIDs", async () => {
    const parent = makeParent();
    const e1 = anchor(1, null, parent);
    const e2 = anchor(2, e1.cid, parent);
    const e3 = anchor(3, e2.cid, parent);
    const cache = cacheFor(e1, parent);
    const result = await verify(e3, parent, cache, originServesCurrentOnly(e3));
    expect(result.reason).toBeNull();
    expect(result.outcome).toBe("verified");
  });

  it("rotated parent epoch 1 -> 3 passes when a later source holds the intermediate anchor and earlier sources return the current anchor", async () => {
    const parent = makeParent();
    const rotated = makeParent();
    const e1 = anchor(1, null, parent);
    const e2 = anchor(2, e1.cid, rotated, parent);
    const e3 = anchor(3, e2.cid, rotated);
    const cache = cacheFor(e1, parent);
    // The first gateway returns the current anchor (non-matching) for the older CID; a later gateway holds the matching copy.
    const fetchBytes = async (url: string) => {
      if (url.includes(e3.cid)) return e3.bytes;
      if (url.includes(e2.cid) && url.includes("ipfs.io")) return e2.bytes;
      if (url.includes(e2.cid)) return e3.bytes;
      return null;
    };
    const result = await verify(e3, rotated, cache, fetchBytes);
    expect(result.reason).toBeNull();
    expect(result.outcome).toBe("verified");
  });

  it("rotated parent epoch 1 -> 3 still fails when the intermediate anchor is nowhere available", async () => {
    const parent = makeParent();
    const rotated = makeParent();
    const e1 = anchor(1, null, parent);
    const e2 = anchor(2, e1.cid, rotated, parent);
    const e3 = anchor(3, e2.cid, rotated);
    const cache = cacheFor(e1, parent);
    const result = await verify(e3, rotated, cache, originServesCurrentOnly(e3));
    expect(result.outcome).toBe("failed");
    expect(result.reason).toBe(ROGUE_REINSTALL);
    expect(cache.get("example.com")?.cid).toBe(e1.cid);
  });
});
