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

/** Build an anchor declaring declaredParent's keys, optionally signed by a different signer (rotation by the old parent). */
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

function cidFetcher(live: Anchor, store: Anchor[] = []) {
  const byCid = new Map<string, Uint8Array>([[live.cid, live.bytes], ...store.map((a) => [a.cid, a.bytes] as [string, Uint8Array])]);
  return async (url: string) => {
    for (const [cid, bytes] of byCid) if (url.includes(cid)) return bytes;
    return null;
  };
}

function verify(live: Anchor, liveParent: HybridParent, cache: ReturnType<typeof memoryAnchorCache>, store: Anchor[] = [], now = 1_700_000_100) {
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
    now,
    fetchBytes: cidFetcher(live, store),
  });
}

describe("Claim #4 IPFS skipped-epoch chain", () => {
  for (const target of [3, 5]) {
    it("accepts same-parent epoch 1 -> " + target + " when intermediate anchors are unreachable", async () => {
      const parent = makeParent();
      const e1 = anchor(1, null, parent);
      const next = anchor(target, "b" + "f".repeat(58), parent);
      const cache = cacheFor(e1, parent);
      const result = await verify(next, parent, cache);
      expect(result.reason).toBeNull();
      expect(result.outcome).toBe("verified");
      expect(cache.get("example.com")?.epoch).toBe(target);
      expect(cache.get("example.com")?.cid).toBe(next.cid);
    });

    it("accepts same-parent epoch 1 -> " + target + " when intermediate anchors are reachable", async () => {
      const parent = makeParent();
      const e1 = anchor(1, null, parent);
      const chain: Anchor[] = [];
      let prev = e1.cid;
      for (let epoch = 2; epoch < target; epoch += 1) {
        const hop = anchor(epoch, prev, parent);
        chain.push(hop);
        prev = hop.cid;
      }
      const next = anchor(target, prev, parent);
      const result = await verify(next, parent, cacheFor(e1, parent), chain);
      expect(result.outcome).toBe("verified");
    });
  }

  it("rejects a skipped epoch signed by a changed parent when no chain is reachable", async () => {
    const parent = makeParent();
    const rogue = makeParent();
    const e1 = anchor(1, null, parent);
    const next = anchor(3, "b" + "f".repeat(58), rogue);
    const cache = cacheFor(e1, parent);
    const result = await verify(next, rogue, cache);
    expect(result.outcome).toBe("failed");
    expect(result.reason).toBe(ROGUE_REINSTALL);
    expect(cache.get("example.com")?.cid).toBe(e1.cid);
  });

  it("rejects a skipped epoch by a changed parent whose reachable chain is not authorized by the cached parent", async () => {
    const parent = makeParent();
    const rogue = makeParent();
    const e1 = anchor(1, null, parent);
    const e2 = anchor(2, e1.cid, rogue); // self-signed by rogue, not by cached parent
    const e3 = anchor(3, e2.cid, rogue);
    const result = await verify(e3, rogue, cacheFor(e1, parent), [e2]);
    expect(result.outcome).toBe("failed");
    expect(result.reason).toBe(ROGUE_REINSTALL);
  });

  it("accepts a skipped epoch by a rotated parent when the chain reaches the cached CID with rotation signed by the cached parent", async () => {
    const parent = makeParent();
    const rotated = makeParent();
    const e1 = anchor(1, null, parent);
    const e2 = anchor(2, e1.cid, rotated, parent); // rotation authorized by old parent
    const e3 = anchor(3, e2.cid, rotated);
    const result = await verify(e3, rotated, cacheFor(e1, parent), [e2]);
    expect(result.reason).toBeNull();
    expect(result.outcome).toBe("verified");
  });

  it("still accepts a direct parent rotation signed by the cached parent", async () => {
    const parent = makeParent();
    const rotated = makeParent();
    const e1 = anchor(1, null, parent);
    const e2 = anchor(2, e1.cid, rotated, parent);
    const result = await verify(e2, rotated, cacheFor(e1, parent));
    expect(result.outcome).toBe("verified");
  });

  it("rejects an epoch rollback", async () => {
    const parent = makeParent();
    const e1 = anchor(1, null, parent);
    const e3 = anchor(3, e1.cid, parent);
    const cache = cacheFor(e3, parent);
    const result = await verify(e1, parent, cache);
    expect(result.outcome).toBe("failed");
    expect(result.reason).toBe("IPFS anchor epoch rollback rejected");
  });

  it("rejects same-epoch equivocation", async () => {
    const parent = makeParent();
    const e2a = anchor(2, null, parent);
    const e2b = anchor(2, "b" + "a".repeat(58), parent);
    expect(e2a.cid).not.toBe(e2b.cid);
    const result = await verify(e2b, parent, cacheFor(e2a, parent));
    expect(result.outcome).toBe("failed");
    expect(result.reason).toBe("IPFS anchor epoch equivocation rejected");
  });
});
