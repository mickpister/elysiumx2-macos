import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { tunnelTlsIdentity } from "../src/tunnel-tls-identity.js";
import { describe, expect, it } from "vitest";
import { canonicalJson } from "../src/canonical.js";
import { cidMatchesContent, cidV1RawSha256 } from "../src/cid.js";
import { parseAnchorTxt } from "../src/dns-anchor.js";
import { CERTBOT_SIG_ALG, generateParentEcdsa, isLowS, signEcdsaP256, signMlDsa65, verifyCertbotHybrid, verifyHybridSignature } from "../src/hybrid-sig.js";
import {
  buildAnchorEnvelope,
  completePayload,
  IPFS_MAX_LIFETIME_SEC,
  memoryAnchorCache,
  parentFingerprint,
  parseAnchorEnvelope,
  ROGUE_REINSTALL,
  toIso8601,
  verifyIpfsLock,
} from "../src/ipfs-lock.js";
import { startCookieProxy } from "../src/proxy.js";
import { startWrappedOrigin } from "../src/wrapper.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

function certs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-ipfs-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"], { stdio: "ignore" });
  return { key: fs.readFileSync(key, "utf8"), cert: fs.readFileSync(cert, "utf8") };
}

function connectThroughProxy(proxyPort: number, originPort: number, ca: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `127.0.0.1:${originPort}` });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`proxy status ${res.statusCode}`));
        return;
      }
      const secure = tls.connect({ socket, ca, ...tunnelTlsIdentity("127.0.0.1"), rejectUnauthorized: true }, () => {
        secure.write("GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
      });
      const chunks: Buffer[] = [];
      secure.on("data", (c) => chunks.push(c));
      secure.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      secure.on("error", reject);
    });
    req.on("response", (res) => {
      res.resume();
      reject(new Error(`proxy status ${res.statusCode}`));
    });
    req.on("error", reject);
    req.setTimeout(20000, () => {
      req.destroy();
      reject(new Error("proxy timeout"));
    });
    req.end();
  });
}

function signedAnchor(
  input: { domain: string; child_pub_fp: string; ep_sha3: string; epoch: number; issued_at: number; expires_at: number; prev_cid?: string | null },
  parent = generateParentEcdsa(),
  mldsa = ml_dsa65.keygen(),
) {
  const payload = completePayload({
    domain: input.domain,
    parentPub: parent.publicKey,
    parentMlDsa: mldsa.publicKey,
    childPubFp: input.child_pub_fp,
    epSha3: input.ep_sha3,
    epoch: input.epoch,
    issuedAt: input.issued_at,
    expiresAt: input.expires_at,
    prevCid: input.prev_cid ?? null,
  });
  const message = new TextEncoder().encode(canonicalJson(payload));
  const built = buildAnchorEnvelope(payload, signEcdsaP256(parent.privateKey, message), signMlDsa65(mldsa.secretKey, message));
  return { ...built, parent, mldsa, payload };
}

describe("3-tier IPFS lock", () => {
  it("computes a CIDv1 raw SHA-256 identifier and rejects altered bytes", () => {
    const bytes = new TextEncoder().encode("elysiumx2-anchor");
    const cid = cidV1RawSha256(bytes);
    expect(cid.startsWith("b")).toBe(true);
    expect(cid.length).toBe(59);
    expect(cid).toBe(cid.toLowerCase());
    expect(cidMatchesContent(cid, bytes)).toBe(true);
    expect(cidMatchesContent(cid, new TextEncoder().encode("elysiumx2-anchor!"))).toBe(false);
  });

  it("verifies hybrid ECDSA P-256 and ML-DSA-65 signatures", () => {
    const parent = generateParentEcdsa();
    const mldsa = ml_dsa65.keygen();
    const message = new TextEncoder().encode(canonicalJson({ domain: "example.com", epoch: 1 }));
    const envelope = {
      ecdsa_sig_b64: signEcdsaP256(parent.privateKey, message),
      mldsa65_sig_b64: signMlDsa65(mldsa.secretKey, message),
      sig_alg: CERTBOT_SIG_ALG,
    };
    expect(isLowS(Buffer.from(envelope.ecdsa_sig_b64, "base64"))).toBe(true);
    expect(verifyHybridSignature(message, envelope, { ecdsaPk: parent.publicKey, mldsaPk: mldsa.publicKey })).toBe(true);
    expect(verifyCertbotHybrid(message, envelope, { ecdsaPk: parent.publicKey, mldsaPk: mldsa.publicKey })).toBe(true);
    envelope.ecdsa_sig_b64 = signEcdsaP256(generateParentEcdsa().privateKey, message);
    expect(verifyHybridSignature(message, envelope, { ecdsaPk: parent.publicKey, mldsaPk: mldsa.publicKey })).toBe(false);
  });

  it("rejects a high-S ECDSA signature and a non-canonical envelope", () => {
    const parent = generateParentEcdsa();
    const mldsa = ml_dsa65.keygen();
    const issued = 1_700_000_000;
    const anchor = signedAnchor({
      domain: "example.com",
      child_pub_fp: "bb".repeat(32),
      ep_sha3: "cc".repeat(32),
      epoch: 1,
      issued_at: issued,
      expires_at: issued + 100,
    }, parent, mldsa);
    expect(parseAnchorEnvelope(anchor.bytes)?.sig_alg).toBe(CERTBOT_SIG_ALG);
    expect(anchor.payload.issued_at).toBe(toIso8601(issued));
    const pretty = Buffer.from(`${JSON.stringify(JSON.parse(new TextDecoder().decode(anchor.bytes)), null, 2)}\n`);
    expect(parseAnchorEnvelope(pretty)).toBeNull();
    const sig = Buffer.from(anchor.payload && JSON.parse(new TextDecoder().decode(anchor.bytes)).ecdsa_sig_b64, "base64");
    const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
    const high = Buffer.from(sig);
    Buffer.from((n - s).toString(16).padStart(64, "0"), "hex").copy(high, 32);
    expect(isLowS(high)).toBe(false);
    const doc = JSON.parse(new TextDecoder().decode(anchor.bytes));
    doc.ecdsa_sig_b64 = high.toString("base64");
    const highBytes = new TextEncoder().encode(canonicalJson(doc));
    expect(verifyCertbotHybrid(new TextEncoder().encode(canonicalJson(doc.payload)), doc, { ecdsaPk: parent.publicKey, mldsaPk: mldsa.publicKey })).toBe(false);
    expect(cidV1RawSha256(highBytes).length).toBe(59);
  });

  it("parses Gate 2 semicolon DNS TXT including ISO-8601 ipfs_exp", () => {
    const fields = parseAnchorTxt([
      "v=elysiumx2-pqc-v2; child_dsa_sha3=" + "ab".repeat(32) + "; ep_sha3=" + "cd".repeat(32) + "; alg=ECDSA-P256-SHA256+ML-DSA-65; ipfs_cid=b" + "a".repeat(58) + "; ipfs_exp=2026-12-22T14:00:00.000Z; ipfs_epoch=3",
    ]);
    expect(fields.child_dsa_sha3).toBe("ab".repeat(32));
    expect(fields.ep_sha3).toBe("cd".repeat(32));
    expect(fields.alg).toBe("ECDSA-P256-SHA256+ML-DSA-65");
    expect(fields.ipfs_exp).toBe("2026-12-22T14:00:00.000Z");
    expect(fields.ipfs_epoch).toBe("3");
  });

  it("rejects an anchor whose lifetime exceeds 730 days", async () => {
    const issued = 1_700_000_000;
    const anchor = signedAnchor({
      domain: "example.com",
      child_pub_fp: "bb".repeat(32),
      ep_sha3: "cc".repeat(32),
      epoch: 1,
      issued_at: issued,
      expires_at: issued + IPFS_MAX_LIFETIME_SEC + 1,
    });
    const result = await verifyIpfsLock({
      dns: { ipfsCid: anchor.cid, ipfsExp: anchor.payload.expires_at, ipfsEpoch: 1 },
      live: {
        domain: "example.com",
        parentPubFp: anchor.payload.parent_pub_fp,
        childPubFp: anchor.payload.child_pub_fp,
        epSha3: anchor.payload.ep_sha3,
        parent: { ecdsaPk: anchor.parent.publicKey, mldsaPk: anchor.mldsa.publicKey },
        port: 443,
      },
      cache: memoryAnchorCache(),
      now: issued + 10,
      fetchBytes: async () => anchor.bytes,
    });
    expect(result.outcome).toBe("failed");
    expect(result.reason).toContain("730");
  });

  it("evicts an expired CID and does not query gateways again", async () => {
    const issued = 1_700_000_000;
    const expires = issued + 100;
    const parent = generateParentEcdsa();
    const anchor = signedAnchor({
      domain: "example.com",
      child_pub_fp: "bb".repeat(32),
      ep_sha3: "cc".repeat(32),
      epoch: 1,
      issued_at: issued,
      expires_at: expires,
    }, parent);
    const cache = memoryAnchorCache();
    cache.set("example.com", {
      cid: anchor.cid,
      parent_pub_fp: anchor.payload.parent_pub_fp,
      epoch: 1,
      expires_at: expires,
      issued_at: issued,
    });
    let fetches = 0;
    const result = await verifyIpfsLock({
      dns: { ipfsCid: anchor.cid, ipfsExp: expires, ipfsEpoch: 1 },
      live: {
        domain: "example.com",
        parentPubFp: anchor.payload.parent_pub_fp,
        childPubFp: anchor.payload.child_pub_fp,
        epSha3: anchor.payload.ep_sha3,
        parent: { ecdsaPk: parent.publicKey, mldsaPk: anchor.mldsa.publicKey },
        port: 443,
      },
      cache,
      now: expires + 1,
      fetchBytes: async () => {
        fetches += 1;
        return anchor.bytes;
      },
    });
    expect(result.outcome).toBe("expired");
    expect(fetches).toBe(0);
    expect(result.fetches).toBe(0);
    expect(cache.get("example.com")).toBeUndefined();
    expect(cache.getTombstone("example.com")).toEqual({
      last_expired_at: expires,
      last_parent_pub_fp: anchor.payload.parent_pub_fp,
    });
  });

  it("rejects a backdated genesis after the expiry tombstone is retained", async () => {
    const issued = 1_700_000_000;
    const expires = issued + 50;
    const expiredCid = "b" + "e".repeat(58);
    const cache = memoryAnchorCache();
    cache.set("example.com", {
      cid: expiredCid,
      parent_pub_fp: "dd".repeat(32),
      epoch: 1,
      expires_at: expires,
      issued_at: issued,
    });
    const expired = await verifyIpfsLock({
      dns: { ipfsCid: expiredCid, ipfsExp: expires, ipfsEpoch: 1 },
      live: {
        domain: "example.com",
        parentPubFp: "dd".repeat(32),
        childPubFp: "bb".repeat(32),
        epSha3: "cc".repeat(32),
        parent: { ecdsaPk: null, mldsaPk: null },
        port: 443,
      },
      cache,
      now: expires + 1,
      fetchBytes: async () => {
        throw new Error("expired CID must not be fetched");
      },
    });
    expect(expired.outcome).toBe("expired");
    expect(cache.get("example.com")).toBeUndefined();
    const backdated = signedAnchor({
      domain: "example.com",
      child_pub_fp: "bb".repeat(32),
      ep_sha3: "cc".repeat(32),
      epoch: 2,
      issued_at: expires - 1,
      expires_at: expires + 100,
    });
    const rejected = await verifyIpfsLock({
      dns: { ipfsCid: backdated.cid, ipfsEpoch: 2 },
      live: {
        domain: "example.com",
        parentPubFp: backdated.payload.parent_pub_fp,
        childPubFp: backdated.payload.child_pub_fp,
        epSha3: backdated.payload.ep_sha3,
        parent: { ecdsaPk: backdated.parent.publicKey, mldsaPk: backdated.mldsa.publicKey },
        port: 443,
      },
      cache,
      now: expires + 2,
      fetchBytes: async () => backdated.bytes,
    });
    expect(rejected.outcome).toBe("failed");
    expect(rejected.reason).toBe("epoch handoff rejected");
    expect(cache.getTombstone("example.com")?.last_expired_at).toBe(expires);
  });

  it("fails closed on a rogue reinstall with a different parent root", async () => {
    const issued = 1_700_000_000;
    const oldParent = generateParentEcdsa();
    const cache = memoryAnchorCache();
    cache.set("example.com", {
      cid: "boldcid",
      parent_pub_fp: parentFingerprint(oldParent.publicKey),
      epoch: 1,
      expires_at: issued + 1000,
      issued_at: issued,
      parent_ecdsa_pk: Buffer.from(oldParent.publicKey).toString("hex"),
    });
    const resigned = signedAnchor({
      domain: "example.com",
      child_pub_fp: "bb".repeat(32),
      ep_sha3: "cc".repeat(32),
      epoch: 2,
      issued_at: issued + 10,
      expires_at: issued + 100,
    });
    const result = await verifyIpfsLock({
      dns: { ipfsCid: resigned.cid, ipfsExp: resigned.payload.expires_at, ipfsEpoch: 2 },
      live: {
        domain: "example.com",
        parentPubFp: resigned.payload.parent_pub_fp,
        childPubFp: resigned.payload.child_pub_fp,
        epSha3: resigned.payload.ep_sha3,
        parent: { ecdsaPk: resigned.parent.publicKey, mldsaPk: resigned.mldsa.publicKey },
        port: 443,
      },
      cache,
      now: issued + 20,
      fetchBytes: async () => resigned.bytes,
    });
    expect(result.outcome).toBe("failed");
    expect(result.reason).toBe(ROGUE_REINSTALL);
  });

  it("accepts a clean epoch handoff after the cached anchor expires", async () => {
    const issued = 1_700_000_000;
    const expires = issued + 50;
    const cache = memoryAnchorCache();
    cache.set("example.com", {
      cid: "boldexpired",
      parent_pub_fp: "dd".repeat(32),
      epoch: 1,
      expires_at: expires,
      issued_at: issued,
    });
    const fresh = signedAnchor({
      domain: "example.com",
      child_pub_fp: "bb".repeat(32),
      ep_sha3: "cc".repeat(32),
      epoch: 2,
      issued_at: expires,
      expires_at: expires + 100,
    });
    const result = await verifyIpfsLock({
      dns: { ipfsCid: fresh.cid, ipfsEpoch: 2 },
      live: {
        domain: "example.com",
        parentPubFp: fresh.payload.parent_pub_fp,
        childPubFp: fresh.payload.child_pub_fp,
        epSha3: fresh.payload.ep_sha3,
        parent: { ecdsaPk: fresh.parent.publicKey, mldsaPk: fresh.mldsa.publicKey },
        port: 443,
      },
      cache,
      now: expires + 1,
      fetchBytes: async () => fresh.bytes,
    });
    expect(result.outcome).toBe("verified");
    expect(cache.get("example.com")?.cid).toBe(fresh.cid);
    expect(cache.get("example.com")?.parent_pub_fp).toBe(fresh.payload.parent_pub_fp);
    expect(cache.getTombstone("example.com")).toBeUndefined();
  });

  it("keeps a backward-compatible 2-tier green lock when IPFS is off", async () => {
    const pem = certs();
    const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: true });
    const proxy = await startCookieProxy({ rejectUnauthorized: false, txtLookup: async () => [], anchorCache: memoryAnchorCache() });
    try {
      const body = await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem);
      expect(body).toContain("wrapped-ok");
      const bound = proxy.status().find((item) => item.host === "127.0.0.1");
      expect(bound?.mode).toBe("TWO_PARTY_PQC");
      expect(bound?.lock.lock).toBe("green");
      expect(bound?.lock.ipfsLock).toBe("Not Enabled");
      expect(bound?.lock.badge).toBe("Verified (DNS not confirmed)");
      expect(bound?.lock.title).toBe("Full Two-Party Post-Quantum Encryption (PQC-to-PQC Active)");
    } finally {
      await proxy.close();
      await origin.close();
    }
  });

  it("turns the lock green for a verified 3-tier IPFS anchor", async () => {
    const pem = certs();
    const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, host: "127.0.0.1", v2: true, ipfs: true });
    const proxy = await startCookieProxy({
      rejectUnauthorized: false,
      anchorCache: memoryAnchorCache(),
      txtLookup: async (name) => (name.includes("-v6.") ? [] : origin.dnsTxt),
      anchorFetch: async () => origin.anchorBytes,
    });
    try {
      const body = await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem);
      expect(body).toContain("wrapped-ok");
      const bound = proxy.status().find((item) => item.host === "127.0.0.1");
      expect(bound?.lock.lock).toBe("green");
      expect(bound?.lock.badge).toBe("Verified 3-Tier IPFS-Locked");
      expect(bound?.lock.title).toBe("Full Two-Party Post-Quantum Encryption (PQC-to-PQC Active)");
      expect(bound?.lock.ipfsCid).toBe(origin.ipfsCid);
      expect(bound?.lock.certFirewall).toBe("verified");
    } finally {
      await proxy.close();
      await origin.close();
    }
  });

  it("shows amber and skips gateway fetches after the published anchor expires", async () => {
    const pem = certs();
    const now = Math.floor(Date.now() / 1000);
    const origin = await startWrappedOrigin({
      keyPem: pem.key,
      certPem: pem.cert,
      host: "127.0.0.1",
      v2: true,
      ipfs: { issuedAt: now - 100, expiresAt: now - 1, epoch: 1 },
    });
    let fetches = 0;
    const proxy = await startCookieProxy({
      rejectUnauthorized: false,
      now,
      anchorCache: memoryAnchorCache(),
      txtLookup: async (name) => (name.includes("-v6.") ? [] : origin.dnsTxt),
      anchorFetch: async () => {
        fetches += 1;
        return origin.anchorBytes;
      },
    });
    try {
      const body = await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem);
      expect(body).toContain("wrapped-ok");
      const bound = proxy.status().find((item) => item.host === "127.0.0.1");
      expect(bound?.mode).toBe("IPFS_EXPIRED");
      expect(bound?.lock.lock).toBe("amber");
      expect(fetches).toBe(0);
    } finally {
      await proxy.close();
      await origin.close();
    }
  });
});
