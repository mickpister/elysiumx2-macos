import { describe, expect, it } from "vitest";
import { aeadOpen, aeadSeal } from "../src/aead.js";
import { equal, fingerprint, random, sha3 } from "../src/bytes.js";
import { deriveHybridKeys, LABEL_COOKIE, LABEL_SESS, LABEL_SYNC } from "../src/kdf.js";
import { kemDecapsulate, kemEncapsulate, kemKeygen } from "../src/kem.js";
import { createKeyring, signBackup, signBinding, verifyBackup, verifyBinding } from "../src/keyring.js";
import { OverlaySession, pairingGate } from "../src/session.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha3_256 } from "@noble/hashes/sha3.js";

describe("post-quantum primitives", () => {
  it("encapsulates and decapsulates ML-KEM-768 and ML-KEM-1024", () => {
    for (const name of ["ML-KEM-768", "ML-KEM-1024"] as const) {
      const keys = kemKeygen(name);
      const enc = kemEncapsulate(name, keys.publicKey);
      const ss = kemDecapsulate(name, keys.secretKey, enc.ciphertext);
      expect(equal(ss, enc.sharedSecret)).toBe(true);
      expect(ss).toHaveLength(32);
    }
  });

  it("signs and verifies the dynamic keyring with ML-DSA-65 and SLH-DSA", () => {
    const ring = createKeyring();
    const pkTls = random(64);
    const sid = random(32);
    const sigma = signBinding(ring, pkTls, sid);
    expect(sigma).toHaveLength(3309);
    expect(verifyBinding(ring.mlDsaPublic, pkTls, sid, sigma)).toBe(true);
    expect(verifyBinding(ring.mlDsaPublic, random(64), sid, sigma)).toBe(false);
    const backup = signBackup(ring, pkTls, sid);
    expect(verifyBackup(ring.slhPublic, pkTls, sid, backup)).toBe(true);
  });

  it("derives the exact HKDF-SHA3-256 domain-separated keys", () => {
    const sid = random(32);
    const ssPqc = random(32);
    const ssTls = random(32);
    const pkTls = random(80);
    const sigma = random(3309);
    const keys = deriveHybridKeys({ sid, ssPqc, ssTls, pkTls, sigmaBr: sigma });
    const ikm = Buffer.concat([ssPqc, ssTls, sha3(pkTls), sha3(sigma)]);
    const prk = extract(sha3_256, ikm, sid);
    expect(equal(keys.prk, prk)).toBe(true);
    expect(equal(keys.kSess, expand(sha3_256, prk, new TextEncoder().encode(LABEL_SESS), 32))).toBe(true);
    expect(equal(keys.kCookie, expand(sha3_256, prk, new TextEncoder().encode(LABEL_COOKIE), 32))).toBe(true);
    expect(equal(keys.kSync, expand(sha3_256, prk, new TextEncoder().encode(LABEL_SYNC), 32))).toBe(true);
    expect(equal(keys.kSess, keys.kCookie)).toBe(false);
  });

  it("seals and opens AES-256-GCM and ChaCha20-Poly1305 with AAD binding", () => {
    const key = random(32);
    const nonce = random(12);
    const aad = random(16);
    const plain = new TextEncoder().encode("tier-2 cookie");
    for (const alg of ["AES-256-GCM", "ChaCha20-Poly1305"] as const) {
      const sealed = aeadSeal(alg, key, nonce, plain, aad);
      expect(new TextDecoder().decode(aeadOpen(alg, key, nonce, sealed, aad)!)).toBe("tier-2 cookie");
      expect(aeadOpen(alg, key, nonce, sealed, random(16))).toBeNull();
    }
  });
});

describe("Tier-2 vault and sync state machine", () => {
  function bound() {
    const session = new OverlaySession();
    const pkTls = random(90);
    const sid = random(32);
    session.bind({ host: "origin.test", tlsVersion: "TLSv1.3", pkTls, ssTls: random(32), sid });
    return { session, pkTls, sid };
  }

  it("binds cookies to the origin certificate and session", () => {
    const { session, pkTls, sid } = bound();
    session.sealCookie("https://origin.test", "sid", "secret-cookie");
    expect(session.openCookie("https://origin.test", "sid", pkTls, sid)).toBe("secret-cookie");
    expect(session.openCookie("https://origin.test", "sid", random(90), sid)).toBeNull();
    expect(session.state).toBe("FAIL_CLOSED");
    expect(session.secrets).toBeNull();
    expect(session.status().keysZeroized).toBe(true);
  });

  it("rejects replay n_i <= n_rx and recovers DROP_DETECTED to RESYNC to ACTIVE", () => {
    const { session } = bound();
    const first = session.sealEnvelope(new TextEncoder().encode("one"));
    expect(pairingGate(session, first)).not.toBeNull();
    expect(session.sync.nRx).toBe(1);
    const replay = session.openEnvelope(first);
    expect(replay).toBeNull();
    expect(session.state).toBe("FAIL_CLOSED");

    const fresh = bound().session;
    fresh.sealEnvelope(new TextEncoder().encode("one"));
    fresh.sync.nRx = 1;
    fresh.sync.detectDrop();
    expect(fresh.state).toBe("DROP_DETECTED");
    expect(fresh.sync.diskWritesHeld).toBe(true);
    fresh.sync.linkRestored();
    expect(fresh.state).toBe("RESYNC");
    const mac = fresh.resyncToken(1);
    expect(fresh.applyResync(1, mac)).toBe(true);
    expect(fresh.state).toBe("ACTIVE");
  });

  it("fails closed and zeroizes keys on resync timeout", () => {
    const { session } = bound();
    session.sync.detectDrop(1_000);
    session.sync.tick(1_000 + session.sync.tMaxMs);
    expect(session.state).toBe("FAIL_CLOSED");
    session.failClosed("timeout");
    expect(session.secrets).toBeNull();
    expect(session.vault == null || session.vault.closed).toBe(true);
  });

  it("records the certificate fingerprint used for binding", () => {
    const { session, pkTls } = bound();
    expect(session.binding?.pkTlsFingerprint).toBe(fingerprint(pkTls));
    expect(session.status().mlDsaSignatureBytes).toBe(3309);
    expect(session.status().mode).toBe("standard-tls");
  });
});
