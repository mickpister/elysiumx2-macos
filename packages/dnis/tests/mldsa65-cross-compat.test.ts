import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  domainHash,
  generateHybridSigningKeyPair,
  isRealMlDsa65KeyPair,
  isRealMlDsa65PublicKey,
  ML_DSA_65_PUBLIC_KEY_SPKI_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair,
} from "../src/crypto/primitives.js";

describe("packages/dnis real FIPS 204 ML-DSA-65 hybrid signature cross-compatibility", () => {
  it("generates SPKI/PKCS8 DER keys and real 3309-byte ML-DSA-65 signatures accepted by Node 24 dnis-container", () => {
    const kp = generateHybridSigningKeyPair();
    expect(isRealMlDsa65KeyPair(kp)).toBe(true);
    expect(isRealMlDsa65PublicKey(kp.pqcPublicKeyHex)).toBe(true);
    expect(Buffer.from(kp.pqcPublicKeyHex, "hex").length).toBe(ML_DSA_65_PUBLIC_KEY_SPKI_BYTES);

    const msg = Buffer.from("elysiumx2-dnis-cross-compat-v2", "utf8");
    const env = signHybrid(msg, kp);
    expect(Buffer.from(env.pqcSignatureHex, "hex").length).toBe(ML_DSA_65_SIGNATURE_BYTES);
    expect(verifyHybrid(msg, env, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(true);

    // Independently verify using Node 24 OpenSSL 3.5 node:crypto (exact algorithm of elysiumx2-dnis-container d135eec)
    const containerPub = createPublicKey({
      key: Buffer.from(kp.pqcPublicKeyHex, "hex"),
      format: "der",
      type: "spki",
    });
    expect(containerPub.asymmetricKeyType).toBe("ml-dsa-65");
    const transcript = domainHash("ElysiumX2/HybridSig/v1", kp.suiteId, kp.pqcPublicKeyHex.toLowerCase(), msg);
    const classicalSig = Buffer.from(env.classicalSigBase64, "base64");
    expect(nodeVerify(null, transcript, kp.classicalPublicKeyPem, classicalSig)).toBe(true);
    const pqcMsg = domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig);
    expect(nodeVerify(null, pqcMsg, containerPub, Buffer.from(env.pqcSignatureHex, "hex"))).toBe(true);
  });

  it("verifies hybrid envelopes signed by Node 24 dnis-container (reverse direction) and fails closed on tampering", () => {
    const ed = generateKeyPairSync("ed25519");
    const ml = (generateKeyPairSync as unknown as (t: string) => { publicKey: ReturnType<typeof createPublicKey>; privateKey: ReturnType<typeof createPrivateKey> })("ml-dsa-65");
    const kp: HybridSigningKeyPair = {
      suiteId: "0x0001-ed25519-mldsa65",
      classicalPublicKeyPem: ed.publicKey.export({ type: "spki", format: "pem" }).toString(),
      classicalPrivateKeyPem: ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      pqcPublicKeyHex: ml.publicKey.export({ type: "spki", format: "der" }).toString("hex"),
      pqcSecretSeedHex: ml.privateKey.export({ type: "pkcs8", format: "der" }).toString("hex"),
    };
    const msg = Buffer.from("signed-by-container-verified-by-browser", "utf8");
    const transcript = domainHash("ElysiumX2/HybridSig/v1", kp.suiteId, kp.pqcPublicKeyHex.toLowerCase(), msg);
    const classicalSig = nodeSign(null, transcript, ed.privateKey);
    const pqcSig = nodeSign(null, domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig), ml.privateKey);
    const env: HybridSignatureEnvelope = {
      suiteId: kp.suiteId,
      classicalSigBase64: classicalSig.toString("base64"),
      pqcSignatureHex: pqcSig.toString("hex"),
      pqcPublicKeyHex: kp.pqcPublicKeyHex,
    };

    expect(verifyHybrid(msg, env, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(true);

    // Tampered ML-DSA-65 signature must fail closed
    const flipped = (env.pqcSignatureHex[0] === "0" ? "1" : "0") + env.pqcSignatureHex.slice(1);
    expect(verifyHybrid(msg, { ...env, pqcSignatureHex: flipped }, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(false);

    // Legacy 32-byte hash commitment must fail closed
    expect(isRealMlDsa65PublicKey("a".repeat(64))).toBe(false);
    expect(
      verifyHybrid(msg, { ...env, pqcSignatureHex: "a".repeat(64) }, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex),
    ).toBe(false);
  });
});
