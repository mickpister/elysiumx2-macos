import { generateKeyPairSync, randomBytes, sign as nodeSign, verify as nodeVerify, createPublicKey } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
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

// Exact ASN.1 DER prefixes emitted by OpenSSL 3.5 / Node 24 node:crypto for FIPS 204 ML-DSA-65
// (OID 2.16.840.1.101.3.4.3.18), identical to elysiumx2-dnis-container d135eec.
const SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031204228020", "hex");

/**
 * Independent reference implementation: @noble/post-quantum ML-DSA-65 (pure JS, identical on
 * Node 22, Node 24 and Electron 33). Used instead of node:crypto 'ml-dsa-65', which only exists
 * on Node >= 24 and made this cross-compatibility check fail on Node 22 runners.
 */
function referenceRawPublicKey(spkiHex: string): Uint8Array {
  const der = Buffer.from(spkiHex, "hex");
  expect(der.length).toBe(ML_DSA_65_PUBLIC_KEY_SPKI_BYTES);
  expect(der.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)).toBe(true);
  return new Uint8Array(der.subarray(SPKI_PREFIX.length));
}

function referenceVerify(spkiHex: string, message: Buffer, signatureHex: string): boolean {
  return ml_dsa65.verify(new Uint8Array(Buffer.from(signatureHex, "hex")), new Uint8Array(message), referenceRawPublicKey(spkiHex));
}

/** When the runtime's node:crypto has native ML-DSA-65 (Node >= 24), also cross-check with OpenSSL. */
function nodeCryptoSupportsMlDsa65(): boolean {
  try {
    (generateKeyPairSync as unknown as (t: string) => unknown)("ml-dsa-65");
    return true;
  } catch {
    return false;
  }
}

describe("packages/dnis real FIPS 204 ML-DSA-65 hybrid signature cross-compatibility", () => {
  it("generates SPKI/PKCS8 DER keys and real 3309-byte ML-DSA-65 signatures accepted by Node 24 dnis-container", () => {
    const kp = generateHybridSigningKeyPair();
    expect(isRealMlDsa65KeyPair(kp)).toBe(true);
    expect(isRealMlDsa65PublicKey(kp.pqcPublicKeyHex)).toBe(true);
    expect(Buffer.from(kp.pqcPublicKeyHex, "hex").length).toBe(ML_DSA_65_PUBLIC_KEY_SPKI_BYTES);
    expect(Buffer.from(kp.pqcSecretSeedHex, "hex").subarray(0, PKCS8_PREFIX.length).equals(PKCS8_PREFIX)).toBe(true);

    const msg = Buffer.from("elysiumx2-dnis-cross-compat-v2", "utf8");
    const env = signHybrid(msg, kp);
    expect(Buffer.from(env.pqcSignatureHex, "hex").length).toBe(ML_DSA_65_SIGNATURE_BYTES);
    expect(verifyHybrid(msg, env, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(true);

    // Independently verify with the reference ML-DSA-65 implementation over the exact container transcript
    const transcript = domainHash("ElysiumX2/HybridSig/v1", kp.suiteId, kp.pqcPublicKeyHex.toLowerCase(), msg);
    const classicalSig = Buffer.from(env.classicalSigBase64, "base64");
    expect(nodeVerify(null, transcript, kp.classicalPublicKeyPem, classicalSig)).toBe(true);
    const pqcMsg = domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig);
    expect(referenceVerify(kp.pqcPublicKeyHex, pqcMsg, env.pqcSignatureHex)).toBe(true);

    // A signature over a different message must not verify (reference fails closed)
    expect(referenceVerify(kp.pqcPublicKeyHex, Buffer.concat([pqcMsg, Buffer.from([0])]), env.pqcSignatureHex)).toBe(false);

    if (nodeCryptoSupportsMlDsa65()) {
      const containerPub = createPublicKey({ key: Buffer.from(kp.pqcPublicKeyHex, "hex"), format: "der", type: "spki" });
      expect(containerPub.asymmetricKeyType).toBe("ml-dsa-65");
      expect(nodeVerify(null, pqcMsg, containerPub, Buffer.from(env.pqcSignatureHex, "hex"))).toBe(true);
    }
  });

  it("verifies hybrid envelopes signed by Node 24 dnis-container (reverse direction) and fails closed on tampering", () => {
    const ed = generateKeyPairSync("ed25519");
    // Container-format key: 32-byte seed -> ML-DSA-65 keypair, encoded as SPKI / PKCS#8 DER exactly like Node 24
    const seed = randomBytes(32);
    const container = ml_dsa65.keygen(new Uint8Array(seed));
    const kp: HybridSigningKeyPair = {
      suiteId: "0x0001-ed25519-mldsa65",
      classicalPublicKeyPem: ed.publicKey.export({ type: "spki", format: "pem" }).toString(),
      classicalPrivateKeyPem: ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      pqcPublicKeyHex: Buffer.concat([SPKI_PREFIX, Buffer.from(container.publicKey)]).toString("hex"),
      pqcSecretSeedHex: Buffer.concat([PKCS8_PREFIX, seed]).toString("hex"),
    };
    expect(isRealMlDsa65KeyPair(kp)).toBe(true);
    const msg = Buffer.from("signed-by-container-verified-by-browser", "utf8");
    const transcript = domainHash("ElysiumX2/HybridSig/v1", kp.suiteId, kp.pqcPublicKeyHex.toLowerCase(), msg);
    const classicalSig = nodeSign(null, transcript, ed.privateKey);
    const pqcMsg = domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig);
    const pqcSig = Buffer.from(ml_dsa65.sign(new Uint8Array(pqcMsg), container.secretKey));
    expect(pqcSig.length).toBe(ML_DSA_65_SIGNATURE_BYTES);
    const env: HybridSignatureEnvelope = {
      suiteId: kp.suiteId,
      classicalSigBase64: classicalSig.toString("base64"),
      pqcSignatureHex: pqcSig.toString("hex"),
      pqcPublicKeyHex: kp.pqcPublicKeyHex,
    };

    expect(verifyHybrid(msg, env, kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(true);
    // The browser signer reproduces the same envelope for the same container key
    expect(signHybrid(msg, kp).pqcPublicKeyHex).toBe(env.pqcPublicKeyHex);
    expect(verifyHybrid(msg, signHybrid(msg, kp), kp.classicalPublicKeyPem, kp.pqcPublicKeyHex)).toBe(true);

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
