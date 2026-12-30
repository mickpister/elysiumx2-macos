import * as nodeCrypto from "node:crypto";
import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  type KeyObject
} from "node:crypto";
import { hkdfSha3_256 } from "../crypto/primitives.js";

/**
 * Real post-quantum hybrid key encapsulation: X25519 + ML-KEM-768 (FIPS 203)
 * using Node's native ML-KEM implementation (generateKeyPairSync('ml-kem-768'),
 * crypto.encapsulate / crypto.decapsulate).
 */

interface MlKemEncapsulation {
  sharedKey: Buffer;
  ciphertext: Buffer;
}

const kemApi = nodeCrypto as unknown as {
  encapsulate?: (key: KeyObject) => MlKemEncapsulation;
  decapsulate?: (key: KeyObject, ciphertext: Buffer) => Buffer;
};

export const HYBRID_HANDSHAKE_MODE = "ML-KEM-768+X25519+Ed25519" as const;

export function isMlKem768Available(): boolean {
  try {
    if (typeof kemApi.encapsulate !== "function" || typeof kemApi.decapsulate !== "function") return false;
    generateKeyPairSync("ml-kem-768" as never);
    return true;
  } catch {
    return false;
  }
}

export interface MlKem768KeyPair {
  mlKem768PublicKeyHex: string;
  mlKem768PrivateKeyHex: string;
}

export function generateMlKem768KeyPair(): MlKem768KeyPair {
  if (!isMlKem768Available()) {
    throw new Error("ML-KEM-768 is not available in this Node.js runtime (Node >= 24 required)");
  }
  const { publicKey, privateKey } = generateKeyPairSync("ml-kem-768" as never);
  return {
    mlKem768PublicKeyHex: publicKey.export({ type: "spki", format: "der" }).toString("hex"),
    mlKem768PrivateKeyHex: privateKey.export({ type: "pkcs8", format: "der" }).toString("hex")
  };
}

function mlKemPublicFromHex(hex: string): KeyObject {
  return createPublicKey({ key: Buffer.from(hex, "hex"), format: "der", type: "spki" });
}

function mlKemPrivateFromHex(hex: string): KeyObject {
  return createPrivateKey({ key: Buffer.from(hex, "hex"), format: "der", type: "pkcs8" });
}

export function mlKem768Encapsulate(publicKeyHex: string): { sharedKey: Buffer; ciphertextHex: string } {
  const enc = kemApi.encapsulate!(mlKemPublicFromHex(publicKeyHex));
  return { sharedKey: Buffer.from(enc.sharedKey), ciphertextHex: Buffer.from(enc.ciphertext).toString("hex") };
}

export function mlKem768Decapsulate(privateKeyHex: string, ciphertextHex: string): Buffer {
  return Buffer.from(kemApi.decapsulate!(mlKemPrivateFromHex(privateKeyHex), Buffer.from(ciphertextHex, "hex")));
}

/** True when the hex value is a real ML-KEM-768 SPKI public key (1206-byte DER), not a legacy hash placeholder. */
export function isRealMlKem768PublicKey(hex: string | undefined): boolean {
  if (!hex || !/^[0-9a-f]+$/i.test(hex) || hex.length !== 1206 * 2) return false;
  try {
    mlKemPublicFromHex(hex);
    return true;
  } catch {
    return false;
  }
}

function x25519Shared(privateKeyPem: string, publicKeyPem: string): Buffer {
  return diffieHellman({
    privateKey: createPrivateKey(privateKeyPem),
    publicKey: createPublicKey(publicKeyPem)
  });
}

function combineHybrid(x25519Secret: Buffer, mlKemSecret: Buffer, context: string, transcript: string): Buffer {
  return hkdfSha3_256(
    Buffer.concat([x25519Secret, mlKemSecret]),
    "ElysiumX2/DNIS/HybridKEM/X25519+ML-KEM-768/v2",
    `${context}:${transcript}`,
    32
  );
}

/** Sender side: X25519 ephemeral DH + ML-KEM-768 encapsulation to the recipient. */
export function hybridEncapsulate(params: {
  ephemeralPrivateKeyPem: string;
  recipientX25519PublicKeyPem: string;
  recipientMlKem768PublicKeyHex: string;
  context: string;
}): { key: Buffer; mlKemCiphertextHex: string } {
  const x = x25519Shared(params.ephemeralPrivateKeyPem, params.recipientX25519PublicKeyPem);
  const kem = mlKem768Encapsulate(params.recipientMlKem768PublicKeyHex);
  return {
    key: combineHybrid(x, kem.sharedKey, params.context, kem.ciphertextHex),
    mlKemCiphertextHex: kem.ciphertextHex
  };
}

/** Recipient side: X25519 DH + ML-KEM-768 decapsulation. */
export function hybridDecapsulate(params: {
  recipientX25519PrivateKeyPem: string;
  ephemeralX25519PublicKeyPem: string;
  recipientMlKem768PrivateKeyHex: string;
  mlKemCiphertextHex: string;
  context: string;
}): Buffer {
  const x = x25519Shared(params.recipientX25519PrivateKeyPem, params.ephemeralX25519PublicKeyPem);
  const kem = mlKem768Decapsulate(params.recipientMlKem768PrivateKeyHex, params.mlKemCiphertextHex);
  return combineHybrid(x, kem, params.context, params.mlKemCiphertextHex.toLowerCase());
}
