import crypto from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const P256_SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
const P256_COMPRESSED_SPKI_PREFIX = Buffer.from("3039301306072a8648ce3d020106082a8648ce3d030107032200", "hex");
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;
export const CERTBOT_SIG_ALG = "ECDSA-P256-SHA256+ML-DSA-65";
export const MLDSA65_SIG_BYTES = 3309;
export const MLDSA65_PK_BYTES = 1952;

export interface ParentKeys {
  ecdsaPk?: Uint8Array | null;
  mldsaPk?: Uint8Array | null;
}

export interface HybridEnvelopeSigs {
  ecdsa_sig_b64?: string;
  mldsa65_sig_b64?: string;
  sig_alg?: string;
}

function b64url(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

export function decodePublicKey(text: string | undefined | null): Uint8Array | null {
  if (!text) return null;
  const clean = text.trim();
  if (/^[0-9a-fA-F]+$/.test(clean) && clean.length % 2 === 0) return Uint8Array.from(Buffer.from(clean, "hex"));
  try {
    const decoded = Uint8Array.from(Buffer.from(clean, "base64"));
    return decoded.length ? decoded : null;
  } catch {
    return null;
  }
}

function ecdsaPublicKey(raw: Uint8Array): crypto.KeyObject | null {
  try {
    if (raw.length === 65 && raw[0] === 0x04) {
      const spki = Buffer.concat([P256_SPKI_PREFIX, Buffer.from(raw)]);
      return crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
    }
    if (raw.length === 33 && (raw[0] === 0x02 || raw[0] === 0x03)) {
      const spki = Buffer.concat([P256_COMPRESSED_SPKI_PREFIX, Buffer.from(raw)]);
      return crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
    }
    if (raw.length > 65) return crypto.createPublicKey({ key: Buffer.from(raw), format: "der", type: "spki" });
    return null;
  } catch {
    return null;
  }
}

export function uncompressedP256(publicKey: crypto.KeyObject): Uint8Array {
  const jwk = publicKey.export({ format: "jwk" });
  const x = Buffer.from(jwk.x || "", "base64url");
  const y = Buffer.from(jwk.y || "", "base64url");
  return Uint8Array.from(Buffer.concat([Buffer.from([0x04]), x, y]));
}

export function compressedP256(raw: Uint8Array): Uint8Array | null {
  const key = ecdsaPublicKey(raw);
  if (!key) return null;
  const uncompressed = uncompressedP256(key);
  if (uncompressed.length !== 65) return null;
  const out = new Uint8Array(33);
  out[0] = uncompressed[64] & 1 ? 0x03 : 0x02;
  out.set(uncompressed.subarray(1, 33), 1);
  return out;
}

function decodeSig(text: string): Buffer | null {
  try {
    const buf = Buffer.from(text, "base64");
    return buf.length ? buf : null;
  } catch {
    return null;
  }
}

function scalar(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString("hex") || "0"}`);
}

export function isLowS(signature: Uint8Array): boolean {
  if (signature.length !== 64) return false;
  const r = scalar(signature.subarray(0, 32));
  const s = scalar(signature.subarray(32, 64));
  return r > 0n && r < P256_N && s > 0n && s <= P256_HALF_N;
}

function normalizeLowS(signature: Buffer): Buffer {
  if (signature.length !== 64) return signature;
  const s = scalar(signature.subarray(32, 64));
  if (s <= P256_HALF_N) return signature;
  const low = P256_N - s;
  const out = Buffer.from(signature);
  Buffer.from(low.toString(16).padStart(64, "0"), "hex").copy(out, 32);
  return out;
}

export function verifyEcdsaP256(publicKey: Uint8Array, message: Uint8Array, signatureB64: string): boolean {
  const key = ecdsaPublicKey(publicKey);
  const sig = decodeSig(signatureB64);
  if (!key || !sig) return false;
  const data = Buffer.from(message);
  try {
    if (sig.length === 64) {
      return crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
    }
    if (crypto.verify("sha256", data, { key, dsaEncoding: "der" }, sig)) return true;
    return crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
  } catch {
    return false;
  }
}

export function verifyEcdsaP1363LowS(publicKey: Uint8Array, message: Uint8Array, signatureB64: string): boolean {
  const sig = decodeSig(signatureB64);
  if (!sig || !isLowS(sig)) return false;
  return verifyEcdsaP256(publicKey, message, signatureB64);
}

export function signEcdsaP256(privateKey: crypto.KeyObject, message: Uint8Array): string {
  const sig = normalizeLowS(crypto.sign("sha256", Buffer.from(message), { key: privateKey, dsaEncoding: "ieee-p1363" }));
  return sig.toString("base64");
}

export function verifyMlDsa65(publicKey: Uint8Array, message: Uint8Array, signatureB64: string): boolean {
  const sig = decodeSig(signatureB64);
  if (!sig || sig.length !== MLDSA65_SIG_BYTES || publicKey.length !== MLDSA65_PK_BYTES) return false;
  try {
    return ml_dsa65.verify(sig, message, publicKey, { context: new Uint8Array() });
  } catch {
    try {
      return ml_dsa65.verify(sig, message, publicKey);
    } catch {
      return false;
    }
  }
}

export function signMlDsa65(secretKey: Uint8Array, message: Uint8Array): string {
  try {
    return Buffer.from(ml_dsa65.sign(message, secretKey, { context: new Uint8Array() })).toString("base64");
  } catch {
    return Buffer.from(ml_dsa65.sign(message, secretKey)).toString("base64");
  }
}

/** Hybrid check: ECDSA P-256 is required; ML-DSA-65 is required when the signature or sig_alg says so. */
export function verifyHybridSignature(message: Uint8Array, envelope: HybridEnvelopeSigs, keys: ParentKeys): boolean {
  if (!envelope.ecdsa_sig_b64 || !keys.ecdsaPk) return false;
  if (!verifyEcdsaP256(keys.ecdsaPk, message, envelope.ecdsa_sig_b64)) return false;
  const alg = (envelope.sig_alg || "").toLowerCase();
  const wantsMlDsa = Boolean(envelope.mldsa65_sig_b64) || alg.includes("ml-dsa") || alg.includes("mldsa");
  if (!wantsMlDsa) return true;
  if (!envelope.mldsa65_sig_b64 || !keys.mldsaPk) return false;
  return verifyMlDsa65(keys.mldsaPk, message, envelope.mldsa65_sig_b64);
}

export function verifyCertbotHybrid(message: Uint8Array, envelope: HybridEnvelopeSigs, keys: ParentKeys): boolean {
  if (envelope.sig_alg !== CERTBOT_SIG_ALG) return false;
  if (!envelope.ecdsa_sig_b64 || !envelope.mldsa65_sig_b64 || !keys.ecdsaPk || !keys.mldsaPk) return false;
  if (!verifyEcdsaP1363LowS(keys.ecdsaPk, message, envelope.ecdsa_sig_b64)) return false;
  return verifyMlDsa65(keys.mldsaPk, message, envelope.mldsa65_sig_b64);
}

export function generateParentEcdsa(): { privateKey: crypto.KeyObject; publicKey: Uint8Array } {
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { privateKey: pair.privateKey, publicKey: uncompressedP256(pair.publicKey) };
}

export { b64url };
