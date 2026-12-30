import {
  createHash,

  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject
} from "node:crypto";
import { sha3_256 as nobleSha3_256 } from "@noble/hashes/sha3.js";
import { hmac as nobleHmac } from "@noble/hashes/hmac.js";
import { blake2b } from "@noble/hashes/blake2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i]!, i);
}

/**
 * SHA3-256 via @noble/hashes: Electron's BoringSSL build of node:crypto does not expose
 * the "sha3-256" digest ("Digest method not supported"), while Node.js does. Output is identical.
 */
export function sha3_256(data: Buffer | Uint8Array | string): Buffer {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  return Buffer.from(nobleSha3_256(buf));
}

/** HMAC-SHA3-256 (noble), identical to createHmac("sha3-256", key). */
function hmacSha3_256(key: Buffer | Uint8Array, data: Buffer | Uint8Array): Buffer<ArrayBuffer> {
  return Buffer.from(nobleHmac(nobleSha3_256, Buffer.from(key), Buffer.from(data))) as Buffer<ArrayBuffer>;
}

export function sha512(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha512").update(data).digest();
}

/** Double SHA-512: SHA-512(SHA-512(x)), 64 bytes (512 bits). */
export function sha512Squared(data: Buffer | Uint8Array | string): Buffer {
  return sha512(sha512(data));
}

export function blake2b256(data: Buffer | Uint8Array | string): Buffer {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  return Buffer.from(blake2b(buf, { dkLen: 32 }));
}

/** 2-byte big-endian length-prefixed framing for unambiguous domain separation. */
export function lp16(input: Buffer | Uint8Array | string): Buffer {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  if (buf.length > 0xffff) {
    throw new RangeError(`lp16 input exceeds 65535 bytes: ${buf.length}`);
  }
  const len = Buffer.alloc(2);
  len.writeUInt16BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

/** Domain-separated SHA3-256: SHA3-256(lp16(tag) || lp16(p1) || ...). */
export function domainHash(tag: string, ...parts: Array<Buffer | Uint8Array | string>): Buffer {
  const chunks = [lp16(tag), ...parts.map((p) => lp16(p))];
  return sha3_256(Buffer.concat(chunks));
}

/** HKDF-SHA3-256 (RFC 5869 Extract + Expand using HMAC-SHA3-256). */
export function hkdfSha3_256(
  ikm: Buffer | Uint8Array,
  tag: string,
  context: Buffer | Uint8Array | string,
  length: number
): Buffer {
  const salt = sha3_256(Buffer.from(`ElysiumX2/HKDF-Salt/${tag}`, "utf8"));
  const prk = hmacSha3_256(salt, ikm);
  const info = Buffer.concat([
    lp16(tag),
    typeof context === "string" ? Buffer.from(context, "utf8") : Buffer.from(context)
  ]);

  const blocks: Buffer[] = [];
  let prev: Buffer = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(blocks).length < length) {
    if (counter > 255) {
      throw new RangeError("HKDF-SHA3-256 output length exceeded");
    }
    prev = hmacSha3_256(prk, Buffer.concat([prev, info, Buffer.from([counter])]));
    blocks.push(prev);
    counter++;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

/** Constant-time equality across Buffers or Uint8Arrays. */
export function constantTimeEqual(a: Buffer | Uint8Array, b: Buffer | Uint8Array): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    // Still perform a dummy timingSafeEqual on equal-sized buffers to avoid early timing leaks.
    timingSafeEqual(sha3_256(bufA), sha3_256(bufB));
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function base58Encode(bytes: Buffer | Uint8Array): string {
  const buf = Buffer.from(bytes);
  if (buf.length === 0) return "";
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) {
    zeros++;
  }
  let value = BigInt("0x" + buf.toString("hex"));
  let encoded = "";
  while (value > 0n) {
    const rem = Number(value % 58n);
    value /= 58n;
    encoded = BASE58_ALPHABET[rem]! + encoded;
  }
  return "1".repeat(zeros) + encoded;
}

export function base58Decode(str: string): Buffer {
  if (str.length === 0) return Buffer.alloc(0);
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") {
    zeros++;
  }
  let value = 0n;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i]!;
    const digit = BASE58_MAP.get(ch);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character '${ch}' at position ${i}`);
    }
    value = value * 58n + BigInt(digit);
  }
  let hex = value === 0n ? "" : value.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const decoded = hex.length > 0 ? Buffer.from(hex, "hex") : Buffer.alloc(0);
  return Buffer.concat([Buffer.alloc(zeros, 0), decoded]);
}

/** Memory-hard KDF backed by Node scrypt (Argon2-compatible parameter profile). */
export function memoryHardKdf(
  input: Buffer | Uint8Array | string,
  salt: Buffer | Uint8Array | string,
  keylen = 32,
  cost = 1024
): Buffer {
  return scryptSync(input, salt, keylen, { N: cost, r: 8, p: 1 });
}

/**
 * Structured Post-Quantum Hybrid Envelope (Ed25519 + real FIPS 204 ML-DSA-65).
 * Byte-compatible with elysiumx2-dnis-container (d135eec) AND works identically in both
 * Node 24 (OpenSSL 3.5) and Electron 33 (BoringSSL) via @noble/post-quantum/ml-dsa.js.
 *
 * Key encoding (identical SPKI/PKCS#8 DER to Node 24 node:crypto ml-dsa-65):
 *  - pqcPublicKeyHex:  hex of ML-DSA-65 SPKI DER (1974 bytes = 22-byte ASN.1 header + 1952-byte pubkey)
 *  - pqcSecretSeedHex: hex of ML-DSA-65 PKCS#8 DER (54 bytes = 22-byte ASN.1 header + 32-byte seed)
 * Legacy identities whose pqc fields are hash commitments are rejected fail-closed.
 */
export interface HybridSigningKeyPair {
  suiteId: "0x0001-ed25519-mldsa65" | "0x0002-mldsa65-slhdsa";
  classicalPublicKeyPem: string;
  classicalPrivateKeyPem: string;
  pqcPublicKeyHex: string;
  pqcSecretSeedHex: string;
}

export interface HybridSignatureEnvelope {
  suiteId: HybridSigningKeyPair["suiteId"];
  classicalSigBase64: string;
  /** Real FIPS 204 ML-DSA-65 signature (3309 bytes) over the hybrid transcript, hex encoded. */
  pqcSignatureHex: string;
  pqcPublicKeyHex: string;
}

export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_DSA_65_PUBLIC_KEY_RAW_BYTES = 1952;
export const ML_DSA_65_PUBLIC_KEY_SPKI_BYTES = 1974;
export const ML_DSA_65_PRIVATE_KEY_PKCS8_BYTES = 54;

// Exact ASN.1 DER prefixes used by OpenSSL 3.5 / Node 24 for FIPS 204 ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18)
const ML_DSA_65_SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const ML_DSA_65_PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031204228020", "hex");

function isHexString(s: unknown): s is string {
  return typeof s === "string" && s.length > 0 && s.length % 2 === 0 && /^[0-9a-f]+$/i.test(s);
}

/** Extract raw 1952-byte ML-DSA-65 public key from 1974-byte SPKI DER hex; returns null if invalid. */
export function mlDsa65RawPublicKeyFromHex(hex: string): Uint8Array | null {
  if (!isHexString(hex) || hex.length !== ML_DSA_65_PUBLIC_KEY_SPKI_BYTES * 2) return null;
  const der = Buffer.from(hex, "hex");
  if (!der.subarray(0, ML_DSA_65_SPKI_PREFIX.length).equals(ML_DSA_65_SPKI_PREFIX)) return null;
  return new Uint8Array(der.subarray(ML_DSA_65_SPKI_PREFIX.length));
}

/** Extract 32-byte ML-DSA-65 seed from 54-byte PKCS#8 DER hex; returns null if invalid. */
function mlDsa65SeedFromHex(hex: string): Uint8Array | null {
  if (!isHexString(hex) || hex.length !== ML_DSA_65_PRIVATE_KEY_PKCS8_BYTES * 2) return null;
  const der = Buffer.from(hex, "hex");
  if (!der.subarray(0, ML_DSA_65_PKCS8_PREFIX.length).equals(ML_DSA_65_PKCS8_PREFIX)) return null;
  return new Uint8Array(der.subarray(ML_DSA_65_PKCS8_PREFIX.length));
}

export function isRealMlDsa65PublicKey(hex: string | undefined): boolean {
  return !!hex && mlDsa65RawPublicKeyFromHex(hex) !== null;
}

export function isRealMlDsa65KeyPair(
  kp: Pick<HybridSigningKeyPair, "pqcPublicKeyHex" | "pqcSecretSeedHex"> | undefined
): boolean {
  if (!kp) return false;
  const rawPub = mlDsa65RawPublicKeyFromHex(kp.pqcPublicKeyHex);
  const seed = mlDsa65SeedFromHex(kp.pqcSecretSeedHex);
  if (!rawPub || !seed) return false;
  try {
    const derived = ml_dsa65.keygen(seed).publicKey;
    return constantTimeEqual(derived, rawPub);
  } catch {
    return false;
  }
}

export function generateHybridSigningKeyPair(
  suiteId: HybridSigningKeyPair["suiteId"] = "0x0001-ed25519-mldsa65"
): HybridSigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const classicalPublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const classicalPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const seed = randomBytes(32);
  const pqc = ml_dsa65.keygen(seed);
  const spkiDer = Buffer.concat([ML_DSA_65_SPKI_PREFIX, Buffer.from(pqc.publicKey)]);
  const pkcs8Der = Buffer.concat([ML_DSA_65_PKCS8_PREFIX, seed]);
  return {
    suiteId,
    classicalPublicKeyPem,
    classicalPrivateKeyPem,
    pqcPublicKeyHex: spkiDer.toString("hex"),
    pqcSecretSeedHex: pkcs8Der.toString("hex")
  };
}

function hybridTranscript(suiteId: string, pqcPublicKeyHex: string, msgBuf: Buffer): Buffer {
  return domainHash("ElysiumX2/HybridSig/v1", suiteId, pqcPublicKeyHex.toLowerCase(), msgBuf);
}

function pqcSignedMessage(transcript: Buffer, classicalSig: Buffer): Buffer {
  return domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig);
}

export function signHybrid(
  message: Buffer | Uint8Array | string,
  keyPair: HybridSigningKeyPair
): HybridSignatureEnvelope {
  const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  const seed = mlDsa65SeedFromHex(keyPair.pqcSecretSeedHex);
  const rawPub = mlDsa65RawPublicKeyFromHex(keyPair.pqcPublicKeyHex);
  if (!seed || !rawPub) {
    throw new Error("Hybrid signing key does not contain a real ML-DSA-65 private key (fail-closed)");
  }
  const derived = ml_dsa65.keygen(seed);
  if (!constantTimeEqual(derived.publicKey, rawPub)) {
    throw new Error("Hybrid signing key ML-DSA-65 private/public mismatch (fail-closed)");
  }
  const transcript = hybridTranscript(keyPair.suiteId, keyPair.pqcPublicKeyHex, msgBuf);
  const classicalSig = sign(null, transcript, keyPair.classicalPrivateKeyPem);
  const pqcSig = Buffer.from(ml_dsa65.sign(pqcSignedMessage(transcript, classicalSig), derived.secretKey));
  return {
    suiteId: keyPair.suiteId,
    classicalSigBase64: classicalSig.toString("base64"),
    pqcSignatureHex: pqcSig.toString("hex"),
    pqcPublicKeyHex: keyPair.pqcPublicKeyHex
  };
}

export function verifyHybrid(
  message: Buffer | Uint8Array | string,
  envelope: HybridSignatureEnvelope,
  classicalPublicKeyPem: string | KeyObject,
  expectedPqcPublicKeyHex: string
): boolean {
  try {
    if (!envelope || typeof envelope !== "object") return false;
    if (typeof envelope.pqcPublicKeyHex !== "string" || typeof envelope.pqcSignatureHex !== "string") return false;
    if (typeof envelope.classicalSigBase64 !== "string") return false;
    if (!isHexString(envelope.pqcPublicKeyHex) || !isHexString(expectedPqcPublicKeyHex)) return false;
    if (!constantTimeEqual(Buffer.from(envelope.pqcPublicKeyHex, "hex"), Buffer.from(expectedPqcPublicKeyHex, "hex"))) {
      return false;
    }
    const rawPub = mlDsa65RawPublicKeyFromHex(expectedPqcPublicKeyHex);
    if (!rawPub) return false;
    if (!isHexString(envelope.pqcSignatureHex) || envelope.pqcSignatureHex.length !== ML_DSA_65_SIGNATURE_BYTES * 2) {
      return false;
    }
    const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    const transcript = hybridTranscript(envelope.suiteId, expectedPqcPublicKeyHex, msgBuf);
    const classicalSig = Buffer.from(envelope.classicalSigBase64, "base64");
    if (classicalSig.length !== 64) return false;
    if (!verify(null, transcript, classicalPublicKeyPem, classicalSig)) return false;
    return ml_dsa65.verify(
      Buffer.from(envelope.pqcSignatureHex, "hex"),
      pqcSignedMessage(transcript, classicalSig),
      rawPub
    );
  } catch {
    return false;
  }
}
