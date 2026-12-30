import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  scryptSync,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject
} from "node:crypto";

export const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i]!, i);
}

export function sha3_256(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha3-256").update(data).digest();
}

export function sha512(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha512").update(data).digest();
}

/** Double SHA-512: SHA-512(SHA-512(x)), 64 bytes (512 bits). */
export function sha512Squared(data: Buffer | Uint8Array | string): Buffer {
  return sha512(sha512(data));
}

export function blake2s256(data: Buffer | Uint8Array | string): Buffer {
  return createHash("blake2s256").update(data).digest();
}

export function blake2b512(data: Buffer | Uint8Array | string): Buffer {
  return createHash("blake2b512").update(data).digest();
}

// RFC 7693 BLAKE2b-256 (unkeyed, 32-byte digest) — pure 64-bit BigInt implementation
// because OpenSSL's Node crypto exposes blake2b512 (64-byte) and blake2s256 (32-byte)
// without variable outputLength on blake2b.
const BLAKE2B_IV: readonly bigint[] = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
];
const BLAKE2B_SIGMA: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
];
const MASK64 = 0xffffffffffffffffn;
function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}
function blake2bCompress(h: bigint[], block: Uint8Array, tLo: bigint, tHi: bigint, last: boolean): void {
  const v = new Array<bigint>(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i]!;
    v[i + 8] = BLAKE2B_IV[i]!;
  }
  v[12] = (v[12]! ^ tLo) & MASK64;
  v[13] = (v[13]! ^ tHi) & MASK64;
  if (last) v[14] = (~v[14]!) & MASK64;

  const m = new Array<bigint>(16);
  const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
  for (let i = 0; i < 16; i++) {
    m[i] = view.getBigUint64(i * 8, true);
  }
  const G = (a: number, b: number, c: number, d: number, x: bigint, y: bigint) => {
    v[a] = (v[a]! + v[b]! + x) & MASK64;
    v[d] = rotr64(v[d]! ^ v[a]!, 32n);
    v[c] = (v[c]! + v[d]!) & MASK64;
    v[b] = rotr64(v[b]! ^ v[c]!, 24n);
    v[a] = (v[a]! + v[b]! + y) & MASK64;
    v[d] = rotr64(v[d]! ^ v[a]!, 16n);
    v[c] = (v[c]! + v[d]!) & MASK64;
    v[b] = rotr64(v[b]! ^ v[c]!, 63n);
  };
  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r]!;
    G(0, 4, 8, 12, m[s[0]!]!, m[s[1]!]!);
    G(1, 5, 9, 13, m[s[2]!]!, m[s[3]!]!);
    G(2, 6, 10, 14, m[s[4]!]!, m[s[5]!]!);
    G(3, 7, 11, 15, m[s[6]!]!, m[s[7]!]!);
    G(0, 5, 10, 15, m[s[8]!]!, m[s[9]!]!);
    G(1, 6, 11, 12, m[s[10]!]!, m[s[11]!]!);
    G(2, 7, 8, 13, m[s[12]!]!, m[s[13]!]!);
    G(3, 4, 9, 14, m[s[14]!]!, m[s[15]!]!);
  }
  for (let i = 0; i < 8; i++) {
    h[i] = (h[i]! ^ v[i]! ^ v[i + 8]!) & MASK64;
  }
}

export function blake2b256(data: Buffer | Uint8Array | string): Buffer {
  const input = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);
  const h = [...BLAKE2B_IV];
  // Parameter block: fanout=1, depth=1, digest_length=32 => 0x01010020
  h[0] = (h[0]! ^ 0x0000000001010020n) & MASK64;

  const block = new Uint8Array(128);
  let offset = 0;
  let total = 0n;
  while (input.length - offset > 128) {
    block.set(input.subarray(offset, offset + 128));
    offset += 128;
    total += 128n;
    blake2bCompress(h, block, total & MASK64, total >> 64n, false);
  }
  block.fill(0);
  const rem = input.length - offset;
  if (rem > 0) block.set(input.subarray(offset));
  total += BigInt(rem);
  blake2bCompress(h, block, total & MASK64, total >> 64n, true);

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(h[i]!, i * 8);
  }
  return out;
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
  const prk = createHmac("sha3-256", salt).update(ikm).digest();
  const info = Buffer.concat([
    lp16(tag),
    typeof context === "string" ? Buffer.from(context, "utf8") : Buffer.from(context)
  ]);

  const blocks: Buffer[] = [];
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(blocks).length < length) {
    if (counter > 255) {
      throw new RangeError("HKDF-SHA3-256 output length exceeded");
    }
    prev = createHmac("sha3-256", prk)
      .update(Buffer.concat([prev, info, Buffer.from([counter])]))
      .digest();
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
 * The classical Ed25519 signature and a real ML-DSA-65 signature are computed over the same
 * domain-separated transcript; verification requires BOTH signatures to verify (fail-closed).
 *
 * Key encoding (kept in the existing field names for on-disk compatibility):
 *  - pqcPublicKeyHex:    hex of the ML-DSA-65 public key SPKI DER (1974 bytes)
 *  - pqcSecretSeedHex:   hex of the ML-DSA-65 private key PKCS#8 DER (54 bytes)
 * Legacy identities whose pqc fields are public hash commitments (not real ML-DSA-65 keys)
 * cannot sign or verify and are rejected fail-closed.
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
  /** Real ML-DSA-65 signature (3309 bytes) over the hybrid transcript, hex encoded. */
  pqcSignatureHex: string;
  pqcPublicKeyHex: string;
}

export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_DSA_65_PUBLIC_KEY_SPKI_BYTES = 1974;

const mlDsaPublicKeyCache = new Map<string, KeyObject | null>();
const mlDsaPrivateKeyCache = new Map<string, KeyObject | null>();

function isHexString(s: unknown): s is string {
  return typeof s === "string" && s.length > 0 && s.length % 2 === 0 && /^[0-9a-f]+$/i.test(s);
}

/** Parse a real ML-DSA-65 public key from SPKI DER hex; returns null for anything else. */
export function mlDsa65PublicKeyFromHex(hex: string): KeyObject | null {
  if (!isHexString(hex) || hex.length !== ML_DSA_65_PUBLIC_KEY_SPKI_BYTES * 2) return null;
  const key = hex.toLowerCase();
  if (mlDsaPublicKeyCache.has(key)) return mlDsaPublicKeyCache.get(key) ?? null;
  let parsed: KeyObject | null = null;
  try {
    const k = createPublicKey({ key: Buffer.from(key, "hex"), format: "der", type: "spki" });
    if ((k.asymmetricKeyType as string | undefined) === "ml-dsa-65") parsed = k;
  } catch {
    parsed = null;
  }
  if (mlDsaPublicKeyCache.size > 4096) mlDsaPublicKeyCache.clear();
  mlDsaPublicKeyCache.set(key, parsed);
  return parsed;
}

function mlDsa65PrivateKeyFromHex(hex: string): KeyObject | null {
  if (!isHexString(hex)) return null;
  const key = hex.toLowerCase();
  if (mlDsaPrivateKeyCache.has(key)) return mlDsaPrivateKeyCache.get(key) ?? null;
  let parsed: KeyObject | null = null;
  try {
    const k = createPrivateKey({ key: Buffer.from(key, "hex"), format: "der", type: "pkcs8" });
    if ((k.asymmetricKeyType as string | undefined) === "ml-dsa-65") parsed = k;
  } catch {
    parsed = null;
  }
  if (mlDsaPrivateKeyCache.size > 1024) mlDsaPrivateKeyCache.clear();
  mlDsaPrivateKeyCache.set(key, parsed);
  return parsed;
}

export function isRealMlDsa65PublicKey(hex: string | undefined): boolean {
  return !!hex && mlDsa65PublicKeyFromHex(hex) !== null;
}

export function isRealMlDsa65KeyPair(
  kp: Pick<HybridSigningKeyPair, "pqcPublicKeyHex" | "pqcSecretSeedHex"> | undefined
): boolean {
  if (!kp || !isRealMlDsa65PublicKey(kp.pqcPublicKeyHex)) return false;
  const priv = mlDsa65PrivateKeyFromHex(kp.pqcSecretSeedHex);
  if (!priv) return false;
  try {
    // Confirm the private key matches the declared public key.
    const derived = createPublicKey(priv).export({ type: "spki", format: "der" }).toString("hex");
    return constantTimeEqual(Buffer.from(derived, "hex"), Buffer.from(kp.pqcPublicKeyHex, "hex"));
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
  const pqc = (generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject })("ml-dsa-65");
  return {
    suiteId,
    classicalPublicKeyPem,
    classicalPrivateKeyPem,
    pqcPublicKeyHex: pqc.publicKey.export({ type: "spki", format: "der" }).toString("hex"),
    pqcSecretSeedHex: pqc.privateKey.export({ type: "pkcs8", format: "der" }).toString("hex")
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
  const pqcPrivate = mlDsa65PrivateKeyFromHex(keyPair.pqcSecretSeedHex);
  if (!pqcPrivate || !isRealMlDsa65KeyPair(keyPair)) {
    throw new Error("Hybrid signing key does not contain a real ML-DSA-65 private key (fail-closed)");
  }
  const transcript = hybridTranscript(keyPair.suiteId, keyPair.pqcPublicKeyHex, msgBuf);
  const classicalSig = sign(null, transcript, keyPair.classicalPrivateKeyPem);
  const pqcSig = sign(null, pqcSignedMessage(transcript, classicalSig), pqcPrivate);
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
    const pqcPublic = mlDsa65PublicKeyFromHex(expectedPqcPublicKeyHex);
    if (!pqcPublic) return false;
    if (!isHexString(envelope.pqcSignatureHex) || envelope.pqcSignatureHex.length !== ML_DSA_65_SIGNATURE_BYTES * 2) return false;
    const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    const transcript = hybridTranscript(envelope.suiteId, expectedPqcPublicKeyHex, msgBuf);
    const classicalSig = Buffer.from(envelope.classicalSigBase64, "base64");
    if (classicalSig.length !== 64) return false;
    if (!verify(null, transcript, classicalPublicKeyPem, classicalSig)) return false;
    return verify(null, pqcSignedMessage(transcript, classicalSig), pqcPublic, Buffer.from(envelope.pqcSignatureHex, "hex"));
  } catch {
    return false;
  }
}
