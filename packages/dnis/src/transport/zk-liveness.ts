function sha3_512(data: Buffer): Buffer {
  return createHash("sha3-512").update(data).digest();
}

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes
} from "node:crypto";
import { GENESIS_ANCHOR_HEX } from "../crypto/genesis.js";
import { normalizeCanonicalNodeAddress } from "../crypto/address-parser.js";

/**
 * Zero-Knowledge Liveness Proof (epoch-bound Schnorr / Fiat-Shamir sigma proof over Ed25519 + SHA3-512).
 *
 * Statement: "the prover currently holds the Ed25519 private witness x whose public key A = xB is
 * committed by this node's identity, and it is live inside epoch e".
 * The proof is bound to (epoch, GENESIS_ANCHOR_HEX, node public commitment, canonical DNIS address)
 * through the Fiat-Shamir challenge, so it cannot be replayed across epochs or nodes and reveals
 * neither the private witness nor any network address.
 */

export const ZK_LIVENESS_EPOCH_MS = 60_000;
export const ZK_LIVENESS_SCHEME = "schnorr-ed25519-sha3-512/zk-liveness-v1" as const;

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = mod(-121665n * modInv(121666n));

function mod(a: bigint, m: bigint = P): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a: bigint): bigint {
  return modPow(a, P - 2n, P);
}

interface Point {
  x: bigint;
  y: bigint;
}

const IDENTITY: Point = { x: 0n, y: 1n };

function pointAdd(p1: Point, p2: Point): Point {
  const x1 = p1.x;
  const y1 = p1.y;
  const x2 = p2.x;
  const y2 = p2.y;
  const t = mod(D * x1 * x2 * y1 * y2);
  const x3 = mod((x1 * y2 + x2 * y1) * modInv(1n + t));
  const y3 = mod((y1 * y2 + x1 * x2) * modInv(1n - t));
  return { x: x3, y: y3 };
}

function scalarMult(scalar: bigint, point: Point): Point {
  let result = IDENTITY;
  let addend = point;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

function recoverX(y: bigint, sign: bigint): bigint | null {
  if (y >= P) return null;
  const x2 = mod((y * y - 1n) * modInv(D * y * y + 1n));
  if (x2 === 0n) return sign === 1n ? null : 0n;
  let x = modPow(x2, (P + 3n) / 8n, P);
  if (mod(x * x - x2) !== 0n) {
    x = mod(x * modPow(2n, (P - 1n) / 4n, P));
  }
  if (mod(x * x - x2) !== 0n) return null;
  if ((x & 1n) !== sign) x = P - x;
  return x;
}

const BASE_Y = mod(4n * modInv(5n));
const BASE_X = recoverX(BASE_Y, 0n)!;
const BASE: Point = { x: BASE_X, y: BASE_Y };

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let r = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    r = (r << 8n) | BigInt(bytes[i]!);
  }
  return r;
}

function bigIntToBytesLE(n: bigint, length: number): Buffer {
  const out = Buffer.alloc(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function encodePoint(p: Point): Buffer {
  const out = bigIntToBytesLE(p.y, 32);
  if ((p.x & 1n) === 1n) out[31] = out[31]! | 0x80;
  return out;
}

function decodePoint(bytes: Buffer): Point | null {
  if (bytes.length !== 32) return null;
  const copy = Buffer.from(bytes);
  const sign = BigInt((copy[31]! & 0x80) >> 7);
  copy[31] = copy[31]! & 0x7f;
  const y = bytesToBigIntLE(copy);
  const x = recoverX(y, sign);
  if (x === null) return null;
  return { x, y };
}

function pointsEqual(a: Point, b: Point): boolean {
  return a.x === b.x && a.y === b.y;
}

function sha512BigIntLE(...parts: Buffer[]): bigint {
  // Ed25519 uses SHA-512 internally for clamping; SHA3-512 is used for the Fiat-Shamir challenge.
  const { createHash } = requireCrypto();
  return bytesToBigIntLE(createHash("sha512").update(Buffer.concat(parts)).digest());
}

function requireCrypto(): { createHash: typeof createHash } {
  return { createHash };
}

function rawPublicKey(publicKeyPem: string): Buffer {
  const der = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return Buffer.from(der.subarray(der.length - 32));
}

function rawSeed(privateKeyPem: string): Buffer {
  const der = createPrivateKey(privateKeyPem).export({ type: "pkcs8", format: "der" });
  return Buffer.from(der.subarray(der.length - 32));
}

function deriveScalar(seed: Buffer): { scalar: bigint; prefix: Buffer } {
  const h = createHash("sha512").update(seed).digest();
  const a = Buffer.from(h.subarray(0, 32));
  a[0] = a[0]! & 248;
  a[31] = a[31]! & 63;
  a[31] = a[31]! | 64;
  return { scalar: bytesToBigIntLE(a), prefix: Buffer.from(h.subarray(32)) };
}

export function currentZkEpoch(nowMs = Date.now()): number {
  return Math.floor(nowMs / ZK_LIVENESS_EPOCH_MS);
}

export interface ZkLivenessProof {
  scheme: typeof ZK_LIVENESS_SCHEME;
  epoch: number;
  /** SHA3-512 public commitment to the node identity public keys. */
  commitmentHex: string;
  canonicalAddress: string;
  genesisAnchorHex: string;
  /** Compressed commitment point R (hex). */
  rHex: string;
  /** Scalar response s (hex, little-endian). */
  sHex: string;
  issuedAt: number;
  expiresAt: number;
}

export function zkNodeCommitmentHex(classicalPublicKeyPem: string, pqcPublicKeyHex: string): string {
  return sha3_512(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/ZkLiveness/Commitment/v1", "utf8"),
      rawPublicKey(classicalPublicKeyPem),
      Buffer.from(pqcPublicKeyHex, "hex")
    ])
  ).toString("hex");
}

function challenge(
  rEnc: Buffer,
  aEnc: Buffer,
  epoch: number,
  commitmentHex: string,
  canonicalAddress: string
): bigint {
  const h = sha3_512(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/ZkLiveness/Challenge/v1", "utf8"),
      rEnc,
      aEnc,
      Buffer.from(String(epoch), "utf8"),
      Buffer.from(GENESIS_ANCHOR_HEX, "hex"),
      Buffer.from(commitmentHex, "hex"),
      Buffer.from(normalizeCanonicalNodeAddress(canonicalAddress) ?? canonicalAddress, "utf8")
    ])
  );
  return mod(bytesToBigIntLE(h), L);
}

export function createZkLivenessProof(params: {
  classicalPublicKeyPem: string;
  classicalPrivateKeyPem: string;
  pqcPublicKeyHex: string;
  canonicalAddress: string;
  nowMs?: number;
}): ZkLivenessProof {
  const nowMs = params.nowMs ?? Date.now();
  const epoch = currentZkEpoch(nowMs);
  const seed = rawSeed(params.classicalPrivateKeyPem);
  const { scalar, prefix } = deriveScalar(seed);
  const aEnc = rawPublicKey(params.classicalPublicKeyPem);
  const commitmentHex = zkNodeCommitmentHex(params.classicalPublicKeyPem, params.pqcPublicKeyHex);
  const nonceMaterial = sha3_512(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/ZkLiveness/Nonce/v1", "utf8"),
      prefix,
      randomBytes(32),
      Buffer.from(String(epoch), "utf8"),
      Buffer.from(normalizeCanonicalNodeAddress(params.canonicalAddress) ?? params.canonicalAddress, "utf8")
    ])
  );
  const k = mod(bytesToBigIntLE(nonceMaterial), L);
  const rEnc = encodePoint(scalarMult(k, BASE));
  const c = challenge(rEnc, aEnc, epoch, commitmentHex, params.canonicalAddress);
  const s = mod(k + c * scalar, L);
  return {
    scheme: ZK_LIVENESS_SCHEME,
    epoch,
    commitmentHex,
    canonicalAddress: params.canonicalAddress,
    genesisAnchorHex: GENESIS_ANCHOR_HEX,
    rHex: rEnc.toString("hex"),
    sHex: bigIntToBytesLE(s, 32).toString("hex"),
    issuedAt: nowMs,
    expiresAt: (epoch + 2) * ZK_LIVENESS_EPOCH_MS
  };
}


function isSmallOrderPoint(p: Point): boolean {
  if (pointsEqual(p, IDENTITY)) return true;
  const eight = scalarMult(8n, p);
  return pointsEqual(eight, IDENTITY);
}

/** Reject identity, small-order, and otherwise invalid Ed25519 public keys (canonical encoding required). */
export function isStrongEd25519PublicKey(classicalPublicKeyPem: string): boolean {
  try {
    const enc = rawPublicKey(classicalPublicKeyPem);
    if (enc.length !== 32) return false;
    const pt = decodePoint(enc);
    if (!pt) return false;
    if (!encodePoint(pt).equals(enc)) return false;
    if (isSmallOrderPoint(pt)) return false;
    return pointsEqual(scalarMult(L, pt), IDENTITY);
  } catch {
    return false;
  }
}

export function verifyZkLivenessProof(
  proof: ZkLivenessProof | undefined | null,
  classicalPublicKeyPem: string,
  pqcPublicKeyHex: string,
  canonicalAddress: string,
  nowMs = Date.now()
): boolean {
  try {
    if (!proof || proof.scheme !== ZK_LIVENESS_SCHEME) return false;
    if (proof.genesisAnchorHex !== GENESIS_ANCHOR_HEX) return false;
    if ((normalizeCanonicalNodeAddress(proof.canonicalAddress) ?? proof.canonicalAddress) !== (normalizeCanonicalNodeAddress(canonicalAddress) ?? canonicalAddress)) return false;
    const epochNow = currentZkEpoch(nowMs);
    // Accept current epoch and the immediately preceding epoch (clock skew / epoch boundary).
    if (proof.epoch !== epochNow && proof.epoch !== epochNow - 1) return false;
    if (proof.expiresAt < nowMs) return false;
    if (proof.commitmentHex !== zkNodeCommitmentHex(classicalPublicKeyPem, pqcPublicKeyHex)) return false;
    const aEnc = rawPublicKey(classicalPublicKeyPem);
    const A = decodePoint(aEnc);
    const rEnc = Buffer.from(proof.rHex, "hex");
    const R = decodePoint(rEnc);
    if (!A || !R) return false;
    // Reject identity / small-order / non-canonical keys and commitments before the Schnorr equation.
    if (!encodePoint(A).equals(aEnc) || !encodePoint(R).equals(rEnc)) return false;
    if (isSmallOrderPoint(A) || isSmallOrderPoint(R)) return false;
    if (!pointsEqual(scalarMult(L, A), IDENTITY)) return false;
    const sBytes = Buffer.from(proof.sHex, "hex");
    if (sBytes.length !== 32) return false;
    const s = bytesToBigIntLE(sBytes);
    if (s >= L) return false;
    if (s === 0n) return false;
    const c = challenge(rEnc, aEnc, proof.epoch, proof.commitmentHex, proof.canonicalAddress);
    const lhs = scalarMult(s, BASE);
    const rhs = pointAdd(R, scalarMult(c, A));
    return pointsEqual(lhs, rhs);
  } catch {
    return false;
  }
}

