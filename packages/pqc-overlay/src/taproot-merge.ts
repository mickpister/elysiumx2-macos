import crypto from "node:crypto";
import { expandIpv6, normalizeIp } from "./cert-firewall.js";

export const TAPROOT_MERGE_SCHEME = "ELYSIUMX2-MERGE-V1";
export const TAPROOT_MERGE_CURVE = "secp384r1";

// NIST P-384 (secp384r1) domain parameters
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn;
const A = P - 3n;
const B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;
const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
const GX = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n;
const GY = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn;

// ASN.1 SPKI prefix for uncompressed secp384r1 public key (23 bytes)
const P384_SPKI_PREFIX = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex");

interface Point {
  x: bigint;
  y: bigint;
}

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a: bigint, m: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("modular inverse does not exist");
  return t < 0n ? t + m : t;
}

function isOnP384(pt: Point): boolean {
  if (pt.x < 0n || pt.x >= P || pt.y < 0n || pt.y >= P) return false;
  const lhs = mod(pt.y * pt.y, P);
  const rhs = mod(mod(pt.x * pt.x, P) * pt.x + A * pt.x + B, P);
  return lhs === rhs;
}

function pointDouble(p1: Point | null): Point | null {
  if (!p1 || p1.y === 0n) return null;
  const num = mod(3n * p1.x * p1.x + A, P);
  const den = modInv(mod(2n * p1.y, P), P);
  const lam = mod(num * den, P);
  const x3 = mod(lam * lam - 2n * p1.x, P);
  const y3 = mod(lam * (p1.x - x3) - p1.y, P);
  return { x: x3, y: y3 };
}

function pointAdd(p1: Point | null, p2: Point | null): Point | null {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, P) === 0n) return null;
    return pointDouble(p1);
  }
  const num = mod(p2.y - p1.y, P);
  const den = modInv(mod(p2.x - p1.x, P), P);
  const lam = mod(num * den, P);
  const x3 = mod(lam * lam - p1.x - p2.x, P);
  const y3 = mod(lam * (p1.x - x3) - p1.y, P);
  return { x: x3, y: y3 };
}

function scalarMul(k: bigint, pt: Point): Point | null {
  let scalar = mod(k, N);
  let res: Point | null = null;
  let addend: Point | null = pt;
  while (scalar > 0n) {
    if ((scalar & 1n) === 1n) res = pointAdd(res, addend);
    addend = pointDouble(addend);
    scalar >>= 1n;
  }
  return res;
}

function parseUncompressedPoint(hexStr: string): Point | null {
  const clean = hexStr.trim().toLowerCase();
  if (!/^04[0-9a-f]{192}$/.test(clean)) return null;
  const x = BigInt("0x" + clean.slice(2, 98));
  const y = BigInt("0x" + clean.slice(98, 194));
  const pt = { x, y };
  return isOnP384(pt) ? pt : null;
}

function encodeUncompressedPoint(pt: Point): string {
  return "04" + pt.x.toString(16).padStart(96, "0") + pt.y.toString(16).padStart(96, "0");
}

export function extractP384UncompressedFromSpki(pkTls: Uint8Array): string | null {
  const buf = Buffer.from(pkTls);
  if (buf.length === 120 && buf.subarray(0, 23).equals(P384_SPKI_PREFIX) && buf[23] === 0x04) {
    return buf.subarray(23).toString("hex").toLowerCase();
  }
  return null;
}

export interface TaprootMergeMetadata {
  scheme: string;
  curve: string;
  base_public_key_q0_hex: string;
  merged_public_key_q_hex: string;
  bound_domain?: string;
  bound_ipv4?: string;
  bound_ipv6?: string;
  bound_port?: number | string;
  pqc_mldsa65_pub_sha256?: string;
  pqc_mlkem768_pub_sha256?: string;
  tweak_sha384_hex?: string;
  base_private_key_burned?: boolean;
  created_at?: string;
}

export interface TaprootMergeObserved {
  domain: string;
  ipv4?: string;
  ipv6?: string;
  port: number | string;
  pqcMldsa65PubSha256: string;
  pqcMlkem768PubSha256: string;
  liveLeafPubKeyHex: string;
}

export interface TaprootMergeResult {
  valid: boolean;
  reason: string | null;
  computedMergedHex?: string;
  tweakHex?: string;
}

function canonicalIpv6ForTranscript(ipv6?: string): string {
  const trimmed = (ipv6 || "").trim();
  if (!trimmed) return "";
  return expandIpv6(normalizeIp(trimmed)) ?? trimmed.toLowerCase();
}

export function buildTaprootTranscript(q0Hex: string, observed: TaprootMergeObserved): string {
  const domain = observed.domain.trim().replace(/\.$/, "").toLowerCase();
  const ipv4 = (observed.ipv4 || "").trim();
  const ipv6 = canonicalIpv6ForTranscript(observed.ipv6);
  const port = String(observed.port).trim();
  const dsaHash = observed.pqcMldsa65PubSha256.trim().toLowerCase();
  const kemHash = observed.pqcMlkem768PubSha256.trim().toLowerCase();
  return [
    TAPROOT_MERGE_SCHEME,
    q0Hex.trim().toLowerCase(),
    domain,
    ipv4,
    ipv6,
    port,
    dsaHash,
    kemHash,
  ].join("|");
}

const CURVE_FAIL_REASON =
  "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)";

export function verifyTaprootMerge(
  meta: TaprootMergeMetadata | null | undefined,
  observed: TaprootMergeObserved,
): TaprootMergeResult {
  if (!meta) {
    return { valid: false, reason: "no taproot_merge metadata" };
  }
  if (meta.scheme !== TAPROOT_MERGE_SCHEME || meta.curve !== TAPROOT_MERGE_CURVE) {
    return { valid: false, reason: "unsupported taproot_merge scheme or curve" };
  }
  const q0 = parseUncompressedPoint(meta.base_public_key_q0_hex || "");
  if (!q0) {
    return { valid: false, reason: "invalid base_public_key_q0_hex on secp384r1" };
  }
  const liveHex = (observed.liveLeafPubKeyHex || "").trim().toLowerCase();
  const qLive = parseUncompressedPoint(liveHex);
  if (!qLive) {
    return { valid: false, reason: "invalid live TLS leaf public key on secp384r1" };
  }
  const transcript = buildTaprootTranscript(meta.base_public_key_q0_hex, observed);
  const digest = crypto.createHash("sha384").update(transcript, "utf8").digest();
  const tweakHex = digest.toString("hex");
  const t = mod(BigInt("0x" + tweakHex), N);
  if (t === 0n) {
    return { valid: false, reason: "degenerate zero tweak" };
  }
  const tG = scalarMul(t, { x: GX, y: GY });
  const qExpected = pointAdd(q0, tG);
  if (!qExpected) {
    return { valid: false, reason: CURVE_FAIL_REASON };
  }
  const computedMergedHex = encodeUncompressedPoint(qExpected);
  const declaredMergedHex = (meta.merged_public_key_q_hex || "").trim().toLowerCase();
  if (computedMergedHex !== liveHex || (declaredMergedHex && computedMergedHex !== declaredMergedHex)) {
    return { valid: false, reason: CURVE_FAIL_REASON, computedMergedHex, tweakHex };
  }
  return { valid: true, reason: null, computedMergedHex, tweakHex };
}
