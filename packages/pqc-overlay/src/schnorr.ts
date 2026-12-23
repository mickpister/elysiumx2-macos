import { concat, sha3, utf8 } from "./bytes.js";

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = P - 3n;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const P256_ORDER = N;
export const ZK_POK_LABEL = "ELYSIUMX2-ZK-POK-V2";

interface Point {
  x: bigint;
  y: bigint;
  inf?: boolean;
}

function mod(n: bigint, m = P): bigint {
  const r = n % m;
  return r >= 0n ? r : r + m;
}

function inv(n: bigint, m = P): bigint {
  let a = mod(n, m);
  let b = m;
  let x0 = 0n;
  let x1 = 1n;
  while (a !== 0n) {
    const q = b / a;
    [b, a] = [a, b - q * a];
    [x0, x1] = [x1, x0 - q * x1];
  }
  if (b !== 1n) throw new Error("not invertible");
  return mod(x0, m);
}

function add(p1: Point, p2: Point): Point {
  if (p1.inf) return p2;
  if (p2.inf) return p1;
  if (p1.x === p2.x && mod(p1.y + p2.y) === 0n) return { x: 0n, y: 0n, inf: true };
  const lambda =
    p1.x === p2.x && p1.y === p2.y
      ? mod((3n * p1.x * p1.x + A) * inv(2n * p1.y))
      : mod((p2.y - p1.y) * inv(p2.x - p1.x));
  const x = mod(lambda * lambda - p1.x - p2.x);
  const y = mod(lambda * (p1.x - x) - p1.y);
  return { x, y };
}

function mul(k: bigint, point: Point): Point {
  let n = mod(k, N);
  let acc: Point = { x: 0n, y: 0n, inf: true };
  let cur = point;
  while (n > 0n) {
    if (n & 1n) acc = add(acc, cur);
    cur = add(cur, cur);
    n >>= 1n;
  }
  return acc;
}

function onCurve(point: Point): boolean {
  if (point.inf) return false;
  const left = mod(point.y * point.y);
  const right = mod(point.x * point.x * point.x + A * point.x + B);
  return left === right;
}

function decodePoint(bytes: Uint8Array): Point {
  if (bytes.length === 33 && (bytes[0] === 2 || bytes[0] === 3)) {
    const x = BigInt("0x" + Buffer.from(bytes.subarray(1, 33)).toString("hex"));
    if (x >= P) throw new Error("invalid compressed P-256 point");
    const y2 = mod(x * x * x + A * x + B);
    let y = modPow(y2, (P + 1n) / 4n, P);
    if (mod(y * y) !== y2) throw new Error("invalid compressed P-256 point");
    const wantOdd = bytes[0] === 3;
    if ((y & 1n) === 1n !== wantOdd) y = mod(-y);
    const point = { x, y };
    if (!onCurve(point)) throw new Error("invalid compressed P-256 point");
    return point;
  }
  if (bytes.length !== 65 || bytes[0] !== 4) throw new Error("expected P-256 point");
  const x = BigInt("0x" + Buffer.from(bytes.subarray(1, 33)).toString("hex"));
  const y = BigInt("0x" + Buffer.from(bytes.subarray(33, 65)).toString("hex"));
  const point = { x, y };
  if (!onCurve(point)) throw new Error("invalid P-256 point");
  return point;
}

function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b, modulus);
    b = mod(b * b, modulus);
    e >>= 1n;
  }
  return result;
}

export function compressP256(point: Uint8Array): Uint8Array {
  const decoded = decodePoint(point);
  const out = new Uint8Array(33);
  out[0] = (decoded.y & 1n) === 1n ? 0x03 : 0x02;
  Buffer.from(decoded.x.toString(16).padStart(64, "0"), "hex").copy(out, 1);
  return out;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  return bytes.length ? BigInt("0x" + Buffer.from(bytes).toString("hex")) : 0n;
}

function encodePoint(point: Point): Uint8Array {
  if (point.inf) throw new Error("infinity");
  const out = new Uint8Array(65);
  out[0] = 4;
  Buffer.from(point.x.toString(16).padStart(64, "0"), "hex").copy(out, 1);
  Buffer.from(point.y.toString(16).padStart(64, "0"), "hex").copy(out, 33);
  return out;
}

function scalarFromHash(data: Uint8Array): bigint {
  return mod(BigInt("0x" + Buffer.from(sha3(data)).toString("hex")), N);
}

export function p256PublicFromSecret(secret: Uint8Array): Uint8Array {
  const d = mod(BigInt("0x" + Buffer.from(secret).toString("hex")), N);
  if (d === 0n) throw new Error("invalid child secret");
  return encodePoint(mul(d, { x: GX, y: GY }));
}

export function schnorrProve(secret: Uint8Array, childPk: Uint8Array, nonce: Uint8Array, kBytes: Uint8Array): { R: Uint8Array; s: Uint8Array } {
  const d = mod(BigInt("0x" + Buffer.from(secret).toString("hex")), N);
  const k = mod(BigInt("0x" + Buffer.from(kBytes).toString("hex")), N) || 1n;
  const R = encodePoint(mul(k, { x: GX, y: GY }));
  const c = scalarFromHash(Buffer.concat([Buffer.from(R), Buffer.from(childPk), Buffer.from(nonce)]));
  const s = mod(k + c * d, N);
  return { R, s: Buffer.from(s.toString(16).padStart(64, "0"), "hex") };
}

export function schnorrVerify(childPk: Uint8Array, nonce: Uint8Array, R: Uint8Array, sBytes: Uint8Array): boolean {
  try {
    const Pnt = decodePoint(childPk);
    const Rpt = decodePoint(R);
    const s = BigInt("0x" + Buffer.from(sBytes).toString("hex"));
    if (s <= 0n || s >= N) return false;
    const c = scalarFromHash(Buffer.concat([Buffer.from(R), Buffer.from(childPk), Buffer.from(nonce)]));
    const left = mul(s, { x: GX, y: GY });
    const right = add(Rpt, mul(c, Pnt));
    return !left.inf && !right.inf && left.x === right.x && left.y === right.y;
  } catch {
    return false;
  }
}

export function certbotZkChallengeScalar(
  rBytes: Uint8Array,
  yBytes: Uint8Array,
  pkTls: Uint8Array,
  challengeBytes: Uint8Array,
  sidBytes: Uint8Array,
  endpointContext?: Uint8Array,
): bigint {
  const parts = [rBytes, yBytes, pkTls, challengeBytes, sidBytes];
  if (endpointContext) parts.push(endpointContext);
  parts.push(utf8(ZK_POK_LABEL));
  return bytesToBigInt(sha3(concat(...parts))) % N;
}

export function certbotZkProve(
  secret: Uint8Array,
  pkTls: Uint8Array,
  challengeBytes: Uint8Array,
  sidBytes: Uint8Array,
  kBytes: Uint8Array,
): { rBytes: Uint8Array; yBytes: Uint8Array; sBytes: Uint8Array } {
  const d = mod(bytesToBigInt(secret), N);
  if (d === 0n) throw new Error("invalid child secret");
  const k = mod(bytesToBigInt(kBytes), N) || 1n;
  const rBytes = compressP256(encodePoint(mul(k, { x: GX, y: GY })));
  const yBytes = compressP256(encodePoint(mul(d, { x: GX, y: GY })));
  const e = certbotZkChallengeScalar(rBytes, yBytes, pkTls, challengeBytes, sidBytes);
  if (e === 0n) throw new Error("zero Fiat-Shamir scalar");
  const s = mod(k + e * d, N);
  return { rBytes, yBytes, sBytes: Buffer.from(s.toString(16).padStart(64, "0"), "hex") };
}

export function certbotZkVerify(
  rBytes: Uint8Array,
  yBytes: Uint8Array,
  sBytes: Uint8Array,
  pkTls: Uint8Array,
  challengeBytes: Uint8Array,
  sidBytes: Uint8Array,
  endpointContext?: Uint8Array,
): boolean {
  try {
    if (rBytes.length !== 33 || yBytes.length !== 33 || sBytes.length !== 32) return false;
    const s = bytesToBigInt(sBytes);
    if (s <= 0n || s >= N) return false;
    const e = certbotZkChallengeScalar(rBytes, yBytes, pkTls, challengeBytes, sidBytes, endpointContext);
    if (e === 0n) return false;
    const left = mul(s, { x: GX, y: GY });
    const right = add(decodePoint(rBytes), mul(e, decodePoint(yBytes)));
    return !left.inf && !right.inf && left.x === right.x && left.y === right.y;
  } catch {
    return false;
  }
}
