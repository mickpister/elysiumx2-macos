/** NIST MD6 submission, digest length 128, r = 72, L = 64. */

const MASK = 0xffffffffffffffffn;
const Q: bigint[] = [
  0x7311c2812425cfa0n, 0x6432286434aac8e7n, 0xb60450e9ef68b7c1n, 0xe8fb23908d9f06f1n,
  0xdd2e76cba691e5bfn, 0x0cd0d63b2c30bc41n, 0x1f8ccf6823058f8an, 0x54e5ed5b88e3775dn,
  0x4ad12aae0a6d6031n, 0x3e7f16bb88222e0dn, 0x8af8671d3fb50c2cn, 0x995ad1178bd25c31n,
  0xc878c1dd04c4b633n, 0x3b72066c7a1552acn, 0x0d6f3522631effcbn,
];
const RS = [10, 5, 13, 10, 11, 12, 2, 7, 14, 15, 7, 13, 11, 7, 6, 12];
const LS = [11, 24, 9, 16, 15, 9, 27, 15, 6, 2, 29, 8, 15, 5, 31, 9];
const S0 = 0x0123456789abcdefn;
const SMASK = 0x7311c2812425cfa0n;
const N = 89;
const C = 16;
const B = 64;
const R = 72;
const L = 64;
const D = 128;
const MAX_LEVEL = 29;

function u64(x: bigint): bigint {
  return x & MASK;
}

function compress(block: bigint[], ell: number, index: number, z: number, padBits: number): bigint[] {
  const node = (BigInt(ell) << 56n) | BigInt(index);
  const control =
    (BigInt(R) << 48n) |
    (BigInt(L) << 40n) |
    (BigInt(z) << 36n) |
    (BigInt(padBits) << 20n) |
    BigInt(D);
  const A = new Array<bigint>(R * C + N);
  for (let j = 0; j < 15; j++) A[j] = Q[j];
  for (let j = 0; j < 8; j++) A[15 + j] = 0n;
  A[23] = node;
  A[24] = control;
  for (let j = 0; j < 64; j++) A[25 + j] = block[j];

  let S = S0;
  let i = N;
  for (let j = 0; j < R * C; j += C) {
    for (let step = 0; step < 16; step++) {
      let x = S;
      x ^= A[i + step - 89];
      x ^= A[i + step - 17];
      x ^= A[i + step - 18] & A[i + step - 21];
      x ^= A[i + step - 31] & A[i + step - 67];
      x = u64(x);
      x ^= x >> BigInt(RS[step]);
      A[i + step] = u64(x ^ u64(x << BigInt(LS[step])));
    }
    S = u64((S << 1n) ^ (S >> 63n) ^ (S & SMASK));
    i += 16;
  }
  const out = new Array<bigint>(C);
  const base = (R - 1) * C + N;
  for (let j = 0; j < C; j++) out[j] = A[base + j];
  return out;
}

function loadLeaf(bytes: Uint8Array, offset: number, length: number): bigint[] {
  const block = new Array<bigint>(B).fill(0n);
  for (let i = 0; i < length; i++) {
    const word = i >> 3;
    const shift = BigInt(56 - (i & 7) * 8);
    block[word] |= BigInt(bytes[offset + i]) << shift;
  }
  return block;
}

class Md6State {
  bits = new Array<number>(MAX_LEVEL).fill(0);
  index = new Array<number>(MAX_LEVEL).fill(0);
  blocks: bigint[][] = Array.from({ length: MAX_LEVEL }, () => new Array<bigint>(B).fill(0n));
  top = 1;
  hash = new Array<bigint>(C).fill(0n);

  appendLeaf(bytes: Uint8Array): void {
    let offset = 0;
    while (offset < bytes.length) {
      const room = B * 64 - this.bits[1];
      const take = Math.min(bytes.length - offset, room >> 3);
      const start = this.bits[1] >> 3;
      for (let i = 0; i < take; i++) {
        const pos = start + i;
        const shift = BigInt(56 - (pos & 7) * 8);
        this.blocks[1][pos >> 3] |= BigInt(bytes[offset + i]) << shift;
      }
      offset += take;
      this.bits[1] += take * 8;
      if (this.bits[1] === B * 64 && offset < bytes.length) this.process(1, false);
    }
  }

  process(ell: number, final: boolean): void {
    if (!final) {
      if (this.bits[ell] < B * 64) return;
    } else if (ell === this.top) {
      if (ell === L + 1) {
        if (this.bits[ell] === C * 64 && this.index[ell] > 0) return;
      } else if (ell > 1 && this.bits[ell] === C * 64) {
        return;
      }
    }

    const z = final && ell === this.top ? 1 : 0;
    const pad = B * 64 - this.bits[ell];
    const compressed = compress(this.blocks[ell], ell, this.index[ell], z, pad);
    this.bits[ell] = 0;
    this.index[ell] += 1;
    this.blocks[ell] = new Array<bigint>(B).fill(0n);
    if (z === 1) {
      this.hash = compressed;
      return;
    }
    const next = Math.min(ell + 1, L + 1);
    if (next === L + 1 && this.index[next] === 0 && this.bits[next] === 0) this.bits[next] = C * 64;
    const dest = this.bits[next] >> 3;
    for (let j = 0; j < C; j++) {
      const word = (dest >> 3) + j;
      // Chaining words are stored in native little-endian byte order and are
      // not byte-reversed above the leaf level. Keep the numeric word.
      this.blocks[next][word] = compressed[j];
    }
    this.bits[next] += C * 64;
    if (next > this.top) this.top = next;
    this.process(next, final);
  }

  finish(): Uint8Array {
    let ell = 1;
    if (this.top !== 1) {
      ell = 1;
      while (ell <= this.top && this.bits[ell] === 0) ell++;
    }
    this.process(ell, true);
    const raw = new Uint8Array(C * 8);
    for (let j = 0; j < C; j++) {
      let word = this.hash[j];
      for (let b = 7; b >= 0; b--) {
        raw[j * 8 + b] = Number(word & 0xffn);
        word >>= 8n;
      }
    }
    return raw.slice(raw.length - D / 8);
  }
}

/** MD6-128 of a byte string. Returns the 16-byte digest. */
export function md6_128(data: Uint8Array): Uint8Array {
  const state = new Md6State();
  state.appendLeaf(data);
  return state.finish();
}

export function md6_128_hex(data: Uint8Array): string {
  return Buffer.from(md6_128(data)).toString("hex");
}
