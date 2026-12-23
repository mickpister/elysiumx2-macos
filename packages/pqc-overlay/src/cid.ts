import { createHash } from "node:crypto";

const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

export function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

export function base32Encode(data: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text: string): Uint8Array | null {
  const clean = text.toLowerCase().replace(/=+$/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

/** CIDv1, raw codec 0x55, SHA-256 multihash 0x12 0x20, lowercase base32 with multibase prefix b. */
export function cidV1RawSha256(content: Uint8Array): string {
  const digest = sha256(content);
  const bytes = new Uint8Array(4 + digest.length);
  bytes[0] = 0x01;
  bytes[1] = 0x55;
  bytes[2] = 0x12;
  bytes[3] = 0x20;
  bytes.set(digest, 4);
  return `b${base32Encode(bytes)}`;
}

export function cidMatchesContent(cid: string, content: Uint8Array): boolean {
  if (cid.length !== 59 || !/^b[a-z2-7]{58}$/.test(cid)) return false;
  const decoded = base32Decode(cid.slice(1));
  if (!decoded || decoded.length !== 36) return false;
  if (decoded[0] !== 0x01 || decoded[1] !== 0x55 || decoded[2] !== 0x12 || decoded[3] !== 0x20) return false;
  return cidV1RawSha256(content) === cid;
}
