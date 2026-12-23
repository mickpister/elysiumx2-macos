import { createHash } from "node:crypto";
import { md6_128_hex } from "./md6.js";

/** Split pepper fragments. The live pepper is their bytewise XOR. */
const SPLIT_A = Uint8Array.from([
  0x9c, 0x14, 0x7a, 0xe1, 0x03, 0xb8, 0x55, 0x2d, 0x6f, 0xc0, 0x91, 0x48, 0xda, 0x27, 0xbe, 0x73,
  0x0e, 0xf4, 0x39, 0x86, 0x5b, 0xa2, 0x1d, 0xc7, 0x68, 0x30, 0xef, 0x94, 0x4a, 0xd1, 0x07, 0xbc,
]);
const SPLIT_B = Uint8Array.from([
  0x51, 0xaa, 0x0c, 0x37, 0xe8, 0x6d, 0x92, 0xf0, 0x1b, 0x74, 0xc5, 0x29, 0x83, 0xde, 0x46, 0x0f,
  0xb3, 0x58, 0xe2, 0x1a, 0x97, 0x40, 0xcd, 0x65, 0x2e, 0xf9, 0x14, 0x8b, 0x70, 0x36, 0xa9, 0x5d,
]);
const SPLIT_C = Uint8Array.from([
  0x2f, 0x63, 0xd8, 0x04, 0xbb, 0x19, 0x7e, 0xc4, 0x80, 0x3a, 0x56, 0xed, 0x11, 0x98, 0x4c, 0xa7,
  0x75, 0x0b, 0xe6, 0x32, 0xc9, 0x5f, 0x18, 0x84, 0xd0, 0x47, 0x9a, 0x21, 0x6c, 0xf5, 0x0d, 0xb2,
]);

export function normalizeOrigin(input: string): string {
  let raw = input.trim();
  if (!raw) throw new Error("site URL is empty");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) raw = "https://" + raw;
  const url = new URL(raw);
  const scheme = url.protocol.replace(":", "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") throw new Error("site URL must be http or https");
  let host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host) throw new Error("site URL has no host");
  const bracketed = host.includes(":") ? `[${host}]` : host;
  const port = url.port;
  const drop = (scheme === "https" && (port === "" || port === "443")) || (scheme === "http" && (port === "" || port === "80"));
  return drop ? `${scheme}://${bracketed}` : `${scheme}://${bracketed}:${port}`;
}

function pepper(): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = SPLIT_A[i] ^ SPLIT_B[i] ^ SPLIT_C[i];
  return out;
}

function sha512(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha512").update(data).digest());
}

/** URL-bound salt. Not stored in the vault. */
export function siteSalt(origin: string): Uint8Array {
  const normalized = normalizeOrigin(origin);
  const secret = pepper();
  const reversed = secret.slice().reverse();
  const originBytes = new TextEncoder().encode(normalized);
  const material = new Uint8Array(secret.length + originBytes.length + reversed.length + 1);
  material.set(secret, 0);
  material.set(originBytes, secret.length);
  material.set(reversed, secret.length + originBytes.length);
  material[material.length - 1] = originBytes.length & 0xff;
  const salt = sha512(material);
  secret.fill(0);
  reversed.fill(0);
  material.fill(0);
  return salt;
}

/**
 * Salt the password with the URL-bound material, hash with SHA-512 exactly
 * 50 times, then hash the 50th digest with MD6-128. The hex digest is the
 * site password.
 */
export function deriveSitePassword(password: string, siteUrl: string): string {
  const origin = normalizeOrigin(siteUrl);
  const salt = siteSalt(origin);
  const passwordBytes = new TextEncoder().encode(password);
  const originBytes = new TextEncoder().encode(origin);
  const salted = new Uint8Array(passwordBytes.length + 1 + salt.length + 1 + originBytes.length);
  salted.set(passwordBytes, 0);
  salted[passwordBytes.length] = 0x1e;
  salted.set(salt, passwordBytes.length + 1);
  salted[passwordBytes.length + 1 + salt.length] = 0x1e;
  salted.set(originBytes, passwordBytes.length + 2 + salt.length);

  let digest = sha512(salted);
  for (let round = 2; round <= 50; round++) digest = sha512(digest);
  const sitePassword = md6_128_hex(digest);
  salted.fill(0);
  digest.fill(0);
  salt.fill(0);
  passwordBytes.fill(0);
  return sitePassword;
}
