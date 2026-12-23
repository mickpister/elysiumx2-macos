import { gcm } from "@noble/ciphers/aes.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { argon2id } from "@noble/hashes/argon2.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { deriveSitePassword, normalizeOrigin } from "./derive.js";

const MAGIC = Buffer.from("EX2V");
const VERSION = 1;
const KDF_T = 2;
const KDF_M = 19456;
const KDF_P = 1;
const KDF_T_MIN = 1;
const KDF_T_MAX = 16;
const KDF_M_MIN = 1024;
const KDF_M_MAX = 262144;
const KDF_P_MIN = 1;
const KDF_P_MAX = 16;

export function argonBoundsOk(t: number, m: number, p: number): boolean {
  return Number.isInteger(t) && Number.isInteger(m) && Number.isInteger(p)
    && t >= KDF_T_MIN && t <= KDF_T_MAX
    && m >= KDF_M_MIN && m <= KDF_M_MAX
    && p >= KDF_P_MIN && p <= KDF_P_MAX;
}

export interface VaultEntry {
  origin: string;
  password: string;
  updatedAt: string;
}

export interface VaultSnapshot {
  unlocked: boolean;
  entries: Array<{ origin: string; updatedAt: string }>;
}

interface OpenVault {
  master: string;
  entries: VaultEntry[];
  raw: Buffer;
}

function u32(value: number): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value);
  return out;
}

function readU32(buf: Buffer, offset: number): number {
  return buf.readUInt32BE(offset);
}

function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string, length: number): Uint8Array {
  const prk = extract(sha3_256, ikm, salt);
  return expand(sha3_256, prk, new TextEncoder().encode(info), length);
}

function masterMaterial(password: string, salt: Uint8Array, t: number, m: number, p: number): Uint8Array {
  return argon2id(password, salt, { t, m, p, dkLen: 64 });
}

function dsaKeys(material: Uint8Array, salt: Uint8Array) {
  const seed = hkdf(material, salt, "ELYSIUMX2-VAULT-MLDSA-V1", 32);
  return ml_dsa65.keygen(seed);
}

function wrapKey(material: Uint8Array, salt: Uint8Array): Uint8Array {
  return hkdf(material, salt, "ELYSIUMX2-VAULT-WRAP-V1", 32);
}

function contentKeys(ss768: Uint8Array, ss1024: Uint8Array, salt: Uint8Array) {
  const ikm = new Uint8Array(ss768.length + ss1024.length);
  ikm.set(ss768, 0);
  ikm.set(ss1024, ss768.length);
  return {
    aes: hkdf(ikm, salt, "ELYSIUMX2-VAULT-AES-V1", 32),
    cha: hkdf(ikm, salt, "ELYSIUMX2-VAULT-CHA-V1", 32),
  };
}

function sealAes(key: Uint8Array, nonce: Uint8Array, plain: Uint8Array, aad: Uint8Array): Uint8Array {
  return gcm(key, nonce, aad).encrypt(plain);
}

function openAes(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Uint8Array | null {
  try {
    return gcm(key, nonce, aad).decrypt(sealed);
  } catch {
    return null;
  }
}

function sealCha(key: Uint8Array, nonce: Uint8Array, plain: Uint8Array, aad: Uint8Array): Uint8Array {
  return chacha20poly1305(key, nonce, aad).encrypt(plain);
}

function openCha(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Uint8Array | null {
  try {
    return chacha20poly1305(key, nonce, aad).decrypt(sealed);
  } catch {
    return null;
  }
}

function encodePayload(entries: VaultEntry[]): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ entries }));
}

function decodePayload(bytes: Uint8Array): VaultEntry[] {
  const parsed = JSON.parse(new TextDecoder().decode(bytes)) as { entries?: VaultEntry[] };
  if (!parsed || !Array.isArray(parsed.entries)) throw new Error("vault payload rejected");
  return parsed.entries.map((entry) => ({
    origin: String(entry.origin),
    password: String(entry.password),
    updatedAt: String(entry.updatedAt),
  }));
}

/** Seal vault entries. The returned bytes contain no URL, password, salt, or derivation recipe. */
export function sealVault(masterPassword: string, entries: VaultEntry[]): Buffer {
  if (!masterPassword) throw new Error("master password required");
  const salt = randomBytes(16);
  const material = masterMaterial(masterPassword, salt, KDF_T, KDF_M, KDF_P);
  const wrap = wrapKey(material, salt);
  const dsa = dsaKeys(material, salt);

  const kem768 = ml_kem768.keygen();
  const kem1024 = ml_kem1024.keygen();
  const enc768 = ml_kem768.encapsulate(kem768.publicKey);
  const enc1024 = ml_kem1024.encapsulate(kem1024.publicKey);

  const wrapNonce768 = randomBytes(12);
  const wrapNonce1024 = randomBytes(12);
  const aadWrap = Buffer.concat([MAGIC, Buffer.from([VERSION]), salt]);
  const wrapped768 = sealAes(wrap, wrapNonce768, kem768.secretKey, aadWrap);
  const wrapped1024 = sealAes(wrap, wrapNonce1024, kem1024.secretKey, aadWrap);

  const keys = contentKeys(enc768.sharedSecret, enc1024.sharedSecret, salt);
  const aesNonce = randomBytes(12);
  const chaNonce = randomBytes(12);
  const header = Buffer.concat([
    MAGIC,
    Buffer.from([VERSION, KDF_T]),
    u32(KDF_M),
    Buffer.from([KDF_P]),
    Buffer.from(salt),
    u32(enc768.cipherText.length),
    Buffer.from(enc768.cipherText),
    u32(enc1024.cipherText.length),
    Buffer.from(enc1024.cipherText),
    Buffer.from(wrapNonce768),
    u32(wrapped768.length),
    Buffer.from(wrapped768),
    Buffer.from(wrapNonce1024),
    u32(wrapped1024.length),
    Buffer.from(wrapped1024),
    Buffer.from(aesNonce),
    Buffer.from(chaNonce),
  ]);
  const inner = sealAes(keys.aes, aesNonce, encodePayload(entries), header);
  const outer = sealCha(keys.cha, chaNonce, inner, header);
  const body = Buffer.concat([header, u32(outer.length), Buffer.from(outer)]);
  const signature = ml_dsa65.sign(body, dsa.secretKey);
  material.fill(0);
  wrap.fill(0);
  keys.aes.fill(0);
  keys.cha.fill(0);
  return Buffer.concat([body, u32(signature.length), Buffer.from(signature)]);
}

/** Open a vault. Wrong master password or tampering returns null. */
export function openVault(masterPassword: string, raw: Buffer): VaultEntry[] | null {
  try {
    if (raw.length < 64 || !raw.subarray(0, 4).equals(MAGIC) || raw[4] !== VERSION) return null;
    let offset = 5;
    const t = raw[offset++];
    const m = readU32(raw, offset); offset += 4;
    const p = raw[offset++];
    if (!argonBoundsOk(t, m, p)) return null;
    const salt = raw.subarray(offset, offset + 16); offset += 16;
    const ct768Len = readU32(raw, offset); offset += 4;
    const ct768 = raw.subarray(offset, offset + ct768Len); offset += ct768Len;
    const ct1024Len = readU32(raw, offset); offset += 4;
    const ct1024 = raw.subarray(offset, offset + ct1024Len); offset += ct1024Len;
    const wrapNonce768 = raw.subarray(offset, offset + 12); offset += 12;
    const wrapped768Len = readU32(raw, offset); offset += 4;
    const wrapped768 = raw.subarray(offset, offset + wrapped768Len); offset += wrapped768Len;
    const wrapNonce1024 = raw.subarray(offset, offset + 12); offset += 12;
    const wrapped1024Len = readU32(raw, offset); offset += 4;
    const wrapped1024 = raw.subarray(offset, offset + wrapped1024Len); offset += wrapped1024Len;
    const aesNonce = raw.subarray(offset, offset + 12); offset += 12;
    const chaNonce = raw.subarray(offset, offset + 12); offset += 12;
    const outerLen = readU32(raw, offset); offset += 4;
    const outer = raw.subarray(offset, offset + outerLen); offset += outerLen;
    const sigLen = readU32(raw, offset); offset += 4;
    const signature = raw.subarray(offset, offset + sigLen); offset += sigLen;
    if (offset !== raw.length) return null;

    const material = masterMaterial(masterPassword, salt, t, m, p);
    const dsa = dsaKeys(material, salt);
    const body = raw.subarray(0, raw.length - 4 - sigLen);
    if (!ml_dsa65.verify(signature, body, dsa.publicKey)) {
      material.fill(0);
      return null;
    }
    const wrap = wrapKey(material, salt);
    const aadWrap = Buffer.concat([MAGIC, Buffer.from([VERSION]), Buffer.from(salt)]);
    const sk768 = openAes(wrap, wrapNonce768, wrapped768, aadWrap);
    const sk1024 = openAes(wrap, wrapNonce1024, wrapped1024, aadWrap);
    wrap.fill(0);
    if (!sk768 || !sk1024) {
      material.fill(0);
      return null;
    }
    const ss768 = ml_kem768.decapsulate(ct768, sk768);
    const ss1024 = ml_kem1024.decapsulate(ct1024, sk1024);
    const keys = contentKeys(ss768, ss1024, salt);
    const header = raw.subarray(0, raw.length - 4 - outerLen - 4 - sigLen);
    const inner = openCha(keys.cha, chaNonce, outer, header);
    material.fill(0);
    sk768.fill(0);
    sk1024.fill(0);
    ss768.fill(0);
    ss1024.fill(0);
    if (!inner) {
      keys.aes.fill(0);
      keys.cha.fill(0);
      return null;
    }
    const plain = openAes(keys.aes, aesNonce, inner, header);
    keys.aes.fill(0);
    keys.cha.fill(0);
    if (!plain) return null;
    return decodePayload(plain);
  } catch {
    return null;
  }
}

export class PasswordVault {
  private open: OpenVault | null = null;

  constructor(private raw: Buffer | null = null) {}

  get locked(): boolean {
    return this.open === null;
  }

  exists(): boolean {
    return this.raw !== null;
  }

  load(raw: Buffer): void {
    this.lock();
    this.raw = Buffer.from(raw);
  }

  bytes(): Buffer | null {
    return this.raw ? Buffer.from(this.raw) : null;
  }

  create(masterPassword: string): Buffer {
    const sealed = sealVault(masterPassword, []);
    this.raw = sealed;
    this.open = { master: masterPassword, entries: [], raw: sealed };
    return Buffer.from(sealed);
  }

  unlock(masterPassword: string): boolean {
    if (!this.raw) return false;
    const entries = openVault(masterPassword, this.raw);
    if (!entries) {
      this.open = null;
      return false;
    }
    this.open = { master: masterPassword, entries, raw: this.raw };
    return true;
  }

  lock(): void {
    if (this.open) {
      this.open.master = "";
      for (const entry of this.open.entries) entry.password = "";
    }
    this.open = null;
  }

  snapshot(): VaultSnapshot {
    if (!this.open) return { unlocked: false, entries: [] };
    return {
      unlocked: true,
      entries: this.open.entries.map((entry) => ({ origin: entry.origin, updatedAt: entry.updatedAt })),
    };
  }

  lookup(siteUrl: string): VaultEntry | null {
    if (!this.open) return null;
    const origin = normalizeOrigin(siteUrl);
    return this.open.entries.find((entry) => entry.origin === origin) ?? null;
  }

  saveDerived(siteUrl: string, password: string, derive: (password: string, siteUrl: string) => string = deriveSitePassword): VaultEntry {
    if (!this.open || !this.raw) throw new Error("vault is locked");
    const origin = normalizeOrigin(siteUrl);
    const derived = derive(password, origin);
    const entry: VaultEntry = { origin, password: derived, updatedAt: new Date().toISOString() };
    const next = this.open.entries.filter((item) => item.origin !== origin);
    next.push(entry);
    const sealed = sealVault(this.open.master, next);
    this.raw = sealed;
    this.open.entries = next;
    this.open.raw = sealed;
    return entry;
  }

  remove(siteUrl: string): void {
    if (!this.open) throw new Error("vault is locked");
    const origin = normalizeOrigin(siteUrl);
    const next = this.open.entries.filter((item) => item.origin !== origin);
    const sealed = sealVault(this.open.master, next);
    this.raw = sealed;
    this.open.entries = next;
  }
}
