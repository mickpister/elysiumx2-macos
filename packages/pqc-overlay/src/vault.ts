import { aeadOpen, aeadSeal, type AeadName, type Sealed } from "./aead.js";
import { equal, sha3, zeroize } from "./bytes.js";
import { cookieAad, cookieNonce } from "./kdf.js";

export interface SealedCookie {
  origin: string;
  name: string;
  n: number;
  sealed: Sealed;
  pkTlsHash: string;
  /** Cookie attributes preserved from Set-Cookie (Domain, Path, Expires/Max-Age, flags). */
  attributes?: CookieAttributes;
}

export interface CookieAttributes {
  domain?: string;
  /** True when the Set-Cookie carried an explicit Domain attribute (domain cookie); false = host-only. */
  domainAttribute?: boolean;
  path: string;
  /** Absolute expiry in epoch ms; null = session cookie. */
  expiresAt?: number | null;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: string;
}

export class CookieVault {
  readonly records = new Map<string, SealedCookie>();
  private kCookie: Uint8Array | null;
  private pkTls: Uint8Array | null;
  private sid: Uint8Array | null;
  private next = 0;
  sealedCount = 0;
  lastFailure: string | null = null;

  constructor(
    kCookie: Uint8Array,
    pkTls: Uint8Array,
    sid: Uint8Array,
    private readonly alg: AeadName = "AES-256-GCM",
  ) {
    this.kCookie = kCookie.slice();
    this.pkTls = pkTls.slice();
    this.sid = sid.slice();
  }

  get size(): number {
    return this.records.size;
  }

  get closed(): boolean {
    return this.kCookie == null;
  }

  seal(origin: string, name: string, cookie: string, attributes?: CookieAttributes): SealedCookie {
    if (!this.kCookie || !this.pkTls || !this.sid) throw new Error("cookie vault is zeroized");
    this.next += 1;
    const n = this.next;
    const nonce = cookieNonce(this.kCookie, n);
    const aad = cookieAad(this.pkTls, this.sid, n);
    const sealed = aeadSeal(this.alg, this.kCookie, nonce, new TextEncoder().encode(cookie), aad);
    const record: SealedCookie = {
      origin,
      name,
      n,
      sealed,
      pkTlsHash: Buffer.from(sha3(this.pkTls)).toString("hex"),
      ...(attributes ? { attributes: { ...attributes } } : {}),
    };
    this.records.set(origin + "\n" + name, record);
    this.sealedCount += 1;
    return record;
  }

  /**
   * Recall succeeds only when pk'_TLS and sid' match the binding.
   * A certificate or session mismatch returns null so the caller can fail closed.
   */
  open(origin: string, name: string, pkTls: Uint8Array, sid: Uint8Array): string | null {
    if (!this.kCookie || !this.pkTls || !this.sid) return null;
    const record = this.records.get(origin + "\n" + name);
    if (!record) return null;
    if (!equal(pkTls, this.pkTls) || !equal(sid, this.sid)) {
      this.lastFailure = "certificate or session mismatch";
      return null;
    }
    const nonce = cookieNonce(this.kCookie, record.n);
    const aad = cookieAad(pkTls, sid, record.n);
    const plain = aeadOpen(this.alg, this.kCookie, nonce, record.sealed, aad);
    if (!plain) {
      this.lastFailure = "cookie authentication failed";
      return null;
    }
    return new TextDecoder().decode(plain);
  }

  /** Attributes stored with a sealed cookie (Domain / Path / Expires ...), or null when unknown. */
  attributesOf(origin: string, name: string): CookieAttributes | null {
    const record = this.records.get(origin + "\n" + name);
    return record?.attributes ? { ...record.attributes } : null;
  }

  /**
   * Serializes the vault's cookie metadata (never plaintext values) preserving Domain, Path and Expires,
   * for vault inspection / export. Records whose keys were zeroized are not included.
   */
  serialize(): Array<{ origin: string; name: string; domain: string; path: string; expires: string | null; secure: boolean; httpOnly: boolean; sameSite: string | null }> {
    if (!this.kCookie) return [];
    return [...this.records.values()].map((record) => {
      const a = record.attributes;
      let host = "";
      try { host = new URL(record.origin).hostname; } catch { host = record.origin; }
      return {
        origin: record.origin,
        name: record.name,
        domain: a?.domain ?? host,
        path: a?.path ?? "/",
        expires: a?.expiresAt != null ? new Date(a.expiresAt).toUTCString() : null,
        secure: Boolean(a?.secure),
        httpOnly: Boolean(a?.httpOnly),
        sameSite: a?.sameSite ?? null,
      };
    });
  }

  /** Removes a sealed cookie (used for expiry / Max-Age=0 deletions). */
  remove(origin: string, name: string): void {
    this.records.delete(origin + "\n" + name);
  }

  zeroize(): void {
    zeroize(this.kCookie, this.pkTls, this.sid);
    this.kCookie = null;
    this.pkTls = null;
    this.sid = null;
    this.records.clear();
  }
}

/** Serializable form of a sealed cookie record (ciphertext stays sealed; attributes are preserved verbatim). */
export interface SerializedSealedCookie {
  origin: string;
  name: string;
  n: number;
  sealed: { ciphertext: string; tag: string };
  pkTlsHash: string;
  attributes?: CookieAttributes;
}

export function serializeSealedCookie(record: SealedCookie): string {
  const doc: SerializedSealedCookie = {
    origin: record.origin,
    name: record.name,
    n: record.n,
    sealed: {
      ciphertext: Buffer.from(record.sealed.ciphertext).toString("base64"),
      tag: Buffer.from(record.sealed.tag).toString("base64"),
    },
    pkTlsHash: record.pkTlsHash,
    ...(record.attributes ? { attributes: { ...record.attributes } } : {}),
  };
  return JSON.stringify(doc);
}

export function deserializeSealedCookie(text: string): SealedCookie {
  const doc = JSON.parse(text) as SerializedSealedCookie;
  if (!doc || typeof doc.origin !== "string" || typeof doc.name !== "string" || !doc.sealed) {
    throw new Error("invalid sealed cookie record");
  }
  const record: SealedCookie = {
    origin: doc.origin,
    name: doc.name,
    n: doc.n,
    sealed: {
      ciphertext: new Uint8Array(Buffer.from(doc.sealed.ciphertext, "base64")),
      tag: new Uint8Array(Buffer.from(doc.sealed.tag, "base64")),
    },
    pkTlsHash: doc.pkTlsHash,
  };
  if (doc.attributes && typeof doc.attributes.path === "string") {
    record.attributes = {
      path: doc.attributes.path,
      ...(typeof doc.attributes.domain === "string" ? { domain: doc.attributes.domain } : {}),
      ...(typeof doc.attributes.domainAttribute === "boolean" ? { domainAttribute: doc.attributes.domainAttribute } : {}),
      ...(doc.attributes.expiresAt === null || typeof doc.attributes.expiresAt === "number" ? { expiresAt: doc.attributes.expiresAt } : {}),
      ...(typeof doc.attributes.secure === "boolean" ? { secure: doc.attributes.secure } : {}),
      ...(typeof doc.attributes.httpOnly === "boolean" ? { httpOnly: doc.attributes.httpOnly } : {}),
      ...(typeof doc.attributes.sameSite === "string" ? { sameSite: doc.attributes.sameSite } : {}),
    };
  }
  return record;
}
