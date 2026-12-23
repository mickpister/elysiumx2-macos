import { aeadOpen, aeadSeal, type AeadName, type Sealed } from "./aead.js";
import { equal, sha3, zeroize } from "./bytes.js";
import { cookieAad, cookieNonce } from "./kdf.js";

export interface SealedCookie {
  origin: string;
  name: string;
  n: number;
  sealed: Sealed;
  pkTlsHash: string;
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

  seal(origin: string, name: string, cookie: string): SealedCookie {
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

  zeroize(): void {
    zeroize(this.kCookie, this.pkTls, this.sid);
    this.kCookie = null;
    this.pkTls = null;
    this.sid = null;
    this.records.clear();
  }
}
