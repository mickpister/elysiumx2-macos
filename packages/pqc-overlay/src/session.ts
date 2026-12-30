import { aeadOpen, aeadSeal, type AeadName } from "./aead.js";
import { concat, equal, fingerprint, random, sha3, uint64be, zeroize } from "./bytes.js";
import { cookieAad, deriveHybridKeys, envelopeNonce, syncMac, type HybridSecrets } from "./kdf.js";
import { kemDecapsulate, kemEncapsulate, type KemName } from "./kem.js";
import { createKeyring, signBackup, signBinding, verifyBackup, verifyBinding, zeroizeKeyring, type DynamicKeyring } from "./keyring.js";
import { SyncMachine, type SyncState } from "./sync.js";
import { CookieVault, type CookieAttributes } from "./vault.js";

export type PeerMode = "pqc-relay" | "standard-tls";

export interface OriginBinding {
  host: string;
  tlsVersion: string;
  pkTls: Uint8Array;
  pkTlsFingerprint: string;
  sid: Uint8Array;
  mode: PeerMode;
  kem: KemName;
}

export interface OverlayEnvelope {
  n: number;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

export class OverlaySession {
  readonly keyring: DynamicKeyring;
  readonly sync: SyncMachine;
  readonly alg: AeadName;
  binding: OriginBinding | null = null;
  vault: CookieVault | null = null;
  secrets: HybridSecrets | null = null;
  sigmaBr: Uint8Array | null = null;
  slhSignature: Uint8Array | null = null;
  ssPqc: Uint8Array | null = null;
  kemCiphertext: Uint8Array | null = null;

  constructor(options?: { keyring?: DynamicKeyring; alg?: AeadName; window?: number; tMaxMs?: number }) {
    this.keyring = options?.keyring ?? createKeyring();
    this.alg = options?.alg ?? "AES-256-GCM";
    this.sync = new SyncMachine(options?.window ?? 64, options?.tMaxMs ?? 15_000);
  }

  get state(): SyncState {
    return this.sync.state;
  }

  /**
   * Bind the dynamic keyring to any origin leaf certificate.
   * PQC relays supply the peer ML-KEM public key. Standard and legacy TLS sites
   * use browser-side ephemeral encapsulation against this session keyring.
   */
  bind(input: {
    host: string;
    tlsVersion: string;
    pkTls: Uint8Array;
    ssTls: Uint8Array;
    sid?: Uint8Array;
    peerKemPublic?: Uint8Array;
    peerKem?: KemName;
  }): OriginBinding {
    if (this.sync.state === "FAIL_CLOSED") throw new Error("session is fail-closed");
    const sid = input.sid ?? random(32);
    const kemName = input.peerKem ?? this.keyring.kem.name;
    const mode: PeerMode = input.peerKemPublic ? "pqc-relay" : "standard-tls";
    const target = input.peerKemPublic ?? this.keyring.kem.publicKey;
    const encapsulated = kemEncapsulate(kemName, target);
    const ssPqc = input.peerKemPublic
      ? encapsulated.sharedSecret
      : kemDecapsulate(this.keyring.kem.name, this.keyring.kem.secretKey, encapsulated.ciphertext);
    if (!input.peerKemPublic && !equal(ssPqc, encapsulated.sharedSecret)) {
      throw new Error("local ML-KEM decapsulation mismatch");
    }
    const sigma = signBinding(this.keyring, input.pkTls, sid);
    if (!verifyBinding(this.keyring.mlDsaPublic, input.pkTls, sid, sigma)) {
      throw new Error("ML-DSA-65 binding signature failed to verify");
    }
    const slh = signBackup(this.keyring, input.pkTls, sid);
    if (!verifyBackup(this.keyring.slhPublic, input.pkTls, sid, slh)) {
      throw new Error("SLH-DSA backup signature failed to verify");
    }
    const secrets = deriveHybridKeys({
      sid,
      ssPqc,
      ssTls: input.ssTls,
      pkTls: input.pkTls,
      sigmaBr: sigma,
    });
    this.binding = {
      host: input.host,
      tlsVersion: input.tlsVersion,
      pkTls: input.pkTls,
      pkTlsFingerprint: fingerprint(input.pkTls),
      sid,
      mode,
      kem: kemName,
    };
    this.secrets = secrets;
    this.sigmaBr = sigma;
    this.slhSignature = slh;
    this.ssPqc = ssPqc;
    this.kemCiphertext = encapsulated.ciphertext;
    this.vault = new CookieVault(secrets.kCookie, input.pkTls, sid, this.alg);
    this.sync.handshakeOk();
    return this.binding;
  }

  /** Re-check the live leaf certificate. A changed pk_TLS fails closed and zeroizes keys. */
  observeCertificate(pkTls: Uint8Array): boolean {
    if (!this.binding || this.sync.state === "FAIL_CLOSED") return false;
    if (equal(pkTls, this.binding.pkTls)) return true;
    this.failClosed("certificate mismatch");
    return false;
  }

  sealCookie(origin: string, name: string, value: string, attributes?: CookieAttributes) {
    if (!this.vault || this.sync.state === "FAIL_CLOSED" || this.sync.diskWritesHeld) {
      throw new Error("cookie vault refused a write");
    }
    return this.vault.seal(origin, name, value, attributes);
  }

  cookieAttributes(origin: string, name: string): CookieAttributes | null {
    return this.vault ? this.vault.attributesOf(origin, name) : null;
  }

  removeCookie(origin: string, name: string): void {
    this.vault?.remove(origin, name);
  }

  openCookie(origin: string, name: string, pkTls: Uint8Array, sid: Uint8Array): string | null {
    if (!this.vault || !this.binding) return null;
    const opened = this.vault.open(origin, name, pkTls, sid);
    if (opened == null && (this.vault.lastFailure === "certificate or session mismatch" || !equal(pkTls, this.binding.pkTls))) {
      this.failClosed("certificate mismatch");
    }
    return opened;
  }

  sealEnvelope(message: Uint8Array, cookieCipher: Uint8Array = new Uint8Array()): OverlayEnvelope {
    if (!this.secrets || !this.binding) throw new Error("session is not bound");
    const n = this.sync.nextTx();
    const nonce = envelopeNonce(this.secrets.kSess, n);
    const aad = concat(uint64be(n), cookieAad(this.binding.pkTls, this.binding.sid, n));
    const sealed = aeadSeal(this.alg, this.secrets.kSess, nonce, concat(message, cookieCipher), aad);
    return { n, ciphertext: sealed.ciphertext, tag: sealed.tag };
  }

  openEnvelope(envelope: OverlayEnvelope): Uint8Array | null {
    if (!this.secrets || !this.binding || this.sync.state === "FAIL_CLOSED") return null;
    const nonce = envelopeNonce(this.secrets.kSess, envelope.n);
    const aad = concat(uint64be(envelope.n), cookieAad(this.binding.pkTls, this.binding.sid, envelope.n));
    const plain = aeadOpen(this.alg, this.secrets.kSess, nonce, envelope, aad);
    const verdict = this.sync.accept(envelope.n, plain != null);
    if (verdict !== "accepted" || !plain) {
      if (this.sync.snapshot().state === "FAIL_CLOSED") this.zeroizeSessionKeys();
      return null;
    }
    return plain;
  }

  resyncToken(nLast: number): Uint8Array {
    if (!this.secrets || !this.binding) throw new Error("session is not bound");
    return syncMac(this.secrets.kSync, this.binding.sid, nLast, this.binding.pkTls);
  }

  applyResync(nLast: number, mac: Uint8Array, now = Date.now()): boolean {
    if (!this.secrets || !this.binding) return false;
    const expected = this.resyncToken(nLast);
    const ok = equal(expected, mac);
    const accepted = this.sync.resync(nLast, ok, now);
    if (!accepted) this.zeroizeSessionKeys();
    return accepted;
  }

  failClosed(reason: string): void {
    this.sync.failClosed(reason);
    this.zeroizeSessionKeys();
  }

  zeroizeSessionKeys(): void {
    if (this.secrets) zeroize(this.secrets.prk, this.secrets.kSess, this.secrets.kCookie, this.secrets.kSync);
    zeroize(this.ssPqc);
    this.vault?.zeroize();
    this.vault = null;
    this.secrets = null;
    this.ssPqc = null;
  }

  destroy(): void {
    this.zeroizeSessionKeys();
    zeroizeKeyring(this.keyring);
  }

  status() {
    return {
      state: this.sync.state,
      failReason: this.sync.failReason,
      nTx: this.sync.nTx,
      nRx: this.sync.nRx,
      window: this.sync.window,
      diskWritesHeld: this.sync.diskWritesHeld,
      host: this.binding?.host ?? null,
      tlsVersion: this.binding?.tlsVersion ?? null,
      pkTlsFingerprint: this.binding?.pkTlsFingerprint ?? null,
      mode: this.binding?.mode ?? null,
      kem: this.binding?.kem ?? this.keyring.kem.name,
      mlDsa: "ML-DSA-65",
      slhDsa: "SLH-DSA-SHAKE-128s",
      keyringFingerprint: this.keyring.fingerprint,
      mlDsaSignatureBytes: this.sigmaBr?.length ?? 0,
      slhSignatureBytes: this.slhSignature?.length ?? 0,
      vaultSealed: this.vault?.sealedCount ?? 0,
      vaultOpen: this.vault != null && !this.vault.closed,
      keysZeroized: this.secrets == null && this.sync.state === "FAIL_CLOSED",
      pkTlsHash: this.binding ? Buffer.from(sha3(this.binding.pkTls)).toString("hex") : null,
    };
  }
}

/** Unidirectional pairing gate: overlay output reaches the DOM only after verification. */
export function pairingGate(session: OverlaySession, envelope: OverlayEnvelope): Uint8Array | null {
  if (session.state === "FAIL_CLOSED" || session.state === "INIT") return null;
  return session.openEnvelope(envelope);
}
