import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { concat, sha3, uint64be, utf8 } from "./bytes.js";

export const LABEL_SESS = "ELYSIUMX2-SESS-V1";
export const LABEL_COOKIE = "ELYSIUMX2-COOKIE-V1";
export const LABEL_SYNC = "ELYSIUMX2-SYNC-V1";

export type EnvelopeDirection = "c2s" | "s2c";

export interface HybridSecrets {
  prk: Uint8Array;
  kSess: Uint8Array;
  kCookie: Uint8Array;
  kSync: Uint8Array;
}

/** PRK = HKDF-SHA3-256-Extract(salt=sid, IKM=ss_PQC || ss_TLS || H(pk_TLS) || H(sigma_br)). */
export function deriveHybridKeys(input: {
  sid: Uint8Array;
  ssPqc: Uint8Array;
  ssTls: Uint8Array;
  pkTls: Uint8Array;
  sigmaBr: Uint8Array;
}): HybridSecrets {
  const ikm = concat(input.ssPqc, input.ssTls, sha3(input.pkTls), sha3(input.sigmaBr));
  const prk = extract(sha3_256, ikm, input.sid);
  return {
    prk,
    kSess: expand(sha3_256, prk, utf8(LABEL_SESS), 32),
    kCookie: expand(sha3_256, prk, utf8(LABEL_COOKIE), 32),
    kSync: expand(sha3_256, prk, utf8(LABEL_SYNC), 32),
  };
}

export function cookieNonce(kCookie: Uint8Array, n: number | bigint): Uint8Array {
  return expand(sha3_256, kCookie, concat(utf8("NONCE"), uint64be(n)), 12);
}

/**
 * F3: Directional AEAD nonce derivation.
 * - Client-to-server ("c2s") uses "ENV-NONCE" (also legacy fallback).
 * - Server-to-client ("s2c") uses "ENV-NONCE-S2C" when directional_nonces is negotiated.
 */
export function envelopeNonce(kSess: Uint8Array, n: number | bigint, direction: EnvelopeDirection = "c2s"): Uint8Array {
  const label = direction === "s2c" ? "ENV-NONCE-S2C" : "ENV-NONCE";
  return expand(sha3_256, kSess, concat(utf8(label), uint64be(n)), 12);
}

export function cookieAad(pkTls: Uint8Array, sid: Uint8Array, n: number | bigint): Uint8Array {
  return concat(sha3(pkTls), sid, uint64be(n));
}

export function syncMac(kSync: Uint8Array, sid: Uint8Array, nLast: number | bigint, pkTls: Uint8Array): Uint8Array {
  return hmac(sha3_256, kSync, concat(sid, uint64be(nLast), sha3(pkTls)));
}
