import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_shake_128s } from "@noble/post-quantum/slh-dsa.js";
import { concat, fingerprint, hex, sha3, zeroize } from "./bytes.js";
import { kemKeygen, type KemKeypair, type KemName } from "./kem.js";

export interface DynamicKeyring {
  mlDsaPublic: Uint8Array;
  mlDsaSecret: Uint8Array;
  slhPublic: Uint8Array;
  slhSecret: Uint8Array;
  kem: KemKeypair;
  fingerprint: string;
}

export function createKeyring(kemName: KemName = "ML-KEM-768"): DynamicKeyring {
  const dsa = ml_dsa65.keygen();
  const slh = slh_dsa_shake_128s.keygen();
  const kem = kemKeygen(kemName);
  return {
    mlDsaPublic: dsa.publicKey,
    mlDsaSecret: dsa.secretKey,
    slhPublic: slh.publicKey,
    slhSecret: slh.secretKey,
    kem,
    fingerprint: hex(sha3(dsa.publicKey)).slice(0, 32),
  };
}

/** sigma_br = ML-DSA.Sign(sk_br, SHA3-256(pk_TLS || sid)). */
export function bindingDigest(pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  return sha3(concat(pkTls, sid));
}

export function signBinding(keyring: DynamicKeyring, pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  return ml_dsa65.sign(bindingDigest(pkTls, sid), keyring.mlDsaSecret);
}

export function verifyBinding(publicKey: Uint8Array, pkTls: Uint8Array, sid: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== 3309) return false;
  return ml_dsa65.verify(signature, bindingDigest(pkTls, sid), publicKey);
}

export function signBackup(keyring: DynamicKeyring, pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  return slh_dsa_shake_128s.sign(bindingDigest(pkTls, sid), keyring.slhSecret);
}

export function verifyBackup(publicKey: Uint8Array, pkTls: Uint8Array, sid: Uint8Array, signature: Uint8Array): boolean {
  return slh_dsa_shake_128s.verify(signature, bindingDigest(pkTls, sid), publicKey);
}

export function keyringStatus(keyring: DynamicKeyring) {
  return {
    fingerprint: keyring.fingerprint,
    mlDsa: "ML-DSA-65",
    mlDsaPublicBytes: keyring.mlDsaPublic.length,
    slhDsa: "SLH-DSA-SHAKE-128s",
    slhPublicBytes: keyring.slhPublic.length,
    kem: keyring.kem.name,
    kemPublicBytes: keyring.kem.publicKey.length,
    certificateFingerprint: fingerprint(keyring.mlDsaPublic),
  };
}

export function zeroizeKeyring(keyring: DynamicKeyring): void {
  zeroize(keyring.mlDsaSecret, keyring.slhSecret, keyring.kem.secretKey);
}
