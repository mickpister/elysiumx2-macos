import { gcm } from "@noble/ciphers/aes.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";

export type AeadName = "AES-256-GCM" | "ChaCha20-Poly1305";

export interface Sealed {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

function split(sealed: Uint8Array): Sealed {
  if (sealed.length < 16) throw new Error("AEAD output shorter than the authentication tag");
  return { ciphertext: sealed.slice(0, sealed.length - 16), tag: sealed.slice(sealed.length - 16) };
}

function join(sealed: Sealed): Uint8Array {
  const out = new Uint8Array(sealed.ciphertext.length + sealed.tag.length);
  out.set(sealed.ciphertext, 0);
  out.set(sealed.tag, sealed.ciphertext.length);
  return out;
}

/** AEAD.Enc_K(N, P, AAD) -> (C, T). */
export function aeadSeal(alg: AeadName, key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Sealed {
  const sealed = alg === "AES-256-GCM" ? gcm(key, nonce, aad).encrypt(plaintext) : chacha20poly1305(key, nonce, aad).encrypt(plaintext);
  return split(sealed);
}

/** Returns plaintext, or null when the tag, key, nonce, or AAD does not match. */
export function aeadOpen(alg: AeadName, key: Uint8Array, nonce: Uint8Array, sealed: Sealed, aad: Uint8Array): Uint8Array | null {
  try {
    const cipher = alg === "AES-256-GCM" ? gcm(key, nonce, aad) : chacha20poly1305(key, nonce, aad);
    return cipher.decrypt(join(sealed));
  } catch {
    return null;
  }
}
