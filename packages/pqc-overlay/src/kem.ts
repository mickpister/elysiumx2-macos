import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export type KemName = "ML-KEM-768" | "ML-KEM-1024";

export interface KemKeypair {
  name: KemName;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

function kem(name: KemName) {
  return name === "ML-KEM-1024" ? ml_kem1024 : ml_kem768;
}

export function kemKeygen(name: KemName = "ML-KEM-768"): KemKeypair {
  const keys = kem(name).keygen();
  return { name, publicKey: keys.publicKey, secretKey: keys.secretKey };
}

export function kemEncapsulate(name: KemName, publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  const result = kem(name).encapsulate(publicKey);
  return { ciphertext: result.cipherText, sharedSecret: result.sharedSecret };
}

export function kemDecapsulate(name: KemName, secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return kem(name).decapsulate(ciphertext, secretKey);
}
