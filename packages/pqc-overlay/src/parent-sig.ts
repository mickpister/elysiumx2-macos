import crypto from "node:crypto";

export function decodeSpki(text: string | Uint8Array | undefined | null): Uint8Array | null {
  if (!text) return null;
  if (text instanceof Uint8Array) return text.length ? text : null;
  const clean = text.trim();
  if (!clean) return null;
  if (clean.includes("BEGIN")) {
    const body = clean.replace(/-----BEGIN [^-]+-----/g, "").replace(/-----END [^-]+-----/g, "").replace(/\s+/g, "");
    try {
      const der = Uint8Array.from(Buffer.from(body, "base64"));
      return der.length ? der : null;
    } catch {
      return null;
    }
  }
  if (/^[0-9a-fA-F]+$/.test(clean) && clean.length % 2 === 0) {
    return Uint8Array.from(Buffer.from(clean, "hex"));
  }
  try {
    const der = Uint8Array.from(Buffer.from(clean, "base64"));
    return der.length ? der : null;
  } catch {
    return null;
  }
}

function publicKeyFromSpki(spki: Uint8Array): crypto.KeyObject | null {
  try {
    return crypto.createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  } catch {
    return null;
  }
}

function decodeSig(text: string): Buffer | null {
  try {
    const buf = Buffer.from(text, "base64");
    return buf.length ? buf : null;
  } catch {
    return null;
  }
}

export function verifyParentDelegationSig(alg: string, spki: Uint8Array, message: Uint8Array, signatureB64: string): boolean {
  const key = publicKeyFromSpki(spki);
  const sig = decodeSig(signatureB64);
  if (!key || !sig) return false;
  const name = alg.trim();
  const data = Buffer.from(message);
  try {
    if (/^ed25519$/i.test(name)) return crypto.verify(null, data, key, sig);
    if (/^rsa-sha256$/i.test(name)) return crypto.verify("sha256", data, key, sig);
    if (/^ecdsa-sha256$/i.test(name)) {
      if (sig.length === 64 && crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig)) return true;
      if (crypto.verify("sha256", data, { key, dsaEncoding: "der" }, sig)) return true;
      return crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
    }
    return false;
  } catch {
    return false;
  }
}

export function spkiBase64(key: crypto.KeyObject): string {
  return key.export({ type: "spki", format: "der" }).toString("base64");
}
