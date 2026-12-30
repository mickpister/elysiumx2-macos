import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import crypto from "node:crypto";
import tls from "node:tls";
import type { TaprootMergeMetadata } from "./taproot-merge.js";
import { aeadOpen, aeadSeal } from "./aead.js";
import { concat, hex, fromHex, random, sha3, uint64be, utf8 } from "./bytes.js";
import { cookieAad, deriveHybridKeys, envelopeNonce, syncMac, type EnvelopeDirection, type HybridSecrets } from "./kdf.js";
import { kemDecapsulate, kemEncapsulate, type KemName } from "./kem.js";
import { signBackup, signBinding, verifyBackup, verifyBinding, type DynamicKeyring } from "./keyring.js";

export const WRAP_PROTOCOL = "elysiumx2-pqc-v1";
export const WRAP_PROTOCOL_V2 = "elysiumx2-pqc-v2";
export const WRAP_WELL_KNOWN = "/.well-known/elysiumx2-pqc";
export const WRAP_HANDSHAKE = "/.well-known/elysiumx2-pqc/handshake";
export const WRAP_TUNNEL = "/.well-known/elysiumx2-pqc/tunnel";
export const WRAP_RESYNC = "/.well-known/elysiumx2-pqc/resync";
export const WRAP_ZK_CHALLENGE = "/.well-known/elysiumx2-pqc/zk-challenge";
export const WRAP_HEADER = "X-ElysiumX2-PQC";
export const WRAP_LABEL = "ELYSIUMX2-SERVER-WRAP-V1";
export const WRAPPER_REPO = "https://github.com/mickpister/elysiumx2-pqc-certbot";
export const UNIDIRECTIONAL_WARNING =
  "This unidirectional overlay binds the server's certificate and protects local cookies, but does not prevent plaintext from being read or interpreted in transit if the site's pre-existing TLS certificate is weak. Notify the webmaster to install the ElysiumX² server-side PQC wrapper.";
export const TWO_PARTY_TITLE = "Full Two-Party Post-Quantum Encryption (PQC-to-PQC Active)";
export const TWO_PARTY_SUITE = "ML-KEM + ML-DSA-65 + K_sess AEAD";
export const UNIDIRECTIONAL_LAYER = "Unidirectional Browser-Side PQC Overlay + Tier-2 Cookie Vault";

export type LockMode = "UNIDIRECTIONAL" | "TWO_PARTY_PQC" | "IPFS_EXPIRED" | "FAIL_CLOSED";

export interface ChildDelegationDoc {
  child_pk?: string;
  child_dsa_sha3?: string;
  parent_pk_tls_sha3_256?: string;
  sig?: string;
  version?: number | string;
  domain?: string;
  pk_tls_sha3_256?: string;
  pk_child_dsa_sha3_256?: string;
  ml_kem_suite?: string;
  ml_kem_pk?: string;
  ml_dsa_pk?: string;
  zk_pub_y?: string;
  issued_at?: string | number;
  valid_until?: string | number;
  parent_alg?: string;
  endpoint_firewall?: WrapDiscovery["endpoint_firewall"];
  ep_sha3?: string;
  parent_root_spki?: string;
  parent_delegation_sig?: string;
  alg_suite?: string;
  bound_ips?: string[];
  bound_ipv6?: string[];
  bound_ports?: number[];
  bound_tcp6_ports?: number[];
  expires_at?: string | number;
  ipfs_cid?: string;
  ipfs_epoch?: number;
  protocol_version?: string;
  ecdsa_sig?: string;
}

export interface WrapDiscovery {
  protocol: string;
  supported_versions?: string[];
  pk_tls_sha3_256: string;
  ml_kem_suite: KemName;
  ml_kem_pk: string;
  ml_dsa_pk: string;
  binding_sig: string;
  handshake_path: string;
  tunnel_path: string;
  resync_path?: string;
  child_delegation?: ChildDelegationDoc;
  zk_challenge_path?: string;
  dns_anchor_record?: string;
  /** N10: advertised handshake security capabilities (Certbot sets server_hs_sig: true). */
  handshake_capabilities?: {
    directional_nonces?: boolean;
    x25519_ephemeral?: boolean;
    server_hs_sig?: boolean;
  };
  taproot_merge?: TaprootMergeMetadata;
  alg_suite?: string;
  parent_ecdsa_pk?: string;
  parent_mldsa_pk?: string;
  parent_pub_fp?: string;
  child_pub_fp?: string;
  parent_ecdsa_sig?: string;
  parent_pub_b64?: string;
  parent_mldsa65_pub_b64?: string;
  parent_root_spki?: string;
  parent_alg?: string;
  parent_delegation_sig?: string;
  domain?: string;
  version?: number | string;
  pk_child_dsa_sha3_256?: string;
  zk_pub_y?: string;
  issued_at?: string | number;
  valid_until?: string | number;
  ep_sha3?: string;
  endpoint_firewall?: {
    domain?: string;
    root_domain?: string;
    subdomains?: string[];
    allowed_hosts?: string[];
    bound_ips?: string[];
    bound_ports?: number[];
    ep_sha3: string;
    bound_ipv6?: string[];
    bound_tcp6_ports?: number[];
    ep_v6_sha3?: string;
    scope?: string;
  };
  cert_firewall?: {
    domain?: string;
    root_domain?: string;
    subdomains?: string[];
    allowed_hosts?: string[];
    bound_ips?: string[];
    bound_ports?: number[];
    ep_sha3: string;
    bound_ipv6?: string[];
    bound_tcp6_ports?: number[];
    ep_v6_sha3?: string;
    scope?: string;
  };
}

export interface LockInspection {
  mode: LockMode;
  lock: "maroon" | "green" | "amber" | "red" | "none";
  host: string;
  fingerprint: string;
  tlsVersion: string;
  layer: string;
  warning: string | null;
  wrapperRepo: string | null;
  title: string;
  suite: string | null;
  endToEnd: boolean;
  protocolVersion?: "v1" | "v2" | null;
  parentBinding?: string | null;
  childDelegation?: string | null;
  zkPok?: string | null;
  dnsAnchor?: string | null;
  dnsAnchorName?: string | null;
  childDsaSha3?: string | null;
  badge?: string | null;
  algSuite?: string | null;
  zkChallenge?: string | null;
  certFirewall?: string | null;
  matchedIp?: string | null;
  matchedPort?: number | null;
  epSha3?: string | null;
  dnsQuorum?: string | null;
  ipfsLock?: string | null;
  ipfsCid?: string | null;
  ipfsEpoch?: number | null;
  issuedAt?: number | null;
  expiresAt?: number | null;
  genesis?: string | null;
  gateway?: string | null;
  reason?: string | null;
}

export interface WrapSession {
  discovery: WrapDiscovery;
  sid: Uint8Array;
  secrets: HybridSecrets;
  nTx: number;
  nRx: number;
  directionalNonces?: boolean;
  ephemeralX25519?: boolean;
  endpointNonce?: string;
  serverX25519PubB64?: string;
}

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

export function generateX25519Keypair(): { privateKey: crypto.KeyObject; publicKeyRaw: Uint8Array } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  return { privateKey, publicKeyRaw: new Uint8Array(spki.subarray(spki.length - 32)) };
}

export function x25519SharedSecret(privateKey: crypto.KeyObject, peerPublicRaw: Uint8Array): Uint8Array | null {
  if (peerPublicRaw.length !== 32) return null;
  try {
    const spki = Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(peerPublicRaw)]);
    const peerKey = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
    const shared = new Uint8Array(crypto.diffieHellman({ privateKey, publicKey: peerKey }));
    let nonZero = 0;
    for (let i = 0; i < shared.length; i++) nonZero |= shared[i];
    return nonZero === 0 ? null : shared;
  } catch {
    return null;
  }
}

export const LABEL_SERVER_HANDSHAKE_V2 = "ELYSIUMX2-SERVER-HS-V2";

export interface ServerHandshakeSignedFields {
  sidHex: string;
  pkTlsSha3Hex: string;
  aead: string;
  ssTlsMode: string;
  directionalNonces: boolean;
  serverX25519PubB64?: string;
  window: number;
}

/**
 * Canonical digest, identical to the Certbot wrapper:
 * SHA3-256("ELYSIUMX2-SERVER-HS-V2|" + lower(sid) + "|" + lower(pk_tls_sha3_256) + "|" + aead + "|" + ss_tls_mode
 *          + "|" + (directional_nonces ? "1" : "0") + "|" + (server_x25519_pub ?? "") + "|" + window)
 */
export function serverHandshakeDigest(fields: ServerHandshakeSignedFields): Uint8Array {
  const canonical = [
    LABEL_SERVER_HANDSHAKE_V2,
    fields.sidHex.toLowerCase(),
    fields.pkTlsSha3Hex.toLowerCase(),
    fields.aead,
    fields.ssTlsMode,
    fields.directionalNonces ? "1" : "0",
    fields.serverX25519PubB64 ?? "",
    String(fields.window),
  ].join("|");
  return sha3(utf8(canonical));
}

export function verifyServerHandshakeSignature(mlDsaPk: Uint8Array, fields: ServerHandshakeSignedFields, sig: Uint8Array): boolean {
  if (sig.length !== 3309 || mlDsaPk.length !== 1952) return false;
  try {
    return ml_dsa65.verify(sig, serverHandshakeDigest(fields), mlDsaPk);
  } catch {
    return false;
  }
}

export function serverWrapDigest(pkTls: Uint8Array, mlKemPk: Uint8Array): Uint8Array {
  return sha3(concat(pkTls, mlKemPk, utf8(WRAP_LABEL)));
}

export function signServerWrap(secretKey: Uint8Array, pkTls: Uint8Array, mlKemPk: Uint8Array): Uint8Array {
  return ml_dsa65.sign(serverWrapDigest(pkTls, mlKemPk), secretKey);
}

export function verifyServerWrap(publicKey: Uint8Array, pkTls: Uint8Array, mlKemPk: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== 3309) return false;
  return ml_dsa65.verify(signature, serverWrapDigest(pkTls, mlKemPk), publicKey);
}

export function buildDiscovery(pkTls: Uint8Array, keyring: DynamicKeyring): WrapDiscovery {
  return {
    protocol: WRAP_PROTOCOL,
    pk_tls_sha3_256: hex(sha3(pkTls)),
    ml_kem_suite: keyring.kem.name,
    ml_kem_pk: hex(keyring.kem.publicKey),
    ml_dsa_pk: hex(keyring.mlDsaPublic),
    binding_sig: hex(signServerWrap(keyring.mlDsaSecret, pkTls, keyring.kem.publicKey)),
    supported_versions: [WRAP_PROTOCOL],
    handshake_path: WRAP_HANDSHAKE,
    tunnel_path: WRAP_TUNNEL,
    resync_path: WRAP_RESYNC,
  };
}

export function isWrapProtocol(doc: { protocol?: string; supported_versions?: string[] }): boolean {
  const versions = doc.supported_versions || [];
  return (
    doc.protocol === WRAP_PROTOCOL ||
    doc.protocol === WRAP_PROTOCOL_V2 ||
    versions.includes(WRAP_PROTOCOL) ||
    versions.includes(WRAP_PROTOCOL_V2)
  );
}

export function verifyDiscovery(doc: WrapDiscovery, pkTls: Uint8Array): boolean {
  if (!isWrapProtocol(doc)) return false;
  if (doc.pk_tls_sha3_256 !== hex(sha3(pkTls))) return false;
  if (doc.ml_kem_suite !== "ML-KEM-768" && doc.ml_kem_suite !== "ML-KEM-1024") return false;
  if (!doc.binding_sig || !doc.ml_dsa_pk || !doc.ml_kem_pk) return false;
  try {
    return verifyServerWrap(fromHex(doc.ml_dsa_pk), pkTls, fromHex(doc.ml_kem_pk), fromHex(doc.binding_sig));
  } catch {
    return false;
  }
}

export interface StoredWrapReport {
  protocolVersion: "v1" | "v2";
  parentBinding: string;
  childDelegation: string;
  zkPok: string;
  dnsAnchor: string;
  dnsAnchorName: string | null;
  childDsaSha3: string | null;
  badge?: string | null;
  algSuite?: string | null;
  certFirewall?: string | null;
  matchedIp?: string | null;
  matchedPort?: number | null;
  epSha3?: string | null;
  dnsQuorum?: string | null;
  ipfsLock?: string | null;
  ipfsCid?: string | null;
  ipfsEpoch?: number | null;
  issuedAt?: number | null;
  expiresAt?: number | null;
  genesis?: string | null;
  gateway?: string | null;
  reason?: string | null;
  title?: string | null;
}

export const wrapReports = new Map<string, StoredWrapReport>();

export function lockInspection(input: {
  host: string;
  fingerprint: string;
  tlsVersion: string;
  state: string;
  mode: string;
}): LockInspection {
  const report = wrapReports.get(input.host);
  const details = {
    protocolVersion: report?.protocolVersion || "v1",
    parentBinding: report?.parentBinding || null,
    childDelegation: report?.childDelegation || null,
    zkPok: report?.zkPok || null,
    dnsAnchor: report?.dnsAnchor || null,
    dnsAnchorName: report?.dnsAnchorName || null,
    childDsaSha3: report?.childDsaSha3 || null,
    badge: report?.badge || null,
    algSuite: report?.algSuite || null,
    zkChallenge: report?.zkPok || null,
    certFirewall: report?.certFirewall || null,
    matchedIp: report?.matchedIp || null,
    matchedPort: report?.matchedPort ?? null,
    epSha3: report?.epSha3 || null,
    dnsQuorum: report?.dnsQuorum || null,
    ipfsLock: report?.ipfsLock || "Not Enabled",
    ipfsCid: report?.ipfsCid || null,
    ipfsEpoch: report?.ipfsEpoch ?? null,
    issuedAt: report?.issuedAt ?? null,
    expiresAt: report?.expiresAt ?? null,
    genesis: report?.genesis || null,
    gateway: report?.gateway || null,
    reason: report?.reason || null,
  };
  if (input.state === "FAIL_CLOSED" || input.mode === "FAIL_CLOSED") {
    return {
      mode: "FAIL_CLOSED",
      lock: "red",
      host: input.host,
      fingerprint: input.fingerprint,
      tlsVersion: input.tlsVersion,
      layer: "Fail-closed",
      warning: report?.reason || "The origin leaf certificate changed. Session keys were zeroized until an explicit reset.",
      wrapperRepo: null,
      title: report?.reason ? report.title || "Tamper / Cert-Firewall Violation / Rogue Reinstall" : "Fail-closed",
      suite: null,
      endToEnd: false,
      ...details,
      badge: report?.badge || "Tamper / Cert-Firewall Violation / Rogue Reinstall",
    };
  }
  if (input.mode === "IPFS_EXPIRED") {
    return {
      mode: "IPFS_EXPIRED",
      lock: "amber",
      host: input.host,
      fingerprint: input.fingerprint,
      tlsVersion: input.tlsVersion,
      layer: TWO_PARTY_TITLE,
      warning: "IPFS Anchor Expired — awaiting renewal",
      wrapperRepo: null,
      title: "IPFS Anchor Expired — awaiting renewal",
      suite: TWO_PARTY_SUITE,
      endToEnd: true,
      ...details,
      badge: "IPFS Anchor Expired — awaiting renewal",
    };
  }
  if (input.mode === "TWO_PARTY_PQC" || input.mode === "pqc-relay") {
    return {
      mode: "TWO_PARTY_PQC",
      lock: "green",
      host: input.host,
      fingerprint: input.fingerprint,
      tlsVersion: input.tlsVersion,
      layer: TWO_PARTY_TITLE,
      warning: null,
      wrapperRepo: null,
      title: TWO_PARTY_TITLE,
      suite: TWO_PARTY_SUITE,
      endToEnd: true,
      ...details,
      parentBinding: report?.parentBinding || "verified",
      childDelegation: report?.childDelegation || "not-advertised",
      zkPok: report?.zkPok || "not-advertised",
      dnsAnchor: report?.dnsAnchor || "not-checked",
      badge: report?.badge || "Verified 2-Tier",
    };
  }
  return {
    mode: "UNIDIRECTIONAL",
    lock: "maroon",
    host: input.host,
    fingerprint: input.fingerprint,
    tlsVersion: input.tlsVersion,
    layer: UNIDIRECTIONAL_LAYER,
    warning: UNIDIRECTIONAL_WARNING,
    wrapperRepo: WRAPPER_REPO,
    title: "Unidirectional browser-side overlay",
    suite: null,
    endToEnd: false,
    badge: "Browser-side PQC overlay only",
    ipfsLock: "Not Enabled",
  };
}

function headerEnd(buffer: Buffer): number {
  return buffer.indexOf("\r\n\r\n");
}

function contentLength(header: string): number | null {
  const match = /content-length:\s*(\d+)/i.exec(header);
  return match ? Number(match[1]) : null;
}

function decodeChunked(body: Buffer): Buffer | null {
  const parts: Buffer[] = [];
  let offset = 0;
  while (offset < body.length) {
    const lineEnd = body.indexOf("\r\n", offset);
    if (lineEnd < 0) return null;
    const size = Number.parseInt(body.subarray(offset, lineEnd).toString("latin1"), 16);
    if (!Number.isFinite(size)) return null;
    if (size === 0) return Buffer.concat(parts);
    const start = lineEnd + 2;
    const end = start + size;
    if (body.length < end + 2) return null;
    parts.push(body.subarray(start, end));
    offset = end + 2;
  }
  return null;
}

const leftovers = new WeakMap<tls.TLSSocket, Buffer>();
const lastActivity = new WeakMap<tls.TLSSocket, number>();

// Node HTTPS origins close idle keep-alive connections after 5 seconds. Reuse only recently active
// connections; the peer may already have closed an older one before this process observes the close.
const MAX_REUSE_IDLE_MS = 3_000;

export function needsFreshWrapConnection(socket: tls.TLSSocket): boolean {
  const last = lastActivity.get(socket);
  return socket.destroyed || !socket.writable || socket.readableEnded || socket.writableEnded ||
    (last !== undefined && Date.now() - last >= MAX_REUSE_IDLE_MS);
}

export function readHttpMessage(socket: tls.TLSSocket): Promise<{ status: number; headers: Record<string, string>; body: Buffer }> {
  return new Promise((resolve, reject) => {
    let buf = leftovers.get(socket) ?? Buffer.alloc(0);
    leftovers.delete(socket);
    const finish = (status: number, headers: Record<string, string>, body: Buffer, consumed: number) => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
      socket.off("close", onClose);
      if (consumed < buf.length) leftovers.set(socket, buf.subarray(consumed));
      lastActivity.set(socket, Date.now());
      resolve({ status, headers, body });
    };
    const parseHeaders = (header: string) => {
      const headers: Record<string, string> = {};
      for (const line of header.split("\r\n").slice(1)) {
        const idx = line.indexOf(":");
        if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
      }
      return headers;
    };
    const tryFinish = (closed: boolean) => {
      const split = headerEnd(buf);
      if (split < 0) return false;
      const header = buf.subarray(0, split).toString("latin1");
      const headers = parseHeaders(header);
      const status = Number(header.split(" ")[1] || 0);
      const rest = buf.subarray(split + 4);
      const length = contentLength(header);
      if (length != null) {
        if (rest.length < length) return false;
        finish(status, headers, rest.subarray(0, length), split + 4 + length);
        return true;
      }
      if (/transfer-encoding:\s*chunked/i.test(header)) {
        const decoded = decodeChunked(rest);
        if (!decoded) return false;
        const rawEnd = rest.indexOf("\r\n0\r\n\r\n");
        finish(status, headers, decoded, rawEnd >= 0 ? split + 4 + rawEnd + 7 : buf.length);
        return true;
      }
      if (closed) {
        finish(status, headers, rest, buf.length);
        return true;
      }
      return false;
    };
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      tryFinish(false);
    };
    const onEnd = () => {
      if (!tryFinish(true)) reject(new Error("incomplete HTTP response"));
    };
    const onClose = () => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
      socket.off("close", onClose);
      if (!tryFinish(true)) reject(new Error("incomplete HTTP response"));
    };
    const onError = (err: Error) => {
      socket.off("data", onData);
      socket.off("end", onEnd);
      socket.off("close", onClose);
      reject(err);
    };
    socket.on("data", onData);
    socket.on("end", onEnd);
    socket.on("error", onError);
    socket.on("close", onClose);
    if (buf.length && tryFinish(false)) return;
    if (socket.destroyed || socket.readableEnded) onClose();
  });
}

export function writeHttp(socket: tls.TLSSocket, method: string, path: string, host: string, body?: string, extra: Record<string, string> = {}): void {
  const payload = body ?? "";
  const headers = {
    Host: host,
    Connection: "keep-alive",
    "Content-Length": String(Buffer.byteLength(payload)),
    ...extra,
  };
  const lines = [`${method} ${path} HTTP/1.1`, ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`), "", payload];
  socket.write(lines.join("\r\n"));
}

export async function discoverWrap(socket: tls.TLSSocket, host: string, pkTls: Uint8Array): Promise<WrapDiscovery | "absent" | "invalid"> {
  const pending = readHttpMessage(socket);
  writeHttp(socket, "GET", WRAP_WELL_KNOWN, host);
  const response = await pending;
  if (response.status !== 200) return "absent";
  try {
    const doc = JSON.parse(response.body.toString("utf8")) as WrapDiscovery;
    if (!isWrapProtocol(doc)) return "absent";
    return verifyDiscovery(doc, pkTls) ? doc : "invalid";
  } catch {
    return "absent";
  }
}

export async function completeWrapHandshake(
  socket: tls.TLSSocket,
  host: string,
  pkTls: Uint8Array,
  discovery: WrapDiscovery,
  keyring: DynamicKeyring,
): Promise<WrapSession> {
  const sid = random(32);
  const encapsulated = kemEncapsulate(discovery.ml_kem_suite, fromHex(discovery.ml_kem_pk));
  const sigma = signBinding(keyring, pkTls, sid);
  const slh = signBackup(keyring, pkTls, sid);
  // F16: Ephemeral X25519 keypair + F23: endpoint_nonce + F3: directional_nonces capability
  const clientX25519 = generateX25519Keypair();
  const endpointNonce = hex(random(32));
  const pending = readHttpMessage(socket);
  writeHttp(
    socket,
    "POST",
    discovery.handshake_path,
    host,
    JSON.stringify({
      sid: hex(sid),
      pkBr: hex(keyring.mlDsaPublic),
      slhPk: hex(keyring.slhPublic),
      ct: hex(encapsulated.ciphertext),
      sigma: hex(sigma),
      slhSig: hex(slh),
      directional_nonces: true,
      client_x25519_pub: Buffer.from(clientX25519.publicKeyRaw).toString("base64"),
      endpoint_nonce: endpointNonce,
    }),
    { "Content-Type": "application/json" },
  );
  const response = await pending;
  if (response.status !== 200) throw new Error("two-party handshake rejected");
  // Wave 2: an unparseable (or non-object) 200 handshake reply is rejected, never treated as {}.
  let parsedReply: unknown;
  try {
    parsedReply = JSON.parse(response.body.toString("utf8"));
  } catch {
    throw new Error("FAIL_CLOSED: two-party handshake reply is not valid JSON");
  }
  if (!parsedReply || typeof parsedReply !== "object" || Array.isArray(parsedReply)) {
    throw new Error("FAIL_CLOSED: two-party handshake reply is not a JSON object");
  }
  const respJson = parsedReply as Record<string, unknown>;
  const directionalNonces = respJson.directional_nonces === true;
  // N10: once the server states its TLS secret mode, the newer handshake fields it implies are required.
  const ssTlsMode = typeof respJson.ss_tls_mode === "string" ? respJson.ss_tls_mode : null;
  const hasServerX25519 = typeof respJson.server_x25519_pub === "string" && respJson.server_x25519_pub.length > 0;
  if (ssTlsMode === "x25519_ephemeral" && !hasServerX25519) throw new Error("handshake reply omitted server_x25519_pub for ephemeral mode");
  if (hasServerX25519 && ssTlsMode !== null && ssTlsMode !== "x25519_ephemeral") throw new Error("handshake reply ss_tls_mode mismatch");
  if (typeof respJson.sid === "string" && respJson.sid.toLowerCase() !== hex(sid)) throw new Error("handshake reply sid mismatch");
  let ssTls: Uint8Array;
  let ephemeralX25519 = false;
  if (typeof respJson.server_x25519_pub === "string" && respJson.server_x25519_pub.length > 0) {
    const serverPubRaw = new Uint8Array(Buffer.from(respJson.server_x25519_pub, "base64"));
    const ssEph = x25519SharedSecret(clientX25519.privateKey, serverPubRaw);
    if (!ssEph) throw new Error("invalid server_x25519_pub");
    ssTls = sha3(concat(pkTls, sid, ssEph));
    ssEph.fill(0);
    ephemeralX25519 = true;
  } else {
    ssTls = sha3(concat(pkTls, sid));
  }
  // Wave 2 / N10: canonical ML-DSA-65 server_hs_sig over the negotiated handshake reply fields.
  // Required whenever discovery advertises the capability or the reply carries the signature.
  const advertisedHsSig = discovery.handshake_capabilities?.server_hs_sig === true;
  const rawHsSig = respJson.server_hs_sig;
  const offeredHsSig = rawHsSig !== undefined && rawHsSig !== null;
  if (advertisedHsSig || offeredHsSig) {
    if (typeof rawHsSig !== "string" || rawHsSig.length === 0) {
      encapsulated.sharedSecret.fill(0);
      throw new Error("FAIL_CLOSED: server advertised server_hs_sig capability but omitted or malformed server_hs_sig");
    }
    const sig = new Uint8Array(Buffer.from(respJson.server_hs_sig as string, "base64"));
    const ok = verifyServerHandshakeSignature(
      fromHex(discovery.ml_dsa_pk),
      {
        sidHex: hex(sid),
        pkTlsSha3Hex: hex(sha3(pkTls)),
        aead: typeof respJson.aead === "string" ? respJson.aead : "AES-256-GCM",
        ssTlsMode: ssTlsMode ?? "pk_tls_bind",
        directionalNonces: Boolean(respJson.directional_nonces),
        serverX25519PubB64: typeof respJson.server_x25519_pub === "string" ? respJson.server_x25519_pub : undefined,
        window: typeof respJson.window === "number" ? respJson.window : 64,
      },
      sig,
    );
    if (!ok) {
      encapsulated.sharedSecret.fill(0);
      throw new Error("FAIL_CLOSED: server_hs_sig verification failed (possible handshake downgrade/tamper)");
    }
  }
  const secrets = deriveHybridKeys({
    sid,
    ssPqc: encapsulated.sharedSecret,
    ssTls,
    pkTls,
    sigmaBr: sigma,
  });
  encapsulated.sharedSecret.fill(0);
  // N10: the server authenticates the handshake reply with sync_mac under kSync; verify it when offered.
  if (typeof respJson.sync_mac === "string" && respJson.sync_mac.length > 0) {
    const offered = new Uint8Array(Buffer.from(respJson.sync_mac, "base64"));
    const expected = syncMac(secrets.kSync, sid, 0, pkTls);
    if (offered.length !== expected.length || !crypto.timingSafeEqual(offered, expected)) {
      throw new Error("handshake reply sync_mac rejected");
    }
  }
  return { discovery, sid, secrets, nTx: 0, nRx: 0, directionalNonces, ephemeralX25519, endpointNonce };
}

export function sealTunnel(
  session: WrapSession,
  pkTls: Uint8Array,
  plaintext: Uint8Array,
  direction: EnvelopeDirection = "c2s",
): { n: number; ciphertext: string; tag: string } {
  session.nTx += 1;
  const nonce = envelopeNonce(session.secrets.kSess, session.nTx, direction);
  const aad = concat(uint64be(session.nTx), cookieAad(pkTls, session.sid, session.nTx));
  const sealed = aeadSeal("AES-256-GCM", session.secrets.kSess, nonce, plaintext, aad);
  return { n: session.nTx, ciphertext: hex(sealed.ciphertext), tag: hex(sealed.tag) };
}

export function openTunnel(
  session: WrapSession,
  pkTls: Uint8Array,
  envelope: { n: number; ciphertext: string; tag: string },
  direction: EnvelopeDirection = "c2s",
): Uint8Array | null {
  if (envelope.n <= session.nRx) return null;
  const nonce = envelopeNonce(session.secrets.kSess, envelope.n, direction);
  const aad = concat(uint64be(envelope.n), cookieAad(pkTls, session.sid, envelope.n));
  const plain = aeadOpen("AES-256-GCM", session.secrets.kSess, nonce, { ciphertext: fromHex(envelope.ciphertext), tag: fromHex(envelope.tag) }, aad);
  if (!plain) return null;
  session.nRx = envelope.n;
  return plain;
}

export async function tunnelHttp(
  socket: tls.TLSSocket,
  host: string,
  pkTls: Uint8Array,
  session: WrapSession,
  request: { method: string; path: string; headers?: Record<string, string>; body?: string },
): Promise<{ status: number; headers: Record<string, string>; body: string }> {
  const sealed = sealTunnel(session, pkTls, utf8(JSON.stringify(request)), "c2s");
  const pending = readHttpMessage(socket);
  writeHttp(socket, "POST", session.discovery.tunnel_path, host, JSON.stringify({ sid: hex(session.sid), ...sealed }), {
    "Content-Type": "application/json",
  });
  const response = await pending;
  if (response.status !== 200) throw new Error("tunnel rejected");
  const envelope = JSON.parse(response.body.toString("utf8")) as { n: number; ciphertext: string; tag: string };
  const replyDir: EnvelopeDirection = session.directionalNonces ? "s2c" : "c2s";
  const plain = openTunnel(session, pkTls, envelope, replyDir);
  if (!plain) throw new Error("tunnel authentication failed");
  return JSON.parse(new TextDecoder().decode(plain)) as { status: number; headers: Record<string, string>; body: string };
}

export function acceptWrapHandshake(
  body: {
    sid: string;
    pkBr: string;
    slhPk?: string;
    ct: string;
    sigma: string;
    slhSig?: string;
    directional_nonces?: boolean;
    client_x25519_pub?: string;
    endpoint_nonce?: string;
  },
  pkTls: Uint8Array,
  keyring: DynamicKeyring,
): WrapSession | null {
  const sid = fromHex(body.sid);
  const pkBr = fromHex(body.pkBr);
  const sigma = fromHex(body.sigma);
  if (!verifyBinding(pkBr, pkTls, sid, sigma)) return null;
  if (body.slhPk && body.slhSig && !verifyBackup(fromHex(body.slhPk), pkTls, sid, fromHex(body.slhSig))) return null;
  const ssPqc = kemDecapsulate(keyring.kem.name, keyring.kem.secretKey, fromHex(body.ct));
  let ssTls: Uint8Array;
  let serverX25519PubB64: string | undefined;
  let ephemeralX25519 = false;
  if (typeof body.client_x25519_pub === "string" && body.client_x25519_pub.length > 0) {
    const clientPubRaw = new Uint8Array(Buffer.from(body.client_x25519_pub, "base64"));
    const serverX25519 = generateX25519Keypair();
    const ssEph = x25519SharedSecret(serverX25519.privateKey, clientPubRaw);
    if (!ssEph) {
      ssPqc.fill(0);
      return null;
    }
    ssTls = sha3(concat(pkTls, sid, ssEph));
    ssEph.fill(0);
    serverX25519PubB64 = Buffer.from(serverX25519.publicKeyRaw).toString("base64");
    ephemeralX25519 = true;
  } else {
    ssTls = sha3(concat(pkTls, sid));
  }
  const secrets = deriveHybridKeys({ sid, ssPqc, ssTls, pkTls, sigmaBr: sigma });
  ssPqc.fill(0);
  return {
    discovery: buildDiscovery(pkTls, keyring),
    sid,
    secrets,
    nTx: 0,
    nRx: 0,
    directionalNonces: body.directional_nonces === true,
    ephemeralX25519,
    endpointNonce: body.endpoint_nonce,
    serverX25519PubB64,
  };
}

