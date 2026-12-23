import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type tls from "node:tls";
import { concat, fromHex, hex, random, sha3, utf8 } from "./bytes.js";
import { normalizeEndpointFirewallPolicy, type CertFirewallDoc } from "./cert-firewall.js";
import { lookupDnsAnchor, type DnsAnchorResult } from "./dns-anchor.js";
import { decodeSpki, verifyParentDelegationSig } from "./parent-sig.js";
import { certbotZkProve, certbotZkVerify, compressP256, p256PublicFromSecret, schnorrProve, schnorrVerify } from "./schnorr.js";
import { readHttpMessage, writeHttp, WRAP_PROTOCOL_V2, WRAP_ZK_CHALLENGE, type WrapDiscovery } from "./wrap.js";

export const CHILD_DELEGATION_LABEL = "ELYSIUMX2-CHILD-DELEGATION-V2";
export const LABEL_CHILD_DELEGATION = CHILD_DELEGATION_LABEL;
const DELEGATION_ADDITIVE = ["alg_suite", "bound_ips", "bound_ipv6", "bound_ports", "bound_tcp6_ports", "expires_at", "ipfs_cid", "ipfs_epoch", "protocol_version"] as const;

export interface ChildDelegation {
  child_pk: string;
  child_dsa_sha3: string;
  parent_pk_tls_sha3_256: string;
  sig: string;
}

export interface WrapV2Report {
  protocolVersion: "v1" | "v2";
  parentBinding: "verified" | "failed" | "absent";
  childDelegation: "verified" | "failed" | "not-advertised";
  zkPok: "verified" | "failed" | "not-advertised";
  dnsAnchor: "verified" | "unconfigured" | "mismatch" | "not-checked";
  dnsConfirmed?: boolean;
  dnsAnchorName: string | null;
  childDsaSha3: string | null;
}

export function advertisesV2(doc: WrapDiscovery): boolean {
  const versions = doc.supported_versions || [];
  return (
    doc.protocol === WRAP_PROTOCOL_V2 ||
    versions.includes(WRAP_PROTOCOL_V2) ||
    Boolean(doc.child_delegation) ||
    Boolean(doc.zk_challenge_path)
  );
}

export function childDelegationDigest(pkTls: Uint8Array, childPk: Uint8Array): Uint8Array {
  return sha3(concat(pkTls, childPk, utf8(CHILD_DELEGATION_LABEL)));
}

export function signChildDelegation(secretKey: Uint8Array, pkTls: Uint8Array, childPk: Uint8Array): Uint8Array {
  return ml_dsa65.sign(childDelegationDigest(pkTls, childPk), secretKey);
}

function decodeKeyMaterial(text: string | undefined): Uint8Array | null {
  if (!text) return null;
  const clean = text.trim();
  if (/^[0-9a-fA-F]+$/.test(clean) && clean.length % 2 === 0) {
    try {
      return fromHex(clean);
    } catch {
      return null;
    }
  }
  try {
    const decoded = Uint8Array.from(Buffer.from(clean, "base64"));
    return decoded.length ? decoded : null;
  } catch {
    return null;
  }
}

function field(doc: WrapDiscovery, key: string): unknown {
  const delegation = (doc.child_delegation || {}) as Record<string, unknown>;
  if (delegation[key] !== undefined) return delegation[key];
  return (doc as unknown as Record<string, unknown>)[key];
}

export function childDelegationHash(doc: WrapDiscovery): string | null {
  const value = field(doc, "pk_child_dsa_sha3_256") || field(doc, "child_dsa_sha3") || doc.child_pub_fp;
  return typeof value === "string" && value ? value.toLowerCase() : null;
}

export function childPublicKeyHex(doc: WrapDiscovery): string | null {
  const value = field(doc, "child_pk") || field(doc, "zk_pub_y");
  return typeof value === "string" && value ? value : null;
}

function signedField(doc: WrapDiscovery, key: string): unknown {
  const delegation = (doc.child_delegation || {}) as Record<string, unknown>;
  return delegation[key];
}

export function delegationPayload(doc: WrapDiscovery): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    version: signedField(doc, "version") ?? field(doc, "version"),
    domain: signedField(doc, "domain") ?? field(doc, "domain"),
    pk_tls_sha3_256: signedField(doc, "pk_tls_sha3_256") ?? doc.pk_tls_sha3_256,
    pk_child_dsa_sha3_256: signedField(doc, "pk_child_dsa_sha3_256") ?? signedField(doc, "child_dsa_sha3") ?? field(doc, "pk_child_dsa_sha3_256"),
    ml_kem_suite: signedField(doc, "ml_kem_suite") ?? doc.ml_kem_suite,
    ml_kem_pk: signedField(doc, "ml_kem_pk") ?? doc.ml_kem_pk,
    ml_dsa_pk: signedField(doc, "ml_dsa_pk") ?? doc.ml_dsa_pk,
    zk_pub_y: signedField(doc, "zk_pub_y") ?? signedField(doc, "child_pk"),
    issued_at: signedField(doc, "issued_at") ?? field(doc, "issued_at"),
    valid_until: signedField(doc, "valid_until") ?? field(doc, "valid_until"),
    parent_alg: signedField(doc, "parent_alg") ?? field(doc, "parent_alg"),
  };
  const firewall = signedField(doc, "endpoint_firewall") as CertFirewallDoc | undefined;
  if (firewall) payload.endpoint_firewall = firewall;
  const ep = signedField(doc, "ep_sha3");
  if (ep) payload.ep_sha3 = ep;
  const spki = signedField(doc, "parent_root_spki") ?? doc.parent_root_spki;
  if (spki) payload.parent_root_spki = spki;
  for (const key of DELEGATION_ADDITIVE) {
    const value = signedField(doc, key);
    if (value !== undefined) payload[key] = value;
  }
  return payload;
}

export function canonicalDelegationBytes(payload: Record<string, unknown>): Uint8Array {
  const baseObj: Record<string, unknown> = {
    version: payload.version,
    domain: payload.domain,
    pk_tls_sha3_256: payload.pk_tls_sha3_256,
    pk_child_dsa_sha3_256: payload.pk_child_dsa_sha3_256,
    ml_kem_suite: payload.ml_kem_suite,
    ml_kem_pk: payload.ml_kem_pk,
    ml_dsa_pk: payload.ml_dsa_pk,
    zk_pub_y: payload.zk_pub_y,
    issued_at: payload.issued_at,
    valid_until: payload.valid_until,
    parent_alg: payload.parent_alg,
  };
  if (payload.endpoint_firewall) baseObj.endpoint_firewall = normalizeEndpointFirewallPolicy(payload.endpoint_firewall as CertFirewallDoc);
  if (payload.ep_sha3) baseObj.ep_sha3 = payload.ep_sha3;
  if (payload.parent_root_spki) baseObj.parent_root_spki = payload.parent_root_spki;
  for (const key of DELEGATION_ADDITIVE) {
    if (payload[key] !== undefined) baseObj[key] = payload[key];
  }
  return utf8(LABEL_CHILD_DELEGATION + "\n" + JSON.stringify(baseObj));
}

function parseDelegationTime(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value > 1_000_000_000_000 ? Math.floor(value / 1000) : value;
  if (typeof value !== "string" || !value.trim()) return null;
  const numeric = Number(value);
  if (Number.isFinite(numeric) && /^\d+$/.test(value.trim())) return numeric > 1_000_000_000_000 ? Math.floor(numeric / 1000) : numeric;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? Math.floor(parsed / 1000) : null;
}

function verifyCertbotDelegation(doc: WrapDiscovery, pkTls: Uint8Array): boolean {
  const payload = delegationPayload(doc);
  const required = ["version", "domain", "pk_tls_sha3_256", "pk_child_dsa_sha3_256", "ml_kem_suite", "ml_kem_pk", "ml_dsa_pk", "zk_pub_y", "issued_at", "valid_until", "parent_alg"];
  if (required.some((key) => payload[key] === undefined || payload[key] === null || payload[key] === "")) return false;
  if (String(payload.pk_tls_sha3_256).toLowerCase() !== hex(sha3(pkTls))) return false;
  const childBytes = decodeKeyMaterial(String(payload.ml_dsa_pk));
  if (!childBytes || hex(sha3(childBytes)) !== String(payload.pk_child_dsa_sha3_256).toLowerCase()) return false;
  const until = parseDelegationTime(payload.valid_until);
  if (until !== null && Math.floor(Date.now() / 1000) > until) return false;
  const signature = field(doc, "parent_delegation_sig");
  if (typeof signature !== "string" || !signature) return false;
  const spki = decodeSpki(typeof payload.parent_root_spki === "string" ? payload.parent_root_spki : null) || pkTls;
  return verifyParentDelegationSig(String(payload.parent_alg), spki, canonicalDelegationBytes(payload), signature);
}

function verifyLegacyDelegation(doc: WrapDiscovery, pkTls: Uint8Array): boolean {
  const delegation = doc.child_delegation;
  if (!delegation?.child_pk || !delegation.child_dsa_sha3 || !delegation.sig) return false;
  try {
    const childPk = fromHex(delegation.child_pk);
    if (delegation.parent_pk_tls_sha3_256 && delegation.parent_pk_tls_sha3_256 !== hex(sha3(pkTls))) return false;
    if (delegation.child_dsa_sha3 !== hex(sha3(childPk))) return false;
    const sig = fromHex(delegation.sig);
    if (sig.length !== 3309) return false;
    return ml_dsa65.verify(sig, childDelegationDigest(pkTls, childPk), fromHex(doc.ml_dsa_pk));
  } catch {
    return false;
  }
}

export function verifyChildDelegation(doc: WrapDiscovery, pkTls: Uint8Array): boolean {
  const delegation = doc.child_delegation;
  if (!delegation && !doc.parent_delegation_sig) return false;
  if (field(doc, "parent_delegation_sig") || field(doc, "pk_child_dsa_sha3_256")) return verifyCertbotDelegation(doc, pkTls);
  return verifyLegacyDelegation(doc, pkTls);
}

export function buildChildDelegation(pkTls: Uint8Array, childSecret: Uint8Array, mlDsaSecret: Uint8Array): ChildDelegation {
  const childPk = p256PublicFromSecret(childSecret);
  return {
    child_pk: hex(childPk),
    child_dsa_sha3: hex(sha3(childPk)),
    parent_pk_tls_sha3_256: hex(sha3(pkTls)),
    sig: hex(signChildDelegation(mlDsaSecret, pkTls, childPk)),
  };
}

export function decodeZkMaterial(text: string | undefined): Uint8Array | null {
  const decoded = decodeKeyMaterial(text);
  if (!decoded || decoded.length < 16 || decoded.length > 64) return null;
  return decoded;
}

export function zkPubYCompressed(childSecret: Uint8Array): string {
  return Buffer.from(compressP256(p256PublicFromSecret(childSecret))).toString("base64");
}

export function answerZkChallenge(childSecret: Uint8Array, nonceHex: string): { child_pk: string; R: string; s: string } {
  const childPk = p256PublicFromSecret(childSecret);
  const proof = schnorrProve(childSecret, childPk, fromHex(nonceHex), random(32));
  return { child_pk: hex(childPk), R: hex(proof.R), s: hex(proof.s) };
}

export function answerCertbotZkChallenge(
  childSecret: Uint8Array,
  pkTls: Uint8Array,
  sidText: string,
  challengeText: string,
): Record<string, string> | null {
  const sidBytes = decodeZkMaterial(sidText);
  const challengeBytes = decodeZkMaterial(challengeText);
  if (!sidBytes || !challengeBytes) return null;
  const proof = certbotZkProve(childSecret, pkTls, challengeBytes, sidBytes, random(32));
  return {
    protocol: WRAP_PROTOCOL_V2,
    pk_tls_sha3_256: hex(sha3(pkTls)),
    sid: hex(sidBytes),
    group: "P-256",
    commitment_R: Buffer.from(proof.rBytes).toString("base64"),
    response_s: Buffer.from(proof.sBytes).toString("base64"),
    pub_Y: Buffer.from(proof.yBytes).toString("base64"),
  };
}

function decodeBase64Exact(text: unknown): Uint8Array | null {
  if (typeof text !== "string" || !text) return null;
  try {
    const decoded = Uint8Array.from(Buffer.from(text, "base64"));
    return decoded.length ? decoded : null;
  } catch {
    return null;
  }
}

export function verifyZkPossessionProof(
  doc: WrapDiscovery,
  pkTls: Uint8Array,
  body: Record<string, unknown>,
  sidBytes: Uint8Array,
  challengeBytes: Uint8Array,
): boolean {
  if (typeof body.commitment_R !== "string" || !body.commitment_R) {
    if (typeof body.child_pk !== "string" || typeof body.R !== "string" || typeof body.s !== "string") return false;
    const schnorrExpected = field(doc, "child_pk");
    if (typeof schnorrExpected === "string" && schnorrExpected && body.child_pk.toLowerCase() !== schnorrExpected.toLowerCase()) return false;
    const expectedHash = childDelegationHash(doc);
    if (expectedHash) {
      const proofHash = hex(sha3(fromHex(body.child_pk)));
      const mlDsa = decodeKeyMaterial(typeof field(doc, "ml_dsa_pk") === "string" ? String(field(doc, "ml_dsa_pk")) : doc.ml_dsa_pk);
      const mlDsaHash = mlDsa ? hex(sha3(mlDsa)) : "";
      if (proofHash !== expectedHash && mlDsaHash !== expectedHash) return false;
    }
    return schnorrVerify(fromHex(body.child_pk), challengeBytes, fromHex(body.R), fromHex(body.s));
  }
  if (body.group !== "P-256") return false;
  const rBytes = decodeBase64Exact(body.commitment_R);
  const yBytes = decodeBase64Exact(body.pub_Y);
  const sBytes = decodeBase64Exact(body.response_s);
  if (!rBytes || !yBytes || !sBytes || sBytes.length !== 32) return false;
  const advertised = decodeKeyMaterial(typeof field(doc, "zk_pub_y") === "string" ? String(field(doc, "zk_pub_y")) : undefined);
  if (!advertised || advertised.length !== 33 || advertised.length !== yBytes.length) return false;
  if (!Buffer.from(advertised).equals(Buffer.from(yBytes))) return false;
  if (typeof body.pk_tls_sha3_256 === "string" && body.pk_tls_sha3_256.toLowerCase() !== hex(sha3(pkTls))) return false;
  if (typeof body.sid === "string" && body.sid) {
    const echoed = decodeZkMaterial(body.sid);
    if (!echoed || !Buffer.from(echoed).equals(Buffer.from(sidBytes))) return false;
  }
  return certbotZkVerify(rBytes, yBytes, sBytes, pkTls, challengeBytes, sidBytes);
}

export async function proveZkPossession(
  socket: tls.TLSSocket,
  host: string,
  doc: WrapDiscovery,
  pkTls: Uint8Array,
): Promise<boolean> {
  const path = doc.zk_challenge_path || WRAP_ZK_CHALLENGE;
  const sid = random(32);
  const challenge = random(32);
  const pending = readHttpMessage(socket);
  writeHttp(socket, "POST", path, host, JSON.stringify({ sid: hex(sid), challenge: hex(challenge) }), { "Content-Type": "application/json" });
  const response = await pending;
  if (response.status !== 200) return false;
  try {
    const body = JSON.parse(response.body.toString("utf8")) as Record<string, unknown>;
    return verifyZkPossessionProof(doc, pkTls, body, sid, challenge);
  } catch {
    return false;
  }
}

export async function verifyV2Advertisement(
  socket: tls.TLSSocket,
  host: string,
  pkTls: Uint8Array,
  doc: WrapDiscovery,
  lookup?: (name: string) => Promise<string[]>,
): Promise<{ ok: boolean; report: WrapV2Report }> {
  const v2 = advertisesV2(doc);
  const report: WrapV2Report = {
    protocolVersion: v2 ? "v2" : "v1",
    parentBinding: doc.binding_sig ? "verified" : "absent",
    childDelegation: "not-advertised",
    zkPok: "not-advertised",
    dnsAnchor: "not-checked",
    dnsAnchorName: null,
    childDsaSha3: childDelegationHash(doc),
  };
  if (!v2) return { ok: true, report };
  if (!verifyChildDelegation(doc, pkTls)) {
    report.childDelegation = "failed";
    report.parentBinding = doc.pk_tls_sha3_256 === hex(sha3(pkTls)) ? report.parentBinding : "failed";
    return { ok: false, report };
  }
  report.childDelegation = "verified";
  report.parentBinding = "verified";
  const zkOk = await proveZkPossession(socket, host, doc, pkTls);
  report.zkPok = zkOk ? "verified" : "failed";
  if (!zkOk) return { ok: false, report };
  const childHash = childDelegationHash(doc);
  if (!childHash) return { ok: false, report };
  const anchor: DnsAnchorResult = await lookupDnsAnchor(host, childHash, doc.dns_anchor_record, lookup);
  report.dnsAnchor = anchor.status;
  report.dnsConfirmed = anchor.status === "verified";
  report.dnsAnchorName = anchor.name;
  if (anchor.status === "mismatch") return { ok: false, report };
  return { ok: true, report };
}
