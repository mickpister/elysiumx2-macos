import crypto from "node:crypto";
import { hex, sha3 } from "./bytes.js";
import { discoveryFirewall, isIpv6, normalizeIp, verifyCertFirewall } from "./cert-firewall.js";
import { extractP384UncompressedFromSpki, verifyTaprootMerge } from "./taproot-merge.js";
import { anchorName, lookupDnsAnchor, lookupTxtQuorum, parseAnchorTxt, v6AnchorName, type DnsQuorum } from "./dns-anchor.js";
import { compressedP256, decodePublicKey, verifyEcdsaP256 } from "./hybrid-sig.js";
import { childDelegationDigest, childDelegationHash, childPublicKeyHex } from "./wrap-v2.js";
import { fromHex } from "./bytes.js";
import {
  fileAnchorCache,
  memoryAnchorCache,
  parentFingerprint,
  parseAnchorTime,
  ROGUE_REINSTALL,
  verifyIpfsLock,
  type AnchorCache,
  type AnchorFetcher,
  type IpfsLockResult,
} from "./ipfs-lock.js";
import type { WrapDiscovery } from "./wrap.js";
import type { WrapV2Report } from "./wrap-v2.js";

export interface CoherenceDetails {
  outcome: "green" | "amber" | "red";
  badge: string;
  title: string;
  algSuite: string;
  tlsVersion: string;
  zkChallenge: string;
  certFirewall: string;
  matchedIp: string | null;
  matchedPort: number | null;
  epSha3: string | null;
  dnsQuorum: string;
  dnsConfirmed: boolean;
  taprootMerge?: "verified" | "absent" | "failed";
  ipfsLock: "Enabled" | "Not Enabled";
  ipfsCid: string | null;
  ipfsEpoch: number | null;
  issuedAt: number | null;
  expiresAt: number | null;
  genesis: string | null;
  gateway: string | null;
  reason: string | null;
}

export interface CoherenceOptions {
  txtLookup?: (name: string) => Promise<string[]>;
  quorumLookup?: (name: string) => Promise<DnsQuorum>;
  anchorFetch?: AnchorFetcher;
  cache?: AnchorCache;
  now?: number;
  cacheFile?: string;
}

const sharedCache = memoryAnchorCache();

export function defaultAnchorCache(cacheFile?: string): AnchorCache {
  return cacheFile ? fileAnchorCache(cacheFile) : sharedCache;
}

function liveParent(doc: WrapDiscovery): { fp: string; ecdsaPk: Uint8Array | null; mldsaPk: Uint8Array | null } {
  const extra = doc as WrapDiscovery & {
    parent_ecdsa_pk?: string;
    parent_pub_fp?: string;
    parent_mldsa_pk?: string;
    parent_pub_b64?: string;
    parent_mldsa65_pub_b64?: string;
  };
  const ecdsaPk = decodePublicKey(extra.parent_pub_b64) || decodePublicKey(extra.parent_ecdsa_pk);
  const mldsaPk = decodePublicKey(extra.parent_mldsa65_pub_b64) || decodePublicKey(extra.parent_mldsa_pk);
  const compressed = ecdsaPk ? compressedP256(ecdsaPk) : null;
  const fp = extra.parent_pub_fp || (compressed ? parentFingerprint(compressed) : mldsaPk ? parentFingerprint(mldsaPk) : "");
  return { fp: fp.toLowerCase(), ecdsaPk: compressed ?? ecdsaPk, mldsaPk };
}

export async function verifyBroadcastCoherence(input: {
  host: string;
  port: number;
  remoteAddress: string;
  tlsVersion: string;
  pkTls: Uint8Array;
  doc: WrapDiscovery;
  v2: WrapV2Report;
  options?: CoherenceOptions;
}): Promise<CoherenceDetails> {
  const options = input.options || {};
  const pkTlsSha3 = hex(sha3(input.pkTls));
  const childFp = (childDelegationHash(input.doc) || (input.doc as WrapDiscovery & { child_pub_fp?: string }).child_pub_fp || "").toLowerCase();
  const parent = liveParent(input.doc);
  const algSuite = (input.doc as WrapDiscovery & { alg_suite?: string }).alg_suite || (input.tlsVersion.includes("1.3") ? "X25519MLKEM768" : input.tlsVersion);

  const quorumOf = async (name: string): Promise<DnsQuorum> => {
    if (options.quorumLookup) return options.quorumLookup(name);
    if (options.txtLookup) {
      const records = await options.txtLookup(name);
      return { records, quorum: records.length ? "ok" : "none", answered: records.length ? 1 : 0 };
    }
    return lookupTxtQuorum(name);
  };

  const publishedAnchor = anchorName(input.host, input.doc.dns_anchor_record);
  const v4 = await quorumOf(publishedAnchor);
  const v6 = await quorumOf(v6AnchorName(input.host));
  const fields = { ...parseAnchorTxt(v4.records), ...parseAnchorTxt(v6.records) };
  const dnsQuorum = v4.quorum === "split" || v6.quorum === "split" ? "split" : v4.quorum === "ok" || v6.quorum === "ok" ? "majority" : "unconfigured";

  const dnsConfirmed = dnsQuorum === "majority" || input.v2.dnsAnchor === "verified";
  let taprootStatus: "verified" | "absent" | "failed" = "absent";

  const base = (outcome: CoherenceDetails["outcome"], title: string, reason: string | null, ipfs: IpfsLockResult | null, firewallStatus: string, matchedIp: string | null, matchedPort: number | null, epSha3: string | null): CoherenceDetails => ({
    outcome,
    badge:
      outcome === "green"
        ? ipfs?.outcome === "verified"
          ? "Verified 3-Tier IPFS-Locked"
          : dnsConfirmed
            ? "Verified 2-Tier"
            : "Verified (DNS not confirmed)"
        : outcome === "amber"
          ? "IPFS Anchor Expired — awaiting renewal"
          : title,
    title,
    algSuite,
    tlsVersion: input.tlsVersion,
    zkChallenge: input.v2.zkPok,
    certFirewall: firewallStatus,
    matchedIp,
    matchedPort,
    epSha3,
    dnsQuorum,
    dnsConfirmed,
    taprootMerge: taprootStatus,
    ipfsLock: ipfs?.enabled ? "Enabled" : "Not Enabled",
    ipfsCid: ipfs?.cid || fields.ipfs_cid || null,
    ipfsEpoch: ipfs?.epoch ?? (fields.ipfs_epoch ? Number(fields.ipfs_epoch) : null),
    issuedAt: ipfs?.issuedAt ?? null,
    expiresAt: ipfs?.expiresAt ?? parseAnchorTime(fields.ipfs_exp),
    genesis: ipfs?.genesis || null,
    gateway: ipfs?.gateway || null,
    reason,
  });

  const extra = input.doc as WrapDiscovery & { parent_ecdsa_sig?: string; child_delegation?: { ecdsa_sig?: string; child_pk?: string } };
  const ecdsaSig = extra.parent_ecdsa_sig || extra.child_delegation?.ecdsa_sig;
  const childPkHex = childPublicKeyHex(input.doc);
  if (ecdsaSig && parent.ecdsaPk && childPkHex) {
    const digest = childDelegationDigest(input.pkTls, fromHex(childPkHex));
    if (!verifyEcdsaP256(parent.ecdsaPk, digest, ecdsaSig)) {
      return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "hybrid ECDSA delegation rejected", null, "not-checked", null, null, null);
    }
  }

  if (dnsQuorum === "split") {
    return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "DNS TXT quorum split", null, "not-checked", null, null, null);
  }

  if (childFp && input.v2.protocolVersion === "v2") {
    const anchor = await lookupDnsAnchor(input.host, childFp, input.doc.dns_anchor_record, async () => v4.records);
    if (anchor.status === "mismatch") {
      return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "DNS anchor mismatch", null, "not-checked", null, null, null);
    }
  }

  const advertised = discoveryFirewall(input.doc);
  if (fields.ep_sha3 && !advertised) {
    return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "endpoint_firewall missing", null, "failed", input.remoteAddress, input.port, fields.ep_sha3);
  }
  if (advertised && fields.ep_sha3 && advertised.ep_sha3.toLowerCase() !== fields.ep_sha3.toLowerCase()) {
    return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "ep_sha3 DNS mismatch", null, "failed", input.remoteAddress, input.port, advertised.ep_sha3);
  }
  const firewall = verifyCertFirewall(advertised, {
    host: input.host,
    port: input.port,
    remoteAddress: input.remoteAddress,
    pkTlsSha3,
  });
  if (!firewall.ok) {
    return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", `cert-firewall ${firewall.reason}`, null, "failed", firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
  }

  // F14: Reverse-compatible Taproot-style ECDSA P-384 curve merge verification
  if (input.doc.taproot_merge) {
    const liveLeafHex = extractP384UncompressedFromSpki(input.pkTls);
    if (!liveLeafHex) {
      taprootStatus = "failed";
      return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "taproot_merge requires P-384 TLS leaf certificate", null, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
    }
    const normRemote = normalizeIp(input.remoteAddress || "");
    const observedV6 = isIpv6(normRemote) ? normRemote : (input.doc.taproot_merge.bound_ipv6 || "");
    const observedV4 = isIpv6(normRemote) ? (input.doc.taproot_merge.bound_ipv4 || "") : normRemote;
    const dsaSha256 = crypto.createHash("sha256").update(fromHex(input.doc.ml_dsa_pk)).digest("hex");
    const kemSha256 = crypto.createHash("sha256").update(fromHex(input.doc.ml_kem_pk)).digest("hex");
    const mergeRes = verifyTaprootMerge(input.doc.taproot_merge, {
      domain: input.host,
      ipv4: observedV4,
      ipv6: observedV6,
      port: input.port,
      pqcMldsa65PubSha256: dsaSha256,
      pqcMlkem768PubSha256: kemSha256,
      liveLeafPubKeyHex: liveLeafHex,
    });
    if (!mergeRes.valid) {
      taprootStatus = "failed";
      // Claim #4 diagnostic: separate PQC key drift (declared PQC key hashes differ from the live manifest) from curve/domain/IP errors.
      const declaredDsa = (input.doc.taproot_merge.pqc_mldsa65_pub_sha256 || "").trim().toLowerCase();
      const declaredKem = (input.doc.taproot_merge.pqc_mlkem768_pub_sha256 || "").trim().toLowerCase();
      const pqcKeyMismatch = Boolean((declaredDsa && declaredDsa !== dsaSha256) || (declaredKem && declaredKem !== kemSha256));
      const mergeReason = mergeRes.reason || "taproot_merge curve check failed";
      return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", pqcKeyMismatch ? mergeReason + "; taproot PQC key mismatch" : mergeReason, null, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
    }
    taprootStatus = "verified";
  }

  if (fields.parent_pub_fp && parent.fp && fields.parent_pub_fp.toLowerCase() !== parent.fp) {
    return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "parent_pub_fp mismatch", null, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
  }
  if (fields.child_pub_fp && childFp && fields.child_pub_fp.toLowerCase() !== childFp) {
    return base("red", "Tamper / Cert-Firewall Violation / Rogue Reinstall", "child_pub_fp mismatch", null, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
  }

  const cache = options.cache ?? defaultAnchorCache(options.cacheFile);
  const ipfs = await verifyIpfsLock({
    dns: {
      ipfsCid: fields.ipfs_cid,
      ipfsExp: fields.ipfs_exp,
      ipfsEpoch: fields.ipfs_epoch ? Number(fields.ipfs_epoch) : undefined,
      alg: fields.alg,
    },
    live: {
      domain: input.host,
      parentPubFp: parent.fp,
      childPubFp: childFp || fields.child_pub_fp || "",
      epSha3: (firewall.epSha3 || fields.ep_sha3 || "").toLowerCase(),
      parent: { ecdsaPk: parent.ecdsaPk, mldsaPk: parent.mldsaPk },
      port: input.port,
    },
    cache,
    now: options.now,
    fetchBytes: options.anchorFetch,
  });

  if (ipfs.outcome === "failed") {
    const title = ipfs.reason === ROGUE_REINSTALL ? ROGUE_REINSTALL : "Tamper / Cert-Firewall Violation / Rogue Reinstall";
    return base("red", title, ipfs.reason, ipfs, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
  }
  if (ipfs.outcome === "expired") {
    return base("amber", "IPFS Anchor Expired — awaiting renewal", ipfs.reason, ipfs, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
  }
  const title = ipfs.outcome === "verified" ? "Verified 3-Tier IPFS-Locked" : dnsConfirmed ? "Verified 2-Tier" : "Verified (DNS not confirmed)";
  return base("green", title, null, ipfs, firewall.status, firewall.matchedIp, firewall.matchedPort, firewall.epSha3);
}
