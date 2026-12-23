import fs from "node:fs";
import { hex, sha3 } from "./bytes.js";
import { canonicalBytes, canonicalJson, isCanonicalUtf8 } from "./canonical.js";
import { cidMatchesContent, cidV1RawSha256 } from "./cid.js";
import {
  CERTBOT_SIG_ALG,
  compressedP256,
  decodePublicKey,
  MLDSA65_PK_BYTES,
  verifyCertbotHybrid,
  type ParentKeys,
} from "./hybrid-sig.js";

export const IPFS_MAX_LIFETIME_SEC = 63072000;
export const IPFS_GATEWAYS = [
  "https://dweb.link/ipfs/",
  "https://ipfs.io/ipfs/",
  "https://gateway.pinata.cloud/ipfs/",
];
export const ANCHOR_WELL_KNOWN = "/.well-known/elysiumx2-anchor";
export const ROGUE_REINSTALL = "Rogue Reinstall / Root Mismatch Detected";
export const ENVELOPE_KEYS = ["ecdsa_sig_b64", "mldsa65_sig_b64", "payload", "sig_alg"] as const;
export const PAYLOAD_KEYS = [
  "alg_suite",
  "child_pub_fp",
  "domain",
  "ep_sha3",
  "ep_v6_sha3",
  "epoch",
  "expires_at",
  "issued_at",
  "parent_mldsa65_pub_b64",
  "parent_pub_b64",
  "parent_pub_fp",
  "prev_cid",
  "private_ports_salted_hash",
  "protocol_version",
  "subdomains",
] as const;

export interface AnchorPayload {
  alg_suite: string | null;
  child_pub_fp: string;
  domain: string;
  ep_sha3: string;
  ep_v6_sha3: string | null;
  epoch: number;
  expires_at: string | number;
  issued_at: string | number;
  parent_mldsa65_pub_b64: string;
  parent_pub_b64: string;
  parent_pub_fp: string;
  prev_cid: string | null;
  private_ports_salted_hash: string | null;
  protocol_version: string | null;
  subdomains: string[] | null;
}

export interface AnchorEnvelope {
  payload: AnchorPayload;
  ecdsa_sig_b64: string;
  mldsa65_sig_b64: string;
  sig_alg: string;
}

export interface AnchorCacheEntry {
  cid: string;
  parent_pub_fp: string;
  epoch: number;
  expires_at: number;
  issued_at: number;
  parent_ecdsa_pk?: string;
  parent_mldsa_pk?: string;
}

export interface ExpiryTombstone {
  last_expired_at: number;
  last_parent_pub_fp: string;
}

export interface AnchorCache {
  get(domain: string): AnchorCacheEntry | undefined;
  set(domain: string, entry: AnchorCacheEntry): void;
  delete(domain: string): void;
  getTombstone(domain: string): ExpiryTombstone | undefined;
  setTombstone(domain: string, tombstone: ExpiryTombstone): void;
  clearTombstone(domain: string): void;
}

export type AnchorFetcher = (url: string) => Promise<Uint8Array | null>;

export interface IpfsDnsFields {
  ipfsCid?: string;
  ipfsExp?: string | number;
  ipfsEpoch?: number;
  alg?: string;
}

export interface LiveBroadcast {
  domain: string;
  parentPubFp: string;
  childPubFp: string;
  epSha3: string;
  parent: ParentKeys;
  port: number;
}

export interface IpfsLockResult {
  enabled: boolean;
  outcome: "not-enabled" | "verified" | "expired" | "failed";
  cid: string | null;
  epoch: number | null;
  issuedAt: number | null;
  expiresAt: number | null;
  gateway: string | null;
  genesis: string | null;
  reason: string | null;
  fetches: number;
}

const ISO8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export function toIso8601(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString();
}

export function parseAnchorTime(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
  }
  if (typeof value !== "string" || !value.trim()) return null;
  const text = value.trim();
  if (/^\d+(\.\d+)?$/.test(text)) {
    const numeric = Number(text);
    if (!Number.isFinite(numeric)) return null;
    return numeric > 1e12 ? Math.floor(numeric / 1000) : Math.floor(numeric);
  }
  const ms = Date.parse(text);
  if (!Number.isFinite(ms)) return null;
  if (ISO8601.test(text) || Number.isFinite(ms)) return Math.floor(ms / 1000);
  return null;
}

export function memoryAnchorCache(seed?: Map<string, AnchorCacheEntry>): AnchorCache {
  const map = seed ?? new Map<string, AnchorCacheEntry>();
  const tombstones = new Map<string, ExpiryTombstone>();
  return {
    get: (domain) => map.get(domain.toLowerCase()),
    set: (domain, entry) => {
      map.set(domain.toLowerCase(), entry);
    },
    delete: (domain) => {
      map.delete(domain.toLowerCase());
    },
    getTombstone: (domain) => tombstones.get(domain.toLowerCase()),
    setTombstone: (domain, tombstone) => {
      tombstones.set(domain.toLowerCase(), tombstone);
    },
    clearTombstone: (domain) => {
      tombstones.delete(domain.toLowerCase());
    },
  };
}

interface FileAnchorState {
  anchors: Record<string, AnchorCacheEntry>;
  tombstones: Record<string, ExpiryTombstone>;
}

export function fileAnchorCache(file: string): AnchorCache {
  const load = (): FileAnchorState => {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as FileAnchorState & Record<string, AnchorCacheEntry>;
      if (parsed && typeof parsed === "object" && parsed.anchors && typeof parsed.anchors === "object") {
        return { anchors: parsed.anchors, tombstones: parsed.tombstones || {} };
      }
      return { anchors: parsed as Record<string, AnchorCacheEntry>, tombstones: {} };
    } catch {
      return { anchors: {}, tombstones: {} };
    }
  };
  const save = (data: FileAnchorState) => {
    fs.mkdirSync(file.replace(/\/[^/]+$/, ""), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(data));
  };
  return {
    get(domain) {
      return load().anchors[domain.toLowerCase()];
    },
    set(domain, entry) {
      const data = load();
      data.anchors[domain.toLowerCase()] = entry;
      save(data);
    },
    delete(domain) {
      const data = load();
      delete data.anchors[domain.toLowerCase()];
      save(data);
    },
    getTombstone(domain) {
      return load().tombstones[domain.toLowerCase()];
    },
    setTombstone(domain, tombstone) {
      const data = load();
      data.tombstones[domain.toLowerCase()] = tombstone;
      save(data);
    },
    clearTombstone(domain) {
      const data = load();
      delete data.tombstones[domain.toLowerCase()];
      save(data);
    },
  };
}

function evictExpiredAnchor(cache: AnchorCache, domain: string, entry: AnchorCacheEntry): void {
  cache.setTombstone(domain, {
    last_expired_at: entry.expires_at,
    last_parent_pub_fp: entry.parent_pub_fp.toLowerCase(),
  });
  cache.delete(domain);
}

export function parentFingerprint(publicKey: Uint8Array): string {
  const compressed = compressedP256(publicKey);
  return hex(sha3(compressed ?? publicKey));
}

export function anchorMessage(payload: AnchorPayload): Uint8Array {
  return canonicalBytes(payload);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(value).sort();
  return keys.length === expected.length && keys.every((key, index) => key === expected[index]);
}

function sameBytes(a: Uint8Array | null | undefined, b: Uint8Array | null | undefined): boolean {
  if (!a || !b || a.length !== b.length) return false;
  return Buffer.from(a).equals(Buffer.from(b));
}

export function parseAnchorEnvelope(bytes: Uint8Array): AnchorEnvelope | null {
  try {
    if (!isCanonicalUtf8(bytes)) return null;
    const doc = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
    if (!exactKeys(doc, ENVELOPE_KEYS)) return null;
    if (doc.sig_alg !== CERTBOT_SIG_ALG) return null;
    if (typeof doc.ecdsa_sig_b64 !== "string" || typeof doc.mldsa65_sig_b64 !== "string") return null;
    const payload = doc.payload;
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
    const fields = payload as Record<string, unknown>;
    if (!exactKeys(fields, PAYLOAD_KEYS)) return null;
    if (typeof fields.domain !== "string" || typeof fields.parent_pub_fp !== "string" || typeof fields.child_pub_fp !== "string" || typeof fields.ep_sha3 !== "string") {
      return null;
    }
    if (typeof fields.parent_pub_b64 !== "string" || typeof fields.parent_mldsa65_pub_b64 !== "string") return null;
    if (!Number.isInteger(fields.epoch)) return null;
    if (parseAnchorTime(fields.issued_at) == null || parseAnchorTime(fields.expires_at) == null) return null;
    if (fields.prev_cid != null && typeof fields.prev_cid !== "string") return null;
    if (fields.ep_v6_sha3 != null && typeof fields.ep_v6_sha3 !== "string") return null;
    if (fields.alg_suite != null && typeof fields.alg_suite !== "string") return null;
    if (fields.protocol_version != null && typeof fields.protocol_version !== "string") return null;
    if (fields.private_ports_salted_hash != null && typeof fields.private_ports_salted_hash !== "string") return null;
    if (fields.subdomains != null && !Array.isArray(fields.subdomains)) return null;
    const parentPub = decodePublicKey(fields.parent_pub_b64);
    const parentMl = decodePublicKey(fields.parent_mldsa65_pub_b64);
    if (!parentPub || parentPub.length !== 33 || !parentMl || parentMl.length !== MLDSA65_PK_BYTES) return null;
    if (parentFingerprint(parentPub) !== fields.parent_pub_fp.toLowerCase()) return null;
    return doc as unknown as AnchorEnvelope;
  } catch {
    return null;
  }
}

export function lifetimeOk(payload: AnchorPayload): boolean {
  const issued = parseAnchorTime(payload.issued_at);
  const expires = parseAnchorTime(payload.expires_at);
  return issued != null && expires != null && expires > issued && expires - issued <= IPFS_MAX_LIFETIME_SEC;
}

async function defaultFetch(url: string): Promise<Uint8Array | null> {
  try {
    const response = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(4000) });
    if (!response.ok) return null;
    return new Uint8Array(await response.arrayBuffer());
  } catch {
    return null;
  }
}

export function anchorUrls(cid: string, domain: string, port: number): string[] {
  const host = port && port !== 443 ? `${domain}:${port}` : domain;
  return [...IPFS_GATEWAYS.map((prefix) => `${prefix}${cid}`), `https://${host}${ANCHOR_WELL_KNOWN}`];
}

function keysFromCache(entry: AnchorCacheEntry): ParentKeys {
  return {
    ecdsaPk: decodePublicKey(entry.parent_ecdsa_pk),
    mldsaPk: decodePublicKey(entry.parent_mldsa_pk),
  };
}

function sameHex(a: string | undefined, b: string | undefined): boolean {
  return Boolean(a && b && a.toLowerCase() === b.toLowerCase());
}

function liveKeysMatch(payload: AnchorPayload, live: ParentKeys): boolean {
  const payloadEcdsa = decodePublicKey(payload.parent_pub_b64);
  const payloadMl = decodePublicKey(payload.parent_mldsa65_pub_b64);
  const liveCompressed = live.ecdsaPk ? compressedP256(live.ecdsaPk) : null;
  if (!payloadEcdsa || !liveCompressed || !sameBytes(payloadEcdsa, liveCompressed)) return false;
  if (!payloadMl || !live.mldsaPk || !sameBytes(payloadMl, live.mldsaPk)) return false;
  return true;
}


export const IPFS_CHAIN_MAX_HOPS = 16;

function normHost(value: string): string {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

// F19 domain rule (root domain OR signed payload.subdomains, exact or single-label wildcard)
function anchorDomainCovers(payload: AnchorPayload, host: string): boolean {
  const visitedHost = normHost(host);
  const anchorRoot = normHost(payload.domain);
  if (visitedHost === anchorRoot) return true;
  const signedSubs = (payload.subdomains || []).map(normHost).filter(Boolean);
  return signedSubs.some((sub) => {
    if (sub === visitedHost) return true;
    if (sub.startsWith("*.")) {
      const suffix = sub.slice(2);
      return (
        visitedHost.endsWith("." + suffix) &&
        visitedHost.length > suffix.length + 1 &&
        !visitedHost.slice(0, visitedHost.length - suffix.length - 1).includes(".")
      );
    }
    return false;
  });
}

function cachedParentKeysMatch(payload: AnchorPayload, active: AnchorCacheEntry): boolean {
  const cached = keysFromCache(active);
  const payloadEcdsa = decodePublicKey(payload.parent_pub_b64);
  const payloadMl = decodePublicKey(payload.parent_mldsa65_pub_b64);
  if (cached.ecdsaPk) {
    const a = compressedP256(cached.ecdsaPk);
    const b = payloadEcdsa ? compressedP256(payloadEcdsa) : null;
    if (!sameBytes(a, b)) return false;
  }
  if (cached.mldsaPk && !sameBytes(cached.mldsaPk, payloadMl)) return false;
  return true;
}

/** Same Tier-1 parent: parent_pub_fp matches and, when cached, both hybrid parent public keys match. */
function sameParentAsCached(payload: AnchorPayload, active: AnchorCacheEntry): boolean {
  return sameHex(active.parent_pub_fp, payload.parent_pub_fp) && cachedParentKeysMatch(payload, active);
}

async function fetchAnchorByCid(
  cid: string,
  domain: string,
  port: number,
  fetchBytes: AnchorFetcher,
  counter: { fetches: number },
): Promise<Uint8Array | null> {
  for (const url of anchorUrls(cid, domain, port)) {
    counter.fetches += 1;
    const got = await fetchBytes(url);
    // The origin well-known path serves the current anchor, so only accept bytes matching this CID.
    if (got && got.length && cidMatchesContent(cid, got)) return got;
  }
  return null;
}

export interface ChainWalkResult {
  reached: boolean;
  /** The anchor directly succeeding the cached anchor (prev_cid === active.cid) verifies under the cached parent keys. */
  rotationAuthorized: boolean;
  hops: number;
}

/**
 * Opportunistic bounded prev_cid walk from the live anchor back to the cached anchor CID.
 * Every intermediate hop must match its CID, carry a valid hybrid signature (by its declared parent
 * or by the cached parent, which covers a rotation anchor signed by the old parent), cover the
 * visited domain, and have a strictly decreasing epoch that stays above the cached epoch.
 */
async function walkPrevCidChain(input: {
  liveEnvelope: AnchorEnvelope;
  liveCid: string;
  active: AnchorCacheEntry;
  visitedHost: string;
  port: number;
  fetchBytes: AnchorFetcher;
  counter: { fetches: number };
}): Promise<ChainWalkResult> {
  const cachedKeys = keysFromCache(input.active);
  let cursor = input.liveEnvelope.payload.prev_cid;
  let childEpoch = input.liveEnvelope.payload.epoch;
  let childEnvelope = input.liveEnvelope;
  let hops = 0;
  const seen = new Set<string>([input.liveCid]);
  while (cursor && hops < IPFS_CHAIN_MAX_HOPS) {
    if (cursor === input.active.cid) {
      const rotationAuthorized = verifyCertbotHybrid(anchorMessage(childEnvelope.payload), childEnvelope, cachedKeys);
      return { reached: true, rotationAuthorized, hops };
    }
    if (seen.has(cursor) || cursor.length !== 59) break;
    seen.add(cursor);
    hops += 1;
    const bytes = await fetchAnchorByCid(cursor, input.visitedHost, input.port, input.fetchBytes, input.counter);
    if (!bytes) break;
    const env = parseAnchorEnvelope(bytes);
    if (!env) break;
    const hop = env.payload;
    if (!lifetimeOk(hop)) break;
    if (!anchorDomainCovers(hop, input.visitedHost)) break;
    if (!(hop.epoch < childEpoch) || !(hop.epoch > input.active.epoch)) break;
    const hopMsg = anchorMessage(hop);
    const declaredKeys: ParentKeys = {
      ecdsaPk: decodePublicKey(hop.parent_pub_b64),
      mldsaPk: decodePublicKey(hop.parent_mldsa65_pub_b64),
    };
    if (!verifyCertbotHybrid(hopMsg, env, declaredKeys) && !verifyCertbotHybrid(hopMsg, env, cachedKeys)) break;
    childEpoch = hop.epoch;
    childEnvelope = env;
    cursor = hop.prev_cid;
  }
  if (cursor && cursor === input.active.cid) {
    const rotationAuthorized = verifyCertbotHybrid(anchorMessage(childEnvelope.payload), childEnvelope, cachedKeys);
    return { reached: true, rotationAuthorized, hops };
  }
  return { reached: false, rotationAuthorized: false, hops };
}

export async function verifyIpfsLock(input: {
  dns: IpfsDnsFields;
  live: LiveBroadcast;
  cache: AnchorCache;
  now?: number;
  fetchBytes?: AnchorFetcher;
}): Promise<IpfsLockResult> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const fetchBytes = input.fetchBytes ?? defaultFetch;
  const counter = { fetches: 0 };
  const dnsExp = parseAnchorTime(input.dns.ipfsExp);
  const empty = (outcome: IpfsLockResult["outcome"], reason: string | null, extra: Partial<IpfsLockResult> = {}): IpfsLockResult => ({
    enabled: outcome !== "not-enabled",
    outcome,
    cid: input.dns.ipfsCid || null,
    epoch: input.dns.ipfsEpoch ?? null,
    issuedAt: null,
    expiresAt: dnsExp,
    gateway: null,
    genesis: null,
    reason,
    fetches: counter.fetches,
    ...extra,
  });

  const cached = input.cache.get(input.live.domain);
  if (cached && now > cached.expires_at) evictExpiredAnchor(input.cache, input.live.domain, cached);
  const active = input.cache.get(input.live.domain);
  const tombstone = input.cache.getTombstone(input.live.domain);

  // F9: Fail closed if DNS strips ipfs_cid while an unexpired anchor is cached for this domain
  if (!input.dns.ipfsCid) {
    if (active && now <= active.expires_at) {
      return empty("failed", "IPFS Lock stripped from DNS before expiry", {
        enabled: true,
        cid: active.cid,
        epoch: active.epoch,
        issuedAt: active.issued_at,
        expiresAt: active.expires_at,
      });
    }
    return empty("not-enabled", null, { enabled: false });
  }
  if (input.dns.ipfsCid.length !== 59) return empty("failed", "CIDv1 mismatch");

  const publishedExpired = dnsExp != null && now > dnsExp;
  const cachedCidExpired = Boolean(cached && now > cached.expires_at && cached.cid === input.dns.ipfsCid);
  if (publishedExpired || cachedCidExpired) {
    if (publishedExpired && dnsExp != null && !tombstone) {
      input.cache.setTombstone(input.live.domain, {
        last_expired_at: dnsExp,
        last_parent_pub_fp: (cached?.parent_pub_fp || input.live.parentPubFp).toLowerCase(),
      });
    }
    return empty("expired", "IPFS Anchor Expired — awaiting renewal", { expiresAt: dnsExp ?? cached?.expires_at ?? null });
  }

  let bytes: Uint8Array | null = null;
  let gateway: string | null = null;
  for (const url of anchorUrls(input.dns.ipfsCid, input.live.domain, input.live.port)) {
    counter.fetches += 1;
    const got = await fetchBytes(url);
    if (got && got.length) {
      bytes = got;
      gateway = url;
      break;
    }
  }
  if (!bytes || !gateway) return empty("failed", "anchor fetch failed");
  if (!cidMatchesContent(input.dns.ipfsCid, bytes)) return empty("failed", "CIDv1 mismatch");

  const envelope = parseAnchorEnvelope(bytes);
  if (!envelope) return empty("failed", "anchor envelope rejected");
  const payload = envelope.payload;
  const issuedAt = parseAnchorTime(payload.issued_at);
  const expiresAt = parseAnchorTime(payload.expires_at);
  if (issuedAt == null || expiresAt == null) return empty("failed", "anchor envelope rejected");
  if (!lifetimeOk(payload)) return empty("failed", "anchor lifetime exceeds 730 days", { issuedAt, expiresAt, epoch: payload.epoch });
  if (now > expiresAt) {
    evictExpiredAnchor(input.cache, input.live.domain, {
      cid: input.dns.ipfsCid,
      parent_pub_fp: payload.parent_pub_fp.toLowerCase(),
      epoch: payload.epoch,
      expires_at: expiresAt,
      issued_at: issuedAt,
    });
    return empty("expired", "IPFS Anchor Expired — awaiting renewal", { issuedAt, expiresAt, epoch: payload.epoch });
  }
  if (dnsExp != null && dnsExp !== expiresAt) {
    return empty("failed", "ipfs_exp mismatch");
  }
  if (typeof input.dns.ipfsEpoch === "number" && input.dns.ipfsEpoch !== payload.epoch) {
    return empty("failed", "ipfs_epoch mismatch");
  }
  if (input.dns.alg && input.dns.alg !== CERTBOT_SIG_ALG) {
    return empty("failed", "anchor envelope rejected");
  }

  const message = anchorMessage(payload);
  if (canonicalJson(payload) !== new TextDecoder().decode(message)) return empty("failed", "anchor envelope rejected");
  const payloadParent = decodePublicKey(payload.parent_pub_b64);
  const payloadMl = decodePublicKey(payload.parent_mldsa65_pub_b64);
  const liveSigOk = liveKeysMatch(payload, input.live.parent) && verifyCertbotHybrid(message, envelope, input.live.parent);
  // F19: Match root domain OR signed payload.subdomains (exact or single-label wildcard)
  const visitedHost = input.live.domain.trim().replace(/\.$/, "").toLowerCase();
  const anchorRoot = payload.domain.trim().replace(/\.$/, "").toLowerCase();
  const signedSubs = (payload.subdomains || []).map((s) => s.trim().replace(/\.$/, "").toLowerCase()).filter(Boolean);
  const domainOk =
    visitedHost === anchorRoot ||
    signedSubs.some((sub) => {
      if (sub === visitedHost) return true;
      if (sub.startsWith("*.")) {
        const suffix = sub.slice(2);
        return (
          visitedHost.endsWith("." + suffix) &&
          visitedHost.length > suffix.length + 1 &&
          !visitedHost.slice(0, visitedHost.length - suffix.length - 1).includes(".")
        );
      }
      return false;
    });
  const fieldsOk =
    domainOk &&
    sameHex(payload.parent_pub_fp, input.live.parentPubFp) &&
    sameHex(payload.child_pub_fp, input.live.childPubFp) &&
    sameHex(payload.ep_sha3, input.live.epSha3);
  if (!fieldsOk) return empty("failed", "broadcast coherence mismatch");

  // F10 + Claim #4: strict rollback/equivocation rejection, skipped-epoch advance for the same parent,
  // and bounded prev_cid chain requirement when the parent root changed.
  const liveCid = input.dns.ipfsCid;
  const activeUnexpired = Boolean(active && now <= active.expires_at);
  if (active && activeUnexpired) {
    if (payload.epoch < active.epoch) {
      return empty("failed", "IPFS anchor epoch rollback rejected", { issuedAt, expiresAt, epoch: payload.epoch });
    }
    if (payload.epoch === active.epoch && liveCid !== active.cid) {
      return empty("failed", "IPFS anchor epoch equivocation rejected", { issuedAt, expiresAt, epoch: payload.epoch });
    }
    if (payload.epoch > active.epoch && liveCid !== active.cid) {
      const directLink = payload.prev_cid === active.cid;
      if (sameParentAsCached(payload, active)) {
        // Same parent signed both anchors and the live hybrid signature must verify: accept even when
        // intermediate epochs were skipped and their unpinned CIDs are no longer reachable.
        if (!directLink) {
          await walkPrevCidChain({ liveEnvelope: envelope, liveCid, active, visitedHost, port: input.live.port, fetchBytes, counter });
        }
        if (!liveSigOk) return empty("failed", "parent signature rejected");
      } else {
        // Parent root changed: the rotation must be authorized by the cached parent.
        const directRotation = directLink && verifyCertbotHybrid(message, envelope, keysFromCache(active));
        if (!directRotation) {
          const walk = await walkPrevCidChain({ liveEnvelope: envelope, liveCid, active, visitedHost, port: input.live.port, fetchBytes, counter });
          if (!walk.reached || !walk.rotationAuthorized) return empty("failed", ROGUE_REINSTALL);
          if (!liveSigOk) return empty("failed", "parent signature rejected");
        }
      }
    } else {
      if (!sameParentAsCached(payload, active) && !sameHex(active.parent_pub_fp, payload.parent_pub_fp)) {
        return empty("failed", ROGUE_REINSTALL);
      }
      if (!liveSigOk) return empty("failed", "parent signature rejected");
    }
  } else if (!liveSigOk) {
    return empty("failed", "parent signature rejected");
  }

  const expiredAt = tombstone?.last_expired_at ?? (cached && now > cached.expires_at ? cached.expires_at : null);
  if (expiredAt != null && issuedAt < expiredAt) {
    return empty("failed", "epoch handoff rejected");
  }


  input.cache.set(input.live.domain, {
    cid: input.dns.ipfsCid,
    parent_pub_fp: payload.parent_pub_fp.toLowerCase(),
    epoch: payload.epoch,
    expires_at: expiresAt,
    issued_at: issuedAt,
    parent_ecdsa_pk: payloadParent ? hex(payloadParent) : input.live.parent.ecdsaPk ? hex(compressedP256(input.live.parent.ecdsaPk) ?? input.live.parent.ecdsaPk) : active?.parent_ecdsa_pk,
    parent_mldsa_pk: payloadMl ? hex(payloadMl) : input.live.parent.mldsaPk ? hex(input.live.parent.mldsaPk) : active?.parent_mldsa_pk,
  });
  input.cache.clearTombstone(input.live.domain);

  return {
    enabled: true,
    outcome: "verified",
    cid: input.dns.ipfsCid,
    epoch: payload.epoch,
    issuedAt,
    expiresAt,
    gateway,
    genesis: payload.prev_cid ? `chain ${payload.prev_cid}` : "genesis",
    reason: null,
    fetches: counter.fetches,
  };
}

export function completePayload(input: {
  domain: string;
  parentPub: Uint8Array;
  parentMlDsa: Uint8Array;
  childPubFp: string;
  epSha3: string;
  epoch: number;
  issuedAt: number;
  expiresAt: number;
  prevCid?: string | null;
  algSuite?: string | null;
  protocolVersion?: string | null;
  subdomains?: string[] | null;
  epV6Sha3?: string | null;
  privatePortsSaltedHash?: string | null;
}): AnchorPayload {
  const compressed = compressedP256(input.parentPub);
  if (!compressed) throw new Error("parent P-256 key rejected");
  return {
    alg_suite: input.algSuite ?? "X25519MLKEM768",
    child_pub_fp: input.childPubFp.toLowerCase(),
    domain: input.domain.toLowerCase(),
    ep_sha3: input.epSha3.toLowerCase(),
    ep_v6_sha3: input.epV6Sha3 ?? null,
    epoch: input.epoch,
    expires_at: toIso8601(input.expiresAt),
    issued_at: toIso8601(input.issuedAt),
    parent_mldsa65_pub_b64: Buffer.from(input.parentMlDsa).toString("base64"),
    parent_pub_b64: Buffer.from(compressed).toString("base64"),
    parent_pub_fp: parentFingerprint(compressed),
    prev_cid: input.prevCid ?? null,
    private_ports_salted_hash: input.privatePortsSaltedHash ?? null,
    protocol_version: input.protocolVersion ?? "elysiumx2-pqc-v2",
    subdomains: input.subdomains ?? null,
  };
}

export function buildAnchorEnvelope(payload: AnchorPayload, ecdsaSigB64: string, mldsaSigB64: string): { bytes: Uint8Array; cid: string } {
  const envelope: AnchorEnvelope = {
    ecdsa_sig_b64: ecdsaSigB64,
    mldsa65_sig_b64: mldsaSigB64,
    payload,
    sig_alg: CERTBOT_SIG_ALG,
  };
  const bytes = canonicalBytes(envelope);
  return { bytes, cid: cidV1RawSha256(bytes) };
}
