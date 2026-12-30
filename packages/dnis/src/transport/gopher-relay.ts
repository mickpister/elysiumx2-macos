import { normalizeDistributedId } from "../crypto/pch-magic.js";
import type { EpochRollupEngine, ZkAcceptanceProof } from "../crypto/rollup.js";
import { domainHash } from "../crypto/primitives.js";

/**
 * 100%-DNIS Zero-Knowledge gopher:// Relay & Distributed Index.
 * Zero IP-relational traffic: strictly forbids IPv4, IPv6, or clearnet hostnames.
 * Every gopher:// selector is addressed solely by a canonical distributed DNIS ID
 * (<label>.<14-char-base58>) and authenticated by a settled ZK Acceptance Proof.
 */
export interface GopherDnisEntry {
  itemType: "0" | "1" | "7" | "9" | "h";
  displayTitle: string;
  selector: string;
  /** Pure distributed DNIS ID (<label>.<14-char-base58>) — never an IP address. */
  distributedHost: string;
  /** Virtual gopher service port inside DNIS namespace (default 70). */
  virtualPort: number;
  icFingerprintHex: string;
  zkProof: ZkAcceptanceProof;
  indexedAt: number;
}

export interface GopherAggregatedResult {
  itemType: GopherDnisEntry["itemType"];
  displayTitle: string;
  selector: string;
  nodeAddress: string;
  gopherUrl: string;
  source: "local" | "peer";
  verified: boolean;
}

export interface GopherPeerSearchOutcome {
  nodeAddress: string;
  ok: boolean;
  count: number;
  latencyMs: number;
  error?: string;
}

export interface GopherAggregatedSearchResponse {
  ok: true;
  query: string;
  relayEnabled: boolean;
  localNode: string;
  totalResults: number;
  results: GopherAggregatedResult[];
  peerResults: GopherPeerSearchOutcome[];
  gopherMenu: string;
}

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_REGEX = /^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/;
const GOPHER_CONTROL_RE = /[\r\n\t\u0000]/;
const VALID_ITEM_TYPES = new Set(["0", "1", "7", "9", "h"]);

export function sanitizeGopherField(value: string): string {
  return String(value ?? "").replace(/[\r\n\t\u0000]+/g, " ").trim();
}

export function isSafeGopherSelector(selector: string): boolean {
  if (!selector || typeof selector !== "string") return false;
  if (GOPHER_CONTROL_RE.test(selector)) return false;
  if (selector.includes("\\") || selector.includes("\0")) return false;
  if (!selector.startsWith("/")) return false;
  // Reject any '..' path segment (encoded or decoded)
  let decoded = selector;
  try {
    decoded = decodeURIComponent(selector);
  } catch {
    return false;
  }
  if (GOPHER_CONTROL_RE.test(decoded) || decoded.includes("\\")) return false;
  const segments = decoded.split("/");
  if (segments.some((s) => s === "..")) return false;
  return true;
}

export function assertZeroIpRelationalHost(host: string): string {
  const trimmed = host.trim();
  if (GOPHER_CONTROL_RE.test(trimmed)) {
    throw new Error("Gopher host contains forbidden control characters");
  }
  if (IPV4_REGEX.test(trimmed) || IPV6_REGEX.test(trimmed) || trimmed.startsWith("[")) {
    throw new Error(`IP-relational gopher host rejected: '${host}'. 100%-DNIS gopher:// relay allows only distributed DNIS IDs.`);
  }
  return normalizeDistributedId(trimmed);
}

/**
 * Strictly parse an RFC 1436 gopher menu returned by a remote peer (CONTRACT-v2 §5.2, G4 defense).
 * Requires:
 * - Exactly 4 TAB-separated fields per line
 * - Item type in 0|1|7|9|h
 * - Selector starts with '/' with no traversal or control chars
 * - Host MUST equal expectedPeerAddress (exact case-sensitive match) to prevent remote result poisoning
 * - Bounded entry count and byte size
 */
export function parseStrictGopherMenu(
  menuText: string,
  expectedPeerAddress: string,
  options?: { maxEntries?: number; maxBytes?: number }
): { entries: Array<{ itemType: GopherDnisEntry["itemType"]; displayTitle: string; selector: string; nodeAddress: string; virtualPort: number }>; rejectedLines: number } {
  const maxEntries = options?.maxEntries ?? 64;
  const maxBytes = options?.maxBytes ?? 65_536;
  const bounded = Buffer.byteLength(menuText, "utf8") > maxBytes
    ? Buffer.from(menuText, "utf8").subarray(0, maxBytes).toString("utf8")
    : menuText;

  const lines = bounded.split(/\r?\n/);
  const entries: Array<{ itemType: GopherDnisEntry["itemType"]; displayTitle: string; selector: string; nodeAddress: string; virtualPort: number }> = [];
  let rejectedLines = 0;

  for (const line of lines) {
    if (!line || line === ".") continue;
    const fields = line.split("\t");
    if (fields.length !== 4) {
      rejectedLines++;
      continue;
    }
    const typeAndTitle = fields[0]!;
    const selector = fields[1]!;
    const host = fields[2]!;
    const portRaw = fields[3]!;

    if (typeAndTitle.length < 1) {
      rejectedLines++;
      continue;
    }
    const itemType = typeAndTitle[0]!;
    const displayTitle = typeAndTitle.slice(1);
    if (!VALID_ITEM_TYPES.has(itemType)) {
      rejectedLines++;
      continue;
    }
    if (GOPHER_CONTROL_RE.test(displayTitle) || !isSafeGopherSelector(selector)) {
      rejectedLines++;
      continue;
    }
    // Exact case-sensitive match against the responding peer's verified canonical address
    if (host !== expectedPeerAddress) {
      rejectedLines++;
      continue;
    }
    const virtualPort = Number(portRaw);
    if (!Number.isInteger(virtualPort) || virtualPort < 1 || virtualPort > 65535) {
      rejectedLines++;
      continue;
    }
    entries.push({
      itemType: itemType as GopherDnisEntry["itemType"],
      displayTitle: displayTitle.slice(0, 256),
      selector,
      nodeAddress: host,
      virtualPort
    });
    if (entries.length >= maxEntries) break;
  }

  return { entries, rejectedLines };
}

export class DnisZkGopherRelay {
  private readonly rollup: EpochRollupEngine;
  private readonly entries = new Map<string, GopherDnisEntry>();

  constructor(rollup: EpochRollupEngine) {
    this.rollup = rollup;
  }

  public clear(): void {
    this.entries.clear();
  }

  public publishEntry(params: {
    itemType: GopherDnisEntry["itemType"];
    displayTitle: string;
    selector: string;
    distributedHost: string;
    virtualPort?: number;
    zkProof: ZkAcceptanceProof;
  }): { accepted: boolean; entryId?: string; reason: string } {
    if (!VALID_ITEM_TYPES.has(params.itemType)) {
      return { accepted: false, reason: `Invalid gopher itemType: ${String(params.itemType)}` };
    }
    if (GOPHER_CONTROL_RE.test(params.displayTitle)) {
      return { accepted: false, reason: "Gopher displayTitle contains forbidden CR/LF/TAB/NUL control characters" };
    }
    if (!isSafeGopherSelector(params.selector)) {
      return { accepted: false, reason: `Unsafe or invalid gopher selector: ${params.selector}` };
    }

    let canonicalHost: string;
    try {
      canonicalHost = assertZeroIpRelationalHost(params.distributedHost);
    } catch (err) {
      return { accepted: false, reason: (err as Error).message };
    }

    if (params.zkProof.distributedId !== canonicalHost) {
      return { accepted: false, reason: "ZK acceptance proof distributed ID does not match gopher host" };
    }

    const proofCheck = this.rollup.verifyZkAcceptanceProof(params.zkProof);
    if (!proofCheck.valid) {
      return { accepted: false, reason: `ZK proof rejected: ${proofCheck.reason}` };
    }

    const entryId = domainHash(
      "ElysiumX2/Gopher/Entry/v1",
      canonicalHost,
      params.selector,
      params.zkProof.icFingerprintHex
    )
      .subarray(0, 16)
      .toString("hex");

    this.entries.set(entryId, {
      itemType: params.itemType,
      displayTitle: sanitizeGopherField(params.displayTitle),
      selector: params.selector,
      distributedHost: canonicalHost,
      virtualPort: params.virtualPort ?? 70,
      icFingerprintHex: params.zkProof.icFingerprintHex,
      zkProof: params.zkProof,
      indexedAt: Date.now()
    });

    return { accepted: true, entryId, reason: "Published to 100%-DNIS ZK gopher:// index" };
  }

  public query(term: string): GopherDnisEntry[] {
    const q = term.trim().toLowerCase();
    if (!q) return [...this.entries.values()];
    return [...this.entries.values()].filter(
      (e) =>
        e.displayTitle.toLowerCase().includes(q) ||
        e.selector.toLowerCase().includes(q) ||
        e.distributedHost.toLowerCase().includes(q)
    );
  }

  /** Format a standard RFC-1436 Gopher menu line using pure distributed DNIS IDs (zero IPs). */
  public renderGopherMenu(entries?: Array<Pick<GopherDnisEntry, "itemType" | "displayTitle" | "selector" | "distributedHost" | "virtualPort">>): string {
    const list = entries ?? [...this.entries.values()];
    if (list.length === 0) return ".\r\n";
    return (
      list
        .map(
          (e) =>
            `${e.itemType}${sanitizeGopherField(e.displayTitle)}\t${sanitizeGopherField(e.selector)}\t${sanitizeGopherField(e.distributedHost)}\t${e.virtualPort}`
        )
        .join("\r\n") + "\r\n.\r\n"
    );
  }
}
