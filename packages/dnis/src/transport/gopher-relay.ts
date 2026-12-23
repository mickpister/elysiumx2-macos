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

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_REGEX = /^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/;

export function assertZeroIpRelationalHost(host: string): string {
  const trimmed = host.trim();
  if (IPV4_REGEX.test(trimmed) || IPV6_REGEX.test(trimmed) || trimmed.startsWith("[")) {
    throw new Error(`IP-relational gopher host rejected: '${host}'. 100%-DNIS gopher:// relay allows only distributed DNIS IDs.`);
  }
  return normalizeDistributedId(trimmed);
}

export class DnisZkGopherRelay {
  private readonly rollup: EpochRollupEngine;
  private readonly entries = new Map<string, GopherDnisEntry>();

  constructor(rollup: EpochRollupEngine) {
    this.rollup = rollup;
  }

  public publishEntry(params: {
    itemType: GopherDnisEntry["itemType"];
    displayTitle: string;
    selector: string;
    distributedHost: string;
    virtualPort?: number;
    zkProof: ZkAcceptanceProof;
  }): { accepted: boolean; entryId?: string; reason: string } {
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
      displayTitle: params.displayTitle,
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
    return [...this.entries.values()].filter(
      (e) =>
        e.displayTitle.toLowerCase().includes(q) ||
        e.selector.toLowerCase().includes(q) ||
        e.distributedHost.toLowerCase().includes(q)
    );
  }

  /** Format a standard RFC-1436 Gopher menu line using pure distributed DNIS IDs (zero IPs). */
  public renderGopherMenu(entries?: GopherDnisEntry[]): string {
    const list = entries ?? [...this.entries.values()];
    return (
      list
        .map(
          (e) =>
            `${e.itemType}${e.displayTitle}\t${e.selector}\t${e.distributedHost}\t${e.virtualPort}`
        )
        .join("\r\n") + "\r\n.\r\n"
    );
  }
}
