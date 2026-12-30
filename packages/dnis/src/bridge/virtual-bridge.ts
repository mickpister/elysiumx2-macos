import { createConnection, createServer, type AddressInfo, type Server } from "node:net";
import { constantTimeEqual, domainHash } from "../crypto/primitives.js";
import { normalizeDistributedId } from "../crypto/pch-magic.js";

export const SYNTHETIC_RESOLVER_IPV4 = "100.64.0.53";
export const SYNTHETIC_V4_PREFIX = "100.64.";
export const SYNTHETIC_V6_PREFIX = "fd00:dnis::";

export interface VirtualMapping {
  syntheticIpv4: string;
  syntheticIpv6: string;
  targetAddress: string;
  /** 512-bit IC_container pin for distributed IDs (or repo key fingerprint for .dnis repos). */
  icPinHex: string;
  kind: "distributed-node" | "repo-mirror";
  allocatedAt: number;
}

export interface BridgeRouteDecision {
  allowed: boolean;
  direction: "outbound" | "inbound";
  reason: string;
  dnisTarget?: string;
  icPinHex?: string;
  syntheticIpv4?: string;
}

const PREFORMATTED_REPO_HOSTS = new Set<string>([
  "deb.debian.dnis",
  "apk.alpine.dnis",
  "archive.ubuntu.dnis",
  "repo-default.voidlinux.dnis",
  "deb.devuan.dnis"
]);

export function isSyntheticIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return false;
  }
  // 100.64.0.0/10 -> 100.64.0.0 .. 100.127.255.255
  return parts[0] === 100 && parts[1]! >= 64 && parts[1]! <= 127;
}

export function isSyntheticIpv6(ip: string): boolean {
  return ip.toLowerCase().startsWith(SYNTHETIC_V6_PREFIX);
}

/**
 * Bidirectional IP-Free DNIS Virtual Bridge (User-Space, Zero Host Firewall Manipulation).
 * Maintains a per-container RAM-only translation table pinned to 512-bit IC_container.
 * Drops all raw public, RFC1918 LAN, or unmapped IP packets fail-closed.
 */
export class DnisVirtualBridge {
  public readonly containerId: string;
  public readonly hostFirewallModified = false;
  private nextOffset = 100; // 100.64.0.100 onward (reserves .53 for local resolver)
  private readonly byIpv4 = new Map<string, VirtualMapping>();
  private readonly byIpv6 = new Map<string, VirtualMapping>();
  private readonly byTarget = new Map<string, VirtualMapping>();
  private droppedPacketCount = 0;

  constructor(containerId: string) {
    this.containerId = containerId;
    // Pre-allocate deterministic synthetic IPs for all 5 official preformatted repo addresses
    for (const repoHost of PREFORMATTED_REPO_HOSTS) {
      const repoPin = domainHash("ElysiumX2/RepoPin/v1", repoHost).toString("hex").repeat(2);
      this.allocateRepoMapping(repoHost, repoPin);
    }
  }

  private nextSyntheticPair(): { ipv4: string; ipv6: string } {
    const offset = this.nextOffset++;
    const third = Math.floor(offset / 254);
    const fourth = (offset % 254) + 1;
    const second = 64 + Math.floor(third / 256);
    const thirdOctet = third % 256;
    const ipv4 = `100.${second}.${thirdOctet}.${fourth}`;
    const ipv6 = `${SYNTHETIC_V6_PREFIX}${offset.toString(16)}`;
    return { ipv4, ipv6 };
  }

  private allocateRepoMapping(repoHost: string, pinHex: string): VirtualMapping {
    const existing = this.byTarget.get(repoHost);
    if (existing) return existing;
    const { ipv4, ipv6 } = this.nextSyntheticPair();
    const mapping: VirtualMapping = {
      syntheticIpv4: ipv4,
      syntheticIpv6: ipv6,
      targetAddress: repoHost,
      icPinHex: pinHex,
      kind: "repo-mirror",
      allocatedAt: Date.now()
    };
    this.byIpv4.set(ipv4, mapping);
    this.byIpv6.set(ipv6, mapping);
    this.byTarget.set(repoHost, mapping);
    return mapping;
  }

  /**
   * Resolve a canonical distributed DNIS address (<label>.<14-char-base58>) or preformatted
   * .dnis repo host into a synthetic virtual IP pair pinned to its 512-bit IC.
   */
  public resolveAndPin(targetAddress: string, icFingerprintHex: string): VirtualMapping {
    const trimmed = targetAddress.trim();
    if (PREFORMATTED_REPO_HOSTS.has(trimmed.toLowerCase())) {
      return this.byTarget.get(trimmed.toLowerCase())!;
    }

    const canonical = normalizeDistributedId(trimmed);
    const icBuf = Buffer.from(icFingerprintHex, "hex");
    if (icBuf.length !== 64) {
      throw new Error("Virtual bridge requires a 64-byte (512-bit) IC pin for distributed addresses");
    }

    const existing = this.byTarget.get(canonical);
    if (existing) {
      if (!constantTimeEqual(Buffer.from(existing.icPinHex, "hex"), icBuf)) {
        throw new Error(`IDENTITY_PIN_MISMATCH: target '${canonical}' already pinned to a different 512-bit IC`);
      }
      return existing;
    }

    const { ipv4, ipv6 } = this.nextSyntheticPair();
    const mapping: VirtualMapping = {
      syntheticIpv4: ipv4,
      syntheticIpv6: ipv6,
      targetAddress: canonical,
      icPinHex: icFingerprintHex,
      kind: "distributed-node",
      allocatedAt: Date.now()
    };
    this.byIpv4.set(ipv4, mapping);
    this.byIpv6.set(ipv6, mapping);
    this.byTarget.set(canonical, mapping);
    return mapping;
  }

  /**
   * Outbound container packet filter: ONLY mapped synthetic IPs (or local resolver 100.64.0.53)
   * are permitted. Any raw public IP, LAN IP (192.168.x, 10.x, 172.16.x), or unmapped IP is dropped fail-closed.
   */
  public routeOutbound(destIp: string): BridgeRouteDecision {
    if (destIp === SYNTHETIC_RESOLVER_IPV4) {
      return {
        allowed: true,
        direction: "outbound",
        reason: "Local DNIS synthetic resolver (100.64.0.53)",
        syntheticIpv4: destIp
      };
    }

    if (!isSyntheticIpv4(destIp) && !isSyntheticIpv6(destIp)) {
      this.droppedPacketCount++;
      return {
        allowed: false,
        direction: "outbound",
        reason: `FAIL_CLOSED_DROP: raw non-synthetic IP '${destIp}' blocked (zero clearnet/LAN egress)`
      };
    }

    const mapping = this.byIpv4.get(destIp) ?? this.byIpv6.get(destIp);
    if (!mapping) {
      this.droppedPacketCount++;
      return {
        allowed: false,
        direction: "outbound",
        reason: `FAIL_CLOSED_DROP: unmapped synthetic IP '${destIp}' has no pinned DNIS target`
      };
    }

    return {
      allowed: true,
      direction: "outbound",
      reason: "Routed outbound over DNIS garlic circuit",
      dnisTarget: mapping.targetAddress,
      icPinHex: mapping.icPinHex,
      syntheticIpv4: mapping.syntheticIpv4
    };
  }

  /**
   * Inbound garlic packet filter: incoming traffic is 100% DNIS-specific, never IP-specific.
   * Rejects any inbound frame carrying a raw IP target or mismatched 512-bit IC pin.
   */
  public routeInbound(params: {
    targetDistributedId: string;
    presentedIcHex: string;
    expectedContainerDistributedId: string;
    expectedContainerIcHex: string;
  }): BridgeRouteDecision {
    let canonicalTarget: string;
    try {
      canonicalTarget = normalizeDistributedId(params.targetDistributedId);
    } catch {
      this.droppedPacketCount++;
      return {
        allowed: false,
        direction: "inbound",
        reason: "FAIL_CLOSED_DROP: inbound traffic must address a canonical distributed DNIS ID, never an IP"
      };
    }

    if (canonicalTarget !== params.expectedContainerDistributedId) {
      this.droppedPacketCount++;
      return {
        allowed: false,
        direction: "inbound",
        reason: "FAIL_CLOSED_DROP: inbound DNIS target does not match this container's distributed ID"
      };
    }

    const presentedBuf = Buffer.from(params.presentedIcHex, "hex");
    const expectedBuf = Buffer.from(params.expectedContainerIcHex, "hex");
    if (presentedBuf.length !== 64 || expectedBuf.length !== 64 || !constantTimeEqual(presentedBuf, expectedBuf)) {
      this.droppedPacketCount++;
      return {
        allowed: false,
        direction: "inbound",
        reason: "FAIL_CLOSED_DROP: inbound 512-bit IC pin mismatch"
      };
    }

    return {
      allowed: true,
      direction: "inbound",
      reason: "Inbound DNIS-authenticated garlic stream delivered to container socket",
      dnisTarget: canonicalTarget,
      icPinHex: params.expectedContainerIcHex
    };
  }

  public getDroppedPacketCount(): number {
    return this.droppedPacketCount;
  }

  public listMappings(): VirtualMapping[] {
    return [...this.byTarget.values()];
  }
}

export interface LocalTcpProxyHandle {
  host: string;
  port: number;
  server: Server;
  stop: () => Promise<void>;
}

/** Real loopback-only TCP proxy binding for DNIS virtual bridge forwarding. */
export async function startLocalTcpProxy(options: {
  listenPort?: number;
  upstreamHost?: string;
  upstreamPort: number;
}): Promise<LocalTcpProxyHandle> {
  const upstreamHost = options.upstreamHost ?? "127.0.0.1";
  const server = createServer((clientSock) => {
    const upstreamSock = createConnection({ host: upstreamHost, port: options.upstreamPort });
    clientSock.pipe(upstreamSock);
    upstreamSock.pipe(clientSock);
    clientSock.on("error", () => upstreamSock.destroy());
    upstreamSock.on("error", () => clientSock.destroy());
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.listenPort ?? 0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    host: "127.0.0.1",
    port: addr.port,
    server,
    stop: () => new Promise<void>((res) => server.close(() => res()))
  };
}
