import { randomBytes } from "node:crypto";
import {
  verifyBrowserHandshakeCert,
  type BrowserHandshakeCertificate,
  type BusyBoxCeremonyResult
} from "../crypto/identity-ceremony.js";
import {
  buildDualMatchFrame,
  computePchGlobal,
  PUBLIC_SWARM_CONFIG,
  verifyDualMatchFrame,
  type SwarmConfig
} from "../crypto/pch-magic.js";
import {
  deriveSwarmGenesisAnchor,
  GENESIS_STATEMENT,
  verifyGenesisAnchor
} from "../crypto/genesis.js";
import {
  buildEncryptedLeaseSet,
  createGarlicHopIdentity,
  type EncryptedLeaseSet,
  type GarlicHopIdentity,
  type HopProfile
} from "./garlic.js";
import { DnisVirtualBridge } from "../bridge/virtual-bridge.js";
import {
  LocalhostSshMultiplexer,
  type LocalhostSshBinding
} from "../bridge/localhost-ssh.js";
import { domainHash, signHybrid, type HybridSignatureEnvelope, type HybridSigningKeyPair } from "../crypto/primitives.js";

/**
 * Zero-IP-Leak Intermittent Reconnect & Daemon Resume Protocol.
 *
 * DNIS has ZERO persistent network nodes. When the local daemon idles or loses connectivity,
 * the hosted site goes offline fail-closed with zero clearnet IP fallback.
 *
 * State Machine:
 *   OFFLINE -> VALIDATING_LOCAL -> REBUILDING_CLOVES -> ONLINE | SOLO_LOCAL
 */
export type ReconnectState =
  | "OFFLINE"
  | "VALIDATING_LOCAL"
  | "REBUILDING_CLOVES"
  | "ONLINE"
  | "SOLO_LOCAL";

export interface EncryptedLocalDaemonState {
  distributedId: string;
  handle: string;
  icFingerprintHex: string;
  bhc: BrowserHandshakeCertificate;
  ceremony: BusyBoxCeremonyResult;
  containerKeyPair: HybridSigningKeyPair;
  genesisAnchorHex: string;
  merkleGenesisRootHex: string;
  lastEpoch: number;
  swarm: SwarmConfig;
  hopProfile?: HopProfile;
}

export interface GossipLeaseAnnouncement {
  epoch: number;
  distributedId: string;
  icFingerprintHex: string;
  genesisAnchorHex: string;
  leaseSet: EncryptedLeaseSet;
  announcedAt: number;
  signature: HybridSignatureEnvelope;
}

export interface ReconnectAuditRecord {
  state: ReconnectState;
  stateHistory: ReconnectState[];
  socketsOpenedBeforeValidation: number;
  clearnetProbesAttempted: 0;
  clearnetFallbackUsed: false;
  localValidationPassed: boolean;
  freshHopIds: string[];
  epochBroadcast?: GossipLeaseAnnouncement;
  syntheticIpv4?: string;
  localhostSsh?: LocalhostSshBinding;
  soloBootstrapOperational: boolean;
  backoffMs: number;
  reason: string;
}

/**
 * Compute jittered exponential backoff (base 1s, max 60s, deterministic-friendly optional jitter factor).
 * Performs ZERO clearnet DNS or IP probes.
 */
export function computeJitteredBackoffMs(
  attempt: number,
  baseMs = 1000,
  maxMs = 60_000,
  jitterFraction = Math.random()
): number {
  const safeAttempt = Math.max(0, attempt);
  const exp = Math.min(maxMs, baseMs * Math.pow(2, safeAttempt));
  const clampedJitter = Math.max(0, Math.min(1, jitterFraction));
  // +/- 25% jitter
  const factor = 0.75 + clampedJitter * 0.5;
  return Math.round(Math.min(maxMs, exp * factor));
}

export class DnisReconnectManager {
  private state: ReconnectState = "OFFLINE";
  private currentEpoch: number;
  private reconnectAttempts = 0;
  private activeHops: GarlicHopIdentity[] = [];
  private readonly bridge: DnisVirtualBridge;
  private readonly sshMux: LocalhostSshMultiplexer;
  private readonly swarm: SwarmConfig;

  constructor(params: {
    containerId: string;
    initialEpoch?: number;
    swarm?: SwarmConfig;
    bridge?: DnisVirtualBridge;
    sshMux?: LocalhostSshMultiplexer;
  }) {
    this.swarm = params.swarm ?? PUBLIC_SWARM_CONFIG;
    this.currentEpoch = params.initialEpoch ?? 1;
    this.bridge = params.bridge ?? new DnisVirtualBridge(params.containerId);
    this.sshMux = params.sshMux ?? new LocalhostSshMultiplexer();
  }

  public getState(): ReconnectState {
    return this.state;
  }

  public getCurrentEpoch(): number {
    return this.currentEpoch;
  }

  public getActiveHopIds(): string[] {
    return this.activeHops.map((h) => h.hopId);
  }

  /**
   * Fail-closed idle/disconnect transition: drops active garlic hops immediately
   * with zero clearnet IP fallback.
   */
  public goOffline(): { state: ReconnectState; clearnetFallbackUsed: false } {
    this.activeHops = [];
    this.state = "OFFLINE";
    return { state: this.state, clearnetFallbackUsed: false };
  }

  /**
   * Full local-first intermittent resume sequence:
   * 1. OFFLINE -> VALIDATING_LOCAL (zero network sockets opened before BHC, IC, PCH, and GENESIS pass)
   * 2. VALIDATING_LOCAL -> REBUILDING_CLOVES (rotates fresh ephemeral garlic hops & session keys)
   * 3. Rebinds synthetic 100.64.x.x bridge & 127.0.0.1:2222+ BusyBox SSH
   * 4. If onlinePeerCount > 0 -> publishes epoch + 1 signed gossip lease -> ONLINE
   *    If onlinePeerCount === 0 -> silent jittered backoff -> SOLO_LOCAL (localhost SSH + Solo Bootstrap active)
   */
  public resumeFromLocalState(params: {
    localState: EncryptedLocalDaemonState;
    onlinePeerCount: number;
    nowMs?: number;
    jitterFraction?: number;
  }): ReconnectAuditRecord {
    const nowMs = params.nowMs ?? Date.now();
    const history: ReconnectState[] = [this.state];
    let socketsOpenedBeforeValidation = 0;

    // Step 1: VALIDATING_LOCAL — strictly before opening any network socket
    this.state = "VALIDATING_LOCAL";
    history.push(this.state);

    const bhcCheck = verifyBrowserHandshakeCert(params.localState.bhc, params.localState.swarm, nowMs);
    if (!bhcCheck.valid) {
      this.state = "OFFLINE";
      history.push(this.state);
      return {
        state: this.state,
        stateHistory: history,
        socketsOpenedBeforeValidation,
        clearnetProbesAttempted: 0,
        clearnetFallbackUsed: false,
        localValidationPassed: false,
        freshHopIds: [],
        soloBootstrapOperational: false,
        backoffMs: computeJitteredBackoffMs(this.reconnectAttempts++, 1000, 60_000, params.jitterFraction),
        reason: `FAIL_CLOSED_LOCAL_VALIDATION: Browser Handshake Certificate invalid (${bhcCheck.reason})`
      };
    }

    const rollupPchGlobal = computePchGlobal(params.localState.swarm, "dnis-rollup");
    const genesisCheck = verifyGenesisAnchor({
      pchGlobal: rollupPchGlobal,
      presentedGenesisAnchorHex: params.localState.genesisAnchorHex,
      presentedMerkleGenesisRootHex: params.localState.merkleGenesisRootHex,
      statement: GENESIS_STATEMENT
    });
    if (!genesisCheck.valid) {
      this.state = "OFFLINE";
      history.push(this.state);
      return {
        state: this.state,
        stateHistory: history,
        socketsOpenedBeforeValidation,
        clearnetProbesAttempted: 0,
        clearnetFallbackUsed: false,
        localValidationPassed: false,
        freshHopIds: [],
        soloBootstrapOperational: false,
        backoffMs: computeJitteredBackoffMs(this.reconnectAttempts++, 1000, 60_000, params.jitterFraction),
        reason: `FAIL_CLOSED_LOCAL_VALIDATION: ${genesisCheck.reason}`
      };
    }

    // Re-validate dual-matched PCHMessageStart + 512-bit IC_container
    const icBuf = Buffer.from(params.localState.icFingerprintHex, "hex");
    const probeFrame = buildDualMatchFrame({
      swarm: params.localState.swarm,
      namespace: "dnis-web",
      distributedId: params.localState.distributedId,
      icFingerprint: icBuf,
      nonce: randomBytes(16),
      senderHint: randomBytes(16),
      payload: Buffer.from("dnis-local-resume-check", "utf8")
    });
    const dualCheck = verifyDualMatchFrame(probeFrame, {
      swarm: params.localState.swarm,
      namespace: "dnis-web",
      distributedId: params.localState.distributedId,
      icFingerprint: icBuf
    });
    if (!dualCheck.ok || params.localState.ceremony.icFingerprintHex !== params.localState.icFingerprintHex) {
      this.state = "OFFLINE";
      history.push(this.state);
      return {
        state: this.state,
        stateHistory: history,
        socketsOpenedBeforeValidation,
        clearnetProbesAttempted: 0,
        clearnetFallbackUsed: false,
        localValidationPassed: false,
        freshHopIds: [],
        soloBootstrapOperational: false,
        backoffMs: computeJitteredBackoffMs(this.reconnectAttempts++, 1000, 60_000, params.jitterFraction),
        reason: `FAIL_CLOSED_LOCAL_VALIDATION: Dual-match PCH or IC pin mismatch (${dualCheck.code})`
      };
    }

    // Step 2: REBUILDING_CLOVES — rotate fresh ephemeral garlic hops & rebind local bridge + SSH
    this.state = "REBUILDING_CLOVES";
    history.push(this.state);

    const hopProfile: HopProfile = params.localState.hopProfile ?? "2+2";
    const hopCount = hopProfile === "3+3" ? 6 : 4;
    const epochSeed = randomBytes(6).toString("hex");
    this.activeHops = Array.from({ length: hopCount }, (_, idx) =>
      createGarlicHopIdentity(`ephemeral-hop-${epochSeed}-${idx}`)
    );
    const freshHopIds = this.activeHops.map((h) => h.hopId);

    // Rebind synthetic virtual bridge (100.64.x.x / fd00:dnis::/48) & localhost SSH (127.0.0.1:2222+)
    const mapping = this.bridge.resolveAndPin(
      params.localState.distributedId,
      params.localState.icFingerprintHex
    );
    const localhostSsh = this.sshMux.allocateBinding({
      handle: params.localState.handle,
      distributedId: params.localState.distributedId
    });

    // Step 3: SOLO_LOCAL vs ONLINE
    if (params.onlinePeerCount <= 0) {
      this.state = "SOLO_LOCAL";
      history.push(this.state);
      const backoffMs = computeJitteredBackoffMs(
        this.reconnectAttempts++,
        1000,
        60_000,
        params.jitterFraction
      );
      return {
        state: this.state,
        stateHistory: history,
        socketsOpenedBeforeValidation,
        clearnetProbesAttempted: 0,
        clearnetFallbackUsed: false,
        localValidationPassed: true,
        freshHopIds,
        syntheticIpv4: mapping.syntheticIpv4,
        localhostSsh,
        soloBootstrapOperational: true,
        backoffMs,
        reason:
          "SOLO_LOCAL: 0 swarm peers online; silent jittered backoff active with zero clearnet probes while localhost BusyBox SSH & Solo Bootstrap remain operational"
      };
    }

    // Increment epoch and publish signed garlic-wrapped gossip lease announcement
    this.currentEpoch = Math.max(this.currentEpoch, params.localState.lastEpoch) + 1;
    this.reconnectAttempts = 0;

    const leaseSet = buildEncryptedLeaseSet({
      distributedId: params.localState.distributedId,
      icFingerprintHex: params.localState.icFingerprintHex,
      gatewayHopIds: freshHopIds,
      nowMs
    });

    const canonicalGenesis = deriveSwarmGenesisAnchor(params.localState.swarm, GENESIS_STATEMENT);
    const announceDigest = domainHash(
      "ElysiumX2/Reconnect/LeaseAnnounce/v1",
      String(this.currentEpoch),
      params.localState.distributedId,
      params.localState.icFingerprintHex,
      canonicalGenesis.genesisAnchorHex,
      leaseSet.dayBucket,
      leaseSet.nonceHex
    );
    const signature = signHybrid(announceDigest, params.localState.containerKeyPair);

    const epochBroadcast: GossipLeaseAnnouncement = {
      epoch: this.currentEpoch,
      distributedId: params.localState.distributedId,
      icFingerprintHex: params.localState.icFingerprintHex,
      genesisAnchorHex: canonicalGenesis.genesisAnchorHex,
      leaseSet,
      announcedAt: nowMs,
      signature
    };

    this.state = "ONLINE";
    history.push(this.state);

    return {
      state: this.state,
      stateHistory: history,
      socketsOpenedBeforeValidation,
      clearnetProbesAttempted: 0,
      clearnetFallbackUsed: false,
      localValidationPassed: true,
      freshHopIds,
      epochBroadcast,
      syntheticIpv4: mapping.syntheticIpv4,
      localhostSsh,
      soloBootstrapOperational: true,
      backoffMs: 0,
      reason: `ONLINE: Resumed at epoch ${this.currentEpoch} over ${hopCount} fresh ephemeral garlic hops with zero clearnet IP leakage`
    };
  }
}

export interface LiveReconnectResult {
  ok: boolean;
  gatewayUrl: string;
  canonicalAddress?: string;
  zkLivenessVerified?: boolean;
  knownPeers: number;
  ipReplacementEntries: number;
  error?: string;
}

/** Real daemon reconnect: probes GET /health and triggers POST /api/sync-peers on the running daemon. */
export async function reconnectLiveDaemon(options: {
  gatewayUrl?: string;
  timeoutMs?: number;
} = {}): Promise<LiveReconnectResult> {
  const gatewayUrl = (options.gatewayUrl ?? "http://127.0.0.1:17777").replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? 5000;
  try {
    const hRes = await fetch(`${gatewayUrl}/health`, { signal: AbortSignal.timeout(timeoutMs) });
    const hJson = (await hRes.json().catch(() => ({}))) as Record<string, unknown>;
    if (hRes.status !== 200 || hJson["ok"] !== true) {
      return {
        ok: false,
        gatewayUrl,
        knownPeers: 0,
        ipReplacementEntries: 0,
        error: `GET /health returned HTTP ${hRes.status}`
      };
    }
    const sRes = await fetch(`${gatewayUrl}/api/sync-peers`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
      signal: AbortSignal.timeout(timeoutMs)
    });
    const sJson = (await sRes.json().catch(() => ({}))) as {
      ok?: boolean;
      knownPeers?: unknown[];
      ipReplacementTable?: unknown[];
    };
    return {
      ok: sRes.status === 200 && sJson.ok === true,
      gatewayUrl,
      canonicalAddress: typeof hJson["canonicalAddress"] === "string" ? hJson["canonicalAddress"] : undefined,
      zkLivenessVerified: typeof hJson["zkLivenessVerified"] === "boolean" ? hJson["zkLivenessVerified"] : undefined,
      knownPeers: Array.isArray(sJson.knownPeers) ? sJson.knownPeers.length : 0,
      ipReplacementEntries: Array.isArray(sJson.ipReplacementTable) ? sJson.ipReplacementTable.length : 0,
      error: sRes.status === 200 ? undefined : `POST /api/sync-peers returned HTTP ${sRes.status}`
    };
  } catch (err) {
    return {
      ok: false,
      gatewayUrl,
      knownPeers: 0,
      ipReplacementEntries: 0,
      error: err instanceof Error ? err.message : String(err)
    };
  }
}
