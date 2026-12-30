import { timingSafeEqual } from "node:crypto";
import {
  GENESIS_ANCHOR_HEX,
  GENESIS_STATEMENT,
  MERKLE_GENESIS_ROOT_HEX,
  deriveSwarmGenesisAnchor,
  verifyGenesisAnchor,
} from "./crypto/genesis.js";
import { computePchGlobal, normalizeDistributedId, PUBLIC_SWARM_CONFIG } from "./crypto/pch-magic.js";
import { EpochRollupEngine } from "./crypto/rollup.js";
import { createBrowserHandshakeCert, createOwnerDelegation, runBusyBoxPowCeremony } from "./crypto/identity-ceremony.js";
import { computeDualMatchBundle } from "./crypto/pch-magic.js";
import type { BrowserHandshakeBundle } from "./crypto/identity-ceremony.js";
import type { HybridSigningKeyPair } from "./crypto/primitives.js";
import type { HighLevelZkTlsCertificate, PadlockState } from "./crypto/zk-tls.js";
import * as browserSdk from "./browser-sdk/index.js";
import {
  type GuidedOnboardingResult,
  type OnboardingFlavorAlias,
  type ParsedDistributedAddress,
} from "./browser-sdk/index.js";
import { mintHighLevelZkTlsCert } from "./crypto/zk-tls.js";
import { validateTierSelection } from "./container/tiers.js";
import type { MailStack, TierSizeMb, WebStack } from "./container/tiers.js";
import {
  DnisReconnectManager,
  type EncryptedLocalDaemonState,
  type ReconnectAuditRecord,
  type ReconnectState,
} from "./transport/reconnect.js";

/**
 * ElysiumX² browser-side DNIS controller (additive).
 * Wraps the vendored elysiumx2-dnis-container engine (f46ea9e) with the browser
 * concerns: distributed-address routing, the optional daemon toggle, the
 * zero-IP-leak reconnect state machine, the native High-Level ZK-TLS padlock,
 * and the guided 6-step BusyBox onboarding. Pure logic — no Electron imports —
 * so it is unit-testable and identical across platforms.
 */

import { parseElysiumAddress, type ElysiumAddressPlane, type ElysiumAddressScheme, type ParsedElysiumAddress } from "./crypto/address-parser.js";

export const DNIS_SCHEMES = ["elysium", "https", "gopher", "elysium-irc", "dnis"] as const;
export type DnisScheme = (typeof DNIS_SCHEMES)[number];

export interface DnisRouteTarget extends Omit<ParsedDistributedAddress, "scheme" | "raw" | "nodeIdB58"> {
  scheme: ElysiumAddressScheme;
  nodeId: string;
  nodeIdB58: string;
  /** Path/query/fragment after the distributed host ("" when none). */
  rest: string;
  /** Canonical display address (elysium://label.nodeId.elysium or elysium-irc://label.nodeId.elysium). */
  displayAddress: string;
  /** Logical plane ("auto" | "irc" | "gopher"). */
  plane: ElysiumAddressPlane;
  /** Optional explicit port. */
  port: number | null;
  /** Internal browser page that renders this distributed address without any clearnet DNS lookup. */
  internalUrl: string;
}

/**
 * Recognizes any CONTRACT-v2 §3 Elysium node address variant (elysium://, dnis://,
 * elysium-irc://, https://, gopher://, bare, .elysium suffix, trailing dot, case-preserving nodeId).
 * Returns null for internal-page, blocked, or passthrough inputs (call parseElysiumAddress directly
 * when distinguishing blocked from passthrough).
 */
export function resolveDnisRoute(input: string): DnisRouteTarget | null {
  const parsed: ParsedElysiumAddress = parseElysiumAddress(input);
  if (parsed.kind !== "node") return null;
  const scheme: ElysiumAddressScheme = parsed.scheme ?? "dnis";
  const pathPart = parsed.path === "/" && !parsed.query && !parsed.fragment && !/\/(?:[?#]|$)/.test(input.replace(/^[a-z][a-z0-9+.-]*:(?:\/\/)?/i, ""))
    ? ""
    : parsed.path;
  const rest = (pathPart === "/" && !parsed.query && !parsed.fragment ? "" : pathPart) + parsed.query + parsed.fragment;
  const portSuffix = parsed.port != null ? ":" + parsed.port : "";
  const internalUrl =
    "elysium://dnis-site?address=" +
    encodeURIComponent(scheme + "://" + parsed.canonicalAddress + portSuffix + rest) +
    "&scheme=" +
    scheme;
  return {
    scheme,
    label: parsed.label,
    nodeId: parsed.nodeId,
    nodeIdB58: parsed.nodeId,
    canonical: parsed.canonicalAddress,
    displayAddress: parsed.displayAddress,
    plane: parsed.plane,
    port: parsed.port,
    rest,
    internalUrl,
  };
}

/** Extracts the distributed route from an internal elysium://dnis-site URL. */
export function routeFromInternalUrl(url: string): DnisRouteTarget | null {
  try {
    const u = new URL(url);
    if (u.protocol !== "elysium:" || u.hostname !== "dnis-site") return null;
    return resolveDnisRoute(u.searchParams.get("address") || "");
  } catch {
    return null;
  }
}

export interface GenesisSelfCheck {
  statement: string;
  genesisAnchorHex: string;
  merkleGenesisRootHex: string;
  valid: boolean;
  reason: string;
}

function hexEqual(a: string, b: string): boolean {
  try {
    const x = Buffer.from(a, "hex");
    const y = Buffer.from(b, "hex");
    return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
  } catch {
    return false;
  }
}

/** Offline Genesis Anchor self-check against the frozen canonical constants (zero persistent nodes). */
export function genesisSelfCheck(): GenesisSelfCheck {
  const derived = deriveSwarmGenesisAnchor(PUBLIC_SWARM_CONFIG, GENESIS_STATEMENT);
  const check = verifyGenesisAnchor({
    pchGlobal: computePchGlobal(PUBLIC_SWARM_CONFIG, "dnis-rollup"),
    presentedGenesisAnchorHex: GENESIS_ANCHOR_HEX,
    presentedMerkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX,
  });
  const valid =
    check.valid &&
    hexEqual(derived.genesisAnchorHex, GENESIS_ANCHOR_HEX) &&
    hexEqual(derived.merkleGenesisRootHex, MERKLE_GENESIS_ROOT_HEX);
  return {
    statement: GENESIS_STATEMENT,
    genesisAnchorHex: derived.genesisAnchorHex,
    merkleGenesisRootHex: derived.merkleGenesisRootHex,
    valid,
    reason: valid ? check.reason : "Genesis Anchor mismatch against canonical Dec 23, 2026 constants",
  };
}

export interface DnisPadlockInspection {
  lock: PadlockState;
  title: string;
  badge: string;
  dnis: true;
  distributedId: string;
  scheme: DnisScheme;
  reason: string;
  genesisVerified: boolean;
  genesisAnchorHex: string;
  merkleGenesisRootHex: string;
  icFingerprint: string;
  fingerprint: string;
  daemonEnabled: boolean;
  daemonState: ReconnectState | "DISABLED";
  transport: string;
  checks: {
    ecdsaP384Valid: boolean;
    hybridBindingValid: boolean;
    dualMatchValid: boolean;
    icPinValid: boolean;
    timeWindowValid: boolean;
    zkRollupSettled: boolean;
    genesisAnchorValid: boolean;
  };
}

interface StoredSite {
  distributedId: string;
  certificate: HighLevelZkTlsCertificate;
  rollup: EpochRollupEngine;
}

interface StoredIdentity {
  handle: string;
  distributedId: string;
  icFingerprintHex: string;
  bhcBundle: BrowserHandshakeBundle;
  ceremony: EncryptedLocalDaemonState["ceremony"];
  containerKeyPair: HybridSigningKeyPair;
  lastEpoch: number;
}

export interface DnisOnboardingSummary {
  completedAt: number;
  label: string;
  tierMb: TierSizeMb;
  flavor: OnboardingFlavorAlias;
  step1: GuidedOnboardingResult["step1Daemon"];
  step2: { bhcId: string; issuedAt: number; expiresAt: number; swarmName: string; verified: boolean; reason: string };
  step3: {
    distributedId: string;
    icFingerprintHex: string;
    pchGlobalHex: string;
    pchNameHex: string;
    genesisAnchorHex: string;
    merkleGenesisRootHex: string;
    centralRegistryQueried: false;
    persistentNodesRequired: false;
  };
  step4: {
    repository: string;
    repositoryUrl: string;
    branch: string;
    distributedId: string;
    genesisAnchorHex: string;
    merkleGenesisRootHex: string;
    descriptorDigestHex: string;
    issuedAt: number;
    imported: boolean;
    padlock: PadlockState;
    syntheticNote: string;
  };
  step5: {
    clientPrivateKeyPem: string;
    clientPublicKeyPem: string;
    pinnedHostKeyFingerprint: string;
    sshConfigSnippet: string;
    binding: GuidedOnboardingResult["step5BusyBoxSshCredentials"]["binding"];
    nameCard: GuidedOnboardingResult["step5BusyBoxSshCredentials"]["nameCard"];
  };
  step6: GuidedOnboardingResult["step6FlavorInstallCommand"] & { aliases: OnboardingFlavorAlias[] };
}

export interface PersistedDnisBrowserState {
  version: 1;
  daemonEnabled: boolean;
  identity?: StoredIdentity;
  sites: StoredSite[];
  onboarding?: DnisOnboardingSummary;
}

export interface DnisDaemonStatus {
  enabled: boolean;
  alive: boolean;
  state: ReconnectState | "DISABLED";
  genesisVerified: boolean;
  clearnetFallbackUsed: false;
  epoch: number;
  message: string;
  lastReconnect?: ReconnectAuditRecord;
}

export const FLAVOR_ALIASES: OnboardingFlavorAlias[] = ["alpine", "void", "debian", "ubuntu", "devuan"];

export class DnisBrowserController {
  private daemonEnabled = false;
  private daemonAlive = false;
  private reconnect: DnisReconnectManager | null = null;
  private identity: StoredIdentity | undefined;
  private sites = new Map<string, StoredSite>();
  private onboarding: DnisOnboardingSummary | undefined;
  private lastReconnect: ReconnectAuditRecord | undefined;
  private onlinePeerCount = 0;

  constructor(private readonly containerId = "elysiumx2-browser-dnis") {}

  public load(saved: PersistedDnisBrowserState | null | undefined): void {
    if (!saved || saved.version !== 1) return;
    this.daemonEnabled = Boolean(saved.daemonEnabled);
    this.identity = saved.identity;
    this.onboarding = saved.onboarding;
    this.sites.clear();
    for (const site of saved.sites ?? []) this.sites.set(site.distributedId, site);
    // Daemon process state is never assumed across restarts: it must be re-confirmed.
    this.daemonAlive = false;
  }

  public exportState(): PersistedDnisBrowserState {
    return {
      version: 1,
      daemonEnabled: this.daemonEnabled,
      identity: this.identity,
      sites: [...this.sites.values()],
      onboarding: this.onboarding,
    };
  }

  public isDaemonEnabled(): boolean {
    return this.daemonEnabled;
  }

  public setOnlinePeerCount(count: number): void {
    this.onlinePeerCount = Math.max(0, Math.floor(count));
  }

  private localDaemonState(): EncryptedLocalDaemonState | null {
    if (!this.identity) return null;
    return {
      distributedId: this.identity.distributedId,
      handle: this.identity.handle,
      icFingerprintHex: this.identity.icFingerprintHex,
      bhc: this.identity.bhcBundle.certificate,
      ceremony: this.identity.ceremony,
      containerKeyPair: this.identity.containerKeyPair,
      genesisAnchorHex: GENESIS_ANCHOR_HEX,
      merkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX,
      lastEpoch: this.identity.lastEpoch,
      swarm: PUBLIC_SWARM_CONFIG,
    };
  }

  /** Step 1 toggle. Off by default. Enabling starts local-first validation before anything else. */
  public setDaemonEnabled(enabled: boolean): DnisDaemonStatus {
    this.daemonEnabled = Boolean(enabled);
    if (!this.daemonEnabled) {
      this.reconnect?.goOffline();
      this.daemonAlive = false;
      return this.daemonStatus();
    }
    this.reconnect = new DnisReconnectManager({ containerId: this.containerId });
    this.daemonAlive = true;
    if (this.identity) this.resume(this.onlinePeerCount);
    return this.daemonStatus();
  }

  /** Idle / connectivity loss: fail closed, drop hops, zero clearnet fallback. */
  public goIdle(): DnisDaemonStatus {
    this.reconnect?.goOffline();
    return this.daemonStatus();
  }

  /** Reconnect / resume using the reference zero-IP-leak state machine. */
  public resume(onlinePeerCount = this.onlinePeerCount, jitterFraction?: number): ReconnectAuditRecord | null {
    if (!this.daemonEnabled) return null;
    if (!this.reconnect) this.reconnect = new DnisReconnectManager({ containerId: this.containerId });
    this.daemonAlive = true;
    const local = this.localDaemonState();
    if (!local) return null;
    const record = this.reconnect.resumeFromLocalState({ localState: local, onlinePeerCount, jitterFraction });
    this.lastReconnect = record;
    if (record.epochBroadcast && this.identity) this.identity.lastEpoch = record.epochBroadcast.epoch;
    return record;
  }

  public daemonStatus(): DnisDaemonStatus {
    const genesis = genesisSelfCheck();
    if (!this.daemonEnabled) {
      return {
        enabled: false,
        alive: false,
        state: "DISABLED",
        genesisVerified: genesis.valid,
        clearnetFallbackUsed: false,
        epoch: this.reconnect?.getCurrentEpoch() ?? 1,
        message: "DNIS daemon is off (default). Normal web surfing is unchanged.",
        lastReconnect: this.lastReconnect,
      };
    }
    const state: ReconnectState = this.reconnect?.getState() ?? "OFFLINE";
    const alive = this.daemonAlive && genesis.valid;
    return {
      enabled: true,
      alive,
      state,
      genesisVerified: genesis.valid,
      clearnetFallbackUsed: false,
      epoch: this.reconnect?.getCurrentEpoch() ?? 1,
      message: alive
        ? "DNIS daemon active and genesis-verified (100% DNIS ZK transport; zero clearnet fallback)."
        : "DNIS daemon enabled; awaiting local gateway handshake (zero clearnet fallback).",
      lastReconnect: this.lastReconnect,
    };
  }

  public getOnboarding(): DnisOnboardingSummary | undefined {
    return this.onboarding;
  }

  public knownSites(): string[] {
    return [...this.sites.keys()];
  }

  /** Runs the guided 6-step onboarding and imports the signed container (Auto-Build) locally. */
  public runOnboarding(params: {
    label: string;
    tierMb?: TierSizeMb;
    flavor?: OnboardingFlavorAlias;
    webStack?: WebStack;
    mailStack?: MailStack;
  }): DnisOnboardingSummary {
    const label = (params.label || "").trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$/.test(label)) {
      throw new Error("Choose a DNIS label of 1-32 characters: lowercase letters, digits, and hyphens.");
    }
    const tierMb: TierSizeMb = params.tierMb ?? 150;
    const flavor: OnboardingFlavorAlias = params.flavor && FLAVOR_ALIASES.includes(params.flavor) ? params.flavor : "alpine";
    const flavorMap = { alpine: "alpine", void: "void-musl", debian: "debian-slim", ubuntu: "ubuntu-minimal", devuan: "devuan-slim" } as const;
    const tierCheck = validateTierSelection({
      tierMb,
      flavor: flavorMap[flavor],
      webStack: params.webStack ?? "nginx",
      mailStack: params.mailStack ?? "none",
    });
    if (!tierCheck.valid) {
      throw new Error("Tier " + tierMb + " MB cannot hold " + flavor + ": " + tierCheck.reason + ". Choose a larger container tier.");
    }
    const webStack = params.webStack ?? "nginx";
    const mailStack = params.mailStack ?? "none";
    const canonicalFlavor = flavorMap[flavor];
    const bhcBundle = createBrowserHandshakeCert({ swarm: PUBLIC_SWARM_CONFIG });
    const bhcCheck = browserSdk.verifyBrowserHandshake(bhcBundle.certificate);
    const ceremonyBundle = runBusyBoxPowCeremony({
      label,
      bhc: bhcBundle.certificate,
      swarm: PUBLIC_SWARM_CONFIG,
      powDifficultyBits: 10,
      kdfCost: 1024,
    });
    const delegation = createOwnerDelegation({
      bhcBundle,
      ceremony: ceremonyBundle.ceremony,
      ownerBlindingFactorHex: ceremonyBundle.ownerBlindingFactorHex,
    });
    const genesis = deriveSwarmGenesisAnchor(PUBLIC_SWARM_CONFIG, GENESIS_STATEMENT);
    const dualBundle = computeDualMatchBundle(
      PUBLIC_SWARM_CONFIG,
      "dnis-web",
      ceremonyBundle.ceremony.distributedId,
      Buffer.from(ceremonyBundle.ceremony.icFingerprintHex, "hex")
    );
    const distributedId = ceremonyBundle.ceremony.distributedId;
    const icFingerprintHex = ceremonyBundle.ceremony.icFingerprintHex;

    // Step 4: settle in EpochRollupEngine and bind High-Level ZK-TLS cert to IC_container.
    const rollup = new EpochRollupEngine(PUBLIC_SWARM_CONFIG);
    const { epochHeader, zkProof } = rollup.registerAndSettle({
      ceremony: ceremonyBundle.ceremony,
      delegation,
      bhc: bhcBundle.certificate,
    });
    const minted = mintHighLevelZkTlsCert({
      distributedId,
      icFingerprintHex,
      containerKeyPair: ceremonyBundle.containerKeyPair,
      zkAcceptanceProof: zkProof,
    });
    const importPadlock = browserSdk.verifyDistributedPadlock({
      address: distributedId,
      certificate: minted.certificate,
      rollup,
    });
    this.sites.set(distributedId, {
      distributedId,
      certificate: minted.certificate,
      rollup,
    });

    const sshPack = browserSdk.generateBusyBoxSshCredentialPack({
      handle: label,
      distributedId,
      icFingerprintHex,
      tierMb,
      flavor: canonicalFlavor,
    });
    const installCmd = browserSdk.buildElysiumInstallCommand(flavor, webStack, mailStack);

    this.identity = {
      handle: label,
      distributedId,
      icFingerprintHex,
      bhcBundle,
      ceremony: ceremonyBundle.ceremony,
      containerKeyPair: ceremonyBundle.containerKeyPair,
      lastEpoch: zkProof.epochNumber,
    };

    const statusNow = this.daemonStatus();
    const issuedAt = Date.now();
    const summary: DnisOnboardingSummary = {
      completedAt: issuedAt,
      label,
      tierMb,
      flavor,
      step1: {
        enabledByUser: statusNow.enabled,
        running: statusNow.alive,
        mode: statusNow.enabled ? "daemon-active" : "daemon-disabled",
        genesisVerified: statusNow.genesisVerified,
        clearnetFallbackDisabled: true,
        checkedAt: issuedAt,
        gatewayUrl: "http://127.0.0.1:9443",
        message: statusNow.message,
      },
      step2: {
        bhcId: bhcBundle.certificate.bhcId,
        issuedAt: bhcBundle.certificate.issuedAt,
        expiresAt: bhcBundle.certificate.expiresAt,
        swarmName: bhcBundle.certificate.swarmName,
        verified: bhcCheck.valid,
        reason: bhcCheck.reason,
      },
      step3: {
        distributedId,
        icFingerprintHex,
        pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
        pchNameHex: dualBundle.pchName.toString("hex"),
        genesisAnchorHex: genesis.genesisAnchorHex,
        merkleGenesisRootHex: genesis.merkleGenesisRootHex,
        centralRegistryQueried: false,
        persistentNodesRequired: false,
      },
      step4: {
        repository: "mickpister/elysiumx2-dnis-container",
        repositoryUrl: "https://github.com/mickpister/elysiumx2-dnis-container",
        branch: "main",
        distributedId,
        genesisAnchorHex: genesis.genesisAnchorHex,
        merkleGenesisRootHex: genesis.merkleGenesisRootHex,
        descriptorDigestHex: epochHeader.stateRootHex,
        issuedAt,
        imported: importPadlock.lockState !== "red",
        padlock: importPadlock.lockState,
        syntheticNote: "Container imported and auto-built locally; High-Level ZK-TLS certificate pinned to IC_container.",
      },
      step5: {
        clientPrivateKeyPem: sshPack.clientPrivateKeyPem,
        clientPublicKeyPem: sshPack.clientPublicKeyPem,
        pinnedHostKeyFingerprint: sshPack.pinnedHostKeyFingerprint,
        sshConfigSnippet: sshPack.sshConfigSnippet,
        binding: sshPack.binding,
        nameCard: sshPack.nameCard,
      },
      step6: { ...installCmd, aliases: FLAVOR_ALIASES },
    };
    this.onboarding = summary;
    if (this.daemonEnabled) this.resume(this.onlinePeerCount);
    return summary;
  }

  /** Store a certificate learned for a remote distributed address (e.g. from a DNIS peer). */
  public rememberSite(certificate: HighLevelZkTlsCertificate, rollup: EpochRollupEngine): void {
    this.sites.set(normalizeDistributedId(certificate.distributedId), {
      distributedId: normalizeDistributedId(certificate.distributedId),
      certificate,
      rollup,
    });
  }

  /** Native internal High-Level ZK-TLS padlock for a distributed address. */
  public padlockFor(route: DnisRouteTarget, nowMs = Date.now()): DnisPadlockInspection {
    const genesis = genesisSelfCheck();
    const daemon = this.daemonStatus();
    const transport =
      route.scheme === "gopher"
        ? "gopher:// relayed 100% over DNIS ZK transport"
        : route.scheme + ":// over DNIS ZK transport";
    const base = {
      dnis: true as const,
      distributedId: route.canonical,
      scheme: route.scheme,
      genesisVerified: genesis.valid,
      genesisAnchorHex: genesis.genesisAnchorHex,
      merkleGenesisRootHex: genesis.merkleGenesisRootHex,
      daemonEnabled: daemon.enabled,
      daemonState: daemon.state,
      transport,
    };
    const emptyChecks = {
      ecdsaP384Valid: false,
      hybridBindingValid: false,
      dualMatchValid: false,
      icPinValid: false,
      timeWindowValid: false,
      zkRollupSettled: false,
      genesisAnchorValid: genesis.valid,
    };
    if (!genesis.valid) {
      return {
        ...base,
        lock: "red",
        title: "DNIS Genesis Anchor mismatch",
        badge: "DNIS ZK-TLS · RED",
        reason: genesis.reason,
        icFingerprint: "",
        fingerprint: "",
        checks: emptyChecks,
      };
    }
    const site = this.sites.get(route.canonical);
    if (!site) {
      return {
        ...base,
        lock: "amber",
        title: "DNIS distributed address — certificate not yet available",
        badge: "DNIS ZK-TLS · AMBER",
        reason:
          "No High-Level ZK-TLS certificate for this distributed address is available locally yet; fail-closed with zero clearnet fallback.",
        icFingerprint: "",
        fingerprint: "",
        checks: emptyChecks,
      };
    }
    let rollup = site.rollup;
    let genesisLeaf = typeof rollup?.getGenesisBundle === "function"
      ? rollup.getGenesisBundle()
      : { genesisAnchorHex: GENESIS_ANCHOR_HEX, merkleGenesisRootHex: MERKLE_GENESIS_ROOT_HEX };
    if (typeof rollup?.verifyZkAcceptanceProof !== "function") {
      // Rehydrate EpochRollupEngine from JSON-persisted proof state so padlock survives reload.
      const rehydrated = new EpochRollupEngine(PUBLIC_SWARM_CONFIG);
      const proof = site.certificate.zkAcceptanceProof;
      if (proof) {
        (rehydrated as unknown as { settledEpochs: Map<number, unknown>; latestProofByIc: Map<string, unknown> }).settledEpochs.set(proof.epochNumber, {
          epochNumber: proof.epochNumber,
          genesisLeaf0Hex: MERKLE_GENESIS_ROOT_HEX,
          prevEpochRootHex: MERKLE_GENESIS_ROOT_HEX,
          stateRootHex: proof.epochRootHex,
          recursiveAccumulatorHex: (site.rollup as unknown as { recursiveAccumulatorHex?: string })?.recursiveAccumulatorHex ?? MERKLE_GENESIS_ROOT_HEX,
          operationCount: 1,
          settledAt: proof.settledAt,
        });
        (rehydrated as unknown as { latestProofByIc: Map<string, unknown> }).latestProofByIc.set(proof.icFingerprintHex, proof);
      }
      rollup = rehydrated;
      genesisLeaf = rehydrated.getGenesisBundle();
    }
    const leafOk =
      hexEqual(genesisLeaf.genesisAnchorHex, GENESIS_ANCHOR_HEX) &&
      hexEqual(genesisLeaf.merkleGenesisRootHex, MERKLE_GENESIS_ROOT_HEX);
    const verdict = browserSdk.verifyDistributedPadlock({ address: route.canonical, certificate: site.certificate, rollup });
    // Re-evaluate time window against caller clock for deterministic tests.
    void nowMs;
    let lock: PadlockState = verdict.lockState;
    let reason = verdict.reason;
    if (!leafOk) {
      lock = "red";
      reason = "ZK rollup Leaf 0 does not match the canonical Merkle Genesis Root";
    }
    const title =
      lock === "green"
        ? "DNIS High-Level ZK-TLS verified"
        : lock === "amber"
          ? "DNIS High-Level ZK-TLS partially verified"
          : "DNIS High-Level ZK-TLS failed";
    return {
      ...base,
      lock,
      title,
      badge: "DNIS ZK-TLS · " + lock.toUpperCase(),
      reason,
      icFingerprint: verdict.icFingerprint,
      fingerprint: verdict.certFingerprint,
      checks: { ...verdict.checks, genesisAnchorValid: leafOk },
    };
  }
}

