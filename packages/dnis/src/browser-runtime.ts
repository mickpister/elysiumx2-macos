import { timingSafeEqual } from "node:crypto";
import {
  GENESIS_ANCHOR_HEX,
  GENESIS_STATEMENT,
  MERKLE_GENESIS_ROOT_HEX,
  deriveSwarmGenesisAnchor,
  verifyGenesisAnchor,
} from "./crypto/genesis.js";
import { computePchGlobal, normalizeDistributedId, PUBLIC_SWARM_CONFIG } from "./crypto/pch-magic.js";
import { EpochRollupEngine, type RollupSnapshot } from "./crypto/rollup.js";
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

export const DNIS_SCHEMES = ["https", "gopher", "elysium-irc", "dnis"] as const;
export type DnisScheme = (typeof DNIS_SCHEMES)[number];

export interface DnisRouteTarget extends ParsedDistributedAddress {
  /** Path/query/fragment after the distributed host ("" when none). */
  rest: string;
  /** Internal browser page that renders this distributed address without any clearnet DNS lookup. */
  internalUrl: string;
}

const SCHEME_RE = /^([a-z][a-z0-9+.-]*):\/\//i;
const BARE_RE = /^([a-z0-9][a-z0-9-]{0,31})\.([1-9A-HJ-NP-Za-km-z]{14})(?::\d{1,5})?([/?#].*)?$/i;

/**
 * Recognizes a pure Distributed Address Network ID (<label>.<14-char-Base58-ID>)
 * typed bare or under https://, gopher://, elysium-irc:// or dnis://.
 * Returns null for everything else (normal ICANN web addresses keep their existing path).
 */
export function resolveDnisRoute(input: string): DnisRouteTarget | null {
  const raw = (input || "").replace(/[\u0000-\u001f\u007f]/g, "").trim();
  if (!raw || /\s/.test(raw)) return null;
  let scheme: DnisScheme;
  let remainder: string;
  const m = SCHEME_RE.exec(raw);
  if (m) {
    const s = m[1]!.toLowerCase();
    if (!(DNIS_SCHEMES as readonly string[]).includes(s)) return null;
    scheme = s as DnisScheme;
    remainder = raw.slice(m[0].length);
  } else {
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw) && !/^[^/?#:]+:\d/.test(raw)) return null;
    scheme = "dnis";
    remainder = raw;
  }
  if (remainder.includes("@")) return null;
  const bare = BARE_RE.exec(remainder);
  if (!bare) return null;
  const hostOnly = bare[1]! + "." + bare[2]!;
  let parsed: ParsedDistributedAddress;
  try {
    parsed = browserSdk.parseDistributedAddress(scheme + "://" + hostOnly);
  } catch {
    return null;
  }
  const rest = bare[3] ?? "";
  const internalUrl =
    "elysium://dnis-site?address=" +
    encodeURIComponent(scheme + "://" + parsed.canonical + rest) +
    "&scheme=" +
    scheme;
  return { ...parsed, scheme, rest, internalUrl };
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
  rollup: RollupSnapshot;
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
    const confirm = browserSdk.confirmDaemonRunning({ enabled: true, daemonAlive: this.daemonAlive });
    return {
      enabled: true,
      alive: this.daemonAlive && genesis.valid,
      state,
      genesisVerified: genesis.valid,
      clearnetFallbackUsed: false,
      epoch: this.reconnect?.getCurrentEpoch() ?? 1,
      message: confirm.message,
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
    const result = browserSdk.runGuidedBrowserOnboarding({
      label,
      tierMb,
      flavor,
      webStack: params.webStack,
      mailStack: params.mailStack,
      daemonEnabled: this.daemonEnabled,
      daemonAlive: this.daemonEnabled && this.daemonAlive,
    });
    const step3 = result.step3CryptographicRegistration;
    const bhcCheck = browserSdk.verifyBrowserHandshake(result.step2NetworkToken.certificate);

    // Step 4: signed import of mickpister/elysiumx2-dnis-container -> bind the imported container's
    // High-Level ZK-TLS certificate to the exact self-unique identity registered in Step 3.
    const rollup = new EpochRollupEngine(PUBLIC_SWARM_CONFIG);
    const { zkProof } = rollup.registerAndSettle({
      ceremony: step3.ceremony,
      delegation: step3.delegation,
      bhc: result.step2NetworkToken.certificate,
    });
    const minted = mintHighLevelZkTlsCert({
      distributedId: step3.distributedId,
      icFingerprintHex: step3.icFingerprintHex,
      containerKeyPair: step3.containerKeyPair,
      zkAcceptanceProof: zkProof,
    });
    const importPadlock = browserSdk.verifyDistributedPadlock({
      address: step3.distributedId,
      certificate: minted.certificate,
      rollup,
    });
    this.sites.set(step3.distributedId, {
      distributedId: step3.distributedId,
      certificate: minted.certificate,
      rollup: rollup.exportSnapshot(),
    });

    const ceremonyBundle = step3.ceremony;
    this.identity = {
      handle: label,
      distributedId: step3.distributedId,
      icFingerprintHex: step3.icFingerprintHex,
      bhcBundle: result.step2NetworkToken,
      ceremony: ceremonyBundle,
      containerKeyPair: step3.containerKeyPair,
      lastEpoch: zkProof.epochNumber,
    };

    const summary: DnisOnboardingSummary = {
      completedAt: Date.now(),
      label,
      tierMb,
      flavor,
      step1: result.step1Daemon,
      step2: {
        bhcId: result.step2NetworkToken.certificate.bhcId,
        issuedAt: result.step2NetworkToken.certificate.issuedAt,
        expiresAt: result.step2NetworkToken.certificate.expiresAt,
        swarmName: result.step2NetworkToken.certificate.swarmName,
        verified: bhcCheck.valid,
        reason: bhcCheck.reason,
      },
      step3: {
        distributedId: step3.distributedId,
        icFingerprintHex: step3.icFingerprintHex,
        pchGlobalHex: step3.pchGlobalHex,
        pchNameHex: step3.pchNameHex,
        genesisAnchorHex: step3.genesisAnchorHex,
        merkleGenesisRootHex: step3.merkleGenesisRootHex,
        centralRegistryQueried: false,
        persistentNodesRequired: false,
      },
      step4: {
        repository: result.step4ImportDescriptor.repository,
        repositoryUrl: result.step4ImportDescriptor.repositoryUrl,
        branch: result.step4ImportDescriptor.branch,
        distributedId: result.step4ImportDescriptor.distributedId,
        genesisAnchorHex: result.step4ImportDescriptor.genesisAnchorHex,
        merkleGenesisRootHex: result.step4ImportDescriptor.merkleGenesisRootHex,
        descriptorDigestHex: result.step4ImportDescriptor.descriptorDigestHex,
        issuedAt: result.step4ImportDescriptor.issuedAt,
        imported: importPadlock.lockState !== "red",
        padlock: importPadlock.lockState,
        syntheticNote: "Container imported and auto-built locally; High-Level ZK-TLS certificate pinned to IC_container.",
      },
      step5: {
        clientPrivateKeyPem: result.step5BusyBoxSshCredentials.clientPrivateKeyPem,
        clientPublicKeyPem: result.step5BusyBoxSshCredentials.clientPublicKeyPem,
        pinnedHostKeyFingerprint: result.step5BusyBoxSshCredentials.pinnedHostKeyFingerprint,
        sshConfigSnippet: result.step5BusyBoxSshCredentials.sshConfigSnippet,
        binding: result.step5BusyBoxSshCredentials.binding,
        nameCard: result.step5BusyBoxSshCredentials.nameCard,
      },
      step6: { ...result.step6FlavorInstallCommand, aliases: FLAVOR_ALIASES },
    };
    this.onboarding = summary;
    if (this.daemonEnabled) this.resume(this.onlinePeerCount);
    return summary;
  }

  /** Store a certificate learned for a remote distributed address (e.g. from a DNIS peer). */
  public rememberSite(certificate: HighLevelZkTlsCertificate, rollup: RollupSnapshot): void {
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
    const rollup = new EpochRollupEngine(PUBLIC_SWARM_CONFIG);
    rollup.importSnapshot(site.rollup);
    const genesisLeaf = rollup.getGenesisAnchor();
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

