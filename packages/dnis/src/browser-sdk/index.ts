import { createHash, generateKeyPairSync } from "node:crypto";
import {
  computeDualMatchBundle,
  normalizeDistributedId,
  PUBLIC_SWARM_CONFIG,
  type SwarmConfig
} from "../crypto/pch-magic.js";
import {
  deriveGenesisAnchor,
  deriveSwarmGenesisAnchor,
  GENESIS_ANCHOR_HEX,
  GENESIS_STATEMENT,
  MERKLE_GENESIS_ROOT_HEX,
  verifyGenesisAnchor,
  type GenesisAnchorBundle,
  type GenesisVerificationResult
} from "../crypto/genesis.js";
import {
  createBrowserHandshakeCert,
  createOwnerDelegation,
  runBusyBoxPowCeremony,
  verifyBrowserHandshakeCert,
  type BrowserHandshakeBundle,
  type BrowserHandshakeCertificate,
  type BusyBoxCeremonyResult,
  type PrivateOwnerDelegation
} from "../crypto/identity-ceremony.js";
import { EpochRollupEngine } from "../crypto/rollup.js";
import {
  verifyHighLevelZkTlsCert,
  type HighLevelZkTlsCertificate,
  type PadlockVerificationResult
} from "../crypto/zk-tls.js";
import {
  runContainerAutoBuild,
  type AutoBuildRequest,
  type AutoBuildResult
} from "../container/autobuild.js";
import {
  computeJitteredBackoffMs,
  DnisReconnectManager,
  type EncryptedLocalDaemonState,
  type GossipLeaseAnnouncement,
  type ReconnectAuditRecord,
  type ReconnectState
} from "../transport/reconnect.js";
import {
  LocalhostSshMultiplexer,
  type ContainerNameCard,
  type LocalhostSshBinding
} from "../bridge/localhost-ssh.js";
import { domainHash, signHybrid, type HybridSignatureEnvelope } from "../crypto/primitives.js";
import type { LinuxFlavor } from "../bridge/repo-cascade.js";
import type { MailStack, TierSizeMb, WebStack } from "../container/tiers.js";

/**
 * ElysiumX² Browser Connector SDK (Phase 2 Integration Contract).
 * Designed for synchronized integration across macOS, Windows, Android, and iOS browsers.
 * Additive alongside existing PQC overlay and ElysiumX² Certbot lock tiers.
 */
export interface ParsedDistributedAddress {
  raw: string;
  canonical: string;
  label: string;
  nodeIdB58: string;
  scheme: "https" | "gopher" | "elysium-irc" | "dnis";
}

export function parseDistributedAddress(input: string): ParsedDistributedAddress {
  const trimmed = input.trim();
  let scheme: ParsedDistributedAddress["scheme"] = "dnis";
  let hostPart = trimmed;

  if (trimmed.startsWith("https://")) {
    scheme = "https";
    hostPart = trimmed.slice("https://".length).split("/")[0] ?? "";
  } else if (trimmed.startsWith("gopher://")) {
    scheme = "gopher";
    hostPart = trimmed.slice("gopher://".length).split("/")[0] ?? "";
  } else if (trimmed.startsWith("elysium-irc://")) {
    scheme = "elysium-irc";
    hostPart = trimmed.slice("elysium-irc://".length).split("/")[0] ?? "";
  } else if (trimmed.startsWith("dnis://")) {
    scheme = "dnis";
    hostPart = trimmed.slice("dnis://".length).split("/")[0] ?? "";
  }

  const hostOnly = hostPart.split(":")[0] ?? "";
  const canonical = normalizeDistributedId(hostOnly);
  const dotIdx = canonical.indexOf(".");

  return {
    raw: input,
    canonical,
    label: canonical.slice(0, dotIdx),
    nodeIdB58: canonical.slice(dotIdx + 1),
    scheme
  };
}

export function mintBrowserHandshake(params?: {
  swarm?: SwarmConfig;
  ttlDays?: number;
}): BrowserHandshakeBundle {
  return createBrowserHandshakeCert(params);
}

export function verifyBrowserHandshake(
  cert: BrowserHandshakeCertificate,
  swarm: SwarmConfig = PUBLIC_SWARM_CONFIG
): { valid: boolean; reason: string } {
  return verifyBrowserHandshakeCert(cert, swarm);
}

export function verifyDistributedPadlock(params: {
  address: string;
  certificate: HighLevelZkTlsCertificate;
  rollup?: EpochRollupEngine;
  swarm?: SwarmConfig;
}): PadlockVerificationResult {
  const parsed = parseDistributedAddress(params.address);
  return verifyHighLevelZkTlsCert({
    certificate: params.certificate,
    expectedDistributedId: parsed.canonical,
    rollup: params.rollup,
    swarm: params.swarm
  });
}

export function launchAutoBuildTerminal(
  request: AutoBuildRequest,
  rollup?: EpochRollupEngine
): AutoBuildResult {
  return runContainerAutoBuild(request, { rollup });
}

/* ============================================================================
 * Guided In-Browser Onboarding & Complete BusyBox SSH Credential Pack
 * ============================================================================ */

export type OnboardingFlavorAlias = "alpine" | "void" | "debian" | "ubuntu" | "devuan";

const FLAVOR_ALIAS_MAP: Record<OnboardingFlavorAlias, LinuxFlavor> = {
  alpine: "alpine",
  void: "void-musl",
  debian: "debian-slim",
  ubuntu: "ubuntu-minimal",
  devuan: "devuan-slim"
};

export interface DaemonConfirmationStatus {
  enabledByUser: boolean;
  running: boolean;
  mode: "daemon-active" | "daemon-disabled";
  genesisVerified: boolean;
  clearnetFallbackDisabled: true;
  checkedAt: number;
  gatewayUrl: string;
  httpStatus?: number;
  canonicalAddress?: string;
  zkLivenessVerified?: boolean;
  health?: Record<string, unknown>;
  error?: string;
  message: string;
}

/** Step 1: Real async GET 127.0.0.1:17777/health probe (never trusts a cosmetic boolean). */
export async function confirmDaemonRunning(params: {
  enabled: boolean;
  gatewayUrl?: string;
  timeoutMs?: number;
  swarm?: SwarmConfig;
}): Promise<DaemonConfirmationStatus> {
  const swarm = params.swarm ?? PUBLIC_SWARM_CONFIG;
  const gatewayUrl = (params.gatewayUrl ?? "http://127.0.0.1:17777").replace(/\/+$/, "");
  const timeoutMs = params.timeoutMs ?? 3000;
  const genesis = deriveSwarmGenesisAnchor(swarm, GENESIS_STATEMENT);
  const check = verifyGenesisAnchor({
    pchGlobal: Buffer.from(genesis.pchGlobalHex, "hex"),
    presentedGenesisAnchorHex: genesis.genesisAnchorHex,
    presentedMerkleGenesisRootHex: genesis.merkleGenesisRootHex
  });

  if (!params.enabled) {
    return {
      enabledByUser: false,
      running: false,
      mode: "daemon-disabled",
      genesisVerified: check.valid,
      clearnetFallbackDisabled: true,
      checkedAt: Date.now(),
      gatewayUrl,
      message: "DNIS daemon toggle is off. Browser operates normally without hosting a local DNIS node."
    };
  }

  try {
    const res = await fetch(`${gatewayUrl}/health`, {
      method: "GET",
      signal: AbortSignal.timeout(timeoutMs)
    });
    const text = await res.text();
    let data: Record<string, unknown> | undefined;
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      data = undefined;
    }
    const ok200 = res.status === 200 && data?.["ok"] === true && check.valid;
    if (ok200) {
      return {
        enabledByUser: true,
        running: true,
        mode: "daemon-active",
        genesisVerified: check.valid,
        clearnetFallbackDisabled: true,
        checkedAt: Date.now(),
        gatewayUrl,
        httpStatus: res.status,
        canonicalAddress: typeof data?.["canonicalAddress"] === "string" ? data["canonicalAddress"] : undefined,
        zkLivenessVerified: typeof data?.["zkLivenessVerified"] === "boolean" ? data["zkLivenessVerified"] : undefined,
        health: data,
        message: "Local DNIS daemon confirmed live via GET /health (200 OK) with Dec 23, 2026 Genesis Anchor verified."
      };
    }
    const errText = `Daemon /health returned HTTP ${res.status}${data && typeof data["error"] === "string" ? ": " + data["error"] : ""}`;
    return {
      enabledByUser: true,
      running: false,
      mode: "daemon-active",
      genesisVerified: check.valid,
      clearnetFallbackDisabled: true,
      checkedAt: Date.now(),
      gatewayUrl,
      httpStatus: res.status,
      health: data,
      error: errText,
      message: `Local DNIS daemon check failed: ${errText}`
    };
  } catch (err) {
    const errText = err instanceof Error ? (err.cause instanceof Error ? `${err.message} (${err.cause.message})` : err.message) : String(err);
    return {
      enabledByUser: true,
      running: false,
      mode: "daemon-active",
      genesisVerified: check.valid,
      clearnetFallbackDisabled: true,
      checkedAt: Date.now(),
      gatewayUrl,
      error: errText,
      message: `Local DNIS daemon unreachable at ${gatewayUrl}/health: ${errText}`
    };
  }
}

export interface SignedContainerImportDescriptor {
  repository: "mickpister/elysiumx2-dnis-container";
  repositoryUrl: "https://github.com/mickpister/elysiumx2-dnis-container";
  branch: "main";
  genesisAnchorHex: string;
  merkleGenesisRootHex: string;
  distributedId: string;
  issuedAt: number;
  descriptorDigestHex: string;
  signature: HybridSignatureEnvelope;
}

export interface BusyBoxSshCredentialPack {
  /** Ed25519 SSH client private key (PKCS8 PEM) — saved locally for user SSH login. */
  clientPrivateKeyPem: string;
  /** Ed25519 SSH client public key (SPKI PEM) — injected into BusyBox Dropbear authorized_keys. */
  clientPublicKeyPem: string;
  /** SHA-256 pinned BusyBox SSH host key fingerprint ("SHA256:<base64>"). */
  pinnedHostKeyFingerprint: string;
  binding: LocalhostSshBinding;
  sshConfigSnippet: string;
  nameCard: ContainerNameCard;
}

export interface GuidedOnboardingResult {
  step1Daemon: DaemonConfirmationStatus;
  step2NetworkToken: BrowserHandshakeBundle;
  step3CryptographicRegistration: {
    distributedId: string;
    icFingerprintHex: string;
    pchGlobalHex: string;
    pchNameHex: string;
    genesisAnchorHex: string;
    merkleGenesisRootHex: string;
    centralRegistryQueried: false;
    persistentNodesRequired: false;
    ceremony: BusyBoxCeremonyResult;
    delegation: PrivateOwnerDelegation;
  };
  step4ImportDescriptor: SignedContainerImportDescriptor;
  step5BusyBoxSshCredentials: BusyBoxSshCredentialPack;
  step6FlavorInstallCommand: {
    flavorAlias: OnboardingFlavorAlias;
    canonicalFlavor: LinuxFlavor;
    webStack: WebStack;
    mailStack: MailStack;
    command: string;
  };
}

/** Generate complete BusyBox SSH Ed25519 credential bundle + pinned host key fingerprint + config snippet. */
export function generateBusyBoxSshCredentialPack(params: {
  handle: string;
  distributedId: string;
  icFingerprintHex: string;
  tierMb: TierSizeMb;
  flavor: LinuxFlavor;
  sshMux?: LocalhostSshMultiplexer;
}): BusyBoxSshCredentialPack {
  const mux = params.sshMux ?? new LocalhostSshMultiplexer();
  const binding = mux.allocateBinding({
    handle: params.handle,
    distributedId: params.distributedId
  });

  const clientKeys = generateKeyPairSync("ed25519");
  const clientPrivateKeyPem = clientKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const clientPublicKeyPem = clientKeys.publicKey.export({ type: "spki", format: "pem" }).toString();

  const hostKey = generateKeyPairSync("ed25519");
  const hostPubDer = hostKey.publicKey.export({ type: "spki", format: "der" });
  const pinnedHostKeyFingerprint = `SHA256:${createHash("sha256").update(hostPubDer).digest("base64")}`;

  const nameCard = mux.generateNameCard({
    binding,
    icFingerprintHex: params.icFingerprintHex,
    tierMb: params.tierMb,
    flavor: params.flavor
  });

  return {
    clientPrivateKeyPem,
    clientPublicKeyPem,
    pinnedHostKeyFingerprint,
    binding,
    sshConfigSnippet: nameCard.sshConfigSnippet,
    nameCard
  };
}

/** Step 6 helper: build ready-to-paste elysium-install command for inside BusyBox SSH shell. */
export function buildElysiumInstallCommand(
  flavorAlias: OnboardingFlavorAlias,
  webStack: WebStack = "nginx",
  mailStack: MailStack = "none"
): { flavorAlias: OnboardingFlavorAlias; canonicalFlavor: LinuxFlavor; webStack: WebStack; mailStack: MailStack; command: string } {
  const canonicalFlavor = FLAVOR_ALIAS_MAP[flavorAlias];
  return {
    flavorAlias,
    canonicalFlavor,
    webStack,
    mailStack,
    command: `./scripts/elysium-install.sh ${canonicalFlavor} ${webStack} ${mailStack}`
  };
}

/**
 * Runs the complete 6-step Guided In-Browser Onboarding flow offline with zero central registries
 * and zero persistent network nodes.
 */
export async function runGuidedBrowserOnboarding(params: {
  label: string;
  tierMb: TierSizeMb;
  flavor: OnboardingFlavorAlias;
  webStack?: WebStack;
  mailStack?: MailStack;
  daemonEnabled?: boolean;
  gatewayUrl?: string;
  timeoutMs?: number;
  swarm?: SwarmConfig;
  powDifficultyBits?: number;
  kdfCost?: number;
}): Promise<GuidedOnboardingResult> {
  const swarm = params.swarm ?? PUBLIC_SWARM_CONFIG;
  const webStack = params.webStack ?? "nginx";
  const mailStack = params.mailStack ?? "none";
  const canonicalFlavor = FLAVOR_ALIAS_MAP[params.flavor];

  // Step 1: Optional DNIS daemon toggle & live confirmation (real HTTP /health probe)
  const step1Daemon = await confirmDaemonRunning({
    enabled: params.daemonEnabled ?? true,
    gatewayUrl: params.gatewayUrl,
    timeoutMs: params.timeoutMs,
    swarm
  });

  // Step 2: Network-wide token issuance (Browser Handshake Certificate)
  const step2NetworkToken = createBrowserHandshakeCert({ swarm });

  // Step 3: Cryptographic self-unique DNIS name registration bound to PCHMessageStart + GENESIS_ANCHOR + PoW
  const ceremonyBundle = runBusyBoxPowCeremony({
    label: params.label,
    bhc: step2NetworkToken.certificate,
    swarm,
    powDifficultyBits: params.powDifficultyBits ?? 10,
    kdfCost: params.kdfCost ?? 1024
  });
  const delegation = createOwnerDelegation({
    bhcBundle: step2NetworkToken,
    ceremony: ceremonyBundle.ceremony,
    ownerBlindingFactorHex: ceremonyBundle.ownerBlindingFactorHex
  });
  const genesis = deriveSwarmGenesisAnchor(swarm, GENESIS_STATEMENT);
  const dualBundle = computeDualMatchBundle(
    swarm,
    "dnis-web",
    ceremonyBundle.ceremony.distributedId,
    Buffer.from(ceremonyBundle.ceremony.icFingerprintHex, "hex")
  );

  // Step 4: Signed in-browser import descriptor for mickpister/elysiumx2-dnis-container
  const issuedAt = Date.now();
  const descriptorDigestHex = domainHash(
    "ElysiumX2/Onboarding/ImportDescriptor/v1",
    "mickpister/elysiumx2-dnis-container",
    "main",
    genesis.genesisAnchorHex,
    genesis.merkleGenesisRootHex,
    ceremonyBundle.ceremony.distributedId,
    String(issuedAt)
  ).toString("hex");
  const step4ImportDescriptor: SignedContainerImportDescriptor = {
    repository: "mickpister/elysiumx2-dnis-container",
    repositoryUrl: "https://github.com/mickpister/elysiumx2-dnis-container",
    branch: "main",
    genesisAnchorHex: genesis.genesisAnchorHex,
    merkleGenesisRootHex: genesis.merkleGenesisRootHex,
    distributedId: ceremonyBundle.ceremony.distributedId,
    issuedAt,
    descriptorDigestHex,
    signature: signHybrid(descriptorDigestHex, step2NetworkToken.privateKeyPair)
  };

  // Step 5: Complete BusyBox SSH credential bundle
  const step5BusyBoxSshCredentials = generateBusyBoxSshCredentialPack({
    handle: params.label,
    distributedId: ceremonyBundle.ceremony.distributedId,
    icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
    tierMb: params.tierMb,
    flavor: canonicalFlavor
  });

  // Step 6: Ready-to-paste elysium-install flavor command
  const step6FlavorInstallCommand = buildElysiumInstallCommand(params.flavor, webStack, mailStack);

  return {
    step1Daemon,
    step2NetworkToken,
    step3CryptographicRegistration: {
      distributedId: ceremonyBundle.ceremony.distributedId,
      icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
      pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
      pchNameHex: dualBundle.pchName.toString("hex"),
      genesisAnchorHex: genesis.genesisAnchorHex,
      merkleGenesisRootHex: genesis.merkleGenesisRootHex,
      centralRegistryQueried: false,
      persistentNodesRequired: false,
      ceremony: ceremonyBundle.ceremony,
      delegation
    },
    step4ImportDescriptor,
    step5BusyBoxSshCredentials,
    step6FlavorInstallCommand
  };
}

export {
  EpochRollupEngine,
  PUBLIC_SWARM_CONFIG,
  GENESIS_STATEMENT,
  GENESIS_ANCHOR_HEX,
  MERKLE_GENESIS_ROOT_HEX,
  deriveGenesisAnchor,
  deriveSwarmGenesisAnchor,
  verifyGenesisAnchor,
  DnisReconnectManager,
  computeJitteredBackoffMs,
  type AutoBuildRequest,
  type AutoBuildResult,
  type BrowserHandshakeBundle,
  type BrowserHandshakeCertificate,
  type EncryptedLocalDaemonState,
  type GenesisAnchorBundle,
  type GenesisVerificationResult,
  type GossipLeaseAnnouncement,
  type HighLevelZkTlsCertificate,
  type PadlockVerificationResult,
  type ReconnectAuditRecord,
  type ReconnectState,
  type SwarmConfig
};
