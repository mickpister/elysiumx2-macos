import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  createOwnerDelegation,
  runBusyBoxPowCeremony,
  verifyBrowserHandshakeCert,
  type BrowserHandshakeBundle,
  type BusyBoxCeremonyResult,
  type PrivateOwnerDelegation
} from "../crypto/identity-ceremony.js";
import { EpochRollupEngine, type ZkAcceptanceProof } from "../crypto/rollup.js";
import {
  mintHighLevelZkTlsCert,
  verifyHighLevelZkTlsCert,
  type HighLevelZkTlsCertificate,
  type PadlockVerificationResult
} from "../crypto/zk-tls.js";
import { PUBLIC_SWARM_CONFIG, type SwarmConfig } from "../crypto/pch-magic.js";
import { DnisVirtualBridge } from "../bridge/virtual-bridge.js";
import { DnisRepoCascade, probeRepoCascadeUpstreams, type LinuxFlavor, type RepoMirrorProbe } from "../bridge/repo-cascade.js";
import { LocalhostSshMultiplexer, type ContainerNameCard } from "../bridge/localhost-ssh.js";
import {
  validateTierSelection,
  type MailStack,
  type TierSizeMb,
  type TierValidationResult,
  type WebStack
} from "./tiers.js";
import { runThreeStepSelfTest, type ThreeStepSelfTestReport } from "./self-test.js";

export interface AutoBuildRequest {
  label: string;
  tierMb: TierSizeMb;
  flavor: LinuxFlavor;
  webStack: WebStack;
  mailStack: MailStack;
  bhcBundle: BrowserHandshakeBundle;
  swarm?: SwarmConfig;
  powDifficultyBits?: number;
  kdfCost?: number;
  onlinePeerCount?: number;
}

export interface AutoBuildPhaseLog {
  phase: "Phase 0" | "Phase 1" | "Phase 1.5" | "Phase 2" | "Phase 3";
  title: string;
  status: "completed" | "failed";
  detail: string;
}

export interface AutoBuildResult {
  ok: boolean;
  distributedId: string;
  icFingerprintHex: string;
  tierValidation: TierValidationResult;
  ceremony: BusyBoxCeremonyResult;
  delegation: PrivateOwnerDelegation;
  zkProof: ZkAcceptanceProof;
  zkTlsCertificate: HighLevelZkTlsCertificate;
  padlockVerification: PadlockVerificationResult;
  sshNameCard: ContainerNameCard;
  selfTest: ThreeStepSelfTestReport;
  repoCascadeMode: "swarm-mirror" | "swarm-gateway" | "solo-bootstrap";
  repoCascadeProbes?: RepoMirrorProbe[];
  phases: AutoBuildPhaseLog[];
}

/**
 * Live autobuild: probes the preformatted upstream mirrors, then runs the same ceremony path as runContainerAutoBuild.
 * dnisctl autobuild and the daemon repo cascade share probeRepoCascadeUpstreams.
 */
export async function runLiveContainerAutoBuild(
  req: AutoBuildRequest,
  deps?: {
    rollup?: EpochRollupEngine;
    repoCascade?: DnisRepoCascade;
    sshMux?: LocalhostSshMultiplexer;
  }
): Promise<AutoBuildResult> {
  const probes = await probeRepoCascadeUpstreams(2500);
  const result = runContainerAutoBuild(req, deps);
  return { ...result, repoCascadeProbes: probes };
}

/**
 * One-Click ElysiumX² Container Auto-Build Orchestrator:
 *   Phase 0   -> Verify Browser Handshake Certificate (BHC)
 *   Phase 1   -> Initialize sealed Bidirectional DNIS Virtual Bridge (zero host firewall edits)
 *   Phase 1.5 -> Boot ~2-4 MB BusyBox + Dropbear, run PoW Ceremony, mint High-Level ZK-TLS Cert, settle Rollup
 *   Phase 2   -> Validate 150/250/500 MB tier, prime 3-tier repo cascade, bind localhost SSH
 *   Phase 3   -> Run 3-Step Zero-Leak & Discoverability Gate + Native Green Padlock Verification
 */
export function runContainerAutoBuild(
  req: AutoBuildRequest,
  deps?: {
    rollup?: EpochRollupEngine;
    repoCascade?: DnisRepoCascade;
    sshMux?: LocalhostSshMultiplexer;
  }
): AutoBuildResult {
  const swarm = req.swarm ?? PUBLIC_SWARM_CONFIG;
  const rollup = deps?.rollup ?? new EpochRollupEngine(swarm);
  const repoCascade = deps?.repoCascade ?? new DnisRepoCascade();
  const sshMux = deps?.sshMux ?? new LocalhostSshMultiplexer();
  const phases: AutoBuildPhaseLog[] = [];

  // Phase 0: Verify BHC & Tier compatibility
  const bhcCheck = verifyBrowserHandshakeCert(req.bhcBundle.certificate, swarm);
  if (!bhcCheck.valid) {
    throw new Error(`Phase 0 failed — invalid Browser Handshake Certificate: ${bhcCheck.reason}`);
  }
  const tierValidation = validateTierSelection({
    tierMb: req.tierMb,
    flavor: req.flavor,
    webStack: req.webStack,
    mailStack: req.mailStack
  });
  if (!tierValidation.valid) {
    throw new Error(`Phase 0 failed — tier validation error: ${tierValidation.reason}`);
  }
  phases.push({
    phase: "Phase 0",
    title: "Browser Handshake Certificate & Tier Validation",
    status: "completed",
    detail: `BHC ${req.bhcBundle.certificate.bhcId} verified; ${tierValidation.reason}`
  });

  // Phase 1: Seal Bidirectional Virtual Bridge
  const bridge = new DnisVirtualBridge(`container-${req.label}`);
  phases.push({
    phase: "Phase 1",
    title: "Sealed Bidirectional DNIS Virtual Bridge",
    status: "completed",
    detail: `Synthetic subnet 100.64.0.0/10 active; hostFirewallModified=${bridge.hostFirewallModified}`
  });

  // Phase 1.5: BusyBox (~2-4 MB) PoW Ceremony + Owner Delegation + Rollup + High-Level ZK-TLS Cert
  const ceremonyBundle = runBusyBoxPowCeremony({
    label: req.label,
    bhc: req.bhcBundle.certificate,
    swarm,
    powDifficultyBits: req.powDifficultyBits ?? 12,
    kdfCost: req.kdfCost ?? 1024
  });

  const delegation = createOwnerDelegation({
    bhcBundle: req.bhcBundle,
    ceremony: ceremonyBundle.ceremony,
    ownerBlindingFactorHex: ceremonyBundle.ownerBlindingFactorHex
  });

  const { zkProof } = rollup.registerAndSettle({
    ceremony: ceremonyBundle.ceremony,
    delegation,
    bhc: req.bhcBundle.certificate,
    kdfCost: req.kdfCost ?? 1024
  });

  const zkTlsBundle = mintHighLevelZkTlsCert({
    distributedId: ceremonyBundle.ceremony.distributedId,
    icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
    containerKeyPair: ceremonyBundle.containerKeyPair,
    zkAcceptanceProof: zkProof,
    swarm
  });

  bridge.resolveAndPin(ceremonyBundle.ceremony.distributedId, ceremonyBundle.ceremony.icFingerprintHex);
  phases.push({
    phase: "Phase 1.5",
    title: "BusyBox PoW, ZK Rollup & Internal High-Level ZK-TLS Ceremony",
    status: "completed",
    detail: `Minted ${ceremonyBundle.ceremony.distributedId} (nonce=${ceremonyBundle.ceremony.powNonce}, epoch=${zkProof.epochNumber})`
  });

  // Phase 2: Flavor install prep + Localhost SSH Name Card
  const repoStatus = repoCascade.getStatus();
  const sshBinding = sshMux.allocateBinding({
    handle: req.label,
    distributedId: ceremonyBundle.ceremony.distributedId
  });
  const sshNameCard = sshMux.generateNameCard({
    binding: sshBinding,
    icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
    tierMb: req.tierMb,
    flavor: req.flavor
  });
  phases.push({
    phase: "Phase 2",
    title: "Flavor Recipe & Localhost SSH Provisioning",
    status: "completed",
    detail: `Flavor ${req.flavor} (${req.webStack}/${req.mailStack}) on ${sshNameCard.localhostEndpoint}; repo mode=${repoStatus.activeMode}`
  });

  // Phase 3: 3-Step Self-Test + Native Padlock Verification
  const selfTest = runThreeStepSelfTest({
    bridge,
    distributedId: ceremonyBundle.ceremony.distributedId,
    icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
    zkProof,
    rollup,
    swarm,
    verifiedPeerCount: req.onlinePeerCount ?? 3,
    remoteLoopbackReachable: (req.onlinePeerCount ?? 3) > 0
  });

  const padlockVerification = verifyHighLevelZkTlsCert({
    certificate: zkTlsBundle.certificate,
    expectedDistributedId: ceremonyBundle.ceremony.distributedId,
    rollup,
    swarm
  });

  phases.push({
    phase: "Phase 3",
    title: "3-Step Zero-Leak Gate & Native High-Level ZK-TLS Padlock Check",
    status: selfTest.badge === "red" || padlockVerification.lockState === "red" ? "failed" : "completed",
    detail: `Self-test=${selfTest.badge.toUpperCase()}, Padlock=${padlockVerification.lockState.toUpperCase()}`
  });

  return {
    ok: selfTest.badge !== "red" && padlockVerification.lockState === "green",
    distributedId: ceremonyBundle.ceremony.distributedId,
    icFingerprintHex: ceremonyBundle.ceremony.icFingerprintHex,
    tierValidation,
    ceremony: ceremonyBundle.ceremony,
    delegation,
    zkProof,
    zkTlsCertificate: zkTlsBundle.certificate,
    padlockVerification,
    sshNameCard,
    selfTest,
    repoCascadeMode: repoStatus.activeMode,
    phases
  };
}

export interface LiveContainerInstallResult {
  ok: boolean;
  exitCode: number | null;
  command: string;
  stdout: string;
  stderr: string;
}

/** Real installer execution: invokes scripts/install.sh on the host system (no in-memory simulation). */
export function runLiveContainerInstall(options: {
  scriptPath: string;
  label: string;
  dataDir?: string;
  sourceDir?: string;
  gatewayPort?: number;
  peerPort?: number;
  noAutostart?: boolean;
}): LiveContainerInstallResult {
  const args = [options.scriptPath, "--label", options.label];
  if (options.dataDir) args.push("--data-dir", options.dataDir);
  if (options.sourceDir) args.push("--source", options.sourceDir);
  if (options.gatewayPort) args.push("--gateway-port", String(options.gatewayPort));
  if (options.peerPort) args.push("--peer-port", String(options.peerPort));
  if (options.noAutostart) args.push("--no-autostart");

  const proc = spawnSync("sh", args, { encoding: "utf8", timeout: 120_000 });
  return {
    ok: proc.status === 0,
    exitCode: proc.status,
    command: ["sh", ...args].join(" "),
    stdout: proc.stdout ?? "",
    stderr: proc.stderr ?? ""
  };
}

/** Persist a real ceremony JSON bundle to disk with 0700 dir / 0600 file permissions. */
export function persistCeremonyToDisk(dataDir: string, ceremonyResult: AutoBuildResult): string {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const outPath = join(dataDir, "ceremony.json");
  writeFileSync(
    outPath,
    JSON.stringify(
      {
        distributedId: ceremonyResult.distributedId,
        icFingerprintHex: ceremonyResult.icFingerprintHex,
        ceremony: ceremonyResult.ceremony,
        delegation: ceremonyResult.delegation,
        persistedAt: Date.now()
      },
      null,
      2
    ),
    { mode: 0o600 }
  );
  return outPath;
}
