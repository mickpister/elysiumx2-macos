import { randomBytes } from "node:crypto";
import {
  base58Encode,
  constantTimeEqual,
  domainHash,
  generateHybridSigningKeyPair,
  hkdfSha3_256,
  memoryHardKdf,
  sha3_256,
  sha512Squared,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair
} from "./primitives.js";
import {
  computeDualMatchBundle,
  computePchGlobal,
  normalizeDistributedId,
  PUBLIC_SWARM_CONFIG,
  type SwarmConfig
} from "./pch-magic.js";

/**
 * STEP 1: Browser Handshake Certificate (BHC)
 * Minted inside the ElysiumX² browser; private keys NEVER enter containers.
 */
export interface BrowserHandshakeCertificate {
  version: 1;
  bhcId: string;
  issuedAt: number;
  expiresAt: number;
  swarmName: string;
  pchGlobalHex: string;
  networkMetricHex: string;
  suiteId: HybridSigningKeyPair["suiteId"];
  classicalPublicKeyPem: string;
  pqcPublicKeyHex: string;
  /** Offline SLH-DSA-SHAKE-128s recovery key commitment (32-byte hex). */
  offlineRecoveryCommitmentHex: string;
  selfSignature: HybridSignatureEnvelope;
}

export interface BrowserHandshakeBundle {
  certificate: BrowserHandshakeCertificate;
  /** Kept strictly inside browser keystore — never written into container rootfs. */
  privateKeyPair: HybridSigningKeyPair;
  /** Offline recovery seed — exported only to user backup. */
  offlineRecoverySeedHex: string;
}

export function createBrowserHandshakeCert(params?: {
  swarm?: SwarmConfig;
  ttlDays?: number;
  suiteId?: HybridSigningKeyPair["suiteId"];
}): BrowserHandshakeBundle {
  const swarm = params?.swarm ?? PUBLIC_SWARM_CONFIG;
  const ttlDays = params?.ttlDays ?? 365;
  const suiteId = params?.suiteId ?? "0x0001-ed25519-mldsa65";

  const keyPair = generateHybridSigningKeyPair(suiteId);
  const offlineRecoverySeed = randomBytes(48);
  const offlineRecoveryCommitment = domainHash(
    "ElysiumX2/BHC/OfflineRecovery/SLH-DSA-128s",
    offlineRecoverySeed,
    keyPair.pqcPublicKeyHex
  );
  const pchGlobal = computePchGlobal(swarm, "dnis-rollup");
  const networkMetric = domainHash(
    "ElysiumX2/BHC/NetworkMetric/v1",
    pchGlobal,
    swarm.networkName,
    keyPair.pqcPublicKeyHex
  );

  const issuedAt = Date.now();
  const expiresAt = issuedAt + ttlDays * 86_400_000;
  const bhcId = base58Encode(
    domainHash("ElysiumX2/BHC/ID", keyPair.classicalPublicKeyPem, keyPair.pqcPublicKeyHex).subarray(0, 16)
  );

  const unsignedPayload = JSON.stringify({
    version: 1,
    bhcId,
    issuedAt,
    expiresAt,
    swarmName: swarm.networkName,
    pchGlobalHex: pchGlobal.toString("hex"),
    networkMetricHex: networkMetric.toString("hex"),
    suiteId,
    classicalPublicKeyPem: keyPair.classicalPublicKeyPem,
    pqcPublicKeyHex: keyPair.pqcPublicKeyHex,
    offlineRecoveryCommitmentHex: offlineRecoveryCommitment.toString("hex")
  });

  const selfSignature = signHybrid(unsignedPayload, keyPair);

  return {
    certificate: {
      version: 1,
      bhcId,
      issuedAt,
      expiresAt,
      swarmName: swarm.networkName,
      pchGlobalHex: pchGlobal.toString("hex"),
      networkMetricHex: networkMetric.toString("hex"),
      suiteId,
      classicalPublicKeyPem: keyPair.classicalPublicKeyPem,
      pqcPublicKeyHex: keyPair.pqcPublicKeyHex,
      offlineRecoveryCommitmentHex: offlineRecoveryCommitment.toString("hex"),
      selfSignature
    },
    privateKeyPair: keyPair,
    offlineRecoverySeedHex: offlineRecoverySeed.toString("hex")
  };
}

export function verifyBrowserHandshakeCert(
  cert: BrowserHandshakeCertificate,
  swarm: SwarmConfig = PUBLIC_SWARM_CONFIG,
  nowMs = Date.now()
): { valid: boolean; reason: string } {
  if (cert.version !== 1) return { valid: false, reason: "Unsupported BHC version" };
  if (nowMs < cert.issuedAt - 60_000 || nowMs > cert.expiresAt) {
    return { valid: false, reason: "BHC expired or not yet valid" };
  }
  const expectedPchGlobal = computePchGlobal(swarm, "dnis-rollup");
  if (!constantTimeEqual(Buffer.from(cert.pchGlobalHex, "hex"), expectedPchGlobal)) {
    return { valid: false, reason: "BHC PCH_GLOBAL binding mismatch" };
  }
  const expectedMetric = domainHash(
    "ElysiumX2/BHC/NetworkMetric/v1",
    expectedPchGlobal,
    swarm.networkName,
    cert.pqcPublicKeyHex
  );
  if (!constantTimeEqual(Buffer.from(cert.networkMetricHex, "hex"), expectedMetric)) {
    return { valid: false, reason: "BHC distributed network metric mismatch" };
  }

  const unsignedPayload = JSON.stringify({
    version: cert.version,
    bhcId: cert.bhcId,
    issuedAt: cert.issuedAt,
    expiresAt: cert.expiresAt,
    swarmName: cert.swarmName,
    pchGlobalHex: cert.pchGlobalHex,
    networkMetricHex: cert.networkMetricHex,
    suiteId: cert.suiteId,
    classicalPublicKeyPem: cert.classicalPublicKeyPem,
    pqcPublicKeyHex: cert.pqcPublicKeyHex,
    offlineRecoveryCommitmentHex: cert.offlineRecoveryCommitmentHex
  });

  const sigOk = verifyHybrid(
    unsignedPayload,
    cert.selfSignature,
    cert.classicalPublicKeyPem,
    cert.pqcPublicKeyHex
  );
  return sigOk
    ? { valid: true, reason: "BHC verified" }
    : { valid: false, reason: "BHC hybrid signature invalid" };
}

/**
 * STEP 2: BusyBox PoW & Container Identity Ceremony
 * Runs inside the sealed BusyBox container (~2-4 MB) before Linux flavor install.
 * Generates 512-bit IC_container, 14-char Base58 node ID, blinded owner_handle,
 * and challenge-bound CSR.
 */
export interface BusyBoxCeremonyResult {
  label: string;
  nodeIdB58: string;
  /** Canonical distributed address network ID: <label>.<14-char-base58> (pure distributed network ID). */
  distributedId: string;
  /** 64-byte (512-bit) SHA512² identity commitment. */
  icFingerprintHex: string;
  powNonce: number;
  powDifficultyBits: number;
  powDigestHex: string;
  /** Blinded per-container owner handle — unlinkable across containers of the same user. */
  blindedOwnerHandleHex: string;
  containerPublicKeyPem: string;
  containerPqcPublicKeyHex: string;
  csrChallengeHex: string;
  csrSignature: HybridSignatureEnvelope;
  pchGlobalHex: string;
  pchNameHex: string;
  dualBindHex: string;
}

export interface BusyBoxCeremonyBundle {
  ceremony: BusyBoxCeremonyResult;
  containerKeyPair: HybridSigningKeyPair;
  /** Blinding factor kept private between container and owner browser. */
  ownerBlindingFactorHex: string;
}

function countLeadingZeroBits(buf: Buffer): number {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(byte) - 24;
      break;
    }
  }
  return bits;
}

export function derive14CharBase58NodeId(icFingerprint: Buffer): string {
  // Derive deterministic 14-char Base58 ID from IC_container via HKDF-SHA3-256.
  const derived = hkdfSha3_256(icFingerprint, "ElysiumX2/DNIS/NodeIdB58/v1", "14-char", 16);
  const encoded = base58Encode(derived);
  if (encoded.length >= 14) {
    return encoded.slice(0, 14);
  }
  return encoded.padStart(14, "1");
}

export function runBusyBoxPowCeremony(params: {
  label: string;
  bhc: BrowserHandshakeCertificate;
  swarm?: SwarmConfig;
  /** Default 16-bit PoW; callers/tests can adjust down to e.g. 8-12 bits for speed or up for anti-Sybil. */
  powDifficultyBits?: number;
  kdfCost?: number;
}): BusyBoxCeremonyBundle {
  const swarm = params.swarm ?? PUBLIC_SWARM_CONFIG;
  const difficulty = params.powDifficultyBits ?? 16;
  const kdfCost = params.kdfCost ?? 1024;
  const cleanLabel = params.label.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$/.test(cleanLabel)) {
    throw new Error(`Invalid container label '${params.label}'`);
  }

  const containerKeyPair = generateHybridSigningKeyPair(params.bhc.suiteId);
  const pchGlobal = computePchGlobal(swarm, "dnis-web");
  const kdfMaterial = memoryHardKdf(
    Buffer.concat([
      Buffer.from(containerKeyPair.classicalPublicKeyPem, "utf8"),
      Buffer.from(containerKeyPair.pqcPublicKeyHex, "hex")
    ]),
    pchGlobal,
    32,
    kdfCost
  );

  // Proof-of-Work loop finding powNonce such that SHA3-256(kdfMaterial || label || nonce) has >= difficulty leading zero bits.
  let powNonce = 0;
  let powDigest: Buffer = Buffer.alloc(32);
  while (true) {
    const nonceBuf = Buffer.alloc(8);
    nonceBuf.writeBigUInt64BE(BigInt(powNonce), 0);
    powDigest = sha3_256(
      Buffer.concat([
        Buffer.from("ElysiumX2/BusyBox/PoW/v1", "utf8"),
        kdfMaterial,
        Buffer.from(cleanLabel, "utf8"),
        nonceBuf
      ])
    );
    if (countLeadingZeroBits(powDigest) >= difficulty) {
      break;
    }
    powNonce++;
  }

  const icFingerprint = sha512Squared(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/IC_container/v1", "utf8"),
      pchGlobal,
      kdfMaterial,
      powDigest,
      Buffer.from(containerKeyPair.pqcPublicKeyHex, "hex")
    ])
  );

  const nodeIdB58 = derive14CharBase58NodeId(icFingerprint);
  const distributedId = normalizeDistributedId(`${cleanLabel}.${nodeIdB58}`);
  const dualBundle = computeDualMatchBundle(
    swarm,
    "dnis-web",
    distributedId,
    icFingerprint,
    containerKeyPair.suiteId
  );

  // Blinded per-container owner handle so two containers owned by the same BHC cannot be correlated.
  const ownerBlindingFactor = randomBytes(32);
  const blindedOwnerHandle = domainHash(
    "ElysiumX2/DNIS/BlindedOwner/v1",
    params.bhc.bhcId,
    params.bhc.pqcPublicKeyHex,
    ownerBlindingFactor,
    icFingerprint
  );

  const csrChallenge = domainHash(
    "ElysiumX2/BusyBox/CSRChallenge/v1",
    distributedId,
    icFingerprint,
    dualBundle.dualBind,
    blindedOwnerHandle
  );

  const csrSignature = signHybrid(csrChallenge, containerKeyPair);

  return {
    ceremony: {
      label: cleanLabel,
      nodeIdB58,
      distributedId,
      icFingerprintHex: icFingerprint.toString("hex"),
      powNonce,
      powDifficultyBits: difficulty,
      powDigestHex: powDigest.toString("hex"),
      blindedOwnerHandleHex: blindedOwnerHandle.toString("hex"),
      containerPublicKeyPem: containerKeyPair.classicalPublicKeyPem,
      containerPqcPublicKeyHex: containerKeyPair.pqcPublicKeyHex,
      csrChallengeHex: csrChallenge.toString("hex"),
      csrSignature,
      pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
      pchNameHex: dualBundle.pchName.toString("hex"),
      dualBindHex: dualBundle.dualBind.toString("hex")
    },
    containerKeyPair,
    ownerBlindingFactorHex: ownerBlindingFactor.toString("hex")
  };
}

export function verifyBusyBoxPowCeremony(
  ceremony: BusyBoxCeremonyResult,
  swarm: SwarmConfig = PUBLIC_SWARM_CONFIG,
  kdfCost = 1024
): { valid: boolean; reason: string } {
  const pchGlobal = computePchGlobal(swarm, "dnis-web");
  const kdfMaterial = memoryHardKdf(
    Buffer.concat([
      Buffer.from(ceremony.containerPublicKeyPem, "utf8"),
      Buffer.from(ceremony.containerPqcPublicKeyHex, "hex")
    ]),
    pchGlobal,
    32,
    kdfCost
  );

  const nonceBuf = Buffer.alloc(8);
  nonceBuf.writeBigUInt64BE(BigInt(ceremony.powNonce), 0);
  const recomputedPow = sha3_256(
    Buffer.concat([
      Buffer.from("ElysiumX2/BusyBox/PoW/v1", "utf8"),
      kdfMaterial,
      Buffer.from(ceremony.label, "utf8"),
      nonceBuf
    ])
  );

  if (!constantTimeEqual(recomputedPow, Buffer.from(ceremony.powDigestHex, "hex"))) {
    return { valid: false, reason: "PoW digest does not match recomputed witness" };
  }
  if (countLeadingZeroBits(recomputedPow) < ceremony.powDifficultyBits) {
    return { valid: false, reason: "PoW difficulty threshold not satisfied" };
  }

  const expectedIc = sha512Squared(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/IC_container/v1", "utf8"),
      pchGlobal,
      kdfMaterial,
      recomputedPow,
      Buffer.from(ceremony.containerPqcPublicKeyHex, "hex")
    ])
  );
  if (!constantTimeEqual(expectedIc, Buffer.from(ceremony.icFingerprintHex, "hex"))) {
    return { valid: false, reason: "IC_container 512-bit commitment mismatch" };
  }

  const expectedNodeId = derive14CharBase58NodeId(expectedIc);
  if (expectedNodeId !== ceremony.nodeIdB58) {
    return { valid: false, reason: "14-char Base58 node ID mismatch" };
  }
  if (ceremony.distributedId !== `${ceremony.label}.${expectedNodeId}`) {
    return { valid: false, reason: "Canonical distributed ID mismatch" };
  }

  const dualBundle = computeDualMatchBundle(swarm, "dnis-web", ceremony.distributedId, expectedIc);
  if (
    !constantTimeEqual(dualBundle.pchGlobal, Buffer.from(ceremony.pchGlobalHex, "hex")) ||
    !constantTimeEqual(dualBundle.pchName, Buffer.from(ceremony.pchNameHex, "hex")) ||
    !constantTimeEqual(dualBundle.dualBind, Buffer.from(ceremony.dualBindHex, "hex"))
  ) {
    return { valid: false, reason: "Dual-matched PCH binding mismatch in ceremony" };
  }

  const expectedChallenge = domainHash(
    "ElysiumX2/BusyBox/CSRChallenge/v1",
    ceremony.distributedId,
    expectedIc,
    dualBundle.dualBind,
    Buffer.from(ceremony.blindedOwnerHandleHex, "hex")
  );
  if (!constantTimeEqual(expectedChallenge, Buffer.from(ceremony.csrChallengeHex, "hex"))) {
    return { valid: false, reason: "CSR challenge binding mismatch" };
  }

  const csrOk = verifyHybrid(
    expectedChallenge,
    ceremony.csrSignature,
    ceremony.containerPublicKeyPem,
    ceremony.containerPqcPublicKeyHex
  );
  return csrOk
    ? { valid: true, reason: "BusyBox PoW & CSR verified" }
    : { valid: false, reason: "Container CSR hybrid signature invalid" };
}

/**
 * STEP 3: Private Owner Delegation
 * Browser signs a private delegation binding the BHC to the container's blinded owner handle
 * without revealing cross-container ownership to the public swarm.
 */
export interface PrivateOwnerDelegation {
  version: 1;
  distributedId: string;
  icFingerprintHex: string;
  blindedOwnerHandleHex: string;
  bhcId: string;
  delegatedAt: number;
  delegationCommitmentHex: string;
  ownerSignature: HybridSignatureEnvelope;
}

export function createOwnerDelegation(params: {
  bhcBundle: BrowserHandshakeBundle;
  ceremony: BusyBoxCeremonyResult;
  ownerBlindingFactorHex: string;
}): PrivateOwnerDelegation {
  // Verify the blinded owner handle matches the user's BHC + blinding factor
  const expectedHandle = domainHash(
    "ElysiumX2/DNIS/BlindedOwner/v1",
    params.bhcBundle.certificate.bhcId,
    params.bhcBundle.certificate.pqcPublicKeyHex,
    Buffer.from(params.ownerBlindingFactorHex, "hex"),
    Buffer.from(params.ceremony.icFingerprintHex, "hex")
  );
  if (!constantTimeEqual(expectedHandle, Buffer.from(params.ceremony.blindedOwnerHandleHex, "hex"))) {
    throw new Error("Blinded owner handle does not match BHC and blinding factor");
  }

  const delegatedAt = Date.now();
  const delegationCommitment = domainHash(
    "ElysiumX2/DNIS/OwnerDelegation/v1",
    params.ceremony.distributedId,
    Buffer.from(params.ceremony.icFingerprintHex, "hex"),
    expectedHandle,
    params.bhcBundle.certificate.bhcId,
    String(delegatedAt)
  );
  const ownerSignature = signHybrid(delegationCommitment, params.bhcBundle.privateKeyPair);

  return {
    version: 1,
    distributedId: params.ceremony.distributedId,
    icFingerprintHex: params.ceremony.icFingerprintHex,
    blindedOwnerHandleHex: params.ceremony.blindedOwnerHandleHex,
    bhcId: params.bhcBundle.certificate.bhcId,
    delegatedAt,
    delegationCommitmentHex: delegationCommitment.toString("hex"),
    ownerSignature
  };
}

export function verifyOwnerDelegation(
  delegation: PrivateOwnerDelegation,
  bhc: BrowserHandshakeCertificate
): boolean {
  if (delegation.bhcId !== bhc.bhcId) return false;
  const expectedCommit = domainHash(
    "ElysiumX2/DNIS/OwnerDelegation/v1",
    delegation.distributedId,
    Buffer.from(delegation.icFingerprintHex, "hex"),
    Buffer.from(delegation.blindedOwnerHandleHex, "hex"),
    delegation.bhcId,
    String(delegation.delegatedAt)
  );
  if (!constantTimeEqual(expectedCommit, Buffer.from(delegation.delegationCommitmentHex, "hex"))) {
    return false;
  }
  return verifyHybrid(
    expectedCommit,
    delegation.ownerSignature,
    bhc.classicalPublicKeyPem,
    bhc.pqcPublicKeyHex
  );
}
