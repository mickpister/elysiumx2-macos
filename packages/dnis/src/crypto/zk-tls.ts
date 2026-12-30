import {
  createSign,
  createVerify,
  generateKeyPairSync
} from "node:crypto";
import {
  constantTimeEqual,
  domainHash,
  sha512Squared,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair
} from "./primitives.js";
import {
  computeDualMatchBundle,
  normalizeDistributedId,
  PUBLIC_SWARM_CONFIG,
  type SwarmConfig
} from "./pch-magic.js";
import type { EpochRollupEngine, ZkAcceptanceProof } from "./rollup.js";

/**
 * Internal High-Level ZK-TLS Certificate.
 * Issued internally by the container during Auto-Build and verified natively by
 * ElysiumX² browsers against the ZK Rollup — zero external CA, zero external domain authority.
 */
export interface HighLevelZkTlsCertificate {
  version: 1;
  certSerialHex: string;
  /** Pure distributed node address: <label>.<14-char-base58> */
  distributedId: string;
  /** 512-bit SHA512² container identity fingerprint */
  icFingerprintHex: string;
  swarmName: string;
  pchGlobalHex: string;
  pchNameHex: string;
  dualBindHex: string;
  notBefore: number;
  notAfter: number;
  /** ECDSA P-384 leaf public key (SPKI PEM) */
  ecdsaP384PublicKeyPem: string;
  /** Container Ed25519 + ML-DSA-65 hybrid public key binding */
  hybridPublicKeyPem: string;
  hybridPqcPublicKeyHex: string;
  /** Settled ZK Acceptance Proof linking this cert to the distributed rollup */
  zkAcceptanceProof: ZkAcceptanceProof;
  /** ECDSA P-384 self-signature over the canonical TBS digest */
  ecdsaP384SignatureBase64: string;
  /** Hybrid Ed25519/ML-DSA-65 signature binding the leaf key to IC_container */
  hybridBindingSignature: HybridSignatureEnvelope;
  /** Optional CONTRACT-v2 §4.3 signed container role binding */
  roleRecordDigestHex?: string;
  containerRole?: string;
  containerMode?: string;
  visibility?: string;
  /** SHA512² fingerprint of the full certificate */
  certFingerprintHex: string;
}

export interface MintedZkTlsBundle {
  certificate: HighLevelZkTlsCertificate;
  ecdsaP384PrivateKeyPem: string;
}

export type PadlockState = "green" | "amber" | "red";

export interface PadlockVerificationResult {
  lockState: PadlockState;
  reason: string;
  distributedId: string;
  icFingerprint: string;
  certFingerprint: string;
  checks: {
    ecdsaP384Valid: boolean;
    hybridBindingValid: boolean;
    dualMatchValid: boolean;
    icPinValid: boolean;
    timeWindowValid: boolean;
    zkRollupSettled: boolean;
  };
}

function buildCertTbsDigest(fields: {
  certSerialHex: string;
  distributedId: string;
  icFingerprintHex: string;
  swarmName: string;
  pchGlobalHex: string;
  pchNameHex: string;
  dualBindHex: string;
  notBefore: number;
  notAfter: number;
  ecdsaP384PublicKeyPem: string;
  hybridPublicKeyPem: string;
  hybridPqcPublicKeyHex: string;
  epochNumber: number;
  epochRootHex: string;
  leafHashHex: string;
  roleRecordDigestHex?: string;
  containerRole?: string;
  containerMode?: string;
  visibility?: string;
}): Buffer {
  const baseParts = [
    fields.certSerialHex,
    fields.distributedId,
    fields.icFingerprintHex,
    fields.swarmName,
    fields.pchGlobalHex,
    fields.pchNameHex,
    fields.dualBindHex,
    String(fields.notBefore),
    String(fields.notAfter),
    fields.ecdsaP384PublicKeyPem,
    fields.hybridPublicKeyPem,
    fields.hybridPqcPublicKeyHex,
    String(fields.epochNumber),
    fields.epochRootHex,
    fields.leafHashHex
  ];
  if (fields.roleRecordDigestHex) {
    return domainHash(
      "ElysiumX2/HighLevelZkTLS/TBS/v2",
      ...baseParts,
      fields.roleRecordDigestHex,
      fields.containerRole ?? "",
      fields.containerMode ?? "",
      fields.visibility ?? ""
    );
  }
  return domainHash("ElysiumX2/HighLevelZkTLS/TBS/v1", ...baseParts);
}

export function mintHighLevelZkTlsCert(params: {
  distributedId: string;
  icFingerprintHex: string;
  containerKeyPair: HybridSigningKeyPair;
  zkAcceptanceProof: ZkAcceptanceProof;
  swarm?: SwarmConfig;
  ttlDays?: number;
  roleRecordDigestHex?: string;
  containerRole?: string;
  containerMode?: string;
  visibility?: string;
}): MintedZkTlsBundle {
  const swarm = params.swarm ?? PUBLIC_SWARM_CONFIG;
  const canonicalId = normalizeDistributedId(params.distributedId);
  const icBuf = Buffer.from(params.icFingerprintHex, "hex");
  const dualBundle = computeDualMatchBundle(swarm, "dnis-web", canonicalId, icBuf, params.containerKeyPair.suiteId);

  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const ecdsaP384PublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const ecdsaP384PrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  const notBefore = Date.now();
  const notAfter = notBefore + (params.ttlDays ?? 90) * 86_400_000;
  const certSerialHex = domainHash(
    "ElysiumX2/HighLevelZkTLS/Serial",
    canonicalId,
    icBuf,
    ecdsaP384PublicKeyPem,
    String(notBefore)
  )
    .subarray(0, 16)
    .toString("hex");

  const tbsDigest = buildCertTbsDigest({
    certSerialHex,
    distributedId: canonicalId,
    icFingerprintHex: params.icFingerprintHex,
    swarmName: swarm.networkName,
    pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
    pchNameHex: dualBundle.pchName.toString("hex"),
    dualBindHex: dualBundle.dualBind.toString("hex"),
    notBefore,
    notAfter,
    ecdsaP384PublicKeyPem,
    hybridPublicKeyPem: params.containerKeyPair.classicalPublicKeyPem,
    hybridPqcPublicKeyHex: params.containerKeyPair.pqcPublicKeyHex,
    epochNumber: params.zkAcceptanceProof.epochNumber,
    epochRootHex: params.zkAcceptanceProof.epochRootHex,
    leafHashHex: params.zkAcceptanceProof.leafHashHex,
    roleRecordDigestHex: params.roleRecordDigestHex,
    containerRole: params.containerRole,
    containerMode: params.containerMode,
    visibility: params.visibility
  });

  const signer = createSign("SHA384");
  signer.update(tbsDigest);
  signer.end();
  const ecdsaP384SignatureBase64 = signer.sign(ecdsaP384PrivateKeyPem, "base64");

  const hybridBindingSignature = signHybrid(tbsDigest, params.containerKeyPair);
  const certFingerprintHex = sha512Squared(
    Buffer.concat([tbsDigest, Buffer.from(ecdsaP384SignatureBase64, "base64")])
  ).toString("hex");

  return {
    certificate: {
      version: 1,
      certSerialHex,
      distributedId: canonicalId,
      icFingerprintHex: params.icFingerprintHex,
      swarmName: swarm.networkName,
      pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
      pchNameHex: dualBundle.pchName.toString("hex"),
      dualBindHex: dualBundle.dualBind.toString("hex"),
      notBefore,
      notAfter,
      ecdsaP384PublicKeyPem,
      hybridPublicKeyPem: params.containerKeyPair.classicalPublicKeyPem,
      hybridPqcPublicKeyHex: params.containerKeyPair.pqcPublicKeyHex,
      zkAcceptanceProof: params.zkAcceptanceProof,
      ecdsaP384SignatureBase64,
      hybridBindingSignature,
      ...(params.roleRecordDigestHex ? {
        roleRecordDigestHex: params.roleRecordDigestHex,
        containerRole: params.containerRole,
        containerMode: params.containerMode,
        visibility: params.visibility
      } : {}),
      certFingerprintHex
    },
    ecdsaP384PrivateKeyPem
  };
}

/**
 * Native ElysiumX² browser verifier for High-Level ZK-TLS Certificates.
 * Returns green / amber / red padlock state + full diagnostic breakdown.
 */
export function verifyHighLevelZkTlsCert(params: {
  certificate: HighLevelZkTlsCertificate;
  expectedDistributedId: string;
  rollup?: EpochRollupEngine;
  swarm?: SwarmConfig;
  nowMs?: number;
}): PadlockVerificationResult {
  const swarm = params.swarm ?? PUBLIC_SWARM_CONFIG;
  const nowMs = params.nowMs ?? Date.now();
  const cert = params.certificate;

  let canonicalExpected: string;
  try {
    canonicalExpected = normalizeDistributedId(params.expectedDistributedId);
  } catch {
    return {
      lockState: "red",
      reason: "Invalid distributed address format",
      distributedId: params.expectedDistributedId,
      icFingerprint: cert.icFingerprintHex,
      certFingerprint: cert.certFingerprintHex,
      checks: {
        ecdsaP384Valid: false,
        hybridBindingValid: false,
        dualMatchValid: false,
        icPinValid: false,
        timeWindowValid: false,
        zkRollupSettled: false
      }
    };
  }

  const icBuf = Buffer.from(cert.icFingerprintHex, "hex");
  const icPinValid =
    icBuf.length === 64 &&
    cert.distributedId === canonicalExpected &&
    cert.zkAcceptanceProof.distributedId === canonicalExpected &&
    constantTimeEqual(icBuf, Buffer.from(cert.zkAcceptanceProof.icFingerprintHex, "hex"));

  let dualMatchValid = false;
  if (icBuf.length === 64) {
    const dualBundle = computeDualMatchBundle(
      swarm,
      "dnis-web",
      canonicalExpected,
      icBuf,
      cert.hybridBindingSignature.suiteId
    );
    dualMatchValid =
      constantTimeEqual(dualBundle.pchGlobal, Buffer.from(cert.pchGlobalHex, "hex")) &&
      constantTimeEqual(dualBundle.pchName, Buffer.from(cert.pchNameHex, "hex")) &&
      constantTimeEqual(dualBundle.dualBind, Buffer.from(cert.dualBindHex, "hex"));
  }

  const tbsDigest = buildCertTbsDigest({
    certSerialHex: cert.certSerialHex,
    distributedId: cert.distributedId,
    icFingerprintHex: cert.icFingerprintHex,
    swarmName: cert.swarmName,
    pchGlobalHex: cert.pchGlobalHex,
    pchNameHex: cert.pchNameHex,
    dualBindHex: cert.dualBindHex,
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
    ecdsaP384PublicKeyPem: cert.ecdsaP384PublicKeyPem,
    hybridPublicKeyPem: cert.hybridPublicKeyPem,
    hybridPqcPublicKeyHex: cert.hybridPqcPublicKeyHex,
    epochNumber: cert.zkAcceptanceProof.epochNumber,
    epochRootHex: cert.zkAcceptanceProof.epochRootHex,
    leafHashHex: cert.zkAcceptanceProof.leafHashHex,
    roleRecordDigestHex: cert.roleRecordDigestHex,
    containerRole: cert.containerRole,
    containerMode: cert.containerMode,
    visibility: cert.visibility
  });

  let ecdsaP384Valid = false;
  try {
    const verifier = createVerify("SHA384");
    verifier.update(tbsDigest);
    verifier.end();
    ecdsaP384Valid = verifier.verify(cert.ecdsaP384PublicKeyPem, cert.ecdsaP384SignatureBase64, "base64");
  } catch {
    ecdsaP384Valid = false;
  }

  const hybridBindingValid = verifyHybrid(
    tbsDigest,
    cert.hybridBindingSignature,
    cert.hybridPublicKeyPem,
    cert.hybridPqcPublicKeyHex
  );

  const timeWindowValid = nowMs >= cert.notBefore - 60_000 && nowMs <= cert.notAfter;
  const nearingExpiry = timeWindowValid && cert.notAfter - nowMs < 7 * 86_400_000;

  let zkRollupSettled = false;
  let rollupReason = "No local rollup engine attached (pending epoch sync)";
  let rollupHardFailure = false;

  if (params.rollup) {
    const check = params.rollup.verifyZkAcceptanceProof(cert.zkAcceptanceProof);
    zkRollupSettled = check.valid;
    rollupReason = check.reason;
    if (!check.valid && !check.reason.includes("not settled")) {
      rollupHardFailure = true;
    }
  }

  const checks = {
    ecdsaP384Valid,
    hybridBindingValid,
    dualMatchValid,
    icPinValid,
    timeWindowValid,
    zkRollupSettled
  };

  if (!ecdsaP384Valid || !hybridBindingValid || !dualMatchValid || !icPinValid || !timeWindowValid || rollupHardFailure) {
    const failureReasons: string[] = [];
    if (!icPinValid) failureReasons.push("512-bit IC pin or distributed ID mismatch");
    if (!dualMatchValid) failureReasons.push("Dual-matched PCH_GLOBAL/PCH_NAME/DUAL_BIND mismatch");
    if (!ecdsaP384Valid) failureReasons.push("ECDSA P-384 leaf signature invalid");
    if (!hybridBindingValid) failureReasons.push("Hybrid Ed25519/ML-DSA-65 binding signature invalid");
    if (!timeWindowValid) failureReasons.push("Certificate expired or not yet valid");
    if (rollupHardFailure) failureReasons.push(rollupReason);
    return {
      lockState: "red",
      reason: failureReasons.join("; "),
      distributedId: canonicalExpected,
      icFingerprint: cert.icFingerprintHex,
      certFingerprint: cert.certFingerprintHex,
      checks
    };
  }

  if (!zkRollupSettled || nearingExpiry) {
    return {
      lockState: "amber",
      reason: !zkRollupSettled
        ? rollupReason
        : "High-Level ZK-TLS valid but expires within 7 days",
      distributedId: canonicalExpected,
      icFingerprint: cert.icFingerprintHex,
      certFingerprint: cert.certFingerprintHex,
      checks
    };
  }

  return {
    lockState: "green",
    reason: "ElysiumX² High-Level ZK-TLS verified (dual-matched PCH + ECDSA P-384 + hybrid PQC + settled ZK rollup)",
    distributedId: canonicalExpected,
    icFingerprint: cert.icFingerprintHex,
    certFingerprint: cert.certFingerprintHex,
    checks
  };
}
