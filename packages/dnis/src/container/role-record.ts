import { createPrivateKey, createPublicKey, randomBytes, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  constantTimeEqual,
  domainHash,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair
} from "../crypto/primitives.js";
import { normalizeCanonicalNodeAddress } from "../crypto/address-parser.js";

export const CONTAINER_ROLE_SCHEMA = "elysiumx2-dnis-container-role/1" as const;
export const ZERO_DIGEST_HEX = "0".repeat(64);

export type ContainerRole = "linux-kernel" | "irc-forum";
export type ContainerMode = "web-server" | "private-desktop" | "irc-forum";
export type ContainerVisibility = "public" | "private";

export interface IrcRoleCrossSignature {
  ircHostAddress: string;
  ircRootEd25519PublicKeyHex: string;
  ircRootClassicalPublicKeyPem: string;
  ed25519SignatureBase64: string;
  mlDsaPublicKeyHex?: string;
  mlDsaSignatureHex?: string;
}

export interface ContainerRoleRecord {
  schema: typeof CONTAINER_ROLE_SCHEMA;
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  sequence: number;
  previousDigest: string;
  genesisAnchor: string;
  nodeAddress: string;
  ceremonyDigest: string;
  issuedAt: number;
  issuerClassicalPublicKeyPem: string;
  issuerPqcPublicKeyHex: string;
  signature: HybridSignatureEnvelope;
  ircCrossSignature?: IrcRoleCrossSignature;
  recordDigestHex: string;
}

export interface RoleVerificationResult {
  valid: boolean;
  reason: string;
  record?: ContainerRoleRecord;
  chainLength?: number;
}

export interface RoleReformatChallenge {
  challengeId: string;
  nonceHex: string;
  nodeAddress: string;
  currentRecordDigestHex: string;
  newRole: ContainerRole;
  newMode: ContainerMode;
  newVisibility: ContainerVisibility;
  issuedAt: number;
  expiresAt: number;
}

export interface LegacyMigrationResult {
  status: "migrated" | "no-legacy" | "kept-unified" | "conflict-aborted";
  legacyPath: string;
  unifiedPath: string;
  backupPath?: string;
  reason: string;
}

const HEX64_RE = /^[0-9a-f]{64}$/;
const GENESIS_HEX_RE = /^(?:[0-9a-f]{64}|[0-9a-f]{128})$/;
const issuedReformatChallenges = new Map<string, RoleReformatChallenge>();

export function normalizePemLf(pem: string): string {
  return pem.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

export function isValidRoleCombination(
  role: ContainerRole,
  mode: ContainerMode,
  visibility: ContainerVisibility
): { ok: boolean; reason: string } {
  if (role === "linux-kernel") {
    if (mode === "web-server" && (visibility === "public" || visibility === "private")) {
      return { ok: true, reason: "ok" };
    }
    if (mode === "private-desktop") {
      if (visibility !== "private") {
        return { ok: false, reason: "private-desktop mode MUST have visibility='private'" };
      }
      return { ok: true, reason: "ok" };
    }
    return { ok: false, reason: `Invalid mode '${mode}' for role 'linux-kernel'` };
  }
  if (role === "irc-forum") {
    if (mode !== "irc-forum") {
      return { ok: false, reason: `Invalid mode '${mode}' for role 'irc-forum'` };
    }
    if (visibility !== "public" && visibility !== "private") {
      return { ok: false, reason: `Invalid visibility '${visibility}'` };
    }
    return { ok: true, reason: "ok" };
  }
  return { ok: false, reason: `Unknown role '${String(role)}'` };
}

/**
 * Exact normative signing transcript (CONTRACT-v2 §1.3).
 */
export function computeContainerRoleSigningTranscript(fields: {
  schema: typeof CONTAINER_ROLE_SCHEMA;
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  sequence: number;
  previousDigest: string;
  genesisAnchor: string;
  nodeAddress: string;
  ceremonyDigest: string;
  issuedAt: number;
  issuerClassicalPublicKeyPem: string;
  issuerPqcPublicKeyHex: string;
}): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ContainerRole/v1",
    fields.schema,
    fields.role,
    fields.mode,
    fields.visibility,
    String(fields.sequence),
    fields.previousDigest,
    fields.genesisAnchor,
    fields.nodeAddress,
    fields.ceremonyDigest,
    String(fields.issuedAt),
    normalizePemLf(fields.issuerClassicalPublicKeyPem),
    fields.issuerPqcPublicKeyHex.toLowerCase()
  );
}

/**
 * Exact normative IRC cross-signature transcript (CONTRACT-v2 §1.3).
 */
export function computeIrcCrossSigTranscript(params: {
  signingTranscriptHex: string;
  ircHostAddress: string;
  ircRootClassicalPublicKeyPem: string;
}): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ContainerRoleIrcCrossSig/v1",
    params.signingTranscriptHex,
    params.ircHostAddress,
    normalizePemLf(params.ircRootClassicalPublicKeyPem)
  );
}

/**
 * Exact normative record digest (CONTRACT-v2 §1.3).
 */
export function computeContainerRoleRecordDigestHex(params: {
  signingTranscriptHex: string;
  signature: HybridSignatureEnvelope;
  ircCrossSignature?: IrcRoleCrossSignature;
}): string {
  return domainHash(
    "ElysiumX2/DNIS/ContainerRoleDigest/v1",
    params.signingTranscriptHex,
    params.signature.classicalSigBase64,
    params.signature.pqcSignatureHex,
    params.ircCrossSignature ? params.ircCrossSignature.ed25519SignatureBase64 : "",
    params.ircCrossSignature?.mlDsaSignatureHex ?? ""
  ).toString("hex");
}

export function createIrcCrossSignature(params: {
  signingTranscriptHex: string;
  ircHostAddress: string;
  ircRootEd25519PrivateKeyPem: string;
  ircRootEd25519PublicKeyPem: string;
  ircRootEd25519PublicKeyHex?: string;
  ircMlDsaPrivateKeyHex?: string;
  ircMlDsaPublicKeyHex?: string;
}): IrcRoleCrossSignature {
  const canonicalHost = normalizeCanonicalNodeAddress(params.ircHostAddress);
  if (!canonicalHost) {
    throw new Error(`Invalid IRC host address for cross-signature: ${params.ircHostAddress}`);
  }
  const normalizedPubPem = normalizePemLf(params.ircRootEd25519PublicKeyPem);
  const transcript = computeIrcCrossSigTranscript({
    signingTranscriptHex: params.signingTranscriptHex,
    ircHostAddress: canonicalHost,
    ircRootClassicalPublicKeyPem: normalizedPubPem
  });
  const privKey = createPrivateKey(params.ircRootEd25519PrivateKeyPem);
  const edSig = cryptoSign(null, transcript, privKey).toString("base64");

  let pubHex = params.ircRootEd25519PublicKeyHex ?? "";
  if (!pubHex) {
    const spkiDer = createPublicKey(normalizedPubPem).export({ type: "spki", format: "der" });
    pubHex = Buffer.from(spkiDer).subarray(-32).toString("hex");
  }

  let mlDsaSignatureHex: string | undefined;
  let mlDsaPublicKeyHex: string | undefined;
  if (params.ircMlDsaPrivateKeyHex && params.ircMlDsaPublicKeyHex) {
    const mlPriv = createPrivateKey({
      key: Buffer.from(params.ircMlDsaPrivateKeyHex, "hex"),
      format: "der",
      type: "pkcs8"
    });
    mlDsaSignatureHex = cryptoSign(null, transcript, mlPriv).toString("hex");
    mlDsaPublicKeyHex = params.ircMlDsaPublicKeyHex.toLowerCase();
  }

  return {
    ircHostAddress: canonicalHost,
    ircRootEd25519PublicKeyHex: pubHex.toLowerCase(),
    ircRootClassicalPublicKeyPem: normalizedPubPem,
    ed25519SignatureBase64: edSig,
    ...(mlDsaPublicKeyHex && mlDsaSignatureHex ? { mlDsaPublicKeyHex, mlDsaSignatureHex } : {})
  };
}

export function createSignedContainerRoleRecord(params: {
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  sequence: number;
  previousDigest: string;
  genesisAnchor: string;
  nodeAddress: string;
  ceremonyDigest: string;
  issuedAt?: number;
  issuerKeyPair: HybridSigningKeyPair;
  ircCrossSigner?: {
    ircHostAddress: string;
    ircRootEd25519PrivateKeyPem: string;
    ircRootEd25519PublicKeyPem: string;
    ircRootEd25519PublicKeyHex?: string;
    ircMlDsaPrivateKeyHex?: string;
    ircMlDsaPublicKeyHex?: string;
  };
}): ContainerRoleRecord {
  const combo = isValidRoleCombination(params.role, params.mode, params.visibility);
  if (!combo.ok) throw new Error(combo.reason);

  const canonicalNode = normalizeCanonicalNodeAddress(params.nodeAddress);
  if (!canonicalNode) {
    throw new Error(`Invalid canonical nodeAddress: ${params.nodeAddress}`);
  }
  if (!Number.isInteger(params.sequence) || params.sequence < 1) {
    throw new Error(`Invalid role sequence: ${params.sequence}`);
  }
  if (params.sequence === 1 && params.previousDigest !== ZERO_DIGEST_HEX) {
    throw new Error("sequence=1 MUST have previousDigest of 64 zeros");
  }
  if (!HEX64_RE.test(params.previousDigest)) {
    throw new Error("previousDigest must be 64 lowercase hex chars");
  }
  if (!GENESIS_HEX_RE.test(params.genesisAnchor)) {
    throw new Error("genesisAnchor must be 64 or 128 lowercase hex chars");
  }
  if (!HEX64_RE.test(params.ceremonyDigest)) {
    throw new Error("ceremonyDigest must be 64 lowercase hex chars");
  }
  if (params.role === "irc-forum" && !params.ircCrossSigner) {
    throw new Error("irc-forum role requires ircCrossSigner");
  }

  const issuedAt = params.issuedAt ?? Date.now();
  const issuerClassicalPublicKeyPem = normalizePemLf(params.issuerKeyPair.classicalPublicKeyPem);
  const issuerPqcPublicKeyHex = params.issuerKeyPair.pqcPublicKeyHex.toLowerCase();

  const transcript = computeContainerRoleSigningTranscript({
    schema: CONTAINER_ROLE_SCHEMA,
    role: params.role,
    mode: params.mode,
    visibility: params.visibility,
    sequence: params.sequence,
    previousDigest: params.previousDigest,
    genesisAnchor: params.genesisAnchor,
    nodeAddress: canonicalNode,
    ceremonyDigest: params.ceremonyDigest,
    issuedAt,
    issuerClassicalPublicKeyPem,
    issuerPqcPublicKeyHex
  });

  const signature = signHybrid(transcript, params.issuerKeyPair);
  let ircCrossSignature: IrcRoleCrossSignature | undefined;
  if (params.role === "irc-forum" && params.ircCrossSigner) {
    ircCrossSignature = createIrcCrossSignature({
      signingTranscriptHex: transcript.toString("hex"),
      ...params.ircCrossSigner
    });
  }

  const recordDigestHex = computeContainerRoleRecordDigestHex({
    signingTranscriptHex: transcript.toString("hex"),
    signature,
    ircCrossSignature
  });

  return {
    schema: CONTAINER_ROLE_SCHEMA,
    role: params.role,
    mode: params.mode,
    visibility: params.visibility,
    sequence: params.sequence,
    previousDigest: params.previousDigest,
    genesisAnchor: params.genesisAnchor,
    nodeAddress: canonicalNode,
    ceremonyDigest: params.ceremonyDigest,
    issuedAt,
    issuerClassicalPublicKeyPem,
    issuerPqcPublicKeyHex,
    signature,
    ...(ircCrossSignature ? { ircCrossSignature } : {}),
    recordDigestHex
  };
}

export function verifyContainerRoleRecord(
  record: ContainerRoleRecord,
  expected?: {
    nodeAddress?: string;
    genesisAnchor?: string;
    issuerClassicalPublicKeyPem?: string;
    issuerPqcPublicKeyHex?: string;
    expectedIrcRootClassicalPublicKeyPem?: string;
    expectedIrcRootMlDsaPublicKeyHex?: string;
  }
): RoleVerificationResult {
  if (!record || typeof record !== "object") {
    return { valid: false, reason: "Missing role record" };
  }
  if (record.schema !== CONTAINER_ROLE_SCHEMA) {
    return { valid: false, reason: `Unsupported role schema: ${String(record.schema)}` };
  }
  const combo = isValidRoleCombination(record.role, record.mode, record.visibility);
  if (!combo.ok) {
    return { valid: false, reason: combo.reason };
  }
  if (!Number.isInteger(record.sequence) || record.sequence < 1) {
    return { valid: false, reason: "sequence must be a positive integer" };
  }
  if (!HEX64_RE.test(record.previousDigest)) {
    return { valid: false, reason: "previousDigest must be 64 lowercase hex chars" };
  }
  if (record.sequence === 1 && record.previousDigest !== ZERO_DIGEST_HEX) {
    return { valid: false, reason: "sequence 1 must have zero previousDigest" };
  }
  if (record.sequence > 1 && record.previousDigest === ZERO_DIGEST_HEX) {
    return { valid: false, reason: "sequence > 1 cannot have zero previousDigest" };
  }
  if (!GENESIS_HEX_RE.test(record.genesisAnchor)) {
    return { valid: false, reason: "genesisAnchor must be 64 or 128 lowercase hex chars" };
  }
  if (!HEX64_RE.test(record.ceremonyDigest)) {
    return { valid: false, reason: "ceremonyDigest must be 64 lowercase hex chars" };
  }
  if (!Number.isFinite(record.issuedAt) || record.issuedAt <= 0) {
    return { valid: false, reason: "issuedAt must be a positive timestamp" };
  }
  const canonicalNode = normalizeCanonicalNodeAddress(record.nodeAddress);
  if (!canonicalNode || canonicalNode !== record.nodeAddress) {
    return { valid: false, reason: `nodeAddress is not canonical wire format: ${record.nodeAddress}` };
  }
  if (expected?.nodeAddress && canonicalNode !== expected.nodeAddress) {
    return { valid: false, reason: `nodeAddress mismatch: expected ${expected.nodeAddress}, got ${canonicalNode}` };
  }
  if (expected?.genesisAnchor && record.genesisAnchor !== expected.genesisAnchor) {
    return { valid: false, reason: "genesisAnchor mismatch" };
  }
  if (
    expected?.issuerClassicalPublicKeyPem &&
    normalizePemLf(record.issuerClassicalPublicKeyPem) !== normalizePemLf(expected.issuerClassicalPublicKeyPem)
  ) {
    return { valid: false, reason: "issuerClassicalPublicKeyPem mismatch" };
  }
  if (
    expected?.issuerPqcPublicKeyHex &&
    record.issuerPqcPublicKeyHex.toLowerCase() !== expected.issuerPqcPublicKeyHex.toLowerCase()
  ) {
    return { valid: false, reason: "issuerPqcPublicKeyHex mismatch" };
  }

  const transcript = computeContainerRoleSigningTranscript({
    schema: record.schema,
    role: record.role,
    mode: record.mode,
    visibility: record.visibility,
    sequence: record.sequence,
    previousDigest: record.previousDigest,
    genesisAnchor: record.genesisAnchor,
    nodeAddress: record.nodeAddress,
    ceremonyDigest: record.ceremonyDigest,
    issuedAt: record.issuedAt,
    issuerClassicalPublicKeyPem: record.issuerClassicalPublicKeyPem,
    issuerPqcPublicKeyHex: record.issuerPqcPublicKeyHex
  });

  if (
    !record.signature ||
    record.signature.pqcPublicKeyHex.toLowerCase() !== record.issuerPqcPublicKeyHex.toLowerCase()
  ) {
    return { valid: false, reason: "signature pqcPublicKeyHex mismatch" };
  }

  const hybridOk = verifyHybrid(
    transcript,
    record.signature,
    normalizePemLf(record.issuerClassicalPublicKeyPem),
    record.issuerPqcPublicKeyHex.toLowerCase()
  );
  if (!hybridOk) {
    return { valid: false, reason: "Hybrid Ed25519+ML-DSA-65 role signature verification failed" };
  }

  // IRC cross-signature check
  if (record.role === "irc-forum" || record.mode === "irc-forum") {
    const cross = record.ircCrossSignature;
    if (!cross) {
      return { valid: false, reason: "irc-forum role record missing required ircCrossSignature" };
    }
    const canonicalIrc = normalizeCanonicalNodeAddress(cross.ircHostAddress);
    if (!canonicalIrc || canonicalIrc !== cross.ircHostAddress) {
      return { valid: false, reason: "ircCrossSignature.ircHostAddress is not canonical" };
    }
    const crossTranscript = computeIrcCrossSigTranscript({
      signingTranscriptHex: transcript.toString("hex"),
      ircHostAddress: cross.ircHostAddress,
      ircRootClassicalPublicKeyPem: cross.ircRootClassicalPublicKeyPem
    });
    if (
      expected?.expectedIrcRootClassicalPublicKeyPem &&
      normalizePemLf(cross.ircRootClassicalPublicKeyPem) !== normalizePemLf(expected.expectedIrcRootClassicalPublicKeyPem)
    ) {
      return { valid: false, reason: "IRC cross-signature key does not match pinned IRC root key" };
    }
    if (
      expected?.expectedIrcRootMlDsaPublicKeyHex &&
      (cross.mlDsaPublicKeyHex ?? "").toLowerCase() !== expected.expectedIrcRootMlDsaPublicKeyHex.toLowerCase()
    ) {
      return { valid: false, reason: "IRC cross-signature ML-DSA-65 key does not match pinned IRC root key" };
    }
    try {
      const ircPub = createPublicKey(normalizePemLf(cross.ircRootClassicalPublicKeyPem));
      const edOk = cryptoVerify(null, crossTranscript, ircPub, Buffer.from(cross.ed25519SignatureBase64, "base64"));
      if (!edOk) {
        return { valid: false, reason: "IRC cross-signature Ed25519 verification failed" };
      }
      if (cross.mlDsaPublicKeyHex || cross.mlDsaSignatureHex) {
        if (!cross.mlDsaPublicKeyHex || !cross.mlDsaSignatureHex) {
          return { valid: false, reason: "Incomplete IRC cross-signature ML-DSA-65 fields" };
        }
        const mlPub = createPublicKey({
          key: Buffer.from(cross.mlDsaPublicKeyHex, "hex"),
          format: "der",
          type: "spki"
        });
        const mlOk = cryptoVerify(null, crossTranscript, mlPub, Buffer.from(cross.mlDsaSignatureHex, "hex"));
        if (!mlOk) {
          return { valid: false, reason: "IRC cross-signature ML-DSA-65 verification failed" };
        }
      }
    } catch (err) {
      return { valid: false, reason: `IRC cross-signature error: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  const expectedDigest = computeContainerRoleRecordDigestHex({
    signingTranscriptHex: transcript.toString("hex"),
    signature: record.signature,
    ircCrossSignature: record.ircCrossSignature
  });
  if (
    !HEX64_RE.test(record.recordDigestHex) ||
    !constantTimeEqual(Buffer.from(record.recordDigestHex, "hex"), Buffer.from(expectedDigest, "hex"))
  ) {
    return { valid: false, reason: "recordDigestHex mismatch" };
  }

  return { valid: true, reason: "Role record verified (Ed25519 + ML-DSA-65)", record };
}

export function verifyContainerRoleChain(
  chain: ContainerRoleRecord[],
  activeRecord?: ContainerRoleRecord,
  expected?: {
    nodeAddress?: string;
    genesisAnchor?: string;
    issuerClassicalPublicKeyPem?: string;
    issuerPqcPublicKeyHex?: string;
    expectedIrcRootClassicalPublicKeyPem?: string;
    expectedIrcRootMlDsaPublicKeyHex?: string;
  }
): RoleVerificationResult {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, reason: "Role chain is empty" };
  }
  for (let i = 0; i < chain.length; i++) {
    const rec = chain[i]!;
    const v = verifyContainerRoleRecord(rec, expected);
    if (!v.valid) {
      return { valid: false, reason: `Chain entry ${i} invalid: ${v.reason}` };
    }
    if (i === 0) {
      if (rec.sequence !== 1 || rec.previousDigest !== ZERO_DIGEST_HEX) {
        return { valid: false, reason: "Chain entry 0 must have sequence=1 and zero previousDigest" };
      }
    } else {
      const prev = chain[i - 1]!;
      if (rec.sequence !== prev.sequence + 1) {
        return { valid: false, reason: `Non-monotonic sequence at index ${i}: ${rec.sequence} after ${prev.sequence}` };
      }
      if (rec.previousDigest !== prev.recordDigestHex) {
        return { valid: false, reason: `Broken previousDigest link at index ${i}` };
      }
      if (rec.nodeAddress !== prev.nodeAddress || rec.genesisAnchor !== prev.genesisAnchor) {
        return { valid: false, reason: `Identity or genesis drift at index ${i}` };
      }
      if (rec.issuedAt < prev.issuedAt) {
        return { valid: false, reason: `Timestamp rollback at index ${i}` };
      }
    }
  }

  const head = chain[chain.length - 1]!;
  if (activeRecord) {
    const activeCheck = verifyContainerRoleRecord(activeRecord, expected);
    if (!activeCheck.valid) {
      return { valid: false, reason: `Active container-role.json invalid: ${activeCheck.reason}` };
    }
    if (
      activeRecord.recordDigestHex !== head.recordDigestHex ||
      activeRecord.sequence !== head.sequence ||
      activeRecord.role !== head.role ||
      activeRecord.mode !== head.mode ||
      activeRecord.visibility !== head.visibility
    ) {
      return { valid: false, reason: "Active container-role.json does not match chain head (rollback/replay/tamper rejected)" };
    }
  }

  return {
    valid: true,
    reason: `Role chain verified (${chain.length} record(s), sequence ${head.sequence})`,
    record: head,
    chainLength: chain.length
  };
}

export function formatAlreadyAssignedMessage(record: ContainerRoleRecord): string {
  return `This container is cryptographically already assigned: ${record.role}/${record.mode} at ${record.nodeAddress}`;
}

export function writeContainerRoleAtomic(stateDir: string, record: ContainerRoleRecord, chain: ContainerRoleRecord[]): void {
  mkdirSync(stateDir, { recursive: true });
  const rolePath = join(stateDir, "container-role.json");
  const chainPath = join(stateDir, "container-role-chain.json");
  const roleTmp = `${rolePath}.tmp.${process.pid}.${Date.now()}`;
  const chainTmp = `${chainPath}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(chainTmp, JSON.stringify(chain, null, 2) + "\n", { mode: 0o600 });
  renameSync(chainTmp, chainPath);
  writeFileSync(roleTmp, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
  renameSync(roleTmp, rolePath);
}

export function loadAndVerifyContainerRole(
  stateDir: string,
  expected?: {
    nodeAddress?: string;
    genesisAnchor?: string;
    issuerClassicalPublicKeyPem?: string;
    issuerPqcPublicKeyHex?: string;
    expectedIrcRootClassicalPublicKeyPem?: string;
    expectedIrcRootMlDsaPublicKeyHex?: string;
  }
): RoleVerificationResult & { exists: boolean } {
  const rolePath = join(stateDir, "container-role.json");
  const chainPath = join(stateDir, "container-role-chain.json");
  const hasRole = existsSync(rolePath);
  const hasChain = existsSync(chainPath);

  if (!hasRole && !hasChain) {
    return { exists: false, valid: false, reason: "No container-role.json found" };
  }
  if (!hasRole || !hasChain) {
    return { exists: true, valid: false, reason: "Partial role state: both container-role.json and container-role-chain.json are required" };
  }

  try {
    const active = JSON.parse(readFileSync(rolePath, "utf8")) as ContainerRoleRecord;
    const chain = JSON.parse(readFileSync(chainPath, "utf8")) as ContainerRoleRecord[];
    const result = verifyContainerRoleChain(chain, active, expected);
    return { exists: true, ...result };
  } catch (err) {
    return {
      exists: true,
      valid: false,
      reason: `Failed to parse role state: ${err instanceof Error ? err.message : String(err)}`
    };
  }
}

export function computeRoleReformatChallengeTranscript(challenge: RoleReformatChallenge): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/RoleReformatChallenge/v1",
    challenge.challengeId,
    challenge.nodeAddress,
    challenge.currentRecordDigestHex,
    challenge.nonceHex,
    challenge.newRole,
    challenge.newMode,
    challenge.newVisibility,
    String(challenge.expiresAt)
  );
}

export function createRoleReformatChallenge(params: {
  currentRecord: ContainerRoleRecord;
  newRole: ContainerRole;
  newMode: ContainerMode;
  newVisibility: ContainerVisibility;
  ttlMs?: number;
}): RoleReformatChallenge {
  const combo = isValidRoleCombination(params.newRole, params.newMode, params.newVisibility);
  if (!combo.ok) throw new Error(combo.reason);
  const now = Date.now();
  const challenge: RoleReformatChallenge = {
    challengeId: randomBytes(16).toString("hex"),
    nonceHex: randomBytes(32).toString("hex"),
    nodeAddress: params.currentRecord.nodeAddress,
    currentRecordDigestHex: params.currentRecord.recordDigestHex,
    newRole: params.newRole,
    newMode: params.newMode,
    newVisibility: params.newVisibility,
    issuedAt: now,
    expiresAt: now + (params.ttlMs ?? 300_000)
  };
  issuedReformatChallenges.set(challenge.challengeId, challenge);
  return challenge;
}

export function reformatContainerRole(params: {
  stateDir: string;
  challenge: RoleReformatChallenge;
  challengeSignature: HybridSignatureEnvelope;
  confirmReformat: boolean;
  issuerKeyPair: HybridSigningKeyPair;
  ceremonyDigest: string;
  ircCrossSigner?: Parameters<typeof createSignedContainerRoleRecord>[0]["ircCrossSigner"];
}): { record: ContainerRoleRecord; chain: ContainerRoleRecord[]; backupPath: string } {
  if (!params.confirmReformat) {
    throw new Error("Reformat requires explicit confirmation (confirmReformat=true)");
  }
  const tracked = issuedReformatChallenges.get(params.challenge.challengeId);
  issuedReformatChallenges.delete(params.challenge.challengeId);
  if (!tracked || tracked.nonceHex !== params.challenge.nonceHex || tracked.expiresAt !== params.challenge.expiresAt || tracked.nodeAddress !== params.challenge.nodeAddress || tracked.currentRecordDigestHex !== params.challenge.currentRecordDigestHex) {
    throw new Error("Unknown, replayed, or tampered role reformat challenge");
  }
  if (Date.now() > tracked.expiresAt) {
    throw new Error("Role reformat challenge expired");
  }
  const existing = loadAndVerifyContainerRole(params.stateDir, {
    nodeAddress: params.challenge.nodeAddress,
    issuerClassicalPublicKeyPem: params.issuerKeyPair.classicalPublicKeyPem,
    issuerPqcPublicKeyHex: params.issuerKeyPair.pqcPublicKeyHex
  });
  if (!existing.exists || !existing.valid || !existing.record) {
    throw new Error(`Cannot reformat: existing role state invalid (${existing.reason})`);
  }
  const current = existing.record;
  if (current.recordDigestHex !== params.challenge.currentRecordDigestHex) {
    throw new Error("Challenge does not match current role recordDigestHex");
  }

  const challengeTranscript = computeRoleReformatChallengeTranscript(params.challenge);
  const challengeOk = verifyHybrid(
    challengeTranscript,
    params.challengeSignature,
    normalizePemLf(current.issuerClassicalPublicKeyPem),
    current.issuerPqcPublicKeyHex.toLowerCase()
  );
  if (!challengeOk) {
    throw new Error("Root-cert challenge signature verification failed");
  }

  // Export backup snapshot before mutating
  const keysDir = join(params.stateDir, "keys");
  mkdirSync(keysDir, { recursive: true });
  const backupPath = join(keysDir, `reformat-backup-seq${current.sequence}.json`);
  const chainPath = join(params.stateDir, "container-role-chain.json");
  const currentChain = JSON.parse(readFileSync(chainPath, "utf8")) as ContainerRoleRecord[];
  writeFileSync(
    backupPath,
    JSON.stringify(
      {
        backedUpAt: Date.now(),
        previousRecord: current,
        issuerClassicalPublicKeyPem: current.issuerClassicalPublicKeyPem,
        issuerPqcPublicKeyHex: current.issuerPqcPublicKeyHex
      },
      null,
      2
    ) + "\n",
    { mode: 0o600 }
  );

  const nextRecord = createSignedContainerRoleRecord({
    role: params.challenge.newRole,
    mode: params.challenge.newMode,
    visibility: params.challenge.newVisibility,
    sequence: current.sequence + 1,
    previousDigest: current.recordDigestHex,
    genesisAnchor: current.genesisAnchor,
    nodeAddress: current.nodeAddress,
    ceremonyDigest: params.ceremonyDigest,
    issuedAt: Math.max(Date.now(), current.issuedAt),
    issuerKeyPair: params.issuerKeyPair,
    ircCrossSigner: params.ircCrossSigner
  });

  const nextChain = [...currentChain, nextRecord];
  writeContainerRoleAtomic(params.stateDir, nextRecord, nextChain);
  return { record: nextRecord, chain: nextChain, backupPath };
}

/**
 * Copy-based migration from legacy ~/.elysiumx2-dnis-irc-container/<label>/busybox-root
 * into unified ~/.elysiumx2-dnis/<label>/busybox-root. NEVER deletes legacy data.
 */
export function migrateLegacyIrcContainer(params: {
  homeDir: string;
  label: string;
  prefer?: "unified" | "legacy" | "abort";
}): LegacyMigrationResult {
  const legacyPath = resolve(params.homeDir, ".elysiumx2-dnis-irc-container", params.label, "busybox-root");
  const unifiedRoot = resolve(params.homeDir, ".elysiumx2-dnis", params.label);
  const unifiedPath = join(unifiedRoot, "busybox-root");

  if (!existsSync(legacyPath)) {
    return { status: "no-legacy", legacyPath, unifiedPath, reason: "No legacy IRC busybox-root present" };
  }

  const unifiedExists = existsSync(unifiedPath);
  if (!unifiedExists) {
    mkdirSync(unifiedRoot, { recursive: true });
    cpSync(legacyPath, unifiedPath, { recursive: true });
    writeFileSync(
      join(unifiedRoot, "migration.json"),
      JSON.stringify({ migratedAt: Date.now(), source: legacyPath, destination: unifiedPath, legacyDeleted: false }, null, 2) + "\n"
    );
    return { status: "migrated", legacyPath, unifiedPath, reason: "Copied legacy busybox-root into unified container (legacy preserved)" };
  }

  const prefer = params.prefer ?? "abort";
  if (prefer === "unified") {
    return { status: "kept-unified", legacyPath, unifiedPath, reason: "Both legacy and unified exist; kept unified busybox-root per root host preference" };
  }
  if (prefer === "legacy") {
    const backupPath = `${unifiedPath}.backup-${Date.now()}`;
    cpSync(unifiedPath, backupPath, { recursive: true });
    cpSync(legacyPath, unifiedPath, { recursive: true, force: true });
    writeFileSync(
      join(unifiedRoot, "migration.json"),
      JSON.stringify({ migratedAt: Date.now(), source: legacyPath, destination: unifiedPath, backupPath, legacyDeleted: false }, null, 2) + "\n"
    );
    return { status: "migrated", legacyPath, unifiedPath, backupPath, reason: "Backed up unified busybox-root and copied legacy over it (legacy preserved)" };
  }

  return {
    status: "conflict-aborted",
    legacyPath,
    unifiedPath,
    reason: "Both legacy and unified busybox-root exist; root host decision required (--migrate-prefer unified|legacy|abort)"
  };
}

/**
 * Generate POSIX sh supervisor script run-container.sh (CONTRACT-v2 §1.1).
 */
export function generateRunContainerScript(params: {
  label: string;
  stateDir: string;
  repoDir: string;
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  ircRepoDir?: string;
  gopherRelayEnabled?: boolean;
}): string {
  const gopherFlag = params.gopherRelayEnabled === false ? "--no-gopher-relay" : "";
  return [
    "#!/bin/sh",
    "# ElysiumX² DNIS Unified Container Supervisor (POSIX sh)",
    "set -eu",
    `STATE_DIR="${params.stateDir}"`,
    `REPO_DIR="${params.repoDir}"`,
    `CONTAINER_ROLE="${params.role}"`,
    `CONTAINER_MODE="${params.mode}"`,
    `CONTAINER_VISIBILITY="${params.visibility}"`,
    `mkdir -p "$STATE_DIR/logs" "$STATE_DIR/site" "$STATE_DIR/irc" "$STATE_DIR/keys" "$STATE_DIR/busybox-root"`,
    `if [ ! -f "$STATE_DIR/container-role.json" ]; then`,
    `  echo "[run-container] Missing signed container-role.json in $STATE_DIR — fail-closed for this container only." >&2`,
    `  exit 1`,
    `fi`,
    `exec node "$REPO_DIR/dist/cli/dnis-serve.js" --state-dir "$STATE_DIR" --site-dir "$STATE_DIR/site" --role "$CONTAINER_ROLE" --mode "$CONTAINER_MODE" --visibility "$CONTAINER_VISIBILITY" ${gopherFlag} >> "$STATE_DIR/logs/daemon.log" 2>&1`,
    ""
  ].join("\n");
}

export const CONTAINER_TOMBSTONE_SCHEMA = "elysiumx2-dnis-container-tombstone/1" as const;

export interface ContainerDeleteChallenge {
  challengeId: string;
  nonceHex: string;
  nodeAddress: string;
  roleRecordDigestHex: string;
  issuedAt: number;
  expiresAt: number;
}

export interface ContainerTombstoneRecord {
  schema: typeof CONTAINER_TOMBSTONE_SCHEMA;
  nodeAddress: string;
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  deletedRoleDigestHex: string;
  deletedSequence: number;
  genesisAnchor: string;
  deletedAt: number;
  challengeId: string;
  nonceHex: string;
  issuerClassicalPublicKeyPem: string;
  issuerPqcPublicKeyHex: string;
  signature: HybridSignatureEnvelope;
  tombstoneDigestHex: string;
}

const issuedDeleteChallenges = new Map<string, ContainerDeleteChallenge>();

export function computeContainerDeleteChallengeTranscript(challenge: ContainerDeleteChallenge): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ContainerDeleteChallenge/v1",
    challenge.challengeId,
    challenge.nodeAddress,
    challenge.roleRecordDigestHex,
    challenge.nonceHex,
    String(challenge.expiresAt)
  );
}

export function createContainerDeleteChallenge(params: {
  currentRecord: ContainerRoleRecord;
  ttlMs?: number;
}): ContainerDeleteChallenge {
  const now = Date.now();
  const challenge: ContainerDeleteChallenge = {
    challengeId: randomBytes(16).toString("hex"),
    nonceHex: randomBytes(32).toString("hex"),
    nodeAddress: params.currentRecord.nodeAddress,
    roleRecordDigestHex: params.currentRecord.recordDigestHex,
    issuedAt: now,
    expiresAt: now + (params.ttlMs ?? 300_000)
  };
  issuedDeleteChallenges.set(challenge.challengeId, challenge);
  return challenge;
}

export function computeContainerTombstoneTranscript(fields: Omit<ContainerTombstoneRecord, "signature" | "tombstoneDigestHex">): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ContainerTombstone/v1",
    fields.schema,
    fields.nodeAddress,
    fields.role,
    fields.mode,
    fields.visibility,
    fields.deletedRoleDigestHex,
    String(fields.deletedSequence),
    fields.genesisAnchor,
    String(fields.deletedAt),
    fields.challengeId,
    fields.nonceHex,
    normalizePemLf(fields.issuerClassicalPublicKeyPem),
    fields.issuerPqcPublicKeyHex.toLowerCase()
  );
}

export interface TombstoneVerificationExpected {
  nodeAddress?: string;
  issuerClassicalPublicKeyPem?: string;
  issuerPqcPublicKeyHex?: string;
  deletedRoleDigestHex?: string;
  deletedSequence?: number;
  genesisAnchor?: string;
}

export function verifyContainerTombstone(
  tombstone: ContainerTombstoneRecord,
  expected?: string | TombstoneVerificationExpected
): { valid: boolean; reason: string } {
  if (!tombstone || tombstone.schema !== CONTAINER_TOMBSTONE_SCHEMA) {
    return { valid: false, reason: "Invalid tombstone schema" };
  }
  const exp: TombstoneVerificationExpected = typeof expected === "string" ? { nodeAddress: expected } : (expected ?? {});
  if (exp.nodeAddress && tombstone.nodeAddress !== exp.nodeAddress) {
    return { valid: false, reason: "Tombstone nodeAddress mismatch" };
  }
  const tombPem = normalizePemLf(tombstone.issuerClassicalPublicKeyPem ?? "");
  const tombPqc = String(tombstone.issuerPqcPublicKeyHex ?? "").toLowerCase();
  if (exp.issuerClassicalPublicKeyPem && tombPem !== normalizePemLf(exp.issuerClassicalPublicKeyPem)) {
    return { valid: false, reason: "Tombstone classical issuer key does not match pinned role issuer" };
  }
  if (exp.issuerPqcPublicKeyHex && tombPqc !== exp.issuerPqcPublicKeyHex.toLowerCase()) {
    return { valid: false, reason: "Tombstone ML-DSA-65 issuer key does not match pinned role issuer" };
  }
  if (exp.deletedRoleDigestHex && tombstone.deletedRoleDigestHex !== exp.deletedRoleDigestHex) {
    return { valid: false, reason: "Tombstone deletedRoleDigestHex does not match current role record" };
  }
  if (exp.deletedSequence !== undefined && tombstone.deletedSequence !== exp.deletedSequence) {
    return { valid: false, reason: "Tombstone deletedSequence does not match current role sequence" };
  }
  if (exp.genesisAnchor && tombstone.genesisAnchor.toLowerCase() !== exp.genesisAnchor.toLowerCase()) {
    return { valid: false, reason: "Tombstone genesisAnchor mismatch" };
  }
  const pinnedPem = exp.issuerClassicalPublicKeyPem ? normalizePemLf(exp.issuerClassicalPublicKeyPem) : tombPem;
  const pinnedPqc = exp.issuerPqcPublicKeyHex ? exp.issuerPqcPublicKeyHex.toLowerCase() : tombPqc;
  const transcript = computeContainerTombstoneTranscript({
    schema: tombstone.schema,
    nodeAddress: tombstone.nodeAddress,
    role: tombstone.role,
    mode: tombstone.mode,
    visibility: tombstone.visibility,
    deletedRoleDigestHex: tombstone.deletedRoleDigestHex,
    deletedSequence: tombstone.deletedSequence,
    genesisAnchor: tombstone.genesisAnchor,
    deletedAt: tombstone.deletedAt,
    challengeId: tombstone.challengeId,
    nonceHex: tombstone.nonceHex,
    issuerClassicalPublicKeyPem: tombPem,
    issuerPqcPublicKeyHex: tombPqc
  });
  const sigOk = verifyHybrid(
    transcript,
    tombstone.signature,
    pinnedPem,
    pinnedPqc
  );
  if (!sigOk) {
    return { valid: false, reason: "Tombstone hybrid signature invalid against pinned issuer" };
  }
  const expectedDigest = domainHash(
    "ElysiumX2/DNIS/ContainerTombstoneDigest/v1",
    transcript.toString("hex"),
    tombstone.signature.classicalSigBase64,
    tombstone.signature.pqcSignatureHex
  ).toString("hex");
  if (
    !HEX64_RE.test(tombstone.tombstoneDigestHex) ||
    !constantTimeEqual(Buffer.from(tombstone.tombstoneDigestHex, "hex"), Buffer.from(expectedDigest, "hex"))
  ) {
    return { valid: false, reason: "Tombstone digest mismatch" };
  }
  return { valid: true, reason: "Signed container tombstone verified against pinned issuer" };
}

export function loadContainerTombstone(
  stateDir: string,
  expected?: TombstoneVerificationExpected
): { exists: boolean; valid: boolean; tombstone?: ContainerTombstoneRecord; reason: string } {
  const tombPath = join(stateDir, "container-tombstone.json");
  if (!existsSync(tombPath)) {
    return { exists: false, valid: false, reason: "No tombstone" };
  }
  try {
    const parsed = JSON.parse(readFileSync(tombPath, "utf8")) as ContainerTombstoneRecord;
    const pinned: TombstoneVerificationExpected = { ...(expected ?? {}) };
    // If container-role.json still exists alongside the tombstone, verify it and pin the tombstone to that role's issuer + digest + sequence
    const rolePathLocal = join(stateDir, "container-role.json");
    if (existsSync(rolePathLocal)) {
      const existingRole = loadAndVerifyContainerRole(stateDir, {
        ...(pinned.nodeAddress ? { nodeAddress: pinned.nodeAddress } : {}),
        ...(pinned.genesisAnchor ? { genesisAnchor: pinned.genesisAnchor } : {}),
        ...(pinned.issuerClassicalPublicKeyPem ? { issuerClassicalPublicKeyPem: pinned.issuerClassicalPublicKeyPem } : {}),
        ...(pinned.issuerPqcPublicKeyHex ? { issuerPqcPublicKeyHex: pinned.issuerPqcPublicKeyHex } : {})
      });
      if (!existingRole.valid || !existingRole.record) {
        return { exists: true, valid: false, tombstone: parsed, reason: `Cannot trust tombstone: existing container-role.json is invalid (${existingRole.reason})` };
      }
      pinned.nodeAddress = pinned.nodeAddress ?? existingRole.record.nodeAddress;
      pinned.issuerClassicalPublicKeyPem = pinned.issuerClassicalPublicKeyPem ?? existingRole.record.issuerClassicalPublicKeyPem;
      pinned.issuerPqcPublicKeyHex = pinned.issuerPqcPublicKeyHex ?? existingRole.record.issuerPqcPublicKeyHex;
      pinned.deletedRoleDigestHex = pinned.deletedRoleDigestHex ?? existingRole.record.recordDigestHex;
      pinned.deletedSequence = pinned.deletedSequence ?? existingRole.record.sequence;
      pinned.genesisAnchor = pinned.genesisAnchor ?? existingRole.record.genesisAnchor;
    }
    const v = verifyContainerTombstone(parsed, pinned);
    return { exists: true, valid: v.valid, tombstone: parsed, reason: v.reason };
  } catch (err) {
    return { exists: true, valid: false, reason: `Malformed tombstone: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/**
 * Permanently delete a single container (keys, data, role chain) and write a signed tombstone
 * so it is never auto-restarted. Never touches any other container.
 */
export function deleteContainerWithTombstone(params: {
  stateDir: string;
  challengeId: string;
  challengeSignature: HybridSignatureEnvelope;
  confirmDelete: boolean;
  issuerKeyPair: HybridSigningKeyPair;
}): ContainerTombstoneRecord {
  if (!params.confirmDelete) {
    throw new Error("Delete requires explicit confirmation (confirmDelete=true)");
  }
  const tracked = issuedDeleteChallenges.get(params.challengeId);
  issuedDeleteChallenges.delete(params.challengeId);
  if (!tracked) {
    throw new Error("Unknown or already-consumed container delete challenge");
  }
  if (Date.now() > tracked.expiresAt) {
    throw new Error("Container delete challenge expired");
  }

  const loaded = loadAndVerifyContainerRole(params.stateDir, {
    nodeAddress: tracked.nodeAddress,
    issuerClassicalPublicKeyPem: params.issuerKeyPair.classicalPublicKeyPem,
    issuerPqcPublicKeyHex: params.issuerKeyPair.pqcPublicKeyHex
  });
  if (!loaded.exists || !loaded.valid || !loaded.record) {
    throw new Error(`Cannot delete: container role state invalid (${loaded.reason})`);
  }
  const current = loaded.record;
  if (current.recordDigestHex !== tracked.roleRecordDigestHex) {
    throw new Error("Delete challenge does not match current role recordDigestHex");
  }

  const chalTranscript = computeContainerDeleteChallengeTranscript(tracked);
  const chalOk = verifyHybrid(
    chalTranscript,
    params.challengeSignature,
    normalizePemLf(current.issuerClassicalPublicKeyPem),
    current.issuerPqcPublicKeyHex.toLowerCase()
  );
  if (!chalOk) {
    throw new Error("Root-cert delete challenge signature invalid");
  }

  const deletedAt = Date.now();
  const baseFields: Omit<ContainerTombstoneRecord, "signature" | "tombstoneDigestHex"> = {
    schema: CONTAINER_TOMBSTONE_SCHEMA,
    nodeAddress: current.nodeAddress,
    role: current.role,
    mode: current.mode,
    visibility: current.visibility,
    deletedRoleDigestHex: current.recordDigestHex,
    deletedSequence: current.sequence,
    genesisAnchor: current.genesisAnchor,
    deletedAt,
    challengeId: tracked.challengeId,
    nonceHex: tracked.nonceHex,
    issuerClassicalPublicKeyPem: normalizePemLf(params.issuerKeyPair.classicalPublicKeyPem),
    issuerPqcPublicKeyHex: params.issuerKeyPair.pqcPublicKeyHex.toLowerCase()
  };
  const tombTranscript = computeContainerTombstoneTranscript(baseFields);
  const signature = signHybrid(tombTranscript, params.issuerKeyPair);
  const tombstoneDigestHex = domainHash(
    "ElysiumX2/DNIS/ContainerTombstoneDigest/v1",
    tombTranscript.toString("hex"),
    signature.classicalSigBase64,
    signature.pqcSignatureHex
  ).toString("hex");

  const tombstone: ContainerTombstoneRecord = {
    ...baseFields,
    signature,
    tombstoneDigestHex
  };

  // Remove this container's data, keys, role files, and runner scripts (per-container only)
  for (const rel of [
    "busybox-root",
    "keys",
    "site",
    "www",
    "irc",
    "container-role.json",
    "container-role-chain.json",
    "site-identity.json",
    "ceremony-keypair.json",
    "container-keypair.json",
    "ceremony-bundle.json",
    "ceremony-delegation.json",
    "ceremony-evidence.json",
    "container-params.json",
    "zk-discoverability.json",
    "run-container.sh",
    "run-daemon.sh"
  ]) {
    const target = join(params.stateDir, rel);
    if (existsSync(target)) {
      rmSync(target, { recursive: true, force: true });
    }
  }

  // Write signed tombstone atomically
  mkdirSync(params.stateDir, { recursive: true });
  const tombPath = join(params.stateDir, "container-tombstone.json");
  const tombTmp = `${tombPath}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(tombTmp, JSON.stringify(tombstone, null, 2) + "\n", { mode: 0o600 });
  renameSync(tombTmp, tombPath);

  return tombstone;
}
