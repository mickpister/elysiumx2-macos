import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  constantTimeEqual,
  domainHash,
  signHybrid,
  verifyHybrid,
  type HybridSignatureEnvelope,
  type HybridSigningKeyPair
} from "./primitives.js";
import { verifyMerklePath, type EpochHeader, type ZkAcceptanceProof } from "./rollup.js";
import { deriveSwarmGenesisAnchor, GENESIS_STATEMENT } from "./genesis.js";
import { PUBLIC_SWARM_CONFIG } from "./pch-magic.js";
import { normalizePemLf } from "../container/role-record.js";
import { normalizeCanonicalNodeAddress } from "./address-parser.js";

export const SIGNED_EPOCH_HEADER_SCHEMA = "elysiumx2-dnis-epoch-header/1" as const;
export const DEFAULT_MAX_EPOCH_HEADER_AGE_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const DEFAULT_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000; // 5 minutes
const HEX64_RE = /^[0-9a-f]{64}$/i;

export interface SignedEpochHeader {
  schema: typeof SIGNED_EPOCH_HEADER_SCHEMA;
  issuerDistributedId: string;
  epochNumber: number;
  genesisLeaf0Hex: string;
  prevEpochRootHex: string;
  stateRootHex: string;
  recursiveAccumulatorHex: string;
  operationCount: number;
  settledAt: number;
  issuerClassicalPublicKeyPem: string;
  issuerPqcPublicKeyHex: string;
  signature: HybridSignatureEnvelope;
  headerDigestHex: string;
}

export interface SignedEpochHeaderExpected {
  issuerDistributedId?: string;
  genesisLeaf0Hex: string;
  genesisAnchorHex?: string;
  issuerClassicalPublicKeyPem?: string;
  issuerPqcPublicKeyHex?: string;
  prevHeader?: SignedEpochHeader;
  now?: number;
  maxAgeMs?: number;
  maxFutureSkewMs?: number;
}

export type EpochHeaderIngestCode =
  | "accepted"
  | "replay"
  | "fork-frozen"
  | "stale-rollback"
  | "invalid-schema"
  | "invalid-genesis"
  | "invalid-issuer"
  | "invalid-timestamp"
  | "invalid-chain"
  | "invalid-signature"
  | "invalid-digest";

export interface EpochHeaderVerifyResult {
  valid: boolean;
  code: EpochHeaderIngestCode;
  reason: string;
}

/**
 * Exact normative signing transcript for SignedEpochHeader (CONTRACT-v2 Amendment 3).
 * Portable byte-for-byte across Node.js, Android, iOS, and Desktop.
 */
export function computeSignedEpochHeaderTranscript(
  fields: Omit<SignedEpochHeader, "signature" | "headerDigestHex">
): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/SignedEpochHeader/v1",
    fields.schema,
    fields.issuerDistributedId,
    String(fields.epochNumber),
    fields.genesisLeaf0Hex.toLowerCase(),
    fields.prevEpochRootHex.toLowerCase(),
    fields.stateRootHex.toLowerCase(),
    fields.recursiveAccumulatorHex.toLowerCase(),
    String(fields.operationCount),
    String(fields.settledAt),
    normalizePemLf(fields.issuerClassicalPublicKeyPem),
    fields.issuerPqcPublicKeyHex.toLowerCase()
  );
}

export function computeSignedEpochHeaderDigestHex(
  transcriptHex: string,
  signature: HybridSignatureEnvelope
): string {
  return domainHash(
    "ElysiumX2/DNIS/EpochHeaderDigest/v1",
    transcriptHex,
    signature.classicalSigBase64,
    signature.pqcSignatureHex
  ).toString("hex");
}

export function signEpochHeader(params: {
  header: EpochHeader;
  issuerDistributedId: string;
  issuerKeyPair: HybridSigningKeyPair;
}): SignedEpochHeader {
  const canonicalIssuer = normalizeCanonicalNodeAddress(params.issuerDistributedId) ?? params.issuerDistributedId;
  const base: Omit<SignedEpochHeader, "signature" | "headerDigestHex"> = {
    schema: SIGNED_EPOCH_HEADER_SCHEMA,
    issuerDistributedId: canonicalIssuer,
    epochNumber: params.header.epochNumber,
    genesisLeaf0Hex: params.header.genesisLeaf0Hex.toLowerCase(),
    prevEpochRootHex: params.header.prevEpochRootHex.toLowerCase(),
    stateRootHex: params.header.stateRootHex.toLowerCase(),
    recursiveAccumulatorHex: params.header.recursiveAccumulatorHex.toLowerCase(),
    operationCount: params.header.operationCount,
    settledAt: params.header.settledAt,
    issuerClassicalPublicKeyPem: normalizePemLf(params.issuerKeyPair.classicalPublicKeyPem),
    issuerPqcPublicKeyHex: params.issuerKeyPair.pqcPublicKeyHex.toLowerCase()
  };
  const transcript = computeSignedEpochHeaderTranscript(base);
  const signature = signHybrid(transcript, params.issuerKeyPair);
  const headerDigestHex = computeSignedEpochHeaderDigestHex(transcript.toString("hex"), signature);
  return {
    ...base,
    signature,
    headerDigestHex
  };
}

export function verifySignedEpochHeader(
  header: SignedEpochHeader,
  expected: SignedEpochHeaderExpected
): EpochHeaderVerifyResult {
  if (!header || typeof header !== "object" || header.schema !== SIGNED_EPOCH_HEADER_SCHEMA) {
    return { valid: false, code: "invalid-schema", reason: "Invalid SignedEpochHeader schema" };
  }
  if (!Number.isInteger(header.epochNumber) || header.epochNumber < 1) {
    return { valid: false, code: "invalid-schema", reason: "epochNumber must be a positive integer" };
  }
  if (!Number.isInteger(header.operationCount) || header.operationCount < 0) {
    return { valid: false, code: "invalid-schema", reason: "operationCount must be a non-negative integer" };
  }
  if (
    !HEX64_RE.test(header.genesisLeaf0Hex) ||
    !HEX64_RE.test(header.prevEpochRootHex) ||
    !HEX64_RE.test(header.stateRootHex) ||
    !HEX64_RE.test(header.recursiveAccumulatorHex) ||
    !HEX64_RE.test(header.headerDigestHex)
  ) {
    return { valid: false, code: "invalid-schema", reason: "SignedEpochHeader contains malformed 64-hex hash field" };
  }
  const expGenesis = expected.genesisLeaf0Hex.toLowerCase();
  if (!constantTimeEqual(Buffer.from(header.genesisLeaf0Hex.toLowerCase(), "hex"), Buffer.from(expGenesis, "hex"))) {
    return { valid: false, code: "invalid-genesis", reason: "SignedEpochHeader genesisLeaf0Hex mismatch" };
  }
  if (expected.issuerDistributedId) {
    const expIssuer = normalizeCanonicalNodeAddress(expected.issuerDistributedId) ?? expected.issuerDistributedId;
    const hdrIssuer = normalizeCanonicalNodeAddress(header.issuerDistributedId) ?? header.issuerDistributedId;
    if (hdrIssuer !== expIssuer) {
      return { valid: false, code: "invalid-issuer", reason: "SignedEpochHeader issuerDistributedId mismatch" };
    }
  }
  const now = expected.now ?? Date.now();
  const maxAgeMs = expected.maxAgeMs ?? DEFAULT_MAX_EPOCH_HEADER_AGE_MS;
  const maxFutureSkewMs = expected.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  if (!Number.isFinite(header.settledAt) || header.settledAt <= 0) {
    return { valid: false, code: "invalid-timestamp", reason: "SignedEpochHeader settledAt must be positive" };
  }
  if (header.settledAt > now + maxFutureSkewMs) {
    return { valid: false, code: "invalid-timestamp", reason: "SignedEpochHeader settledAt is too far in the future" };
  }
  if (now - header.settledAt > maxAgeMs) {
    return { valid: false, code: "invalid-timestamp", reason: "SignedEpochHeader is stale (exceeds maxAgeMs)" };
  }

  const hdrPem = normalizePemLf(header.issuerClassicalPublicKeyPem ?? "");
  const hdrPqc = String(header.issuerPqcPublicKeyHex ?? "").toLowerCase();
  if (expected.issuerClassicalPublicKeyPem && hdrPem !== normalizePemLf(expected.issuerClassicalPublicKeyPem)) {
    return { valid: false, code: "invalid-issuer", reason: "SignedEpochHeader classical issuer key does not match pinned peer lease" };
  }
  if (expected.issuerPqcPublicKeyHex && hdrPqc !== expected.issuerPqcPublicKeyHex.toLowerCase()) {
    return { valid: false, code: "invalid-issuer", reason: "SignedEpochHeader ML-DSA-65 issuer key does not match pinned peer lease" };
  }

  // Verify genesis/predecessor recursive chain linkage
  if (header.epochNumber === 1) {
    if (!constantTimeEqual(Buffer.from(header.prevEpochRootHex.toLowerCase(), "hex"), Buffer.from(expGenesis, "hex"))) {
      return { valid: false, code: "invalid-chain", reason: "Epoch 1 prevEpochRootHex must equal genesisLeaf0Hex" };
    }
    const initAcc = (expected.genesisAnchorHex ?? deriveSwarmGenesisAnchor(PUBLIC_SWARM_CONFIG, GENESIS_STATEMENT).genesisAnchorHex).toLowerCase();
    const expectedAcc1 = domainHash(
      "ElysiumX2/Rollup/RecursiveEpoch/v1",
      initAcc,
      expGenesis,
      header.stateRootHex.toLowerCase(),
      "1"
    ).toString("hex");
    if (!constantTimeEqual(Buffer.from(header.recursiveAccumulatorHex.toLowerCase(), "hex"), Buffer.from(expectedAcc1, "hex"))) {
      return { valid: false, code: "invalid-chain", reason: "Epoch 1 recursiveAccumulatorHex does not chain from genesisLeaf0Hex" };
    }
  } else if (expected.prevHeader) {
    const prev = expected.prevHeader;
    if (prev.epochNumber !== header.epochNumber - 1) {
      return { valid: false, code: "invalid-chain", reason: "Predecessor epochNumber mismatch" };
    }
    if (!constantTimeEqual(Buffer.from(header.prevEpochRootHex.toLowerCase(), "hex"), Buffer.from(prev.stateRootHex.toLowerCase(), "hex"))) {
      return { valid: false, code: "invalid-chain", reason: "prevEpochRootHex does not match predecessor stateRootHex" };
    }
    if (header.settledAt < prev.settledAt) {
      return { valid: false, code: "invalid-chain", reason: "settledAt regressed before predecessor epoch" };
    }
    const expectedAccN = domainHash(
      "ElysiumX2/Rollup/RecursiveEpoch/v1",
      prev.recursiveAccumulatorHex.toLowerCase(),
      prev.stateRootHex.toLowerCase(),
      header.stateRootHex.toLowerCase(),
      String(header.epochNumber)
    ).toString("hex");
    if (!constantTimeEqual(Buffer.from(header.recursiveAccumulatorHex.toLowerCase(), "hex"), Buffer.from(expectedAccN, "hex"))) {
      return { valid: false, code: "invalid-chain", reason: "recursiveAccumulatorHex does not match predecessor chain" };
    }
  }

  const transcript = computeSignedEpochHeaderTranscript({
    schema: header.schema,
    issuerDistributedId: header.issuerDistributedId,
    epochNumber: header.epochNumber,
    genesisLeaf0Hex: header.genesisLeaf0Hex.toLowerCase(),
    prevEpochRootHex: header.prevEpochRootHex.toLowerCase(),
    stateRootHex: header.stateRootHex.toLowerCase(),
    recursiveAccumulatorHex: header.recursiveAccumulatorHex.toLowerCase(),
    operationCount: header.operationCount,
    settledAt: header.settledAt,
    issuerClassicalPublicKeyPem: hdrPem,
    issuerPqcPublicKeyHex: hdrPqc
  });

  const pinnedPem = expected.issuerClassicalPublicKeyPem ? normalizePemLf(expected.issuerClassicalPublicKeyPem) : hdrPem;
  const pinnedPqc = expected.issuerPqcPublicKeyHex ? expected.issuerPqcPublicKeyHex.toLowerCase() : hdrPqc;
  const sigOk = verifyHybrid(transcript, header.signature, pinnedPem, pinnedPqc);
  if (!sigOk) {
    return { valid: false, code: "invalid-signature", reason: "SignedEpochHeader hybrid signature (Ed25519 + ML-DSA-65) invalid" };
  }

  const expectedDigest = computeSignedEpochHeaderDigestHex(transcript.toString("hex"), header.signature);
  if (!constantTimeEqual(Buffer.from(header.headerDigestHex.toLowerCase(), "hex"), Buffer.from(expectedDigest, "hex"))) {
    return { valid: false, code: "invalid-digest", reason: "SignedEpochHeader headerDigestHex mismatch" };
  }

  return { valid: true, code: "accepted", reason: "SignedEpochHeader verified against genesis and pinned hybrid issuer" };
}

/**
 * Verify a remote node's ZkAcceptanceProof against a verified, settled SignedEpochHeader.
 * Mirrors EpochRollupEngine.verifyZkAcceptanceProof (stateRoot, Merkle path, Fiat-Shamir challenge,
 * and recursiveAccumulator-bound witness response).
 */
export function verifyZkAcceptanceProofAgainstSignedHeader(
  proof: ZkAcceptanceProof,
  header: SignedEpochHeader
): { valid: boolean; reason: string } {
  if (!proof || proof.version !== 1) {
    return { valid: false, reason: "Unsupported ZkAcceptanceProof version" };
  }
  if (proof.epochNumber !== header.epochNumber) {
    return { valid: false, reason: `Proof epochNumber (${proof.epochNumber}) does not match header (${header.epochNumber})` };
  }
  if (!HEX64_RE.test(proof.epochRootHex) || !constantTimeEqual(Buffer.from(header.stateRootHex.toLowerCase(), "hex"), Buffer.from(proof.epochRootHex.toLowerCase(), "hex"))) {
    return { valid: false, reason: "Proof epochRootHex does not match settled header stateRootHex" };
  }
  if (!verifyMerklePath(proof.leafHashHex, proof.merklePath, header.stateRootHex.toLowerCase())) {
    return { valid: false, reason: "Merkle inclusion path invalid against settled epoch stateRootHex" };
  }
  const expectedChallenge = domainHash(
    "ElysiumX2/ZKAccept/Challenge/v1",
    String(proof.epochNumber),
    header.stateRootHex.toLowerCase(),
    proof.distributedId,
    proof.icFingerprintHex,
    proof.blindedOwnerHandleHex,
    proof.leafHashHex
  );
  if (!HEX64_RE.test(proof.fiatShamirChallengeHex) || !constantTimeEqual(expectedChallenge, Buffer.from(proof.fiatShamirChallengeHex.toLowerCase(), "hex"))) {
    return { valid: false, reason: "Fiat-Shamir challenge mismatch" };
  }
  const expectedResponse = domainHash(
    "ElysiumX2/ZKAccept/Response/v1",
    proof.fiatShamirChallengeHex.toLowerCase(),
    header.recursiveAccumulatorHex.toLowerCase(),
    proof.icFingerprintHex,
    proof.blindedOwnerHandleHex
  );
  if (!HEX64_RE.test(proof.zkWitnessResponseHex) || !constantTimeEqual(expectedResponse, Buffer.from(proof.zkWitnessResponseHex.toLowerCase(), "hex"))) {
    return { valid: false, reason: "ZK witness response does not match settled recursiveAccumulatorHex" };
  }
  return { valid: true, reason: "ZK acceptance proof verified against settled signed epoch header" };
}

interface PersistedPeerEpochState {
  schema: "elysiumx2-dnis-epoch-store/1";
  genesisLeaf0Hex: string;
  peers: Record<string, {
    frozen: boolean;
    freezeReason?: string;
    headers: SignedEpochHeader[];
  }>;
}

/**
 * Per-peer fail-closed store for verified SignedEpochHeaders with replay rejection,
 * rollback rejection, fork/equivocation freezing (target-only), and atomic disk persistence.
 */
export class PeerEpochHeaderStore {
  private readonly genesisLeaf0Hex: string;
  private readonly persistPath: string | null;
  private readonly maxAgeMs: number;
  private readonly peers = new Map<string, {
    frozen: boolean;
    freezeReason?: string;
    byEpoch: Map<number, SignedEpochHeader>;
    highestEpoch: number;
  }>();

  constructor(params: { genesisLeaf0Hex: string; stateDir?: string; maxAgeMs?: number }) {
    this.genesisLeaf0Hex = params.genesisLeaf0Hex.toLowerCase();
    this.persistPath = params.stateDir ? join(params.stateDir, "epoch-headers.json") : null;
    this.maxAgeMs = params.maxAgeMs ?? DEFAULT_MAX_EPOCH_HEADER_AGE_MS;
    this.loadFromDisk();
  }

  private peerKey(address: string): string {
    return normalizeCanonicalNodeAddress(address) ?? address;
  }

  public isPeerFrozen(address: string): { frozen: boolean; reason?: string } {
    const entry = this.peers.get(this.peerKey(address));
    if (!entry || !entry.frozen) return { frozen: false };
    return { frozen: true, reason: entry.freezeReason };
  }

  public getHeader(address: string, epochNumber: number): SignedEpochHeader | undefined {
    const entry = this.peers.get(this.peerKey(address));
    if (!entry || entry.frozen) return undefined;
    return entry.byEpoch.get(epochNumber);
  }

  public getHeadersForPeer(address: string): SignedEpochHeader[] {
    const entry = this.peers.get(this.peerKey(address));
    if (!entry || entry.frozen) return [];
    return [...entry.byEpoch.values()].sort((a, b) => a.epochNumber - b.epochNumber);
  }

  public getAllVerifiedHeaders(): SignedEpochHeader[] {
    const all: SignedEpochHeader[] = [];
    for (const entry of this.peers.values()) {
      if (entry.frozen) continue;
      for (const h of entry.byEpoch.values()) all.push(h);
    }
    return all;
  }

  public ingest(
    header: SignedEpochHeader,
    expected?: {
      issuerDistributedId?: string;
      issuerClassicalPublicKeyPem?: string;
      issuerPqcPublicKeyHex?: string;
      now?: number;
      maxAgeMs?: number;
    }
  ): EpochHeaderVerifyResult {
    const key = this.peerKey(expected?.issuerDistributedId ?? header?.issuerDistributedId ?? "");
    if (!key) {
      return { valid: false, code: "invalid-issuer", reason: "Missing issuerDistributedId" };
    }
    let entry = this.peers.get(key);
    if (entry?.frozen) {
      return {
        valid: false,
        code: "fork-frozen",
        reason: `Peer ${key} is frozen due to epoch-header equivocation (${entry.freezeReason ?? "fork detected"})`
      };
    }

    const existingAtEpoch = entry?.byEpoch.get(header.epochNumber);
    if (existingAtEpoch) {
      if (
        existingAtEpoch.headerDigestHex.toLowerCase() === String(header.headerDigestHex ?? "").toLowerCase() &&
        existingAtEpoch.stateRootHex.toLowerCase() === String(header.stateRootHex ?? "").toLowerCase()
      ) {
        return { valid: false, code: "replay", reason: `Duplicate/replayed epoch ${header.epochNumber} header for ${key}` };
      }
      // Verify whether the conflicting header is validly signed by the SAME peer -> equivocation/fork!
      const conflictCheck = verifySignedEpochHeader(header, {
        issuerDistributedId: key,
        genesisLeaf0Hex: this.genesisLeaf0Hex,
        issuerClassicalPublicKeyPem: expected?.issuerClassicalPublicKeyPem ?? existingAtEpoch.issuerClassicalPublicKeyPem,
        issuerPqcPublicKeyHex: expected?.issuerPqcPublicKeyHex ?? existingAtEpoch.issuerPqcPublicKeyHex,
        prevHeader: entry?.byEpoch.get(header.epochNumber - 1),
        now: expected?.now,
        maxAgeMs: expected?.maxAgeMs ?? this.maxAgeMs
      });
      if (conflictCheck.valid) {
        entry!.frozen = true;
        entry!.freezeReason = `Conflicting signed headers for epoch ${header.epochNumber}: ${existingAtEpoch.stateRootHex.slice(0, 16)} vs ${header.stateRootHex.slice(0, 16)}`;
        this.saveToDisk();
        return { valid: false, code: "fork-frozen", reason: entry!.freezeReason };
      }
      return conflictCheck;
    }

    // Reject stale rollback (unseen epoch lower than highest already-accepted epoch)
    if (entry && header.epochNumber < entry.highestEpoch) {
      return {
        valid: false,
        code: "stale-rollback",
        reason: `Epoch ${header.epochNumber} is older than highest settled epoch ${entry.highestEpoch} for ${key}`
      };
    }

    const prevHeader = entry?.byEpoch.get(header.epochNumber - 1);
    const verified = verifySignedEpochHeader(header, {
      issuerDistributedId: key,
      genesisLeaf0Hex: this.genesisLeaf0Hex,
      issuerClassicalPublicKeyPem: expected?.issuerClassicalPublicKeyPem,
      issuerPqcPublicKeyHex: expected?.issuerPqcPublicKeyHex,
      prevHeader,
      now: expected?.now,
      maxAgeMs: expected?.maxAgeMs ?? this.maxAgeMs
    });
    if (!verified.valid) {
      return verified;
    }

    if (!entry) {
      entry = { frozen: false, byEpoch: new Map(), highestEpoch: 0 };
      this.peers.set(key, entry);
    }
    entry.byEpoch.set(header.epochNumber, header);
    if (header.epochNumber > entry.highestEpoch) {
      entry.highestEpoch = header.epochNumber;
    }
    this.saveToDisk();
    return verified;
  }

  private saveToDisk(): void {
    if (!this.persistPath) return;
    try {
      mkdirSync(dirname(this.persistPath), { recursive: true });
      const payload: PersistedPeerEpochState = {
        schema: "elysiumx2-dnis-epoch-store/1",
        genesisLeaf0Hex: this.genesisLeaf0Hex,
        peers: {}
      };
      for (const [k, v] of this.peers.entries()) {
        payload.peers[k] = {
          frozen: v.frozen,
          ...(v.freezeReason ? { freezeReason: v.freezeReason } : {}),
          headers: [...v.byEpoch.values()].sort((a, b) => a.epochNumber - b.epochNumber)
        };
      }
      const tmp = `${this.persistPath}.tmp-${process.pid}-${Date.now()}`;
      writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", { mode: 0o600 });
      renameSync(tmp, this.persistPath);
    } catch {
      // best-effort persistence
    }
  }

  private loadFromDisk(): void {
    if (!this.persistPath || !existsSync(this.persistPath)) return;
    try {
      const raw = JSON.parse(readFileSync(this.persistPath, "utf8")) as PersistedPeerEpochState;
      if (!raw || raw.schema !== "elysiumx2-dnis-epoch-store/1") return;
      if (String(raw.genesisLeaf0Hex ?? "").toLowerCase() !== this.genesisLeaf0Hex) return;
      for (const [peerId, state] of Object.entries(raw.peers ?? {})) {
        const sorted = [...(state.headers ?? [])].sort((a, b) => a.epochNumber - b.epochNumber);
        for (const h of sorted) {
          this.ingest(h, { issuerDistributedId: peerId });
        }
        if (state.frozen) {
          const cur: { frozen: boolean; freezeReason?: string; byEpoch: Map<number, SignedEpochHeader>; highestEpoch: number } = this.peers.get(this.peerKey(peerId)) ?? { frozen: true, byEpoch: new Map(), highestEpoch: 0 };
          cur.frozen = true;
          cur.freezeReason = state.freezeReason ?? "Previously frozen for equivocation";
          this.peers.set(this.peerKey(peerId), cur);
        }
      }
    } catch {
      // ignore corrupt disk cache; fresh sync will repopulate
    }
  }
}
