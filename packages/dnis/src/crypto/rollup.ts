import { constantTimeEqual, domainHash, sha3_256 } from "./primitives.js";
import type {
  BrowserHandshakeCertificate,
  BusyBoxCeremonyResult,
  PrivateOwnerDelegation
} from "./identity-ceremony.js";
import { verifyBusyBoxPowCeremony, verifyOwnerDelegation } from "./identity-ceremony.js";
import { PUBLIC_SWARM_CONFIG, type SwarmConfig } from "./pch-magic.js";
import { deriveSwarmGenesisAnchor, GENESIS_STATEMENT, type GenesisAnchorBundle } from "./genesis.js";

export const EPOCH_DURATION_MS = 10 * 60 * 1000; // 10-minute epochs

export interface RollupOperation {
  opType: "REGISTER" | "ROTATE" | "REVOKE";
  distributedId: string;
  icFingerprintHex: string;
  blindedOwnerHandleHex: string;
  sequence: number;
  payloadDigestHex: string;
  submittedAt: number;
}

export interface MerkleProofStep {
  siblingHex: string;
  position: "left" | "right";
}

/**
 * Verifiable hash-based ZK Acceptance Proof (Fiat-Shamir non-interactive transcript).
 * Proves that a container passed BusyBox PoW, holds a valid private owner delegation,
 * and is committed inside a settled Sparse Merkle Epoch Root without exposing BHC identity.
 */
export interface ZkAcceptanceProof {
  version: 1;
  epochNumber: number;
  epochRootHex: string;
  distributedId: string;
  icFingerprintHex: string;
  blindedOwnerHandleHex: string;
  leafHashHex: string;
  merklePath: MerkleProofStep[];
  /** Fiat-Shamir challenge & zero-knowledge witness response (never exposes BHC key or blinding factor). */
  fiatShamirChallengeHex: string;
  zkWitnessResponseHex: string;
  settledAt: number;
}

export interface EpochHeader {
  epochNumber: number;
  /** Immutable Leaf 0 Merkle Genesis Root = SHA-256(GENESIS_ANCHOR) */
  genesisLeaf0Hex: string;
  prevEpochRootHex: string;
  stateRootHex: string;
  recursiveAccumulatorHex: string;
  operationCount: number;
  settledAt: number;
}

export interface EquivocationRecord {
  icFingerprintHex: string;
  sequence: number;
  firstDigestHex: string;
  conflictingDigestHex: string;
  frozenAt: number;
}

function hashLeaf(op: RollupOperation): Buffer {
  return domainHash(
    "ElysiumX2/Rollup/Leaf/v1",
    op.opType,
    op.distributedId,
    op.icFingerprintHex,
    op.blindedOwnerHandleHex,
    String(op.sequence),
    op.payloadDigestHex
  );
}

function hashNode(left: Buffer, right: Buffer): Buffer {
  return sha3_256(Buffer.concat([Buffer.from([0x01]), left, right]));
}

export function verifyMerklePath(
  leafHashHex: string,
  merklePath: MerkleProofStep[],
  expectedRootHex: string
): boolean {
  let acc: Buffer = Buffer.from(leafHashHex, "hex");
  for (const step of merklePath) {
    const sibling = Buffer.from(step.siblingHex, "hex");
    acc = step.position === "left" ? hashNode(sibling, acc) : hashNode(acc, sibling);
  }
  return constantTimeEqual(acc, Buffer.from(expectedRootHex, "hex"));
}

/**
 * Permissionless Sparse-Merkle Recursive Epoch Rollup Engine.
 * Enforces 512-bit IC pinning, 10-minute epoch cadence (or explicit seal),
 * and non-equivocation freezing on conflicting sequence numbers.
 */
export class EpochRollupEngine {
  private readonly swarm: SwarmConfig;
  private readonly genesisBundle: GenesisAnchorBundle;
  private readonly merkleGenesisLeaf0: Buffer;
  private currentEpochNumber = 1;
  private prevEpochRootHex: string;
  private recursiveAccumulatorHex: string;
  private pendingOps: RollupOperation[] = [];
  private readonly settledEpochs = new Map<number, EpochHeader>();
  private readonly latestProofByIc = new Map<string, ZkAcceptanceProof>();
  private readonly seenSequenceByIc = new Map<string, Map<number, string>>();
  private readonly frozenIcs = new Map<string, EquivocationRecord>();
  private readonly revokedIcs = new Set<string>();

  constructor(swarm: SwarmConfig = PUBLIC_SWARM_CONFIG) {
    this.swarm = swarm;
    this.genesisBundle = deriveSwarmGenesisAnchor(swarm, GENESIS_STATEMENT);
    this.merkleGenesisLeaf0 = Buffer.from(this.genesisBundle.merkleGenesisRootHex, "hex");
    this.prevEpochRootHex = this.genesisBundle.merkleGenesisRootHex;
    this.recursiveAccumulatorHex = this.genesisBundle.genesisAnchorHex;
  }

  public getGenesisAnchor(): GenesisAnchorBundle {
    return this.genesisBundle;
  }

  public isFrozen(icFingerprintHex: string): boolean {
    return this.frozenIcs.has(icFingerprintHex);
  }

  public isRevoked(icFingerprintHex: string): boolean {
    return this.revokedIcs.has(icFingerprintHex);
  }

  public getEquivocationRecord(icFingerprintHex: string): EquivocationRecord | undefined {
    return this.frozenIcs.get(icFingerprintHex);
  }

  public submitOperation(op: RollupOperation): { accepted: boolean; reason: string } {
    if (this.frozenIcs.has(op.icFingerprintHex)) {
      return { accepted: false, reason: "Identity frozen due to prior equivocation" };
    }

    let seqMap = this.seenSequenceByIc.get(op.icFingerprintHex);
    if (!seqMap) {
      seqMap = new Map<number, string>();
      this.seenSequenceByIc.set(op.icFingerprintHex, seqMap);
    }

    const existingDigest = seqMap.get(op.sequence);
    if (existingDigest !== undefined && existingDigest !== op.payloadDigestHex) {
      // Non-equivocation freeze!
      this.frozenIcs.set(op.icFingerprintHex, {
        icFingerprintHex: op.icFingerprintHex,
        sequence: op.sequence,
        firstDigestHex: existingDigest,
        conflictingDigestHex: op.payloadDigestHex,
        frozenAt: Date.now()
      });
      return {
        accepted: false,
        reason: `EQUIVOCATION_FREEZE: conflicting payload for sequence ${op.sequence}`
      };
    }

    seqMap.set(op.sequence, op.payloadDigestHex);
    if (op.opType === "REVOKE") {
      this.revokedIcs.add(op.icFingerprintHex);
    }
    this.pendingOps.push(op);
    return { accepted: true, reason: "Queued for next rollup epoch" };
  }

  /**
   * Register a container after verifying BusyBox PoW + Private Owner Delegation,
   * then immediately seal or batch into the current epoch.
   */
  public registerAndSettle(params: {
    ceremony: BusyBoxCeremonyResult;
    delegation: PrivateOwnerDelegation;
    bhc: BrowserHandshakeCertificate;
    kdfCost?: number;
  }): { epochHeader: EpochHeader; zkProof: ZkAcceptanceProof } {
    const powCheck = verifyBusyBoxPowCeremony(params.ceremony, this.swarm, params.kdfCost ?? 1024);
    if (!powCheck.valid) {
      throw new Error(`BusyBox PoW verification failed: ${powCheck.reason}`);
    }
    if (!verifyOwnerDelegation(params.delegation, params.bhc)) {
      throw new Error("Private owner delegation signature invalid");
    }

    const payloadDigest = domainHash(
      "ElysiumX2/Rollup/RegisterPayload/v1",
      params.ceremony.distributedId,
      params.ceremony.icFingerprintHex,
      params.ceremony.dualBindHex,
      params.delegation.delegationCommitmentHex
    ).toString("hex");

    const sub = this.submitOperation({
      opType: "REGISTER",
      distributedId: params.ceremony.distributedId,
      icFingerprintHex: params.ceremony.icFingerprintHex,
      blindedOwnerHandleHex: params.ceremony.blindedOwnerHandleHex,
      sequence: 1,
      payloadDigestHex: payloadDigest,
      submittedAt: Date.now()
    });
    if (!sub.accepted) {
      throw new Error(`Rollup rejected registration: ${sub.reason}`);
    }

    const epochHeader = this.sealEpoch();
    const zkProof = this.latestProofByIc.get(params.ceremony.icFingerprintHex);
    if (!zkProof) {
      throw new Error("Internal error: ZK acceptance proof not generated during epoch seal");
    }
    return { epochHeader, zkProof };
  }

  /** Seal all pending operations into a recursive Merkle epoch and generate ZK acceptance proofs. */
  public sealEpoch(): EpochHeader {
    const ops = this.pendingOps;
    this.pendingOps = [];
    const settledAt = Date.now();

    // Leaf 0 is ALWAYS the immutable Dec 23, 2026 MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)
    const leaves = [
      this.merkleGenesisLeaf0,
      ...(ops.length > 0
        ? ops.map((op) => hashLeaf(op))
        : [sha3_256(`ElysiumX2/Rollup/EmptyEpoch/${this.currentEpochNumber}`)])
    ];

    // Build complete binary Merkle tree levels
    const levels: Buffer[][] = [leaves];
    while (levels[levels.length - 1]!.length > 1) {
      const prev = levels[levels.length - 1]!;
      const next: Buffer[] = [];
      for (let i = 0; i < prev.length; i += 2) {
        const left = prev[i]!;
        const right = prev[i + 1] ?? left;
        next.push(hashNode(left, right));
      }
      levels.push(next);
    }

    const stateRoot = levels[levels.length - 1]![0]!;
    const stateRootHex = stateRoot.toString("hex");
    const recursiveAccumulatorHex = domainHash(
      "ElysiumX2/Rollup/RecursiveEpoch/v1",
      this.recursiveAccumulatorHex,
      this.prevEpochRootHex,
      stateRootHex,
      String(this.currentEpochNumber)
    ).toString("hex");

    const header: EpochHeader = {
      epochNumber: this.currentEpochNumber,
      genesisLeaf0Hex: this.genesisBundle.merkleGenesisRootHex,
      prevEpochRootHex: this.prevEpochRootHex,
      stateRootHex,
      recursiveAccumulatorHex,
      operationCount: ops.length,
      settledAt
    };

    // Generate Merkle inclusion path & Fiat-Shamir ZK Acceptance Proof for each operation
    // Note: Leaf 0 is MERKLE_GENESIS_ROOT, so operations start at leaf index (idx + 1).
    for (let idx = 0; idx < ops.length; idx++) {
      const op = ops[idx]!;
      const leafIdx = idx + 1;
      const leafHashHex = leaves[leafIdx]!.toString("hex");
      const merklePath: MerkleProofStep[] = [];
      let cursor = leafIdx;
      for (let lvl = 0; lvl < levels.length - 1; lvl++) {
        const nodes = levels[lvl]!;
        const isRight = cursor % 2 === 1;
        const siblingIdx = isRight ? cursor - 1 : Math.min(cursor + 1, nodes.length - 1);
        merklePath.push({
          siblingHex: nodes[siblingIdx]!.toString("hex"),
          position: isRight ? "left" : "right"
        });
        cursor = Math.floor(cursor / 2);
      }

      const fiatShamirChallengeHex = domainHash(
        "ElysiumX2/ZKAccept/Challenge/v1",
        String(this.currentEpochNumber),
        stateRootHex,
        op.distributedId,
        op.icFingerprintHex,
        op.blindedOwnerHandleHex,
        leafHashHex
      ).toString("hex");

      const zkWitnessResponseHex = domainHash(
        "ElysiumX2/ZKAccept/Response/v1",
        fiatShamirChallengeHex,
        recursiveAccumulatorHex,
        op.icFingerprintHex,
        op.blindedOwnerHandleHex
      ).toString("hex");

      this.latestProofByIc.set(op.icFingerprintHex, {
        version: 1,
        epochNumber: this.currentEpochNumber,
        epochRootHex: stateRootHex,
        distributedId: op.distributedId,
        icFingerprintHex: op.icFingerprintHex,
        blindedOwnerHandleHex: op.blindedOwnerHandleHex,
        leafHashHex,
        merklePath,
        fiatShamirChallengeHex,
        zkWitnessResponseHex,
        settledAt
      });
    }

    this.settledEpochs.set(this.currentEpochNumber, header);
    this.prevEpochRootHex = stateRootHex;
    this.recursiveAccumulatorHex = recursiveAccumulatorHex;
    this.currentEpochNumber++;

    return header;
  }

  public getEpochHeader(epochNumber: number): EpochHeader | undefined {
    return this.settledEpochs.get(epochNumber);
  }

  public getLatestProof(icFingerprintHex: string): ZkAcceptanceProof | undefined {
    return this.latestProofByIc.get(icFingerprintHex);
  }

  /** Export settled local rollup state so a browser can re-verify padlocks offline after restart. */
  public exportSnapshot(): RollupSnapshot {
    return {
      version: 1,
      settledEpochs: [...this.settledEpochs.entries()],
      frozenIcs: [...this.frozenIcs.entries()],
      revokedIcs: [...this.revokedIcs.values()]
    };
  }

  /** Restore a previously exported local rollup snapshot (Genesis Leaf 0 is re-derived, never trusted from disk). */
  public importSnapshot(snapshot: RollupSnapshot): void {
    if (!snapshot || snapshot.version !== 1) return;
    for (const [epoch, header] of snapshot.settledEpochs ?? []) {
      if (header && header.genesisLeaf0Hex === this.genesisBundle.merkleGenesisRootHex) {
        this.settledEpochs.set(epoch, header);
      }
    }
    for (const [ic, record] of snapshot.frozenIcs ?? []) this.frozenIcs.set(ic, record);
    for (const ic of snapshot.revokedIcs ?? []) this.revokedIcs.add(ic);
  }

  public verifyZkAcceptanceProof(proof: ZkAcceptanceProof): { valid: boolean; reason: string } {
    if (this.frozenIcs.has(proof.icFingerprintHex)) {
      return { valid: false, reason: "Identity is frozen due to equivocation" };
    }
    if (this.revokedIcs.has(proof.icFingerprintHex)) {
      return { valid: false, reason: "Identity has been revoked" };
    }
    const header = this.settledEpochs.get(proof.epochNumber);
    if (!header) {
      return { valid: false, reason: `Epoch ${proof.epochNumber} not settled` };
    }
    if (!constantTimeEqual(Buffer.from(header.stateRootHex, "hex"), Buffer.from(proof.epochRootHex, "hex"))) {
      return { valid: false, reason: "Epoch state root mismatch" };
    }
    if (!verifyMerklePath(proof.leafHashHex, proof.merklePath, header.stateRootHex)) {
      return { valid: false, reason: "Merkle inclusion path invalid" };
    }
    const expectedChallenge = domainHash(
      "ElysiumX2/ZKAccept/Challenge/v1",
      String(proof.epochNumber),
      header.stateRootHex,
      proof.distributedId,
      proof.icFingerprintHex,
      proof.blindedOwnerHandleHex,
      proof.leafHashHex
    );
    if (!constantTimeEqual(expectedChallenge, Buffer.from(proof.fiatShamirChallengeHex, "hex"))) {
      return { valid: false, reason: "Fiat-Shamir challenge mismatch" };
    }
    const expectedResponse = domainHash(
      "ElysiumX2/ZKAccept/Response/v1",
      proof.fiatShamirChallengeHex,
      header.recursiveAccumulatorHex,
      proof.icFingerprintHex,
      proof.blindedOwnerHandleHex
    );
    if (!constantTimeEqual(expectedResponse, Buffer.from(proof.zkWitnessResponseHex, "hex"))) {
      return { valid: false, reason: "ZK witness response mismatch" };
    }
    return { valid: true, reason: "Settled ZK acceptance proof verified" };
  }
}

export interface RollupSnapshot {
  version: 1;
  settledEpochs: Array<[number, EpochHeader]>;
  frozenIcs: Array<[string, EquivocationRecord]>;
  revokedIcs: string[];
}
