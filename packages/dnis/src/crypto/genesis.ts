import { createHash } from "node:crypto";
import { constantTimeEqual, sha512, sha512Squared } from "./primitives.js";
import { computePchGlobal, PUBLIC_SWARM_CONFIG, type SwarmConfig } from "./pch-magic.js";

/**
 * Exact frozen anti-backdating Genesis headline statement (Dec 23, 2026).
 * Proves the ElysiumX² DNIS network could not have been pre-mined prior to this date.
 */
export const GENESIS_STATEMENT =
  "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs";

export interface GenesisAnchorBundle {
  statement: string;
  pchGlobalHex: string;
  /** H1 = SHA-512(PCH_GLOBAL_BYTES) (64 bytes) */
  h1Hex: string;
  /** GENESIS_ANCHOR = SHA-512(SHA-512(H1 || UTF8(GENESIS_STATEMENT))) (64 bytes) */
  genesisAnchorHex: string;
  /** MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR) (32 bytes, Leaf 0 of DNIS rollup) */
  merkleGenesisRootHex: string;
}

export interface GenesisVerificationResult {
  valid: boolean;
  reason: string;
  expectedGenesisAnchorHex: string;
  expectedMerkleGenesisRootHex: string;
}

/**
 * Deterministically derives the immutable anti-backdating Genesis Anchor and Leaf 0 Merkle root.
 * Works identically offline with zero persistent network nodes and zero peers online.
 *
 * Formula:
 *   H1                  = SHA-512(PCH_GLOBAL_BYTES)                                  (64 bytes)
 *   GENESIS_ANCHOR      = SHA-512(SHA-512(H1 || UTF8(GENESIS_STATEMENT)))            (64 bytes)
 *   MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)                                    (32 bytes)
 */
export function deriveGenesisAnchor(
  pchGlobal: Buffer | Uint8Array,
  statement: string = GENESIS_STATEMENT
): GenesisAnchorBundle {
  const pchBuf = Buffer.from(pchGlobal);
  if (pchBuf.length !== 32) {
    throw new RangeError(`Expected 32-byte PCH_GLOBAL for Genesis Anchor, got ${pchBuf.length}`);
  }
  const h1 = sha512(pchBuf);
  const statementUtf8 = Buffer.from(statement, "utf8");
  const genesisAnchor = sha512Squared(Buffer.concat([h1, statementUtf8]));
  const merkleGenesisRoot = createHash("sha256").update(genesisAnchor).digest();

  return {
    statement,
    pchGlobalHex: pchBuf.toString("hex"),
    h1Hex: h1.toString("hex"),
    genesisAnchorHex: genesisAnchor.toString("hex"),
    merkleGenesisRootHex: merkleGenesisRoot.toString("hex")
  };
}

/** Derive Genesis Anchor directly for a given SwarmConfig (using dnis-rollup PCH_GLOBAL). */
export function deriveSwarmGenesisAnchor(
  swarm: SwarmConfig = PUBLIC_SWARM_CONFIG,
  statement: string = GENESIS_STATEMENT
): GenesisAnchorBundle {
  const pchGlobal = computePchGlobal(swarm, "dnis-rollup");
  return deriveGenesisAnchor(pchGlobal, statement);
}

/**
 * Constant-time offline verification of a presented GENESIS_ANCHOR and optional MERKLE_GENESIS_ROOT.
 * Fails closed on any single-bit tamper in PCH_GLOBAL, GENESIS_STATEMENT, or presented hashes.
 */
export function verifyGenesisAnchor(params: {
  pchGlobal: Buffer | Uint8Array;
  presentedGenesisAnchorHex: string;
  presentedMerkleGenesisRootHex?: string;
  statement?: string;
}): GenesisVerificationResult {
  const derived = deriveGenesisAnchor(params.pchGlobal, params.statement ?? GENESIS_STATEMENT);
  const expectedAnchor = Buffer.from(derived.genesisAnchorHex, "hex");
  const expectedRoot = Buffer.from(derived.merkleGenesisRootHex, "hex");

  let presentedAnchor: Buffer;
  try {
    presentedAnchor = Buffer.from(params.presentedGenesisAnchorHex, "hex");
  } catch {
    return {
      valid: false,
      reason: "Malformed genesisAnchorHex",
      expectedGenesisAnchorHex: derived.genesisAnchorHex,
      expectedMerkleGenesisRootHex: derived.merkleGenesisRootHex
    };
  }

  const anchorOk = constantTimeEqual(presentedAnchor, expectedAnchor);
  let rootOk = true;
  if (params.presentedMerkleGenesisRootHex !== undefined) {
    const presentedRoot = Buffer.from(params.presentedMerkleGenesisRootHex, "hex");
    rootOk = constantTimeEqual(presentedRoot, expectedRoot);
  }

  if (!anchorOk) {
    return {
      valid: false,
      reason: "GENESIS_ANCHOR_MISMATCH: single-bit or statement/PCH_GLOBAL tamper detected",
      expectedGenesisAnchorHex: derived.genesisAnchorHex,
      expectedMerkleGenesisRootHex: derived.merkleGenesisRootHex
    };
  }
  if (!rootOk) {
    return {
      valid: false,
      reason: "MERKLE_GENESIS_ROOT_MISMATCH: Leaf 0 root does not match SHA-256(GENESIS_ANCHOR)",
      expectedGenesisAnchorHex: derived.genesisAnchorHex,
      expectedMerkleGenesisRootHex: derived.merkleGenesisRootHex
    };
  }

  return {
    valid: true,
    reason: "Immutable Dec 23, 2026 Genesis Anchor verified offline (zero persistent nodes required)",
    expectedGenesisAnchorHex: derived.genesisAnchorHex,
    expectedMerkleGenesisRootHex: derived.merkleGenesisRootHex
  };
}

/** Canonical public-swarm Genesis constants computed once at module load. */
const CANONICAL_GENESIS = deriveSwarmGenesisAnchor(PUBLIC_SWARM_CONFIG, GENESIS_STATEMENT);

export const GENESIS_ANCHOR_HEX = CANONICAL_GENESIS.genesisAnchorHex;
export const MERKLE_GENESIS_ROOT_HEX = CANONICAL_GENESIS.merkleGenesisRootHex;
