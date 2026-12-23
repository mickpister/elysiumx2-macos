import { createHash } from "node:crypto";
import {
  constantTimeEqual,
  domainHash,
  lp16,
  sha3_256,
  sha512,
  sha512Squared
} from "./primitives.js";

export const PCH_SEED = "ElysiumX2/DNIS/PCHMessageStart/v1";
export const PCH_GENESIS_STATEMENT =
  "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs";

export type DnisNamespace =
  | "dnis-web"
  | "dnis-mail"
  | "dnis-repo"
  | "elysium-irc"
  | "dnis-rollup"
  | "dnis-bridge"
  | "dnis-index"
  | "dnis-transport"
  | "dnis-gopher";

export const NAMESPACE_CODES: Record<DnisNamespace, number> = {
  "dnis-web": 0x01,
  "dnis-mail": 0x02,
  "dnis-repo": 0x03,
  "elysium-irc": 0x04,
  "dnis-rollup": 0x05,
  "dnis-bridge": 0x06,
  "dnis-index": 0x07,
  "dnis-transport": 0x08,
  "dnis-gopher": 0x09
};

export interface SwarmConfig {
  mode: "public" | "private";
  networkName: string;
  /** Optional private swarm admission key/PIN (empty string for public swarm). */
  admissionKey?: string;
}

export const PUBLIC_SWARM_CONFIG: SwarmConfig = {
  mode: "public",
  networkName: "elysiumx2-dnis-mainnet",
  admissionKey: ""
};

export type DualMatchCode =
  | "OK"
  | "NET_MAGIC_MISMATCH"
  | "NAME_MAGIC_MISMATCH"
  | "BOTH_MAGIC_MISMATCH"
  | "LITERAL_MAGIC_MISMATCH"
  | "DUAL_BIND_MISMATCH"
  | "FRAME_COMMITMENT_MISMATCH"
  | "IDENTITY_PIN_MISMATCH"
  | "CONFIG_DRIFT";

export interface DualMatchBundle {
  /** 32-byte (8x32-bit) network+namespace magic. */
  pchGlobal: Buffer;
  /** 32-byte (8x32-bit) SHA512² deterministic name magic. */
  pchName: Buffer;
  /** 32-byte literal ASCII representation (or 0xFF + SHA3-256[0..31] when >31 bytes). */
  pchLiteral: Buffer;
  /** 32-byte binding commitment across PCH_GLOBAL, PCH_NAME, PCH_LITERAL, and 512-bit IC. */
  dualBind: Buffer;
  /** 32-byte config digest for swarm mode + namespace + suite_id. */
  configDigest: Buffer;
  /** 8 uint32 words of PCH_GLOBAL for readable inspection/config display. */
  pchGlobalWords: number[];
  /** 8 uint32 words of PCH_NAME for readable inspection/config display. */
  pchNameWords: number[];
  /** 64-byte SHA-512(SHA-512(SHA-512(PCH_GLOBAL) || UTF8(GENESIS_STATEMENT))) anchor. */
  genesisAnchorHex: string;
  /** 32-byte SHA-256(GENESIS_ANCHOR) Merkle Leaf 0 root. */
  merkleGenesisRootHex: string;
}

export interface DnisDualFrame {
  version: number;
  namespace: DnisNamespace;
  suiteId: string;
  pchGlobal: Buffer;
  pchName: Buffer;
  pchLiteral: Buffer;
  dualBind: Buffer;
  icFingerprint: Buffer;
  configDigest: Buffer;
  nonce: Buffer;
  senderHint: Buffer;
  payload: Buffer;
  /** 64-byte SHA512² commitment over version + dual magics + header + payload. */
  frameCommitment: Buffer;
}

export interface DualMatchVerificationResult {
  ok: boolean;
  code: DualMatchCode;
  checks: {
    M1_pchGlobal: boolean;
    M2_pchName: boolean;
    M3_pchLiteral: boolean;
    M4_dualBind: boolean;
    M5_frameCommitment: boolean;
    M6_identityPin: boolean;
    M7_configDigest: boolean;
  };
  detail: string;
}

export function bufferToU32Words(buf: Buffer): number[] {
  if (buf.length !== 32) {
    throw new RangeError(`Expected 32-byte buffer for 8x32-bit words, got ${buf.length}`);
  }
  const words: number[] = [];
  for (let i = 0; i < 32; i += 4) {
    words.push(buf.readUInt32BE(i));
  }
  return words;
}

/**
 * Canonical distributed address format: <label>.<14-char-base58>
 * Pure distributed address network ID — no external top-level domain suffix.
 */
export function normalizeDistributedId(distributedId: string): string {
  const trimmed = distributedId.trim().toLowerCase();
  // Preserve case of the 14-char Base58 node ID segment while lowercasing the human label.
  const rawTrimmed = distributedId.trim();
  const dotIdx = rawTrimmed.indexOf(".");
  if (dotIdx <= 0 || dotIdx === rawTrimmed.length - 1) {
    throw new Error(`Invalid distributed address ID '${distributedId}'; expected '<label>.<14-char-base58>'`);
  }
  const label = rawTrimmed.slice(0, dotIdx).toLowerCase();
  const nodeIdB58 = rawTrimmed.slice(dotIdx + 1);
  if (!/^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$/.test(label)) {
    throw new Error(`Invalid distributed address label '${label}'`);
  }
  if (!/^[1-9A-HJ-NP-Za-km-z]{14}$/.test(nodeIdB58)) {
    throw new Error(`Invalid 14-char Base58 node ID '${nodeIdB58}' in '${trimmed}'`);
  }
  return `${label}.${nodeIdB58}`;
}

/** Compute 32-byte (8x32-bit) PCH_GLOBAL for (swarm, namespace). */
export function computePchGlobal(swarm: SwarmConfig, namespace: DnisNamespace): Buffer {
  const base = sha3_256(PCH_SEED);
  const pinHash = sha3_256(swarm.admissionKey ?? "");
  const networkId = sha3_256(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/network", "utf8"),
      lp16(swarm.networkName),
      pinHash
    ])
  ).subarray(0, 8);
  const nsTag = sha3_256(
    Buffer.concat([Buffer.from("ElysiumX2/DNIS/namespace", "utf8"), lp16(namespace)])
  ).subarray(0, 4);

  const out = Buffer.from(base);
  // XOR network_id into words 0..1 (bytes 0..7) and words 4..5 (bytes 16..23)
  for (let i = 0; i < 8; i++) {
    out[i] = out[i]! ^ networkId[i]!;
    out[16 + i] = out[16 + i]! ^ networkId[i]!;
  }
  // XOR ns_tag into word 2 (bytes 8..11) and word 7 (bytes 28..31)
  for (let i = 0; i < 4; i++) {
    out[8 + i] = out[8 + i]! ^ nsTag[i]!;
    out[28 + i] = out[28 + i]! ^ nsTag[i]!;
  }
  // Mix namespace code into byte 12 for explicit plane separation
  out[12] = out[12]! ^ NAMESPACE_CODES[namespace];
  return out;
}

/** Compute 32-byte (8x32-bit) PCH_NAME via SHA512² of canonical distributed ID. */
export function computePchName(distributedId: string): Buffer {
  const canonical = normalizeDistributedId(distributedId);
  return sha512Squared(
    Buffer.concat([Buffer.from("ElysiumX2/DNIS/PCHName/v1", "utf8"), lp16(canonical)])
  ).subarray(0, 32);
}

/** Compute 32-byte PCH_LITERAL: ASCII right-padded <= 31B, or 0xFF || SHA3-256[0..31] if > 31B. */
export function computePchLiteral(distributedId: string): Buffer {
  const canonical = normalizeDistributedId(distributedId);
  const ascii = Buffer.from(canonical, "ascii");
  if (ascii.length <= 31) {
    const out = Buffer.alloc(32, 0);
    ascii.copy(out, 0);
    out[31] = ascii.length;
    return out;
  }
  const digest = sha3_256(ascii);
  return Buffer.concat([Buffer.from([0xff]), digest.subarray(0, 31)]);
}

export function computeConfigDigest(
  swarm: SwarmConfig,
  namespace: DnisNamespace,
  suiteId: string
): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ConfigDigest/v1",
    swarm.mode,
    swarm.networkName,
    sha3_256(swarm.admissionKey ?? ""),
    namespace,
    suiteId
  );
}

/** Compute the complete dual-matched PCH bundle for a destination identity. */
export function computeDualMatchBundle(
  swarm: SwarmConfig,
  namespace: DnisNamespace,
  distributedId: string,
  icFingerprint: Buffer,
  suiteId = "0x0001-ed25519-mldsa65"
): DualMatchBundle {
  if (icFingerprint.length !== 64) {
    throw new RangeError(`Expected 64-byte (512-bit) IC fingerprint, got ${icFingerprint.length}`);
  }
  const pchGlobal = computePchGlobal(swarm, namespace);
  const pchName = computePchName(distributedId);
  const pchLiteral = computePchLiteral(distributedId);
  const configDigest = computeConfigDigest(swarm, namespace, suiteId);
  const dualBind = domainHash(
    "ElysiumX2/DNIS/DualBind/v1",
    pchGlobal,
    pchName,
    pchLiteral,
    icFingerprint
  );

  const h1 = sha512(pchGlobal);
  const genesisAnchor = sha512Squared(Buffer.concat([h1, Buffer.from(PCH_GENESIS_STATEMENT, "utf8")]));
  const merkleGenesisRoot = createHash("sha256").update(genesisAnchor).digest();

  return {
    pchGlobal,
    pchName,
    pchLiteral,
    dualBind,
    configDigest,
    pchGlobalWords: bufferToU32Words(pchGlobal),
    pchNameWords: bufferToU32Words(pchName),
    genesisAnchorHex: genesisAnchor.toString("hex"),
    merkleGenesisRootHex: merkleGenesisRoot.toString("hex")
  };
}

export function computeFrameCommitment(frame: Omit<DnisDualFrame, "frameCommitment">): Buffer {
  const versionBuf = Buffer.from([frame.version]);
  return sha512Squared(
    Buffer.concat([
      Buffer.from("ElysiumX2/DNIS/FrameCommit/v1", "utf8"),
      versionBuf,
      lp16(frame.namespace),
      lp16(frame.suiteId),
      frame.pchGlobal,
      frame.pchName,
      frame.pchLiteral,
      frame.dualBind,
      frame.icFingerprint,
      frame.configDigest,
      frame.nonce,
      frame.senderHint,
      lp16(frame.payload)
    ])
  );
}

export function buildDualMatchFrame(params: {
  swarm: SwarmConfig;
  namespace: DnisNamespace;
  distributedId: string;
  icFingerprint: Buffer;
  suiteId?: string;
  nonce: Buffer;
  senderHint: Buffer;
  payload: Buffer;
}): DnisDualFrame {
  const suiteId = params.suiteId ?? "0x0001-ed25519-mldsa65";
  const bundle = computeDualMatchBundle(
    params.swarm,
    params.namespace,
    params.distributedId,
    params.icFingerprint,
    suiteId
  );
  const base: Omit<DnisDualFrame, "frameCommitment"> = {
    version: 1,
    namespace: params.namespace,
    suiteId,
    pchGlobal: bundle.pchGlobal,
    pchName: bundle.pchName,
    pchLiteral: bundle.pchLiteral,
    dualBind: bundle.dualBind,
    icFingerprint: Buffer.from(params.icFingerprint),
    configDigest: bundle.configDigest,
    nonce: Buffer.from(params.nonce),
    senderHint: Buffer.from(params.senderHint),
    payload: Buffer.from(params.payload)
  };
  return {
    ...base,
    frameCommitment: computeFrameCommitment(base)
  };
}

/**
 * Constant-time M1-M7 exact byte verification.
 * Evaluates ALL 7 checks without short-circuiting so timing leaks are prevented,
 * then fails closed with a named diagnostic code on any single-bit mismatch.
 */
export function verifyDualMatchFrame(
  frame: DnisDualFrame,
  expected: {
    swarm: SwarmConfig;
    namespace: DnisNamespace;
    distributedId: string;
    icFingerprint: Buffer;
    suiteId?: string;
  }
): DualMatchVerificationResult {
  const suiteId = expected.suiteId ?? "0x0001-ed25519-mldsa65";
  const bundle = computeDualMatchBundle(
    expected.swarm,
    expected.namespace,
    expected.distributedId,
    expected.icFingerprint,
    suiteId
  );

  const M1_pchGlobal = constantTimeEqual(frame.pchGlobal, bundle.pchGlobal);
  const M2_pchName = constantTimeEqual(frame.pchName, bundle.pchName);
  const M3_pchLiteral = constantTimeEqual(frame.pchLiteral, bundle.pchLiteral);
  const M4_dualBind = constantTimeEqual(frame.dualBind, bundle.dualBind);
  const expectedCommit = computeFrameCommitment(frame);
  const M5_frameCommitment = constantTimeEqual(frame.frameCommitment, expectedCommit);
  const M6_identityPin = constantTimeEqual(frame.icFingerprint, expected.icFingerprint);
  const M7_configDigest =
    constantTimeEqual(frame.configDigest, bundle.configDigest) &&
    frame.namespace === expected.namespace &&
    frame.suiteId === suiteId &&
    frame.version === 1;

  const checks = {
    M1_pchGlobal,
    M2_pchName,
    M3_pchLiteral,
    M4_dualBind,
    M5_frameCommitment,
    M6_identityPin,
    M7_configDigest
  };

  let code: DualMatchCode = "OK";
  let detail = "All M1-M7 dual-matched PCH checks passed";

  if (!M1_pchGlobal && !M2_pchName) {
    code = "BOTH_MAGIC_MISMATCH";
    detail = "Both PCH_GLOBAL and PCH_NAME failed constant-time byte match";
  } else if (!M1_pchGlobal) {
    code = "NET_MAGIC_MISMATCH";
    detail = "PCH_GLOBAL network/namespace magic mismatch";
  } else if (!M2_pchName) {
    code = "NAME_MAGIC_MISMATCH";
    detail = "PCH_NAME deterministic distributed-ID magic mismatch";
  } else if (!M3_pchLiteral) {
    code = "LITERAL_MAGIC_MISMATCH";
    detail = "PCH_LITERAL exact 32-byte literal binding mismatch";
  } else if (!M6_identityPin) {
    code = "IDENTITY_PIN_MISMATCH";
    detail = "512-bit IC_container identity pin mismatch";
  } else if (!M4_dualBind) {
    code = "DUAL_BIND_MISMATCH";
    detail = "DUAL_BIND commitment mismatch across PCH_GLOBAL/PCH_NAME/PCH_LITERAL/IC";
  } else if (!M7_configDigest) {
    code = "CONFIG_DRIFT";
    detail = "Swarm mode, namespace, version, or suite_id config drift detected";
  } else if (!M5_frameCommitment) {
    code = "FRAME_COMMITMENT_MISMATCH";
    detail = "64-byte SHA512² frame_commitment verification failed";
  }

  return {
    ok: code === "OK",
    code,
    checks,
    detail
  };
}
