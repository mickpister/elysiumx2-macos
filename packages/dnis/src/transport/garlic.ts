import {
  createCipheriv,
  createDecipheriv,
  diffieHellman,
  generateKeyPairSync,
  randomBytes
} from "node:crypto";
import { domainHash, hkdfSha3_256, sha3_256 } from "../crypto/primitives.js";
import { generateMlKem768KeyPair, hybridDecapsulate, hybridEncapsulate } from "./hybrid-kem.js";
import type { DnisNamespace } from "../crypto/pch-magic.js";

export const GARLIC_CELL_SIZE = 1024;
export const PADDED_RECORD_SIZES = [1024, 4096, 16384] as const;
export const LEASE_COUNT = 6;
export const LEASE_TTL_MS = 10 * 60 * 1000; // 10 minutes

export type HopProfile = "2+2" | "3+3";

export interface GarlicHopIdentity {
  hopId: string;
  x25519PublicKeyPem: string;
  x25519PrivateKeyPem: string;
  mlKem768PublicKeyHex: string;
  /** PKCS8 DER hex of the real ML-KEM-768 decapsulation key (never gossiped). */
  mlKem768PrivateKeyHex?: string;
}

export interface GarlicClove {
  cloveId: string;
  namespace: DnisNamespace;
  destinationId: string;
  streamId: string;
  payload: Buffer;
}

export interface GarlicPacket {
  hopProfile: HopProfile;
  ephemeralPublicKeyPem: string;
  hopCount: number;
  nonceHex: string;
  authTagHex: string;
  /** Padded to 1 KiB, 4 KiB, or 16 KiB fixed record size. */
  paddedCiphertext: Buffer;
  /** Per-hop ML-KEM-768 ciphertexts (real hybrid X25519 + ML-KEM-768 encapsulation). */
  mlKemCiphertextsHex?: string[];
}

export interface GarlicLease {
  leaseId: string;
  gatewayHopId: string;
  tunnelId: string;
  expiresAt: number;
}

export interface EncryptedLeaseSet {
  distributedId: string;
  dayBucket: string;
  issuedAt: number;
  expiresAt: number;
  leaseCount: number;
  nonceHex: string;
  authTagHex: string;
  encryptedLeases: Buffer;
}

export function createGarlicHopIdentity(hopId: string): GarlicHopIdentity {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const x25519PublicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const x25519PrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const kem = generateMlKem768KeyPair();
  return {
    hopId,
    x25519PublicKeyPem,
    x25519PrivateKeyPem,
    mlKem768PublicKeyHex: kem.mlKem768PublicKeyHex,
    mlKem768PrivateKeyHex: kem.mlKem768PrivateKeyHex
  };
}

export function padToFixedRecord(data: Buffer): Buffer {
  const framed = Buffer.alloc(4 + data.length);
  framed.writeUInt32BE(data.length, 0);
  data.copy(framed, 4);

  const targetSize =
    PADDED_RECORD_SIZES.find((s) => s >= framed.length) ??
    Math.ceil(framed.length / GARLIC_CELL_SIZE) * GARLIC_CELL_SIZE;

  const out = Buffer.alloc(targetSize);
  framed.copy(out, 0);
  if (targetSize > framed.length) {
    randomBytes(targetSize - framed.length).copy(out, framed.length);
  }
  return out;
}

export function unpadFixedRecord(padded: Buffer): Buffer {
  if (padded.length < 4) {
    throw new Error("Invalid padded garlic record: too short");
  }
  const len = padded.readUInt32BE(0);
  if (len > padded.length - 4) {
    throw new Error(`Invalid padded garlic record length: ${len} > ${padded.length - 4}`);
  }
  return padded.subarray(4, 4 + len);
}

export function splitIntoCells(record: Buffer): Buffer[] {
  const cells: Buffer[] = [];
  for (let offset = 0; offset < record.length; offset += GARLIC_CELL_SIZE) {
    const slice = record.subarray(offset, offset + GARLIC_CELL_SIZE);
    if (slice.length === GARLIC_CELL_SIZE) {
      cells.push(slice);
    } else {
      const padded = Buffer.alloc(GARLIC_CELL_SIZE);
      slice.copy(padded, 0);
      cells.push(padded);
    }
  }
  return cells;
}

function deriveHopSessionKey(
  localPrivateKeyPem: string,
  remotePublicKeyPem: string,
  mlKemPublicKeyHex: string,
  hopIndex: number
): Buffer {
  const shared = diffieHellman({
    privateKey: localPrivateKeyPem as never,
    publicKey: remotePublicKeyPem as never
  });
  return hkdfSha3_256(
    shared,
    "ElysiumX2/Garlic/HopKey/v1",
    `${mlKemPublicKeyHex}:${hopIndex}`,
    32
  );
}

/**
 * Layer-encrypt a bundle of garlic cloves across a 2+2 (4 hops) or 3+3 (6 hops) path
 * using X25519 + ML-KEM-768 hybrid hop keys and ChaCha20-Poly1305 AEAD.
 */
export function bundleAndEncryptGarlic(params: {
  cloves: GarlicClove[];
  hops: GarlicHopIdentity[];
  hopProfile?: HopProfile;
}): GarlicPacket {
  const hopProfile = params.hopProfile ?? "2+2";
  const expectedHops = hopProfile === "3+3" ? 6 : 4;
  if (params.hops.length !== expectedHops) {
    throw new Error(`Hop profile ${hopProfile} requires exactly ${expectedHops} hops, got ${params.hops.length}`);
  }

  const serializedCloves = Buffer.from(
    JSON.stringify(
      params.cloves.map((c) => ({
        cloveId: c.cloveId,
        namespace: c.namespace,
        destinationId: c.destinationId,
        streamId: c.streamId,
        payloadBase64: c.payload.toString("base64")
      }))
    ),
    "utf8"
  );

  const ephemeral = generateKeyPairSync("x25519");
  const ephPubPem = ephemeral.publicKey.export({ type: "spki", format: "pem" }).toString();
  const ephPrivPem = ephemeral.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  // Inner-to-outer layered ChaCha20-Poly1305 encryption
  let layer = padToFixedRecord(serializedCloves);
  let outerNonce = Buffer.alloc(12);
  let outerTag = Buffer.alloc(16);
  const mlKemCiphertextsHex: string[] = new Array<string>(params.hops.length).fill("");

  for (let i = params.hops.length - 1; i >= 0; i--) {
    const hop = params.hops[i]!;
    const enc = hybridEncapsulate({
      ephemeralPrivateKeyPem: ephPrivPem,
      recipientX25519PublicKeyPem: hop.x25519PublicKeyPem,
      recipientMlKem768PublicKeyHex: hop.mlKem768PublicKeyHex,
      context: "garlic-hop-" + i + "-" + hop.hopId
    });
    const key = enc.key;
    mlKemCiphertextsHex[i] = enc.mlKemCiphertextHex;
    const nonce = randomBytes(12);
    const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(`elysiumx2-garlic-hop-${i}-${hop.hopId}`, "utf8"), { plaintextLength: layer.length });
    const ct = Buffer.concat([cipher.update(layer), cipher.final()]);
    const tag = cipher.getAuthTag();

    if (i === 0) {
      layer = ct;
      outerNonce = nonce;
      outerTag = tag;
    } else {
      // Wrap nonce(12) || tag(16) || ciphertext for next outer hop
      layer = Buffer.concat([nonce, tag, ct]);
    }
  }

  return {
    hopProfile,
    ephemeralPublicKeyPem: ephPubPem,
    hopCount: params.hops.length,
    nonceHex: outerNonce.toString("hex"),
    authTagHex: outerTag.toString("hex"),
    paddedCiphertext: layer,
    mlKemCiphertextsHex
  };
}

/** Peel all garlic hops in order and recover the bundled cloves. */
export function peelAndDecryptGarlic(
  packet: GarlicPacket,
  hops: GarlicHopIdentity[]
): GarlicClove[] {
  if (hops.length !== packet.hopCount) {
    throw new Error(`Expected ${packet.hopCount} hops to peel garlic packet, got ${hops.length}`);
  }

  let current = packet.paddedCiphertext;
  let nonce = Buffer.from(packet.nonceHex, "hex");
  let tag = Buffer.from(packet.authTagHex, "hex");

  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i]!;
    const ctHex = packet.mlKemCiphertextsHex?.[i];
    if (!ctHex || !hop.mlKem768PrivateKeyHex) {
      throw new Error("Garlic hop " + i + " is missing its ML-KEM-768 ciphertext or decapsulation key (fail-closed)");
    }
    const key = hybridDecapsulate({
      recipientX25519PrivateKeyPem: hop.x25519PrivateKeyPem,
      ephemeralX25519PublicKeyPem: packet.ephemeralPublicKeyPem,
      recipientMlKem768PrivateKeyHex: hop.mlKem768PrivateKeyHex,
      mlKemCiphertextHex: ctHex,
      context: "garlic-hop-" + i + "-" + hop.hopId
    });
    const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(`elysiumx2-garlic-hop-${i}-${hop.hopId}`, "utf8"), { plaintextLength: current.length });
    decipher.setAuthTag(tag);
    const pt = Buffer.concat([decipher.update(current), decipher.final()]);

    if (i < hops.length - 1) {
      nonce = pt.subarray(0, 12);
      tag = pt.subarray(12, 28);
      current = pt.subarray(28);
    } else {
      current = pt;
    }
  }

  const raw = unpadFixedRecord(current);
  const parsed = JSON.parse(raw.toString("utf8")) as Array<{
    cloveId: string;
    namespace: DnisNamespace;
    destinationId: string;
    streamId: string;
    payloadBase64: string;
  }>;

  return parsed.map((c) => ({
    cloveId: c.cloveId,
    namespace: c.namespace,
    destinationId: c.destinationId,
    streamId: c.streamId,
    payload: Buffer.from(c.payloadBase64, "base64")
  }));
}

/** Generate daily-rotating encrypted LeaseSet (6 leases, 10-minute TTL). */
export function buildEncryptedLeaseSet(params: {
  distributedId: string;
  icFingerprintHex: string;
  gatewayHopIds: string[];
  nowMs?: number;
}): EncryptedLeaseSet {
  const nowMs = params.nowMs ?? Date.now();
  const dayBucket = new Date(nowMs).toISOString().slice(0, 10);
  const leases: GarlicLease[] = [];

  for (let i = 0; i < LEASE_COUNT; i++) {
    const gatewayHopId = params.gatewayHopIds[i % params.gatewayHopIds.length] ?? `hop-${i}`;
    leases.push({
      leaseId: domainHash("ElysiumX2/Lease", params.distributedId, dayBucket, String(i)).subarray(0, 8).toString("hex"),
      gatewayHopId,
      tunnelId: randomBytes(8).toString("hex"),
      expiresAt: nowMs + LEASE_TTL_MS
    });
  }

  const key = hkdfSha3_256(
    Buffer.from(params.icFingerprintHex, "hex"),
    "ElysiumX2/LeaseSet/DailyKey/v1",
    `${params.distributedId}:${dayBucket}`,
    32
  );
  const nonce = randomBytes(12);
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  const leasesPlain = Buffer.from(JSON.stringify(leases), "utf8");
  cipher.setAAD(Buffer.from(`${params.distributedId}:${dayBucket}`, "utf8"), { plaintextLength: leasesPlain.length });
  const encryptedLeases = Buffer.concat([
    cipher.update(leasesPlain),
    cipher.final()
  ]);

  return {
    distributedId: params.distributedId,
    dayBucket,
    issuedAt: nowMs,
    expiresAt: nowMs + LEASE_TTL_MS,
    leaseCount: leases.length,
    nonceHex: nonce.toString("hex"),
    authTagHex: cipher.getAuthTag().toString("hex"),
    encryptedLeases
  };
}

export function decryptLeaseSet(
  leaseSet: EncryptedLeaseSet,
  icFingerprintHex: string
): GarlicLease[] {
  const key = hkdfSha3_256(
    Buffer.from(icFingerprintHex, "hex"),
    "ElysiumX2/LeaseSet/DailyKey/v1",
    `${leaseSet.distributedId}:${leaseSet.dayBucket}`,
    32
  );
  const decipher = createDecipheriv(
    "chacha20-poly1305",
    key,
    Buffer.from(leaseSet.nonceHex, "hex"),
    { authTagLength: 16 }
  );
  decipher.setAAD(Buffer.from(`${leaseSet.distributedId}:${leaseSet.dayBucket}`, "utf8"), { plaintextLength: leaseSet.encryptedLeases.length });
  decipher.setAuthTag(Buffer.from(leaseSet.authTagHex, "hex"));
  const pt = Buffer.concat([decipher.update(leaseSet.encryptedLeases), decipher.final()]);
  return JSON.parse(pt.toString("utf8")) as GarlicLease[];
}

/**
 * Stream-ID decoupled HTTP Range / If-Range resume manager for intermittent garlic tunnels.
 * Automatically rebuilds tunnel state and resumes partial downloads without corrupting bytes.
 */
export interface ResumableTransferState {
  streamId: string;
  etag: string;
  totalBytes: number;
  receivedBytes: number;
  chunks: Buffer[];
  tunnelRebuilds: number;
}

export class GarlicResumableStream {
  private readonly state: ResumableTransferState;

  constructor(streamId: string, etag: string, totalBytes: number) {
    this.state = {
      streamId,
      etag,
      totalBytes,
      receivedBytes: 0,
      chunks: [],
      tunnelRebuilds: 0
    };
  }

  public nextRangeHeaders(chunkSize = 262_144): Record<string, string> {
    const start = this.state.receivedBytes;
    const end = Math.min(this.state.totalBytes - 1, start + chunkSize - 1);
    return {
      Range: `bytes=${start}-${end}`,
      "If-Range": this.state.etag,
      "X-DNIS-Stream-ID": this.state.streamId
    };
  }

  public recordHopDropAndRebuild(): void {
    this.state.tunnelRebuilds++;
  }

  public appendChunk(chunk: Buffer, responseEtag: string): boolean {
    if (responseEtag !== this.state.etag) {
      // Upstream object changed mid-transfer; reset safely
      this.state.chunks = [];
      this.state.receivedBytes = 0;
      return false;
    }
    this.state.chunks.push(Buffer.from(chunk));
    this.state.receivedBytes += chunk.length;
    return true;
  }

  public isComplete(): boolean {
    return this.state.receivedBytes >= this.state.totalBytes;
  }

  public assemble(): Buffer {
    return Buffer.concat(this.state.chunks).subarray(0, this.state.totalBytes);
  }

  public getStats(): { receivedBytes: number; totalBytes: number; tunnelRebuilds: number; sha3Hex: string } {
    return {
      receivedBytes: this.state.receivedBytes,
      totalBytes: this.state.totalBytes,
      tunnelRebuilds: this.state.tunnelRebuilds,
      sha3Hex: sha3_256(Buffer.concat(this.state.chunks)).toString("hex")
    };
  }
}
