import { domainHash, sha3_256 } from "../crypto/primitives.js";

export const GOSSIP_MESH_DEGREE = 6;
export const IRC_MAX_MESSAGES = 2000;
export const IRC_MAX_BYTES = 4 * 1024 * 1024; // 4 MiB
export const IRC_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const MAIL_RELAY_COUNT = 5;
export const MAIL_QUORUM_MIN = 3;

/** Rotating Bloom filter for duplicate gossip message suppression. */
export class RotatingBloomFilter {
  private current: Uint8Array;
  private previous: Uint8Array;
  private readonly bitCount: number;
  private insertsInCurrent = 0;
  private readonly rotateAfter: number;

  constructor(bitCount = 4096, rotateAfter = 1000) {
    this.bitCount = bitCount;
    this.rotateAfter = rotateAfter;
    this.current = new Uint8Array(Math.ceil(bitCount / 8));
    this.previous = new Uint8Array(Math.ceil(bitCount / 8));
  }

  private positions(item: string): [number, number, number] {
    const h = sha3_256(item);
    return [
      h.readUInt32BE(0) % this.bitCount,
      h.readUInt32BE(4) % this.bitCount,
      h.readUInt32BE(8) % this.bitCount
    ];
  }

  private hasIn(buf: Uint8Array, pos: [number, number, number]): boolean {
    return pos.every((p) => (buf[p >> 3]! & (1 << (p & 7))) !== 0);
  }

  public has(item: string): boolean {
    const pos = this.positions(item);
    return this.hasIn(this.current, pos) || this.hasIn(this.previous, pos);
  }

  public add(item: string): void {
    const pos = this.positions(item);
    for (const p of pos) {
      this.current[p >> 3] = this.current[p >> 3]! | (1 << (p & 7));
    }
    this.insertsInCurrent++;
    if (this.insertsInCurrent >= this.rotateAfter) {
      this.previous = this.current;
      this.current = new Uint8Array(Math.ceil(this.bitCount / 8));
      this.insertsInCurrent = 0;
    }
  }
}

export interface IrcGossipMessage {
  msgId: string;
  /** URI form: elysium-irc://<channel> */
  channelUri: string;
  senderDistributedId: string;
  body: string;
  timestampMs: number;
}

/**
 * Bounded elysium-irc:// channel ring buffer:
 * caps at 2,000 messages, 4 MiB total payload, and 7-day retention,
 * with Merkle digest anti-entropy catch-up for intermittent peers.
 */
export class ElysiumIrcRingBuffer {
  public readonly channelUri: string;
  private messages: IrcGossipMessage[] = [];
  private totalBytes = 0;
  private readonly bloom = new RotatingBloomFilter();

  constructor(channelName: string) {
    const clean = channelName.replace(/^elysium-irc:\/\//, "").replace(/^#/, "");
    this.channelUri = `elysium-irc://${clean}`;
  }

  public publish(
    senderDistributedId: string,
    body: string,
    timestampMs = Date.now()
  ): { accepted: boolean; message?: IrcGossipMessage } {
    const msgId = domainHash(
      "ElysiumX2/IRC/Msg/v1",
      this.channelUri,
      senderDistributedId,
      body,
      String(timestampMs)
    )
      .subarray(0, 16)
      .toString("hex");

    if (this.bloom.has(msgId)) {
      return { accepted: false };
    }
    this.bloom.add(msgId);

    const msg: IrcGossipMessage = {
      msgId,
      channelUri: this.channelUri,
      senderDistributedId,
      body,
      timestampMs
    };

    const msgSize = Buffer.byteLength(body, "utf8") + 128;
    this.messages.push(msg);
    this.totalBytes += msgSize;
    this.prune(timestampMs);
    return { accepted: true, message: msg };
  }

  public prune(nowMs = Date.now()): void {
    const cutoff = nowMs - IRC_MAX_AGE_MS;
    while (
      this.messages.length > 0 &&
      (this.messages.length > IRC_MAX_MESSAGES ||
        this.totalBytes > IRC_MAX_BYTES ||
        this.messages[0]!.timestampMs < cutoff)
    ) {
      const removed = this.messages.shift()!;
      this.totalBytes = Math.max(0, this.totalBytes - (Buffer.byteLength(removed.body, "utf8") + 128));
    }
  }

  public getMessages(): IrcGossipMessage[] {
    return [...this.messages];
  }

  public getAntiEntropyDigest(): string {
    const ids = this.messages.map((m) => m.msgId).sort();
    return sha3_256(ids.join("|")).toString("hex");
  }

  /** Compute missing message IDs for an intermittent peer rejoining the 6-peer mesh. */
  public diffMissingForPeer(peerKnownMsgIds: Set<string>): IrcGossipMessage[] {
    return this.messages.filter((m) => !peerKnownMsgIds.has(m.msgId));
  }
}

export interface SealedMailEnvelope {
  envelopeId: string;
  recipientDistributedId: string;
  senderDistributedId: string;
  ciphertextBase64: string;
  bondedRelays: string[];
  relayReceipts: string[];
  createdAt: number;
}

/**
 * 6-peer epidemic gossip mesh + sealed store-and-forward mail (5 bonded relays, 3-of-5 quorum).
 */
export class GossipMeshNode {
  public readonly nodeId: string;
  private readonly peers = new Set<string>();
  private readonly channels = new Map<string, ElysiumIrcRingBuffer>();
  private readonly mailSpool = new Map<string, SealedMailEnvelope>();

  constructor(nodeId: string) {
    this.nodeId = nodeId;
  }

  public addPeer(peerId: string): boolean {
    if (peerId === this.nodeId) return false;
    if (this.peers.size >= GOSSIP_MESH_DEGREE) return false;
    this.peers.add(peerId);
    return true;
  }

  public getPeers(): string[] {
    return [...this.peers];
  }

  public getOrCreateChannel(channelName: string): ElysiumIrcRingBuffer {
    const key = channelName.replace(/^elysium-irc:\/\//, "").replace(/^#/, "");
    let buf = this.channels.get(key);
    if (!buf) {
      buf = new ElysiumIrcRingBuffer(key);
      this.channels.set(key, buf);
    }
    return buf;
  }

  /** Enqueue sealed mail across 5 bonded relays and verify 3-of-5 quorum receipt. */
  public enqueueSealedMail(params: {
    senderDistributedId: string;
    recipientDistributedId: string;
    ciphertextBase64: string;
    bondedRelays: string[];
    acknowledgingRelays: string[];
  }): { accepted: boolean; quorumMet: boolean; envelope?: SealedMailEnvelope } {
    if (params.bondedRelays.length !== MAIL_RELAY_COUNT) {
      return { accepted: false, quorumMet: false };
    }
    const validAcks = params.acknowledgingRelays.filter((r) => params.bondedRelays.includes(r));
    const quorumMet = validAcks.length >= MAIL_QUORUM_MIN;
    if (!quorumMet) {
      return { accepted: false, quorumMet: false };
    }

    const createdAt = Date.now();
    const envelopeId = domainHash(
      "ElysiumX2/Mail/Envelope/v1",
      params.senderDistributedId,
      params.recipientDistributedId,
      params.ciphertextBase64,
      String(createdAt)
    )
      .subarray(0, 16)
      .toString("hex");

    const envelope: SealedMailEnvelope = {
      envelopeId,
      senderDistributedId: params.senderDistributedId,
      recipientDistributedId: params.recipientDistributedId,
      ciphertextBase64: params.ciphertextBase64,
      bondedRelays: [...params.bondedRelays],
      relayReceipts: validAcks,
      createdAt
    };
    this.mailSpool.set(envelopeId, envelope);
    return { accepted: true, quorumMet: true, envelope };
  }

  public drainMailFor(recipientDistributedId: string): SealedMailEnvelope[] {
    const delivered: SealedMailEnvelope[] = [];
    for (const [id, env] of this.mailSpool.entries()) {
      if (env.recipientDistributedId === recipientDistributedId) {
        delivered.push(env);
        this.mailSpool.delete(id);
      }
    }
    return delivered;
  }
}
