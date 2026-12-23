import dgram from "node:dgram";
import { aRecords, decodeMessage, encodeQuery, type DnsMessage } from "./packet.js";
import { PUBLIC_RESOLVERS, type DnsMode, type PublicResolver } from "./resolvers.js";

export interface ResolverResult {
  resolver: PublicResolver;
  ok: boolean;
  addresses: string[];
  latencyMs: number;
  transport: "udp" | "doh" | "sinkhole" | "mock";
  error?: string;
  rcode?: number;
}

export interface DnsLookupResult {
  hostname: string;
  mode: DnsMode;
  addresses: string[];
  chosen: string | null;
  consensus: boolean;
  sinkholed: boolean;
  results: ResolverResult[];
  note: string;
}

export interface DnsTransport {
  queryUdp(ip: string, packet: Buffer, timeoutMs: number): Promise<Buffer>;
  queryDoh(url: string, packet: Buffer, timeoutMs: number): Promise<Buffer>;
}

export interface DnsEngineOptions {
  resolvers?: PublicResolver[];
  mode?: DnsMode;
  timeoutMs?: number;
  transport?: DnsTransport;
  sinkhole?: (hostname: string) => boolean;
}

const NOTE =
  "Public DNS resolvers resolve domain names to IP addresses and may filter ad or tracker domains. The embedded ElysiumX² engine performs web and directory search.";

export class DnsEngine {
  readonly resolvers: PublicResolver[];
  mode: DnsMode;
  timeoutMs: number;
  private transport: DnsTransport;
  private sinkhole?: (hostname: string) => boolean;
  readonly health = new Map<string, { ok: number; fail: number; lastLatencyMs: number }>();
  private dohRotationCursor = 0;
  private lastRotatedResolver: PublicResolver | null = null;

  constructor(opts: DnsEngineOptions = {}) {
    this.resolvers = opts.resolvers || PUBLIC_RESOLVERS;
    this.mode = opts.mode || "race";
    this.timeoutMs = opts.timeoutMs ?? 1800;
    this.transport = opts.transport || defaultTransport;
    this.sinkhole = opts.sinkhole;
  }

  setMode(mode: DnsMode): void {
    this.mode = mode;
  }

  /**
   * Per-search DoH resolver rotation across the 15 built-in public DNS resolvers.
   * Returns the next DoH-capable resolver in round-robin order so no single DNS server
   * sees a continuous sequence of search queries.
   */
  nextSearchResolver(): PublicResolver {
    const dohPool = this.resolvers.filter((r) => Boolean(r.doh && r.doh.startsWith("https://")));
    const pool = dohPool.length ? dohPool : this.resolvers;
    const chosen = pool[this.dohRotationCursor % pool.length];
    this.dohRotationCursor = (this.dohRotationCursor + 1) % pool.length;
    this.lastRotatedResolver = chosen;
    return chosen;
  }

  currentSearchResolver(): PublicResolver | null {
    return this.lastRotatedResolver;
  }

  async lookup(hostname: string, mode = this.mode): Promise<DnsLookupResult> {
    const host = hostname.replace(/\.$/, "").toLowerCase();
    if (this.sinkhole?.(host)) {
      return {
        hostname: host,
        mode,
        addresses: ["0.0.0.0"],
        chosen: "0.0.0.0",
        consensus: true,
        sinkholed: true,
        results: [],
        note: NOTE,
      };
    }
    const packet = encodeQuery(host);
    const results = await Promise.all(this.resolvers.map((r) => this.queryOne(r, packet)));
    for (const r of results) {
      const h = this.health.get(r.resolver.id) || { ok: 0, fail: 0, lastLatencyMs: 0 };
      if (r.ok) h.ok++;
      else h.fail++;
      h.lastLatencyMs = r.latencyMs;
      this.health.set(r.resolver.id, h);
    }
    const valid = results.filter((r) => r.ok && r.addresses.length);
    let addresses: string[] = [];
    let chosen: string | null = null;
    let consensus = false;
    if (mode === "race") {
      const fastest = [...valid].sort((a, b) => a.latencyMs - b.latencyMs)[0];
      addresses = fastest?.addresses || [];
      chosen = addresses[0] || null;
    } else if (mode === "consensus") {
      const votes = tally(valid);
      const winner = [...votes.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
      const majority = Math.floor(valid.length / 2) + 1;
      consensus = Boolean(winner && winner[1] >= Math.min(majority, Math.max(1, valid.length)));
      chosen = consensus && winner ? winner[0] : null;
      addresses = chosen ? [chosen] : [];
    } else {
      const preferred = valid.filter((r) => r.resolver.adFilter);
      const pool = preferred.length ? preferred : valid;
      const votes = tally(pool);
      const winner = [...votes.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
      chosen = winner?.[0] || null;
      addresses = chosen ? [chosen] : [];
      consensus = Boolean(winner && winner[1] >= 2);
    }
    if (!addresses.length && valid.length) {
      addresses = valid[0].addresses;
      chosen = addresses[0] || null;
    }
    return { hostname: host, mode, addresses, chosen, consensus, sinkholed: false, results, note: NOTE };
  }

  private async queryOne(resolver: PublicResolver, packet: Buffer): Promise<ResolverResult> {
    const started = Date.now();
    try {
      let buf: Buffer;
      let transport: ResolverResult["transport"] = "udp";
      try {
        buf = await this.transport.queryUdp(resolver.ip, packet, this.timeoutMs);
      } catch (udpErr) {
        if (!resolver.doh) throw udpErr;
        buf = await this.transport.queryDoh(resolver.doh, packet, this.timeoutMs);
        transport = "doh";
      }
      const msg: DnsMessage = decodeMessage(buf);
      const addresses = aRecords(msg);
      return {
        resolver,
        ok: msg.rcode === 0 && addresses.length > 0,
        addresses,
        latencyMs: Date.now() - started,
        transport: this.transport === defaultTransport ? transport : "mock",
        rcode: msg.rcode,
      };
    } catch (err) {
      return {
        resolver,
        ok: false,
        addresses: [],
        latencyMs: Date.now() - started,
        transport: "udp",
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

function tally(results: ResolverResult[]): Map<string, number> {
  const votes = new Map<string, number>();
  for (const r of results) {
    const primary = r.addresses[0];
    if (!primary) continue;
    votes.set(primary, (votes.get(primary) || 0) + 1);
  }
  return votes;
}

export const defaultTransport: DnsTransport = {
  queryUdp(ip, packet, timeoutMs) {
    return new Promise((resolve, reject) => {
      const sock = dgram.createSocket("udp4");
      const timer = setTimeout(() => {
        sock.close();
        reject(new Error("udp timeout"));
      }, timeoutMs);
      sock.once("message", (msg) => {
        clearTimeout(timer);
        sock.close();
        resolve(msg);
      });
      sock.once("error", (err) => {
        clearTimeout(timer);
        sock.close();
        reject(err);
      });
      sock.send(packet, 53, ip);
    });
  },
  async queryDoh(url, packet, timeoutMs) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
        body: packet,
        signal: ctrl.signal,
      });
      if (!res.ok) throw new Error(`doh ${res.status}`);
      return Buffer.from(await res.arrayBuffer());
    } finally {
      clearTimeout(timer);
    }
  },
};

export function encodeAnswer(query: Buffer, address: string): Buffer {
  const msg = decodeMessage(query);
  const id = Buffer.alloc(2);
  id.writeUInt16BE(msg.id, 0);
  const flags = Buffer.from([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
  const question = query.subarray(12);
  const answer = Buffer.concat([
    Buffer.from([0xc0, 0x0c]),
    Buffer.from([0x00, 0x01, 0x00, 0x01]),
    Buffer.from([0x00, 0x00, 0x00, 0x3c]),
    Buffer.from([0x00, 0x04]),
    Buffer.from(address.split(".").map((n) => Number(n))),
  ]);
  return Buffer.concat([id, flags, question, answer]);
}
