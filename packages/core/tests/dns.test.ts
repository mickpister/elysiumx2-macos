import { describe, expect, it } from "vitest";
import { DnsEngine, encodeAnswer, type DnsTransport } from "../src/dns/engine.js";
import { createDnsFetcher, createResolverLookup, dohEndpoints } from "../src/dns/lookup.js";
import { decodeMessage, encodeQuery } from "../src/dns/packet.js";
import { PUBLIC_RESOLVERS } from "../src/dns/resolvers.js";

function mockTransport(map: Record<string, { address?: string; delay?: number; fail?: boolean }>): DnsTransport {
  return {
    async queryUdp(ip, packet) {
      const spec = map[ip] || { fail: true };
      if (spec.delay) await new Promise((r) => setTimeout(r, spec.delay));
      if (spec.fail || !spec.address) throw new Error("resolver failed");
      return encodeAnswer(packet, spec.address);
    },
    async queryDoh() {
      throw new Error("doh unused");
    },
  };
}

describe("DNS packet codec", () => {
  it("round-trips a query and A answer", () => {
    const q = encodeQuery("standards.elysiumx2.test", 42);
    const decoded = decodeMessage(encodeAnswer(q, "203.0.113.10"));
    expect(decoded.id).toBe(42);
    expect(decoded.answers[0].data).toBe("203.0.113.10");
  });
});

describe("15-resolver engine", () => {
  it("ships the fifteen public resolvers", () => {
    expect(PUBLIC_RESOLVERS).toHaveLength(15);
    expect(PUBLIC_RESOLVERS.map((r) => r.ip)).toContain("1.1.1.1");
    expect(PUBLIC_RESOLVERS.map((r) => r.ip)).toContain("8.8.8.8");
  });

  it("fans out in parallel and races to the fastest valid answer", async () => {
    const map: Record<string, { address?: string; delay?: number; fail?: boolean }> = {};
    PUBLIC_RESOLVERS.forEach((r, i) => {
      map[r.ip] = { address: "198.51.100.8", delay: i === 0 ? 5 : 40 };
    });
    const engine = new DnsEngine({ transport: mockTransport(map), mode: "race", timeoutMs: 500 });
    const result = await engine.lookup("example.test", "race");
    expect(result.results).toHaveLength(15);
    expect(result.chosen).toBe("198.51.100.8");
    expect(result.note).toMatch(/resolve domain names/);
  });

  it("requires majority consensus", async () => {
    const map: Record<string, { address?: string }> = {};
    PUBLIC_RESOLVERS.forEach((r, i) => {
      map[r.ip] = { address: i < 10 ? "198.51.100.1" : "198.51.100.2" };
    });
    const engine = new DnsEngine({ transport: mockTransport(map), mode: "consensus" });
    const result = await engine.lookup("consensus.test", "consensus");
    expect(result.consensus).toBe(true);
    expect(result.chosen).toBe("198.51.100.1");
  });

  it("falls back when some resolvers fail", async () => {
    const map: Record<string, { address?: string; fail?: boolean }> = {};
    PUBLIC_RESOLVERS.forEach((r, i) => {
      map[r.ip] = i < 12 ? { fail: true } : { address: "203.0.113.9" };
    });
    const engine = new DnsEngine({ transport: mockTransport(map), mode: "race" });
    const result = await engine.lookup("fallback.test", "race");
    expect(result.chosen).toBe("203.0.113.9");
  });

  it("sinkholes blocked hosts without querying resolvers", async () => {
    const engine = new DnsEngine({
      transport: mockTransport({}),
      sinkhole: (h) => h.endsWith("doubleclick.net"),
    });
    const result = await engine.lookup("ad.doubleclick.net");
    expect(result.sinkholed).toBe(true);
    expect(result.chosen).toBe("0.0.0.0");
    expect(result.results).toHaveLength(0);
  });

  it("exposes DoH endpoints for the resolver pool", () => {
    expect(dohEndpoints().length).toBeGreaterThanOrEqual(14);
    expect(dohEndpoints().every((url) => url.startsWith("https://"))).toBe(true);
  });

  it("custom socket lookup invokes all fifteen resolvers", async () => {
    const seen = new Set<string>();
    const map: Record<string, { address?: string }> = {};
    for (const r of PUBLIC_RESOLVERS) map[r.ip] = { address: "198.51.100.20" };
    const engine = new DnsEngine({
      transport: {
        async queryUdp(ip, packet) {
          seen.add(ip);
          return encodeAnswer(packet, map[ip].address!);
        },
        async queryDoh() {
          throw new Error("doh unused");
        },
      },
    });
    const lookup = createResolverLookup(engine);
    const address = await new Promise<string>((resolve, reject) => {
      lookup("lookup.test", {}, (err, addr) => (err ? reject(err) : resolve(addr)));
    });
    expect(address).toBe("198.51.100.20");
    expect(seen.size).toBe(15);
    expect(lookup.calls[0]?.hostname).toBe("lookup.test");
  });

  it("sinkholes a blocked host before dialing", async () => {
    let queried = 0;
    const engine = new DnsEngine({
      transport: {
        async queryUdp() {
          queried++;
          throw new Error("should not dial resolvers for a sinkholed host");
        },
        async queryDoh() {
          queried++;
          throw new Error("should not dial");
        },
      },
      sinkhole: (host) => host.endsWith("doubleclick.net"),
    });
    const lookup = createResolverLookup(engine);
    const address = await new Promise<string>((resolve, reject) => {
      lookup("ad.doubleclick.net", {}, (err, addr) => (err ? reject(err) : resolve(addr)));
    });
    expect(address).toBe("0.0.0.0");
    expect(queried).toBe(0);
    expect(lookup.calls[0]?.sinkholed).toBe(true);
    const fetched = await createDnsFetcher(engine)("https://ad.doubleclick.net/pixel");
    expect(fetched.status).toBe(451);
    expect(queried).toBe(0);
  });

  it("prefers ad-filter resolvers in ad-filter mode", async () => {
    const map: Record<string, { address?: string }> = {};
    for (const r of PUBLIC_RESOLVERS) map[r.ip] = { address: r.adFilter ? "192.0.2.53" : "192.0.2.1" };
    const engine = new DnsEngine({ transport: mockTransport(map), mode: "ad-filter" });
    const result = await engine.lookup("ads.test", "ad-filter");
    expect(result.chosen).toBe("192.0.2.53");
  });
});
