import http from "node:http";
import https from "node:https";
import net from "node:net";
import { gunzipSync, inflateSync, brotliDecompressSync } from "node:zlib";
import type { DnsEngine } from "./engine.js";
import { PUBLIC_RESOLVERS } from "./resolvers.js";
import { buildPrivacyHeaders } from "../search/privacy.js";

export type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string,
  family: number,
) => void;

export interface ResolverLookup {
  (hostname: string, options: unknown, callback: LookupCallback): void;
  calls: Array<{ hostname: string; sinkholed: boolean; address: string | null }>;
}

export function dohEndpoints(): string[] {
  return PUBLIC_RESOLVERS.map((r) => r.doh).filter((url) => url.startsWith("https://"));
}

export function createResolverLookup(dns: DnsEngine): ResolverLookup {
  const calls: ResolverLookup["calls"] = [];
  const lookup = ((hostname: string, options: unknown, callback: LookupCallback) => {
    const cb = (typeof options === "function" ? options : callback) as LookupCallback;
    void dns
      .lookup(hostname)
      .then((result) => {
        calls.push({ hostname, sinkholed: result.sinkholed, address: result.chosen });
        if (result.sinkholed) {
          cb(null, "0.0.0.0", 4);
          return;
        }
        if (!result.chosen) {
          const err = Object.assign(new Error(`ENOTFOUND ${hostname}`), { code: "ENOTFOUND" });
          cb(err, "", 4);
          return;
        }
        cb(null, result.chosen, net.isIP(result.chosen) === 6 ? 6 : 4);
      })
      .catch((err: Error) => {
        cb(Object.assign(err, { code: "ELOOKUP" }), "", 4);
      });
  }) as ResolverLookup;
  lookup.calls = calls;
  return lookup;
}

export function createDnsFetcher(dns: DnsEngine, lookup = createResolverLookup(dns)) {
  return async function dnsFetcher(url: string): Promise<{ url: string; status: number; body: string; contentType: string }> {
    if (url.startsWith("gopher://")) return fetchGopher(url, dns);
    return fetchHttp(url, lookup, dns, 0);
  };
}

async function fetchHttp(
  url: string,
  lookup: ResolverLookup,
  dns: DnsEngine,
  redirects: number,
): Promise<{ url: string; status: number; body: string; contentType: string }> {
  const parsed = new URL(url);
  const resolved = await dns.lookup(parsed.hostname);
  if (resolved.sinkholed) {
    return { url, status: 451, body: "", contentType: "text/plain" };
  }
  const lib = parsed.protocol === "https:" ? https : http;
  const response = await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }>((resolve, reject) => {
    const req = lib.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        servername: parsed.protocol === "https:" && net.isIP(parsed.hostname.replace(/^\[|\]$/g, "")) === 0 ? parsed.hostname : "",
        port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: "GET",
        lookup,
        headers: buildPrivacyHeaders({ Accept: "*/*" }, { mode: "crawler" }),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c as Buffer));
        res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks) }));
      },
    );
    req.setTimeout(8000, () => {
      req.destroy(new Error("fetch timeout"));
    });
    req.on("error", reject);
    req.end();
  });
  if (response.status >= 300 && response.status < 400 && response.headers.location && redirects < 5) {
    const next = new URL(response.headers.location, url).toString();
    return fetchHttp(next, lookup, dns, redirects + 1);
  }
  return {
    url,
    status: response.status,
    body: decodeBody(response.body, String(response.headers["content-encoding"] || "")),
    contentType: String(response.headers["content-type"] || ""),
  };
}

async function fetchGopher(url: string, dns: DnsEngine): Promise<{ url: string; status: number; body: string; contentType: string }> {
  const parsed = new URL(url);
  const resolved = await dns.lookup(parsed.hostname);
  if (resolved.sinkholed || !resolved.chosen) {
    return { url, status: 451, body: "", contentType: "text/plain" };
  }
  const port = Number(parsed.port || 70);
  const selector = decodeURIComponent(parsed.pathname.replace(/^\//, "").replace(/^[0-9]/, "")) || "";
  const body = await new Promise<string>((resolve, reject) => {
    const sock = net.createConnection({ host: resolved.chosen!, port }, () => sock.write(selector + "\r\n"));
    const chunks: Buffer[] = [];
    sock.setTimeout(4000);
    sock.on("data", (c) => chunks.push(c as Buffer));
    sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error("gopher timeout"));
    });
    sock.on("error", reject);
  });
  return { url, status: 200, body, contentType: "text/plain" };
}

function decodeBody(body: Buffer, encoding: string): string {
  const enc = encoding.toLowerCase();
  try {
    if (enc.includes("br")) return brotliDecompressSync(body).toString("utf8");
    if (enc.includes("gzip")) return gunzipSync(body).toString("utf8");
    if (enc.includes("deflate")) return inflateSync(body).toString("utf8");
  } catch {
    return body.toString("utf8");
  }
  return body.toString("utf8");
}
