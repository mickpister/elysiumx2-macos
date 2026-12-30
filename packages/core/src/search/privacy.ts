import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { tunnelTlsIdentity } from "../tunnel-tls-identity.js";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { isAllowedTextContentType, MAX_ORGANIC_BODY_BYTES, sanitizeExternalUrl } from "./organic-utils.js";

/**
 * Normalized privacy-preserving headers for stateless Organic crawling & Web Compare scraping.
 */
export const NORMALIZED_CRAWLER_UA = "ElysiumX2/1.0 (+local-index; robots-compliant)";
export const NORMALIZED_COMPARE_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
export const NORMALIZED_ACCEPT_LANGUAGE = "en-US,en;q=0.9";

export const CLICK_TRACKING_PARAMS = new Set([
  "fbclid",
  "gclid",
  "dclid",
  "gbraid",
  "wbraid",
  "mc_cid",
  "mc_eid",
  "msclkid",
  "msockid",
  "igshid",
  "yclid",
  "ved",
  "ei",
  "srsltid",
  "sxsrf",
  "opi",
  "sca_esv",
  "usg",
  "ref_src",
  "ref_url",
  "_hsenc",
  "_hsmi",
  "mkt_tok",
  "si",
]);

const CLIENT_HINT_PREFIX = "sec-ch-";
const STRIPPED_PRIVACY_HEADERS = new Set([
  "cookie",
  "referer",
  "origin",
  "x-client-data",
  "x-forwarded-for",
  "via",
]);

let configuredSearchProxy: string | null = null;

/**
 * Validates optional SOCKS5 / HTTP proxy relay URL.
 * Allows socks5://, socks5h://, http://, https:// with valid host & optional port.
 */
export function validateProxyUrl(raw: string | null | undefined): string | null {
  if (!raw || !raw.trim()) return null;
  const trimmed = raw.trim();
  try {
    const parsed = new URL(trimmed);
    const proto = parsed.protocol.toLowerCase();
    if (proto !== "socks5:" && proto !== "socks5h:" && proto !== "http:" && proto !== "https:") {
      return null;
    }
    if (!parsed.hostname) return null;
    return parsed.toString().replace(/\/$/, "");
  } catch {
    return null;
  }
}

export function configureSearchProxy(raw: string | null | undefined): string | null {
  if (!raw || !raw.trim()) {
    configuredSearchProxy = null;
    return null;
  }
  const valid = validateProxyUrl(raw);
  if (!valid) {
    throw new Error(`Invalid proxy URL (expected socks5:// or http://): ${raw}`);
  }
  configuredSearchProxy = valid;
  return configuredSearchProxy;
}

export function getSearchProxy(): string | null {
  return configuredSearchProxy;
}

/**
 * Decodes Bing's /ck/a?u=a1<base64url> click-redirect parameter when present.
 */
function decodeBingCkParam(uParam: string): string | null {
  if (!uParam) return null;
  if (/^https?:\/\//i.test(uParam)) return uParam;
  if (uParam.startsWith("a1") && uParam.length > 6) {
    try {
      const b64 = uParam.slice(2).replace(/-/g, "+").replace(/_/g, "/");
      const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
      const decoded = Buffer.from(b64 + pad, "base64").toString("utf8");
      if (/^https?:\/\//i.test(decoded)) return decoded;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Unwraps Google (/url?q=), DuckDuckGo (/l/?uddg=), Bing (/ck/a?u=a1..., r.bing.com),
 * Yahoo (r.search.yahoo.com/.../RU=.../), and Facebook (l.facebook.com/l.php?u=)
 * search-engine click redirect wrappers up to 3 levels deep.
 */
export function unwrapRedirectUrl(rawUrl: string): string {
  if (!rawUrl || typeof rawUrl !== "string") return "";
  let current = rawUrl.trim();
  // Normalize protocol-relative engine links like //duckduckgo.com/l/?uddg=...
  if (current.startsWith("//")) current = "https:" + current;

  for (let depth = 0; depth < 3; depth++) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      break;
    }
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();
    let unwrapped: string | null = null;

    // Google: https://www.google.com/url?q=https://... or /url?url=https://...
    if ((host === "google.com" || host.endsWith(".google.com")) && (path === "/url" || path === "/imgres")) {
      unwrapped = parsed.searchParams.get("q") || parsed.searchParams.get("url") || parsed.searchParams.get("imgrefurl");
    }
    // DuckDuckGo: https://duckduckgo.com/l/?uddg=https%3A%2F%2F...
    else if (host.endsWith("duckduckgo.com") && parsed.searchParams.has("uddg")) {
      unwrapped = parsed.searchParams.get("uddg");
    }
    // Bing: https://www.bing.com/ck/a?...&u=a1aHR0cHM... or r.bing.com
    else if ((host === "bing.com" || host.endsWith(".bing.com")) && (path.startsWith("/ck/") || host === "r.bing.com")) {
      const uVal = parsed.searchParams.get("u") || parsed.searchParams.get("url") || parsed.searchParams.get("r");
      if (uVal) unwrapped = decodeBingCkParam(uVal);
    }
    // Yahoo: https://r.search.yahoo.com/.../RU=https%3a%2f%2f.../RK=2/...
    else if (host.endsWith("search.yahoo.com") || host === "r.search.yahoo.com") {
      const ruMatch = parsed.pathname.match(/\/RU=([^/]+)/i);
      if (ruMatch) {
        try {
          unwrapped = decodeURIComponent(ruMatch[1]);
        } catch {
          unwrapped = ruMatch[1];
        }
      } else if (parsed.searchParams.has("u")) {
        unwrapped = parsed.searchParams.get("u");
      }
    }
    // Facebook / Outbound link shim
    else if ((host === "l.facebook.com" || host === "lm.facebook.com") && parsed.searchParams.has("u")) {
      unwrapped = parsed.searchParams.get("u");
    }
    // Generic uddg param
    else if (parsed.searchParams.has("uddg")) {
      unwrapped = parsed.searchParams.get("uddg");
    }

    if (!unwrapped) break;
    let decoded = unwrapped.trim();
    if (decoded.startsWith("//")) decoded = "https:" + decoded;
    const safe = sanitizeExternalUrl(decoded);
    if (!safe || safe === current) break;
    current = safe;
  }

  return stripClickTrackers(current);
}

/**
 * Strips click-tracking query parameters (ved, ei, srsltid, msclkid, yclid, igshid, utm_*, fbclid, gclid, etc.).
 */
export function stripClickTrackers(rawUrl: string): string {
  const safe = sanitizeExternalUrl(rawUrl);
  if (!safe) return "";
  try {
    const parsed = new URL(safe);
    if (parsed.protocol === "gopher:") return parsed.toString();
    const keys = [...parsed.searchParams.keys()];
    for (const key of keys) {
      const lower = key.toLowerCase();
      if (CLICK_TRACKING_PARAMS.has(lower) || lower.startsWith("utm_")) {
        parsed.searchParams.delete(key);
      }
    }
    return parsed.toString();
  } catch {
    return safe;
  }
}

/**
 * Builds normalized, zero-cookie, zero-Client-Hints, no-cache HTTP request headers
 * for Organic crawler and Web Compare scrape requests.
 */
export function buildPrivacyHeaders(
  extra: Record<string, string> = {},
  opts: { mode?: "crawler" | "compare" } = {},
): Record<string, string> {
  const mode = opts.mode || "crawler";
  const out: Record<string, string> = {
    "User-Agent": mode === "compare" ? NORMALIZED_COMPARE_UA : NORMALIZED_CRAWLER_UA,
    Accept:
      mode === "compare"
        ? "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        : "text/html,application/json,application/xml,application/rss+xml,*/*;q=0.8",
    "Accept-Language": NORMALIZED_ACCEPT_LANGUAGE,
    "Accept-Encoding": "gzip, deflate, br",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    DNT: "1",
    "Sec-GPC": "1",
  };
  for (const [k, v] of Object.entries(extra)) {
    const lower = k.toLowerCase();
    if (STRIPPED_PRIVACY_HEADERS.has(lower) || lower.startsWith(CLIENT_HINT_PREFIX)) {
      continue;
    }
    // Always keep normalized User-Agent, Accept-Language, Cache-Control
    if (lower === "user-agent" || lower === "accept-language" || lower === "cache-control" || lower === "pragma") {
      continue;
    }
    out[k] = v;
  }
  return out;
}

export function isWikipediaHost(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return host === "wikipedia.org" || host.endsWith(".wikipedia.org");
  } catch {
    return false;
  }
}

/**
 * Enforces a strict maximum number of Wikipedia URLs (default 2) in Web Compare results.
 */
export function enforceWikipediaCap<T extends { url: string }>(items: T[], maxWikipedia = 2): T[] {
  const out: T[] = [];
  let wikiCount = 0;
  for (const item of items) {
    if (isWikipediaHost(item.url)) {
      if (wikiCount >= maxWikipedia) continue;
      wikiCount++;
    }
    out.push(item);
  }
  return out;
}

function decodeCompressedBody(buf: Buffer, contentEncoding: string): string {
  const enc = contentEncoding.toLowerCase();
  try {
    if (enc.includes("br")) return brotliDecompressSync(buf).toString("utf8");
    if (enc.includes("gzip")) return gunzipSync(buf).toString("utf8");
    if (enc.includes("deflate")) return inflateSync(buf).toString("utf8");
  } catch {
    return buf.toString("utf8");
  }
  return buf.toString("utf8");
}

/**
 * Establishes a SOCKS5 RFC 1928 tunnel to targetHost:targetPort via proxyHost:proxyPort.
 */
function openSocks5Tunnel(
  proxyHost: string,
  proxyPort: number,
  targetHost: string,
  targetPort: number,
  timeoutMs: number,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: proxyHost, port: proxyPort });
    let stage: "greeting" | "connect" = "greeting";
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(err);
    };
    sock.setTimeout(timeoutMs, () => fail(new Error("SOCKS5 proxy timeout")));
    sock.on("error", fail);
    sock.on("connect", () => {
      // Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
      sock.write(Buffer.from([0x05, 0x01, 0x00]));
    });
    sock.on("data", (chunk: Buffer) => {
      if (stage === "greeting") {
        if (chunk.length < 2 || chunk[0] !== 0x05 || chunk[1] !== 0x00) {
          fail(new Error("SOCKS5 proxy rejected no-auth greeting"));
          return;
        }
        stage = "connect";
        const hostBuf = Buffer.from(targetHost, "utf8");
        const req = Buffer.alloc(4 + 1 + hostBuf.length + 2);
        req[0] = 0x05; // VER
        req[1] = 0x01; // CMD=CONNECT
        req[2] = 0x00; // RSV
        req[3] = 0x03; // ATYP=DOMAINNAME
        req[4] = hostBuf.length;
        hostBuf.copy(req, 5);
        req.writeUInt16BE(targetPort, 5 + hostBuf.length);
        sock.write(req);
      } else {
        if (chunk.length < 2 || chunk[0] !== 0x05 || chunk[1] !== 0x00) {
          fail(new Error(`SOCKS5 connect failed (code ${chunk[1] ?? -1})`));
          return;
        }
        settled = true;
        sock.removeAllListeners("data");
        sock.removeAllListeners("timeout");
        resolve(sock);
      }
    });
  });
}

/**
 * Establishes an HTTP CONNECT tunnel to targetHost:targetPort via an HTTP proxy.
 */
function openHttpConnectTunnel(
  proxyHost: string,
  proxyPort: number,
  targetHost: string,
  targetPort: number,
  timeoutMs: number,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: proxyHost,
      port: proxyPort,
      method: "CONNECT",
      path: `${targetHost}:${targetPort}`,
      timeout: timeoutMs,
    });
    req.on("connect", (res, socket) => {
      if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
        resolve(socket);
      } else {
        socket.destroy();
        reject(new Error(`HTTP proxy CONNECT failed: ${res.statusCode}`));
      }
    });
    req.on("timeout", () => {
      req.destroy(new Error("HTTP proxy CONNECT timeout"));
    });
    req.on("error", reject);
    req.end();
  });
}

/**
 * Performs a stateless, cookie-free, no-cache HTTP/HTTPS GET through an optional SOCKS5 or HTTP proxy.
 */
export async function fetchViaProxy(
  targetUrl: string,
  proxyUrl: string,
  headers: Record<string, string>,
  timeoutMs = 3500,
  maxBytes = MAX_ORGANIC_BODY_BYTES,
): Promise<{ status: number; body: string; contentType: string; headers: Record<string, string> }> {
  const target = new URL(targetUrl);
  const proxy = new URL(proxyUrl);
  const proxyPort = Number(proxy.port) || (proxy.protocol.startsWith("socks") ? 1080 : 8080);
  const isHttps = target.protocol === "https:";
  const targetPort = Number(target.port) || (isHttps ? 443 : 80);

  const rawSocket = proxy.protocol.startsWith("socks")
    ? await openSocks5Tunnel(proxy.hostname, proxyPort, target.hostname, targetPort, timeoutMs)
    : await openHttpConnectTunnel(proxy.hostname, proxyPort, target.hostname, targetPort, timeoutMs);

  const socket = isHttps
    ? tls.connect({ socket: rawSocket, ...tunnelTlsIdentity(target.hostname) })
    : rawSocket;

  return new Promise((resolve, reject) => {
    const lib = isHttps ? https : http;
    const req = lib.request(
      {
        hostname: target.hostname,
        port: targetPort,
        path: target.pathname + target.search,
        method: "GET",
        headers,
        createConnection: () => socket,
      },
      (res) => {
        const contentType = String(res.headers["content-type"] || "");
        const resHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (k.toLowerCase() === "set-cookie") continue;
          resHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v || "");
        }
        if (!isAllowedTextContentType(contentType)) {
          res.destroy();
          resolve({ status: 415, body: "", contentType, headers: resHeaders });
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          if (total >= maxBytes) return;
          const remaining = maxBytes - total;
          if (chunk.length > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            total += remaining;
            res.destroy();
          } else {
            chunks.push(chunk);
            total += chunk.length;
          }
        });
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          const body = decodeCompressedBody(buf, String(res.headers["content-encoding"] || ""));
          resolve({ status: res.statusCode || 0, body, contentType, headers: resHeaders });
        });
        res.on("close", () => {
          const buf = Buffer.concat(chunks);
          const body = decodeCompressedBody(buf, String(res.headers["content-encoding"] || ""));
          resolve({ status: res.statusCode || 0, body, contentType, headers: resHeaders });
        });
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error("Proxy request timeout")));
    req.on("error", reject);
    req.end();
  });
}
