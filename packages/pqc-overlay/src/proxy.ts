import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { random } from "./bytes.js";
import { createKeyring, type DynamicKeyring } from "./keyring.js";
import { OverlaySession } from "./session.js";
import { connectOrigin } from "./tls.js";
import {
  completeWrapHandshake,
  discoverWrap,
  lockInspection,
  tunnelHttp,
  wrapReports,
  type LockInspection,
  type StoredWrapReport,
  type WrapSession,
} from "./wrap.js";
import { verifyBroadcastCoherence, type CoherenceOptions } from "./coherence.js";
import { advertisesV2, verifyV2Advertisement } from "./wrap-v2.js";

export interface BoundOrigin {
  host: string;
  tlsVersion: string;
  fingerprint: string;
  state: string;
  mode: string;
  sealed: number;
  lock: LockInspection;
}

interface WrapLink {
  socket: tls.TLSSocket;
  session: WrapSession;
  pkTls: Uint8Array;
  queue: Promise<void>;
}

export interface CookieProxy {
  port: number;
  caCertPem: string;
  keyring: DynamicKeyring;
  origins: Map<string, OverlaySession>;
  status: () => BoundOrigin[];
  reset: (host: string) => void;
  trustSelfSignedHost: (host: string) => void;
  revokeSelfSignedHost: (host: string) => void;
  close: () => Promise<void>;
}

function openssl(args: string[]): void {
  execFileSync("openssl", args, { stdio: "ignore" });
}

function ensureCa(dir: string): { cert: string } {
  const key = path.join(dir, "ca.key");
  const cert = path.join(dir, "ca.pem");
  if (!fs.existsSync(key) || !fs.existsSync(cert)) {
    openssl(["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "825", "-nodes", "-subj", "/CN=ElysiumX2 Local Keyring CA"]);
  }
  return { cert: fs.readFileSync(cert, "utf8") };
}

function hostCert(dir: string, host: string): { key: string; cert: string } {
  const safe = host.replace(/[^a-zA-Z0-9.-]/g, "_");
  const keyPath = path.join(dir, `${safe}.key`);
  const csrPath = path.join(dir, `${safe}.csr`);
  const certPath = path.join(dir, `${safe}.pem`);
  const extPath = path.join(dir, `${safe}.ext`);
  if (!fs.existsSync(certPath)) {
    fs.writeFileSync(extPath, `subjectAltName=DNS:${host},IP:127.0.0.1\n`);
    openssl(["req", "-newkey", "rsa:2048", "-keyout", keyPath, "-out", csrPath, "-nodes", "-subj", `/CN=${host}`]);
    openssl(["x509", "-req", "-in", csrPath, "-CA", path.join(dir, "ca.pem"), "-CAkey", path.join(dir, "ca.key"), "-CAcreateserial", "-out", certPath, "-days", "30", "-extfile", extPath]);
  }
  return { key: fs.readFileSync(keyPath, "utf8"), cert: fs.readFileSync(certPath, "utf8") };
}

function headerEnd(buffer: Buffer): number {
  return buffer.indexOf("\r\n\r\n");
}

function contentLength(header: string): number | null {
  const match = /content-length:\s*(\d+)/i.exec(header);
  return match ? Number(match[1]) : null;
}

function messageComplete(buffer: Buffer, response: boolean): number {
  const split = headerEnd(buffer);
  if (split < 0) return -1;
  const header = buffer.subarray(0, split).toString("latin1");
  if (response) {
    const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(header);
    const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
    if ((statusCode >= 100 && statusCode < 200) || statusCode === 204 || statusCode === 304) {
      return split + 4;
    }
  }
  const length = contentLength(header);
  if (length != null) {
    const total = split + 4 + length;
    return buffer.length >= total ? total : -1;
  }
  if (/transfer-encoding:\s*chunked/i.test(header)) {
    const end = buffer.indexOf("\r\n0\r\n\r\n", split);
    if (end >= 0) return end + 7;
    if (buffer.indexOf("\r\n\r\n0\r\n\r\n", split) === split) return split + 9;
    return -1;
  }
  if (!response) return split + 4;
  return -1;
}

function cookiePair(setCookie: string): { name: string; value: string } | null {
  const first = setCookie.split(";")[0] || "";
  const idx = first.indexOf("=");
  if (idx <= 0) return null;
  return { name: first.slice(0, idx).trim(), value: first.slice(idx + 1).trim() };
}

function recallCookies(session: OverlaySession, origin: string): string {
  if (!session.vault || !session.binding || session.state !== "ACTIVE") return "";
  const parts: string[] = [];
  for (const record of session.vault.records.values()) {
    if (record.origin !== origin) continue;
    const value = session.openCookie(origin, record.name, session.binding.pkTls, session.binding.sid);
    if (value != null) parts.push(`${record.name}=${value}`);
  }
  return parts.join("; ");
}

function rewriteRequest(message: Buffer, session: OverlaySession, origin: string): Buffer {
  const split = headerEnd(message);
  const lines = message.subarray(0, split).toString("latin1").split("\r\n").filter((line) => !line.toLowerCase().startsWith("cookie:"));
  const cookie = recallCookies(session, origin);
  if (cookie) lines.push(`Cookie: ${cookie}`);
  return Buffer.concat([Buffer.from(lines.join("\r\n") + "\r\n\r\n", "latin1"), message.subarray(split + 4)]);
}

function parseHttpRequest(message: Buffer): { method: string; path: string; headers: Record<string, string>; body: string } {
  const split = headerEnd(message);
  const lines = message.subarray(0, split).toString("latin1").split("\r\n");
  const [method, path] = (lines[0] || "GET /").split(" ");
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(":");
    if (idx > 0) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return { method: method || "GET", path: path || "/", headers, body: message.subarray(split + 4).toString("utf8") };
}

function buildHttpResponse(status: number, headers: Record<string, string>, body: string): Buffer {
  const payload = Buffer.from(body, "utf8");
  const lines = [`HTTP/1.1 ${status} OK`];
  const merged = { ...headers, "content-length": String(payload.length) };
  for (const [key, value] of Object.entries(merged)) lines.push(`${key}: ${value}`);
  return Buffer.concat([Buffer.from(lines.join("\r\n") + "\r\n\r\n", "latin1"), payload]);
}

function rewriteResponse(message: Buffer, session: OverlaySession, origin: string): Buffer {
  const split = headerEnd(message);
  const kept: string[] = [];
  for (const line of message.subarray(0, split).toString("latin1").split("\r\n")) {
    if (line.toLowerCase().startsWith("set-cookie:")) {
      const pair = cookiePair(line.slice(line.indexOf(":") + 1).trim());
      if (pair && session.state === "ACTIVE" && !session.sync.diskWritesHeld) session.sealCookie(origin, pair.name, pair.value);
      continue;
    }
    kept.push(line);
  }
  return Buffer.concat([Buffer.from(kept.join("\r\n") + "\r\n\r\n", "latin1"), message.subarray(split + 4)]);
}

export async function startCookieProxy(options?: {
  dir?: string;
  keyring?: DynamicKeyring;
  rejectUnauthorized?: boolean;
  trustedSelfSignedHosts?: Set<string> | string[];
  txtLookup?: (name: string) => Promise<string[]>;
  anchorFetch?: CoherenceOptions["anchorFetch"];
  anchorCache?: CoherenceOptions["cache"];
  now?: number;
  cacheFile?: string;
}): Promise<CookieProxy> {
  const dir = options?.dir ?? fs.mkdtempSync(path.join(os.tmpdir(), "elysium-pqc-"));
  fs.mkdirSync(dir, { recursive: true });
  const ca = ensureCa(dir);
  const keyring = options?.keyring ?? createKeyring();
  const origins = new Map<string, OverlaySession>();
  const wraps = new Map<string, WrapLink>();
  const lockModes = new Map<string, string>();
  const wrapCheckedAt = new Map<string, number>();
  const WRAP_TTL_MS = 5 * 60 * 1000;
  const trustedSelfSignedHosts = new Set<string>(
    Array.from(options?.trustedSelfSignedHosts ?? [], (h) => h.trim().replace(/\.$/, "").toLowerCase()),
  );

  const server = http.createServer();
  server.on("connect", (req, clientSocket, head) => {
    void (async () => {
      const [host, portText] = (req.url || "").split(":");
      const port = Number(portText || 443);
      try {
        const sid = random(32);
        const connected = await connectOrigin({
          host,
          port,
          sid,
          rejectUnauthorized: options?.rejectUnauthorized,
          trustedSelfSignedHosts,
          servername: host,
        });
        connected.socket.setTimeout(0);
        const existing = origins.get(host);
        let session: OverlaySession;
        if (existing) {
          const accepted = existing.state !== "FAIL_CLOSED" && existing.observeCertificate(connected.peer.pkTls);
          if (!accepted) {
            if (existing.state !== "FAIL_CLOSED") existing.failClosed("certificate mismatch");
            lockModes.set(host, "FAIL_CLOSED");
            wraps.get(host)?.socket.destroy();
            wraps.delete(host);
            connected.socket.destroy();
            clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
          }
          session = existing;
        } else {
          session = new OverlaySession({ keyring });
          session.bind({
            host,
            tlsVersion: connected.peer.tlsVersion,
            pkTls: connected.peer.pkTls,
            ssTls: connected.peer.ssTls,
            sid,
          });
          origins.set(host, session);
        }

        wraps.get(host)?.socket.destroy();
        wraps.delete(host);
        let wrapLink: WrapLink | null = null;
        const lastChecked = wrapCheckedAt.get(host) ?? 0;
        const needsProbe = lockModes.get(host) !== "UNIDIRECTIONAL" || (Date.now() - lastChecked) > WRAP_TTL_MS;
        if (needsProbe) try {
          wrapCheckedAt.set(host, Date.now());
          const probe = await connectOrigin({
            host,
            port,
            sid: random(32),
            rejectUnauthorized: options?.rejectUnauthorized,
            trustedSelfSignedHosts,
            servername: host,
          });
          probe.socket.setTimeout(0);
          const discovered = await discoverWrap(probe.socket, host, probe.peer.pkTls);
          if (discovered !== "absent" && !session.observeCertificate(probe.peer.pkTls)) {
            probe.socket.destroy();
            connected.socket.destroy();
            lockModes.set(host, "FAIL_CLOSED");
            clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
          }
          if (discovered === "invalid") {
            probe.socket.destroy();
            connected.socket.destroy();
            session.failClosed("wrapper discovery rejected");
            lockModes.set(host, "FAIL_CLOSED");
            clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
          }
          if (discovered !== "absent") {
            let report: StoredWrapReport;
            if (advertisesV2(discovered)) {
              const v2 = await verifyV2Advertisement(probe.socket, host, probe.peer.pkTls, discovered, options?.txtLookup);
              report = { ...v2.report };
              wrapReports.set(host, report);
              if (!v2.ok) {
                probe.socket.destroy();
                connected.socket.destroy();
                session.failClosed("wrapper v2 verification rejected");
                lockModes.set(host, "FAIL_CLOSED");
                clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
                return;
              }
            } else {
              report = {
                protocolVersion: "v1",
                parentBinding: "verified",
                childDelegation: "not-advertised",
                zkPok: "not-advertised",
                dnsAnchor: "not-checked",
                dnsAnchorName: null,
                childDsaSha3: null,
              };
              wrapReports.set(host, report);
            }
            const coherence = await verifyBroadcastCoherence({
              host,
              port,
              remoteAddress: probe.peer.remoteAddress,
              tlsVersion: probe.peer.tlsVersion,
              pkTls: probe.peer.pkTls,
              doc: discovered,
              v2: {
                protocolVersion: report.protocolVersion,
                parentBinding: report.parentBinding as "verified" | "failed" | "absent",
                childDelegation: report.childDelegation as "verified" | "failed" | "not-advertised",
                zkPok: report.zkPok as "verified" | "failed" | "not-advertised",
                dnsAnchor: report.dnsAnchor as "verified" | "unconfigured" | "mismatch" | "not-checked",
                dnsAnchorName: report.dnsAnchorName,
                childDsaSha3: report.childDsaSha3,
              },
              options: {
                txtLookup: options?.txtLookup,
                anchorFetch: options?.anchorFetch,
                cache: options?.anchorCache,
                now: options?.now,
                cacheFile: options?.cacheFile,
              },
            });
            wrapReports.set(host, {
              ...report,
              badge: coherence.badge,
              title: coherence.title,
              algSuite: coherence.algSuite,
              certFirewall: coherence.certFirewall,
              matchedIp: coherence.matchedIp,
              matchedPort: coherence.matchedPort,
              epSha3: coherence.epSha3,
              dnsQuorum: coherence.dnsQuorum,
              ipfsLock: coherence.ipfsLock,
              ipfsCid: coherence.ipfsCid,
              ipfsEpoch: coherence.ipfsEpoch,
              issuedAt: coherence.issuedAt,
              expiresAt: coherence.expiresAt,
              genesis: coherence.genesis,
              gateway: coherence.gateway,
              reason: coherence.reason,
            });
            if (coherence.outcome === "red") {
              probe.socket.destroy();
              connected.socket.destroy();
              session.failClosed(coherence.reason || "coherence verification rejected");
              lockModes.set(host, "FAIL_CLOSED");
              clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
              return;
            }
            const wrapSession = await completeWrapHandshake(probe.socket, host, probe.peer.pkTls, discovered, keyring);
            wrapLink = { socket: probe.socket, session: wrapSession, pkTls: probe.peer.pkTls, queue: Promise.resolve() };
            wraps.set(host, wrapLink);
            lockModes.set(host, coherence.outcome === "amber" ? "IPFS_EXPIRED" : "TWO_PARTY_PQC");
            connected.socket.destroy();
          } else {
            probe.socket.destroy();
            lockModes.set(host, "UNIDIRECTIONAL");
          }
        } catch {
          const mode = lockModes.get(host);
          if (mode !== "UNIDIRECTIONAL" && mode !== "TWO_PARTY_PQC" && mode !== "FAIL_CLOSED" && mode !== "IPFS_EXPIRED") {
            lockModes.set(host, "UNIDIRECTIONAL");
          }
        }

        const local = hostCert(dir, host);
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        const browserTls = new tls.TLSSocket(clientSocket, { isServer: true, key: local.key, cert: local.cert });
        if (head.length) browserTls.write(head);
        const origin = `https://${host}`;

        if (wrapLink) {
          let requestBuf = Buffer.alloc(0);
          const handle = (chunk: Buffer) => {
            requestBuf = Buffer.concat([requestBuf, chunk]);
            let size = messageComplete(requestBuf, false);
            while (size > 0) {
              const message = requestBuf.subarray(0, size);
              requestBuf = requestBuf.subarray(size);
              const rewritten = rewriteRequest(message, session, origin);
              wrapLink!.queue = wrapLink!.queue.then(async () => {
                const parsed = parseHttpRequest(rewritten);
                const tunneled = await tunnelHttp(wrapLink!.socket, host, wrapLink!.pkTls, wrapLink!.session, parsed);
                const raw = buildHttpResponse(tunneled.status, tunneled.headers, tunneled.body);
                browserTls.write(rewriteResponse(raw, session, origin));
                const closeAfter = Object.entries(parsed.headers).some(([key, value]) => key.toLowerCase() === "connection" && value.toLowerCase() === "close");
                if (closeAfter) {
                  browserTls.end();
                  wrapLink!.socket.end();
                }
              }).catch(() => {
                browserTls.destroy();
              });
              size = messageComplete(requestBuf, false);
            }
          };
          browserTls.on("data", handle);
          const close = () => {
            browserTls.destroy();
            wrapLink?.socket.destroy();
          };
          browserTls.on("error", close);
          wrapLink.socket.on("error", close);
          return;
        }

        let requestBuf = Buffer.alloc(0);
        let responseBuf = Buffer.alloc(0);
        const pump = (chunk: Buffer, response: boolean) => {
          if (response) responseBuf = Buffer.concat([responseBuf, chunk]);
          else requestBuf = Buffer.concat([requestBuf, chunk]);
          let buf = response ? responseBuf : requestBuf;
          let size = messageComplete(buf, response);
          while (size > 0) {
            const message = buf.subarray(0, size);
            const rewritten = response ? rewriteResponse(message, session, origin) : rewriteRequest(message, session, origin);
            if (response) browserTls.write(rewritten);
            else connected.socket.write(rewritten);
            buf = buf.subarray(size);
            size = messageComplete(buf, response);
          }
          if (response) responseBuf = buf;
          else requestBuf = buf;
        };
        browserTls.on("data", (chunk) => pump(chunk, false));
        connected.socket.on("data", (chunk) => pump(chunk, true));
        connected.socket.on("end", () => {
          if (responseBuf.length) browserTls.write(rewriteResponse(responseBuf, session, origin));
          browserTls.end();
        });
        const close = () => {
          browserTls.destroy();
          connected.socket.destroy();
        };
        browserTls.on("error", close);
        connected.socket.on("error", close);
      } catch {
        clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      }
    })();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    port,
    caCertPem: ca.cert,
    keyring,
    origins,
    trustSelfSignedHost: (host: string) => {
      trustedSelfSignedHosts.add(host.trim().replace(/\.$/, "").toLowerCase());
    },
    revokeSelfSignedHost: (host: string) => {
      trustedSelfSignedHosts.delete(host.trim().replace(/\.$/, "").toLowerCase());
    },
    reset: (host: string) => {
      const session = origins.get(host);
      session?.destroy();
      origins.delete(host);
      wraps.get(host)?.socket.destroy();
      wraps.delete(host);
      lockModes.delete(host);
    },
    status: () =>
      [...origins.values()].map((session) => {
        const host = session.binding?.host || "";
        const mode = session.state === "FAIL_CLOSED" ? "FAIL_CLOSED" : lockModes.get(host) || "UNIDIRECTIONAL";
        const fingerprint = session.binding?.pkTlsFingerprint || "";
        const tlsVersion = session.binding?.tlsVersion || "";
        return {
          host,
          tlsVersion,
          fingerprint,
          state: session.state,
          mode,
          sealed: session.vault?.sealedCount || 0,
          lock: lockInspection({ host, fingerprint, tlsVersion, state: session.state, mode }),
        };
      }),
    close: () =>
      new Promise((resolve, reject) => {
        for (const session of origins.values()) session.failClosed("proxy closed");
        for (const wrap of wraps.values()) wrap.socket.destroy();
        wraps.clear();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
