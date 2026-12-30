import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { tunnelTlsIdentity } from "../src/tunnel-tls-identity.js";
import { describe, expect, it } from "vitest";
import { sha3, hex, utf8 } from "../src/bytes.js";
import { startCookieProxy } from "../src/proxy.js";
import { serverHandshakeDigest, startWrappedOrigin } from "../src/index.js";

function selfSignedCert(): { key: string; cert: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-w2a-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", keyPath, "-out", certPath, "-days", "2", "-nodes",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  const key = fs.readFileSync(keyPath, "utf8");
  const cert = fs.readFileSync(certPath, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

type Mode = "valid" | "missing" | "bad" | "stripped-advertised" | "malformed" | "drop-handshake";

/** TLS pass-through in front of the signed wrapped origin that tampers discovery / handshake replies. */
async function startTamperProxy(targetPort: number, key: string, cert: string, mode: Mode) {
  const relaySockets = new Set<tls.TLSSocket>();
  const handler = (client: tls.TLSSocket): void => {
    const upstream = tls.connect({ host: "127.0.0.1", port: targetPort, rejectUnauthorized: false });
    const requests: string[] = [];
    let reqBuf = Buffer.alloc(0);
    client.on("data", (d) => {
      reqBuf = Buffer.concat([reqBuf, d]);
      for (;;) {
        const split = reqBuf.indexOf("\r\n\r\n");
        if (split < 0) break;
        const header = reqBuf.subarray(0, split).toString("latin1");
        const m = /content-length:\s*(\d+)/i.exec(header);
        const len = m ? Number(m[1]) : 0;
        if (reqBuf.length < split + 4 + len) break;
        requests.push(header.split(" ")[1] || "");
        reqBuf = reqBuf.subarray(split + 4 + len);
      }
      upstream.write(d);
    });
    let buf = Buffer.alloc(0);
    upstream.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        const split = buf.indexOf("\r\n\r\n");
        if (split < 0) return;
        const header = buf.subarray(0, split).toString("latin1");
        const m = /content-length:\s*(\d+)/i.exec(header);
        const len = m ? Number(m[1]) : 0;
        if (buf.length < split + 4 + len) return;
        let body = buf.subarray(split + 4, split + 4 + len);
        buf = buf.subarray(split + 4 + len);
        const reqPath = requests.shift() || "";
        if (reqPath.endsWith("/handshake") && mode === "drop-handshake") {
          client.destroy();
          upstream.destroy();
          return;
        }
        if (/application\/json/i.test(header) && reqPath.endsWith("/handshake")) {
          if (mode === "malformed") {
            body = Buffer.from("{not json", "utf8");
          } else {
            try {
              const json = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
              if (mode === "missing" || mode === "stripped-advertised") delete json.server_hs_sig;
              if (mode === "bad" && typeof json.server_hs_sig === "string") {
                const sig = Buffer.from(json.server_hs_sig, "base64");
                sig[100] ^= 0xff;
                json.server_hs_sig = sig.toString("base64");
              }
              body = Buffer.from(JSON.stringify(json), "utf8");
            } catch {
              /* leave */
            }
          }
        }
        const newHeader = header.replace(/content-length:\s*\d+/i, "Content-Length: " + body.length);
        client.write(Buffer.concat([Buffer.from(newHeader + "\r\n\r\n", "latin1"), body]));
      }
    });
    // Graceful relay shutdown: when one side finishes, flush whatever is still buffered to the other side
    // with end() instead of destroy(), which discarded written-but-unsent bytes ("incomplete HTTP response"
    // / ECONNRESET on the macOS runner). Only hard errors destroy both sockets.
    const flushAndEnd = (from: tls.TLSSocket, to: tls.TLSSocket) => {
      from.on("end", () => {
        if (!to.destroyed) to.end();
      });
    };
    flushAndEnd(upstream, client);
    flushAndEnd(client, upstream);
    const abort = () => {
      client.destroy();
      upstream.destroy();
    };
    for (const socket of [client, upstream]) {
      relaySockets.add(socket);
      socket.once("close", () => relaySockets.delete(socket));
    }
    client.on("error", abort);
    upstream.on("error", abort);
    // Propagate abrupt closes as well, after flushing pending writes to the other side.
    client.on("close", () => {
      if (!upstream.destroyed && !upstream.writableEnded) upstream.end();
      else if (!upstream.destroyed) upstream.destroy();
    });
    upstream.on("close", () => {
      if (!client.destroyed && !client.writableEnded) client.end();
    });
  };
  const server = tls.createServer({ key, cert }, handler);
  // Bind the tamper front on BOTH loopback stacks. The proxy reaches it as "localhost", which resolves to
  // ::1 or 127.0.0.1 depending on the OS / dns-result-order; an IPv4-only listener returned
  // CONNECT_STATUS_502 whenever "localhost" resolved to ::1.
  await new Promise<void>((r) => server.listen({ port: 0, host: "127.0.0.1" }, r));
  const port = (server.address() as net.AddressInfo).port;
  const server6 = tls.createServer({ key, cert }, handler);
  const v6Bound = await new Promise<boolean>((resolve) => {
    server6.once("error", () => resolve(false));
    server6.listen({ port, host: "::1", ipv6Only: true }, () => resolve(true));
  });
  return {
    port,
    close: async () => {
      // The whole test relay is shutting down; no connection may keep its listeners alive.
      const closed = [new Promise<void>((r) => server.close(() => r()))];
      if (v6Bound) closed.push(new Promise<void>((r) => server6.close(() => r())));
      for (const socket of relaySockets) socket.destroy();
      await Promise.all(closed);
    },
  };
}

function connectThroughProxy(proxyPort: number, host: string, originPort: number, ca: string, reqPath = "/hello"): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: host + ":" + originPort });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        resolve("CONNECT_STATUS_" + res.statusCode);
        socket.destroy();
        return;
      }
      const secure = tls.connect({ socket, ca, ...tunnelTlsIdentity(host), rejectUnauthorized: true }, () => {
        secure.write("GET " + reqPath + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
      });
      const chunks: Buffer[] = [];
      secure.on("data", (c) => chunks.push(c));
      secure.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      secure.on("error", () => resolve(Buffer.concat(chunks).toString("utf8") || "TLS_ERROR"));
    });
    req.on("response", (res) => resolve("CONNECT_STATUS_" + res.statusCode));
    req.on("error", reject);
    req.setTimeout(45000, () => reject(new Error("proxy timeout")));
    req.end();
  });
}

describe("Wave 2: canonical server_hs_sig digest matches Certbot", () => {
  it("builds SHA3-256 over the pipe-joined canonical fields", () => {
    const d = serverHandshakeDigest({ sidHex: "AB", pkTlsSha3Hex: "CD", aead: "AES-256-GCM", ssTlsMode: "pk_tls_bind", directionalNonces: true, window: 64 });
    expect(hex(d)).toBe(hex(sha3(utf8("ELYSIUMX2-SERVER-HS-V2|ab|cd|AES-256-GCM|pk_tls_bind|1||64"))));
  });
});

describe("Wave 2: per-host fail-closed PQC wire (no Christmas-light cascading)", () => {
  async function scenario(badMode: Mode) {
    const pem = selfSignedCert();
    const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: false, serverHsSig: true });
    const tamper = await startTamperProxy(origin.port, pem.key, pem.cert, badMode);
    const proxy = await startCookieProxy({ rejectUnauthorized: false });
    try {
      // Healthy host first, then the tampered host ("localhost" reaches the same origin through the tamper proxy).
      const good = await connectThroughProxy(proxy.port, "127.0.0.1", origin.port, proxy.caCertPem);
      const bad = await connectThroughProxy(proxy.port, "localhost", tamper.port, proxy.caCertPem);
      const goodAgain = await connectThroughProxy(proxy.port, "127.0.0.1", origin.port, proxy.caCertPem);
      const status = proxy.status();
      return {
        bad,
        good,
        goodAgain,
        badMode: status.find((s) => s.host === "localhost")?.mode,
        goodMode: status.find((s) => s.host === "127.0.0.1")?.mode,
      };
    } finally {
      await proxy.close();
      await tamper.close();
      await origin.close();
    }
  }

  it("accepts a valid server_hs_sig (two-party green) on both hosts", async () => {
    const r = await scenario("valid");
    expect(r.good).toContain("wrapped-ok");
    expect(r.bad).toContain("wrapped-ok");
    expect(r.badMode).toBe("TWO_PARTY_PQC");
    expect(r.goodMode).toBe("TWO_PARTY_PQC");
  }, 120000);

  for (const mode of ["missing", "bad", "stripped-advertised", "malformed", "drop-handshake"] as Mode[]) {
    it(mode + " server_hs_sig / handshake fails closed for that host only; the healthy host stays green", async () => {
      const r = await scenario(mode);
      expect(r.bad).toBe("CONNECT_STATUS_502");
      expect(r.badMode).toBe("FAIL_CLOSED");
      expect(r.good).toContain("wrapped-ok");
      expect(r.goodAgain).toContain("wrapped-ok");
      expect(r.goodMode).toBe("TWO_PARTY_PQC");
    }, 120000);
  }
});
