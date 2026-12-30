import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { Socket, createServer, type AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { startCookieProxy } from "../src/proxy.js";
import { startWrappedOrigin } from "../src/index.js";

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

function connectThroughProxy(proxyPort: number, host: string, originPort: number, ca: string, reqPath = "/hello", delayMs = 0): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: host + ":" + originPort });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        resolve("CONNECT_STATUS_" + res.statusCode);
        socket.destroy();
        return;
      }
      const secure = tls.connect({ socket, ca, servername: host, rejectUnauthorized: true }, () => {
        setTimeout(() => { secure.write("GET " + reqPath + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"); }, delayMs);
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

describe("PQC proxy reconnect after idle origin connection closes", () => {
  const cases = [
    { substituteCertificate: false, afterHandshake: false },
    { substituteCertificate: true, afterHandshake: false },
    { substituteCertificate: false, afterHandshake: true },
    { substituteCertificate: true, afterHandshake: true },
  ];
  for (const { substituteCertificate, afterHandshake } of cases) {
    it((substituteCertificate
      ? "fails closed for that host only when the reconnected origin presents a different certificate "
      : "reconnects to the same verified origin when the idle connection closed ") + (afterHandshake ? "after the handshake" : "during DNS checks"), async () => {
      const pem = selfSignedCert();
      const otherPem = selfSignedCert();
      // Simulate an origin that expires idle connections quickly, as Node's default does.
      const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: false, serverHsSig: true, keepAliveTimeoutMs: 5000 });
      const other = await startWrappedOrigin({ keyPem: otherPem.key, certPem: otherPem.cert, v2: false, serverHsSig: true });
      const healthy = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: false, serverHsSig: true });
      // Raw TCP forwarder: the first two connections (proxy session + discovery) reach the original origin.
      // An optional third connection (handshake reconnect) reaches an origin with a different certificate.
      let count = 0;
      const sockets = new Set<import("node:net").Socket>();
      const front = createServer((client) => {
        count++;
        const target = substituteCertificate && count >= 3 ? other.port : origin.port;
        const upstream = new Socket();
        sockets.add(client);
        sockets.add(upstream);
        upstream.connect(target, "127.0.0.1");
        client.pipe(upstream);
        upstream.pipe(client);
        const close = () => { client.destroy(); upstream.destroy(); };
        client.on("error", close);
        upstream.on("error", close);
      });
      await new Promise<void>((r) => front.listen(0, r));
      const frontPort = (front.address() as AddressInfo).port;
      const proxy = await startCookieProxy({
        rejectUnauthorized: false,
        txtLookup: async (name) => {
          // Two lookups of 3.5 s exceed Node's default 5 s keep-alive timeout.
          if (!afterHandshake && name.endsWith("localhost")) await new Promise((r) => setTimeout(r, 3500));
          return [];
        },
      });
      try {
        const slow = await connectThroughProxy(proxy.port, "localhost", frontPort, proxy.caCertPem, "/hello", afterHandshake ? 7000 : 0);
        const good = await connectThroughProxy(proxy.port, "127.0.0.1", healthy.port, proxy.caCertPem);
        const status = proxy.status();
        if (substituteCertificate) {
          expect(slow).toBe(afterHandshake ? "" : "CONNECT_STATUS_502");
          expect(status.find((s) => s.host === "localhost")?.mode).toBe("FAIL_CLOSED");
        } else {
          expect(slow).toContain("wrapped-ok");
          expect(status.find((s) => s.host === "localhost")?.mode).toBe("TWO_PARTY_PQC");
        }
        expect(count).toBeGreaterThanOrEqual(3);
        expect(good).toContain("wrapped-ok");
        expect(status.find((s) => s.host === "127.0.0.1")?.mode).toBe("TWO_PARTY_PQC");
      } finally {
        for (const s of sockets) s.destroy();
        await new Promise<void>((r) => front.close(() => r()));
        await proxy.close();
        await origin.close();
        await other.close();
        await healthy.close();
      }
    }, 100000);
  }
});
