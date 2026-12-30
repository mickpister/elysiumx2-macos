import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { tunnelTlsIdentity } from "../src/tunnel-tls-identity.js";
import { describe, expect, it } from "vitest";
import { startCookieProxy } from "../src/proxy.js";
import { UNIDIRECTIONAL_WARNING, WRAPPER_REPO } from "../src/wrap.js";
import { startWrappedOrigin } from "../src/wrapper.js";

function certs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-wrap-origin-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"], { stdio: "ignore" });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert), keyPath: key, certPath: cert };
}

function connectThroughProxy(proxyPort: number, originPort: number, ca: string, requestPath = "/hello"): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `127.0.0.1:${originPort}` });
    req.on("connect", (_res, socket) => {
      const secure = tls.connect({ socket, ca, ...tunnelTlsIdentity("127.0.0.1"), rejectUnauthorized: true }, () => {
        secure.write(`GET ${requestPath} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`);
      });
      const chunks: Buffer[] = [];
      secure.on("data", (c) => chunks.push(c));
      secure.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      secure.on("error", reject);
    });
    req.on("error", reject);
    req.setTimeout(20000, () => reject(new Error("proxy timeout")));
    req.end();
  });
}

describe("two-party wrapper lock modes", () => {
  it("keeps an ordinary HTTPS origin in unidirectional maroon mode and surfaces the wrapper warning", async () => {
    const pem = certs();
    const origin = https.createServer({ key: pem.key, cert: pem.cert, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }, (_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "content-length": 2 });
      res.end("ok");
    });
    await new Promise<void>((resolve) => origin.listen(0, "127.0.0.1", () => resolve()));
    const originPort = (origin.address() as { port: number }).port;
    const proxy = await startCookieProxy({ rejectUnauthorized: false });
    const body = await connectThroughProxy(proxy.port, originPort, proxy.caCertPem, "/");
    expect(body).toContain("ok");
    const bound = proxy.status().find((item) => item.host === "127.0.0.1");
    expect(bound?.mode).toBe("UNIDIRECTIONAL");
    expect(bound?.lock.lock).toBe("maroon");
    expect(bound?.lock.warning).toBe(UNIDIRECTIONAL_WARNING);
    expect(bound?.lock.wrapperRepo).toBe(WRAPPER_REPO);
    expect(bound?.lock.layer).toBe("Unidirectional Browser-Side PQC Overlay + Tier-2 Cookie Vault");
    await proxy.close();
    origin.close();
  });

  it("completes the two-party handshake, turns the lock green, and round-trips HTTP through the K_sess tunnel", async () => {
    const pem = certs();
    const origin = await startWrappedOrigin({ keyPem: pem.key.toString(), certPem: pem.cert.toString() });
    const proxy = await startCookieProxy({ rejectUnauthorized: false });
    const body = await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem, "/hello");
    expect(body).toContain("wrapped-ok");
    const bound = proxy.status().find((item) => item.host === "127.0.0.1");
    expect(bound?.mode).toBe("TWO_PARTY_PQC");
    expect(bound?.lock.lock).toBe("green");
    expect(bound?.lock.title).toBe("Full Two-Party Post-Quantum Encryption (PQC-to-PQC Active)");
    expect(bound?.lock.suite).toBe("ML-KEM + ML-DSA-65 + K_sess AEAD");
    expect(bound?.lock.endToEnd).toBe(true);
    expect(bound?.fingerprint).toHaveLength(64);
    await proxy.close();
    await origin.close();
  });
});
