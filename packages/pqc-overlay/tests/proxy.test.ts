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

function certs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-proxy-origin-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"], { stdio: "ignore" });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

function connectThroughProxy(proxyPort: number, originPort: number, ca: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `127.0.0.1:${originPort}` });
    req.on("connect", (_res, socket) => {
      const secure = tls.connect({ socket, ca, ...tunnelTlsIdentity("127.0.0.1"), rejectUnauthorized: true }, () => {
        secure.write("GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
      });
      const chunks: Buffer[] = [];
      secure.on("data", (c) => chunks.push(c));
      secure.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      secure.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}

describe("desktop cookie proxy", () => {
  it("binds a TLS 1.2 origin certificate and seals Set-Cookie before the browser stores it", async () => {
    const pem = certs();
    const origin = https.createServer({ key: pem.key, cert: pem.cert, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }, (_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "content-length": 2, "set-cookie": "sid=legacy-secret; Path=/" });
      res.end("ok");
    });
    await new Promise<void>((resolve) => origin.listen(0, "127.0.0.1", () => resolve()));
    const originPort = (origin.address() as { port: number }).port;
    const proxy = await startCookieProxy({ rejectUnauthorized: false });
    const body = await connectThroughProxy(proxy.port, originPort, proxy.caCertPem);
    expect(body).toContain("ok");
    expect(body.toLowerCase()).not.toContain("set-cookie:");
    const bound = proxy.status().find((item) => item.host === "127.0.0.1");
    expect(bound?.tlsVersion).toBe("TLSv1.2");
    expect(bound?.fingerprint).toHaveLength(64);
    expect(bound?.sealed).toBe(1);
    const session = proxy.origins.get("127.0.0.1")!;
    expect(session.openCookie("https://127.0.0.1", "sid", session.binding!.pkTls, session.binding!.sid)).toBe("legacy-secret");
    await proxy.close();
    origin.close();
  });

  it("fails closed and zeroizes keys when a later CONNECT presents a different leaf certificate", async () => {
    const first = certs();
    const second = certs();
    const originA = https.createServer({ key: first.key, cert: first.cert, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }, (_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "content-length": 2 });
      res.end("ok");
    });
    const originB = https.createServer({ key: second.key, cert: second.cert, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }, (_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "content-length": 2 });
      res.end("no");
    });
    await new Promise<void>((resolve) => originA.listen(0, "127.0.0.1", () => resolve()));
    await new Promise<void>((resolve) => originB.listen(0, "127.0.0.1", () => resolve()));
    const portA = (originA.address() as { port: number }).port;
    const portB = (originB.address() as { port: number }).port;
    const proxy = await startCookieProxy({ rejectUnauthorized: false });
    const body = await connectThroughProxy(proxy.port, portA, proxy.caCertPem);
    expect(body).toContain("ok");
    const session = proxy.origins.get("127.0.0.1")!;
    expect(session.state).toBe("ACTIVE");
    expect(session.secrets).not.toBeNull();
    const rejected = await new Promise<string>((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: proxy.port, method: "CONNECT", path: `127.0.0.1:${portB}` });
      req.on("connect", (res) => resolve(res.statusCode === 200 ? "opened" : "closed"));
      req.on("response", (res) => resolve(res.statusCode === 200 ? "opened" : "closed"));
      req.on("error", () => resolve("closed"));
      req.setTimeout(8000, () => reject(new Error("proxy timeout")));
      req.end();
    });
    expect(rejected).toBe("closed");
    expect(session.state).toBe("FAIL_CLOSED");
    expect(session.secrets).toBeNull();
    expect(session.status().keysZeroized).toBe(true);
    expect(session.vault).toBeNull();
    await proxy.close();
    originA.close();
    originB.close();
  });
});
