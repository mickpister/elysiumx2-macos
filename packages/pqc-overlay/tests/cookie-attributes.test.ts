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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-cookie-attrs-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      key,
      "-out",
      cert,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ],
    { stdio: "ignore" },
  );
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

function request(proxyPort: number, host: string, originPort: number, ca: string, reqPath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: host + ":" + originPort });
    req.on("connect", (_res, socket) => {
      const secure = tls.connect({ socket, ca, ...tunnelTlsIdentity(host), rejectUnauthorized: true }, () => {
        secure.write("GET " + reqPath + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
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

describe("desktop cookie vault attribute preservation", () => {
  it("preserves Domain, Path and Expires, scopes cookies by Path, and drops expired / deleted cookies", async () => {
    const pem = certs();
    const future = new Date(Date.now() + 86400_000).toUTCString();
    const origin = https.createServer({ key: pem.key, cert: pem.cert }, (req, res) => {
      const headers: Record<string, string | string[]> = { "content-type": "text/plain" };
      if (req.url === "/login") {
        headers["set-cookie"] = [
          "sid=abc; Domain=localhost; Path=/app; Expires=" + future + "; Secure; HttpOnly; SameSite=Lax",
          "gone=1; Path=/; Max-Age=0",
        ];
      }
      const body = "cookie:" + (req.headers.cookie || "");
      res.writeHead(200, headers);
      res.end(body);
    });
    await new Promise<void>((r) => origin.listen(0, "127.0.0.1", r));
    const port = (origin.address() as { port: number }).port;
    const proxy = await startCookieProxy({ rejectUnauthorized: false });
    try {
      await request(proxy.port, "localhost", port, proxy.caCertPem, "/login");
      const session = proxy.origins.get("localhost")!;
      const attrs = session.cookieAttributes("https://localhost", "sid")!;
      expect(attrs.domain).toBe("localhost");
      expect(attrs.domainAttribute).toBe(true);
      expect(attrs.path).toBe("/app");
      expect(attrs.expiresAt).toBe(Date.parse(future));
      expect(attrs.secure).toBe(true);
      expect(attrs.httpOnly).toBe(true);
      expect(attrs.sameSite).toBe("Lax");

      const serialized = session.vault!.serialize();
      const row = serialized.find((c) => c.name === "sid")!;
      expect(row.domain).toBe("localhost");
      expect(row.path).toBe("/app");
      expect(row.expires).toBe(future);
      expect(serialized.find((c) => c.name === "gone")).toBeUndefined();
      // Value stays the plain cookie value (backward compatible).
      expect(session.openCookie("https://localhost", "sid", session.binding!.pkTls, session.binding!.sid)).toBe("abc");

      const inScope = await request(proxy.port, "localhost", port, proxy.caCertPem, "/app/page");
      expect(inScope).toContain("cookie:sid=abc");

      const outOfScope = await request(proxy.port, "localhost", port, proxy.caCertPem, "/other");
      expect(outOfScope).not.toContain("sid=abc");
    } finally {
      await proxy.close();
      origin.closeAllConnections?.();
      origin.close();
    }
  }, 30000);
});
