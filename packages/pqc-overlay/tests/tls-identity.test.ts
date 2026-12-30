import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { tunnelTlsIdentity } from "../src/tunnel-tls-identity.js";

describe("TLS tunnel identity without IP SNI", () => {
  let dir: string;
  let cert: Buffer;
  let server: tls.Server;
  let port: number;
  const sockets = new Set<net.Socket>();

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-tls-identity-"));
    const key = path.join(dir, "key.pem");
    const crt = path.join(dir, "cert.pem");
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
      "-keyout", key, "-out", crt, "-days", "1", "-nodes",
      "-subj", "/CN=localhost",
      "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
    ], { stdio: "ignore" });
    cert = fs.readFileSync(crt);
    server = tls.createServer({ key: fs.readFileSync(key), cert }, (s) => {
      sockets.add(s);
      s.on("error", () => {});
      s.end("verified");
    });
    server.on("tlsClientError", () => {});
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as net.AddressInfo).port;
  });

  afterAll(async () => {
    for (const s of sockets) s.destroy();
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  });

  async function connect(identity: string, trust = true): Promise<{ ok: boolean; code?: string }> {
    return new Promise((resolve) => {
      const raw = net.connect({ host: "127.0.0.1", port }, () => {
        const secure = tls.connect({
          socket: raw,
          ...(trust ? { ca: cert } : {}),
          ...tunnelTlsIdentity(identity),
          rejectUnauthorized: true,
        });
        sockets.add(secure);
        secure.on("secureConnect", () => { secure.destroy(); resolve({ ok: true }); });
        secure.on("error", (e: NodeJS.ErrnoException) => { secure.destroy(); resolve({ ok: false, code: e.code }); });
      });
      sockets.add(raw);
      raw.setTimeout(5000, () => {
        raw.destroy();
        resolve({ ok: false, code: "TIMEOUT" });
      });
      raw.on("error", (e: NodeJS.ErrnoException) => resolve({ ok: false, code: e.code }));
    });
  }

  it("omits SNI for IPv4 and IPv6 and retains it for DNS names", () => {
    expect(tunnelTlsIdentity("127.0.0.1").servername).toBe("");
    expect(tunnelTlsIdentity("::1").servername).toBe("");
    expect(tunnelTlsIdentity("[::1]").host).toBe("::1");
    expect(tunnelTlsIdentity("localhost").servername).toBe("localhost");
  });

  it("accepts matching IP and DNS identities without deprecation warnings", async () => {
    const warnings: Error[] = [];
    const listener = (warning: Error) => { warnings.push(warning); };
    process.on("warning", listener);
    try {
      for (const identity of ["127.0.0.1", "::1", "localhost", "[::1]"]) {
        await expect(connect(identity)).resolves.toEqual({ ok: true });
      }
      await new Promise<void>((resolve) => setImmediate(resolve));
      expect(warnings.filter((w) => (w as NodeJS.ErrnoException).code === "DEP0123")).toEqual([]);
    } finally {
      process.removeListener("warning", listener);
    }
  });

  it("rejects mismatched identities even when the tunnel itself uses 127.0.0.1", async () => {
    await expect(connect("127.0.0.2")).resolves.toEqual({ ok: false, code: "ERR_TLS_CERT_ALTNAME_INVALID" });
    await expect(connect("other.example")).resolves.toEqual({ ok: false, code: "ERR_TLS_CERT_ALTNAME_INVALID" });
    await expect(connect("127.0.0.1")).resolves.toEqual({ ok: true });
  });

  it("rejects untrusted certificates and empty identities", async () => {
    expect((await connect("127.0.0.1", false)).ok).toBe(false);
    expect(() => tunnelTlsIdentity("")).toThrow(TypeError);
    expect(() => tunnelTlsIdentity("  ")).toThrow(TypeError);
  });
});
