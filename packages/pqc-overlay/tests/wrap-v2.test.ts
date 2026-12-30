import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { tunnelTlsIdentity } from "../src/tunnel-tls-identity.js";
import { describe, expect, it } from "vitest";
import { startCookieProxy } from "../src/proxy.js";
import { certbotZkProve, certbotZkVerify, compressP256, schnorrProve, schnorrVerify, p256PublicFromSecret } from "../src/schnorr.js";
import { startWrappedOrigin } from "../src/wrapper.js";
import { random } from "../src/bytes.js";

function certs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-wrap-v2-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"], { stdio: "ignore" });
  return { key: fs.readFileSync(key, "utf8"), cert: fs.readFileSync(cert, "utf8") };
}

function connectThroughProxy(proxyPort: number, originPort: number, ca: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: `127.0.0.1:${originPort}` });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`proxy status ${res.statusCode}`));
        return;
      }
      const secure = tls.connect({ socket, ca, ...tunnelTlsIdentity("127.0.0.1"), rejectUnauthorized: true }, () => {
        secure.write("GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
      });
      const chunks: Buffer[] = [];
      secure.on("data", (c) => chunks.push(c));
      secure.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      secure.on("error", reject);
    });
    req.on("response", (res) => {
      res.resume();
      reject(new Error(`proxy status ${res.statusCode}`));
    });
    req.on("error", reject);
    req.setTimeout(20000, () => {
      req.destroy();
      reject(new Error("proxy timeout"));
    });
    req.end();
  });
}

describe("green lock v1 and v2", () => {
  it("verifies a Fiat-Shamir P-256 Schnorr proof", () => {
    const secret = random(32);
    const childPk = p256PublicFromSecret(secret);
    const nonce = random(32);
    const proof = schnorrProve(secret, childPk, nonce, random(32));
    expect(schnorrVerify(childPk, nonce, proof.R, proof.s)).toBe(true);
    proof.s[0] ^= 1;
    expect(schnorrVerify(childPk, nonce, proof.R, proof.s)).toBe(false);
  });

  it("verifies the Certbot Fiat-Shamir proof over compressed P-256 points", () => {
    const secret = random(32);
    const pkTls = random(64);
    const sid = random(32);
    const challenge = random(32);
    const proof = certbotZkProve(secret, pkTls, challenge, sid, random(32));
    expect(proof.yBytes).toEqual(compressP256(p256PublicFromSecret(secret)));
    expect(proof.rBytes.length).toBe(33);
    expect(proof.sBytes.length).toBe(32);
    expect(certbotZkVerify(proof.rBytes, proof.yBytes, proof.sBytes, pkTls, challenge, sid)).toBe(true);
    proof.sBytes[0] ^= 1;
    expect(certbotZkVerify(proof.rBytes, proof.yBytes, proof.sBytes, pkTls, challenge, sid)).toBe(false);
  });

  it("turns the lock green for a v2 wrapper after delegation, ZK-PoK, and an unconfigured DNS anchor", async () => {
    const pem = certs();
    const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: true });
    const proxy = await startCookieProxy({ rejectUnauthorized: false, txtLookup: async () => [] });
    try {
      const body = await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem);
      expect(body).toContain("wrapped-ok");
      const bound = proxy.status().find((item) => item.host === "127.0.0.1");
      expect(bound?.mode).toBe("TWO_PARTY_PQC");
      expect(bound?.lock.lock).toBe("green");
      expect(bound?.lock.protocolVersion).toBe("v2");
      expect(bound?.lock.parentBinding).toBe("verified");
      expect(bound?.lock.childDelegation).toBe("verified");
      expect(bound?.lock.zkPok).toBe("verified");
      expect(bound?.lock.dnsAnchor).toBe("unconfigured");
      expect(bound?.lock.suite).toBe("ML-KEM + ML-DSA-65 + K_sess AEAD");
    } finally {
      await proxy.close();
      await origin.close();
    }
  });

  it("fails closed when the child delegation is tampered", async () => {
    const pem = certs();
    const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: true, tamperDelegation: true });
    const proxy = await startCookieProxy({ rejectUnauthorized: false, txtLookup: async () => [] });
    try {
      await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem).catch(() => "");
      const bound = proxy.status().find((item) => item.host === "127.0.0.1");
      expect(bound?.mode).toBe("FAIL_CLOSED");
      expect(bound?.lock.lock).toBe("red");
    } finally {
      await proxy.close();
      await origin.close();
    }
  });

  it("fails closed when a published DNS TXT anchor mismatches child_dsa_sha3", async () => {
    const pem = certs();
    const origin = await startWrappedOrigin({ keyPem: pem.key, certPem: pem.cert, v2: true });
    const proxy = await startCookieProxy({
      rejectUnauthorized: false,
      txtLookup: async () => ["child_dsa_sha3=" + "ab".repeat(32)],
    });
    try {
      await connectThroughProxy(proxy.port, origin.port, proxy.caCertPem).catch(() => "");
      const bound = proxy.status().find((item) => item.host === "127.0.0.1");
      expect(bound?.mode).toBe("FAIL_CLOSED");
      expect(bound?.lock.lock).toBe("red");
    } finally {
      await proxy.close();
      await origin.close();
    }
  });
});
