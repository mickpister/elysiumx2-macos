import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { describe, expect, it } from "vitest";
import { equal, fingerprint, random } from "../src/bytes.js";
import { deriveHybridKeys } from "../src/kdf.js";
import { createKeyring, signBinding, verifyBinding } from "../src/keyring.js";
import { OverlaySession } from "../src/session.js";
import { connectOrigin, spkiFromCertificate } from "../src/tls.js";

function selfSigned(name: string): { keyPem: string; certPem: string; dir: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-tls-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes", "-subj", `/CN=${name}`], {
    stdio: "ignore",
  });
  return { keyPem: fs.readFileSync(keyPath, "utf8"), certPem: fs.readFileSync(certPath, "utf8"), dir };
}

function listen(cert: { keyPem: string; certPem: string }, maxVersion: tls.SecureVersion): Promise<{ port: number; close: () => void }> {
  const server = tls.createServer(
    {
      key: cert.keyPem,
      cert: cert.certPem,
      minVersion: "TLSv1",
      maxVersion,
      ciphers: "DEFAULT:@SECLEVEL=0",
    },
    (socket) => socket.end("ok"),
  );
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      resolve({ port, close: () => server.close() });
    });
  });
}

describe("universal pk_TLS binding", () => {
  it("binds a legacy self-signed TLS 1.2 leaf certificate and fails closed when the certificate changes", async () => {
    const first = selfSigned("legacy-one.test");
    const second = selfSigned("legacy-two.test");
    const server = await listen(first, "TLSv1.2");
    const sid = random(32);
    const { socket, peer } = await connectOrigin({
      host: "127.0.0.1",
      port: server.port,
      sid,
      rejectUnauthorized: false,
      maxVersion: "TLSv1.2",
      servername: "legacy-one.test",
    });
    expect(peer.tlsVersion).toBe("TLSv1.2");
    expect(peer.authorized).toBe(false);
    const expected = spkiFromCertificate(new (await import("node:crypto")).X509Certificate(first.certPem).raw);
    expect(equal(peer.pkTls, expected)).toBe(true);

    const ring = createKeyring();
    const sigma = signBinding(ring, peer.pkTls, sid);
    expect(verifyBinding(ring.mlDsaPublic, peer.pkTls, sid, sigma)).toBe(true);

    const session = new OverlaySession({ keyring: ring });
    session.bind({
      host: "legacy-one.test",
      tlsVersion: peer.tlsVersion,
      pkTls: peer.pkTls,
      ssTls: peer.ssTls,
      sid,
    });
    const keys = deriveHybridKeys({
      sid,
      ssPqc: session.ssPqc!,
      ssTls: peer.ssTls,
      pkTls: peer.pkTls,
      sigmaBr: session.sigmaBr!,
    });
    expect(equal(keys.kSess, session.secrets!.kSess)).toBe(true);
    expect(equal(keys.kCookie, session.secrets!.kCookie)).toBe(true);
    expect(equal(keys.kSync, session.secrets!.kSync)).toBe(true);
    expect(session.status().tlsVersion).toBe("TLSv1.2");
    expect(session.status().pkTlsFingerprint).toBe(fingerprint(peer.pkTls));

    session.sealCookie("https://legacy-one.test", "session", "legacy-cookie");
    expect(session.openCookie("https://legacy-one.test", "session", peer.pkTls, sid)).toBe("legacy-cookie");

    socket.end();
    server.close();

    const rotated = await listen(second, "TLSv1.2");
    const next = await connectOrigin({
      host: "127.0.0.1",
      port: rotated.port,
      sid,
      rejectUnauthorized: false,
      maxVersion: "TLSv1.2",
      servername: "legacy-two.test",
    });
    expect(equal(next.peer.pkTls, peer.pkTls)).toBe(false);
    expect(session.observeCertificate(next.peer.pkTls)).toBe(false);
    expect(session.state).toBe("FAIL_CLOSED");
    expect(session.secrets).toBeNull();
    expect(session.vault == null || session.vault.closed).toBe(true);
    expect(session.openCookie("https://legacy-one.test", "session", next.peer.pkTls, sid)).toBeNull();
    next.socket.end();
    rotated.close();
  });

  it("extracts pk_TLS and binds on TLS 1.0 and TLS 1.1 origins", async () => {
    for (const version of ["TLSv1", "TLSv1.1"] as const) {
      const cert = selfSigned(`legacy-${version}.test`);
      const server = await listen(cert, version);
      const sid = random(32);
      const { socket, peer } = await connectOrigin({
        host: "127.0.0.1",
        port: server.port,
        sid,
        rejectUnauthorized: false,
        minVersion: version,
        maxVersion: version,
        servername: `legacy-${version}.test`,
      });
      expect(peer.tlsVersion).toBe(version);
      const session = new OverlaySession();
      session.bind({ host: "legacy.test", tlsVersion: peer.tlsVersion, pkTls: peer.pkTls, ssTls: peer.ssTls, sid });
      expect(session.state).toBe("ACTIVE");
      expect(session.secrets?.kSess).toHaveLength(32);
      expect(session.secrets?.kCookie).toHaveLength(32);
      expect(session.secrets?.kSync).toHaveLength(32);
      socket.end();
      server.close();
    }
  });
});
