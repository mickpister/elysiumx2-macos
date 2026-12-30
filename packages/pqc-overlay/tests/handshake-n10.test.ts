import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import {
  completeWrapHandshake,
  connectOrigin,
  createKeyring,
  discoverWrap,
  startWrappedOrigin,
  tunnelHttp,
} from "../src/index.js";

function selfSignedCert(): { key: string; cert: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-n10-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", keyPath, "-out", certPath, "-days", "2", "-nodes",
    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  const key = fs.readFileSync(keyPath, "utf8");
  const cert = fs.readFileSync(certPath, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

type Rewrite = (json: Record<string, unknown>) => Record<string, unknown>;

/** TLS pass-through proxy that rewrites JSON bodies of HTTP responses coming back from the origin. */
async function startRewritingProxy(targetPort: number, key: string, cert: string, rewrite: Rewrite) {
  const server = tls.createServer({ key, cert }, (client) => {
    const upstream = tls.connect({ host: "127.0.0.1", port: targetPort, rejectUnauthorized: false });
    client.on("data", (d) => upstream.write(d));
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
        if (/content-type:\s*application\/json/i.test(header)) {
          try {
            body = Buffer.from(JSON.stringify(rewrite(JSON.parse(body.toString("utf8")))), "utf8");
          } catch {
            /* leave unchanged */
          }
        }
        const newHeader = header.replace(/content-length:\s*\d+/i, `Content-Length: ${body.length}`);
        client.write(Buffer.concat([Buffer.from(newHeader + "\r\n\r\n", "latin1"), body]));
      }
    });
    // Flush pending responses before ending the peer connection; destroy only on transport errors.
    const abort = () => {
      client.destroy();
      upstream.destroy();
    };
    const forwardEnd = (from: tls.TLSSocket, to: tls.TLSSocket) => {
      const finish = () => {
        if (to.destroyed) return;
        if (!to.writableEnded) to.end();
      };
      from.on("end", finish);
      from.on("close", finish);
    };
    forwardEnd(client, upstream);
    forwardEnd(upstream, client);
    client.on("error", abort);
    upstream.on("error", abort);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { port: (server.address() as net.AddressInfo).port, close: () => new Promise<void>((r) => server.close(() => r())) };
}

async function handshakeThrough(rewrite: Rewrite) {
  const { key, cert } = selfSignedCert();
  const origin = await startWrappedOrigin({ keyPem: key, certPem: cert, v2: false });
  const proxy = await startRewritingProxy(origin.port, key, cert, rewrite);
  try {
    const { socket, peer } = await connectOrigin({ host: "127.0.0.1", port: proxy.port, sid: Buffer.alloc(32), rejectUnauthorized: false } as never);
    const disc = await discoverWrap(socket, "127.0.0.1", peer.pkTls);
    expect(disc).not.toBe("absent");
    expect(disc).not.toBe("invalid");
    try {
      const session = await completeWrapHandshake(socket, "127.0.0.1", peer.pkTls, disc as Exclude<typeof disc, "absent" | "invalid">, createKeyring());
      const reply = await tunnelHttp(socket, "127.0.0.1", peer.pkTls, session, { method: "GET", path: "/hello" });
      return { ok: true as const, session, reply };
    } catch (error) {
      return { ok: false as const, error: error instanceof Error ? error.message : String(error) };
    } finally {
      socket.destroy();
    }
  } finally {
    await proxy.close();
    await origin.close();
  }
}

describe("N10: newer handshake reply fields", () => {
  it("accepts an unmodified handshake reply (legacy replies without newer fields stay compatible)", async () => {
    const r = await handshakeThrough((j) => j);
    expect(r.ok).toBe(true);
  }, 20000);

  it("rejects a reply that claims ephemeral X25519 mode but omits server_x25519_pub", async () => {
    const r = await handshakeThrough((j) => {
      if ("server_x25519_pub" in j || "directional_nonces" in j) {
        delete j.server_x25519_pub;
        j.ss_tls_mode = "x25519_ephemeral";
      }
      return j;
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toContain("server_x25519_pub");
  }, 20000);

  it("rejects a reply whose sync_mac does not authenticate the derived session keys", async () => {
    const r = await handshakeThrough((j) => {
      if ("server_x25519_pub" in j || "directional_nonces" in j) j.sync_mac = Buffer.alloc(32, 7).toString("base64");
      return j;
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toContain("sync_mac");
  }, 20000);
});
