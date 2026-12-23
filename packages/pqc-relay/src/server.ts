import crypto from "node:crypto";
import https from "node:https";
import tls from "node:tls";
import {
  CookieVault,
  SyncMachine,
  aeadOpen,
  cookieAad,
  createKeyring,
  deriveHybridKeys,
  envelopeNonce,
  equal,
  exportSsTls,
  fromHex,
  hex,
  kemDecapsulate,
  random,
  spkiFromCertificate,
  syncMac,
  uint64be,
  verifyBackup,
  verifyBinding,
  concat,
  type DynamicKeyring,
  type HybridSecrets,
  type KemName,
} from "@elysiumx2/pqc-overlay";

export interface RelayOptions {
  keyPem: string;
  certPem: string;
  host?: string;
  port?: number;
  minVersion?: tls.SecureVersion;
  maxVersion?: tls.SecureVersion;
  kem?: KemName;
}

interface LiveSession {
  sid: Uint8Array;
  secrets: HybridSecrets | null;
  sync: SyncMachine;
  vault: CookieVault | null;
  pkTls: Uint8Array;
}

export interface RunningRelay {
  port: number;
  keyring: DynamicKeyring;
  pkTls: Uint8Array;
  close: () => Promise<void>;
}

function json(res: { writeHead: (status: number, headers: Record<string, string | number>) => void; end: (body: string) => void }, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  res.end(text);
}

function readBody(req: NodeJS.ReadableStream): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.from(c)));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function zeroizeLive(live: LiveSession): void {
  if (live.secrets) {
    live.secrets.prk.fill(0);
    live.secrets.kSess.fill(0);
    live.secrets.kCookie.fill(0);
    live.secrets.kSync.fill(0);
  }
  live.secrets = null;
  live.vault?.zeroize();
  live.vault = null;
  live.sync.failClosed(live.sync.failReason || "fail-closed");
}

export async function startRelay(options: RelayOptions): Promise<RunningRelay> {
  const kem = options.kem ?? "ML-KEM-768";
  const keyring = createKeyring(kem);
  const cert = new crypto.X509Certificate(options.certPem);
  const pkTls = spkiFromCertificate(cert.raw);
  const sessions = new Map<tls.TLSSocket, LiveSession>();

  const server = https.createServer(
    {
      key: options.keyPem,
      cert: options.certPem,
      minVersion: options.minVersion ?? "TLSv1",
      maxVersion: options.maxVersion ?? "TLSv1.3",
      ciphers: "DEFAULT:@SECLEVEL=0",
      secureOptions: crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT,
    },
    (req, res) => {
      void (async () => {
        const socket = req.socket as tls.TLSSocket;
        try {
          if (req.method === "GET" && req.url === "/v1/offer") {
            const sid = random(32);
            sessions.set(socket, { sid, secrets: null, sync: new SyncMachine(), vault: null, pkTls });
            json(res, 200, {
              sid: hex(sid),
              kem,
              pkPqc: hex(keyring.kem.publicKey),
              pkTls: hex(pkTls),
              tlsVersion: socket.getProtocol(),
              relayFingerprint: keyring.fingerprint,
            });
            return;
          }
          const live = sessions.get(socket);
          if (!live) {
            json(res, 409, { error: "offer required" });
            return;
          }
          if (req.method === "POST" && req.url === "/v1/handshake") {
            const body = JSON.parse(await readBody(req)) as { pkBr: string; slhPk: string; ct: string; sigma: string; slhSig: string };
            const pkBr = fromHex(body.pkBr);
            const sigma = fromHex(body.sigma);
            if (!verifyBinding(pkBr, pkTls, live.sid, sigma) || !verifyBackup(fromHex(body.slhPk), pkTls, live.sid, fromHex(body.slhSig))) {
              zeroizeLive(live);
              json(res, 401, { error: "binding signature rejected", state: live.sync.state });
              return;
            }
            const ssPqc = kemDecapsulate(kem, keyring.kem.secretKey, fromHex(body.ct));
            const ssTls = exportSsTls(socket, live.sid);
            live.secrets = deriveHybridKeys({ sid: live.sid, ssPqc, ssTls, pkTls, sigmaBr: sigma });
            live.vault = new CookieVault(live.secrets.kCookie, pkTls, live.sid);
            live.sync.handshakeOk();
            ssPqc.fill(0);
            json(res, 200, { ok: true, state: live.sync.state, tlsVersion: socket.getProtocol() });
            return;
          }
          if (req.method === "POST" && req.url === "/v1/envelope") {
            if (!live.secrets) {
              json(res, 440, { error: "no session keys", state: live.sync.state });
              return;
            }
            const body = JSON.parse(await readBody(req)) as { n: number; ciphertext: string; tag: string };
            const nonce = envelopeNonce(live.secrets.kSess, body.n);
            const aad = concat(uint64be(body.n), cookieAad(pkTls, live.sid, body.n));
            const plain = aeadOpen("AES-256-GCM", live.secrets.kSess, nonce, { ciphertext: fromHex(body.ciphertext), tag: fromHex(body.tag) }, aad);
            const verdict = live.sync.accept(body.n, plain != null);
            if (verdict !== "accepted" || !plain) {
              if (live.sync.state === "FAIL_CLOSED") zeroizeLive(live);
              json(res, 440, { error: "envelope rejected", state: live.sync.state, zeroized: live.secrets == null });
              return;
            }
            json(res, 200, { ok: true, nRx: live.sync.nRx, echo: hex(plain) });
            return;
          }
          if (req.method === "POST" && req.url === "/v1/drop") {
            live.sync.detectDrop();
            json(res, 200, { state: live.sync.state, diskWritesHeld: live.sync.diskWritesHeld });
            return;
          }
          if (req.method === "POST" && req.url === "/v1/resync") {
            if (!live.secrets) {
              json(res, 440, { error: "no session keys", state: live.sync.state });
              return;
            }
            const body = JSON.parse(await readBody(req)) as { nLast: number; mac: string };
            live.sync.linkRestored();
            const expected = syncMac(live.secrets.kSync, live.sid, body.nLast, pkTls);
            const ok = equal(expected, fromHex(body.mac)) && body.nLast >= live.sync.nRx;
            const accepted = live.sync.resync(body.nLast, ok);
            if (!accepted) zeroizeLive(live);
            json(res, accepted ? 200 : 440, { ok: accepted, state: live.sync.state, nRx: live.sync.nRx, zeroized: live.secrets == null });
            return;
          }
          if (req.method === "GET" && req.url === "/v1/status") {
            json(res, 200, {
              state: live.sync.state,
              nRx: live.sync.nRx,
              nTx: live.sync.nTx,
              zeroized: live.secrets == null,
              tlsVersion: socket.getProtocol(),
              pkTls: hex(pkTls),
            });
            return;
          }
          json(res, 404, { error: "not found" });
        } catch (err) {
          json(res, 500, { error: err instanceof Error ? err.message : "relay error" });
        }
      })();
    },
  );

  await new Promise<void>((resolve) => server.listen(options.port ?? 0, options.host ?? "127.0.0.1", () => resolve()));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    port,
    keyring,
    pkTls,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
