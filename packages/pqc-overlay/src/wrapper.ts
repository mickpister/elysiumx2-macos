import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import crypto from "node:crypto";
import https from "node:https";
import { fromHex, hex, sha3 } from "./bytes.js";
import { syncMac } from "./kdf.js";
import { endpointFirewallHash, normalizeEndpointFirewallPolicy } from "./cert-firewall.js";
import { canonicalDelegationBytes } from "./wrap-v2.js";
import { spkiBase64 } from "./parent-sig.js";
import { generateParentEcdsa, signEcdsaP256, signMlDsa65 } from "./hybrid-sig.js";
import { canonicalJson } from "./canonical.js";
import { buildAnchorEnvelope, completePayload, parentFingerprint, toIso8601 } from "./ipfs-lock.js";
import { CERTBOT_SIG_ALG, compressedP256 } from "./hybrid-sig.js";
import { childDelegationDigest } from "./wrap-v2.js";
import { createKeyring, type DynamicKeyring } from "./keyring.js";
import { serverHandshakeDigest } from "./wrap.js";
import { spkiFromCertificate } from "./tls.js";
import { random } from "./bytes.js";
import {
  WRAP_HANDSHAKE,
  WRAP_HEADER,
  WRAP_PROTOCOL_V2,
  WRAP_TUNNEL,
  WRAP_WELL_KNOWN,
  WRAP_ZK_CHALLENGE,
  acceptWrapHandshake,
  buildDiscovery,
  openTunnel,
  sealTunnel,
  type WrapSession,
} from "./wrap.js";
import { answerCertbotZkChallenge, answerZkChallenge, buildChildDelegation, zkPubYCompressed } from "./wrap-v2.js";

export interface WrappedOrigin {
  port: number;
  pkTls: Uint8Array;
  keyring: DynamicKeyring;
  dnsTxt: string[];
  dnsTxtV6: string[];
  anchorBytes: Uint8Array | null;
  ipfsCid: string | null;
  close: () => Promise<void>;
}

function json(res: { writeHead: (status: number, headers: Record<string, string | number>) => void; end: (body: string) => void }, status: number, body: unknown, extra: Record<string, string> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text), [WRAP_HEADER]: "v1; relay=/.well-known/elysiumx2-pqc/handshake", ...extra });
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

export async function startWrappedOrigin(options: {
  keyPem: string;
  certPem: string;
  host?: string;
  /** Idle timeout for connections between discovery, handshake and tunnel requests. */
  keepAliveTimeoutMs?: number;
  port?: number;
  v2?: boolean;
  tamperDelegation?: boolean;
  certFirewall?: boolean;
  /** Wave 2: advertise handshake_capabilities.server_hs_sig and sign handshake replies (Certbot parity). */
  serverHsSig?: boolean;
  ipfs?: boolean | { issuedAt?: number; expiresAt?: number; epoch?: number; prevCid?: string | null; parent?: ReturnType<typeof generateParentEcdsa> };
  content?: (method: string, path: string, body: string) => { status: number; headers?: Record<string, string>; body: string };
}): Promise<WrappedOrigin> {
  const keyring = createKeyring();
  const cert = new crypto.X509Certificate(options.certPem);
  const pkTls = spkiFromCertificate(cert.raw);
  const childSecret = random(32);
  const parentEcdsa = typeof options.ipfs === "object" && options.ipfs.parent ? options.ipfs.parent : generateParentEcdsa();
  const sessions = new Map<string, WrapSession>();
  let boundPort = options.port ?? 0;
  let anchorBytes: Uint8Array | null = null;
  let ipfsCid: string | null = null;
  let dnsTxt: string[] = [];
  const dnsTxtV6: string[] = [];
  const hostName = (options.host || "127.0.0.1").toLowerCase();
  const content = options.content ?? ((_method, path) => ({ status: 200, headers: { "content-type": "text/plain" }, body: path === "/hello" ? "wrapped-ok" : "ok" }));

  const server = https.createServer(
    {
      key: options.keyPem,
      cert: options.certPem,
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.3",
    },
    (req, res) => {
      void (async () => {
        const url = req.url || "/";
        if (req.method === "GET" && url === WRAP_WELL_KNOWN) {
          const discovery = buildDiscovery(pkTls, keyring);
          if (options.serverHsSig) {
            discovery.handshake_capabilities = { directional_nonces: true, x25519_ephemeral: true, server_hs_sig: true };
          }
          if (options.v2) {
            const delegation = buildChildDelegation(pkTls, childSecret, keyring.mlDsaSecret);
            const childDsaSha3 = hex(sha3(keyring.mlDsaPublic));
            const hybrid = Boolean(options.ipfs || options.certFirewall);
            const digest = childDelegationDigest(pkTls, fromHex(delegation.child_pk));
            const policy = options.certFirewall || options.ipfs
              ? normalizeEndpointFirewallPolicy({
                  root_domain: hostName,
                  allowed_hosts: [hostName],
                  bound_ips: ["127.0.0.1"],
                  bound_ports: [boundPort],
                })
              : null;
            const firewall = policy
              ? {
                  ...policy,
                  domain: hostName,
                  subdomains: [] as string[],
                  ep_sha3: endpointFirewallHash(policy),
                }
              : undefined;
            const issuedAt = new Date().toISOString();
            const validUntil = new Date(Date.now() + 86400 * 30 * 1000).toISOString();
            const parentRootSpki = spkiBase64(crypto.createPublicKey(parentEcdsa.privateKey));
            const certbotDelegation = {
              ...delegation,
              version: 2,
              domain: hostName,
              pk_tls_sha3_256: hex(sha3(pkTls)),
              pk_child_dsa_sha3_256: childDsaSha3,
              ml_kem_suite: discovery.ml_kem_suite,
              ml_kem_pk: discovery.ml_kem_pk,
              ml_dsa_pk: discovery.ml_dsa_pk,
              zk_pub_y: zkPubYCompressed(childSecret),
              issued_at: issuedAt,
              valid_until: validUntil,
              parent_alg: "ECDSA-SHA256",
              parent_root_spki: parentRootSpki,
              ...(firewall ? { endpoint_firewall: firewall, ep_sha3: firewall.ep_sha3 } : {}),
              protocol_version: WRAP_PROTOCOL_V2,
            };
            const parentDelegationSig = crypto.sign("sha256", Buffer.from(canonicalDelegationBytes(certbotDelegation)), parentEcdsa.privateKey).toString("base64");
            const signedDelegation = {
              ...certbotDelegation,
              parent_delegation_sig: options.tamperDelegation ? parentDelegationSig.replace(/^[A-Za-z0-9+/]/, (ch) => (ch === "A" ? "B" : "A")) : parentDelegationSig,
              ...(hybrid ? { ecdsa_sig: signEcdsaP256(parentEcdsa.privateKey, digest) } : {}),
            };
            if (options.tamperDelegation) signedDelegation.sig = signedDelegation.sig.replace(/^[0-9a-f]/, (ch) => (ch === "a" ? "b" : "a"));
            json(res, 200, {
              ...discovery,
              protocol: WRAP_PROTOCOL_V2,
              supported_versions: ["elysiumx2-pqc-v1", "elysiumx2-pqc-v2"],
              child_delegation: signedDelegation,
              zk_challenge_path: WRAP_ZK_CHALLENGE,
              dns_anchor_record: `_elysiumx2-pqc.${hostName}`,
              alg_suite: "X25519MLKEM768+ECDSAP256+ML-DSA-65",
              parent_ecdsa_pk: hybrid ? hex(parentEcdsa.publicKey) : undefined,
              parent_pub_b64: hybrid && compressedP256(parentEcdsa.publicKey) ? Buffer.from(compressedP256(parentEcdsa.publicKey)!).toString("base64") : undefined,
              parent_mldsa_pk: hex(keyring.mlDsaPublic),
              parent_mldsa65_pub_b64: Buffer.from(keyring.mlDsaPublic).toString("base64"),
              parent_pub_fp: hybrid ? parentFingerprint(parentEcdsa.publicKey) : parentFingerprint(keyring.mlDsaPublic),
              child_pub_fp: childDsaSha3,
              parent_ecdsa_sig: hybrid ? signEcdsaP256(parentEcdsa.privateKey, digest) : undefined,
              parent_root_spki: parentRootSpki,
              parent_alg: "ECDSA-SHA256",
              endpoint_firewall: firewall,
              cert_firewall: firewall,
            });
            return;
          }
          json(res, 200, discovery);
          return;
        }
        if (req.method === "GET" && url === "/.well-known/elysiumx2-anchor" && anchorBytes) {
          res.writeHead(200, { "content-type": "application/json", "content-length": anchorBytes.length });
          res.end(Buffer.from(anchorBytes));
          return;
        }
        if (options.v2 && req.method === "POST" && url === WRAP_ZK_CHALLENGE) {
          const body = JSON.parse(await readBody(req)) as { sid?: string; challenge?: string; nonce?: string };
          if (body.sid && body.challenge) {
            const proof = answerCertbotZkChallenge(childSecret, pkTls, body.sid, body.challenge);
            if (!proof) {
              json(res, 400, { error: "zk-challenge rejected" });
              return;
            }
            json(res, 200, proof);
            return;
          }
          if (!body.nonce) {
            json(res, 400, { error: "zk-challenge rejected" });
            return;
          }
          json(res, 200, answerZkChallenge(childSecret, body.nonce));
          return;
        }
        if (req.method === "POST" && url === WRAP_HANDSHAKE) {
          const body = JSON.parse(await readBody(req)) as {
            sid: string;
            pkBr: string;
            slhPk: string;
            ct: string;
            sigma: string;
            slhSig: string;
            directional_nonces?: boolean;
            client_x25519_pub?: string;
            endpoint_nonce?: string;
          };
          const session = acceptWrapHandshake(body, pkTls, keyring);
          if (!session) {
            json(res, 401, { error: "handshake rejected" });
            return;
          }
          sessions.set(hex(session.sid), session);
          const hsReply: Record<string, unknown> = {
            ok: true,
            protocol: "elysiumx2-pqc-v1",
            ...(session.directionalNonces ? { directional_nonces: true } : {}),
            ...(session.serverX25519PubB64 ? { server_x25519_pub: session.serverX25519PubB64 } : {}),
          };
          if (options.serverHsSig) {
            hsReply.sid = hex(session.sid);
            hsReply.aead = "AES-256-GCM";
            hsReply.window = 64;
            hsReply.ss_tls_mode = session.serverX25519PubB64 ? "x25519_ephemeral" : "pk_tls_bind";
            hsReply.sync_mac = Buffer.from(syncMac(session.secrets.kSync, session.sid, 0, pkTls)).toString("base64");
            const digest = serverHandshakeDigest({
              sidHex: hex(session.sid),
              pkTlsSha3Hex: hex(sha3(pkTls)),
              aead: "AES-256-GCM",
              ssTlsMode: String(hsReply.ss_tls_mode),
              directionalNonces: Boolean(session.directionalNonces),
              serverX25519PubB64: session.serverX25519PubB64,
              window: 64,
            });
            hsReply.server_hs_sig = Buffer.from(ml_dsa65.sign(digest, keyring.mlDsaSecret)).toString("base64");
          }
          json(res, 200, hsReply);
          return;
        }
        if (req.method === "POST" && url === WRAP_TUNNEL) {
          const body = JSON.parse(await readBody(req)) as { sid: string; n: number; ciphertext: string; tag: string };
          const session = sessions.get(body.sid);
          if (!session) {
            json(res, 440, { error: "no session" });
            return;
          }
          const plain = openTunnel(session, pkTls, body, "c2s");
          if (!plain) {
            json(res, 440, { error: "tunnel rejected" });
            return;
          }
          const inner = JSON.parse(new TextDecoder().decode(plain)) as { method: string; path: string; body?: string };
          const result = content(inner.method || "GET", inner.path || "/", inner.body || "");
          const replyDir = session.directionalNonces ? "s2c" : "c2s";
          const sealed = sealTunnel(session, pkTls, new TextEncoder().encode(JSON.stringify({ status: result.status, headers: result.headers || {}, body: result.body })), replyDir);
          json(res, 200, sealed);
          return;
        }
        const result = content(req.method || "GET", url, await readBody(req));
        res.writeHead(result.status, { "content-type": "text/plain", "content-length": Buffer.byteLength(result.body), [WRAP_HEADER]: "v1; relay=/.well-known/elysiumx2-pqc/handshake" });
        res.end(result.body);
      })().catch(() => {
        res.writeHead(500);
        res.end("error");
      });
    },
  );

  // Discovery, DNS checks and post-quantum verification can take longer than Node's five-second default.
  const keepAlive = options.keepAliveTimeoutMs ?? 120_000;
  if (!Number.isSafeInteger(keepAlive) || keepAlive <= 0) {
    throw new Error("keepAliveTimeoutMs must be a positive integer");
  }
  server.keepAliveTimeout = keepAlive;
  const connections = new Set<import("node:stream").Duplex>();
  server.on("connection", (socket) => {
    connections.add(socket);
    socket.once("close", () => connections.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(options.port ?? 0, options.host ?? "127.0.0.1", () => resolve()));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  boundPort = port;
  const delegation = buildChildDelegation(pkTls, childSecret, keyring.mlDsaSecret);
  const childDsaSha3 = hex(sha3(keyring.mlDsaPublic));
  const epPolicy = normalizeEndpointFirewallPolicy({
    root_domain: hostName,
    allowed_hosts: [hostName],
    bound_ips: ["127.0.0.1"],
    bound_ports: [port],
  });
  const ep = endpointFirewallHash(epPolicy);
  if (options.ipfs) {
    const timing = typeof options.ipfs === "object" ? options.ipfs : {};
    const issued = timing.issuedAt ?? Math.floor(Date.now() / 1000);
    const expires = timing.expiresAt ?? issued + 86400 * 30;
    const payload = completePayload({
      domain: hostName,
      parentPub: parentEcdsa.publicKey,
      parentMlDsa: keyring.mlDsaPublic,
      childPubFp: childDsaSha3,
      epSha3: ep,
      epoch: timing.epoch ?? 1,
      issuedAt: issued,
      expiresAt: expires,
      prevCid: timing.prevCid ?? null,
      algSuite: "X25519MLKEM768",
      protocolVersion: "elysiumx2-pqc-v2",
    });
    const payloadBytes = new TextEncoder().encode(canonicalJson(payload));
    const built = buildAnchorEnvelope(payload, signEcdsaP256(parentEcdsa.privateKey, payloadBytes), signMlDsa65(keyring.mlDsaSecret, payloadBytes));
    anchorBytes = built.bytes;
    ipfsCid = built.cid;
    dnsTxt = [
      `v=elysiumx2-pqc-v2; child_dsa_sha3=${childDsaSha3}; ep_sha3=${ep}; alg=${CERTBOT_SIG_ALG}; ipfs_cid=${built.cid}; ipfs_exp=${toIso8601(expires)}; ipfs_epoch=${payload.epoch}`,
    ];
  } else if (options.v2) {
    dnsTxt = options.certFirewall
      ? [`v=elysiumx2-pqc-v2; child_dsa_sha3=${childDsaSha3}; ep_sha3=${ep}`]
      : [];
  }
  return {
    port,
    pkTls,
    keyring,
    dnsTxt,
    dnsTxtV6,
    anchorBytes,
    ipfsCid,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        server.closeIdleConnections();
        // Flush responses already queued, then end the remaining connections of this stopped origin.
        for (const socket of connections) {
          if (!socket.destroyed) socket.end();
        }
        const timer = setTimeout(() => {
          for (const socket of connections) socket.destroy();
        }, 1000);
        timer.unref();
        server.once("close", () => clearTimeout(timer));
      }),
  };
}
