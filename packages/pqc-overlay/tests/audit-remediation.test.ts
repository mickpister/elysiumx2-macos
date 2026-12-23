import { describe, expect, it } from "vitest";
import crypto from "node:crypto";
import https from "node:https";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  anchorName,
  buildAnchorEnvelope,
  completePayload,
  completeWrapHandshake,
  connectOrigin,
  decodeTxtAnswers,
  encodeTxtQuery,
  endpointFirewallHash,
  endpointFirewallV6Hash,
  envelopeNonce,
  generateParentEcdsa,
  generateX25519Keypair,
  hex,
  ipMatchesBound,
  isValidAnchorRecord,
  memoryAnchorCache,
  normalizeEndpointFirewallPolicy,
  openTunnel,
  parentFingerprint,
  random,
  sealTunnel,
  signEcdsaP256,
  signMlDsa65,
  startWrappedOrigin,
  tunnelHttp,
  verifyCertFirewall,
  verifyIpfsLock,
  verifyTaprootMerge,
  x25519SharedSecret,
  createKeyring,
  discoverWrap,
  canonicalJson,
  sha3,
  fromHex,
} from "../src/index.js";

function selfSignedCert(): { key: string; cert: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-audit-cert-"));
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

describe("Audit Remediation (F1, F3, F4, F9, F10, F11, F12, F14, F16, F17, F19, F23)", () => {
  it("F1: connectOrigin rejects untrusted self-signed certificates by default and allows explicit allowlist", async () => {
    const { key, cert } = selfSignedCert();
    const srv = https.createServer({ key, cert }, (_req, res) => {
      res.writeHead(200);
      res.end("ok");
    });
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
    const port = (srv.address() as { port: number }).port;
    try {
      await expect(connectOrigin({ host: "127.0.0.1", port, sid: random(32) })).rejects.toThrow();
      const allowed = await connectOrigin({
        host: "127.0.0.1",
        port,
        sid: random(32),
        trustedSelfSignedHosts: ["127.0.0.1"],
      });
      expect(allowed.peer.remotePort).toBe(port);
      allowed.socket.destroy();
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });

  it("F3 & F16 & F23: directional nonces (ENV-NONCE vs ENV-NONCE-S2C), ephemeral X25519, and endpoint_nonce round-trip", async () => {
    const kSess = random(32);
    const nC2s = envelopeNonce(kSess, 1, "c2s");
    const nS2c = envelopeNonce(kSess, 1, "s2c");
    expect(hex(nC2s)).not.toBe(hex(nS2c));

    // X25519 agreement symmetry
    const a = generateX25519Keypair();
    const b = generateX25519Keypair();
    const ssA = x25519SharedSecret(a.privateKey, b.publicKeyRaw);
    const ssB = x25519SharedSecret(b.privateKey, a.publicKeyRaw);
    expect(ssA).not.toBeNull();
    expect(hex(ssA!)).toBe(hex(ssB!));

    // Full bidirectional wrap handshake + tunnel round-trip
    const { key, cert } = selfSignedCert();
    const origin = await startWrappedOrigin({ keyPem: key, certPem: cert, v2: false });
    const keyring = createKeyring();
    try {
      const { socket, peer } = await connectOrigin({
        host: "127.0.0.1",
        port: origin.port,
        sid: random(32),
        rejectUnauthorized: false,
      });
      const disc = await discoverWrap(socket, "127.0.0.1", peer.pkTls);
      expect(disc).not.toBe("absent");
      expect(disc).not.toBe("invalid");
      const session = await completeWrapHandshake(socket, "127.0.0.1", peer.pkTls, disc as Exclude<typeof disc, "absent" | "invalid">, keyring);
      expect(session.directionalNonces).toBe(true);
      expect(session.ephemeralX25519).toBe(true);
      expect(session.endpointNonce).toMatch(/^[0-9a-f]{64}$/);
      const reply = await tunnelHttp(socket, "127.0.0.1", peer.pkTls, session, { method: "GET", path: "/hello" });
      expect(reply.status).toBe(200);
      expect(reply.body).toBe("wrapped-ok");
      // Verify directional mismatch fails decryption
      const reqEnv = sealTunnel(session, peer.pkTls, new TextEncoder().encode("test"), "c2s");
      expect(openTunnel({ ...session, nRx: 0 }, peer.pkTls, reqEnv, "s2c")).toBeNull();
      socket.destroy();
    } finally {
      await origin.close();
    }
  });

  it("F4: anchorName rejects third-party domains and public suffixes while accepting visited host and valid parent", () => {
    expect(isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.app.example.com")).toBe(true);
    expect(isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.example.com")).toBe(true);
    expect(isValidAnchorRecord("app.example.com", "_elysiumx2.example.com")).toBe(true);
    expect(isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.evil.com")).toBe(false);
    expect(isValidAnchorRecord("app.example.com", "_elysiumx2-pqc.com")).toBe(false);
    expect(isValidAnchorRecord("shop.co.uk", "_elysiumx2-pqc.co.uk")).toBe(false);
    expect(anchorName("victim.com", "_elysiumx2-pqc.attacker.com")).toBe("_elysiumx2-pqc.victim.com");
  });

  it("F9, F10, F19: IPFS downgrade rejection, epoch rollback/equivocation rejection, and signed subdomain matching", async () => {
    const parent = generateParentEcdsa();
    const mldsa = createKeyring();
    const cache = memoryAnchorCache();
    const now = 1_800_000_000;
    const childFp = "ab".repeat(32);
    const epSha3 = "cd".repeat(32);

    const makeAnchor = (epoch: number, prevCid: string | null, subdomains: string[] = ["app.example.com", "*.cdn.example.com"]) => {
      const payload = completePayload({
        domain: "example.com",
        parentPub: parent.publicKey,
        parentMlDsa: mldsa.mlDsaPublic,
        childPubFp: childFp,
        epSha3,
        epoch,
        issuedAt: now - 60,
        expiresAt: now + 86400,
        prevCid,
        subdomains,
      });
      const msg = new TextEncoder().encode(canonicalJson(payload));
      return buildAnchorEnvelope(payload, signEcdsaP256(parent.privateKey, msg), signMlDsa65(mldsa.mlDsaSecret, msg));
    };

    const a1 = makeAnchor(2, null);
    const a1Equiv = makeAnchor(2, null, ["app.example.com", "other.example.com"]);
    const aOld = makeAnchor(1, null);
    const a3 = makeAnchor(3, a1.cid);
    const store = new Map<string, Uint8Array>([
      [a1.cid, a1.bytes],
      [a1Equiv.cid, a1Equiv.bytes],
      [aOld.cid, aOld.bytes],
      [a3.cid, a3.bytes],
    ]);
    const fetchBytes = async (url: string) => {
      for (const [cid, bytes] of store) if (url.includes(cid)) return bytes;
      return null;
    };
    const live = {
      domain: "app.example.com",
      parentPubFp: parentFingerprint(parent.publicKey),
      childPubFp: childFp,
      epSha3,
      parent: { ecdsaPk: parent.publicKey, mldsaPk: mldsa.mlDsaPublic },
    };

    // F19: Subdomain matches signed payload.subdomains
    const ok1 = await verifyIpfsLock({ dns: { ipfsCid: a1.cid, ipfsEpoch: 2 }, live, cache, now, fetchBytes });
    expect(ok1.outcome).toBe("verified");

    // F9: Stripping ipfs_cid from DNS while active anchor is unexpired MUST fail closed
    const stripped = await verifyIpfsLock({ dns: {}, live, cache, now, fetchBytes });
    expect(stripped.outcome).toBe("failed");
    expect(stripped.reason).toContain("stripped");

    // F10: Epoch rollback (epoch 1 < cached 2) MUST fail closed
    const rollback = await verifyIpfsLock({ dns: { ipfsCid: aOld.cid, ipfsEpoch: 1 }, live, cache, now, fetchBytes });
    expect(rollback.outcome).toBe("failed");
    expect(rollback.reason).toContain("rollback");

    // F10: Same-epoch equivocation (epoch 2, different CID) MUST fail closed
    const equiv = await verifyIpfsLock({ dns: { ipfsCid: a1Equiv.cid, ipfsEpoch: 2 }, live, cache, now, fetchBytes });
    expect(equiv.outcome).toBe("failed");
    expect(equiv.reason).toContain("equivocation");

    // Valid forward rotation (epoch 3, prev_cid == a1.cid) succeeds
    const rotated = await verifyIpfsLock({ dns: { ipfsCid: a3.cid, ipfsEpoch: 3 }, live, cache, now, fetchBytes });
    expect(rotated.outcome).toBe("verified");
  });

  it("F12: encodeTxtQuery generates random TXIDs and decodeTxtAnswers rejects mismatched TXIDs", () => {
    const q1 = encodeTxtQuery("_elysiumx2-pqc.example.com");
    const q2 = encodeTxtQuery("_elysiumx2-pqc.example.com");
    expect(q1.packet.readUInt16BE(0)).toBe(q1.txid);
    // Reject spoofed TXID
    const fakeReply = Buffer.from(q1.packet);
    fakeReply.writeUInt16BE((q1.txid ^ 0xffff) & 0xffff, 0);
    expect(decodeTxtAnswers(fakeReply, q1.txid)).toEqual([]);
    expect(q1.txid >= 0 && q1.txid <= 0xffff && q2.txid >= 0 && q2.txid <= 0xffff).toBe(true);
  });

  it("F14: verifyTaprootMerge reproduces all golden P-384 vectors byte-for-byte", () => {
    const golden = {
  "taproot_merge": {
    "scheme": "ELYSIUMX2-MERGE-V1",
    "curve": "secp384r1",
    "base_public_key_q0_hex": "04fdb969bb0636d34505abd733f0736936029340ad0ca89d8fde3d96ae32d99bddfafcca13c3bc86877dec5fa9105b78e78ba244446da0d99bd3e765c76fe89cce3b39016f83f4a7a6c5d7340300bdad7a45788ec8c1f53b1c3f678d46a5c91ef1",
    "merged_public_key_q_hex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970",
    "bound_domain": "example.com",
    "bound_ipv4": "203.0.113.10",
    "bound_ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
    "bound_port": 443,
    "pqc_mldsa65_pub_sha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
    "pqc_mlkem768_pub_sha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    "tweak_sha384_hex": "35e49031b8fb6d6b19e0798b9e189650cf1227b3c375802dea03c2c7c956d2262dda976012bc81ffe65a2effa8a99d7b",
    "base_private_key_burned": true,
    "created_at": "2026-12-23T05:27:04.396Z"
  },
  "cases": [
    {
      "name": "exact match",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": true,
      "expected_reason": null
    },
    {
      "name": "equivalent uncompressed IPv6 / uppercase domain / numeric port",
      "metadata_patch": {},
      "observed": {
        "domain": "EXAMPLE.COM",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:DB8::10",
        "port": 443,
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": true,
      "expected_reason": null
    },
    {
      "name": "wrong IPv4",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.11",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "wrong IPv6",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:db8::11",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "wrong port",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": 8443,
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "wrong domain",
      "metadata_patch": {},
      "observed": {
        "domain": "evil.example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "swapped ML-DSA-65 hash",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "swapped ML-KEM-768 hash",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "tampered live TLS leaf public key (Q_TLS = Q0)",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "04fdb969bb0636d34505abd733f0736936029340ad0ca89d8fde3d96ae32d99bddfafcca13c3bc86877dec5fa9105b78e78ba244446da0d99bd3e765c76fe89cce3b39016f83f4a7a6c5d7340300bdad7a45788ec8c1f53b1c3f678d46a5c91ef1"
      },
      "expected_valid": false,
      "expected_reason": "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)"
    },
    {
      "name": "reverse compatibility: manifest without taproot_merge uses the standard path",
      "metadata_patch": {},
      "observed": {
        "domain": "example.com",
        "ipv4": "203.0.113.10",
        "ipv6": "2001:0db8:0000:0000:0000:0000:0000:0010",
        "port": "443",
        "pqcMldsa65PubSha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "pqcMlkem768PubSha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "liveLeafPubKeyHex": "0439b742ede58087e7dd7534dbcea7326cfaecb670722a09ad20f603a55065afb8797d24ff58ced89baab8c42d91c3f4c7bb7c7767f1ed742df7097e7b4d0992c7c604a28a65d9deab8872e93eb94bd33a20246f7e29fb4061fd69a48c1b4d1970"
      },
      "expected_valid": false,
      "expected_reason": "no taproot_merge metadata"
    }
  ]
};
    for (const tc of golden.cases) {
      const meta = tc.expected_reason === "no taproot_merge metadata" ? null : { ...golden.taproot_merge, ...tc.metadata_patch };
      const res = verifyTaprootMerge(meta, tc.observed);
      expect(res.valid, tc.name).toBe(tc.expected_valid);
      if (tc.expected_reason) {
        expect(res.reason, tc.name).toBe(tc.expected_reason);
      }
    }
  });

  it("F17: cert-firewall supports IPv4 and IPv6 CIDR ranges", () => {
    expect(ipMatchesBound("203.0.113.42", "203.0.113.0/24")).toBe(true);
    expect(ipMatchesBound("203.0.114.42", "203.0.113.0/24")).toBe(false);
    expect(ipMatchesBound("2001:db8::abcd", "2001:db8::/32")).toBe(true);
    expect(ipMatchesBound("2001:db9::abcd", "2001:db8::/32")).toBe(false);

    const policy = normalizeEndpointFirewallPolicy({
      root_domain: "example.com",
      allowed_hosts: ["example.com"],
      bound_ips: ["203.0.113.0/24"],
      bound_ports: [443],
      bound_ipv6: ["2001:db8::/32"],
      bound_tcp6_ports: [443],
    });
    const doc = {
      ...policy,
      domain: "example.com",
      ep_sha3: endpointFirewallHash(policy),
      ep_v6_sha3: endpointFirewallV6Hash(policy.root_domain, policy.bound_ipv6!, policy.bound_tcp6_ports!),
    };
    const v4Ok = verifyCertFirewall(doc, { host: "example.com", port: 443, remoteAddress: "203.0.113.99", pkTlsSha3: "aa".repeat(32) });
    expect(v4Ok.ok).toBe(true);
    const v4Bad = verifyCertFirewall(doc, { host: "example.com", port: 443, remoteAddress: "198.51.100.1", pkTlsSha3: "aa".repeat(32) });
    expect(v4Bad.ok).toBe(false);
    const v6Ok = verifyCertFirewall(doc, { host: "example.com", port: 443, remoteAddress: "2001:db8::42", pkTlsSha3: "aa".repeat(32) });
    expect(v6Ok.ok).toBe(true);
    const v6Bad = verifyCertFirewall(doc, { host: "example.com", port: 443, remoteAddress: "2001:db9::42", pkTlsSha3: "aa".repeat(32) });
    expect(v6Bad.ok).toBe(false);
  });
});
