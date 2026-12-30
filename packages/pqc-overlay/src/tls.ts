import crypto from "node:crypto";
import tls from "node:tls";

export const TLS_EXPORTER_LABEL = "EXPORTER-ELYSIUMX2-TLS-V1";

function netIsIp(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

export interface PeerCertificate {
  host: string;
  tlsVersion: string;
  pkTls: Uint8Array;
  ssTls: Uint8Array;
  authorized: boolean;
  remoteAddress: string;
  remotePort: number;
}

export function spkiFromCertificate(rawDer: Buffer | Uint8Array): Uint8Array {
  const cert = new crypto.X509Certificate(Buffer.from(rawDer));
  const spki = cert.publicKey.export({ type: "spki", format: "der" });
  return new Uint8Array(spki);
}

export function exportSsTls(socket: tls.TLSSocket, sid: Uint8Array): Uint8Array {
  const exported = socket.exportKeyingMaterial(32, TLS_EXPORTER_LABEL, Buffer.from(sid));
  return new Uint8Array(exported);
}

/** Connect to any HTTPS origin, including TLS 1.0/1.1/1.2 and self-signed test certificates. */
export function isInternalElysiumHost(host: string): boolean {
  const h = host.trim().replace(/\.$/, "").toLowerCase();
  return h === "elysium.local" || h.endsWith(".elysium.local");
}

export function connectOrigin(options: {
  host: string;
  port?: number;
  sid: Uint8Array;
  servername?: string;
  rejectUnauthorized?: boolean;
  trustedSelfSignedHosts?: Set<string> | string[];
  ca?: string | Buffer | Array<string | Buffer>;
  minVersion?: tls.SecureVersion;
  maxVersion?: tls.SecureVersion;
}): Promise<{ socket: tls.TLSSocket; peer: PeerCertificate }> {
  const port = options.port ?? 443;
  const normalizedHost = options.host.trim().replace(/\.$/, "").toLowerCase();
  const allowlist = options.trustedSelfSignedHosts
    ? new Set(Array.from(options.trustedSelfSignedHosts, (h) => h.trim().replace(/\.$/, "").toLowerCase()))
    : null;
  const explicitlyAllowedSelfSigned =
    isInternalElysiumHost(normalizedHost) || Boolean(allowlist && allowlist.has(normalizedHost));
  const rejectUnauthorized =
    options.rejectUnauthorized !== undefined ? options.rejectUnauthorized : !explicitlyAllowedSelfSigned;
  return new Promise((resolve, reject) => {
    const base: tls.ConnectionOptions = {
      host: options.host,
      port,
      servername: options.servername ?? (netIsIp(options.host) ? undefined : options.host),
      rejectUnauthorized,
      ...(options.ca ? { ca: options.ca } : {}),
      minVersion: options.minVersion ?? "TLSv1",
      maxVersion: options.maxVersion ?? "TLSv1.3",
      ALPNProtocols: ["http/1.1"],
    };
    const onSecure = (socket: tls.TLSSocket) => {
      try {
        const peerCert = socket.getPeerCertificate(true);
        if (!peerCert?.raw) throw new Error("origin did not present a leaf certificate");
        const pkTls = spkiFromCertificate(peerCert.raw);
        const peer: PeerCertificate = {
          host: options.host,
          tlsVersion: socket.getProtocol() || "unknown",
          pkTls,
          ssTls: exportSsTls(socket, options.sid),
          authorized: socket.authorized,
          remoteAddress: socket.remoteAddress || options.host,
          remotePort: socket.remotePort || port,
        };
        resolve({ socket, peer });
      } catch (err) {
        socket.destroy();
        reject(err);
      }
    };
    let socket: tls.TLSSocket;
    try {
      socket = tls.connect(
        {
          ...base,
          ciphers: "DEFAULT:@SECLEVEL=0",
          secureOptions: crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT,
        },
        () => onSecure(socket),
      );
    } catch {
      socket = tls.connect(base, () => onSecure(socket));
    }
    socket.setTimeout(12_000, () => {
      socket.destroy();
      console.error(`[DIAG connectOrigin] TIMEOUT host=${options.host} port=${port} remote=${socket.remoteAddress ?? "none"} connecting=${socket.connecting}`);
      reject(new Error("TLS connect timeout"));
    });
    socket.on("secureConnect", () => {
      console.error(`[DIAG connectOrigin] secureConnect host=${options.host} port=${port} remote=${socket.remoteAddress}:${socket.remotePort} proto=${socket.getProtocol()}`);
    });
    socket.on("error", (err) => {
      console.error(`[DIAG connectOrigin] ERROR host=${options.host} port=${port} remote=${socket.remoteAddress ?? "none"} err=${(err as NodeJS.ErrnoException).code ?? ""} ${err.message}`);
      reject(err);
    });
  });
}
