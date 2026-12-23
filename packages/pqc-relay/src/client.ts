import tls from "node:tls";
import { OverlaySession, connectOrigin, equal, fromHex, hex, type OverlayEnvelope } from "@elysiumx2/pqc-overlay";

export interface RelayClient {
  session: OverlaySession;
  tlsVersion: string;
  request: (method: string, path: string, body?: unknown) => Promise<{ status: number; json: any }>;
  close: () => void;
}

function readHttp(socket: tls.TLSSocket): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const split = buf.indexOf("\r\n\r\n");
      if (split < 0) return;
      const header = buf.subarray(0, split).toString("utf8");
      const match = /content-length:\s*(\d+)/i.exec(header);
      const length = match ? Number(match[1]) : 0;
      const body = buf.subarray(split + 4);
      if (body.length < length) return;
      socket.off("data", onData);
      socket.off("error", reject);
      const status = Number(header.split(" ")[1] || 0);
      const text = body.subarray(0, length).toString("utf8");
      resolve({ status, json: text ? JSON.parse(text) : {} });
    };
    socket.on("data", onData);
    socket.on("error", reject);
  });
}

function requestOver(socket: tls.TLSSocket, method: string, path: string, body?: unknown): Promise<{ status: number; json: any }> {
  const payload = body == null ? "" : JSON.stringify(body);
  const pending = readHttp(socket);
  socket.write(
    `${method} ${path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(payload)}\r\nConnection: keep-alive\r\n\r\n${payload}`,
  );
  return pending;
}

export async function connectRelay(
  port: number,
  session = new OverlaySession(),
  options?: { rejectUnauthorized?: boolean; ca?: string | Buffer },
): Promise<RelayClient> {
  const { socket, peer } = await connectOrigin({
    host: "127.0.0.1",
    port,
    sid: new Uint8Array(32),
    rejectUnauthorized: options?.rejectUnauthorized ?? true,
    ca: options?.ca,
    servername: "localhost",
  });
  const offer = await requestOver(socket, "GET", "/v1/offer");
  if (offer.status !== 200) throw new Error("relay offer failed");
  const sid = fromHex(offer.json.sid);
  const offeredPk = fromHex(offer.json.pkTls);
  if (!equal(offeredPk, peer.pkTls)) throw new Error("relay certificate public key mismatch");
  const ssTls = new Uint8Array(socket.exportKeyingMaterial(32, "EXPORTER-ELYSIUMX2-TLS-V1", Buffer.from(sid)));
  session.bind({
    host: "127.0.0.1",
    tlsVersion: peer.tlsVersion,
    pkTls: peer.pkTls,
    ssTls,
    sid,
    peerKemPublic: fromHex(offer.json.pkPqc),
    peerKem: offer.json.kem,
  });
  const handshake = await requestOver(socket, "POST", "/v1/handshake", {
    pkBr: hex(session.keyring.mlDsaPublic),
    slhPk: hex(session.keyring.slhPublic),
    ct: hex(session.kemCiphertext!),
    sigma: hex(session.sigmaBr!),
    slhSig: hex(session.slhSignature!),
  });
  if (handshake.status !== 200) throw new Error("relay handshake failed: " + JSON.stringify(handshake.json));
  return {
    session,
    tlsVersion: peer.tlsVersion,
    request: (method, path, body) => requestOver(socket, method, path, body),
    close: () => socket.end(),
  };
}

export async function sendEnvelope(client: RelayClient, message: string): Promise<{ status: number; json: any; envelope: OverlayEnvelope }> {
  const envelope = client.session.sealEnvelope(new TextEncoder().encode(message));
  const response = await client.request("POST", "/v1/envelope", {
    n: envelope.n,
    ciphertext: hex(envelope.ciphertext),
    tag: hex(envelope.tag),
  });
  return { ...response, envelope };
}
