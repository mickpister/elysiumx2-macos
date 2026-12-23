import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { hex } from "@elysiumx2/pqc-overlay";
import { connectRelay, sendEnvelope } from "../src/client.js";
import { startRelay } from "../src/server.js";

function certs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-relay-"));
  const key = path.join(dir, "key.pem");
  const cert = path.join(dir, "cert.pem");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=localhost"], { stdio: "ignore" });
  return { keyPem: fs.readFileSync(key, "utf8"), certPem: fs.readFileSync(cert, "utf8") };
}

describe("reference PQC relay", () => {
  it("completes a live TLS handshake, rejects replay, and resynchronizes after a drop", async () => {
    const pem = certs();
    const relay = await startRelay({ ...pem, maxVersion: "TLSv1.3", minVersion: "TLSv1.2" });
    const client = await connectRelay(relay.port, undefined, { rejectUnauthorized: false });
    expect(client.session.state).toBe("ACTIVE");
    expect(client.tlsVersion === "TLSv1.3" || client.tlsVersion === "TLSv1.2").toBe(true);

    const first = await sendEnvelope(client, "overlay-one");
    expect(first.status).toBe(200);
    expect(first.json.nRx).toBe(1);

    const replay = await client.request("POST", "/v1/envelope", {
      n: first.envelope.n,
      ciphertext: hex(first.envelope.ciphertext),
      tag: hex(first.envelope.tag),
    });
    expect(replay.status).toBe(440);
    expect(replay.json.state).toBe("FAIL_CLOSED");
    expect(replay.json.zeroized).toBe(true);
    client.close();

    const recovered = await connectRelay(relay.port, undefined, { rejectUnauthorized: false });
    const sent = await sendEnvelope(recovered, "overlay-two");
    expect(sent.status).toBe(200);
    const dropped = await recovered.request("POST", "/v1/drop");
    expect(dropped.json.state).toBe("DROP_DETECTED");
    expect(dropped.json.diskWritesHeld).toBe(true);
    const mac = recovered.session.resyncToken(sent.json.nRx);
    const resync = await recovered.request("POST", "/v1/resync", { nLast: sent.json.nRx, mac: hex(mac) });
    expect(resync.status).toBe(200);
    expect(resync.json.state).toBe("ACTIVE");
    recovered.close();
    await relay.close();
  });

  it("binds the relay over legacy TLS 1.2", async () => {
    const pem = certs();
    const relay = await startRelay({ ...pem, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" });
    const client = await connectRelay(relay.port, undefined, { rejectUnauthorized: false });
    expect(client.tlsVersion).toBe("TLSv1.2");
    const sent = await sendEnvelope(client, "legacy-relay");
    expect(sent.status).toBe(200);
    client.close();
    await relay.close();
  });
});
