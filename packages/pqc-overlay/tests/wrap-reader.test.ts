import { Socket } from "node:net";
import { PassThrough } from "node:stream";
import tls from "node:tls";
import { describe, expect, it } from "vitest";
import { readHttpMessage } from "../src/wrap.js";

describe("PQC HTTP response reader", () => {
  it("rejects immediately when the origin socket is already closed", async () => {
    const socket = new tls.TLSSocket(new Socket());
    socket.destroy();
    await expect(readHttpMessage(socket)).rejects.toThrow("incomplete HTTP response");
  });

  for (const [name, body, succeeds] of [
    ["truncated", "short", false],
    ["complete", "0123456789", true],
  ] as const) {
    it("handles a " + name + " response at connection end", async () => {
      const stream = new PassThrough();
      const pending = readHttpMessage(stream as unknown as tls.TLSSocket);
      const crlf = String.fromCharCode(13, 10);
      stream.end(Buffer.from("HTTP/1.1 200 OK" + crlf + "Content-Length: 10" + crlf + crlf + body));
      try {
        if (succeeds) {
          const response = await pending;
          expect(response.status).toBe(200);
          expect(response.body.toString()).toBe(body);
        } else {
          await expect(pending).rejects.toThrow("incomplete HTTP response");
        }
      } finally {
        stream.destroy();
      }
    });
  }
});
