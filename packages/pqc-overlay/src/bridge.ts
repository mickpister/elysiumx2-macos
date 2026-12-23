import { hex, fromHex } from "./bytes.js";
import { OverlaySession } from "./session.js";
import { createKeyring, keyringStatus } from "./keyring.js";

const keyring = createKeyring();
const sessions = new Map<string, OverlaySession>();

export const ElysiumPqcBridge = {
  status() {
    return {
      keyring: keyringStatus(keyring),
      origins: [...sessions.values()].map((session) => session.status()),
    };
  },
  bind(input: { host: string; tlsVersion: string; pkTlsHex: string; ssTlsHex: string; sidHex?: string }) {
    const session = new OverlaySession({ keyring });
    session.bind({
      host: input.host,
      tlsVersion: input.tlsVersion,
      pkTls: fromHex(input.pkTlsHex),
      ssTls: fromHex(input.ssTlsHex),
      sid: input.sidHex ? fromHex(input.sidHex) : undefined,
    });
    sessions.set(input.host, session);
    return session.status();
  },
  observe(host: string, pkTlsHex: string) {
    const session = sessions.get(host);
    if (!session) return { ok: false, state: "INIT" };
    const ok = session.observeCertificate(fromHex(pkTlsHex));
    return { ok, state: session.state, zeroized: session.secrets == null };
  },
  sealCookie(host: string, name: string, value: string) {
    const session = sessions.get(host);
    if (!session) throw new Error("origin is not bound");
    const sealed = session.sealCookie("https://" + host, name, value);
    return { n: sealed.n, ciphertext: hex(sealed.sealed.ciphertext), tag: hex(sealed.sealed.tag) };
  },
  openCookie(host: string, name: string, pkTlsHex: string, sidHex: string) {
    const session = sessions.get(host);
    if (!session) return null;
    return session.openCookie("https://" + host, name, fromHex(pkTlsHex), fromHex(sidHex));
  },
};

declare const globalThis: { ElysiumPqcBridge?: typeof ElysiumPqcBridge };
globalThis.ElysiumPqcBridge = ElysiumPqcBridge;
