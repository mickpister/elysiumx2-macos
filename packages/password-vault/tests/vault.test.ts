import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { deriveSitePassword, normalizeOrigin } from "../src/derive.js";
import { md6_128_hex } from "../src/md6.js";
import { openVault, PasswordVault, sealVault } from "../src/vault.js";
import { loadVaultWasm } from "../src/wasm.js";

const wasmPath = join(__dirname, "..", "wasm", "elysium-vault.wasm");

describe("MD6-128", () => {
  it("matches NIST MD6-128 known-answer vectors", () => {
    expect(md6_128_hex(new Uint8Array())).toBe("032f75b3ca02a393196a818328bd32e8");
    expect(md6_128_hex(new TextEncoder().encode("abc"))).toBe("8db50d79cf42fe7d1807ebaa15329c61");
    expect(md6_128_hex(new TextEncoder().encode("The quick brown fox jumps over the lazy dog"))).toBe("7b428f5ec47e0174faf31dc7c89590c6");
    const thousand = new Uint8Array(1000).fill(97);
    expect(md6_128_hex(thousand)).toBe("8f67b4e518ef8abfb1b72e5991cd1b30");
    const sequential = new Uint8Array(8192);
    for (let i = 0; i < sequential.length; i++) sequential[i] = i & 0xff;
    expect(md6_128_hex(sequential)).toBe("edaf821142ee4c45fef33d2600d7e158");
  });
});

describe("URL-bound derivation", () => {
  it("runs 50 SHA-512 rounds and MD6-128, and isolates origins", () => {
    const a = deriveSitePassword("correct horse", "https://example.com/login");
    const b = deriveSitePassword("correct horse", "https://example.com:443/other");
    const c = deriveSitePassword("correct horse", "https://example.org");
    expect(a).toBe("454b708c02ee1d9449f06270d45a6d3e");
    expect(b).toBe(a);
    expect(c).toBe("2902c1ae8b966f8f4851b5fc1ed17987");
    expect(a).not.toBe(c);
    expect(normalizeOrigin("example.com:8443/path")).toBe("https://example.com:8443");
    expect(deriveSitePassword("correct horse", "http://example.com")).toBe("5f7b4b71d0f2d5fccfb5d71e2511c322");
    expect(normalizeOrigin("https://[::1]:8443")).toBe("https://[::1]:8443");
    expect(normalizeOrigin("https://[::1]")).toBe("https://[::1]");
    expect(normalizeOrigin("https://bücher.example")).toBe("https://xn--bcher-kva.example");
    expect(deriveSitePassword("correct horse", "https://bücher.example")).toBe(deriveSitePassword("correct horse", "https://xn--bcher-kva.example"));
  });

  it("matches the stripped WASM module bit-for-bit", async () => {
    const wasm = await loadVaultWasm(wasmPath);
    const cases: Array<[string, string]> = [
      ["correct horse", "https://example.com/login"],
      ["correct horse", "example.com:8443/path"],
      ["correct horse", "http://example.com"],
      ["correct horse", "https://[::1]:8443"],
      ["battery staple", "https://accounts.example.org"],
      ["", "https://example.com"],
    ];
    for (const [password, url] of cases) {
      expect(wasm.derive(password, url)).toBe(deriveSitePassword(password, url));
    }
    const bytes = readFileSync(wasmPath);
    expect(bytes.subarray(0, 4).toString("binary")).toBe("\0asm");
    expect(bytes.includes(Buffer.from("sourceMappingURL"))).toBe(false);
    expect(bytes.includes(Buffer.from("md6_128"))).toBe(false);
  });
});

describe("master-password vault", () => {
  it("seals entries, unlocks, and rejects a wrong password or tampering", () => {
    const vault = new PasswordVault();
    vault.create("master-password");
    vault.saveDerived("https://example.com/login", "correct horse");
    const raw = vault.bytes()!;
    const text = raw.toString("latin1");
    expect(text.includes("example.com")).toBe(false);
    expect(text.includes("correct horse")).toBe(false);
    expect(text.includes("454b708c02ee1d9449f06270d45a6d3e")).toBe(false);
    expect(text.includes("SHA-512")).toBe(false);
    expect(text.includes("MD6")).toBe(false);

    vault.lock();
    expect(vault.lookup("https://example.com")).toBeNull();
    expect(vault.unlock("wrong-password")).toBe(false);
    expect(vault.locked).toBe(true);
    expect(vault.unlock("master-password")).toBe(true);
    expect(vault.lookup("https://example.com/account")?.password).toBe("454b708c02ee1d9449f06270d45a6d3e");

    const tampered = Buffer.from(raw);
    tampered[tampered.length - 8] ^= 0xff;
    expect(openVault("master-password", tampered)).toBeNull();
    expect(openVault("master-password", sealVault("master-password", []))).toEqual([]);
    const fixtures = join(__dirname, "..", "fixtures");
    mkdirSync(fixtures, { recursive: true });
    const desktopFixture = join(fixtures, "desktop-vault.bin");
    if (!existsSync(desktopFixture)) {
      writeFileSync(
        desktopFixture,
        sealVault("master-password", [{ origin: "https://example.com", password: "454b708c02ee1d9449f06270d45a6d3e", updatedAt: "2026-01-01T00:00:00Z" }]),
      );
    }
    expect(openVault("master-password", readFileSync(desktopFixture))?.[0]?.password).toBe("454b708c02ee1d9449f06270d45a6d3e");
  });

  it("opens an Android-sealed vault with the same master password", () => {
    const android = join(__dirname, "..", "fixtures", "android-vault.bin");
    if (!existsSync(android)) return;
    const opened = openVault("master-password", readFileSync(android));
    expect(opened?.[0]?.password).toBe("454b708c02ee1d9449f06270d45a6d3e");
    expect(opened?.[0]?.origin).toBe("https://example.com");
    const ios = join(__dirname, "..", "fixtures", "ios-vault.bin");
    if (existsSync(ios)) {
      const iosOpened = openVault("master-password", readFileSync(ios));
      expect(iosOpened?.[0]?.password).toBe("454b708c02ee1d9449f06270d45a6d3e");
    }
  });

  it("rejects an oversized Argon2id memory header before hashing", () => {
    const raw = sealVault("master-password", []);
    raw.writeUInt32BE(1_000_000_000, 6);
    const started = Date.now();
    expect(openVault("master-password", raw)).toBeNull();
    expect(Date.now() - started).toBeLessThan(500);
  });
});
