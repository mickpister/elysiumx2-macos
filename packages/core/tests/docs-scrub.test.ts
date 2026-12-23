import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const root = join(__dirname, "..", "..", "..");

function collect(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...collect(full));
    else out.push(full);
  }
  return out;
}

describe("password vault documentation scrub", () => {
  it("keeps every markdown file free of vault derivation internals", () => {
    const files = collect(root).filter((file) => file.endsWith(".md") && !file.includes(`${join("node_modules")}`));
    const forbidden = ["MD6", "SHA-512", "SHA512", "50 rounds", "x50", "bytecode", "WebAssembly", "elysium-vault.wasm", "salt"];
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      for (const token of forbidden) {
        expect(text.toLowerCase().includes(token.toLowerCase()), `${file} mentions ${token}`).toBe(false);
      }
    }
  });
});
