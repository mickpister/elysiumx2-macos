import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const crate = join(root, "packages/password-vault/wasm-engine");
execFileSync("cargo", ["build", "--release", "--target", "wasm32-unknown-unknown"], { cwd: crate, stdio: "inherit" });
const built = readFileSync(join(crate, "target/wasm32-unknown-unknown/release/elysium_vault_derive.wasm"));
const stripped = stripCustomSections(built);
const dest = join(root, "packages/password-vault/wasm/elysium-vault.wasm");
mkdirSync(dirname(dest), { recursive: true });
writeFileSync(dest, stripped);
console.log("wrote", dest, stripped.length);

function stripCustomSections(bytes) {
  if (bytes.subarray(0, 4).toString() !== "\0asm") throw new Error("not wasm");
  const out = [bytes.subarray(0, 8)];
  let i = 8;
  while (i < bytes.length) {
    const start = i;
    const id = bytes[i++];
    let size = 0;
    let shift = 0;
    while (true) {
      const b = bytes[i++];
      size |= (b & 0x7f) << shift;
      if (b < 0x80) break;
      shift += 7;
    }
    const end = i + size;
    if (id !== 0) out.push(bytes.subarray(start, end));
    i = end;
  }
  return Buffer.concat(out);
}
