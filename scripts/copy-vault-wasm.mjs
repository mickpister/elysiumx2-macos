import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const source = join(root, "packages/password-vault/wasm/elysium-vault.wasm");
if (!existsSync(source)) {
  throw new Error("missing packages/password-vault/wasm/elysium-vault.wasm");
}
for (const dest of [
  join(root, "packages/password-vault/dist/wasm/elysium-vault.wasm"),
  join(root, "apps/desktop/resources/elysium-vault.wasm"),
  join(root, "apps/desktop/dist/resources/elysium-vault.wasm"),
]) {
  mkdirSync(dirname(dest), { recursive: true });
  copyFileSync(source, dest);
}
