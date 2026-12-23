import { cpSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "packages/core/data");
const dest = join(root, "packages/core/dist/data");
mkdirSync(dest, { recursive: true });
cpSync(src, dest, { recursive: true });
