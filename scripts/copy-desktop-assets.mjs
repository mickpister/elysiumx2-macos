import { cpSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dest = join(root, "apps/desktop/dist/renderer");
mkdirSync(dest, { recursive: true });
cpSync(join(root, "apps/desktop/src/renderer"), dest, { recursive: true });
const dataDest = join(root, "apps/desktop/resources/data");
mkdirSync(dataDest, { recursive: true });
cpSync(join(root, "packages/core/data"), dataDest, { recursive: true });
