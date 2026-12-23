import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join } from "node:path";

export interface CapabilityFact {
  id: string;
  subjects: string[];
  capability: string[];
  possible: boolean;
  fact: string;
  field: string;
  source_hint?: string;
}

export interface FactStore {
  version: string;
  description: string;
  capabilities: CapabilityFact[];
  loaded_from: string[];
}

function dataDir(): string {
  const candidates = [
    join(__dirname, "..", "data"),
    join(__dirname, "..", "..", "data"),
    join(__dirname, "..", "..", "resources", "data"),
    join(__dirname, "..", "..", "..", "..", "packages", "core", "data"),
    join(process.cwd(), "data"),
    join(process.cwd(), "packages", "core", "data"),
    join((process as NodeJS.Process & { resourcesPath?: string }).resourcesPath || "", "resources", "data"),
    join((process as NodeJS.Process & { resourcesPath?: string }).resourcesPath || "", "data"),
  ];
  for (const c of candidates) {
    if (existsSync(join(c, "facts.json"))) return c;
  }
  return candidates[1];
}

export function loadFacts(extraDir = process.env.ELYSIUM_FACTS_DIR): FactStore {
  const dir = dataDir();
  const base = JSON.parse(readFileSync(join(dir, "facts.json"), "utf8")) as FactStore;
  const loaded = ["facts.json"];
  if (extraDir && existsSync(extraDir)) {
    for (const name of readdirSync(extraDir).filter((n) => n.endsWith(".json")).sort()) {
      try {
        const extra = JSON.parse(readFileSync(join(extraDir, name), "utf8")) as { capabilities?: CapabilityFact[] };
        base.capabilities.push(...(extra.capabilities || []));
        loaded.push(name);
      } catch {
        /* skip unreadable fact files */
      }
    }
  }
  base.loaded_from = loaded;
  return base;
}

export function expandFacts(store: FactStore, verified: CapabilityFact[]): FactStore {
  const ids = new Set(store.capabilities.map((c) => c.id));
  for (const fact of verified) {
    if (!ids.has(fact.id)) {
      store.capabilities.push(fact);
      ids.add(fact.id);
    }
  }
  return store;
}

export { dataDir };
