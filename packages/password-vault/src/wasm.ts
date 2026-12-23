import { readFileSync } from "node:fs";

export interface VaultWasm {
  derive(password: string, siteUrl: string): string;
}

let cached: VaultWasm | null = null;

function readCString(memory: WebAssembly.Memory, ptr: number, length: number): string {
  const bytes = new Uint8Array(memory.buffer, ptr, length);
  return new TextDecoder().decode(bytes);
}

/** Load the stripped derivation module. Desktop runtime uses this path, not the TypeScript reference. */
export async function loadVaultWasm(wasmPath: string): Promise<VaultWasm> {
  if (cached) return cached;
  const bytes = readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exports = instance.exports as {
    memory: WebAssembly.Memory;
    vault_alloc: (len: number) => number;
    vault_derive: (passPtr: number, passLen: number, urlPtr: number, urlLen: number, outPtr: number) => number;
  };
  cached = {
    derive(password: string, siteUrl: string): string {
      const pass = new TextEncoder().encode(password);
      const url = new TextEncoder().encode(siteUrl);
      const passPtr = exports.vault_alloc(pass.length || 1);
      const urlPtr = exports.vault_alloc(url.length || 1);
      const outPtr = exports.vault_alloc(32);
      new Uint8Array(exports.memory.buffer, passPtr, pass.length).set(pass);
      new Uint8Array(exports.memory.buffer, urlPtr, url.length).set(url);
      const rc = exports.vault_derive(passPtr, pass.length, urlPtr, url.length, outPtr);
      if (rc !== 0) throw new Error("vault derivation rejected the site URL");
      return readCString(exports.memory, outPtr, 32);
    },
  };
  return cached;
}

export async function deriveSitePasswordWasm(wasmPath: string, password: string, siteUrl: string): Promise<string> {
  const wasm = await loadVaultWasm(wasmPath);
  return wasm.derive(password, siteUrl);
}
