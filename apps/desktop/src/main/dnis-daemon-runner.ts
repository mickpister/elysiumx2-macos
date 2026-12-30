/**
 * Real desktop daemon runner & live /health checker for DNIS Container (17777) and DNIS IRC (17780).
 *
 * No simulations, no cosmetic booleans:
 * - Confirm Daemon performs a real loopback GET /health and turns green ONLY on HTTP 200 { ok: true }.
 * - Run Daemon checks /health; if not running, spawns the installed local daemon via child_process,
 *   or automatically executes the backend install.sh (macOS/Linux) / install.ps1 (Windows) with a
 *   live progress log, then auto-polls /health until green or timeout.
 */
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

export type DaemonServiceKind = "dnis" | "irc";

export const DNIS_GATEWAY_PORT = 17777;
export const DNIS_IRC_PORT = 17780;

export const DNIS_INSTALL_SH_RAW_URL =
  "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-container/main/scripts/install.sh";
export const DNIS_INSTALL_PS1_RAW_URL =
  "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-container/main/scripts/install.ps1";
export const IRC_INSTALL_SH_RAW_URL =
  "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.sh";
export const IRC_INSTALL_PS1_RAW_URL =
  "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.ps1";

export const VPN_PROXY_WARNING_TEXT =
  "If a VPN, proxy or web forwarding is active, the daemon may not configure or sync with your container (Termux, iSH or local). Pause it, or exclude Termux and ElysiumX\u00B2 from it (split tunneling), then press Confirm Daemon again.";

export interface DaemonHealthResult {
  ok: boolean;
  service: DaemonServiceKind;
  port: number;
  statusCode: number;
  payload?: Record<string, unknown>;
  error?: string;
  checkedAt: number;
}

export interface ProxyDetectionResult {
  active: boolean;
  detail: string;
}

export interface DaemonRunParams {
  label?: string;
  distributedId?: string;
  keysDir?: string;
  flavor?: string;
  tierMb?: number;
  peer?: string;
  lanDiscovery?: boolean;
  routerUrl?: string;
}

export interface DaemonRunnerSnapshot {
  service: DaemonServiceKind;
  state: "idle" | "installing" | "starting" | "running" | "error";
  healthy: boolean;
  lastHealth: DaemonHealthResult | null;
  logs: string[];
  error?: string;
  updatedAt: number;
}

function sanitizeArg(v: string | undefined, fallback: string): string {
  const cleaned = (v || "").trim().replace(/[^a-zA-Z0-9._:/@-]/g, "");
  return cleaned || fallback;
}

function shQuote(v: string): string {
  return "'" + v.replace(/'/g, "'\\''") + "'";
}

function psQuote(v: string): string {
  return "'" + v.replace(/'/g, "''") + "'";
}

export function portForService(service: DaemonServiceKind): number {
  return service === "irc" ? DNIS_IRC_PORT : DNIS_GATEWAY_PORT;
}

/**
 * Live GET http://127.0.0.1:<port>/health directly over Node http (never affected by Electron proxyBypassRules).
 * Green (ok: true) ONLY when HTTP 200 returns JSON with ok === true.
 */
export function checkDaemonHealth(
  service: DaemonServiceKind,
  timeoutMs = 3500,
): Promise<DaemonHealthResult> {
  const port = portForService(service);
  const checkedAt = Date.now();
  return new Promise((resolve) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path: "/health",
        method: "GET",
        headers: { accept: "application/json" },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        res.on("data", (c: Buffer) => {
          bytes += c.length;
          if (bytes <= 256 * 1024) chunks.push(c);
        });
        res.on("end", () => {
          const statusCode = res.statusCode ?? 0;
          const text = Buffer.concat(chunks).toString("utf8");
          try {
            const parsed = JSON.parse(text) as unknown;
            if (statusCode === 200 && parsed && typeof parsed === "object" && (parsed as Record<string, unknown>).ok === true) {
              resolve({ ok: true, service, port, statusCode, payload: parsed as Record<string, unknown>, checkedAt });
              return;
            }
            resolve({
              ok: false,
              service,
              port,
              statusCode,
              payload: parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : undefined,
              error: "Daemon on 127.0.0.1:" + port + " returned HTTP " + statusCode + " (not healthy)",
              checkedAt,
            });
          } catch {
            resolve({
              ok: false,
              service,
              port,
              statusCode,
              error: "Daemon on 127.0.0.1:" + port + " returned non-JSON HTTP " + statusCode,
              checkedAt,
            });
          }
        });
      },
    );
    req.on("timeout", () => {
      req.destroy(new Error("Timed out connecting to 127.0.0.1:" + port + "/health"));
    });
    req.on("error", (err) => {
      resolve({
        ok: false,
        service,
        port,
        statusCode: 0,
        error: "127.0.0.1:" + port + " unreachable (" + err.message + ")",
        checkedAt,
      });
    });
    req.end();
  });
}

/**
 * Detects if a system or Electron proxy is configured for loopback / outbound traffic.
 */
export async function detectProxyOrVpn(
  resolveProxyFn?: (url: string) => Promise<string>,
): Promise<ProxyDetectionResult> {
  const envKeys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];
  const activeEnv = envKeys.filter((k) => Boolean(process.env[k]?.trim()));
  if (resolveProxyFn) {
    try {
      const resolved = (await resolveProxyFn("http://127.0.0.1:" + DNIS_GATEWAY_PORT + "/health")) || "DIRECT";
      const normalized = resolved.trim();
      if (normalized && !/^DIRECT$/i.test(normalized)) {
        return { active: true, detail: "System/Electron proxy active for loopback (" + normalized + ")" };
      }
    } catch {
      // fall through to env check
    }
  }
  if (activeEnv.length > 0) {
    return { active: true, detail: "Proxy environment variable active (" + activeEnv.join(", ") + ")" };
  }
  return { active: false, detail: "No system proxy detected for 127.0.0.1" };
}

export function generateDnisInstallSh(params: DaemonRunParams): string {
  const label = sanitizeArg(params.label, "mynode");
  const distributedId = sanitizeArg(params.distributedId, "");
  const keysDir = sanitizeArg(params.keysDir, "$HOME/.elysiumx2-dnis/" + label);
  const peer = sanitizeArg(params.peer, "");
  const args: string[] = ["--label " + shQuote(label), "--keys-dir " + shQuote(keysDir)];
  if (distributedId) args.push("--distributed-id " + shQuote(distributedId));
  if (peer) args.push("--peer " + shQuote(peer));
  args.push("--lan-discovery " + (params.lanDiscovery === false ? "off" : "on"));

  return [
    "#!/usr/bin/env bash",
    "# ============================================================================",
    "# ElysiumX2 DNIS & BusyBox Container Installer (macOS / Linux / Termux / iSH)",
    "# Pre-filled for node label: " + label,
    ...(distributedId ? ["# Node address: dnis://" + distributedId] : []),
    "#",
    "# INSTRUCTIONS:",
    "#   1. macOS Terminal / Linux:  chmod +x install-dnis.sh && bash install-dnis.sh",
    "#   2. Android Termux:          nano install.sh  (paste & save), then: bash install.sh",
    "#   3. iOS iSH (Alpine):        vi install.sh    (paste & save), then: sh install.sh",
    "#",
    "# Installs all dependencies (Node 24, git, busybox, build tools), clones/updates",
    "# mickpister/elysiumx2-dnis-container, builds, places keys, sets up auto-start,",
    "# starts the DNIS daemon on 127.0.0.1:17777, and waits for /health HTTP 200.",
    "# ============================================================================",
    "set -euo pipefail",
    "",
    "INSTALLER_URL=" + shQuote(DNIS_INSTALL_SH_RAW_URL),
    "TMP_SCRIPT=\"$(mktemp \"${TMPDIR:-/tmp}/elysium-dnis-install.XXXXXX.sh\")\"",
    "trap 'rm -f \"$TMP_SCRIPT\"' EXIT",
    "",
    "echo \"[ElysiumX2] Downloading DNIS container installer...\"",
    "if command -v curl >/dev/null 2>&1; then",
    "  curl -fsSL \"$INSTALLER_URL\" -o \"$TMP_SCRIPT\"",
    "elif command -v wget >/dev/null 2>&1; then",
    "  wget -qO \"$TMP_SCRIPT\" \"$INSTALLER_URL\"",
    "else",
    "  echo \"Error: neither curl nor wget is installed. Install curl and re-run.\" >&2",
    "  exit 1",
    "fi",
    "chmod +x \"$TMP_SCRIPT\"",
    "exec bash \"$TMP_SCRIPT\" " + args.join(" "),
    "",
  ].join("\n");
}

export function generateDnisInstallPs1(params: DaemonRunParams): string {
  const label = sanitizeArg(params.label, "mynode");
  const distributedId = sanitizeArg(params.distributedId, "");
  const keysDir = sanitizeArg(params.keysDir, "$env:USERPROFILE\\.elysiumx2-dnis\\" + label);
  const peer = sanitizeArg(params.peer, "");
  const psArgs: string[] = ["-Label " + psQuote(label), "-KeysDir " + psQuote(keysDir)];
  if (distributedId) psArgs.push("-DistributedId " + psQuote(distributedId));
  if (peer) psArgs.push("-Peer " + psQuote(peer));
  psArgs.push("-LanDiscovery " + psQuote(params.lanDiscovery === false ? "off" : "on"));

  return [
    "# ============================================================================",
    "# ElysiumX2 DNIS & BusyBox Container Installer (Windows PowerShell + WSL2)",
    "# Pre-filled for node label: " + label,
    ...(distributedId ? ["# Node address: dnis://" + distributedId] : []),
    "#",
    "# INSTRUCTIONS:",
    "#   1. Open PowerShell in the folder where you saved install-dnis.ps1",
    "#   2. Run:  powershell -ExecutionPolicy Bypass -File .\\install-dnis.ps1",
    "#   3. Wait for '127.0.0.1:17777/health -> 200 OK', then return to ElysiumX2.",
    "# ============================================================================",
    "$ErrorActionPreference = \"Stop\"",
    "$InstallerUrl = " + psQuote(DNIS_INSTALL_PS1_RAW_URL),
    "$TmpScript = Join-Path $env:TEMP (\"elysium-dnis-install-\" + [Guid]::NewGuid().ToString(\"N\") + \".ps1\")",
    "Write-Host \"[ElysiumX2] Downloading DNIS container installer...\"",
    "Invoke-WebRequest -Uri $InstallerUrl -OutFile $TmpScript -UseBasicParsing",
    "try {",
    "  & $TmpScript " + psArgs.join(" "),
    "} finally {",
    "  if (Test-Path $TmpScript) { Remove-Item -Force $TmpScript }",
    "}",
    "",
  ].join("\r\n");
}

export function generateIrcInstallSh(params: DaemonRunParams): string {
  const label = sanitizeArg(params.label, "myirc");
  const keysDir = sanitizeArg(params.keysDir, "$HOME/.elysiumx2-dnis-irc-container/" + label);
  const routerUrl = sanitizeArg(params.routerUrl, "http://127.0.0.1:" + DNIS_GATEWAY_PORT);
  const args: string[] = ["--label " + shQuote(label), "--keys-dir " + shQuote(keysDir), "--router-url " + shQuote(routerUrl)];

  return [
    "#!/bin/sh",
    "# ============================================================================",
    "# ElysiumX2 Isolated BusyBox DNIS IRC Installer (macOS / Linux / Termux / iSH)",
    "# Pre-filled for IRC container label: " + label,
    "#",
    "# INSTRUCTIONS:",
    "#   1. macOS Terminal / Linux:  chmod +x install-irc.sh && sh install-irc.sh",
    "#   2. Android Termux:          nano install.sh  (paste & save), then: sh install.sh",
    "#   3. iOS iSH (Alpine):        vi install.sh    (paste & save), then: sh install.sh",
    "#",
    "# Installs all dependencies (Node 24, git, busybox, Rust/prebuilt dnis-irc-core),",
    "# creates ~/.elysiumx2-dnis-irc-container/" + label + "/busybox-root, registers with",
    "# the DNIS router on 127.0.0.1:17777, starts IRC on 127.0.0.1:17780, and waits",
    "# for GET http://127.0.0.1:17780/health -> HTTP 200.",
    "# ============================================================================",
    "set -eu",
    "# pipefail became POSIX in 2024; keep it enabled wherever the shell supports it.",
    "if (set -o pipefail) 2>/dev/null; then",
    "  set -o pipefail",
    "fi",
    "",
    "INSTALLER_URL=" + shQuote(IRC_INSTALL_SH_RAW_URL),
    "TMP_SCRIPT=\"$(mktemp \"${TMPDIR:-/tmp}/elysium-irc-install.XXXXXX.sh\")\"",
    "trap 'rm -f \"$TMP_SCRIPT\"' EXIT",
    "",
    "echo \"[ElysiumX2] Downloading isolated BusyBox DNIS IRC installer...\"",
    "if command -v curl >/dev/null 2>&1; then",
    "  curl -fsSL \"$INSTALLER_URL\" -o \"$TMP_SCRIPT\"",
    "elif command -v wget >/dev/null 2>&1; then",
    "  wget -qO \"$TMP_SCRIPT\" \"$INSTALLER_URL\"",
    "else",
    "  echo \"Error: neither curl nor wget is installed. Install curl and re-run.\" >&2",
    "  exit 1",
    "fi",
    "chmod +x \"$TMP_SCRIPT\"",
    "exec sh \"$TMP_SCRIPT\" " + args.join(" "),
    "",
  ].join("\n");
}

export function generateIrcInstallPs1(params: DaemonRunParams): string {
  const label = sanitizeArg(params.label, "myirc");
  const keysDir = sanitizeArg(params.keysDir, "$env:USERPROFILE\\.elysiumx2-dnis-irc-container\\" + label);
  const routerUrl = sanitizeArg(params.routerUrl, "http://127.0.0.1:" + DNIS_GATEWAY_PORT);
  const psArgs: string[] = ["-Label " + psQuote(label), "-KeysDir " + psQuote(keysDir), "-RouterUrl " + psQuote(routerUrl)];

  return [
    "# ============================================================================",
    "# ElysiumX2 Isolated BusyBox DNIS IRC Installer (Windows PowerShell + WSL2)",
    "# Pre-filled for IRC container label: " + label,
    "#",
    "# INSTRUCTIONS:",
    "#   1. Open PowerShell in the folder where you saved install-irc.ps1",
    "#   2. Run:  powershell -ExecutionPolicy Bypass -File .\\install-irc.ps1",
    "#   3. Wait for '127.0.0.1:17780/health -> 200 OK', then return to ElysiumX2.",
    "# ============================================================================",
    "$ErrorActionPreference = \"Stop\"",
    "$InstallerUrl = " + psQuote(IRC_INSTALL_PS1_RAW_URL),
    "$TmpScript = Join-Path $env:TEMP (\"elysium-irc-install-\" + [Guid]::NewGuid().ToString(\"N\") + \".ps1\")",
    "Write-Host \"[ElysiumX2] Downloading isolated BusyBox DNIS IRC installer...\"",
    "Invoke-WebRequest -Uri $InstallerUrl -OutFile $TmpScript -UseBasicParsing",
    "try {",
    "  & $TmpScript " + psArgs.join(" "),
    "} finally {",
    "  if (Test-Path $TmpScript) { Remove-Item -Force $TmpScript }",
    "}",
    "",
  ].join("\r\n");
}

function daemonIsFile(file: string): boolean {
  try { return fs.statSync(file).isFile(); } catch { return false; }
}

function daemonIsDirectory(dir: string): boolean {
  try { return fs.statSync(dir).isDirectory(); } catch { return false; }
}

function daemonLabel(value: string | undefined, fallback: string): string {
  const normalized = (value || fallback).trim().toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "");
  return normalized || fallback;
}

// Read the single-quoted words written by the backend installers' sh_quote, without executing a shell.
function parseInstallerWords(text: string): string[] {
  const words: string[] = [];
  let word = "";
  let active = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) throw new Error("Invalid quoting in installed daemon runner");
      word += text.slice(i + 1, end);
      i = end;
      active = true;
    } else if (c === "\\") {
      if (i + 1 >= text.length) throw new Error("Invalid escape in installed daemon runner");
      word += text[++i]!;
      active = true;
    } else if (c === " " || c === "\t") {
      if (active) words.push(word);
      word = "";
      active = false;
    } else {
      word += c;
      active = true;
    }
  }
  if (active) words.push(word);
  return words;
}

interface InstalledDaemon {
  cwd: string;
  command: string;
  args: string[];
  env: Record<string, string>;
  unsetDistributedId?: boolean;
}

function setDaemonArg(args: string[], flag: string, value: string, override: boolean): void {
  const index = args.indexOf(flag, 1);
  if (index >= 0 && index + 1 < args.length) {
    if (override) args[index + 1] = value;
  } else {
    args.push(flag, value);
  }
}

function findInstalledDaemonEntry(service: DaemonServiceKind, params: DaemonRunParams): InstalledDaemon | null {
  const home = os.homedir();
  const base = path.join(home, service === "dnis" ? ".elysiumx2-dnis" : ".elysiumx2-dnis-irc-container");
  const relative = service === "dnis" ? ["dist", "cli", "dnis-serve.js"] : ["web", "src", "cli.js"];
  const roots = service === "dnis"
    ? [path.join(base, "repo"), path.join(home, ".elysiumx2-dnis-container"), path.join(home, "elysiumx2-dnis-container")]
    : [path.join(base, "repo"), path.join(home, "elysiumx2-dnis-irc")];
  const cwd = roots.find((root) => daemonIsFile(path.join(root, ...relative)));
  if (!cwd) return null;
  const entry = path.join(cwd, ...relative);
  const env: Record<string, string> = {};

  // Preserve the container selected by the installer, including a manual install with another label.
  const defaultLabel = service === "irc" ? "myirc" : "mynode";
  let label = daemonLabel(params.label, defaultLabel);
  const dataFor = (name: string) => service === "irc"
    ? path.join(base, name, "busybox-root")
    : path.join(base, name);
  if (!daemonIsDirectory(dataFor(label))) {
    let installedLabels: string[] = [];
    try {
      installedLabels = fs.readdirSync(base, { withFileTypes: true })
        .filter((d) => d.name !== "repo" && /^[a-z0-9][a-z0-9-]*$/.test(d.name))
        .map((d) => d.name)
        .filter((name) => daemonIsDirectory(dataFor(name)))
        .sort();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new Error("Could not inspect installed " + service.toUpperCase() + " containers: " + (err instanceof Error ? err.message : String(err)));
      }
    }
    if (installedLabels.length) {
      if (!installedLabels.includes(defaultLabel) && installedLabels.length > 1) {
        throw new Error("Several " + service.toUpperCase() + " containers are installed (" + installedLabels.join(", ") +
          "), and none matches '" + label + "'. Select the installed container to start.");
      }
      const fallback = installedLabels.includes(defaultLabel) ? defaultLabel : installedLabels[0]!;
      label = fallback;
    }
  }
  const dataDir = dataFor(label);
  const savedRunner = path.join(dataDir, service === "irc" ? "run-irc-daemon.sh" : "run-daemon.sh");
  let args: string[] | null = null;

  if (daemonIsFile(savedRunner)) {
    // The saved installer runner retains peers, identity and discovery settings.
    const content = fs.readFileSync(savedRunner, "utf8");
    const lines = content.split("\n");
    for (const line of lines) {
      const match = /^export (DNIS_[A-Z_]+)=(.*)$/.exec(line);
      if (match) {
        // Preserve every DNIS setting saved by the installer, including container role and visibility.
        const values = parseInstallerWords(match[2]!);
        if (values.length > 1) throw new Error("Invalid saved daemon setting " + match[1]! + " in " + savedRunner);
        env[match[1]!] = values[0] ?? "";
      }
    }
    const start = content.search(/^exec /m);
    if (start < 0) throw new Error("Installed daemon runner has no start command: " + savedRunner);
    // Installer-generated values may contain newlines inside single quotes.
    let quoted = false;
    let end = content.length;
    for (let i = start; i < content.length; i++) {
      if (content[i] === "'") quoted = !quoted;
      else if (content[i] === "\\" && !quoted) i++;
      else if (content[i] === "\n" && !quoted) { end = i; break; }
    }
    const words = parseInstallerWords(content.slice(start + 5, end));
    if (words.length < 2) throw new Error("Invalid installed daemon runner: " + savedRunner);
    if (path.resolve(words[1]!) === path.resolve(entry)) {
      args = [entry, ...words.slice(2)];
    } else if (cwd === path.join(base, "repo")) {
      throw new Error("Installed daemon runner points to a different entry point: " + savedRunner);
    }
  }

  const usedSavedRunner = args !== null;
  if (!args) {
    for (const key of Object.keys(env)) delete env[key];
    if (service === "dnis") {
      args = [entry, "--label", label, "--state-dir", dataDir,
        "--site-dir", path.join(dataDir, "site"),
        "--gateway-port", String(DNIS_GATEWAY_PORT), "--peer-port", "17778"];
      const persisted = path.join(dataDir, "container-params.json");
      if (daemonIsFile(persisted)) {
        let p: Record<string, unknown> = {};
        try { p = (JSON.parse(fs.readFileSync(persisted, "utf8")) ?? {}) as Record<string, unknown>; }
        catch { throw new Error("Invalid installed daemon configuration: " + persisted); }
        if (typeof p !== "object" || Array.isArray(p)) throw new Error("Invalid installed daemon configuration: " + persisted);
        if (typeof p.siteDir === "string" && p.siteDir) setDaemonArg(args, "--site-dir", p.siteDir, true);
        for (const [field, flag] of [["gatewayPort", "--gateway-port"], ["peerPort", "--peer-port"]] as const) {
          const value = p[field];
          if (value !== undefined) {
            if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > 65535) {
              throw new Error("Invalid " + field + " in installed daemon configuration: " + persisted);
            }
            setDaemonArg(args, flag, String(value), true);
          }
        }
        if (typeof p.distributedId === "string" && p.distributedId) args.push("--distributed-id", p.distributedId);
        if (p.zkDiscoverable === true) args.push("--zk-discoverable");
      }
      env.DNIS_STATE_DIR = dataDir;
    } else {
      const ircData = path.join(dataDir, "data");
      const ircKeys = path.join(dataDir, "keys");
      const router = params.routerUrl || "http://127.0.0.1:" + DNIS_GATEWAY_PORT;
      args = [entry, "--host", "127.0.0.1", "--port", String(DNIS_IRC_PORT), "--label", label,
        "--data-dir", ircData, "--keys-dir", ircKeys, "--router-url", router];
      env.DNIS_IRC_DATA_DIR = ircData;
      env.DNIS_IRC_KEYS_DIR = ircKeys;
      env.DNIS_ROUTER_URL = router;
    }
  }

  if (service === "dnis") {
    if (params.peer && !args.includes(params.peer, 1)) args.push("--peer", params.peer);
  } else if (params.routerUrl) {
    setDaemonArg(args, "--router-url", params.routerUrl, true);
    env.DNIS_ROUTER_URL = params.routerUrl;
  }
  env.DNIS_LABEL = label;
  // The saved installer configuration is authoritative for the installed container's identity.
  // Never apply a browser identity belonging to another label when starting this container.
  const preserveIdentity = service === "dnis" &&
    (usedSavedRunner || label !== daemonLabel(params.label, defaultLabel) || args.includes("--distributed-id", 1));
  return { cwd, command: process.execPath, args, env, unsetDistributedId: preserveIdentity };
}

const MAX_LOG_LINES = 120;

export class DesktopDaemonRunner {
  private readonly states: Record<DaemonServiceKind, DaemonRunnerSnapshot> = {
    dnis: { service: "dnis", state: "idle", healthy: false, lastHealth: null, logs: [], updatedAt: Date.now() },
    irc: { service: "irc", state: "idle", healthy: false, lastHealth: null, logs: [], updatedAt: Date.now() },
  };
  private readonly children: Partial<Record<DaemonServiceKind, ChildProcess>> = {};
  private readonly pollTimers: Partial<Record<DaemonServiceKind, ReturnType<typeof setInterval>>> = {};

  private pushLog(service: DaemonServiceKind, line: string): void {
    const trimmed = line.replace(/\r/g, "").trimEnd();
    if (!trimmed) return;
    const snap = this.states[service];
    const ts = new Date().toISOString().slice(11, 19);
    snap.logs.push("[" + ts + "] " + trimmed);
    if (snap.logs.length > MAX_LOG_LINES) snap.logs.splice(0, snap.logs.length - MAX_LOG_LINES);
    snap.updatedAt = Date.now();
  }

  public getSnapshot(service: DaemonServiceKind): DaemonRunnerSnapshot {
    const s = this.states[service];
    return { ...s, logs: [...s.logs] };
  }

  public async confirmDaemon(service: DaemonServiceKind): Promise<DaemonHealthResult> {
    const health = await checkDaemonHealth(service);
    const snap = this.states[service];
    snap.lastHealth = health;
    snap.healthy = health.ok;
    snap.updatedAt = Date.now();
    if (health.ok) {
      snap.state = "running";
      snap.error = undefined;
      this.stopPolling(service);
      this.pushLog(service, "Confirmed healthy: 127.0.0.1:" + health.port + "/health -> 200 OK");
    } else if (snap.state === "running") {
      snap.state = "idle";
      snap.error = health.error;
    }
    return health;
  }

  public async startDaemon(service: DaemonServiceKind, params: DaemonRunParams = {}): Promise<DaemonRunnerSnapshot> {
    const snap = this.states[service];
    const already = await this.confirmDaemon(service);
    if (already.ok) return this.getSnapshot(service);
    if (snap.state === "installing" || snap.state === "starting") return this.getSnapshot(service);

    snap.error = undefined;
    snap.updatedAt = Date.now();

    let installed: InstalledDaemon | null;
    try {
      installed = findInstalledDaemonEntry(service, params);
    } catch (err) {
      snap.state = "error";
      snap.error = err instanceof Error ? err.message : "Could not read the installed daemon configuration";
      this.pushLog(service, snap.error);
      return this.getSnapshot(service);
    }
    if (installed) {
      snap.state = "starting";
      this.pushLog(service, "Found installed " + service.toUpperCase() + " daemon in " + installed.cwd + "; starting...");
      try {
        const daemonEnv: NodeJS.ProcessEnv = {
            ...process.env,
            ELECTRON_RUN_AS_NODE: "1",
            DNIS_LABEL: sanitizeArg(params.label, service === "irc" ? "myirc" : "mynode"),
            ...(params.distributedId ? { DNIS_DISTRIBUTED_ID: params.distributedId } : {}),
            ...(params.routerUrl ? { DNIS_ROUTER_URL: params.routerUrl } : {}),
            ...installed.env,
          };
        if (installed.unsetDistributedId) delete daemonEnv.DNIS_DISTRIBUTED_ID;
        const child = spawn(installed.command, installed.args, {
          cwd: installed.cwd,
          detached: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: daemonEnv,
        });
        this.children[service] = child;
        child.stdout?.on("data", (d: Buffer) => {
          for (const line of d.toString("utf8").split("\n")) this.pushLog(service, line);
        });
        child.stderr?.on("data", (d: Buffer) => {
          for (const line of d.toString("utf8").split("\n")) this.pushLog(service, "[stderr] " + line);
        });
        child.on("error", (err) => {
          snap.state = "error";
          snap.error = "Failed to start daemon: " + err.message;
          this.pushLog(service, snap.error);
          this.stopPolling(service);
        });
        child.on("exit", (code) => {
          if (!snap.healthy && code !== 0 && code !== null) {
            snap.state = "error";
            snap.error = "Daemon exited with code " + code + ". Use the install script fallback below for manual setup.";
            this.pushLog(service, snap.error);
            this.stopPolling(service);
          }
        });
        child.unref();
        this.startPolling(service, 60_000);
        return this.getSnapshot(service);
      } catch (err) {
        snap.state = "error";
        snap.error = err instanceof Error ? err.message : "Failed to spawn daemon";
        this.pushLog(service, snap.error);
        return this.getSnapshot(service);
      }
    }

    // Not installed locally yet: run the backend install script automatically with live progress log.
    snap.state = "installing";
    const isWin = process.platform === "win32";
    const scriptBody =
      service === "dnis"
        ? isWin ? generateDnisInstallPs1(params) : generateDnisInstallSh(params)
        : isWin ? generateIrcInstallPs1(params) : generateIrcInstallSh(params);
    const ext = isWin ? ".ps1" : ".sh";
    let tempDir: string | undefined;
    const cleanup = () => {
      if (tempDir) {
        try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { /* ignore */ }
      }
    };
    try {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-" + service + "-autoinstall-"));
      const scriptPath = path.join(tempDir, "install" + ext);
      fs.writeFileSync(scriptPath, scriptBody, { mode: 0o700, flag: "wx" });
      this.pushLog(service, "Not installed locally. Running automatic installer (" + path.basename(scriptPath) + ")...");
      const cmd = isWin ? "powershell.exe" : service === "irc" ? "sh" : "bash";
      const cmdArgs = isWin ? ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath] : [scriptPath];
      const child = spawn(cmd, cmdArgs, {
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env },
      });
      this.children[service] = child;
      child.stdout?.on("data", (d: Buffer) => {
        for (const line of d.toString("utf8").split("\n")) this.pushLog(service, line);
      });
      child.stderr?.on("data", (d: Buffer) => {
        for (const line of d.toString("utf8").split("\n")) this.pushLog(service, "[stderr] " + line);
      });
      child.on("error", (err) => {
        cleanup();
        snap.state = "error";
        snap.error = "Auto-installer could not run (" + err.message + "). Use Export install." + (isWin ? "ps1" : "sh") + " below.";
        this.pushLog(service, snap.error);
        this.stopPolling(service);
      });
      child.on("exit", async (code) => {
        cleanup();
        const h = await this.confirmDaemon(service);
        if (!h.ok) {
          snap.state = "error";
          snap.error =
            code === 0
              ? "Installer finished but 127.0.0.1:" + portForService(service) + "/health is not responding (" + (h.error || "unreachable") + ")."
              : "Installer exited with code " + String(code ?? "unknown") + ". Use the Export install script & numbered instructions below.";
          this.pushLog(service, snap.error);
          this.stopPolling(service);
        }
      });
      this.startPolling(service, 180_000);
    } catch (err) {
      cleanup();
      snap.state = "error";
      snap.error = err instanceof Error ? err.message : "Auto-install failed";
      this.pushLog(service, snap.error);
    }
    return this.getSnapshot(service);
  }

  private startPolling(service: DaemonServiceKind, maxMs: number): void {
    this.stopPolling(service);
    const deadline = Date.now() + maxMs;
    this.pollTimers[service] = setInterval(async () => {
      const h = await this.confirmDaemon(service);
      if (h.ok) return;
      if (Date.now() >= deadline) {
        const snap = this.states[service];
        snap.state = "error";
        snap.error = "Timed out waiting for 127.0.0.1:" + portForService(service) + "/health (" + (h.error || "unreachable") + "). Check VPN/proxy settings or run install script manually.";
        this.pushLog(service, snap.error);
        this.stopPolling(service);
      }
    }, 2500);
  }

  private stopPolling(service: DaemonServiceKind): void {
    const t = this.pollTimers[service];
    if (t) {
      clearInterval(t);
      delete this.pollTimers[service];
    }
  }

  public dispose(): void {
    this.stopPolling("dnis");
    this.stopPolling("irc");
    for (const svc of ["dnis", "irc"] as const) {
      try { this.children[svc]?.kill("SIGTERM"); } catch { /* ignore */ }
    }
  }
}
