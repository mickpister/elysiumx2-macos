import {
  CLIPBOARD_HISTORY_REMINDER,
  CLIPBOARD_SECURITY_WARNING,
  generateAllWizardCompleteScripts,
  PREPARATION_NOTICE,
  toOpenSshPublicKey,
  WIZARD_PLATFORMS,
  type DnisOnboardingSummary,
  type WizardCompleteScriptResult,
  type WizardPlatform,
} from "@elysiumx2/dnis";
import { dnisEscape } from "./dnis-pages.js";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/**
 * DNIS SSH & local container auto-config wizard UI for elysium://dnis.
 * The browser only PREPARES the DNIS identity, SSH keys and container parameters; the local
 * container is installed, built and started only when the user runs the Wizard Complete Script
 * in their own terminal (macOS Terminal, Windows PowerShell / WSL2, Termux, iSH).
 */

export type DnisExportKind = "private" | "public" | "script";

export interface DnisWizardBundle {
  label: string;
  hostPlatform: WizardPlatform;
  platforms: WizardPlatform[];
  scripts: Record<WizardPlatform, WizardCompleteScriptResult>;
  privateKeyFile: string;
  publicKeyFile: string;
  privateKeyPem: string;
  publicKeyOpenSsh: string;
}

export function isWindowsHost(platform: NodeJS.Platform = process.platform): boolean {
  return platform === "win32";
}

export function hostWizardPlatform(platform: NodeJS.Platform = process.platform): WizardPlatform {
  return isWindowsHost(platform) ? "windows-ps" : "macos";
}

export function buildDnisWizardBundle(done: DnisOnboardingSummary, platform: NodeJS.Platform = process.platform): DnisWizardBundle {
  const label = done.step5.binding.handle || done.label;
  const repoUrl = done.step4.repositoryUrl;
  const scripts = generateAllWizardCompleteScripts({
    label,
    distributedId: done.step3.distributedId,
    containerName: done.step5.nameCard.containerHandle,
    port: done.step5.binding.port,
    flavor: done.step6.canonicalFlavor,
    tierMb: done.tierMb,
    privateKeyPem: done.step5.clientPrivateKeyPem,
    publicKeyOpenSsh: done.step5.clientPublicKeyPem,
    sshConfigSnippet: done.step5.sshConfigSnippet,
    bhcTokenId: done.step2.bhcId,
    genesisMerkleRoot: done.step3.merkleGenesisRootHex,
    repoUrl: repoUrl.endsWith(".git") ? repoUrl : repoUrl + ".git",
  });
  const hostPlatform = hostWizardPlatform(platform);
  const platforms: WizardPlatform[] = isWindowsHost(platform)
    ? ["windows-ps", "windows-wsl", "macos", "termux", "ish"]
    : ["macos", "windows-ps", "windows-wsl", "termux", "ish"];
  const safeLabel = scripts[hostPlatform].label;
  return {
    label: safeLabel,
    hostPlatform,
    platforms,
    scripts,
    privateKeyFile: "elysium_" + safeLabel + "_ed25519",
    publicKeyFile: "elysium_" + safeLabel + "_ed25519.pub",
    privateKeyPem: done.step5.clientPrivateKeyPem.trim() + "\n",
    publicKeyOpenSsh: toOpenSshPublicKey(done.step5.clientPublicKeyPem, "elysiumx2-dnis-" + safeLabel) + "\n",
  };
}

export interface DnisExportFile {
  filename: string;
  body: string;
  contentType: string;
}

export function dnisExportFile(bundle: DnisWizardBundle, kind: string, platform: string | null): DnisExportFile | null {
  if (kind === "private") return { filename: bundle.privateKeyFile, body: bundle.privateKeyPem, contentType: "application/x-pem-file" };
  if (kind === "public") return { filename: bundle.publicKeyFile, body: bundle.publicKeyOpenSsh, contentType: "text/plain; charset=utf-8" };
  if (kind === "script") {
    const p = (WIZARD_PLATFORMS as readonly string[]).includes(platform || "") ? (platform as WizardPlatform) : bundle.hostPlatform;
    const s = bundle.scripts[p];
    return { filename: s.filename, body: s.script, contentType: "text/plain; charset=utf-8" };
  }
  return null;
}

function exportHref(kind: DnisExportKind, actionToken?: string, platform?: WizardPlatform): string {
  const q = new URLSearchParams({ kind });
  if (platform) q.set("platform", platform);
  if (actionToken) q.set("token", actionToken);
  return "elysium://dnis-export?" + dnisEscape(q.toString());
}

export const DNIS_CALL_OUT =
  "Nothing is installed or running yet. This browser only prepares your DNIS identity, SSH keys and container parameters. The local container and the 127.0.0.1 SSH listener are installed, built and started only when you run the Wizard Complete Script (bottom of this page) in your terminal.";

export function renderPreparationBanner(): string {
  return `<div class="card dnis-callout" id="dnis-preparation-banner" role="note" style="border-left:4px solid #c47b00">
    <p style="margin:0"><strong>Parameters prepared by the browser — not yet built on this device.</strong> ${dnisEscape(DNIS_CALL_OUT)}</p>
  </div>`;
}

function guideTable(result: WizardCompleteScriptResult): string {
  const rows = result.keyPlacementGuide
    .map(
      (g) =>
        `<tr><td>${dnisEscape(g.title)}</td><td class="dnis-kv"><code>${dnisEscape(g.path)}</code></td><td>${dnisEscape(g.permissions)}</td><td class="muted">${dnisEscape(g.purpose)}</td></tr>`,
    )
    .join("");
  return `<table class="dnis-guide"><thead><tr><th>Item</th><th>Exact location</th><th>Permissions</th><th>Purpose</th></tr></thead><tbody>${rows}</tbody></table>`;
}

export function renderKeyPlacementGuide(bundle: DnisWizardBundle): string {
  const win = bundle.hostPlatform === "windows-ps";
  const host = bundle.scripts[bundle.hostPlatform];
  const other: WizardPlatform = win ? "windows-wsl" : "windows-ps";
  return `<div class="dnis-guide-card" id="dnis-key-placement">
    <h3 style="font-size:15px;margin-bottom:6px">Where your public/private key pair goes (${dnisEscape(host.platformLabel)})</h3>
    <p class="muted">The Wizard Complete Script writes every file below automatically. If you prefer to place them by hand, use the Export buttons and save each file to the exact location shown.</p>
    ${guideTable(host)}
    <details><summary>Same guide for ${dnisEscape(bundle.scripts[other].platformLabel)}</summary>${guideTable(bundle.scripts[other])}</details>
    <p class="muted">Phone setup uses the same paths inside the shell home: Android → Termux, iOS → iSH Shell (Alpine).</p>
  </div>`;
}

export function renderStep5Exports(bundle: DnisWizardBundle, actionToken?: string): string {
  const host = bundle.scripts[bundle.hostPlatform];
  return `<p class="dnis-exports" id="dnis-key-exports">
    <a class="dnis-btn" id="dnis-export-private" href="${exportHref("private", actionToken)}" download="${dnisEscape(bundle.privateKeyFile)}">Export Private Key</a>
    <a class="dnis-btn secondary" id="dnis-export-public" href="${exportHref("public", actionToken)}" download="${dnisEscape(bundle.publicKeyFile)}">Export Public Key (.pub)</a>
    <a class="dnis-btn secondary" id="dnis-export-script" href="${exportHref("script", actionToken, bundle.hostPlatform)}" download="${dnisEscape(host.filename)}">Export Complete Script (${dnisEscape(host.scriptExtension)})</a>
  </p>
  <p class="muted">Export opens a Save dialog so the file is written straight to disk without using the clipboard. Save the private key as <code>${dnisEscape(bundle.privateKeyFile)}</code> and keep it secret.</p>`;
}

const MODULES: { id: string; label: string }[] = [
  { id: "daemon", label: "DNIS daemon running (Step 1 turned on)" },
  { id: "bhc", label: "Network-wide token (Browser Handshake Certificate) verified (Step 2)" },
  { id: "name", label: "DNIS name registered (Step 3)" },
  { id: "params", label: "Container & repository parameters prepared (Step 4) — not yet built on this device" },
  { id: "keys", label: "SSH key pair saved / exported, or ready to be placed by the Wizard Complete Script (Step 5)" },
  { id: "shell", label: "Local shell ready (Terminal, PowerShell, WSL2, Termux or iSH)" },
];


// INT-GUI2: the Connect-gate module checkmarks are real user choices, persisted outside cache/temp
// (same behaviour as Android DnisRuntime.moduleChecks and iOS DnisOnboardingSession.moduleChecks).
let moduleChecksCache: boolean[] | null = null;
let moduleChecksLoadError: string | null = null;
let connectStatusNote: string | null = null;

export function moduleChecksPath(): string {
  const base = process.env.ELYSIUMX2_DNIS_UI_DIR || join(homedir(), ".elysiumx2");
  return join(base, "dnis-module-checks.json");
}

export function loadModuleChecks(): boolean[] {
  if (moduleChecksCache) return moduleChecksCache.slice();
  const fresh = MODULES.map(() => false);
  const p = moduleChecksPath();
  if (existsSync(p)) {
    try {
      const raw = JSON.parse(readFileSync(p, "utf8")) as { version?: unknown; checks?: unknown };
      const arr = raw && Array.isArray(raw.checks) ? raw.checks : null;
      if (!arr || arr.length !== MODULES.length || !arr.every((v) => typeof v === "boolean")) {
        moduleChecksLoadError = "Saved module checkmarks were unreadable and were reset; check off each module again.";
      } else {
        moduleChecksLoadError = null;
        for (let i = 0; i < MODULES.length; i++) fresh[i] = arr[i] as boolean;
      }
    } catch {
      moduleChecksLoadError = "Saved module checkmarks were unreadable and were reset; check off each module again.";
    }
  }
  moduleChecksCache = fresh;
  return fresh.slice();
}

function saveModuleChecks(checks: boolean[]): { ok: boolean; error?: string } {
  const p = moduleChecksPath();
  try {
    mkdirSync(dirname(p), { recursive: true, mode: 0o700 });
    const tmp = p + ".tmp-" + process.pid;
    writeFileSync(tmp, JSON.stringify({ version: 1, checks }), { mode: 0o600 });
    renameSync(tmp, p);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: "Could not save the module checkmark: " + (e instanceof Error ? e.message : String(e)) };
  }
}

/** Toggle one module (1-based index). Invalid indexes are refused and change nothing. */
export function setModuleCheck(oneBased: number, checked: boolean): { ok: boolean; error?: string } {
  if (!Number.isInteger(oneBased) || oneBased < 1 || oneBased > MODULES.length) {
    return { ok: false, error: "Unknown module number; nothing was changed." };
  }
  const checks = loadModuleChecks();
  checks[oneBased - 1] = checked;
  const saved = saveModuleChecks(checks);
  if (!saved.ok) return saved;
  moduleChecksCache = checks;
  moduleChecksLoadError = null;
  connectStatusNote = null;
  return { ok: true };
}

export function allModulesChecked(): boolean {
  return loadModuleChecks().every(Boolean);
}

export function setConnectStatusNote(note: string | null): void {
  connectStatusNote = note;
}

export function resetModuleChecksForTests(): void {
  moduleChecksCache = null;
  moduleChecksLoadError = null;
  connectStatusNote = null;
}

export const DNIS_MODULE_COUNT = MODULES.length;

export function renderConnectGate(
  _state: { daemon: boolean; bhc: boolean; name: boolean; params: boolean; keys: boolean; install: boolean },
  liveHealthy = false,
  _distributedId?: string,
  actionToken?: string,
): string {
  const checks = loadModuleChecks();
  const tok = actionToken ? "&amp;token=" + encodeURIComponent(actionToken) : "";
  const items = MODULES.map((m, i) => {
    const on = checks[i];
    const href = "elysium://dnis-action?op=module&amp;m=" + (i + 1) + "&amp;checked=" + (on ? "0" : "1") + tok;
    return `<li><a class="dnis-mod dnis-mod-toggle" data-mod="${m.id}" role="checkbox" aria-checked="${on ? "true" : "false"}" href="${href}" style="text-decoration:none;color:inherit"><span aria-hidden="true" style="display:inline-block;min-width:1.4em;font-size:1.15em;color:${on ? "#1f8a3b" : "inherit"}">${on ? "☑" : "☐"}</span> ${dnisEscape(m.label)}</a></li>`;
  }).join("");
  const count = checks.filter(Boolean).length;
  const all = count === MODULES.length;
  const status = connectStatusNote
    ? dnisEscape(connectStatusNote)
    : liveHealthy
      ? "Live daemon verified on 127.0.0.1:17777."
      : "Run Daemon (in-app) or run the Wizard Complete Script, then Confirm Daemon.";
  return `<div class="card dnis-step dnis-gate" id="dnis-connect-gate">
    <h2>Module Checklist · All Modules Go</h2>
    <p class="muted">Check off each module yourself. The Connect button unlocks only when every module is checkmarked. Checking modules does not build anything: the local container is built only when you run the Wizard Complete Script in your terminal.</p>
    ${moduleChecksLoadError ? `<p class="muted" role="alert">${dnisEscape(moduleChecksLoadError)}</p>` : ""}
    <ul class="dnis-modules">${items}</ul>
    <p>
      ${all
        ? `<a class="dnis-btn" id="dnis-connect-live" style="background:#1f8a3b;border-color:#1f8a3b" href="elysium://dnis-action?op=connect${tok}">All Modules Go — Connect</a>`
        : `<span class="dnis-btn secondary" id="dnis-connect-disabled" aria-disabled="true" style="opacity:.55">Connect (locked — ${count}/${MODULES.length} modules checked)</span>`}
      <span id="dnis-connect-status" class="muted" role="status" style="margin-left:8px">${status}</span>
    </p>
  </div>`;
}

function scriptPanel(result: WizardCompleteScriptResult, active: boolean, actionToken?: string): string {
  const id = "dnis-script-" + result.platform;
  return `<div class="dnis-script-panel" id="panel-${id}" data-platform="${result.platform}"${active ? "" : " hidden"}>
    <p><strong>${dnisEscape(result.platformLabel)}</strong> · file <code>${dnisEscape(result.filename)}</code></p>
    <textarea class="dnis-pre dnis-script-text" id="${id}" readonly rows="22" spellcheck="false" aria-label="Wizard Complete Script for ${dnisEscape(result.platformLabel)}">${dnisEscape(result.script)}</textarea>
    <p>
      <button type="button" class="dnis-btn dnis-copy" data-target="${id}">Copy Complete Script</button>
      <a class="dnis-btn secondary" href="${exportHref("script", actionToken, result.platform)}" download="${dnisEscape(result.filename)}">Export ${dnisEscape(result.scriptExtension)}</a>
      <span class="dnis-copy-status muted" role="status"></span>
    </p>
    <p class="muted">Paste it into ${dnisEscape(result.shellName)}. It installs dependencies, places the keys and SSH config, clones and builds the DNIS container repository, writes your prepared parameters, starts the localhost 127.0.0.1:${result.port} SSH listener and connects.</p>
  </div>`;
}

export function renderWizardCompleteSection(bundle: DnisWizardBundle, actionToken?: string): string {
  const tabs = bundle.platforms
    .map((p) => {
      const r = bundle.scripts[p];
      const active = p === bundle.hostPlatform;
      return `<label class="dnis-platform-tab"><input type="radio" name="dnis-platform" value="${p}"${active ? " checked" : ""}/> ${dnisEscape(r.platformLabel)}</label>`;
    })
    .join(" ");
  const panels = bundle.platforms.map((p) => scriptPanel(bundle.scripts[p], p === bundle.hostPlatform, actionToken)).join("\n");
  const win = bundle.hostPlatform === "windows-ps";
  return `<div class="card dnis-step dnis-wizard" id="dnis-wizard-complete">
    <h2>Wizard Complete Script · run this in ${win ? "PowerShell (or WSL2 Bash)" : "Terminal"}</h2>
    <div class="dnis-security-warning" id="dnis-security-warning" role="alert" style="border:2px solid #c62828;border-radius:6px;padding:8px 10px;margin:8px 0">
      <strong style="color:#c62828">${dnisEscape(CLIPBOARD_SECURITY_WARNING)}</strong>
      <div class="muted">${dnisEscape(CLIPBOARD_HISTORY_REMINDER)} The script also tries to clear the clipboard itself right after writing your private key.</div>
    </div>
    <p class="muted">${dnisEscape(PREPARATION_NOTICE)}</p>
    <p class="dnis-platforms">${tabs}</p>
    ${panels}
  </div>`;
}

export const DNIS_WIZARD_STYLE = `<style>
  .dnis-modules { list-style:none; padding-left:0; }
  .dnis-modules li { margin:4px 0; }
  .dnis-mod-toggle { display:inline-block; padding:4px 2px; }
  .dnis-mod-toggle:focus { outline:2px solid #1f8a3b; outline-offset:2px; }
  .dnis-btn[disabled] { opacity:.55; cursor:not-allowed; }
  .dnis-script-text { width:100%; box-sizing:border-box; resize:vertical; color:inherit; border:1px solid rgba(127,127,127,.35); }
  .dnis-platform-tab { display:inline-block; margin:2px 10px 6px 0; cursor:pointer; }
  .dnis-guide { width:100%; border-collapse:collapse; font-size:12px; }
  .dnis-guide th, .dnis-guide td { text-align:left; vertical-align:top; padding:4px 6px; border-bottom:1px solid rgba(127,127,127,.25); }
  .dnis-wizard.dnis-highlight { outline:3px solid #1f8a3b; outline-offset:2px; }
  .dnis-exports .dnis-btn { margin:2px 6px 2px 0; }
</style>`;

export function renderWizardScript(nonce: string): string {
  return `<script nonce="${dnisEscape(nonce)}">
(function () {
  var panels = document.querySelectorAll(".dnis-script-panel");
  var radios = document.querySelectorAll('input[name="dnis-platform"]');
  function show(platform) {
    for (var i = 0; i < panels.length; i++) panels[i].hidden = panels[i].getAttribute("data-platform") !== platform;
  }
  for (var r = 0; r < radios.length; r++) {
    radios[r].addEventListener("change", function (e) { show(e.target.value); });
  }
  function activeText() {
    for (var i = 0; i < panels.length; i++) if (!panels[i].hidden) return panels[i].querySelector("textarea");
    return null;
  }
  function fallbackCopy(ta) {
    try { ta.focus(); ta.select(); return document.execCommand("copy"); } catch (e) { return false; }
  }
  function copyText(ta, done) {
    if (!ta) { done(false); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(ta.value).then(function () { done(true); }, function () { done(fallbackCopy(ta)); });
    } else {
      done(fallbackCopy(ta));
    }
  }
  var copies = document.querySelectorAll(".dnis-copy");
  for (var c = 0; c < copies.length; c++) {
    copies[c].addEventListener("click", function (e) {
      var btn = e.currentTarget;
      var ta = document.getElementById(btn.getAttribute("data-target"));
      var status = btn.parentNode.querySelector(".dnis-copy-status");
      copyText(ta, function (ok) {
        if (status) status.textContent = ok ? "Copied. Paste it into your terminal, then clear your clipboard." : "Select the script text and copy it manually.";
      });
    });
  }
  var connect = document.getElementById("dnis-connect-live");
  if (location.hash === "#dnis-wizard-complete") {
    var cbox = document.getElementById("dnis-wizard-complete");
    if (cbox) { cbox.classList.add("dnis-highlight"); cbox.scrollIntoView({ behavior: "smooth", block: "start" }); }
  }
  if (connect) {
    connect.addEventListener("click", function (e) {
      e.preventDefault();
      var box = document.getElementById("dnis-wizard-complete");
      var status = document.getElementById("dnis-connect-status");
      if (box) {
        box.classList.add("dnis-highlight");
        box.scrollIntoView({ behavior: "smooth", block: "start" });
        var ta = activeText();
        if (ta) ta.focus();
      }
      copyText(activeText(), function (ok) {
        if (status) status.textContent = ok
          ? "All Modules Go — the Wizard Complete Script is highlighted below and copied. Paste it into your terminal, then clear your clipboard."
          : "All Modules Go — the Wizard Complete Script is highlighted below. Use Copy Complete Script or Export.";
      });
    });
  }
})();
</script>`;
}
