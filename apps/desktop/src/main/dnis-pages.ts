import type {
  DnisBrowserController,
  DnisDaemonStatus,
  DnisPadlockInspection,
  DnisRouteTarget,
} from "@elysiumx2/dnis";
import type { PersistentContainerRecord } from "./dnis-containers-store.js";
import type { DnisVerification, GopherSearchResponse, PrivateViewSessionInfo } from "./dnis-live.js";
import {
  generateDnisInstallPs1,
  generateDnisInstallSh,
  VPN_PROXY_WARNING_TEXT,
  type DaemonHealthResult,
  type DaemonRunnerSnapshot,
  type ProxyDetectionResult,
} from "./dnis-daemon-runner.js";
import {
  buildDnisWizardBundle,
  DNIS_WIZARD_STYLE,
  renderConnectGate,
  renderKeyPlacementGuide,
  renderPreparationBanner,
  renderStep5Exports,
  renderWizardCompleteSection,
  renderWizardScript,
} from "./dnis-wizard-ui.js";

/** Additive DNIS pages: elysium://dnis (guided 6-step onboarding) and elysium://dnis-site (distributed address view). */

export function dnisEscape(s: unknown): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const STYLE = `<style>
  .dnis-badge { display:inline-block; padding:3px 10px; border-radius:999px; font-weight:600; font-size:12px; color:#fff; }
  .dnis-badge.green { background:#1f8a3b; } .dnis-badge.amber { background:#c47b00; } .dnis-badge.red { background:#c62828; }
  .dnis-step { border-left:4px solid #4b6bfb; }
  .dnis-step h2 { margin-top:0; font-size:17px; }
  .dnis-kv { font-family: ui-monospace, Menlo, Consolas, monospace; font-size:12px; overflow-wrap:anywhere; }
  .dnis-pre { white-space:pre-wrap; overflow-wrap:anywhere; font-family: ui-monospace, Menlo, Consolas, monospace; font-size:12px; padding:8px; border-radius:6px; background:rgba(127,127,127,.12); }
  .dnis-form label { display:inline-block; margin:4px 12px 4px 0; }
  .dnis-form input, .dnis-form select { padding:6px 8px; border-radius:6px; border:1px solid #888; }
  .dnis-form button, .dnis-btn { padding:6px 14px; border-radius:6px; border:1px solid #4b6bfb; background:#4b6bfb; color:#fff; cursor:pointer; text-decoration:none; display:inline-block; }
  .dnis-btn.secondary { background:transparent; color:inherit; }
  .dnis-btn.danger { background:#c62828; border-color:#c62828; color:#fff; }
  .dnis-favicon-ring { display:inline-flex; align-items:center; justify-content:center; width:28px; height:28px; border-radius:999px; border:3px solid #c47b00; vertical-align:middle; margin-right:8px; font-size:14px; }
  .dnis-favicon-ring.green { border-color:#1f8a3b; background:rgba(31,138,59,0.12); color:#1f8a3b; }
  .dnis-favicon-ring.red { border-color:#c62828; background:rgba(198,40,40,0.12); color:#c62828; }
  .dnis-favicon-ring.amber { border-color:#c47b00; background:rgba(196,123,0,0.12); color:#c47b00; }
  .dnis-role-group { display:flex; flex-wrap:wrap; gap:10px; margin:8px 0; }
  .dnis-role-opt { display:inline-flex; align-items:center; gap:6px; padding:6px 10px; border:1px solid rgba(127,127,127,0.4); border-radius:8px; cursor:pointer; }
  .dnis-warn-card { border:2px solid #c62828; background:rgba(198,40,40,0.06); }
</style>`;

/** Wraps a site's favicon inside a padlock colour ring driven strictly by per-node verification. */
export function renderDnisFavicon(padlock: "green" | "amber" | "red", faviconDataUri?: string): string {
  const icon = faviconDataUri
    ? '<img src="' + dnisEscape(faviconDataUri) + '" alt="" width="16" height="16" style="border-radius:3px"/>'
    : padlock === "green"
      ? "&#128274;"
      : padlock === "red"
        ? "&#9888;"
        : "&#128275;";
  const label = padlock === "green" ? "Verified" : padlock === "red" ? "Blocked for this node only" : "Not verified";
  return '<span class="dnis-favicon-ring ' + padlock + '" title="' + dnisEscape(label) + '" aria-label="' + dnisEscape(label) + '">' + icon + "</span>";
}

function yn(v: boolean): string {
  return v ? "yes" : "no";
}

/** Appends the one-time DNIS action token (T11) to an internal action URL when the page was rendered with one. */
function withActionToken(href: string, actionToken?: string): string {
  if (!actionToken) return href;
  return href + (href.includes("?") ? "&amp;" : "?") + "token=" + encodeURIComponent(actionToken);
}

function daemonCard(
  status: DnisDaemonStatus,
  actionToken?: string,
  options?: {
    liveHealth?: DaemonHealthResult;
    runner?: DaemonRunnerSnapshot;
    proxyWarning?: ProxyDetectionResult;
    label?: string;
    distributedId?: string;
    hostPlatform?: NodeJS.Platform;
    cspNonce?: string;
    developerMode?: boolean;
    containers?: PersistentContainerRecord[];
    assignedNotice?: string;
    pendingDelete?: { canonicalAddress: string; challengeId: string };
    gopherSearch?: GopherSearchResponse;
  },
): string {
  const developerMode = Boolean(options?.developerMode);
  const healthy = Boolean(options?.liveHealth?.ok);
  const runner = options?.runner;
  const isBusy = runner?.state === "installing" || runner?.state === "starting";
  const proxyActive = Boolean(options?.proxyWarning?.active);
  const isWin = (options?.hostPlatform ?? process.platform) === "win32";
  const label = options?.label || "mynode";
  const installSh = generateDnisInstallSh({ label, distributedId: options?.distributedId });
  const installPs1 = generateDnisInstallPs1({ label, distributedId: options?.distributedId });
  const activeInstallScript = isWin ? installPs1 : installSh;
  const nonceAttr = options?.cspNonce ? ' nonce="' + dnisEscape(options.cspNonce) + '"' : "";

  const statusText = healthy
    ? "Running · 127.0.0.1:17777/health 200 OK"
    : isBusy
      ? runner!.state.toUpperCase() + " · polling /health..."
      : status.enabled
        ? "Offline (127.0.0.1:17777 unreachable)"
        : "Off (default)";

  const badge = healthy
    ? '<span class="dnis-badge green">HEALTHY · 127.0.0.1:17777/health 200 OK</span>'
    : isBusy
      ? '<span class="dnis-badge amber">' + dnisEscape(runner!.state.toUpperCase()) + ' · polling /health...</span>'
      : '<span class="dnis-badge red">OFFLINE · 127.0.0.1:17777 unreachable</span>';

  const errLine = !healthy && (runner?.error || options?.liveHealth?.error)
    ? '<p style="color:#c62828;margin:6px 0 0"><strong>Last health check:</strong> ' + dnisEscape(runner?.error || options?.liveHealth?.error || "") + "</p>"
    : "";

  const logBlock = runner && (runner.logs.length > 0 || isBusy)
    ? '<div style="margin-top:10px"><strong>Live daemon / installer output</strong><pre id="dnis-daemon-log" class="dnis-pre" style="max-height:200px;overflow:auto">' + dnisEscape(runner.logs.join("\n") || "Starting...") + "</pre></div>"
    : '<pre id="dnis-daemon-log" class="dnis-pre" style="display:none;max-height:200px;overflow:auto"></pre>';

  const pollScript = "<script" + nonceAttr + ">" +
    "(function(){" +
    "var cb=document.getElementById('dnis-copy-install-script');" +
    "var ta=document.getElementById('dnis-install-script-box');" +
    "if(cb&&ta){cb.addEventListener('click',function(){if(navigator.clipboard){navigator.clipboard.writeText(ta.value).then(function(){cb.textContent='Copied';setTimeout(function(){cb.textContent='Copy script';},2000);});}});}" +
    (isBusy
      ? "var logEl=document.getElementById('dnis-daemon-log');" +
        "var iv=setInterval(function(){fetch('elysium://dnis-status?service=dnis').then(function(r){return r.json();}).then(function(d){" +
        "if(logEl&&d.logs&&d.logs.length){logEl.style.display='block';logEl.textContent=d.logs.join('\\n');logEl.scrollTop=logEl.scrollHeight;}" +
        "if(d.healthy){clearInterval(iv);location.reload();}" +
        "else if(d.state==='error'){clearInterval(iv);location.reload();}" +
        "}).catch(function(){});},2000);"
      : "") +
    "})();</script>";

  return `<div class="card dnis-step" id="dnis-step-1">
    <h2>Step 1 · Optional DNIS Distributed Network Daemon</h2>
    <p>${badge}</p>
    <p>Status: <strong>${dnisEscape(statusText)}</strong> · Genesis Anchor: <strong>${status.genesisVerified ? "verified offline" : "MISMATCH"}</strong></p>
    ${errLine}
    <p style="display:flex;flex-wrap:wrap;gap:8px;margin:10px 0">
      <a class="dnis-btn" id="dnis-run-daemon" href="${withActionToken("elysium://dnis-action?op=run-daemon", actionToken)}">Run Daemon</a>
      <a class="dnis-btn secondary" id="dnis-confirm-daemon" href="${withActionToken("elysium://dnis-action?op=confirm-daemon", actionToken)}">Confirm Daemon</a>
      <a class="dnis-btn secondary" id="dnis-refresh-status" href="elysium://dnis">Refresh status</a>
      <a class="dnis-btn secondary" id="dnis-export-install-sh" href="${withActionToken("elysium://dnis-export?kind=install-sh", actionToken)}" download="install-dnis.sh">Export install.sh</a>
      <a class="dnis-btn secondary" id="dnis-export-install-ps1" href="${withActionToken("elysium://dnis-export?kind=install-ps1", actionToken)}" download="install-dnis.ps1">Export install.ps1</a>
      <button type="button" class="dnis-btn secondary" id="dnis-copy-install-script">Copy script</button>
    </p>
    <div id="dnis-vpn-warning" role="alert" style="margin:8px 0;padding:10px 12px;border-radius:8px;border:1px solid ${proxyActive ? "#c62828" : "#c47b00"};background:${proxyActive ? "rgba(198,40,40,.12)" : "rgba(196,123,0,.10)"}">
      <strong>${proxyActive ? "Active Proxy / VPN Detected: " : "VPN / Proxy Notice: "}</strong>${dnisEscape(VPN_PROXY_WARNING_TEXT)}${proxyActive && options?.proxyWarning?.detail ? "<br/><span class=\"muted\">" + dnisEscape(options.proxyWarning.detail) + "</span>" : ""}
    </div>
    ${logBlock}
    <details style="margin-top:10px">
      <summary style="cursor:pointer;font-weight:600">Full DNIS Container install script &amp; manual fallback instructions (${isWin ? "PowerShell + WSL2" : "macOS Terminal / Linux / Termux / iSH"})</summary>
      <textarea id="dnis-install-script-box" readonly rows="10" class="dnis-pre" style="width:100%;box-sizing:border-box;margin-top:8px">${dnisEscape(activeInstallScript)}</textarea>
      <ol style="margin:8px 0 4px;padding-left:20px;line-height:1.5">
        <li><strong>macOS Terminal / Linux:</strong> Click <em>Export install.sh</em>, open Terminal, and run: <code>chmod +x install-dnis.sh &amp;&amp; bash install-dnis.sh</code></li>
        <li><strong>Windows PowerShell + WSL2:</strong> Click <em>Export install.ps1</em>, open PowerShell, and run: <code>powershell -ExecutionPolicy Bypass -File .\install-dnis.ps1</code></li>
        <li><strong>Android Termux (fallback):</strong> In Termux run <code>nano install.sh</code>, paste, save, then run: <code>bash install.sh</code></li>
        <li><strong>iOS iSH (Alpine fallback):</strong> In iSH run <code>vi install.sh</code>, paste, save, then run: <code>sh install.sh</code></li>
        <li>Return here and press <strong>Confirm Daemon</strong> — turns green only when <code>http://127.0.0.1:17777/health</code> answers HTTP 200.</li>
      </ol>
    </details>
    ${pollScript}
  </div>`;
}

export interface DnisPageOptions {
  developerMode?: boolean;
  containers?: PersistentContainerRecord[];
  assignedNotice?: string;
  pendingDelete?: { canonicalAddress: string; challengeId: string };
  gopherSearch?: GopherSearchResponse;
  /** Host platform; defaults to process.platform (Windows → PowerShell script, otherwise macOS Terminal script). */
  hostPlatform?: NodeJS.Platform;
  /** CSP nonce for the page's small inline wizard script. */
  cspNonce?: string;
  /** Pending confirmation when Register or Reset would replace an existing DNIS identity. */
  pendingConfirmation?: { op: "onboard" | "reset"; label?: string; tierMb?: number; flavor?: string };
  /** Pending Allow / Cancel prompt when an external website asks for a non-export DNIS action. */
  pendingExternalPrompt?: { origin: string; op: string; url: string };
  /** Tab that owns the pending external Allow prompt (keeps prompts per tab). */
  promptTabId?: string;
  /** Live GET http://127.0.0.1:17777/health result (green ONLY on HTTP 200 { ok: true }). */
  liveHealth?: DaemonHealthResult;
  /** Live desktop daemon runner state & installer progress log. */
  runner?: DaemonRunnerSnapshot;
  /** Live Electron/system proxy detection result. */
  proxyWarning?: ProxyDetectionResult;
}

export function renderDnisOnboardingBody(
  controller: DnisBrowserController,
  genesis: { statement: string; genesisAnchorHex: string; merkleGenesisRootHex: string; valid: boolean },
  notice?: { ok: boolean; text: string },
  actionToken?: string,
  options?: DnisPageOptions,
): string {
  const promptTabParam = options?.promptTabId ? "&amp;promptTab=" + encodeURIComponent(options.promptTabId) : "";
  const status = controller.daemonStatus();
  const developerMode = Boolean(options?.developerMode);
  const done = controller.getOnboarding();
  const flavorOptions = ["alpine", "void", "debian", "ubuntu", "devuan"]
    .map((f) => `<option value="${f}"${done?.flavor === f ? " selected" : ""}>${f}</option>`)
    .join("");
  const tierOptions = [150, 250, 500]
    .map((t) => `<option value="${t}"${(done?.tierMb ?? 250) === t ? " selected" : ""}>${t} MB</option>`)
    .join("");

  let results = "";
  const wizard = done ? buildDnisWizardBundle(done, options?.hostPlatform ?? process.platform) : null;
  if (done) {
    const s5 = done.step5;
    results = `
    <div class="card dnis-step" id="dnis-step-2">
      <h2>Step 2 · Network-wide token (Browser Handshake Certificate)</h2>
      <p class="dnis-kv">BHC ID: ${dnisEscape(done.step2.bhcId)}<br/>Swarm: ${dnisEscape(done.step2.swarmName)}<br/>Issued: ${new Date(done.step2.issuedAt).toISOString()} · Expires: ${new Date(done.step2.expiresAt).toISOString()}<br/>Verified: ${yn(done.step2.verified)} — ${dnisEscape(done.step2.reason)}</p>
    </div>
    <div class="card dnis-step" id="dnis-step-3">
      <h2>Step 3 · Cryptographic DNIS name registration</h2>
      <p>Your unique DNIS node address:</p>
      <p class="dnis-kv"><strong>${dnisEscape(done.step3.distributedId)}</strong> · <a href="elysium://dnis-site?address=${encodeURIComponent("dnis://" + done.step3.distributedId)}">open in DNIS view</a></p>
      ${developerMode ? '<p class="dnis-kv">IC_container (512-bit): ' + dnisEscape(done.step3.icFingerprintHex) + '<br/>PCH_GLOBAL: ' + dnisEscape(done.step3.pchGlobalHex) + '<br/>PCH_NAME: ' + dnisEscape(done.step3.pchNameHex) + '<br/>Genesis Anchor: ' + dnisEscape(done.step3.genesisAnchorHex) + '<br/>Merkle Genesis Root: ' + dnisEscape(done.step3.merkleGenesisRootHex) + '</p>' : ''}
      <p class="muted">Uniqueness comes from the cryptography: the 14-character Base58 suffix is bound to your keys, PCHMessageStart and proof-of-work, so the full address cannot be replicated. No central or persistent registry is queried (central registry queried: ${yn(done.step3.centralRegistryQueried)}; persistent nodes required: ${yn(done.step3.persistentNodesRequired)}).</p>
    </div>
    <div class="card dnis-step" id="dnis-step-4">
      <h2>Step 4 · Container repo descriptor prepared</h2>
      <p><span class="dnis-badge amber">Parameters prepared — not yet built on device</span></p>
      <p>Repository: <a href="${dnisEscape(done.step4.repositoryUrl)}">${dnisEscape(done.step4.repository)}</a> · branch <code>${dnisEscape(done.step4.branch)}</code></p>
      <p class="dnis-kv">Bound distributed ID: ${dnisEscape(done.step4.distributedId)}<br/>Descriptor digest: ${dnisEscape(done.step4.descriptorDigestHex)}<br/>Signed repo descriptor prepared: ${yn(done.step4.imported)} · Container built on this device: no (run the Wizard Complete Script below) · High-Level ZK-TLS padlock: <span class="dnis-badge ${done.step4.padlock}">${done.step4.padlock.toUpperCase()}</span></p>
      <p class="muted">Container repo descriptor prepared — run the Wizard Complete Script below in Terminal/PowerShell to actually install, build, and start 127.0.0.1:${s5.binding.port}. The browser does not download, build or start the container.</p>
    </div>
    <div class="card dnis-step" id="dnis-step-5">
      <h2>Step 5 · SSH keys &amp; config prepared</h2>
      <p><span class="dnis-badge amber">SSH keys &amp; config prepared</span> <span class="muted">Nothing is listening on ${dnisEscape(s5.binding.bindHost + ":" + s5.binding.port)} until the Wizard Complete Script runs in your terminal.</span></p>
      <p class="dnis-kv">Endpoint: ${dnisEscape(s5.binding.bindHost + ":" + s5.binding.port)} · User: ${dnisEscape(s5.binding.sshUser)} · Key-only (password auth disabled: ${yn(s5.binding.passwordAuthDisabled)})<br/>Pinned BusyBox host key: ${dnisEscape(s5.pinnedHostKeyFingerprint)}<br/>SSH command: ${dnisEscape(s5.binding.sshCommand)}</p>
      <p><strong>SSH config</strong> (save as <code>${dnisEscape(s5.binding.configFilePath)}</code>):</p>
      <pre class="dnis-pre">${dnisEscape(s5.sshConfigSnippet)}</pre>
      <p><strong>Ed25519 client public key</strong> (BusyBox authorized_keys):</p>
      <pre class="dnis-pre">${dnisEscape(s5.clientPublicKeyPem.trim())}</pre>
      <p><strong>Ed25519 client private key</strong> (save as <code>${dnisEscape(s5.binding.identityFilePath)}</code>; keep private): ${wizard ? `<a class="dnis-btn" id="dnis-export-private-inline" href="elysium://dnis-export?kind=private${actionToken ? "&amp;token=" + encodeURIComponent(actionToken) : ""}" download="${dnisEscape(wizard.privateKeyFile)}">Export Private Key</a>` : ""}</p>
      <pre class="dnis-pre">${dnisEscape(s5.clientPrivateKeyPem.trim())}</pre>
      ${wizard ? renderStep5Exports(wizard, actionToken) : ""}
      ${wizard ? renderKeyPlacementGuide(wizard) : ""}
      <p><strong>Container Name Card</strong></p>
      <p class="dnis-kv">Container: ${dnisEscape(s5.nameCard.containerHandle)}<br/>Distributed ID: ${dnisEscape(s5.nameCard.distributedId)}<br/>IC short fingerprint: ${dnisEscape(s5.nameCard.icShortFingerprint)}<br/>Localhost endpoint: ${dnisEscape(s5.nameCard.localhostEndpoint)}<br/>Tier: ${s5.nameCard.tierMb} MB · Flavor: ${dnisEscape(s5.nameCard.flavor)}</p>
    </div>
    <div class="card dnis-step" id="dnis-step-6">
      <h2>Step 6 · Linux flavor install command (for after you connect)</h2>
      <p>Flavor: <strong>${dnisEscape(done.step6.flavorAlias)}</strong> (${dnisEscape(done.step6.canonicalFlavor)}) · Web: ${dnisEscape(done.step6.webStack)} · Mail: ${dnisEscape(done.step6.mailStack)}</p>
      <p>After the Wizard Complete Script has connected you over localhost SSH, copy and paste this inside that shell:</p>
      <pre class="dnis-pre">${dnisEscape(done.step6.command)}</pre>
      <p class="muted">Available flavors: ${done.step6.aliases.map((a) => "<code>elysium-install " + a + "</code>").join(", ")}.</p>
    </div>
    ${wizard ? renderConnectGate({ daemon: Boolean(options?.liveHealth?.ok), bhc: true, name: true, params: true, keys: true, install: Boolean(options?.liveHealth?.ok) }, Boolean(options?.liveHealth?.ok), done.step3.distributedId, actionToken) : ""}
    ${wizard ? renderWizardCompleteSection(wizard, actionToken) : ""}
    ${wizard ? renderWizardScript(options?.cspNonce || "elysium-static-nonce") : ""}`;
  }

  return `${STYLE}${DNIS_WIZARD_STYLE}
    <header class="page-head"><h1>DNIS Distributed Network &amp; BusyBox Onboarding</h1></header>
    <main>
      ${notice ? `<div class="card"><strong style="color:${notice.ok ? "#1f8a3b" : "#c62828"}">${dnisEscape(notice.text)}</strong></div>` : ""}
      ${options?.pendingExternalPrompt ? `<div class="card" id="dnis-external-prompt" style="border:2px solid #c47b00">
        <h2 style="margin-top:0;color:#c47b00">External website requested a DNIS action</h2>
        <p>Website <code>${dnisEscape(options.pendingExternalPrompt.origin)}</code> asked to run DNIS action <strong>${dnisEscape(options.pendingExternalPrompt.op)}</strong>. Website key export is never allowed.</p>
        <p>
          <a class="dnis-btn" href="${withActionToken("elysium://dnis-action?op=approve-external" + promptTabParam, actionToken)}">Allow</a>
          <a class="dnis-btn secondary" href="${withActionToken("elysium://dnis-action?op=deny-external" + promptTabParam, actionToken)}">Cancel</a>
        </p>
      </div>` : ""}
      ${options?.pendingConfirmation ? (() => {
        const conf = options.pendingConfirmation!;
        const currentId = done?.step3.distributedId || "current identity";
        const verb = conf.op === "reset" ? "reset and clear" : "replace";
        const confirmHref = conf.op === "reset"
          ? withActionToken("elysium://dnis-action?op=reset&amp;confirmed=1", actionToken)
          : withActionToken(
              `elysium://dnis-action?op=onboard&amp;label=${encodeURIComponent(conf.label || "")}&amp;tier=${conf.tierMb || 250}&amp;flavor=${encodeURIComponent(conf.flavor || "alpine")}&amp;confirmed=1`,
              actionToken,
            );
        const exportPriv = `elysium://dnis-export?kind=private${actionToken ? "&amp;token=" + encodeURIComponent(actionToken) : ""}`;
        const exportPub = `elysium://dnis-export?kind=public${actionToken ? "&amp;token=" + encodeURIComponent(actionToken) : ""}`;
        return `<div class="card" id="dnis-replace-confirm" style="border:2px solid #c62828">
          <h2 style="margin-top:0;color:#c62828">Confirm replacing existing DNIS identity</h2>
          <p>You already have an active DNIS identity (<code>${dnisEscape(currentId)}</code>). Continuing will ${verb} your existing keys and credentials. Export your keys first if you want a backup.</p>
          <p>
            <a class="dnis-btn" href="${exportPriv}">Export Private Key</a>
            <a class="dnis-btn secondary" href="${exportPub}">Export Public Key (.pub)</a>
          </p>
          <p>
            <a class="dnis-btn" href="${confirmHref}">Confirm ${conf.op === "reset" ? "Reset Identity" : "Replace Identity"}</a>
            <a class="dnis-btn secondary" href="${withActionToken("elysium://dnis-action?op=cancel-confirm", actionToken)}">Cancel</a>
          </p>
        </div>`;
      })() : ""}
      ${renderPreparationBanner()}
      <div class="card">
        <p style="margin:0 0 6px"><strong>Additive DNIS integration.</strong> Normal web surfing, the PQC overlay, Certbot lock tiers and the Password Vault are unchanged. DNIS adds pure Distributed Address Network IDs (<code>&lt;label&gt;.&lt;14-char-Base58-ID&gt;</code>, no ICANN TLDs) over <code>https://</code>, <code>gopher://</code>, <code>elysium-irc://</code> and <code>dnis://</code>, verified locally with the internal High-Level ZK-TLS Green padlock.</p>
        <p class="dnis-kv" style="margin:0">Genesis statement: ${dnisEscape(genesis.statement)}<br/>GENESIS_ANCHOR: ${dnisEscape(genesis.genesisAnchorHex)}<br/>MERKLE_GENESIS_ROOT: ${dnisEscape(genesis.merkleGenesisRootHex)}<br/>Offline verification (zero persistent nodes): ${genesis.valid ? "verified" : "MISMATCH"}</p>
      </div>
      ${daemonCard(status, actionToken, { liveHealth: options?.liveHealth, runner: options?.runner, proxyWarning: options?.proxyWarning, label: done?.label, distributedId: done?.step3.distributedId, hostPlatform: options?.hostPlatform, cspNonce: options?.cspNonce })}
      <div class="card">
        <h2 style="margin-top:0;font-size:17px">${done ? "Re-run" : "Start"} guided onboarding (Steps 2–6)</h2>
        <form class="dnis-form" action="elysium://dnis-action" method="get">
          <input type="hidden" name="op" value="onboard"/>
          ${actionToken ? `<input type="hidden" name="token" value="${dnisEscape(actionToken)}"/>` : ""}
          <label>DNIS label <input name="label" required maxlength="32" pattern="[a-z0-9][a-z0-9-]{0,31}" value="${dnisEscape(done?.label ?? "")}" placeholder="johnsmith"/></label>
          <label>Flavor <select name="flavor">${flavorOptions}</select></label>
          <label>Tier <select name="tier">${tierOptions}</select></label>
          <button type="submit">Register name &amp; prepare container parameters</button>
          ${done ? ` <a class="dnis-btn secondary" href="${withActionToken("elysium://dnis-action?op=reset", actionToken)}">Reset DNIS identity</a>` : ""}
        </form>
        <p class="muted">Runs fully offline: issues the network-wide token, registers your cryptographic name, prepares the signed container repo descriptor and parameters (nothing is installed or built yet), and generates the BusyBox SSH keys &amp; config plus the Wizard Complete Script.</p>
      </div>
      ${renderRoleSetupCard(done?.step3.distributedId, options?.assignedNotice, actionToken)}
      ${renderPersistentContainersCard(options?.containers ?? [], options?.pendingDelete, actionToken, developerMode)}
      ${renderGopherSearchCard(options?.gopherSearch)}
      ${results}
    </main>`;
}


function renderRoleSetupCard(
  doneAddress: string | undefined,
  assignedNotice: string | undefined,
  actionToken?: string,
): string {
  return `
  <div class="card dnis-step" id="dnis-role-setup">
    <h2>Format Container Role &amp; Visibility</h2>
    ${assignedNotice ? '<p class="dnis-badge amber" style="margin-bottom:8px">Assigned</p><p><strong>' + dnisEscape(assignedNotice.includes('cryptographically already assigned') ? assignedNotice : 'This container is cryptographically already assigned: ' + assignedNotice) + '</strong></p>' : ""}
    <form class="dnis-form" action="elysium://dnis-action" method="get">
      <input type="hidden" name="op" value="assign-role"/>
      ${actionToken ? '<input type="hidden" name="token" value="' + dnisEscape(actionToken) + '"/>' : ""}
      <p style="margin:6px 0"><strong>Format container as:</strong></p>
      <div class="dnis-role-group">
        <label class="dnis-role-opt"><input type="radio" name="role" value="irc-forum"/> 1) IRC chat forum</label>
        <label class="dnis-role-opt"><input type="radio" name="role" value="linux-kernel" checked/> 2) Linux kernel</label>
      </div>
      <p style="margin:6px 0"><strong>Linux container mode:</strong></p>
      <div class="dnis-role-group">
        <label class="dnis-role-opt"><input type="radio" name="mode" value="web-server" checked/> Web server (public site)</label>
        <label class="dnis-role-opt"><input type="radio" name="mode" value="private-desktop"/> Private container (desktop environment, owner-only, VNC-style)</label>
      </div>
      <p style="margin:6px 0"><strong>Visibility:</strong></p>
      <div class="dnis-role-group">
        <label class="dnis-role-opt"><input type="radio" name="visibility" value="public" checked/> Public</label>
        <label class="dnis-role-opt"><input type="radio" name="visibility" value="private"/> Private (owner-only)</label>
      </div>
      <p style="margin:6px 0"><strong>Discoverability over Zero-Knowledge:</strong></p>
      <div class="dnis-role-group">
        <label class="dnis-role-opt"><input type="radio" name="discoverable" value="no" checked/> No (local / direct-invite only)</label>
        <label class="dnis-role-opt"><input type="radio" name="discoverable" value="yes"/> Yes (gossip-discoverable)</label>
      </div>
      <label>Node address <input name="address" required value="${dnisEscape(doneAddress ?? "")}" placeholder="label.14charBase58ID"/></label>
      <button type="submit">Save &amp; Sign Container Role</button>
    </form>
  </div>`;
}

function renderPersistentContainersCard(
  containers: PersistentContainerRecord[],
  pendingDelete?: { canonicalAddress: string; challengeId: string },
  actionToken?: string,
  developerMode = false,
): string {
  const deleteWarning = pendingDelete
    ? `
    <div class="card dnis-warn-card" id="dnis-delete-warning">
      <h3>Confirm Permanent Container Deletion</h3>
      <p><strong>This permanently deletes the container (${dnisEscape(pendingDelete.canonicalAddress)}), its files, its cryptographic keys, and writes a signed tombstone so it cannot be silently revived. Export keys first?</strong></p>
      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:10px">
        <a class="dnis-btn secondary" href="${withActionToken("elysium://dnis-action?op=export-keys&address=" + encodeURIComponent(pendingDelete.canonicalAddress), actionToken)}">Export keys first</a>
        <a class="dnis-btn danger" href="${withActionToken("elysium://dnis-action?op=delete-confirm&address=" + encodeURIComponent(pendingDelete.canonicalAddress) + "&challenge=" + encodeURIComponent(pendingDelete.challengeId), actionToken)}">Delete permanently</a>
        <a class="dnis-btn secondary" id="cancel-delete-container" href="elysium://dnis">Cancel</a>
      </div>
    </div>`
    : "";

  const rows = containers.length
    ? containers
        .map((c) => {
          const statusBadge =
            c.autoRestartStatus === "running"
              ? '<span class="dnis-badge green">Running (auto-restarted)</span>'
              : c.autoRestartStatus === "failed"
                ? '<span class="dnis-badge red">Auto-restart failed</span>'
                : '<span class="dnis-badge amber">' + dnisEscape(c.autoRestartStatus) + "</span>";
          const openHref =
            c.mode === "private-desktop"
              ? "elysium://private-view?address=" + encodeURIComponent(c.canonicalAddress)
              : c.role === "irc-forum"
                ? "elysium-irc://" + c.canonicalAddress + "/"
                : "elysium://" + c.canonicalAddress + ".elysium/";
          const openLabel = c.mode === "private-desktop" ? "Open Private Desktop (VNC)" : "Open Front Page";
          const devMeta = developerMode ? '<p class="dnis-kv">Role Digest: ' + dnisEscape(c.roleRecord.recordDigestHex) + " · Seq: " + c.roleRecord.sequence + "</p>" : "";
          return `
          <div style="border-top:1px solid rgba(127,127,127,0.25);padding:10px 0">
            <p style="margin:0 0 6px"><strong>${dnisEscape(c.displayAddress)}</strong> ${statusBadge}</p>
            <p class="muted" style="margin:0 0 6px">Role: ${dnisEscape(c.role)} · Mode: ${dnisEscape(c.mode)} · Visibility: ${dnisEscape(c.visibility)}${c.autoRestartError ? " · " + dnisEscape(c.autoRestartError) : ""}</p>
            ${devMeta}
            <div style="display:flex;flex-wrap:wrap;gap:8px">
              <a class="dnis-btn" href="${dnisEscape(openHref)}">${openLabel}</a>
              <a class="dnis-btn secondary" href="${withActionToken("elysium://dnis-action?op=export-keys&address=" + encodeURIComponent(c.canonicalAddress), actionToken)}">Export keys</a>
              <a class="dnis-btn danger" href="${withActionToken("elysium://dnis-action?op=delete-challenge&address=" + encodeURIComponent(c.canonicalAddress), actionToken)}">Delete container</a>
            </div>
          </div>`;
        })
        .join("")
    : '<p class="muted">No assigned persistent containers yet. Assign a role above and it will autosave and auto-restart automatically on reopen.</p>';

  return `
  <div class="card dnis-step" id="dnis-persistent-containers">
    <h2>Assigned Persistent Containers</h2>
    ${deleteWarning}
    ${rows}
  </div>`;
}

function renderGopherSearchCard(gopherSearch?: GopherSearchResponse): string {
  const resultsHtml = gopherSearch
    ? gopherSearch.results.length
      ? "<ul>" +
        gopherSearch.results
          .map(
            (r) =>
              '<li><a href="gopher://' +
              dnisEscape(r.canonicalAddress) +
              dnisEscape(r.selector) +
              '">' +
              dnisEscape(r.title) +
              "</a> (" +
              dnisEscape(r.displayAddress) +
              ") — " +
              (r.verified ? "Verified" : "Not verified") +
              "</li>",
          )
          .join("") +
        "</ul>"
      : '<p class="muted">' + dnisEscape(gopherSearch.error || "No Gopher relay matches found.") + "</p>"
    : "";
  return `
  <div class="card" id="dnis-gopher-search">
    <h2 style="margin-top:0;font-size:17px">Gopher Relay Search (I2P-style garlic routing)</h2>
    <form class="dnis-form" action="elysium://dnis" method="get">
      <label>Query <input name="gq" value="${dnisEscape(gopherSearch?.query ?? "")}" placeholder="Search Gopher relays over DNIS"/></label>
      <button type="submit">Search Gopher Relays</button>
    </form>
    ${resultsHtml}
  </div>`;
}

export function renderDnisSiteBody(
  route: DnisRouteTarget | null,
  padlock: DnisPadlockInspection | null,
  rawAddress: string,
  options?: { developerMode?: boolean; verifyNode?: DnisVerification },
): string {
  const developerMode = Boolean(options?.developerMode);
  const vn = options?.verifyNode;
  if (!route || !padlock) {
    return `${STYLE}<header class="page-head"><h1>${renderDnisFavicon("red")}DNIS Distributed Address</h1></header>
      <main><div class="card"><span class="dnis-badge red">Blocked for this node only · DNIS ZK-TLS · RED</span><p>Invalid distributed address: <span class="dnis-kv">${dnisEscape(rawAddress)}</span>. Expected <code>&lt;label&gt;.&lt;14-char-Base58-ID&gt;</code>.</p></div></main>`;
  }
  const effectiveLock: "green" | "amber" | "red" = vn?.padlock ?? padlock.lock;
  const endUserStatusLabel =
    vn?.endUserStatusLabel ??
    (effectiveLock === "green" ? "Verified" : effectiveLock === "red" ? "Blocked for this node only" : "Not verified");
  const offline = padlock.daemonState !== "ONLINE" && padlock.daemonState !== "SOLO_LOCAL";
  const c = padlock.checks;
  const row = (name: string, ok: boolean, detail?: string) =>
    `<tr><td>${dnisEscape(name)}</td><td>${ok ? "pass" : "not verified"}${detail ? " · " + dnisEscape(detail) : ""}</td></tr>`;

  const devSection = developerMode
    ? `
      <div class="card">
        <p><strong>Developer Mode · Per-Node Verification (10 steps)</strong></p>
        <table><tbody>
          ${vn?.steps
            ? Object.entries(vn.steps)
                .map(([k, v]) => row(k, v.passed, v.detail))
                .join("")
            : [
                row("ECDSA P-384 leaf signature", c.ecdsaP384Valid),
                row("Hybrid ML-DSA-65 / Ed25519 binding", c.hybridBindingValid),
                row("Dual-matched PCHMessageStart", c.dualMatchValid),
                row("IC_container pin", c.icPinValid),
                row("Validity window", c.timeWindowValid),
                row("Settled ZK rollup", c.zkRollupSettled),
                row("Genesis Anchor / Merkle Genesis Root", c.genesisAnchorValid),
              ].join("")}
        </tbody></table>
        <p class="dnis-kv">Genesis Anchor: ${dnisEscape(padlock.genesisAnchorHex)}<br/>Merkle Genesis Root: ${dnisEscape(padlock.merkleGenesisRootHex)}${padlock.icFingerprint ? "<br/>IC_container (512-bit): " + dnisEscape(padlock.icFingerprint) : ""}${padlock.fingerprint ? "<br/>Certificate fingerprint: " + dnisEscape(padlock.fingerprint) : ""}</p>
      </div>`
    : "";

  return `${STYLE}
    <header class="page-head"><h1>${renderDnisFavicon(effectiveLock)}${dnisEscape(route.displayAddress || route.scheme + "://" + route.canonical)}</h1></header>
    <main>
      <div class="card">
        <span class="dnis-badge ${effectiveLock}">${dnisEscape(endUserStatusLabel)} · ${dnisEscape(padlock.badge)}</span>
        ${vn?.role ? '<p><strong>Role:</strong> ' + dnisEscape(vn.role) + (vn.mode ? " / " + dnisEscape(vn.mode) : "") + "</p>" : ""}
        <p>${dnisEscape(vn?.reason || padlock.reason)}</p>
        <p class="muted">${dnisEscape(padlock.transport)} · Per-target fail-closed: only this node is affected; other nodes and normal websites are unaffected.</p>
      </div>
      <div class="card">
        <p><strong>Site status:</strong> ${offline ? "Offline — fail-closed (zero clearnet IP fallback)" : "Reachable over DNIS I2P-style garlic routing"}</p>
        <p class="muted">No clearnet DNS lookup or IP connection is attempted for distributed addresses. <a href="elysium://dnis">DNIS settings &amp; onboarding</a></p>
      </div>
      ${devSection}
    </main>`;
}

/**
 * Owner-only private container desktop viewer (VNC-style live frame stream + keyboard/mouse input).
 * Non-owners receive a "Private container" blocked page (fail-closed for this node only).
 */
export function renderOwnerPrivateViewerHtml(
  canonicalAddress: string,
  session: PrivateViewSessionInfo,
  options?: { cspNonce?: string; developerMode?: boolean },
): string {
  const nonceAttr = options?.cspNonce ? ' nonce="' + dnisEscape(options.cspNonce) + '"' : "";
  if (session.ownerOnlyBlocked || !session.authorized) {
    return `${STYLE}
    <header class="page-head"><h1>${renderDnisFavicon("red")}Private container</h1></header>
    <main>
      <div class="card dnis-warn-card">
        <span class="dnis-badge red">Blocked for this node only</span>
        <p><strong>Private container</strong></p>
        <p>${dnisEscape(session.reason || "This container is private and restricted to its cryptographic owner.")}</p>
        <p class="muted">Only this node is blocked. Other containers and websites remain unaffected.</p>
      </div>
    </main>`;
  }
  if (!session.desktopAvailable) {
    return `${STYLE}
    <header class="page-head"><h1>${renderDnisFavicon("amber")}Private Desktop · ${dnisEscape(canonicalAddress)}</h1></header>
    <main>
      <div class="card">
        <span class="dnis-badge amber">Not verified</span>
        <p><strong>Graphical desktop stream unavailable</strong></p>
        <p>${dnisEscape(session.reason)}</p>
        <p class="muted"><a href="elysium://dnis">Back to DNIS Containers</a></p>
      </div>
    </main>`;
  }
  const streamUrl = session.streamPath || "/api/private-view/" + encodeURIComponent(canonicalAddress) + "/stream";
  const inputUrl = session.inputPath || "/api/private-view/" + encodeURIComponent(canonicalAddress) + "/input";
  return `${STYLE}
  <header class="page-head"><h1>${renderDnisFavicon("green")}Private Desktop · ${dnisEscape(canonicalAddress)}</h1></header>
  <main>
    <div class="card">
      <span class="dnis-badge green">Verified</span>
      <p>Owner-authenticated live VNC-style desktop session over DNIS I2P-style garlic routing.</p>
      <canvas id="private-view-canvas" width="960" height="540" tabindex="0" style="width:100%;max-width:960px;border:1px solid #444;border-radius:8px;background:#111;display:block"></canvas>
      <script${nonceAttr}>
      (function(){
        var canvas = document.getElementById("private-view-canvas");
        if (!canvas) return;
        var ctx = canvas.getContext("2d");
        var es = new EventSource(${JSON.stringify(streamUrl)});
        es.onmessage = function(ev) {
          var img = new Image();
          img.onload = function() { if (ctx) ctx.drawImage(img, 0, 0, canvas.width, canvas.height); };
          img.src = "data:image/png;base64," + ev.data;
        };
        function sendInput(payload) {
          fetch(${JSON.stringify(inputUrl)}, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) }).catch(function(){});
        }
        canvas.addEventListener("mousedown", function(e) {
          var r = canvas.getBoundingClientRect();
          sendInput({ type: "pointer", action: "down", x: Math.round((e.clientX - r.left) * canvas.width / r.width), y: Math.round((e.clientY - r.top) * canvas.height / r.height), button: e.button });
        });
        canvas.addEventListener("keydown", function(e) {
          e.preventDefault();
          sendInput({ type: "key", action: "down", key: e.key });
        });
      })();
      </script>
    </div>
  </main>`;
}
