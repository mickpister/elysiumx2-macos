/**
 * Wave 2: live DNIS address-bar loading through the local DNIS gateway (127.0.0.1:17777),
 * containerization verification, the Zero-Knowledge discoverability toggle, and the isolated
 * BusyBox IRC container wizard. All loopback fetches run in the Electron main process
 * (Electron proxyBypassRules "<-loopback>" would otherwise bypass / block renderer loopback use).
 */

import {
  GENESIS_ANCHOR_HEX,
  MERKLE_GENESIS_ROOT_HEX,
  parseElysiumAddress,
  verifySignedEpochHeader,
  type ParsedElysiumAddress,
  type SignedEpochHeader,
  type EpochHeaderVerifyResult,
} from "@elysiumx2/dnis";
import {
  checkDaemonHealth,
  generateIrcInstallPs1,
  generateIrcInstallSh,
  VPN_PROXY_WARNING_TEXT,
  type DaemonHealthResult,
  type DaemonRunnerSnapshot,
  type ProxyDetectionResult,
} from "./dnis-daemon-runner.js";

export { parseElysiumAddress, type ParsedElysiumAddress };

export const DNIS_GATEWAY_ORIGIN = "http://127.0.0.1:17777";
export const DNIS_IRC_LOCAL_ORIGIN = "http://127.0.0.1:17780";
export const ZK_DISCOVERABILITY_WIKI_URL =
  "https://github.com/mickpister/elysiumx2-dnis-container/wiki/Zero-Knowledge-Discoverability-and-Gossip";
export const ZK_DISCOVERABILITY_TOGGLE_LABEL = "Approve Network Discoverability over Zero-Knowledge: Yes / No";

export const DNIS_SURFACED_HEADERS = [
  "x-elysium-dnis-address",
  "x-elysium-dnis-mode",
  "x-elysium-dnis-verified",
  "x-elysium-dnis-view-only",
] as const;

export type FetchLike = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{
  status: number;
  headers: { get(name: string): string | null; forEach?(cb: (value: string, key: string) => void): void };
  arrayBuffer(): Promise<ArrayBuffer>;
}>;

export interface DnisLiveRoute {
  scheme: string;
  canonical: string;
  rest: string;
}

export interface VerifyNodeStepResult {
  passed: boolean;
  detail?: string;
}

export interface DnisVerification {
  registration: Record<string, unknown> | null;
  gossip: Record<string, unknown> | null;
  ipReplacement: Record<string, unknown> | null;
  /** null = gateway unreachable / verification unavailable */
  verified: boolean | null;
  padlock?: "green" | "amber" | "red";
  status?: "verified" | "not-verified" | "blocked";
  endUserStatusLabel?: "Verified" | "Not verified" | "Blocked for this node only";
  failClosedScope?: "target-only";
  role?: string;
  mode?: string;
  steps?: Record<string, VerifyNodeStepResult>;
  reason: string;
}

export interface DnisLiveResult {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
  dnis: Record<string, string>;
  viewOnly: boolean;
  blocked: boolean;
  reason: string;
  verification: DnisVerification;
  gatewayUrl: string;
  service: "site" | "irc";
}

const defaultFetch: FetchLike = (url, init) => fetch(url, init as RequestInit) as unknown as ReturnType<FetchLike>;

async function fetchWithTimeout(f: FetchLike, url: string, init: Parameters<FetchLike>[1] = {}, ms = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await f(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readJson(f: FetchLike, url: string, timeoutMs = 5000): Promise<Record<string, unknown> | null> {
  try {
    const res = await fetchWithTimeout(f, url, { method: "GET", headers: { accept: "application/json" } }, timeoutMs);
    const text = new TextDecoder().decode(new Uint8Array(await res.arrayBuffer()));
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function isIrcRoute(route: DnisLiveRoute): boolean {
  return route.scheme === "elysium-irc";
}

export function gatewayUrlFor(route: DnisLiveRoute): string {
  const rest = route.rest && route.rest !== "" ? route.rest : "/";
  const path = rest.startsWith("/") ? rest : "/" + rest;
  const prefix = isIrcRoute(route) ? "/dnis-irc/" : "/dnis/";
  // Fragments are client-side only.
  const hashIdx = path.indexOf("#");
  const cleanPath = hashIdx >= 0 ? path.slice(0, hashIdx) : path;
  return DNIS_GATEWAY_ORIGIN + prefix + encodeURIComponent(route.canonical) + cleanPath;
}

/** Per-node-address fail-closed isolation: a failure is recorded only against the failing node address. */
export class DnisNetworkIdIsolation {
  private readonly failures = new Map<string, { reason: string; at: number }>();
  key(route: DnisLiveRoute): string {
    // Preserve Base58 nodeId case (CONTRACT-v2 §3); label is already lowercased by parseElysiumAddress.
    return (isIrcRoute(route) ? "irc:" : "site:") + route.canonical;
  }
  recordFailure(route: DnisLiveRoute, reason: string): void {
    this.failures.set(this.key(route), { reason, at: Date.now() });
  }
  recordSuccess(route: DnisLiveRoute): void {
    this.failures.delete(this.key(route));
  }
  lastFailure(route: DnisLiveRoute): { reason: string; at: number } | null {
    return this.failures.get(this.key(route)) ?? null;
  }
  failedIds(): string[] {
    return [...this.failures.keys()];
  }
}

export async function verifyContainerization(route: DnisLiveRoute, f: FetchLike = defaultFetch): Promise<DnisVerification> {
  const address = route.canonical;
  // CONTRACT-v2 section 4: the padlock/verification decision comes from the per-target
  // GET /api/verify-node result. Never fall back to the LOCAL /api/verify-registration.
  // Remote verification does a garlic round trip to the target; allow up to 20 s.
  const vn = await readJson(f, DNIS_GATEWAY_ORIGIN + "/api/verify-node?address=" + encodeURIComponent(address), 20000);
  const base = { registration: null, gossip: vn, ipReplacement: null };
  if (!vn) {
    return {
      ...base,
      verified: null,
      padlock: "amber",
      status: "not-verified",
      endUserStatusLabel: "Not verified",
      failClosedScope: "target-only",
      reason: "DNIS gateway /api/verify-node unavailable for " + address,
    };
  }
  const rawSteps = (vn.steps && typeof vn.steps === "object" ? vn.steps : {}) as Record<string, { passed?: unknown; detail?: unknown } | undefined>;
  const required = ["normalization", "networkId", "identityBinding", "mlDsa", "zkLiveness", "role", "lease", "garlicPath", "padlock", "failClosedScope"];
  const normalizedSteps: Record<string, VerifyNodeStepResult> = {};
  for (const k of required) {
    const s = rawSteps[k];
    normalizedSteps[k] = { passed: Boolean(s && s.passed === true), detail: typeof s?.detail === "string" ? s.detail : undefined };
  }
  const allStepsPass = required.every((k) => normalizedSteps[k]!.passed === true);
  const targetMatches = typeof vn.canonicalAddress === "string" && vn.canonicalAddress === address;
  const scopeOk = vn.failClosedScope === "target-only";
  const role = typeof vn.role === "string" ? vn.role : undefined;
  const mode = typeof vn.mode === "string" ? vn.mode : undefined;
  if (vn.ok === true && vn.verified === true && vn.padlock === "green" && vn.status === "verified" && allStepsPass && targetMatches && scopeOk) {
    return {
      ...base,
      verified: true,
      padlock: "green",
      status: "verified",
      endUserStatusLabel: "Verified",
      failClosedScope: "target-only",
      role,
      mode,
      steps: normalizedSteps,
      reason: "verify-node: all 10 steps passed for " + address,
    };
  }
  const failing = required.filter((k) => !normalizedSteps[k]!.passed);
  const isBlocked = vn.padlock === "red" || vn.status === "blocked" || !targetMatches || !scopeOk;
  return {
    ...base,
    verified: false,
    padlock: isBlocked ? "red" : "amber",
    status: isBlocked ? "blocked" : "not-verified",
    endUserStatusLabel: isBlocked ? "Blocked for this node only" : "Not verified",
    failClosedScope: "target-only",
    role,
    mode,
    steps: normalizedSteps,
    reason: "verify-node did not fully verify " + address + " (padlock=" + String(vn.padlock) + ", status=" + String(vn.status) +
      (targetMatches ? "" : ", canonicalAddress mismatch") + (failing.length ? ", failing steps: " + failing.join(",") : "") + ")",
  };
}

function collectHeaders(h: { get(name: string): string | null; forEach?(cb: (value: string, key: string) => void): void }): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof h.forEach === "function") h.forEach((value, key) => { out[key.toLowerCase()] = value; });
  return out;
}

export async function loadLiveDnis(
  route: DnisLiveRoute,
  isolation: DnisNetworkIdIsolation,
  f: FetchLike = defaultFetch,
): Promise<DnisLiveResult> {
  const gatewayUrl = gatewayUrlFor(route);
  const service = isIrcRoute(route) ? "irc" : "site";
  let status = 0;
  let headers: Record<string, string> = {};
  let body: Uint8Array = new Uint8Array();
  try {
    const res = await fetchWithTimeout(f, gatewayUrl, { method: "GET", headers: { accept: "*/*" } }, 15000);
    status = res.status;
    headers = collectHeaders(res.headers);
    body = new Uint8Array(await res.arrayBuffer());
  } catch (error) {
    const reason = "Local DNIS gateway at 127.0.0.1:17777 is not reachable (" + (error instanceof Error ? error.message : String(error)) + ")";
    isolation.recordFailure(route, reason);
    return { status: 502, headers: {}, body, dnis: {}, viewOnly: false, blocked: true, reason, verification: { registration: null, gossip: null, ipReplacement: null, verified: null, reason }, gatewayUrl, service };
  }
  const dnis: Record<string, string> = {};
  for (const name of DNIS_SURFACED_HEADERS) if (headers[name] !== undefined) dnis[name] = headers[name]!;
  const viewOnly = (headers["x-elysium-dnis-view-only"] || "").toLowerCase() === "true";
  const verification = await verifyContainerization(route, f);
  let blocked = false;
  let reason = "";
  if (headers["x-elysium-dnis-verified"] === "false") {
    blocked = true;
    reason = "DNIS gateway reported x-elysium-dnis-verified: false for " + route.canonical;
  } else if (status >= 400) {
    blocked = true;
    reason = "DNIS gateway returned HTTP " + status + " for " + route.canonical;
  } else if (verification.verified === false) {
    blocked = true;
    reason = "Containerization verification failed for " + route.canonical + ": " + verification.reason;
  }
  if (blocked) isolation.recordFailure(route, reason);
  else isolation.recordSuccess(route);
  return { status, headers, body, dnis, viewOnly, blocked, reason, verification, gatewayUrl, service };
}

/** Builds the browser Response for a live DNIS load, surfacing the X-Elysium-DNIS-* headers. */
export function liveDnisResponse(route: DnisLiveRoute, result: DnisLiveResult, blockedHtml: (reason: string) => string): Response {
  const surfaced: Record<string, string> = {};
  for (const [k, v] of Object.entries(result.dnis)) surfaced[k] = v;
  surfaced["x-elysium-dnis-address"] = surfaced["x-elysium-dnis-address"] || route.canonical;
  if (result.blocked) {
    return new Response(blockedHtml(result.reason), {
      status: result.status >= 400 ? result.status : 502,
      headers: {
        ...surfaced,
        "x-elysium-dnis-verified": "false",
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
  }
  const passHeaders: Record<string, string> = { ...surfaced, "cache-control": "no-store", "referrer-policy": "no-referrer" };
  for (const name of ["content-type", "content-security-policy", "x-content-type-options", "content-disposition"]) {
    if (result.headers[name]) passHeaders[name] = result.headers[name]!;
  }
  if (!passHeaders["content-type"]) passHeaders["content-type"] = "application/octet-stream";
  if (result.viewOnly) {
    // Strictly view-only Apache-style default page: keep the gateway CSP (no scripts / forms).
    passHeaders["x-elysium-dnis-view-only"] = "true";
    if (!passHeaders["content-security-policy"]) passHeaders["content-security-policy"] = "default-src 'none'; style-src 'unsafe-inline' 'self'; img-src 'self' data:; form-action 'none'; base-uri 'none'";
  }
  // Rewrite redirects that point back into the gateway path so navigation stays on the DNIS scheme.
  if (result.headers["location"]) {
    const loc = result.headers["location"]!;
    const m = /^\/dnis(-irc)?\/([^/]+)(\/.*)?$/.exec(loc);
    passHeaders["location"] = m ? route.scheme + "://" + decodeURIComponent(m[2]!) + (m[3] || "/") : loc;
  }
  return new Response(result.body as unknown as BodyInit, { status: result.status, headers: passHeaders });
}

export async function getDiscoverability(f: FetchLike = defaultFetch): Promise<{ available: boolean; approved: boolean | null; error?: string }> {
  const json = await readJson(f, DNIS_GATEWAY_ORIGIN + "/api/discoverability");
  if (!json) return { available: false, approved: null, error: "Local DNIS gateway at 127.0.0.1:17777 is not reachable" };
  return { available: true, approved: json.zkDiscoverable === true };
}

export async function setDiscoverability(approved: boolean, f: FetchLike = defaultFetch): Promise<{ ok: boolean; approved: boolean | null; message: string }> {
  try {
    const res = await fetchWithTimeout(f, DNIS_GATEWAY_ORIGIN + "/api/discoverability", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ approved }),
    }, 5000);
    const json = JSON.parse(new TextDecoder().decode(new Uint8Array(await res.arrayBuffer()))) as Record<string, unknown>;
    return {
      ok: res.status === 200 && json.ok !== false,
      approved: typeof json.zkDiscoverable === "boolean" ? json.zkDiscoverable : null,
      message: typeof json.message === "string" ? json.message : typeof json.error === "string" ? json.error : "HTTP " + res.status,
    };
  } catch (error) {
    return { ok: false, approved: null, message: "Local DNIS gateway at 127.0.0.1:17777 is not reachable (" + (error instanceof Error ? error.message : String(error)) + ")" };
  }
}

/**
 * Proxies live DNIS / IRC requests directly to 127.0.0.1:17777 with SSE streaming pass-through
 * for /dnis-irc/<id>/api/events and full POST/PUT/DELETE support for interactive IRC rooms &
 * 10 MB volatile session file uploads.
 */
function esc(value: unknown): string {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function renderDiscoverabilityToggle(
  state: { available?: boolean; ok?: boolean; approved: boolean | null; message?: string; error?: string },
  actionToken?: string,
): string {
  const tok = actionToken ? "&amp;token=" + encodeURIComponent(actionToken) : "";
  const yesHref = "elysium://dnis-action?op=discoverability&amp;approved=1" + tok;
  const noHref = "elysium://dnis-action?op=discoverability&amp;approved=0" + tok;
  const cur = state.approved === true ? "Yes (discoverable)" : state.approved === false ? "No (hidden)" : "Unavailable (gateway offline)";
  return '<div class="card dnis-step" id="dnis-zk-discoverability">' +
    '<h2 style="margin-top:0">Zero-Knowledge Discoverability &amp; Gossip</h2>' +
    "<p><strong>" + esc(ZK_DISCOVERABILITY_TOGGLE_LABEL) + "</strong></p>" +
    "<p>Current setting: <strong>" + esc(cur) + "</strong>" + ((state.message || state.error) ? ' — <span class="muted">' + esc(state.message || state.error) + "</span>" : "") + "</p>" +
    '<p><a class="dnis-btn' + (state.approved === true ? "" : " secondary") + '" href="' + yesHref + '">Yes</a> ' +
    '<a class="dnis-btn' + (state.approved === false ? "" : " secondary") + '" href="' + noHref + '">No</a></p>' +
    '<p class="muted"><a href="' + esc(ZK_DISCOVERABILITY_WIKI_URL) + '">Read how Zero-Knowledge discoverability and gossip work (Wiki)</a></p>' +
    "</div>";
}

export async function handleLiveDnisProtocolRequest(
  route: DnisLiveRoute,
  request: Request,
  isolation: DnisNetworkIdIsolation,
  blockedHtml: (reason: string) => string,
): Promise<Response> {
  const gatewayUrl = gatewayUrlFor(route);
  const method = (request.method || "GET").toUpperCase();
  const isEventStream = isIrcRoute(route) && /\/api\/events(?:\?|$)/i.test(route.rest || "");
  const isIrcApi = isIrcRoute(route) && /^\/api\//i.test(route.rest || "");

  if (isEventStream || isIrcApi || method !== "GET") {
    try {
      const fwdHeaders: Record<string, string> = {};
      request.headers.forEach((v, k) => {
        const lk = k.toLowerCase();
        if (lk !== "host" && lk !== "connection" && lk !== "content-length") fwdHeaders[k] = v;
      });
      const body = method === "GET" || method === "HEAD" ? undefined : await request.arrayBuffer();
      const res = await fetch(gatewayUrl, { method, headers: fwdHeaders, body });
      const outHeaders = new Headers();
      res.headers.forEach((v, k) => {
        const lk = k.toLowerCase();
        if (lk !== "transfer-encoding" && lk !== "connection") outHeaders.set(k, v);
      });
      outHeaders.set("x-elysium-dnis-address", outHeaders.get("x-elysium-dnis-address") || route.canonical);
      if (isEventStream || (res.headers.get("content-type") || "").toLowerCase().includes("text/event-stream")) {
        outHeaders.set("cache-control", "no-cache");
        return new Response(res.body, { status: res.status, headers: outHeaders });
      }
      return new Response(await res.arrayBuffer(), { status: res.status, headers: outHeaders });
    } catch (error) {
      const reason = "Local DNIS gateway at 127.0.0.1:17777 is not reachable (" + (error instanceof Error ? error.message : String(error)) + ")";
      isolation.recordFailure(route, reason);
      return new Response(JSON.stringify({ ok: false, error: reason }), {
        status: 502,
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
      });
    }
  }

  const live = await loadLiveDnis(route, isolation);
  return liveDnisResponse(route, live, blockedHtml);
}

export interface IrcContainerStatus {
  gatewayAvailable: boolean;
  gatewayHealth: DaemonHealthResult;
  localIrcAvailable: boolean;
  ircHealth: DaemonHealthResult;
  ircRegistered: boolean;
  ircNetworkId: string | null;
  hostAddress: string | null;
}

export async function ircContainerStatus(f: FetchLike = defaultFetch): Promise<IrcContainerStatus> {
  const [gatewayHealth, ircHealth, reg] = await Promise.all([
    checkDaemonHealth("dnis"),
    checkDaemonHealth("irc"),
    readJson(f, DNIS_GATEWAY_ORIGIN + "/api/verify-registration"),
  ]);
  const services = (reg && typeof reg.services === "object" && reg.services ? (reg.services as Record<string, unknown>) : null);
  const ircSvc = services && typeof services.irc === "object" && services.irc ? (services.irc as Record<string, unknown>) : null;
  const payload = ircHealth.payload;
  const ircNetworkId =
    (payload && typeof payload.ircNetworkId === "string" ? payload.ircNetworkId : null) ??
    (ircSvc && typeof ircSvc.networkId === "string" ? ircSvc.networkId : null) ??
    (ircSvc && typeof ircSvc.address === "string" ? ircSvc.address : null);
  const hostAddress =
    (payload && typeof payload.hostAddress === "string" ? payload.hostAddress : null) ??
    (ircSvc && typeof ircSvc.hostAddress === "string" ? ircSvc.hostAddress : null);
  const ircRegistered = Boolean(
    (payload && payload.registeredWithRouter === true) ||
    ircSvc ||
    (reg && reg.ircRegistered === true),
  );
  return {
    gatewayAvailable: gatewayHealth.ok,
    gatewayHealth,
    localIrcAvailable: ircHealth.ok,
    ircHealth,
    ircRegistered,
    ircNetworkId,
    hostAddress,
  };
}

export interface IrcWizardRenderOptions {
  label?: string;
  actionToken?: string;
  hostPlatform?: NodeJS.Platform;
  cspNonce?: string;
  runner?: DaemonRunnerSnapshot;
  proxyWarning?: ProxyDetectionResult;
  notice?: { ok: boolean; text: string };
}

export function renderIrcWizardBody(status: IrcContainerStatus, options: IrcWizardRenderOptions = {}): string {
  const label = (options.label || "myirc").trim().toLowerCase().replace(/[^a-z0-9-]/g, "") || "myirc";
  const token = options.actionToken || "";
  const isWin = (options.hostPlatform ?? process.platform) === "win32";
  const nonceAttr = options.cspNonce ? ' nonce="' + esc(options.cspNonce) + '"' : "";
  const runner = options.runner;
  const isBusy = runner?.state === "installing" || runner?.state === "starting";
  const healthy = status.localIrcAvailable;
  const shScript = generateIrcInstallSh({ label });
  const ps1Script = generateIrcInstallPs1({ label });
  const activeScript = isWin ? ps1Script : shScript;
  const withTok = (u: string) => (token ? u + (u.includes("?") ? "&amp;" : "?") + "token=" + encodeURIComponent(token) : u);
  const runHref = withTok("elysium://dnis-action?op=irc-run-daemon&amp;label=" + encodeURIComponent(label));
  const confirmHref = withTok("elysium://dnis-action?op=irc-confirm-daemon&amp;label=" + encodeURIComponent(label));
  const exportShHref = withTok("elysium://dnis-export?kind=irc-install-sh&amp;label=" + encodeURIComponent(label));
  const exportPs1Href = withTok("elysium://dnis-export?kind=irc-install-ps1&amp;label=" + encodeURIComponent(label));
  const proxyActive = Boolean(options.proxyWarning?.active);
  const ircHref = status.ircNetworkId
    ? "elysium-irc://" + esc(String(status.ircNetworkId).replace(/^elysium-irc:\/\//i, "")) + "/"
    : "";

  const badge =
    healthy
      ? '<span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#1f8a3b;color:#fff">HEALTHY · 127.0.0.1:17780/health 200 OK</span>'
      : isBusy
        ? '<span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#c47b00;color:#fff">' + esc(runner!.state.toUpperCase()) + " · polling /health...</span>"
        : '<span style="display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#c62828;color:#fff">OFFLINE · 127.0.0.1:17780 unreachable</span>';

  const errLine = !healthy && (runner?.error || status.ircHealth.error)
    ? '<p style="color:#c62828;margin:8px 0 0"><strong>Last check:</strong> ' + esc(runner?.error || status.ircHealth.error || "") + "</p>"
    : "";

  const logBlock = runner && (runner.logs.length > 0 || isBusy)
    ? '<div style="margin-top:10px"><strong>Live daemon / installer output</strong><pre id="irc-daemon-log" style="max-height:220px;overflow:auto;padding:10px;border-radius:8px;background:rgba(127,127,127,.12);font-size:12px;white-space:pre-wrap">' + esc(runner.logs.join("\n") || "Starting...") + "</pre></div>"
    : '<pre id="irc-daemon-log" style="display:none;max-height:220px;overflow:auto;padding:10px;border-radius:8px;background:rgba(127,127,127,.12);font-size:12px;white-space:pre-wrap"></pre>';

  const pollScript = "<script" + nonceAttr + ">" +
    "(function(){" +
    "var copyBtn=document.getElementById('irc-copy-script');" +
    "var ta=document.getElementById('irc-script-box');" +
    "if(copyBtn&&ta){copyBtn.addEventListener('click',function(){if(navigator.clipboard){navigator.clipboard.writeText(ta.value).then(function(){copyBtn.textContent='Copied';setTimeout(function(){copyBtn.textContent='Copy script';},2000);});}});}" +
    (isBusy
      ? "var logEl=document.getElementById('irc-daemon-log');var stEl=document.getElementById('irc-daemon-badge');" +
        "var iv=setInterval(function(){fetch('elysium://dnis-status?service=irc').then(function(r){return r.json();}).then(function(d){" +
        "if(logEl&&d.logs&&d.logs.length){logEl.style.display='block';logEl.textContent=d.logs.join('\\n');logEl.scrollTop=logEl.scrollHeight;}" +
        "if(d.healthy){clearInterval(iv);location.reload();}" +
        "else if(d.state==='error'){clearInterval(iv);if(stEl)stEl.textContent='Error: '+(d.error||'failed');}" +
        "}).catch(function(){});},2000);"
      : "") +
    "})();</script>";

  return [
    '<header class="page-head"><h1>DNIS IRC · Isolated BusyBox Container Wizard</h1><p class="muted">Runs in its own isolated BusyBox container (<code>~/.elysiumx2-dnis-irc-container/' + esc(label) + '/busybox-root</code>) on <code>127.0.0.1:17780</code>, separate from the Web/Linux DNIS container (<code>17777</code>).</p></header>',
    '<main>',
    options.notice ? '<div class="card"><strong style="color:' + (options.notice.ok ? "#1f8a3b" : "#c62828") + '">' + esc(options.notice.text) + '</strong></div>' : "",
    '<div class="card" id="irc-daemon-card">',
    '  <h2 style="margin-top:0">1. IRC Container Daemon (127.0.0.1:17780)</h2>',
    '  <div id="irc-daemon-badge">' + badge + '</div>',
    '  <p style="margin:10px 0 6px">',
    '    DNIS router gateway (<code>127.0.0.1:17777/health</code>): <strong>' + (status.gatewayAvailable ? "online (200 OK)" : "offline") + '</strong><br/>',
    '    IRC container (<code>127.0.0.1:17780/health</code>): <strong>' + (healthy ? "online (200 OK)" : "offline") + '</strong><br/>',
    '    Registered with DNIS router: <strong>' + (status.ircRegistered ? "Yes" : "No") + '</strong><br/>',
    '    IRC node address: <code>' + esc(status.ircNetworkId || "— (starts when daemon is healthy)") + '</code>',
    '  </p>',
    errLine,
    '  <p style="display:flex;flex-wrap:wrap;gap:8px;margin:12px 0">',
    '    <a class="dnis-btn" id="irc-run-daemon" href="' + runHref + '">Run Daemon</a>',
    '    <a class="dnis-btn secondary" id="irc-confirm-daemon" href="' + confirmHref + '">Confirm Daemon</a>',
    '    <a class="dnis-btn secondary" id="irc-refresh-status" href="elysium://irc?label=' + encodeURIComponent(label) + '">Refresh status</a>',
    (healthy && ircHref
      ? '<a class="dnis-btn" id="irc-open-chat" style="background:#1f8a3b" href="' + ircHref + '">Open Local IRC Chat</a>'
      : '<span class="dnis-btn secondary" id="irc-open-chat-disabled" style="opacity:.55;cursor:not-allowed">Open Local IRC Chat (confirm daemon first)</span>'),
    '  </p>',
    '  <div id="irc-vpn-warning" role="alert" style="margin:10px 0 0;padding:10px 12px;border-radius:8px;border:1px solid ' + (proxyActive ? "#c62828" : "#c47b00") + ';background:' + (proxyActive ? "rgba(198,40,40,.12)" : "rgba(196,123,0,.10)") + '">',
    '    <strong>' + (proxyActive ? "Active Proxy / VPN Detected: " : "VPN / Proxy Notice: ") + '</strong>' + esc(VPN_PROXY_WARNING_TEXT) +
    (proxyActive && options.proxyWarning?.detail ? '<br/><span class="muted">' + esc(options.proxyWarning.detail) + '</span>' : ""),
    '  </div>',
    logBlock,
    '</div>',
    '<div class="card" id="irc-security-notices">',
    '  <h2 style="margin-top:0">2. Host Admin &amp; Volatile 10 MB Session File Rules</h2>',
    '  <ul style="margin:6px 0;padding-left:20px;line-height:1.5">',
    '    <li><strong>Sole Root-Certificate Host Admin:</strong> The host holding the IRC root-certificate private key is the sole room administrator. Room identity (<code>elysium-irc://&lt;label&gt;.&lt;hostId&gt;</code>) is tied to that key; the live session hash rotates every session.</li>',
    '    <li><strong>10 MB Volatile Session File Sharing:</strong> Members can share files up to <strong>10 MB per file</strong> (100 MB session cap) with SHA-256 integrity checks. All messages and shared files live strictly in volatile RAM and are wiped on disconnect unless the sole root-certificate host admin saves, exports, or enables Auto-Recovery.</li>',
    '  </ul>',
    '</div>',
    '<div class="card" id="irc-install-wizard">',
    '  <h2 style="margin-top:0">3. Per-User IRC Install Script &amp; Fallback Instructions</h2>',
    '  <form action="elysium://irc" method="get" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px">',
    '    <label>IRC container label: <input name="label" value="' + esc(label) + '" maxlength="32" pattern="[a-z0-9][a-z0-9-]{0,31}" style="padding:6px 8px;border-radius:6px;border:1px solid var(--border,#555)"/></label>',
    '    <button type="submit" class="dnis-btn secondary">Update script parameters</button>',
    '  </form>',
    '  <p style="display:flex;flex-wrap:wrap;gap:8px;margin:8px 0">',
    '    <a class="dnis-btn" id="irc-export-sh" href="' + exportShHref + '" download="install-irc.sh">Export install.sh</a>',
    '    <a class="dnis-btn secondary" id="irc-export-ps1" href="' + exportPs1Href + '" download="install-irc.ps1">Export install.ps1</a>',
    '    <button type="button" class="dnis-btn secondary" id="irc-copy-script">Copy script</button>',
    '  </p>',
    '  <textarea id="irc-script-box" readonly rows="12" style="width:100%;box-sizing:border-box;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;padding:10px;border-radius:8px;border:1px solid var(--border,#555)">' + esc(activeScript) + '</textarea>',
    '  <ol style="margin:10px 0 4px;padding-left:20px;line-height:1.55">',
    '    <li><strong>macOS Terminal / Linux:</strong> Click <em>Export install.sh</em>, open Terminal, and run: <code>chmod +x install-irc.sh &amp;&amp; bash install-irc.sh</code></li>',
    '    <li><strong>Windows PowerShell + WSL2:</strong> Click <em>Export install.ps1</em>, open PowerShell, and run: <code>powershell -ExecutionPolicy Bypass -File .\\install-irc.ps1</code></li>',
    '    <li><strong>Android Termux (fallback):</strong> In Termux run <code>nano install.sh</code>, paste the script, save (Ctrl+O, Enter, Ctrl+X), then run: <code>bash install.sh</code></li>',
    '    <li><strong>iOS iSH (Alpine fallback):</strong> In iSH run <code>vi install.sh</code>, paste and save, then run: <code>sh install.sh</code></li>',
    '    <li>Return here and press <strong>Confirm Daemon</strong> — the status turns green only when <code>http://127.0.0.1:17780/health</code> answers HTTP 200.</li>',
    '  </ol>',
    '  <p class="muted" style="margin-top:10px"><a href="elysium://dnis">DNIS Network &amp; BusyBox Container Wizard (elysium://dnis)</a></p>',
    '</div>',
    '</main>',
    pollScript,
  ].join("\n");
}

export function renderDnisBlockedBody(route: DnisLiveRoute | null, rawAddress: string, reason: string): string {
  const id = route ? route.scheme + "://" + route.canonical : rawAddress;
  return '<header class="page-head"><h1>' + esc(id) + '</h1></header><main><div class="card" style="border:2px solid #c62828">' +
    '<span style="display:inline-block;padding:3px 10px;border-radius:999px;font-weight:600;font-size:12px;color:#fff;background:#c62828">DNIS · FAIL-CLOSED</span>' +
    "<p><strong>This DNIS node address is blocked (fail-closed).</strong></p><p>" + esc(reason) + "</p>" +
    '<p class="muted">Only this node address is blocked. Other DNIS node addresses, IRC containers and normal websites are unaffected. No clearnet DNS lookup or IP fallback is attempted.</p>' +
    '<p class="muted"><a href="elysium://dnis">DNIS settings &amp; onboarding</a></p></div></main>';
}


// ---------- Gopher Server & Relay Search (PLAN-v2 §3 / §4) ----------

export interface GopherRelaySearchResult {
  canonicalAddress: string;
  displayAddress: string;
  title: string;
  selector: string;
  itemType: string;
  verified: boolean;
  peerStatus: "ok" | "blocked-target-only";
}

export interface GopherSearchResponse {
  ok: boolean;
  query: string;
  results: GopherRelaySearchResult[];
  failedPeers: Array<{ peer: string; reason: string }>;
  error?: string;
}

export async function searchGopherRelay(query: string, f: FetchLike = defaultFetch): Promise<GopherSearchResponse> {
  const q = query.trim();
  const json = await readJson(f, DNIS_GATEWAY_ORIGIN + "/api/gopher/search?q=" + encodeURIComponent(q), 12000);
  if (!json) {
    return { ok: false, query: q, results: [], failedPeers: [], error: "Gopher relay search unavailable (local DNIS gateway not reachable; zero clearnet fallback)" };
  }
  const rawResults = Array.isArray(json.results) ? json.results : [];
  const results: GopherRelaySearchResult[] = rawResults
    .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === "object"))
    .map((r) => {
      const addr = String(r.canonicalAddress ?? r.address ?? "");
      const parsed = parseElysiumAddress(addr);
      return {
        canonicalAddress: parsed.kind === "node" ? parsed.canonicalAddress : addr,
        displayAddress: parsed.kind === "node" ? parsed.displayAddress : addr,
        title: String(r.title ?? r.label ?? addr),
        selector: String(r.selector ?? "/"),
        itemType: String(r.itemType ?? "1"),
        verified: r.verified === true,
        peerStatus: r.peerStatus === "blocked-target-only" ? "blocked-target-only" : "ok",
      };
    });
  const failedPeers = Array.isArray(json.failedPeers)
    ? json.failedPeers
        .filter((p): p is Record<string, unknown> => Boolean(p && typeof p === "object"))
        .map((p) => ({ peer: String(p.peer ?? ""), reason: String(p.reason ?? "peer fail-closed") }))
    : [];
  return { ok: json.ok !== false, query: q, results, failedPeers };
}

// ---------- Private VNC-style Owner-Only Viewer Client (PLAN-v2 §5) ----------

export interface PrivateViewSessionInfo {
  ok: boolean;
  authorized: boolean;
  ownerOnlyBlocked: boolean;
  desktopAvailable: boolean;
  sessionId?: string;
  streamPath?: string;
  inputPath?: string;
  reason: string;
}

export async function openPrivateViewSession(
  canonicalAddress: string,
  ownerToken: string | null,
  f: FetchLike = defaultFetch,
): Promise<PrivateViewSessionInfo> {
  if (!ownerToken) {
    return {
      ok: false,
      authorized: false,
      ownerOnlyBlocked: true,
      desktopAvailable: Boolean(0),
      reason: "Private container — owner node key and ZK session token required (blocked for this node only).",
    };
  }
  try {
    const res = await fetchWithTimeout(
      f,
      DNIS_GATEWAY_ORIGIN + "/api/private-view/session",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          "x-elysium-owner-token": ownerToken,
        },
        body: JSON.stringify({ address: canonicalAddress }),
      },
      8000,
    );
    const json = JSON.parse(new TextDecoder().decode(new Uint8Array(await res.arrayBuffer()))) as Record<string, unknown>;
    if (res.status === 401 || res.status === 403 || json.authorized === false) {
      return {
        ok: false,
        authorized: false,
        ownerOnlyBlocked: true,
        desktopAvailable: Boolean(0),
        reason: typeof json.reason === "string" ? json.reason : "Private container (access restricted to owner).",
      };
    }
    const desktopAvailable = json.desktopAvailable !== false;
    return {
      ok: res.status === 200 && json.ok !== false,
      authorized: true,
      ownerOnlyBlocked: false,
      desktopAvailable,
      sessionId: typeof json.sessionId === "string" ? json.sessionId : undefined,
      streamPath: "/api/private-view/" + encodeURIComponent(canonicalAddress) + "/stream",
      inputPath: "/api/private-view/" + encodeURIComponent(canonicalAddress) + "/input",
      reason: desktopAvailable
        ? "Private VNC-style desktop session established"
        : typeof json.reason === "string"
          ? json.reason
          : "Private container is running headless; graphical desktop stream is currently unavailable.",
    };
  } catch (err) {
    return {
      ok: false,
      authorized: false,
      ownerOnlyBlocked: false,
      desktopAvailable: Boolean(0),
      reason: "Private container gateway unreachable (" + (err instanceof Error ? err.message : String(err)) + ")",
    };
  }
}

export async function sendPrivateViewInput(
  canonicalAddress: string,
  ownerToken: string,
  event: { type: "pointer" | "key"; x?: number; y?: number; button?: number; key?: string; action?: "down" | "up" | "move" },
  f: FetchLike = defaultFetch,
): Promise<{ ok: boolean; status: number; error?: string }> {
  try {
    const res = await fetchWithTimeout(
      f,
      DNIS_GATEWAY_ORIGIN + "/api/private-view/" + encodeURIComponent(canonicalAddress) + "/input",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-elysium-owner-token": ownerToken,
        },
        body: JSON.stringify(event),
      },
      5000,
    );
    return { ok: res.status >= 200 && res.status < 300, status: res.status };
  } catch (err) {
    return { ok: false, status: 502, error: err instanceof Error ? err.message : String(err) };
  }
}

// ---------- Amendment 3: Epoch-Header Settlement Sync Verification ----------

export function verifyRemoteEpochHeader(
  header: SignedEpochHeader,
  expected: {
    previousHeader?: SignedEpochHeader;
    expectedGenesisAnchor?: string;
    pinnedIssuerClassicalPublicKeyPem?: string;
    pinnedIssuerPqcPublicKeyHex?: string;
    nowMs?: number;
  } = {},
): EpochHeaderVerifyResult {
  if (expected.previousHeader && header.epochNumber <= expected.previousHeader.epochNumber) {
    return {
      valid: false,
      code: "invalid-chain",
      reason: "Epoch header rollback rejected: received epoch " + header.epochNumber + " after settled epoch " + expected.previousHeader.epochNumber,
    };
  }
  return verifySignedEpochHeader(header, {
    genesisAnchorHex: expected.expectedGenesisAnchor ?? GENESIS_ANCHOR_HEX,
    genesisLeaf0Hex: MERKLE_GENESIS_ROOT_HEX,
    prevHeader: expected.previousHeader,
    issuerClassicalPublicKeyPem: expected.pinnedIssuerClassicalPublicKeyPem,
    issuerPqcPublicKeyHex: expected.pinnedIssuerPqcPublicKeyHex,
    now: expected.nowMs,
  });
}
