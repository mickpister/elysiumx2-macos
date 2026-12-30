import { execFile, execFileSync } from "node:child_process";
import { accessSync, constants as fsConstants, existsSync, readdirSync, readFileSync } from "node:fs";
import { randomBytes, randomUUID } from "node:crypto";
import { promisify } from "node:util";
import {
  constantTimeEqual,
  domainHash,
  verifyHybrid,
  type HybridSignatureEnvelope
} from "../crypto/primitives.js";
import { normalizePemLf } from "../container/role-record.js";

const execFileAsync = promisify(execFile);

export interface PrivateViewChallenge {
  challengeId: string;
  nonceHex: string;
  nodeAddress: string;
  roleRecordDigestHex: string;
  issuedAt: number;
  expiresAt: number;
}

export interface PrivateViewSession {
  sessionToken: string;
  nodeAddress: string;
  issuedAt: number;
  expiresAt: number;
}

export interface PrivateDesktopProbeResult {
  desktopAvailable: boolean;
  transport: "vnc-framebuffer" | "web-vnc-proxy" | "x11-capture" | "unavailable";
  desktopReason: string;
  detectedBinaries: string[];
  display?: string;
  captureBackend?: "import" | "scrot" | "ffmpeg" | "fb0" | "none";
  inputBackend?: "xdotool" | "none";
}

export interface DesktopFrameResult {
  ok: boolean;
  mimeType?: string;
  base64Data?: string;
  bytes?: number;
  capturedAt: number;
  error?: string;
}

export interface DesktopInputEvent {
  type: "mouse" | "mousemove" | "mousedown" | "mouseup" | "click" | "wheel" | "key" | "keydown" | "keyup" | "type";
  action?: "move" | "down" | "up" | "click";
  x?: number;
  y?: number;
  button?: number;
  deltaY?: number;
  key?: string;
  text?: string;
}

export interface DesktopInputResult {
  ok: boolean;
  delivered: boolean;
  backend: string;
  error?: string;
}

function commandExists(cmd: string): boolean {
  try {
    execFileSync(process.platform === "win32" ? "where" : "which", [cmd], {
      stdio: "ignore",
      timeout: 1500
    });
    return true;
  } catch {
    return false;
  }
}

function detectActiveX11Display(): string | null {
  if (process.platform !== "linux") return null;
  const envDisplay = (process.env["DISPLAY"] ?? "").trim();
  if (/^:[0-9]+(\.[0-9]+)?$/.test(envDisplay)) {
    const num = envDisplay.slice(1).split(".")[0];
    if (existsSync(`/tmp/.X11-unix/X${num}`)) return envDisplay;
  }
  try {
    if (existsSync("/tmp/.X11-unix")) {
      const entries = readdirSync("/tmp/.X11-unix").filter((e) => /^X[0-9]+$/.test(e)).sort();
      const first = entries[0];
      if (first) {
        return `:${first.slice(1)}`;
      }
    }
  } catch {
    // ignore unreadable /tmp/.X11-unix
  }
  return null;
}

function isReadableFile(p: string): boolean {
  try {
    accessSync(p, fsConstants.R_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Real host capability probe for interactive private desktop streaming & input.
 * Reports desktopAvailable=true ONLY when an actual live display/framebuffer AND
 * capture backend are reachable right now — never fakes availability from installed binaries alone.
 */
export function probeDesktopEnvironment(): PrivateDesktopProbeResult {
  const detected: string[] = [];
  for (const bin of ["Xvfb", "x11vnc", "vncserver", "websockify", "xdotool", "import", "scrot", "ffmpeg"]) {
    if (commandExists(bin)) detected.push(bin);
  }
  const activeDisplay = detectActiveX11Display();
  const hasReadableFb0 = process.platform === "linux" && existsSync("/dev/fb0") && isReadableFile("/dev/fb0");
  if (hasReadableFb0) detected.push("/dev/fb0");

  const captureBackend: "import" | "scrot" | "ffmpeg" | "fb0" | "none" =
    activeDisplay && detected.includes("import")
      ? "import"
      : activeDisplay && detected.includes("scrot")
        ? "scrot"
        : activeDisplay && detected.includes("ffmpeg")
          ? "ffmpeg"
          : hasReadableFb0
            ? "fb0"
            : "none";

  const inputBackend: "xdotool" | "none" = activeDisplay && detected.includes("xdotool") ? "xdotool" : "none";

  if (activeDisplay && captureBackend !== "none" && captureBackend !== "fb0") {
    return {
      desktopAvailable: true,
      transport: detected.includes("x11vnc") ? "web-vnc-proxy" : "x11-capture",
      desktopReason: `Live X11 display ${activeDisplay} active (capture=${captureBackend}, input=${inputBackend})`,
      detectedBinaries: detected,
      display: activeDisplay,
      captureBackend,
      inputBackend
    };
  }
  if (hasReadableFb0) {
    return {
      desktopAvailable: true,
      transport: "vnc-framebuffer",
      desktopReason: "Readable Linux framebuffer /dev/fb0 active for private container rendering",
      detectedBinaries: detected,
      captureBackend: "fb0",
      inputBackend
    };
  }
  return {
    desktopAvailable: false,
    transport: "unavailable",
    desktopReason: activeDisplay
      ? `X11 display ${activeDisplay} found, but no live capture tool (import/scrot/ffmpeg) is installed in this container.`
      : "No active X11/Xvfb display (/tmp/.X11-unix/X*) or readable Linux framebuffer (/dev/fb0) is running in this container. Start Xvfb + a window manager + import/scrot/ffmpeg and xdotool inside the container to enable interactive private desktop streaming.",
    detectedBinaries: detected,
    captureBackend: "none",
    inputBackend: "none"
  };
}

/**
 * Capture a real frame from the container's active display or framebuffer.
 * Never returns fabricated/placeholder frames.
 */
export async function captureDesktopFrame(probe: PrivateDesktopProbeResult): Promise<DesktopFrameResult> {
  const now = Date.now();
  if (!probe.desktopAvailable || !probe.captureBackend || probe.captureBackend === "none") {
    return { ok: false, capturedAt: now, error: probe.desktopReason };
  }
  const env = { ...process.env, ...(probe.display ? { DISPLAY: probe.display } : {}) };
  try {
    if (probe.captureBackend === "import") {
      const { stdout } = await execFileAsync("import", ["-window", "root", "-silent", "png:-"], {
        env,
        encoding: "buffer",
        timeout: 4000,
        maxBuffer: 8 * 1024 * 1024
      });
      return { ok: true, mimeType: "image/png", base64Data: stdout.toString("base64"), bytes: stdout.length, capturedAt: now };
    }
    if (probe.captureBackend === "scrot") {
      const { stdout } = await execFileAsync("scrot", ["-o", "-z", "-"], {
        env,
        encoding: "buffer",
        timeout: 4000,
        maxBuffer: 8 * 1024 * 1024
      });
      return { ok: true, mimeType: "image/png", base64Data: stdout.toString("base64"), bytes: stdout.length, capturedAt: now };
    }
    if (probe.captureBackend === "ffmpeg" && probe.display) {
      const { stdout } = await execFileAsync(
        "ffmpeg",
        ["-loglevel", "error", "-f", "x11grab", "-i", probe.display, "-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "-"],
        { env, encoding: "buffer", timeout: 4000, maxBuffer: 8 * 1024 * 1024 }
      );
      return { ok: true, mimeType: "image/png", base64Data: stdout.toString("base64"), bytes: stdout.length, capturedAt: now };
    }
    if (probe.captureBackend === "fb0") {
      const raw = readFileSync("/dev/fb0");
      const slice = raw.subarray(0, Math.min(raw.length, 4 * 1024 * 1024));
      return { ok: true, mimeType: "application/octet-stream", base64Data: slice.toString("base64"), bytes: slice.length, capturedAt: now };
    }
    return { ok: false, capturedAt: now, error: "Unsupported capture backend" };
  } catch (err) {
    return { ok: false, capturedAt: now, error: `Frame capture failed: ${err instanceof Error ? err.message : String(err)}` };
  }
}

const SAFE_KEYSYM_RE = /^[A-Za-z0-9_+\-]{1,32}$/;

/**
 * Inject a validated pointer or keyboard event into the container's active X11 display via xdotool.
 * Uses execFile (never a shell) and rejects invalid coordinates/keysyms.
 */
export async function injectDesktopInput(
  probe: PrivateDesktopProbeResult,
  event: DesktopInputEvent
): Promise<DesktopInputResult> {
  if (!probe.desktopAvailable || probe.inputBackend !== "xdotool" || !probe.display) {
    return {
      ok: false,
      delivered: false,
      backend: probe.inputBackend ?? "none",
      error: "No active interactive input backend (xdotool + live X11 display) available in this container"
    };
  }
  const env = { ...process.env, DISPLAY: probe.display };
  const clampCoord = (v: unknown): number | null => {
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0 || n > 16384) return null;
    return Math.round(n);
  };
  const clampButton = (v: unknown): string => {
    const n = Number(v ?? 1);
    if (n === 2) return "2";
    if (n === 3) return "3";
    return "1";
  };

  const normalizedType = event.type === "mouse" ? (event.action === "down" ? "mousedown" : event.action === "up" ? "mouseup" : event.action === "click" ? "click" : "mousemove") : event.type;
  try {
    switch (normalizedType) {
      case "mousemove": {
        const x = clampCoord(event.x);
        const y = clampCoord(event.y);
        if (x === null || y === null) return { ok: false, delivered: false, backend: "xdotool", error: "Invalid coordinates" };
        await execFileAsync("xdotool", ["mousemove", "--sync", String(x), String(y)], { env, timeout: 2000 });
        return { ok: true, delivered: true, backend: "xdotool" };
      }
      case "mousedown":
      case "mouseup":
      case "click": {
        const x = clampCoord(event.x);
        const y = clampCoord(event.y);
        const btn = clampButton(event.button);
        const args = x !== null && y !== null
          ? ["mousemove", "--sync", String(x), String(y), event.type, btn]
          : [event.type, btn];
        await execFileAsync("xdotool", args, { env, timeout: 2000 });
        return { ok: true, delivered: true, backend: "xdotool" };
      }
      case "wheel": {
        const btn = Number(event.deltaY ?? 0) >= 0 ? "5" : "4";
        await execFileAsync("xdotool", ["click", btn], { env, timeout: 2000 });
        return { ok: true, delivered: true, backend: "xdotool" };
      }
      case "key":
      case "keydown":
      case "keyup": {
        const key = String(event.key ?? "").trim();
        if (!SAFE_KEYSYM_RE.test(key)) return { ok: false, delivered: false, backend: "xdotool", error: "Invalid keysym" };
        await execFileAsync("xdotool", [event.type, key], { env, timeout: 2000 });
        return { ok: true, delivered: true, backend: "xdotool" };
      }
      case "type": {
        const text = String(event.text ?? "");
        if (!text || text.length > 256 || /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(text)) {
          return { ok: false, delivered: false, backend: "xdotool", error: "Invalid text payload" };
        }
        await execFileAsync("xdotool", ["type", "--clearmodifiers", "--", text], { env, timeout: 3000 });
        return { ok: true, delivered: true, backend: "xdotool" };
      }
      default:
        return { ok: false, delivered: false, backend: "xdotool", error: "Unsupported input event type" };
    }
  } catch (err) {
    return {
      ok: false,
      delivered: false,
      backend: "xdotool",
      error: `Input injection failed: ${err instanceof Error ? err.message : String(err)}`
    };
  }
}

export function computePrivateViewAuthTranscript(params: {
  nodeAddress: string;
  challengeId: string;
  nonceHex: string;
  roleRecordDigestHex: string;
}): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/PrivateViewAuth/v1",
    params.nodeAddress,
    params.challengeId,
    params.nonceHex,
    params.roleRecordDigestHex
  );
}

export class PrivateViewManager {
  private readonly challenges = new Map<string, PrivateViewChallenge>();
  private readonly sessions = new Map<string, PrivateViewSession>();
  private readonly challengeTtlMs: number;
  private readonly sessionTtlMs: number;
  private readonly maxChallenges = 256;
  private readonly maxSessions = 64;

  constructor(options?: { challengeTtlMs?: number; sessionTtlMs?: number }) {
    this.challengeTtlMs = options?.challengeTtlMs ?? 60_000;
    this.sessionTtlMs = options?.sessionTtlMs ?? 15 * 60_000;
  }

  public clearAll(): void {
    this.challenges.clear();
    this.sessions.clear();
  }

  private pruneExpired(now = Date.now()): void {
    for (const [id, ch] of this.challenges.entries()) {
      if (ch.expiresAt <= now) this.challenges.delete(id);
    }
    for (const [tok, sess] of this.sessions.entries()) {
      if (sess.expiresAt <= now) this.sessions.delete(tok);
    }
  }

  public issueChallenge(nodeAddress: string, roleRecordDigestHex: string): PrivateViewChallenge {
    this.pruneExpired();
    const now = Date.now();
    const challenge: PrivateViewChallenge = {
      challengeId: randomUUID(),
      nonceHex: randomBytes(32).toString("hex"),
      nodeAddress,
      roleRecordDigestHex,
      issuedAt: now,
      expiresAt: now + this.challengeTtlMs
    };
    while (this.challenges.size >= this.maxChallenges) {
      const oldest = this.challenges.keys().next().value;
      if (oldest === undefined) break;
      this.challenges.delete(oldest);
    }
    this.challenges.set(challenge.challengeId, challenge);
    return challenge;
  }

  public exchangeSession(params: {
    challengeId: string;
    nodeAddress: string;
    classicalPublicKeyPem: string;
    pqcPublicKeyHex: string;
    signature: HybridSignatureEnvelope;
    zkLivenessToken: string;
    expectedOwnerClassicalPublicKeyPem: string;
    expectedOwnerPqcPublicKeyHex: string;
    verifyZkLivenessToken: (token: string) => boolean;
  }): { ok: true; session: PrivateViewSession; probe: PrivateDesktopProbeResult } | { ok: false; statusCode: number; error: string } {
    this.pruneExpired();
    const challenge = this.challenges.get(params.challengeId);
    if (challenge) this.challenges.delete(params.challengeId);

    if (!challenge) {
      return { ok: false, statusCode: 403, error: "Invalid or expired private-view challenge" };
    }
    if (Date.now() > challenge.expiresAt) {
      return { ok: false, statusCode: 403, error: "Private-view challenge expired" };
    }
    if (params.nodeAddress !== challenge.nodeAddress) {
      return { ok: false, statusCode: 403, error: "Node address mismatch for private-view challenge" };
    }
    if (
      normalizePemLf(params.classicalPublicKeyPem) !== normalizePemLf(params.expectedOwnerClassicalPublicKeyPem) ||
      params.pqcPublicKeyHex.toLowerCase() !== params.expectedOwnerPqcPublicKeyHex.toLowerCase()
    ) {
      return { ok: false, statusCode: 403, error: "Owner public keys do not match container identity" };
    }
    const transcript = computePrivateViewAuthTranscript({
      nodeAddress: challenge.nodeAddress,
      challengeId: challenge.challengeId,
      nonceHex: challenge.nonceHex,
      roleRecordDigestHex: challenge.roleRecordDigestHex
    });
    const sigOk = verifyHybrid(
      transcript,
      params.signature,
      normalizePemLf(params.expectedOwnerClassicalPublicKeyPem),
      params.expectedOwnerPqcPublicKeyHex.toLowerCase()
    );
    if (!sigOk) {
      return { ok: false, statusCode: 403, error: "Owner hybrid signature (Ed25519 + ML-DSA-65) invalid" };
    }
    if (!params.verifyZkLivenessToken(params.zkLivenessToken)) {
      return { ok: false, statusCode: 403, error: "ZK liveness token invalid or expired" };
    }

    const now = Date.now();
    const session: PrivateViewSession = {
      sessionToken: randomBytes(32).toString("hex"),
      nodeAddress: challenge.nodeAddress,
      issuedAt: now,
      expiresAt: now + this.sessionTtlMs
    };
    while (this.sessions.size >= this.maxSessions) {
      const oldest = this.sessions.keys().next().value;
      if (oldest === undefined) break;
      this.sessions.delete(oldest);
    }
    this.sessions.set(session.sessionToken, session);
    const probe = probeDesktopEnvironment();
    return { ok: true, session, probe };
  }

  public validateSession(sessionToken: string | undefined | null, nodeAddress: string): boolean {
    if (!sessionToken) return false;
    this.pruneExpired();
    const sess = this.sessions.get(sessionToken);
    if (!sess) return false;
    if (sess.nodeAddress !== nodeAddress) return false;
    if (Date.now() > sess.expiresAt) {
      this.sessions.delete(sessionToken);
      return false;
    }
    return constantTimeEqual(Buffer.from(sess.sessionToken, "utf8"), Buffer.from(sessionToken, "utf8"));
  }

  public extractSessionToken(headers: Record<string, string | string[] | undefined>): string | null {
    const direct = headers["x-elysium-private-session"];
    if (typeof direct === "string" && direct.trim()) return direct.trim();
    const cookie = headers["cookie"];
    if (typeof cookie === "string") {
      const m = /(?:^|;\s*)elysium_private_session=([0-9a-fA-F]{64})/.exec(cookie);
      if (m && m[1]) return m[1];
    }
    return null;
  }
}

export function renderPrivateBlockedHtml(canonicalAddress: string): string {
  const safeAddr = canonicalAddress.replace(/[<>&"']/g, "");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Private container — ElysiumX² DNIS</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background:#0b1020; color:#e5e7eb; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
  .card { background:#111827; border:1px solid #374151; border-radius:12px; padding:28px 32px; max-width:520px; box-shadow:0 12px 32px rgba(0,0,0,.45); }
  h1 { margin:0 0 8px; font-size:20px; color:#f87171; }
  p { margin:8px 0; line-height:1.5; color:#d1d5db; }
  code { background:#1f2937; padding:2px 6px; border-radius:4px; color:#93c5fd; }
</style>
</head>
<body>
  <div class="card">
    <h1>Private container</h1>
    <p>This ElysiumX² DNIS container (<code>${safeAddr}</code>) is configured as <strong>private</strong>.</p>
    <p>Only the local cryptographic owner (Ed25519 + ML-DSA-65 root identity + ZK liveness proof) can open this desktop view.</p>
    <p style="font-size:12px;color:#9ca3af;">Fail-closed scope: target-only (other DNIS nodes remain unaffected).</p>
  </div>
</body>
</html>`;
}

export function renderPrivateDesktopViewerHtml(canonicalAddress: string, probe: PrivateDesktopProbeResult): string {
  const safeAddr = canonicalAddress.replace(/[<>&"']/g, "");
  const safeReason = probe.desktopReason.replace(/[<>&"']/g, "");
  if (!probe.desktopAvailable) {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Private Desktop Unavailable — ${safeAddr}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background:#0b1020; color:#e5e7eb; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
  .card { background:#111827; border:1px solid #374151; border-radius:12px; padding:28px 32px; max-width:560px; }
  h1 { margin:0 0 8px; font-size:20px; color:#fbbf24; }
  p { margin:8px 0; line-height:1.5; color:#d1d5db; }
  code { background:#1f2937; padding:2px 6px; border-radius:4px; color:#93c5fd; }
</style>
</head>
<body>
  <div class="card">
    <h1>Desktop View Unavailable</h1>
    <p>Owner authentication succeeded for <code>${safeAddr}</code>, but no live desktop display is currently running in this container.</p>
    <p>${safeReason}</p>
  </div>
</body>
</html>`;
  }
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Private Desktop — ${safeAddr}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background:#050814; color:#e5e7eb; margin:0; display:flex; flex-direction:column; height:100vh; }
  header { background:#111827; border-bottom:1px solid #1f2937; padding:10px 16px; display:flex; justify-content:space-between; align-items:center; font-size:13px; }
  .badge { background:#065f46; color:#d1fae5; padding:3px 8px; border-radius:999px; font-weight:600; }
  main { flex:1; display:flex; flex-direction:column; align-items:center; justify-content:center; padding:12px; overflow:auto; }
  canvas { border:1px solid #374151; border-radius:6px; background:#000; max-width:100%; max-height:82vh; cursor:crosshair; }
  .status { margin-top:8px; font-size:12px; color:#9ca3af; }
</style>
</head>
<body>
  <header>
    <div><strong>ElysiumX² Private Container</strong> · <code>${safeAddr}</code></div>
    <span class="badge">Owner Interactive Session (${probe.transport})</span>
  </header>
  <main>
    <canvas id="fb" width="1024" height="640" tabindex="0"></canvas>
    <div id="st" class="status">${safeReason}</div>
  </main>
  <script>
    const cv = document.getElementById('fb');
    const ctx = cv.getContext('2d');
    const st = document.getElementById('st');
    const base = '/dnis-private/${safeAddr}';
    const es = new EventSource(base + '/stream');
    es.addEventListener('frame', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.mimeType && msg.mimeType.startsWith('image/') && msg.base64Data) {
        const img = new Image();
        img.onload = () => {
          if (cv.width !== img.naturalWidth || cv.height !== img.naturalHeight) {
            cv.width = img.naturalWidth; cv.height = img.naturalHeight;
          }
          ctx.drawImage(img, 0, 0);
        };
        img.src = 'data:' + msg.mimeType + ';base64,' + msg.base64Data;
      }
    });
    es.addEventListener('status', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.reason) st.textContent = msg.reason;
    });
    function sendInput(payload) {
      fetch(base + '/input', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) }).catch(() => {});
    }
    function relCoords(e) {
      const r = cv.getBoundingClientRect();
      return { x: Math.round((e.clientX - r.left) * (cv.width / r.width)), y: Math.round((e.clientY - r.top) * (cv.height / r.height)) };
    }
    cv.addEventListener('mousedown', (e) => { cv.focus(); const p = relCoords(e); sendInput({ type: 'mousedown', ...p, button: e.button + 1 }); });
    cv.addEventListener('mouseup', (e) => { const p = relCoords(e); sendInput({ type: 'mouseup', ...p, button: e.button + 1 }); });
    cv.addEventListener('wheel', (e) => { e.preventDefault(); sendInput({ type: 'wheel', deltaY: e.deltaY }); });
    cv.addEventListener('keydown', (e) => { e.preventDefault(); if (e.key.length === 1) sendInput({ type: 'type', text: e.key }); else sendInput({ type: 'keydown', key: e.key }); });
  </script>
</body>
</html>`;
}
