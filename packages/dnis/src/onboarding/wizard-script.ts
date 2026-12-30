import { createPublicKey } from "node:crypto";

/**
 * ElysiumX2 DNIS Wizard Complete Script generator.
 *
 * The browser only PREPARES the DNIS identity, SSH keys and container parameters.
 * It never installs, builds or starts the local container. The single self-contained
 * script produced here is what the user pastes into their own terminal
 * (Termux on Android, iSH on iOS, Terminal on macOS, PowerShell or WSL2 on Windows)
 * to install dependencies, place the keys, clone and build the container repository,
 * write the prepared parameters, start the localhost 127.0.0.1:<port> SSH listener
 * and connect.
 */

export type WizardPlatform = "termux" | "ish" | "macos" | "windows-ps" | "windows-wsl";

export const WIZARD_PLATFORMS: readonly WizardPlatform[] = ["termux", "ish", "macos", "windows-ps", "windows-wsl"];

export const DNIS_CONTAINER_REPO_URL = "https://github.com/mickpister/elysiumx2-dnis-container.git";

export interface WizardCompleteScriptParams {
  platform: WizardPlatform;
  label: string;
  distributedId: string;
  containerName?: string;
  port?: number;
  gatewayPort?: number;
  peerPort?: number;
  flavor?: string;
  privateKeyPem: string;
  /** OpenSSH "ssh-ed25519 AAAA..." line or the SPKI PEM public key produced by onboarding. */
  publicKeyOpenSsh: string;
  sshConfigSnippet?: string;
  bhcTokenId?: string;
  genesisMerkleRoot?: string;
  repoUrl?: string;
  tierMb?: number;
  sshUser?: string;
  /**
   * Optional browser/BusyBox ceremony bundle for the canonical distributedId. When supplied, the wizard
   * persists ceremony-keypair.json (private) and ceremony-evidence.json (public) so the daemon can prove
   * ownership of the canonical address. When omitted, the wizard generates a real ceremony on the device.
   */
  ceremonyBundle?: {
    ceremony: Record<string, unknown>;
    containerKeyPair: Record<string, unknown>;
    kdfCost?: number;
  };
  /** Optional bootstrap peers (http(s)://host:port or signed dnis-peer:// invite cards). */
  peers?: string[];
  /** Enable LAN UDP multicast peer discovery. */
  lanDiscovery?: boolean;
}

export type KeyPlacementItem =
  | "private-key"
  | "public-key"
  | "authorized-keys"
  | "ssh-config"
  | "ssh-config-include"
  | "container-params"
  | "container-repo";

export interface KeyPlacementEntry {
  item: KeyPlacementItem;
  title: string;
  path: string;
  permissions: string;
  purpose: string;
}

export interface WizardCompleteScriptResult {
  platform: WizardPlatform;
  filename: string;
  platformLabel: string;
  shellName: string;
  scriptExtension: ".sh" | ".ps1";
  script: string;
  label: string;
  port: number;
  keyPlacementGuide: KeyPlacementEntry[];
  /** Plain statement that the browser only prepared parameters. */
  preparationNotice: string;
  /** Prominent clipboard security warning to show on the Wizard Complete Script box. */
  securityWarning: string;
  clipboardHistoryReminder: string;
  installScriptUrl: string;
  manualInstructions: string[];
}

export const PREPARATION_NOTICE =
  "The browser only prepares the DNIS identity, SSH keys and container parameters. Nothing is installed, built or running on this device until you run the Wizard Complete Script in your terminal.";

interface PlatformInfo {
  filename: (label: string) => string;
  platformLabel: string;
  shellName: string;
  ext: ".sh" | ".ps1";
}

const PLATFORM_INFO: Record<WizardPlatform, PlatformInfo> = {
  termux: { filename: (l) => `elysium-termux-setup-${l}.sh`, platformLabel: "Android - Termux", shellName: "Termux", ext: ".sh" },
  ish: { filename: (l) => `elysium-ish-setup-${l}.sh`, platformLabel: "iOS - iSH Shell (Alpine)", shellName: "iSH Shell", ext: ".sh" },
  macos: { filename: (l) => `elysium-macos-setup-${l}.sh`, platformLabel: "macOS - Terminal (zsh/bash)", shellName: "Terminal", ext: ".sh" },
  "windows-ps": { filename: (l) => `elysium-windows-setup-${l}.ps1`, platformLabel: "Windows - PowerShell", shellName: "PowerShell", ext: ".ps1" },
  "windows-wsl": { filename: (l) => `elysium-wsl-setup-${l}.sh`, platformLabel: "Windows - WSL2 Bash", shellName: "WSL2 Bash", ext: ".sh" }
};

const FLAVOR_MAP: Record<string, string> = {
  alpine: "alpine",
  void: "void-musl",
  "void-musl": "void-musl",
  debian: "debian-slim",
  "debian-slim": "debian-slim",
  ubuntu: "ubuntu-minimal",
  "ubuntu-minimal": "ubuntu-minimal",
  devuan: "devuan-slim",
  "devuan-slim": "devuan-slim"
};

export function canonicalWizardFlavor(flavor: string | undefined): string {
  const key = (flavor ?? "alpine").trim().toLowerCase();
  return FLAVOR_MAP[key] ?? "alpine";
}

export function sanitizeWizardLabel(label: string): string {
  const clean = label.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "").slice(0, 32);
  if (!clean) throw new Error("DNIS label must contain at least one letter or digit");
  return clean;
}

function safeToken(value: string | undefined, fallback: string, pattern: RegExp): string {
  const v = (value ?? "").trim();
  return v && pattern.test(v) ? v : fallback;
}

/** Converts an Ed25519 public key (SPKI PEM or OpenSSH line) into a single OpenSSH authorized_keys line. */
export function toOpenSshPublicKey(publicKey: string, comment = "elysiumx2-dnis"): string {
  const trimmed = publicKey.trim();
  if (/^(ssh-ed25519|ecdsa-|sk-)/.test(trimmed)) {
    const parts = trimmed.split(/\s+/);
    return `${parts[0] ?? "ssh-ed25519"} ${parts[1] ?? ""} ${comment}`;
  }
  const key = createPublicKey(trimmed);
  if (key.asymmetricKeyType !== "ed25519") throw new Error("DNIS SSH public key must be Ed25519");
  const jwk = key.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("Unable to read Ed25519 public key");
  const raw = Buffer.from(jwk.x, "base64url");
  const field = (b: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    return Buffer.concat([len, b]);
  };
  const blob = Buffer.concat([field(Buffer.from("ssh-ed25519")), field(raw)]);
  return `ssh-ed25519 ${blob.toString("base64")} ${comment}`;
}

const HEREDOC_MARK = "ELYSIUM_DNIS_EOF";

function normalizePem(pem: string): string {
  const body = pem.replace(/\r\n/g, "\n").trim();
  if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(body) || !/-----END [A-Z ]*PRIVATE KEY-----/.test(body)) {
    throw new Error("Private key must be a PEM private key");
  }
  if (body.includes(HEREDOC_MARK)) throw new Error("Private key contains a reserved marker");
  return body + "\n";
}

interface Normalized {
  platform: WizardPlatform;
  label: string;
  distributedId: string;
  containerName: string;
  port: number;
  gatewayPort: number;
  peerPort: number;
  flavor: string;
  privateKeyPem: string;
  publicKey: string;
  sshConfigSnippet: string;
  bhcTokenId: string;
  genesisMerkleRoot: string;
  repoUrl: string;
  tierMb: number;
  windows: boolean;
  ceremonyBundleJson: string;
  peers: string[];
  lanDiscovery: boolean;
}

function defaultSnippet(n: { label: string; distributedId: string; port: number; sshUser: string; windows: boolean }): string {
  const home = n.windows ? "%USERPROFILE%" : "~";
  return [
    `# ElysiumX2 DNIS Localhost-Only SSH Binding for ${n.distributedId}`,
    `Host elysium-${n.label}`,
    "  HostName 127.0.0.1",
    `  Port ${n.port}`,
    `  User ${n.sshUser}`,
    `  IdentityFile ${home}/.ssh/elysium_${n.label}_ed25519`,
    "  IdentitiesOnly yes",
    "  PasswordAuthentication no",
    "  KbdInteractiveAuthentication no",
    "  StrictHostKeyChecking accept-new",
    "  ServerAliveInterval 20",
    "  ServerAliveCountMax 3",
    ""
  ].join("\n");
}

function normalize(params: WizardCompleteScriptParams): Normalized {
  if (!WIZARD_PLATFORMS.includes(params.platform)) throw new Error(`Unsupported wizard platform: ${String(params.platform)}`);
  const windows = params.platform === "windows-ps";
  const label = sanitizeWizardLabel(params.label);
  const rawPort = params.port ?? 2222;
  const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort < 65536 ? rawPort : 2222;
  const rawGatewayPort = params.gatewayPort ?? 17777;
  const gatewayPort = Number.isInteger(rawGatewayPort) && rawGatewayPort > 0 && rawGatewayPort < 65536 ? rawGatewayPort : 17777;
  const rawPeerPort = params.peerPort ?? 17778;
  const peerPort = Number.isInteger(rawPeerPort) && rawPeerPort > 0 && rawPeerPort < 65536 ? rawPeerPort : 17778;
  const distributedId = safeToken(params.distributedId, label, /^[A-Za-z0-9._-]{1,128}$/);
  const containerName = safeToken(params.containerName, `elysium-${label}`, /^[A-Za-z0-9._-]{1,128}$/);
  const sshUser = safeToken(params.sshUser, "elysium", /^[A-Za-z0-9._-]{1,64}$/);
  let snippet = (params.sshConfigSnippet ?? "").replace(/\r\n/g, "\n").trim();
  if (!snippet || snippet.includes(HEREDOC_MARK) || !/^Host\s+/m.test(snippet)) {
    snippet = defaultSnippet({ label, distributedId, port, sshUser, windows }).trim();
  }
  // The browser snippet points IdentityFile at "~/.ssh/..."; OpenSSH on native Windows expands %USERPROFILE% reliably.
  if (windows) snippet = snippet.replace(/IdentityFile\s+~\/\.ssh\//g, "IdentityFile %USERPROFILE%/.ssh/");
  // Keep the SSH config port identical to the listener port chosen by the browser.
  snippet = /^(\s*Port\s+)\d+/m.test(snippet) ? snippet.replace(/^(\s*Port\s+)\d+/m, `$1${port}`) : snippet.replace(/^(Host\s+.*)$/m, `$1
  Port ${port}`);
  const repoUrl = safeToken(params.repoUrl, DNIS_CONTAINER_REPO_URL, /^(https:\/\/|file:\/\/\/)[A-Za-z0-9._~:\/?#@!$&'()*+,;=%-]{1,300}$/);
  return {
    platform: params.platform,
    label,
    distributedId,
    containerName,
    port,
    gatewayPort,
    peerPort,
    flavor: canonicalWizardFlavor(params.flavor),
    privateKeyPem: normalizePem(params.privateKeyPem),
    publicKey: toOpenSshPublicKey(params.publicKeyOpenSsh, `elysiumx2-dnis-${label}`),
    sshConfigSnippet: snippet + "\n",
    bhcTokenId: safeToken(params.bhcTokenId, "", /^[A-Za-z0-9:._-]{0,200}$/),
    genesisMerkleRoot: safeToken(params.genesisMerkleRoot, "", /^[A-Fa-f0-9]{0,256}$/),
    repoUrl,
    tierMb: params.tierMb === 150 || params.tierMb === 500 ? params.tierMb : 250,
    ceremonyBundleJson: normalizeCeremonyBundle(params.ceremonyBundle, distributedId),
    peers: (params.peers ?? []).map((x) => String(x).trim()).filter((x) => /^(https?:\/\/|dnis-peer:\/\/)[A-Za-z0-9._~:\/?#@!$&()*+,;=%-]{1,20000}$/.test(x)),
    lanDiscovery: params.lanDiscovery === true,
    windows
  };
}

function normalizeCeremonyBundle(bundle: WizardCompleteScriptParams["ceremonyBundle"], distributedId: string): string {
  if (!bundle) return "";
  const cer = bundle.ceremony as { distributedId?: unknown };
  const kp = bundle.containerKeyPair as Record<string, unknown>;
  if (!cer || cer.distributedId !== distributedId) {
    throw new Error("ceremonyBundle.ceremony.distributedId must equal the wizard distributedId");
  }
  for (const k of ["classicalPublicKeyPem", "classicalPrivateKeyPem", "pqcPublicKeyHex", "pqcSecretSeedHex"]) {
    if (typeof kp?.[k] !== "string") throw new Error(`ceremonyBundle.containerKeyPair.${k} is required`);
  }
  const json = JSON.stringify(
    {
      ceremony: bundle.ceremony,
      containerKeyPair: bundle.containerKeyPair,
      kdfCost: typeof bundle.kdfCost === "number" ? bundle.kdfCost : 1024
    },
    null,
    2
  );
  if (json.includes(HEREDOC_MARK) || /^'@/m.test(json)) throw new Error("Ceremony bundle contains a reserved marker");
  return json + "\\n";
}

const CEREMONY_PROVISION_JS = `
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const [repoDir, dnisDir, label, distributedId, bundleFile] = process.argv.slice(2);
const cer = await import(pathToFileURL(join(repoDir, "dist/crypto/identity-ceremony.js")).href);
const kpPath = join(dnisDir, "ceremony-keypair.json");
const evPath = join(dnisDir, "ceremony-evidence.json");
function writeSecure(path, obj) { writeFileSync(path, JSON.stringify(obj, null, 2) + String.fromCharCode(10), { mode: 0o600 }); }
if (bundleFile && existsSync(bundleFile)) {
  const b = JSON.parse(readFileSync(bundleFile, "utf8"));
  if (b.ceremony?.distributedId !== distributedId) throw new Error("Ceremony bundle distributedId mismatch");
  const check = cer.verifyBusyBoxPowCeremony(b.ceremony, undefined, b.kdfCost ?? 1024);
  if (!check.valid) throw new Error("Ceremony bundle evidence invalid: " + check.reason);
  writeSecure(kpPath, b.containerKeyPair);
  writeSecure(evPath, { ceremony: b.ceremony, kdfCost: b.kdfCost ?? 1024 });
  console.log("Persisted browser ceremony keypair and evidence for " + distributedId);
} else if (existsSync(kpPath) && existsSync(evPath)) {
  console.log("Existing ceremony keypair and evidence kept in " + dnisDir);
} else {
  const bhc = cer.createBrowserHandshakeCert();
  const b = cer.runBusyBoxPowCeremony({ bhc: bhc.certificate, label });
  writeSecure(kpPath, b.containerKeyPair);
  writeSecure(evPath, { ceremony: b.ceremony, kdfCost: 1024 });
  const paramsPath = join(dnisDir, "container-params.json");
  let params = {};
  try { params = JSON.parse(readFileSync(paramsPath, "utf8")); } catch {}
  params.browserDistributedId = distributedId;
  params.distributedId = b.ceremony.distributedId;
  writeSecure(paramsPath, params);
  console.log("Generated device ceremony identity " + b.ceremony.distributedId);
  console.log("DNIS_EFFECTIVE_ID=" + b.ceremony.distributedId);
}
`.trim() + "\n";

function containerParamsJson(n: Normalized): string {
  return (
    JSON.stringify(
      {
        schema: "elysiumx2-dnis-container-params/1",
        preparedBy: "ElysiumX2 browser (parameters only; the browser does not install, build or start the container)",
        label: n.label,
        distributedId: n.distributedId,
        containerName: n.containerName,
        port: n.port,
        gatewayPort: n.gatewayPort,
        peerPort: n.peerPort,
        bindHost: "127.0.0.1",
        flavor: n.flavor,
        tierMb: n.tierMb,
        bhcTokenId: n.bhcTokenId,
        genesisMerkleRoot: n.genesisMerkleRoot,
        repository: n.repoUrl,
        authorizedKeys: `~/.elysiumx2-dnis/${n.label}/authorized_keys`,
        flavorInstallCommand: `./scripts/elysium-install.sh ${n.flavor} nginx none`
      },
      null,
      2
    ) + "\n"
  );
}

export function buildKeyPlacementGuide(label: string, platform: WizardPlatform): KeyPlacementEntry[] {
  const l = sanitizeWizardLabel(label);
  const win = platform === "windows-ps";
  const h = win ? "%USERPROFILE%" : "~";
  const sep = win ? "\\" : "/";
  const p = (...parts: string[]): string => h + sep + parts.join(sep);
  const priv = win
    ? "icacls: inheritance removed, only your Windows user can read (OpenSSH refuses loose permissions)"
    : "chmod 600 (owner read/write only)";
  const dir = win ? "private to your Windows user" : "chmod 700";
  return [
    {
      item: "private-key",
      title: "Private key (keep secret, never share)",
      path: p(".ssh", `elysium_${l}_ed25519`),
      permissions: priv,
      purpose: "Your SSH login key. Use Export Private Key to save it, or let the Wizard Complete Script write it here for you."
    },
    {
      item: "public-key",
      title: "Public key",
      path: p(".ssh", `elysium_${l}_ed25519.pub`),
      permissions: win ? "readable by your Windows user" : "chmod 644",
      purpose: "The matching public half of the key pair."
    },
    {
      item: "authorized-keys",
      title: "Container authorized_keys (server side)",
      path: p(".elysiumx2-dnis", l, "authorized_keys"),
      permissions: win ? "readable by your Windows user" : "chmod 600",
      purpose: "The same public key, appended here so the localhost SSH listener accepts your private key."
    },
    {
      item: "ssh-config",
      title: "SSH client config for this container",
      path: p(".ssh", "config.d", `elysium-${l}.conf`),
      permissions: win ? "readable by your Windows user" : `chmod 600 (.ssh and config.d folders: ${dir})`,
      purpose: `Defines the host alias elysium-${l}, which points to 127.0.0.1, and the private key to use.`
    },
    {
      item: "ssh-config-include",
      title: "Main SSH config include line",
      path: p(".ssh", "config"),
      permissions: win ? "readable by your Windows user" : "chmod 600",
      purpose: "Must start with: Include config.d/*.conf (so the per-container config is loaded)."
    },
    {
      item: "container-params",
      title: "Container parameters prepared by the browser",
      path: p(".elysiumx2-dnis", l, "container-params.json"),
      permissions: win ? "readable by your Windows user" : "chmod 600",
      purpose: "Distributed ID, container name, port, flavor, BHC token ID and Genesis Merkle root."
    },
    {
      item: "container-repo",
      title: "DNIS container repository (cloned by the script)",
      path: p("elysiumx2-dnis-container"),
      permissions: "your user",
      purpose: "The local container code. It is only downloaded and built when the Wizard Complete Script runs in your terminal."
    }
  ];
}

function shQuote(s: string): string {
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

function unixDeps(platform: WizardPlatform): string[] {
  switch (platform) {
    case "termux":
      return [
        'step "1/9 Installing Termux dependencies (openssh git nodejs-lts proot busybox curl tar)"',
        "pkg update -y || true",
        "pkg install -y openssh git nodejs-lts proot busybox curl tar"
      ];
    case "ish":
      return [
        'step "1/9 Installing iSH (Alpine) dependencies (openssh git nodejs npm busybox curl tar bash)"',
        "apk update || true",
        "apk add openssh openssh-client-default git nodejs npm busybox curl tar bash 2>/dev/null || apk add openssh git nodejs npm busybox curl tar bash"
      ];
    case "macos":
      return [
        'step "1/9 Checking macOS dependencies (git, node, ssh, sshd)"',
        'MISSING=""',
        'command -v git >/dev/null 2>&1 || MISSING="$MISSING git"',
        'command -v node >/dev/null 2>&1 || MISSING="$MISSING node"',
        'command -v npm >/dev/null 2>&1 || MISSING="$MISSING node"',
        'command -v ssh >/dev/null 2>&1 || MISSING="$MISSING openssh"',
        '[ -x /usr/sbin/sshd ] || MISSING="$MISSING openssh"',
        'if [ -n "$MISSING" ]; then',
        '  echo "Missing:$MISSING"',
        "  if command -v brew >/dev/null 2>&1; then",
        '    echo "Installing with Homebrew..."',
        "    # shellcheck disable=SC2086",
        "    brew install $MISSING",
        "  else",
        '    echo "Homebrew is not installed. Install the Xcode Command Line Tools first: xcode-select --install"',
        '    echo "Then install Homebrew from https://brew.sh and re-run this script. (Node.js: https://nodejs.org)"',
        '    case "$MISSING" in *git*) exit 1 ;; esac',
        "  fi",
        "fi",
        'command -v node >/dev/null 2>&1 || { echo "Node.js is required: brew install node (or https://nodejs.org)"; exit 1; }'
      ];
    case "windows-wsl":
    default:
      return [
        'step "1/9 Checking WSL2 dependencies (git, node, ssh, sshd)"',
        'SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"',
        "if command -v apt-get >/dev/null 2>&1; then",
        "  $SUDO apt-get update -y || true",
        "  $SUDO apt-get install -y openssh-server openssh-client git nodejs npm curl tar",
        "elif command -v apk >/dev/null 2>&1; then",
        "  $SUDO apk update || true",
        "  $SUDO apk add openssh git nodejs npm curl tar bash",
        "elif command -v dnf >/dev/null 2>&1; then",
        "  $SUDO dnf install -y openssh-server openssh-clients git nodejs npm curl tar",
        "fi",
        'command -v node >/dev/null 2>&1 || { echo "Node.js is required inside WSL2."; exit 1; }'
      ];
  }
}

function clipboardWipe(platform: WizardPlatform): string[] {
  const remind = 'echo "Clipboard cleared (best effort). Please also clear your keyboard / OS clipboard history."';
  switch (platform) {
    case "termux":
      return ['termux-clipboard-set "" 2>/dev/null || true', remind];
    case "macos":
      return ["pbcopy < /dev/null 2>/dev/null || true", remind];
    case "windows-wsl":
      return ["(printf '' | clip.exe) >/dev/null 2>&1 || true", "powershell.exe -NoProfile -Command 'Set-Clipboard -Value $null' >/dev/null 2>&1 || true", remind];
    case "ish":
    default:
      return ["# iSH has no clipboard command; clear the iOS clipboard manually.", remind];
  }
}

function unixScript(n: Normalized): string {
  const heredoc = (name: string, body: string): string[] => [
    `cat > "$TMPDIR_W/${name}" <<'${HEREDOC_MARK}'`,
    ...body.replace(/\n$/, "").split("\n"),
    HEREDOC_MARK
  ];
  const lines: string[] = [
    "#!/bin/sh",
    "# ============================================================================",
    `# ElysiumX2 DNIS - Wizard Complete Script (${PLATFORM_INFO[n.platform].platformLabel})`,
    `# Distributed ID: ${n.distributedId}`,
    "# The ElysiumX2 browser only PREPARED the DNIS identity, SSH keys and container",
    "# parameters. This script is what actually installs dependencies, places the keys,",
    "# clones and builds the DNIS container repository, writes the parameters, starts",
    `# the localhost 127.0.0.1:${n.port} SSH listener and connects.`,
    "# Re-running it is safe: existing keys/config are kept and the repository is updated.",
    "#",
    "# SECURITY WARNING: This script auto-installs your private and public SSH key pair.",
    "# Before copying and pasting, please go offline (or use the Export button instead of",
    "# the clipboard), and immediately clear your clipboard cache after pasting into your terminal.",
    "# Also clear your keyboard / operating-system clipboard history.",
    "# ============================================================================",
    "set -eu",
    "",
    `LABEL=${shQuote(n.label)}`,
    `DISTRIBUTED_ID=${shQuote(n.distributedId)}`,
    `PORT=${n.port}`,
    `GATEWAY_PORT="\${DNIS_GATEWAY_PORT:-${n.gatewayPort}}"`,
    `PEER_PORT="\${DNIS_PEER_PORT:-${n.peerPort}}"`,
    `REPO_URL=${shQuote(n.repoUrl)}`,
    'REPO_DIR="$HOME/elysiumx2-dnis-container"',
    'DNIS_DIR="$HOME/.elysiumx2-dnis/$LABEL"',
    'SITE_DIR="$DNIS_DIR/www"',
    'SSH_DIR="$HOME/.ssh"',
    'KEY="$SSH_DIR/elysium_${LABEL}_ed25519"',
    'PUB="$KEY.pub"',
    'CONF="$SSH_DIR/config.d/elysium-$LABEL.conf"',
    'TMPDIR_W="$(mktemp -d 2>/dev/null || { mkdir -p "$HOME/.elysiumx2-dnis/.wizard-tmp" && echo "$HOME/.elysiumx2-dnis/.wizard-tmp"; })"',
    "trap 'rm -rf \"$TMPDIR_W\"' EXIT",
    "step() { printf '\\n==> %s\\n' \"$1\"; }",
    "",
    ...unixDeps(n.platform),
    "",
    'step "2/9 Creating ~/.ssh and ~/.ssh/config.d (chmod 700)"',
    'mkdir -p "$SSH_DIR/config.d" "$DNIS_DIR"',
    'chmod 700 "$SSH_DIR" "$SSH_DIR/config.d" "$DNIS_DIR" 2>/dev/null || true',
    "",
    'step "3/9 Writing the private key to $KEY (chmod 600)"',
    ...heredoc("priv", n.privateKeyPem),
    'mv "$TMPDIR_W/priv" "$KEY"',
    'chmod 600 "$KEY"',
    "# Best-effort clipboard wipe: the pasted script contained your private key.",
    ...clipboardWipe(n.platform),
    "",
    'step "4/9 Writing the public key to $PUB (chmod 644) and the container authorized_keys (chmod 600)"',
    ...heredoc("pub", n.publicKey + "\n"),
    'mv "$TMPDIR_W/pub" "$PUB"',
    'chmod 644 "$PUB"',
    'touch "$DNIS_DIR/authorized_keys"',
    "PUB_BODY=\"$(awk '{print $2}' \"$PUB\")\"",
    "if ! awk -v k=\"$PUB_BODY\" '$2 == k { found = 1 } END { exit found ? 0 : 1 }' \"$DNIS_DIR/authorized_keys\"; then",
    '  cat "$PUB" >> "$DNIS_DIR/authorized_keys"',
    "fi",
    'chmod 600 "$DNIS_DIR/authorized_keys"',
    "",
    'step "5/9 Writing $CONF (chmod 600) and ensuring ~/.ssh/config includes config.d/*.conf"',
    ...heredoc("conf", n.sshConfigSnippet),
    'mv "$TMPDIR_W/conf" "$CONF"',
    '# The localhost sshd logs in as YOUR local user (there is no separate "elysium" account on this device).',
    'LOCAL_USER="$(id -un 2>/dev/null || whoami)"',
    "awk -v u=\"$LOCAL_USER\" '{ if ($1 == \"User\") { print \"  User \" u } else { print } }' \"$CONF\" > \"$CONF.tmp\" && mv \"$CONF.tmp\" \"$CONF\"",
    'chmod 600 "$CONF"',
    'touch "$SSH_DIR/config"',
    "if ! grep -Eq '^[[:space:]]*Include[[:space:]]+config\\.d/\\*\\.conf' \"$SSH_DIR/config\"; then",
    "  { printf '%s\\n' 'Include config.d/*.conf'; cat \"$SSH_DIR/config\"; } > \"$SSH_DIR/config.tmp\" && mv \"$SSH_DIR/config.tmp\" \"$SSH_DIR/config\"",
    "fi",
    'chmod 600 "$SSH_DIR/config"',
    "",
    'step "6/9 Cloning or updating the DNIS container repository in $REPO_DIR and building it"',
    'if [ -d "$REPO_DIR/.git" ]; then',
    '  git -C "$REPO_DIR" pull --ff-only || echo "Could not update the repository (continuing with the existing copy)."',
    "else",
    '  git clone "$REPO_URL" "$REPO_DIR"',
    "fi",
    'cd "$REPO_DIR"',
    "npm install",
    "npm run build",
    "",
    'step "7/9 Writing the browser-prepared container parameters to $DNIS_DIR/container-params.json"',
    ...heredoc("params", containerParamsJson(n)),
    'mv "$TMPDIR_W/params" "$DNIS_DIR/container-params.json"',
    'chmod 600 "$DNIS_DIR/container-params.json"',
    ...(n.ceremonyBundleJson
      ? [
          ...heredoc("cerbundle", n.ceremonyBundleJson),
          'mv "$TMPDIR_W/cerbundle" "$DNIS_DIR/ceremony-bundle-input.json"',
          'chmod 600 "$DNIS_DIR/ceremony-bundle-input.json"'
        ]
      : []),
    ...heredoc("cerprov", CEREMONY_PROVISION_JS),
    'mv "$TMPDIR_W/cerprov" "$DNIS_DIR/provision-ceremony.mjs"',
    'CER_OUT="$(node "$DNIS_DIR/provision-ceremony.mjs" "$REPO_DIR" "$DNIS_DIR" "$LABEL" "$DISTRIBUTED_ID" "$DNIS_DIR/ceremony-bundle-input.json")"',
    'printf "%s\n" "$CER_OUT"',
    'EFFECTIVE_ID="$(printf "%s\n" "$CER_OUT" | sed -n \'s/^DNIS_EFFECTIVE_ID=//p\' | tail -n 1)"',
    'if [ -n "$EFFECTIVE_ID" ]; then DISTRIBUTED_ID="$EFFECTIVE_ID"; fi',
    'rm -f "$DNIS_DIR/ceremony-bundle-input.json"',
    'chmod 600 "$DNIS_DIR/ceremony-keypair.json" "$DNIS_DIR/ceremony-evidence.json" 2>/dev/null || true',
    "",
    '# Peer exchange / LAN discovery bootstrap (DNIS_PEERS=comma-separated endpoints or signed dnis-peer:// cards)',
    `DNIS_PEERS="\${DNIS_PEERS:-${n.peers.join(",")}}"`,
    'export DNIS_PEERS',
    `DNIS_LAN_DISCOVERY="\${DNIS_LAN_DISCOVERY:-${n.lanDiscovery ? "1" : "0"}}"`,
    'export DNIS_LAN_DISCOVERY',
    'PEER_ARGS=""',
    'OLD_IFS="$IFS"; IFS=","',
    'for p in $DNIS_PEERS; do [ -n "$p" ] && PEER_ARGS="$PEER_ARGS --peer $p"; done',
    'IFS="$OLD_IFS"',
    'LAN_ARGS=""',
    'if [ "$DNIS_LAN_DISCOVERY" = "1" ]; then LAN_ARGS="--lan-discovery"; fi',
    "",
    'step "8/9 Starting the localhost 127.0.0.1:$PORT SSH listener"',
    "chmod +x ./scripts/elysium-local-sshd.sh 2>/dev/null || true",
    'sh ./scripts/elysium-local-sshd.sh --port "$PORT" --label "$LABEL" --authorized-keys "$DNIS_DIR/authorized_keys" --state-dir "$DNIS_DIR/sshd"',
    'mkdir -p "$SITE_DIR"',
    'if [ "${ELYSIUM_DNIS_NO_SITE_DAEMON:-0}" = "1" ]; then',
    '  echo "DNIS site daemon startup skipped (ELYSIUM_DNIS_NO_SITE_DAEMON=1)."',
    'elif node -e "const n=require(\'net\');const s=n.connect(Number(process.argv[1]),\'127.0.0.1\',()=>{s.end();process.exit(0)});s.on(\'error\',()=>process.exit(1));setTimeout(()=>process.exit(1),500);" "$GATEWAY_PORT" 2>/dev/null; then',
    '  echo "DNIS site daemon is already listening on 127.0.0.1:$GATEWAY_PORT."',
    "else",
    '  nohup node "$REPO_DIR/dist/cli/dnis-termux.js" serve --label "$LABEL" --distributed-id "$DISTRIBUTED_ID" --site-dir "$SITE_DIR" --state-dir "$DNIS_DIR" --gateway-port "$GATEWAY_PORT" --peer-port "$PEER_PORT" --ceremony-keys "$DNIS_DIR/ceremony-keypair.json" $PEER_ARGS $LAN_ARGS > "$DNIS_DIR/site-daemon.log" 2>&1 </dev/null &',
    '  echo $! > "$DNIS_DIR/site-daemon.pid"',
    '  echo "Started DNIS site daemon (PID $(cat "$DNIS_DIR/site-daemon.pid")) on http://127.0.0.1:$GATEWAY_PORT/dnis/$DISTRIBUTED_ID/"',
    "fi",
    "",
    'step "9/9 Ready"',
    'echo "Local DNIS Site Gateway: http://127.0.0.1:$GATEWAY_PORT/dnis/$DISTRIBUTED_ID/"',
    'echo "Inside the SSH shell, install your Linux flavor with:"',
    `echo "    cd ~/elysiumx2-dnis-container && ./scripts/elysium-install.sh ${n.flavor} nginx none"`,
    'echo "Reconnect later with:"',
    'echo "    ssh -F ~/.ssh/config.d/elysium-$LABEL.conf elysium-$LABEL"',
    'if [ "${ELYSIUM_DNIS_NO_CONNECT:-0}" = "1" ]; then',
    '  echo "Auto-connect skipped (ELYSIUM_DNIS_NO_CONNECT=1)."',
    'elif [ -r /dev/tty ] && ( : < /dev/tty ) 2>/dev/null; then',
    '  echo "Connecting to elysium-$LABEL ..."',
    '  ssh -F "$CONF" "elysium-$LABEL" < /dev/tty',
    "else",
    '  ssh -F "$CONF" "elysium-$LABEL"',
    "fi",
    ""
  ];
  return lines.join("\n");
}

function psHere(varName: string, body: string): string[] {
  const bodyLines = body.replace(/\n$/, "").split("\n");
  if (bodyLines.some((line) => /^'@/.test(line))) throw new Error("Content contains a reserved PowerShell marker");
  return [`$${varName} = @'`, ...bodyLines, "'@"];
}

function psScript(n: Normalized): string {
  const lines: string[] = [
    "# ============================================================================",
    "# ElysiumX2 DNIS - Wizard Complete Script (Windows PowerShell)",
    `# Distributed ID: ${n.distributedId}`,
    "# The ElysiumX2 browser only PREPARED the DNIS identity, SSH keys and container",
    "# parameters. This script is what actually checks/installs dependencies, places the",
    "# keys, clones and builds the DNIS container repository, writes the parameters,",
    `# starts the localhost 127.0.0.1:${n.port} SSH listener and connects.`,
    "# Re-running it is safe: existing keys/config are kept and the repository is updated.",
    "#",
    "# SECURITY WARNING: This script auto-installs your private and public SSH key pair.",
    "# Before copying and pasting, please go offline (or use the Export button instead of",
    "# the clipboard), and immediately clear your clipboard cache after pasting into your terminal.",
    "# Also clear your Windows clipboard history (Win+V > Clear all).",
    "# ============================================================================",
    '$ErrorActionPreference = "Stop"',
    "",
    `$Label         = "${n.label}"`,
    `$DistributedId = "${n.distributedId}"`,
    `$Port          = ${n.port}`,
    `$GatewayPort   = if ($env:DNIS_GATEWAY_PORT) { [int]$env:DNIS_GATEWAY_PORT } else { ${n.gatewayPort} }`,
    `$PeerPort      = if ($env:DNIS_PEER_PORT) { [int]$env:DNIS_PEER_PORT } else { ${n.peerPort} }`,
    `$RepoUrl = "${n.repoUrl}"`,
    '$RepoDir = Join-Path $HOME "elysiumx2-dnis-container"',
    '$DnisDir = Join-Path $HOME ".elysiumx2-dnis\\$Label"',
    '$SiteDir = Join-Path $DnisDir "www"',
    '$SshDir  = Join-Path $HOME ".ssh"',
    '$Key     = Join-Path $SshDir "elysium_$($Label)_ed25519"',
    '$Pub     = "$Key.pub"',
    '$Conf    = Join-Path $SshDir "config.d\\elysium-$Label.conf"',
    "$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)",
    "",
    'function Step([string]$Text) { Write-Host ""; Write-Host "==> $Text" -ForegroundColor Cyan }',
    "function Write-UnixFile([string]$Path, [string]$Text) {",
    '  $normalized = ($Text -replace "`r`n", "`n")',
    '  if (-not $normalized.EndsWith("`n")) { $normalized += "`n" }',
    "  [System.IO.File]::WriteAllText($Path, $normalized, $Utf8NoBom)",
    "}",
    "function Protect-KeyFile([string]$Path) {",
    "  # OpenSSH refuses private keys readable by other accounts.",
    "  & icacls $Path /inheritance:r | Out-Null",
    '  & icacls $Path /grant:r "$($env:USERNAME):R" | Out-Null',
    '  foreach ($other in @("BUILTIN\\Users", "NT AUTHORITY\\Authenticated Users", "Everyone")) {',
    "    & icacls $Path /remove:g $other 2>$null | Out-Null",
    "  }",
    "}",
    "function Test-Port([int]$P) {",
    '  try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect("127.0.0.1", $P); $c.Close(); return $true } catch { return $false }',
    "}",
    "",
    'Step "1/9 Checking Windows dependencies (git, node, ssh)"',
    "$missing = @()",
    'foreach ($tool in @("git", "node", "npm", "ssh")) { if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { $missing += $tool } }',
    "if ($missing.Count -gt 0) {",
    '  Write-Host ("Missing: " + ($missing -join ", ")) -ForegroundColor Yellow',
    "  if (Get-Command winget -ErrorAction SilentlyContinue) {",
    '    if ($missing -contains "git") { winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements }',
    '    if (($missing -contains "node") -or ($missing -contains "npm")) { winget install --id OpenJS.NodeJS.LTS -e --accept-source-agreements --accept-package-agreements }',
    '    if ($missing -contains "ssh") { Write-Host "Install the OpenSSH Client: Settings > Apps > Optional features > Add OpenSSH Client." }',
    '    $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")',
    "  } else {",
    '    Write-Host "Install Git (https://git-scm.com), Node.js LTS (https://nodejs.org) and the Windows OpenSSH Client, then re-run this script."',
    "  }",
    '  foreach ($tool in @("git", "node", "npm")) { if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool is required. Install it and re-run this script." } }',
    "}",
    "",
    'Step "2/9 Creating $SshDir and $SshDir\\config.d"',
    'New-Item -ItemType Directory -Force -Path (Join-Path $SshDir "config.d"), $DnisDir | Out-Null',
    "",
    'Step "3/9 Writing the private key to $Key (icacls: only $env:USERNAME can read)"',
    ...psHere("Priv", n.privateKeyPem),
    "Write-UnixFile $Key $Priv",
    "Protect-KeyFile $Key",
    "# Best-effort clipboard wipe: the pasted script contained your private key.",
    "try { Set-Clipboard -Value '' } catch { }",
    "try { Set-Clipboard -Value $null } catch { }",
    'Write-Host "Clipboard cleared (best effort). Please also clear your Windows clipboard history (Win+V > Clear all)."',
    "Remove-Variable Priv -ErrorAction SilentlyContinue",
    "",
    'Step "4/9 Writing the public key to $Pub and the container authorized_keys"',
    ...psHere("PubKey", n.publicKey + "\n"),
    "Write-UnixFile $Pub $PubKey",
    '$AuthKeys = Join-Path $DnisDir "authorized_keys"',
    '$pubBody = ($PubKey.Trim() -split "\\s+")[1]',
    "$existing = if (Test-Path $AuthKeys) { @(Get-Content $AuthKeys) } else { @() }",
    'if (-not ($existing | Where-Object { ($_ -split "\\s+") -contains $pubBody })) {',
    '  $lines = @($existing | Where-Object { $_ -ne "" }) + @($PubKey.Trim())',
    '  Write-UnixFile $AuthKeys (($lines -join "`n") + "`n")',
    "}",
    "",
    'Step "5/9 Writing $Conf and ensuring ~/.ssh/config includes config.d/*.conf"',
    ...psHere("ConfText", n.sshConfigSnippet),
    "$localUser = $env:USERNAME",
    '$ConfText = (($ConfText -replace "`r`n", "`n") -split "`n" | ForEach-Object { if ($_ -match "^\\s*User\\s+") { "  User $localUser" } else { $_ } }) -join "`n"',
    "Write-UnixFile $Conf $ConfText",
    '$MainConf = Join-Path $SshDir "config"',
    '$mainText = if (Test-Path $MainConf) { [System.IO.File]::ReadAllText($MainConf) } else { "" }',
    'if ($mainText -notmatch "(?m)^\\s*Include\\s+config\\.d/\\*\\.conf") {',
    '  Write-UnixFile $MainConf ("Include config.d/*.conf`n" + $mainText)',
    "}",
    "",
    'Step "6/9 Cloning or updating the DNIS container repository in $RepoDir and building it"',
    'if (Test-Path (Join-Path $RepoDir ".git")) {',
    "  git -C $RepoDir pull --ff-only",
    '  if ($LASTEXITCODE -ne 0) { Write-Host "Could not update the repository (continuing with the existing copy)." -ForegroundColor Yellow }',
    "} else {",
    "  git clone $RepoUrl $RepoDir",
    '  if ($LASTEXITCODE -ne 0) { throw "git clone failed" }',
    "}",
    "Push-Location $RepoDir",
    "try {",
    "  npm install",
    '  if ($LASTEXITCODE -ne 0) { throw "npm install failed" }',
    "  npm run build",
    '  if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }',
    "",
    '  Step "7/9 Writing the browser-prepared container parameters to $DnisDir\\container-params.json"',
    ...psHere("Params", containerParamsJson(n)),
    '  Write-UnixFile (Join-Path $DnisDir "container-params.json") $Params',
    ...(n.ceremonyBundleJson
      ? [
          ...psHere("CerBundle", n.ceremonyBundleJson),
          '  Write-UnixFile (Join-Path $DnisDir "ceremony-bundle-input.json") $CerBundle'
        ]
      : []),
    ...psHere("CerProv", CEREMONY_PROVISION_JS),
    '  Write-UnixFile (Join-Path $DnisDir "provision-ceremony.mjs") $CerProv',
    '  $cerOut = & node (Join-Path $DnisDir "provision-ceremony.mjs") $RepoDir $DnisDir $Label $DistributedId (Join-Path $DnisDir "ceremony-bundle-input.json")',
    '  if ($LASTEXITCODE -ne 0) { throw "Ceremony identity provisioning failed" }',
    '  $cerOut | ForEach-Object { Write-Host $_ }',
    '  $eff = $cerOut | Where-Object { $_ -like "DNIS_EFFECTIVE_ID=*" } | Select-Object -Last 1',
    '  if ($eff) { $DistributedId = $eff.Substring("DNIS_EFFECTIVE_ID=".Length).Trim() }',
    '  Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $DnisDir "ceremony-bundle-input.json")',
    `  if (-not $env:DNIS_PEERS) { $env:DNIS_PEERS = "${n.peers.join(",")}" }`,
    `  if (-not $env:DNIS_LAN_DISCOVERY) { $env:DNIS_LAN_DISCOVERY = "${n.lanDiscovery ? "1" : "0"}" }`,
    "",
    '  Step "8/9 Starting the localhost 127.0.0.1:$Port SSH listener"',
    '  $sshdScript = Join-Path $RepoDir "scripts\\elysium-local-sshd.sh"',
    "  $bash = $null",
    '  $candidates = @()',
    '  if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles "Git\\bin\\bash.exe"); $candidates += (Join-Path $env:ProgramFiles "Git\\usr\\bin\\bash.exe") }',
    '  $pfx86 = ${env:ProgramFiles(x86)}',
    '  if ($pfx86) { $candidates += (Join-Path $pfx86 "Git\\bin\\bash.exe") }',
    "  foreach ($candidate in $candidates) { if ($candidate -and (Test-Path $candidate)) { $bash = $candidate; break } }",
    "  if (-not $bash) {",
    "    $gitCmd = Get-Command git -ErrorAction SilentlyContinue",
    '    if ($gitCmd) { $guess = Join-Path (Split-Path (Split-Path $gitCmd.Source)) "bin\\bash.exe"; if (Test-Path $guess) { $bash = $guess } }',
    "  }",
    "  $useWsl = $false",
    "  if (-not $bash -and (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {",
    "    & wsl.exe --status *> $null",
    "    if ($LASTEXITCODE -eq 0) { $useWsl = $true }",
    "  }",
    '  $shArgs = @("--port", "$Port", "--label", $Label)',
    "  if ($bash) {",
    '    & $bash ($sshdScript -replace "\\\\", "/") @shArgs',
    "  } elseif ($useWsl) {",
    '    Write-Host "Git Bash not found; using WSL2 to run the localhost SSH listener."',
    '    $wslScript = (& wsl.exe wslpath -a ($sshdScript -replace "\\\\", "/")) | Select-Object -First 1',
    '    & wsl.exe sh "$wslScript" @shArgs',
    "  } else {",
    '    Write-Host "Neither Git Bash nor WSL2 was found. Install Git for Windows (https://git-scm.com) or run: wsl --install" -ForegroundColor Yellow',
    '    Write-Host "Then re-run this script, or use the WSL2 Bash version of the Wizard Complete Script."',
    "  }",
    "  $tries = 0",
    "  while (-not (Test-Port $Port) -and $tries -lt 20) { Start-Sleep -Milliseconds 500; $tries++ }",
    '  if (Test-Port $Port) { Write-Host "READY: 127.0.0.1:$Port is accepting connections." -ForegroundColor Green }',
    '  else { Write-Host "127.0.0.1:$Port is not listening yet. Start it with Git Bash: sh scripts/elysium-local-sshd.sh --port $Port --label $Label" -ForegroundColor Yellow }',
    '  New-Item -ItemType Directory -Force -Path $SiteDir | Out-Null',
    '  if ($env:ELYSIUM_DNIS_NO_SITE_DAEMON -eq "1") {',
    '    Write-Host "DNIS site daemon startup skipped (ELYSIUM_DNIS_NO_SITE_DAEMON=1)."',
    '  } elseif (Test-Port $GatewayPort) {',
    '    Write-Host "DNIS site daemon is already listening on 127.0.0.1:$GatewayPort." -ForegroundColor Green',
    '  } else {',
    '    $daemonEntry = Join-Path $RepoDir "dist\cli\dnis-termux.js"',
    '    $PeerArgs = @()',
    '    foreach ($p in ($env:DNIS_PEERS -split ",")) { if ($p.Trim()) { $PeerArgs += @("--peer", $p.Trim()) } }',
    '    $LanArgs = @()',
    '    if ($env:DNIS_LAN_DISCOVERY -eq "1") { $LanArgs = @("--lan-discovery") }',
    '    $daemonProc = Start-Process -FilePath "node" -WindowStyle Hidden -PassThru -ArgumentList @($daemonEntry, "serve", "--label", $Label, "--distributed-id", $DistributedId, "--site-dir", $SiteDir, "--state-dir", $DnisDir, "--gateway-port", "$GatewayPort", "--peer-port", "$PeerPort", "--ceremony-keys", (Join-Path $DnisDir "ceremony-keypair.json")) + @($PeerArgs) + @($LanArgs)',
    '    Set-Content -Path (Join-Path $DnisDir "site-daemon.pid") -Value $daemonProc.Id',
    '    Write-Host "Started DNIS site daemon (PID $($daemonProc.Id)) on http://127.0.0.1:$GatewayPort/dnis/$DistributedId/" -ForegroundColor Green',
    '  }',
    "} finally {",
    "  Pop-Location",
    "}",
    "",
    'Step "9/9 Ready"',
    'Write-Host "Local DNIS Site Gateway: http://127.0.0.1:$GatewayPort/dnis/$DistributedId/"',
    'Write-Host "Inside the SSH shell, install your Linux flavor with:"',
    `Write-Host "    cd ~/elysiumx2-dnis-container && ./scripts/elysium-install.sh ${n.flavor} nginx none"`,
    'Write-Host "Reconnect later with:"',
    'Write-Host "    ssh -F `"$Conf`" elysium-$Label"',
    'if ($env:ELYSIUM_DNIS_NO_CONNECT -eq "1") {',
    '  Write-Host "Auto-connect skipped (ELYSIUM_DNIS_NO_CONNECT=1)."',
    "} elseif (Test-Port $Port) {",
    '  Write-Host "Connecting to elysium-$Label ..."',
    '  ssh -F $Conf "elysium-$Label"',
    "}",
    ""
  ];
  return lines.join("\n");
}

export const CLIPBOARD_SECURITY_WARNING =
  "Security Warning: This script auto-installs your private and public SSH key pair. Before copying and pasting, please go offline (or use the Export button instead of the clipboard), and immediately clear your clipboard cache after pasting into your terminal.";

export const CLIPBOARD_HISTORY_REMINDER =
  "Also clear your keyboard / operating-system clipboard history (for example Windows clipboard history Win+V, Android/Gboard clipboard, or any clipboard manager).";


function buildManualInstructions(platform: WizardPlatform): { installScriptUrl: string; manualInstructions: string[] } {
  const isPs = platform === "windows-ps";
  const installScriptUrl = isPs
    ? "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-container/main/scripts/install.ps1"
    : "https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-container/main/scripts/install.sh";
  switch (platform) {
    case "termux":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open Termux (from F-Droid).",
          "2. Run: nano install.sh",
          "3. Paste this script, press Ctrl+O, Enter, then Ctrl+X to save.",
          "4. Run: sh install.sh (or: bash install.sh)",
          "5. Return to ElysiumX² and press Confirm Daemon."
        ]
      };
    case "ish":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open iSH Shell (Alpine).",
          "2. Run: vi install.sh (no bash installation is required)",
          "3. Paste this script and save (:wq).",
          "4. Run: sh install.sh (or: bash install.sh)",
          "5. Return to ElysiumX² and press Confirm Daemon."
        ]
      };
    case "macos":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open Terminal.",
          "2. Save this script as install.sh (or run: nano install.sh, paste, Ctrl+O, Enter, Ctrl+X).",
          "3. Run: sh install.sh (or: bash install.sh)",
          "4. Return to ElysiumX² and press Confirm Daemon."
        ]
      };
    case "windows-ps":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open Windows PowerShell.",
          "2. Save this script as install.ps1.",
          "3. Run: powershell -ExecutionPolicy Bypass -File .\\install.ps1",
          "4. Return to ElysiumX² and press Confirm Daemon."
        ]
      };
    case "windows-wsl":
      return {
        installScriptUrl,
        manualInstructions: [
          "1. Open WSL2 Bash.",
          "2. Run: nano install.sh, paste this script, press Ctrl+O, Enter, Ctrl+X.",
          "3. Run: sh install.sh (or: bash install.sh)",
          "4. Return to ElysiumX² and press Confirm Daemon."
        ]
      };
  }
}

export function generateWizardCompleteScript(params: WizardCompleteScriptParams): WizardCompleteScriptResult {
  const n = normalize(params);
  const info = PLATFORM_INFO[n.platform];
  const script = n.platform === "windows-ps" ? psScript(n) : unixScript(n);
  return {
    platform: n.platform,
    filename: info.filename(n.label),
    platformLabel: info.platformLabel,
    shellName: info.shellName,
    scriptExtension: info.ext,
    script,
    label: n.label,
    port: n.port,
    keyPlacementGuide: buildKeyPlacementGuide(n.label, n.platform),
    preparationNotice: PREPARATION_NOTICE,
    securityWarning: CLIPBOARD_SECURITY_WARNING,
    clipboardHistoryReminder: CLIPBOARD_HISTORY_REMINDER,
    ...buildManualInstructions(n.platform)
  };
}

export function generateAllWizardCompleteScripts(
  params: Omit<WizardCompleteScriptParams, "platform">
): Record<WizardPlatform, WizardCompleteScriptResult> {
  const out = {} as Record<WizardPlatform, WizardCompleteScriptResult>;
  for (const platform of WIZARD_PLATFORMS) out[platform] = generateWizardCompleteScript({ ...params, platform });
  return out;
}
