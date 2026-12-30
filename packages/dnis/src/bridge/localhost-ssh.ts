import { createConnection } from "node:net";
import { normalizeDistributedId } from "../crypto/pch-magic.js";

export const SSH_BASE_PORT = 2222;
export const SSH_BIND_HOST = "127.0.0.1";

export interface LocalhostSshBinding {
  handle: string;
  distributedId: string;
  bindHost: "127.0.0.1";
  port: number;
  sshUser: string;
  identityFilePath: string;
  configFilePath: string;
  sshCommand: string;
  termuxProxyCommand: string;
  passwordAuthDisabled: true;
}

export interface ContainerNameCard {
  containerHandle: string;
  distributedId: string;
  icShortFingerprint: string;
  localhostEndpoint: string;
  sshCommand: string;
  termuxCommand: string;
  sshConfigSnippet: string;
  tierMb: 150 | 250 | 500;
  flavor: string;
}

/**
 * Localhost-only (127.0.0.1:2222, 2223, 2224...) key-only SSH multiplexer.
 * Never binds 0.0.0.0 or LAN interfaces; disables password authentication unconditionally.
 */
export class LocalhostSshMultiplexer {
  private nextPort = SSH_BASE_PORT;
  private readonly bindings = new Map<string, LocalhostSshBinding>();

  public allocateBinding(params: {
    handle: string;
    distributedId: string;
    sshUser?: string;
    homeDir?: string;
  }): LocalhostSshBinding {
    const cleanHandle = params.handle.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-");
    const canonicalId = normalizeDistributedId(params.distributedId);
    const existing = this.bindings.get(cleanHandle);
    if (existing) return existing;

    const port = this.nextPort++;
    const sshUser = params.sshUser ?? "elysium";
    const homeDir = params.homeDir ?? "~";
    const identityFilePath = `${homeDir}/.ssh/elysium_${cleanHandle}_ed25519`;
    const configFilePath = `${homeDir}/.ssh/config.d/elysium-${cleanHandle}.conf`;
    const sshCommand = `ssh -F ${configFilePath} elysium-${cleanHandle}`;
    const termuxProxyCommand = `dnis-termux proxy --id ${canonicalId} --port ${port}`;

    const binding: LocalhostSshBinding = {
      handle: cleanHandle,
      distributedId: canonicalId,
      bindHost: SSH_BIND_HOST,
      port,
      sshUser,
      identityFilePath,
      configFilePath,
      sshCommand,
      termuxProxyCommand,
      passwordAuthDisabled: true
    };
    this.bindings.set(cleanHandle, binding);
    return binding;
  }

  public renderSshConfig(binding: LocalhostSshBinding): string {
    return [
      `# ElysiumX² DNIS Localhost-Only SSH Binding for ${binding.distributedId}`,
      `Host elysium-${binding.handle}`,
      `  HostName ${binding.bindHost}`,
      `  Port ${binding.port}`,
      `  User ${binding.sshUser}`,
      `  IdentityFile ${binding.identityFilePath}`,
      `  IdentitiesOnly yes`,
      `  PasswordAuthentication no`,
      `  KbdInteractiveAuthentication no`,
      `  StrictHostKeyChecking accept-new`,
      `  ServerAliveInterval 20`,
      `  ServerAliveCountMax 3`,
      `  # Termux optional ProxyCommand: ${binding.termuxProxyCommand}`,
      ""
    ].join("\n");
  }

  public generateNameCard(params: {
    binding: LocalhostSshBinding;
    icFingerprintHex: string;
    tierMb: 150 | 250 | 500;
    flavor: string;
  }): ContainerNameCard {
    return {
      containerHandle: `elysium-${params.binding.handle}`,
      distributedId: params.binding.distributedId,
      icShortFingerprint: params.icFingerprintHex.slice(0, 16),
      localhostEndpoint: `${params.binding.bindHost}:${params.binding.port}`,
      sshCommand: params.binding.sshCommand,
      termuxCommand: `ssh -o ProxyCommand="${params.binding.termuxProxyCommand}" ${params.binding.sshUser}@${params.binding.distributedId}`,
      sshConfigSnippet: this.renderSshConfig(params.binding),
      tierMb: params.tierMb,
      flavor: params.flavor
    };
  }

  public listBindings(): LocalhostSshBinding[] {
    return [...this.bindings.values()];
  }
}

export interface LocalhostSshProbeResult {
  reachable: boolean;
  host: string;
  port: number;
  banner?: string;
  error?: string;
}

/** Real TCP probe against a localhost SSH/Dropbear listener (never simulated). */
export function probeLocalhostSsh(options: {
  host?: string;
  port?: number;
  timeoutMs?: number;
} = {}): Promise<LocalhostSshProbeResult> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 2222;
  const timeoutMs = options.timeoutMs ?? 2000;
  return new Promise((resolve) => {
    let settled = false;
    const sock = createConnection({ host, port });
    const done = (res: LocalhostSshProbeResult) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(res);
    };
    sock.setTimeout(timeoutMs, () => done({ reachable: false, host, port, error: "Connection timed out" }));
    sock.on("error", (err) => done({ reachable: false, host, port, error: err.message }));
    sock.on("connect", () => {
      // Wait briefly for SSH banner, or succeed on connect
      const t = setTimeout(() => done({ reachable: true, host, port }), 250);
      sock.once("data", (chunk) => {
        clearTimeout(t);
        done({ reachable: true, host, port, banner: chunk.toString("utf8").trim().slice(0, 128) });
      });
    });
  });
}
