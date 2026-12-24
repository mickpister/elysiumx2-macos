import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLIPBOARD_SECURITY_WARNING,
  generateAllWizardCompleteScripts,
  generateWizardCompleteScript,
  WIZARD_PLATFORMS,
} from "../src/onboarding/wizard-script.js";

const keys = generateKeyPairSync("ed25519");
const base = {
  label: "mickpister",
  distributedId: "mickpister.2uKQy2HDNWPstf",
  port: 2222,
  flavor: "alpine",
  privateKeyPem: keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  publicKeyOpenSsh: keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
};

describe("Wizard Complete Script generator (vendored)", () => {
  it("covers all five platforms with valid shell syntax and the security warning", () => {
    const all = generateAllWizardCompleteScripts(base);
    const dir = mkdtempSync(join(tmpdir(), "dnis-wiz-"));
    try {
      for (const p of WIZARD_PLATFORMS) {
        const r = all[p];
        expect(r.securityWarning).toBe(CLIPBOARD_SECURITY_WARNING);
        expect(r.script).toContain("SECURITY WARNING");
        expect(r.script).toContain("elysium-local-sshd.sh");
        expect(r.script).toContain("container-params.json");
        expect(r.script).not.toMatch(/onion/i);
        if (r.scriptExtension === ".sh") {
          const f = join(dir, r.filename);
          writeFileSync(f, r.script);
          expect(spawnSync("sh", ["-n", f]).status).toBe(0);
          expect(spawnSync("bash", ["-n", f]).status).toBe(0);
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    expect(all.termux.filename).toBe("elysium-termux-setup-mickpister.sh");
    expect(all.ish.filename).toBe("elysium-ish-setup-mickpister.sh");
    expect(all.macos.filename).toBe("elysium-macos-setup-mickpister.sh");
    expect(all["windows-ps"].filename).toBe("elysium-windows-setup-mickpister.ps1");
    expect(all["windows-wsl"].filename).toBe("elysium-wsl-setup-mickpister.sh");
    expect(all.termux.script).toContain('termux-clipboard-set ""');
    expect(all.macos.script).toContain("pbcopy < /dev/null");
    expect(all["windows-ps"].script).toContain("Set-Clipboard");
  });

  it("writes OpenSSH public keys from the onboarding SPKI PEM", () => {
    const s = generateWizardCompleteScript({ ...base, platform: "termux" }).script;
    expect(s).toContain("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5");
    expect(s).not.toContain("BEGIN PUBLIC KEY");
  });
});
