import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EventEmitter } from "node:events";
import { spawnSync } from "node:child_process";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, spawn: vi.fn() };
});
import { spawn } from "node:child_process";
import { DesktopDaemonRunner, generateIrcInstallPs1, generateIrcInstallSh, type DaemonServiceKind } from "../src/main/dnis-daemon-runner.js";

let home: string;
let runner: DesktopDaemonRunner;

function fixture(relative: string, content = ""): string {
  const file = path.join(home, ...relative.split("/"));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  return file;
}
const q = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
const calls = () => vi.mocked(spawn).mock.calls;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-installed-daemon-"));
  vi.stubEnv("HOME", home);
  vi.stubEnv("USERPROFILE", home);
  expect(os.homedir()).toBe(home);
  vi.mocked(spawn).mockReset();
  vi.mocked(spawn).mockImplementation(() => {
    const child = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), unref: vi.fn(), kill: vi.fn() });
    return child as unknown as ReturnType<typeof spawn>;
  });
  runner = new DesktopDaemonRunner();
  vi.spyOn(runner, "confirmDaemon").mockImplementation(async (service) => ({
    ok: false, service, port: service === "irc" ? 17780 : 17777, statusCode: 0, checkedAt: Date.now(),
  }));
});

afterEach(() => {
  if (runner) runner.dispose();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
});

describe("installed daemon discovery", () => {
  for (const service of ["dnis", "irc"] as DaemonServiceKind[]) {
    const label = service === "dnis" ? "mynode" : "myirc";
    it("starts the installed " + service + " daemon without running the installer", async () => {
      const root = service === "dnis" ? ".elysiumx2-dnis" : ".elysiumx2-dnis-irc-container";
      const repo = path.join(home, root, "repo");
      const entry = fixture(service === "dnis"
        ? root + "/repo/dist/cli/dnis-serve.js"
        : root + "/repo/web/src/cli.js");
      const data = service === "dnis"
        ? path.join(home, root, label)
        : path.join(home, root, label, "busybox-root");
      fs.mkdirSync(data, { recursive: true });

      const result = await runner.startDaemon(service, { label });
      expect(result.state).toBe("starting");
      expect(calls()).toHaveLength(1);
      const [command, args, options] = calls()[0]!;
      expect(command).toBe(process.execPath);
      expect(options).toMatchObject({ cwd: repo, env: { ELECTRON_RUN_AS_NODE: "1", DNIS_LABEL: label } });
      expect(args).toEqual(service === "dnis"
        ? [entry, "--label", label, "--state-dir", data, "--site-dir", path.join(data, "site"),
           "--gateway-port", "17777", "--peer-port", "17778"]
        : [entry, "--host", "127.0.0.1", "--port", "17780", "--label", label,
           "--data-dir", path.join(data, "data"), "--keys-dir", path.join(data, "keys"),
           "--router-url", "http://127.0.0.1:17777"]);
      expect(result.logs.join("\n")).not.toContain("Running automatic installer");
    });
  }

  it("preserves the launch settings saved by the POSIX installers", async () => {
    const dnis = fixture(".elysiumx2-dnis/repo/dist/cli/dnis-serve.js");
    const data = path.join(home, ".elysiumx2-dnis", "alice");
    const site = path.join(home, "alice's site");
    const dnisArgs = ["--label", "alice", "--state-dir", data, "--site-dir", site,
      "--gateway-port", "17777", "--peer-port", "17778", "--distributed-id", "alice.123456789abcde",
      "--zk-discoverable", "--peer", "http://127.0.0.1:20000"];
    fixture(".elysiumx2-dnis/alice/run-daemon.sh", [
      "#!/bin/sh", "set -eu", "export DNIS_STATE_DIR=" + q(data), "export DNIS_CONTAINER_VISIBILITY="+q("private"),
      "exec " + [q(process.execPath), q(dnis), ...dnisArgs.map(a => a.startsWith("--") ? a : q(a))].join(" "), "",
    ].join("\n"));

    const irc = fixture(".elysiumx2-dnis-irc-container/repo/web/src/cli.js");
    const ircData = path.join(home, ".elysiumx2-dnis-irc-container", "elysium-hub", "busybox-root");
    const ircArgs = ["--host", "127.0.0.1", "--port", "17780", "--label", "elysium-hub",
      "--data-dir", path.join(ircData, "data"), "--keys-dir", path.join(ircData, "keys"),
      "--router-url", "http://127.0.0.1:17777"];
    fixture(".elysiumx2-dnis-irc-container/elysium-hub/busybox-root/run-irc-daemon.sh", [
      "#!/bin/sh", "set -eu", "export DNIS_IRC_AUTO_RECOVERY='off'",
      "exec " + [q(process.execPath), q(irc), ...ircArgs.map(q)].join(" "), "",
    ].join("\n"));

    expect((await runner.startDaemon("dnis")).state).toBe("starting");
    expect((await runner.startDaemon("irc", { label: "myirc" })).state).toBe("starting");
    expect(calls()).toHaveLength(2);
    expect(calls()[0]![1]).toEqual([dnis, ...dnisArgs]);
    expect(calls()[0]![2]).toMatchObject({ env: { DNIS_CONTAINER_VISIBILITY: "private" } });
    expect(calls()[1]![1]).toEqual([irc, ...ircArgs]);
    expect(calls()[1]![2]).toMatchObject({ env: { DNIS_IRC_AUTO_RECOVERY: "off" } });
  });

  it("installs IRC through a POSIX shell when it is not installed", async () => {
    const script = generateIrcInstallSh({ label: "room1" });
    expect(script.split("\n")[0]).toBe("#!/bin/sh");
    expect(script).toContain("set -eu");
    expect(script).not.toContain("bash");
    expect(script).not.toContain("set -euo pipefail");

    const result = await runner.startDaemon("irc");
    expect(result.state).toBe("installing");
    expect(calls()).toHaveLength(1);
    const [command, args] = calls()[0]!;
    const files = args as string[];
    const file = files[files.length - 1]!;
    try {
      expect(fs.readFileSync(file, "utf8")).toBe(generateIrcInstallPs1OrSh());
      if (process.platform === "win32") {
        expect(command).toBe("powershell.exe");
      } else {
        expect(command).toBe("sh");
        expect(spawnSync("sh", ["-n", file]).status).toBe(0);
      }
    } finally {
      fs.rmSync(file, { force: true });
    }
  });

  for (const service of ["dnis", "irc"] as DaemonServiceKind[]) {
    it("reports a corrupt installed " + service + " configuration without reinstalling or affecting the other service", async () => {
      const dnis = fixture(".elysiumx2-dnis/repo/dist/cli/dnis-serve.js");
      const irc = fixture(".elysiumx2-dnis-irc-container/repo/web/src/cli.js");
      if (service === "dnis") {
        fixture(".elysiumx2-dnis/mynode/container-params.json", "{broken");
      } else {
        fixture(".elysiumx2-dnis-irc-container/myirc/busybox-root/run-irc-daemon.sh", "#!/bin/sh\nexec 'unterminated");
      }
      const broken = await runner.startDaemon(service);
      expect(broken.state).toBe("error");
      expect(broken.error).toBeTruthy();
      expect(calls()).toHaveLength(0);

      const other = service === "dnis" ? "irc" : "dnis";
      expect((await runner.startDaemon(other)).state).toBe("starting");
      expect(calls()).toHaveLength(1);
      expect((calls()[0]![1] as string[])[0]).toBe(other === "dnis" ? dnis : irc);
    });
  }

  it("refuses to guess between multiple installed containers", async () => {
    fixture(".elysiumx2-dnis-irc-container/repo/web/src/cli.js");
    for (const label of ["alpha", "beta"]) {
      fs.mkdirSync(path.join(home, ".elysiumx2-dnis-irc-container", label, "busybox-root"), { recursive: true });
    }
    const ambiguous = await runner.startDaemon("irc", { label: "myirc" });
    expect(ambiguous.state).toBe("error");
    expect(ambiguous.error).toContain("alpha, beta");
    expect(calls()).toHaveLength(0);
    expect((await runner.startDaemon("irc", { label: "beta" })).state).toBe("starting");
    expect(calls()[0]![1]).toContain("beta");
  });

  it("reports daemon process failures without reinstalling", async () => {
    fixture(".elysiumx2-dnis/repo/dist/cli/dnis-serve.js");
    expect((await runner.startDaemon("dnis")).state).toBe("starting");
    const child = vi.mocked(spawn).mock.results[0]!.value as unknown as EventEmitter;
    child.emit("error", new Error("spawn failed"));
    expect(runner.getSnapshot("dnis")).toMatchObject({ state: "error", error: "Failed to start daemon: spawn failed" });

    expect((await runner.startDaemon("dnis")).state).toBe("starting");
    const second = vi.mocked(spawn).mock.results[1]!.value as unknown as EventEmitter;
    second.emit("exit", 7);
    expect(runner.getSnapshot("dnis").state).toBe("error");
    expect(runner.getSnapshot("dnis").error).toContain("Daemon exited with code 7");
    expect(calls()).toHaveLength(2);
    expect(runner.getSnapshot("dnis").logs.join("\n")).not.toContain("Running automatic installer");
  });

  it("ignores directories at installer entry paths and cleans up a failed installer process", async () => {
    fs.mkdirSync(path.join(home, ".elysiumx2-dnis", "repo", "dist", "cli", "dnis-serve.js"), { recursive: true });
    const result = await runner.startDaemon("dnis");
    expect(result.state).toBe("installing");
    const args = calls()[0]![1] as string[];
    const file = args[args.length - 1]!;
    expect(fs.statSync(file).isFile()).toBe(true);
    const child = vi.mocked(spawn).mock.results[0]!.value as unknown as EventEmitter;
    child.emit("error", new Error("shell missing"));
    expect(fs.existsSync(file)).toBe(false);
    expect(runner.getSnapshot("dnis").state).toBe("error");
  });

  it.skipIf(process.platform === "win32")("runs the generated IRC wrapper under sh and stops if downloading fails", () => {
    const bin = path.join(home, "bin");
    fs.mkdirSync(bin);
    const marker = path.join(home, "installer-args");
    const curl = path.join(bin, "curl");
    const wrapper = path.join(home, "wrapper.sh");
    fs.writeFileSync(wrapper, generateIrcInstallSh({ label: "room1" }));
    fs.writeFileSync(curl, "#!/bin/sh\nexit 22\n", { mode: 0o755 });
    const env = { ...process.env, PATH: bin + ":/usr/bin:/bin", TMPDIR: home };
    const failed = spawnSync("/bin/sh", [wrapper], { env, encoding: "utf8" });
    expect(failed.status).toBe(22);
    expect(fs.readdirSync(home).filter(n => n.startsWith("elysium-irc-install."))).toEqual([]);

    const installer = "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + q(marker) + "\n";
    // The downloaded script is written by the fake downloader to the -o destination.
    fs.writeFileSync(path.join(home, "downloaded.sh"), installer);
    fs.writeFileSync(curl,
      "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n if [ \"$1\" = -o ]; then cp " + q(path.join(home, "downloaded.sh")) + " \"$2\"; exit 0; fi\n shift\ndone\nexit 1\n",
      { mode: 0o755 });
    const success = spawnSync("/bin/sh", [wrapper], { env, encoding: "utf8" });
    expect(success.status, success.stderr).toBe(0);
    expect(fs.readFileSync(marker, "utf8")).toContain("--label");
    expect(fs.readFileSync(marker, "utf8")).toContain("room1");
  });

});

function generateIrcInstallPs1OrSh(): string {
  return process.platform === "win32" ? generateIrcInstallPs1({ label: "myirc" }) : generateIrcInstallSh({ label: "myirc" });
}
