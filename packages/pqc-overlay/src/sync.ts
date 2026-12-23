export type SyncState = "INIT" | "ACTIVE" | "DROP_DETECTED" | "RESYNC" | "FAIL_CLOSED";

export interface SyncSnapshot {
  state: SyncState;
  nTx: number;
  nRx: number;
  window: number;
  dropStartedAt: number | null;
  diskWritesHeld: boolean;
}

export class SyncMachine {
  state: SyncState = "INIT";
  nTx = 0;
  nRx = 0;
  readonly window: number;
  readonly tMaxMs: number;
  dropStartedAt: number | null = null;
  diskWritesHeld = false;
  failReason: string | null = null;

  constructor(window = 64, tMaxMs = 15_000) {
    this.window = window;
    this.tMaxMs = tMaxMs;
  }

  snapshot(): SyncSnapshot {
    return {
      state: this.state,
      nTx: this.nTx,
      nRx: this.nRx,
      window: this.window,
      dropStartedAt: this.dropStartedAt,
      diskWritesHeld: this.diskWritesHeld,
    };
  }

  handshakeOk(): void {
    this.assertOpen();
    if (this.state !== "INIT") throw new Error("handshake is only valid from INIT");
    this.nTx = 0;
    this.nRx = 0;
    this.state = "ACTIVE";
  }

  nextTx(): number {
    this.assertOpen();
    if (this.state !== "ACTIVE") throw new Error("cannot send outside ACTIVE");
    this.nTx += 1;
    return this.nTx;
  }

  /** Accept(n_i) iff n_i > n_rx and n_i <= n_rx + W and the AEAD tag verified. */
  accept(n: number, tagValid: boolean, now = Date.now()): "accepted" | "drop" | "fail" {
    if (this.state === "FAIL_CLOSED") return "fail";
    if (!tagValid) {
      this.failClosed("invalid MAC");
      return "fail";
    }
    if (n <= this.nRx) {
      this.failClosed("replay");
      return "fail";
    }
    if (this.state === "DROP_DETECTED") this.tick(now);
    if (this.snapshot().state === "FAIL_CLOSED") return "fail";
    if (n > this.nRx + this.window) {
      this.detectDrop(now);
      return "drop";
    }
    if (this.state === "INIT") {
      this.failClosed("envelope before handshake");
      return "fail";
    }
    this.nRx = n;
    this.state = "ACTIVE";
    this.dropStartedAt = null;
    this.diskWritesHeld = false;
    return "accepted";
  }

  detectDrop(now = Date.now()): void {
    this.assertOpen();
    this.state = "DROP_DETECTED";
    this.diskWritesHeld = true;
    if (this.dropStartedAt == null) this.dropStartedAt = now;
  }

  linkRestored(now = Date.now()): void {
    this.assertOpen();
    this.tick(now);
    if (this.state === "FAIL_CLOSED") return;
    if (this.state !== "DROP_DETECTED") throw new Error("link restore is only valid from DROP_DETECTED");
    this.state = "RESYNC";
  }

  resync(nLast: number, macValid: boolean, now = Date.now()): boolean {
    this.assertOpen();
    this.tick(now);
    if (this.state === "FAIL_CLOSED") return false;
    if (this.state !== "RESYNC" && this.state !== "DROP_DETECTED") {
      this.failClosed("resync outside recovery");
      return false;
    }
    if (!macValid || nLast < this.nRx) {
      this.failClosed(!macValid ? "invalid MAC" : "replay");
      return false;
    }
    this.nRx = nLast;
    this.nTx = Math.max(this.nTx, nLast);
    this.state = "ACTIVE";
    this.dropStartedAt = null;
    this.diskWritesHeld = false;
    return true;
  }

  certMismatch(): void {
    this.failClosed("certificate mismatch");
  }

  tick(now = Date.now()): void {
    if (this.state === "FAIL_CLOSED") return;
    if ((this.state === "DROP_DETECTED" || this.state === "RESYNC") && this.dropStartedAt != null && now - this.dropStartedAt >= this.tMaxMs) {
      this.failClosed("timeout");
    }
  }

  failClosed(reason: string): void {
    this.state = "FAIL_CLOSED";
    this.failReason = reason;
    this.diskWritesHeld = true;
  }

  private assertOpen(): void {
    if (this.state === "FAIL_CLOSED") throw new Error("session is fail-closed");
  }
}
