/**
 * Persistent DNIS container store (PLAN-v2 §1b + CONTRACT-v2 Amendments 1 & 2).
 *
 * - Autosaves every assigned container outside cache/temp (<userData>/dnis-containers).
 * - Uses vendored @elysiumx2/dnis role-record & tombstone primitives directly.
 * - Auto-restarts assigned containers on browser reopen/reload with per-container isolation
 *   (a failing container never cascades to any other container).
 * - Delete Container requires a single-use root-cert challenge + explicit confirmation,
 *   stops only that container, removes its data/keys/role chain, and writes a signed
 *   tombstone pinned to the node's own issuer key.
 * - Reinstall / startup cleanup verifies tombstones against pinned issuer keys and removes
 *   any tombstoned leftovers while rejecting forged tombstones.
 */

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash, generateKeyPairSync } from "node:crypto";
import {
  GENESIS_ANCHOR_HEX,
  ZERO_DIGEST_HEX,
  computeContainerDeleteChallengeTranscript,
  computeRoleReformatChallengeTranscript,
  createContainerDeleteChallenge,
  createRoleReformatChallenge,
  createSignedContainerRoleRecord,
  deleteContainerWithTombstone,
  formatAlreadyAssignedMessage,
  generateHybridSigningKeyPair,
  loadAndVerifyContainerRole,
  loadContainerTombstone,
  parseElysiumAddress,
  reformatContainerRole,
  signHybrid,
  verifyContainerTombstone,
  writeContainerRoleAtomic,
  type ContainerDeleteChallenge,
  type ContainerMode,
  type ContainerRole,
  type ContainerRoleRecord,
  type ContainerTombstoneRecord,
  type ContainerVisibility,
  type HybridSigningKeyPair,
  type RoleReformatChallenge,
} from "@elysiumx2/dnis";

export type AutoRestartStatus = "running" | "stopped" | "failed" | "starting";

export interface PersistentContainerRecord {
  canonicalAddress: string;
  displayAddress: string;
  label: string;
  nodeId: string;
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  discoverable: boolean;
  stateDir: string;
  createdAt: number;
  updatedAt: number;
  issuerClassicalPublicKeyPem: string;
  issuerPqcPublicKeyHex: string;
  roleRecord: ContainerRoleRecord;
  autoRestartStatus: AutoRestartStatus;
  autoRestartError?: string;
  lastRestartAt?: number;
}

interface StoredContainerKeys {
  issuerKeyPair: HybridSigningKeyPair;
  ircRootEd25519PrivateKeyPem?: string;
  ircRootEd25519PublicKeyPem?: string;
}

interface StoreIndex {
  version: 1;
  containers: Record<string, PersistentContainerRecord>;
  tombstones: Record<string, {
    nodeAddress: string;
    stateDir: string;
    issuerClassicalPublicKeyPem: string;
    issuerPqcPublicKeyHex: string;
    tombstone: ContainerTombstoneRecord;
  }>;
}

export interface AutoRestartCallbacks {
  startContainer: (container: PersistentContainerRecord) => Promise<{ ok: boolean; error?: string }>;
  stopContainer?: (container: PersistentContainerRecord) => Promise<void>;
}

function safeDirSlug(canonicalAddress: string): string {
  // Preserve uniqueness for case-sensitive Base58 nodeId by appending a short SHA-256 suffix.
  const digest = createHash("sha256").update(canonicalAddress, "utf8").digest("hex").slice(0, 12);
  const safe = canonicalAddress.replace(/[^a-zA-Z0-9._-]/g, "_");
  return safe + "-" + digest;
}

function normalizeNodeAddress(raw: string): { canonicalAddress: string; displayAddress: string; label: string; nodeId: string } {
  const parsed = parseElysiumAddress(raw);
  if (parsed.kind !== "node") {
    throw new Error("Invalid Elysium node address: " + raw);
  }
  return {
    canonicalAddress: parsed.canonicalAddress,
    displayAddress: parsed.displayAddress,
    label: parsed.label,
    nodeId: parsed.nodeId,
  };
}

export class DnisContainersStore {
  private readonly rootDir: string;
  private readonly indexPath: string;
  private readonly pendingDeleteChallenges = new Map<string, ContainerDeleteChallenge>();
  private readonly pendingReformatChallenges = new Map<string, RoleReformatChallenge>();

  public constructor(rootDir: string) {
    this.rootDir = rootDir;
    this.indexPath = join(rootDir, "containers-index.json");
    mkdirSync(join(rootDir, "containers"), { recursive: true, mode: 0o700 });
  }

  public getRootDir(): string {
    return this.rootDir;
  }

  private readIndex(): StoreIndex {
    if (!existsSync(this.indexPath)) {
      return { version: 1, containers: {}, tombstones: {} };
    }
    try {
      const parsed = JSON.parse(readFileSync(this.indexPath, "utf8")) as Partial<StoreIndex>;
      return {
        version: 1,
        containers: parsed.containers && typeof parsed.containers === "object" ? parsed.containers : {},
        tombstones: parsed.tombstones && typeof parsed.tombstones === "object" ? parsed.tombstones : {},
      };
    } catch {
      return { version: 1, containers: {}, tombstones: {} };
    }
  }

  private writeIndex(index: StoreIndex): void {
    mkdirSync(this.rootDir, { recursive: true, mode: 0o700 });
    const tmp = this.indexPath + ".tmp." + process.pid + "." + Date.now();
    writeFileSync(tmp, JSON.stringify(index, null, 2) + "\n", { mode: 0o600 });
    // Atomic replace via renameSync
    const { renameSync } = require("node:fs") as typeof import("node:fs");
    renameSync(tmp, this.indexPath);
  }

  private keysPath(stateDir: string): string {
    return join(stateDir, "issuer-keys.json");
  }

  private readKeys(stateDir: string): StoredContainerKeys | null {
    const p = this.keysPath(stateDir);
    if (!existsSync(p)) return null;
    try {
      return JSON.parse(readFileSync(p, "utf8")) as StoredContainerKeys;
    } catch {
      return null;
    }
  }

  private writeKeys(stateDir: string, keys: StoredContainerKeys): void {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    writeFileSync(this.keysPath(stateDir), JSON.stringify(keys, null, 2) + "\n", { mode: 0o600 });
  }

  /** Lists all persistently saved assigned containers. */
  public listContainers(): PersistentContainerRecord[] {
    const idx = this.readIndex();
    return Object.values(idx.containers).sort((a, b) => a.createdAt - b.createdAt);
  }

  /** Lists all verified signed tombstones. */
  public listTombstones(): ContainerTombstoneRecord[] {
    const idx = this.readIndex();
    return Object.values(idx.tombstones).map((t) => t.tombstone);
  }

  /** Returns a single container record by canonical address (case-sensitive nodeId). */
  public getContainer(rawAddress: string): PersistentContainerRecord | null {
    let canonicalAddress = rawAddress;
    const parsed = parseElysiumAddress(rawAddress);
    if (parsed.kind === "node") canonicalAddress = parsed.canonicalAddress;
    const idx = this.readIndex();
    return idx.containers[canonicalAddress] ?? null;
  }

  /** Checks whether a node address has a valid verified tombstone pinned to its issuer key. */
  public isTombstoned(rawAddress: string): { tombstoned: boolean; tombstone?: ContainerTombstoneRecord; reason: string } {
    let canonicalAddress = rawAddress;
    const parsed = parseElysiumAddress(rawAddress);
    if (parsed.kind === "node") canonicalAddress = parsed.canonicalAddress;
    const idx = this.readIndex();
    const entry = idx.tombstones[canonicalAddress];
    if (!entry) return { tombstoned: false, reason: "No tombstone" };
    const check = verifyContainerTombstone(entry.tombstone, {
      nodeAddress: canonicalAddress,
      issuerClassicalPublicKeyPem: entry.issuerClassicalPublicKeyPem,
      issuerPqcPublicKeyHex: entry.issuerPqcPublicKeyHex,
      genesisAnchor: GENESIS_ANCHOR_HEX,
    });
    if (!check.valid) {
      return { tombstoned: false, reason: "Tombstone signature verification failed: " + check.reason };
    }
    return { tombstoned: true, tombstone: entry.tombstone, reason: check.reason };
  }

  /**
   * Auto-detects if a container already holds a cryptographically verified role record.
   * Returns the canonical "This container is cryptographically already assigned: ..." notice.
   */
  public detectAssignedContainer(rawAddress: string): {
    assigned: boolean;
    record?: ContainerRoleRecord;
    container?: PersistentContainerRecord;
    notice?: string;
  } {
    const container = this.getContainer(rawAddress);
    if (!container) return { assigned: false };
    const loaded = loadAndVerifyContainerRole(container.stateDir, {
      nodeAddress: container.canonicalAddress,
      issuerClassicalPublicKeyPem: container.issuerClassicalPublicKeyPem,
      issuerPqcPublicKeyHex: container.issuerPqcPublicKeyHex,
      genesisAnchor: GENESIS_ANCHOR_HEX,
    });
    if (!loaded.exists || !loaded.valid || !loaded.record) {
      return { assigned: false };
    }
    return {
      assigned: true,
      record: loaded.record,
      container,
      notice: formatAlreadyAssignedMessage(loaded.record),
    };
  }

  /**
   * First-time cryptographic role assignment & persistent autosave.
   * Refuses silently overwriting an already-assigned container (caller must use reformat flow)
   * and refuses reviving a tombstoned container.
   */
  public assignContainerRole(params: {
    address: string;
    role: ContainerRole;
    mode: ContainerMode;
    visibility: ContainerVisibility;
    discoverable?: boolean;
    ceremonyDigest?: string;
  }): PersistentContainerRecord {
    const addr = normalizeNodeAddress(params.address);
    const tomb = this.isTombstoned(addr.canonicalAddress);
    if (tomb.tombstoned) {
      throw new Error("Container " + addr.canonicalAddress + " was permanently deleted (signed tombstone present); create a new node identity instead.");
    }
    const existing = this.detectAssignedContainer(addr.canonicalAddress);
    if (existing.assigned && existing.notice) {
      throw new Error(existing.notice);
    }

    const stateDir = join(this.rootDir, "containers", safeDirSlug(addr.canonicalAddress));
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });

    const issuerKeyPair = generateHybridSigningKeyPair();
    const storedKeys: StoredContainerKeys = { issuerKeyPair };
    let ircCrossSigner: Parameters<typeof createSignedContainerRoleRecord>[0]["ircCrossSigner"];
    if (params.role === "irc-forum") {
      const ircEd = generateKeyPairSync("ed25519");
      const privPem = ircEd.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const pubPem = ircEd.publicKey.export({ type: "spki", format: "pem" }).toString();
      storedKeys.ircRootEd25519PrivateKeyPem = privPem;
      storedKeys.ircRootEd25519PublicKeyPem = pubPem;
      ircCrossSigner = {
        ircHostAddress: addr.canonicalAddress,
        ircRootEd25519PrivateKeyPem: privPem,
        ircRootEd25519PublicKeyPem: pubPem,
      };
    }

    const ceremonyDigest =
      params.ceremonyDigest && /^[0-9a-f]{64}$/i.test(params.ceremonyDigest)
        ? params.ceremonyDigest.toLowerCase()
        : createHash("sha256").update("ElysiumX2/DesktopCeremony/" + addr.canonicalAddress, "utf8").digest("hex");

    const roleRecord = createSignedContainerRoleRecord({
      role: params.role,
      mode: params.mode,
      visibility: params.visibility,
      sequence: 1,
      previousDigest: ZERO_DIGEST_HEX,
      genesisAnchor: GENESIS_ANCHOR_HEX,
      nodeAddress: addr.canonicalAddress,
      ceremonyDigest,
      issuerKeyPair,
      ircCrossSigner,
    });

    this.writeKeys(stateDir, storedKeys);
    writeContainerRoleAtomic(stateDir, roleRecord, [roleRecord]);

    const now = Date.now();
    const container: PersistentContainerRecord = {
      canonicalAddress: addr.canonicalAddress,
      displayAddress: addr.displayAddress,
      label: addr.label,
      nodeId: addr.nodeId,
      role: params.role,
      mode: params.mode,
      visibility: params.visibility,
      discoverable: params.visibility === "public" ? Boolean(params.discoverable) : false,
      stateDir,
      createdAt: now,
      updatedAt: now,
      issuerClassicalPublicKeyPem: issuerKeyPair.classicalPublicKeyPem,
      issuerPqcPublicKeyHex: issuerKeyPair.pqcPublicKeyHex,
      roleRecord,
      autoRestartStatus: "running",
      lastRestartAt: now,
    };

    const idx = this.readIndex();
    idx.containers[addr.canonicalAddress] = container;
    this.writeIndex(idx);
    return container;
  }

  /** Issues a single-use root-cert reformat challenge for an already-assigned container. */
  public requestReformatChallenge(
    rawAddress: string,
    next?: { newRole: ContainerRole; newMode: ContainerMode; newVisibility: ContainerVisibility },
  ): RoleReformatChallenge {
    const container = this.getContainer(rawAddress);
    if (!container) throw new Error("Container not found: " + rawAddress);
    const challenge = createRoleReformatChallenge({
      currentRecord: container.roleRecord,
      newRole: next?.newRole ?? container.role,
      newMode: next?.newMode ?? container.mode,
      newVisibility: next?.newVisibility ?? container.visibility,
    });
    this.pendingReformatChallenges.set(container.canonicalAddress, challenge);
    return challenge;
  }

  /** Reformats an already-assigned container with sequence+1 after root-cert challenge + key export confirmation. */
  public confirmReformatContainer(params: {
    address: string;
    challengeId: string;
    newRole: ContainerRole;
    newMode: ContainerMode;
    newVisibility: ContainerVisibility;
    discoverable?: boolean;
    confirmReformat: boolean;
  }): PersistentContainerRecord {
    const container = this.getContainer(params.address);
    if (!container) throw new Error("Container not found: " + params.address);
    const keys = this.readKeys(container.stateDir);
    if (!keys) throw new Error("Issuer keys missing for " + container.canonicalAddress);
    const pending = this.pendingReformatChallenges.get(container.canonicalAddress);
    if (!pending || pending.challengeId !== params.challengeId) {
      throw new Error("Invalid or already-used reformat challenge");
    }
    this.pendingReformatChallenges.delete(container.canonicalAddress);

    const chalSig = signHybrid(computeRoleReformatChallengeTranscript(pending), keys.issuerKeyPair);
    let ircCrossSigner: Parameters<typeof reformatContainerRole>[0]["ircCrossSigner"];
    if (params.newRole === "irc-forum") {
      if (!keys.ircRootEd25519PrivateKeyPem || !keys.ircRootEd25519PublicKeyPem) {
        const ircEd = generateKeyPairSync("ed25519");
        keys.ircRootEd25519PrivateKeyPem = ircEd.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
        keys.ircRootEd25519PublicKeyPem = ircEd.publicKey.export({ type: "spki", format: "pem" }).toString();
        this.writeKeys(container.stateDir, keys);
      }
      ircCrossSigner = {
        ircHostAddress: container.canonicalAddress,
        ircRootEd25519PrivateKeyPem: keys.ircRootEd25519PrivateKeyPem,
        ircRootEd25519PublicKeyPem: keys.ircRootEd25519PublicKeyPem,
      };
    }

    const reformatted = reformatContainerRole({
      stateDir: container.stateDir,
      challenge: pending,
      challengeSignature: chalSig,
      confirmReformat: params.confirmReformat,
      issuerKeyPair: keys.issuerKeyPair,
      ceremonyDigest: container.roleRecord.ceremonyDigest,
      ircCrossSigner,
    });

    const idx = this.readIndex();
    const updated: PersistentContainerRecord = {
      ...container,
      role: reformatted.record.role,
      mode: reformatted.record.mode,
      visibility: reformatted.record.visibility,
      discoverable: reformatted.record.visibility === "public" ? Boolean(params.discoverable) : false,
      roleRecord: reformatted.record,
      updatedAt: Date.now(),
    };
    idx.containers[container.canonicalAddress] = updated;
    this.writeIndex(idx);
    return updated;
  }

  /** Exports a container's cryptographic keys & role bundle for backup prior to reformat or deletion. */
  public exportContainerKeysJson(rawAddress: string): string {
    const container = this.getContainer(rawAddress);
    if (!container) throw new Error("Container not found: " + rawAddress);
    const keys = this.readKeys(container.stateDir);
    if (!keys) throw new Error("Keys not found for " + container.canonicalAddress);
    return JSON.stringify(
      {
        schema: "elysiumx2-dnis-key-backup/1",
        exportedAt: new Date().toISOString(),
        canonicalAddress: container.canonicalAddress,
        displayAddress: container.displayAddress,
        roleRecord: container.roleRecord,
        issuerKeyPair: keys.issuerKeyPair,
        ircRootEd25519PublicKeyPem: keys.ircRootEd25519PublicKeyPem,
      },
      null,
      2
    );
  }

  /** Step 1 of Delete Container: issues a single-use root-cert challenge for that specific container. */
  public requestDeleteChallenge(rawAddress: string): ContainerDeleteChallenge {
    const container = this.getContainer(rawAddress);
    if (!container) throw new Error("Container not found: " + rawAddress);
    const challenge = createContainerDeleteChallenge({
      currentRecord: container.roleRecord,
    });
    this.pendingDeleteChallenges.set(container.canonicalAddress, challenge);
    return challenge;
  }

  /**
   * Step 2 of Delete Container (PLAN-v2 §1b + Amendment 2):
   * Stops ONLY this container, deletes its data/keys/role chain, writes a signed tombstone
   * pinned to this node's issuer key, and removes it from the active persistent list.
   * Never touches any other container.
   */
  public async deleteContainerPermanently(params: {
    address: string;
    challengeId: string;
    confirmDelete: boolean;
    stopContainer?: (container: PersistentContainerRecord) => Promise<void>;
  }): Promise<ContainerTombstoneRecord> {
    if (!params.confirmDelete) {
      throw new Error("Delete requires explicit confirmation");
    }
    const container = this.getContainer(params.address);
    if (!container) throw new Error("Container not found: " + params.address);
    const pending = this.pendingDeleteChallenges.get(container.canonicalAddress);
    if (!pending || pending.challengeId !== params.challengeId) {
      throw new Error("Unknown or already-consumed delete challenge");
    }
    this.pendingDeleteChallenges.delete(container.canonicalAddress);

    const keys = this.readKeys(container.stateDir);
    if (!keys) throw new Error("Issuer keys missing for " + container.canonicalAddress);

    if (params.stopContainer) {
      await params.stopContainer(container);
    }

    const chalSig = signHybrid(computeContainerDeleteChallengeTranscript(pending), keys.issuerKeyPair);
    const tombstone = deleteContainerWithTombstone({
      stateDir: container.stateDir,
      challengeId: params.challengeId,
      challengeSignature: chalSig,
      confirmDelete: true,
      issuerKeyPair: keys.issuerKeyPair,
    });

    // Remove the issuer private keys file after tombstone is signed and persisted
    rmSync(this.keysPath(container.stateDir), { force: true });

    const idx = this.readIndex();
    delete idx.containers[container.canonicalAddress];
    idx.tombstones[container.canonicalAddress] = {
      nodeAddress: container.canonicalAddress,
      stateDir: container.stateDir,
      issuerClassicalPublicKeyPem: container.issuerClassicalPublicKeyPem,
      issuerPqcPublicKeyHex: container.issuerPqcPublicKeyHex,
      tombstone,
    };
    this.writeIndex(idx);
    return tombstone;
  }

  /**
   * Startup / reinstall cleanup (PLAN-v2 §1b):
   * Verifies every recorded tombstone against its pinned issuer key and purges any leftover
   * active entry or stray data/key files for that tombstoned container. Refuses forged tombstones.
   */
  public cleanupTombstonedLeftovers(): { cleaned: string[]; rejectedForged: string[] } {
    const idx = this.readIndex();
    const cleaned: string[] = [];
    const rejectedForged: string[] = [];
    let dirty = false;

    for (const [nodeAddress, entry] of Object.entries(idx.tombstones)) {
      const check = verifyContainerTombstone(entry.tombstone, {
        nodeAddress,
        issuerClassicalPublicKeyPem: entry.issuerClassicalPublicKeyPem,
        issuerPqcPublicKeyHex: entry.issuerPqcPublicKeyHex,
        genesisAnchor: GENESIS_ANCHOR_HEX,
      });
      if (!check.valid) {
        rejectedForged.push(nodeAddress);
        continue;
      }
      if (idx.containers[nodeAddress]) {
        delete idx.containers[nodeAddress];
        dirty = true;
      }
      // Remove any leftover key/role files in stateDir while preserving container-tombstone.json
      const staleFiles = [
        "issuer-keys.json",
        "container-role.json",
        "container-role-chain.json",
        "node-identity.json",
        "site-data",
      ];
      let removedAny = false;
      for (const f of staleFiles) {
        const p = join(entry.stateDir, f);
        if (existsSync(p)) {
          rmSync(p, { recursive: true, force: true });
          removedAny = true;
        }
      }
      if (removedAny) cleaned.push(nodeAddress);
    }

    // Also inspect any container stateDir on disk that has a valid container-tombstone.json
    for (const [nodeAddress, container] of Object.entries(idx.containers)) {
      const onDisk = loadContainerTombstone(container.stateDir, {
        nodeAddress,
        issuerClassicalPublicKeyPem: container.issuerClassicalPublicKeyPem,
        issuerPqcPublicKeyHex: container.issuerPqcPublicKeyHex,
        genesisAnchor: GENESIS_ANCHOR_HEX,
      });
      if (onDisk.exists && onDisk.valid && onDisk.tombstone) {
        delete idx.containers[nodeAddress];
        idx.tombstones[nodeAddress] = {
          nodeAddress,
          stateDir: container.stateDir,
          issuerClassicalPublicKeyPem: container.issuerClassicalPublicKeyPem,
          issuerPqcPublicKeyHex: container.issuerPqcPublicKeyHex,
          tombstone: onDisk.tombstone,
        };
        rmSync(this.keysPath(container.stateDir), { force: true });
        cleaned.push(nodeAddress);
        dirty = true;
      } else if (onDisk.exists && !onDisk.valid) {
        rejectedForged.push(nodeAddress);
      }
    }

    if (dirty) this.writeIndex(idx);
    return { cleaned, rejectedForged };
  }

  /**
   * Auto-restarts all persistently saved assigned containers on browser reopen/reload.
   * Per-container fail-closed: one container failing to restart NEVER blocks or cascades
   * to any other container. Skips tombstoned containers.
   */
  public async autoRestartAssignedContainers(callbacks: AutoRestartCallbacks): Promise<PersistentContainerRecord[]> {
    this.cleanupTombstonedLeftovers();
    const idx = this.readIndex();
    const results: PersistentContainerRecord[] = [];
    for (const container of Object.values(idx.containers)) {
      const roleCheck = loadAndVerifyContainerRole(container.stateDir, {
        nodeAddress: container.canonicalAddress,
        issuerClassicalPublicKeyPem: container.issuerClassicalPublicKeyPem,
        issuerPqcPublicKeyHex: container.issuerPqcPublicKeyHex,
        genesisAnchor: GENESIS_ANCHOR_HEX,
      });
      if (!roleCheck.exists || !roleCheck.valid) {
        container.autoRestartStatus = "failed";
        container.autoRestartError = "Cryptographic role verification failed: " + roleCheck.reason;
        container.lastRestartAt = Date.now();
        results.push(container);
        continue;
      }
      try {
        const res = await callbacks.startContainer(container);
        if (res.ok) {
          container.autoRestartStatus = "running";
          delete container.autoRestartError;
        } else {
          container.autoRestartStatus = "failed";
          container.autoRestartError = res.error || "Container failed to start";
        }
      } catch (err) {
        container.autoRestartStatus = "failed";
        container.autoRestartError = err instanceof Error ? err.message : String(err);
      }
      container.lastRestartAt = Date.now();
      results.push(container);
    }
    this.writeIndex(idx);
    return results;
  }
}
