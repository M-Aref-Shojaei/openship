import { beforeEach, describe, expect, it, vi } from "vitest";
import { GITHUB_KNOWN_HOSTS } from "../../../src/modules/github/github-known-hosts";

// Mutable env so a single suite can exercise both self-hosted and CLOUD_MODE.
// decrypt is a hoisted vi.fn so individual tests can force it to throw (simulating
// undecryptable ciphertext, e.g. after a BETTER_AUTH_SECRET rotation) without
// disturbing the default pass-through behavior the rest of the suite relies on.
const { envMock, getByServer, listByServer, decryptMock } = vi.hoisted(() => ({
  envMock: { CLOUD_MODE: false } as { CLOUD_MODE: boolean },
  getByServer: vi.fn(),
  listByServer: vi.fn(),
  decryptMock: vi.fn((s: string) => s.replace(/^ENC:/, "")),
}));

vi.mock("../../../src/config/env", () => ({ env: envMock }));
vi.mock("@repo/db", () => ({
  repos: {
    serverGithubAuth: { getByServer, deleteByServer: vi.fn() },
    githubDeployKey: { listByServer, deleteByServer: vi.fn() },
  },
}));
vi.mock("../../../src/lib/encryption", () => ({
  encrypt: (s: string) => `ENC:${s}`,
  decrypt: decryptMock,
}));
// Sibling modules imported at load time — stubbed so the service loads in isolation.
vi.mock("../../../src/modules/github/github.local-auth", () => ({
  startServerDeviceFlow: vi.fn(),
  getDeviceFlowStatus: vi.fn(),
  cancelDeviceFlow: vi.fn(),
}));
vi.mock("../../../src/modules/github/github.http", () => ({ ghFetchSoft: vi.fn() }));
vi.mock("../../../src/modules/github/github.service", () => ({
  createDeployKey: vi.fn(),
  revokeDeployKey: vi.fn(),
}));

import {
  resolveServerGitCredential,
  canResolveServerGitCredential,
  disconnectServerGithub,
} from "../../../src/modules/github/server-github.service";

const ctx = { userId: "u1", organizationId: "o1" } as any;
const resolve = (owner: string | null = "acme", repo: string | null = "app") =>
  resolveServerGitCredential({ serverId: "s1", ctx, owner, repo });

beforeEach(() => {
  vi.clearAllMocks();
  envMock.CLOUD_MODE = false;
  listByServer.mockResolvedValue([]);
});

describe("resolveServerGitCredential — CLOUD_MODE guard", () => {
  it("returns null and never reads the DB in cloud", async () => {
    envMock.CLOUD_MODE = true;
    expect(await resolve()).toBeNull();
    expect(getByServer).not.toHaveBeenCalled();
  });
});

describe("resolveServerGitCredential — mode mapping", () => {
  it("no config row → null (fall through to the shared chain)", async () => {
    getByServer.mockResolvedValue(null);
    expect(await resolve()).toBeNull();
  });

  it("token mode → decrypted token", async () => {
    getByServer.mockResolvedValue({ mode: "token", tokenEncrypted: "ENC:ghp_abc" });
    expect(await resolve()).toEqual({ token: "ghp_abc" });
  });

  it("token mode without stored token → null", async () => {
    getByServer.mockResolvedValue({ mode: "token", tokenEncrypted: null });
    expect(await resolve()).toBeNull();
  });

  it("ssh-server-key mode → decrypted key with the PINNED known_hosts", async () => {
    getByServer.mockResolvedValue({
      mode: "ssh-server-key",
      serverKeyPrivateEncrypted: "ENC:PRIVATE",
    });
    expect(await resolve()).toEqual({
      ssh: { keyKind: "server-key", privateKey: "PRIVATE", knownHosts: GITHUB_KNOWN_HOSTS },
    });
  });

  it("ssh-deploy-key mode without owner/repo → null (can't scope a deploy key)", async () => {
    getByServer.mockResolvedValue({ mode: "ssh-deploy-key", organizationId: "o1" });
    expect(await resolve(null, null)).toBeNull();
  });
});

describe("resolveServerGitCredential — undecryptable stored credential (fail closed)", () => {
  // Regression coverage: a decrypt() failure (e.g. BETTER_AUTH_SECRET rotated,
  // ciphertext corrupted) must surface as a rejection the caller can act on —
  // NOT be swallowed into the same null that means "no credential configured".
  // Silently falling through to weaker chain links (HTTPS token / anonymous)
  // is exactly the failure mode this guards against.

  it("token mode: decrypt() throwing rejects with a sanitized, actionable message", async () => {
    getByServer.mockResolvedValue({ mode: "token", tokenEncrypted: "ENC:ghp_abc" });
    decryptMock.mockImplementation(() => {
      throw new Error("bad decrypt");
    });
    await expect(resolve()).rejects.toBeInstanceOf(Error);
    let message = "";
    await resolve().catch((err: unknown) => {
      message = err instanceof Error ? err.message : String(err);
    });
    expect(message).toMatch(/s1/); // server id, not a secret — fine to include
    expect(message).toMatch(/token/i); // credential mode
    expect(message).toMatch(/reconnect/i); // remediation guidance
    // Never leak ciphertext or the underlying decrypt failure detail.
    expect(message).not.toMatch(/ENC:ghp_abc/);
    expect(message).not.toMatch(/bad decrypt/);
  });

  it("ssh-server-key mode: decrypt() throwing rejects with a sanitized, actionable message", async () => {
    getByServer.mockResolvedValue({
      mode: "ssh-server-key",
      serverKeyPrivateEncrypted: "ENC:PRIVATE",
    });
    decryptMock.mockImplementation(() => {
      throw new Error("bad decrypt");
    });
    await expect(resolve()).rejects.toBeInstanceOf(Error);
    let message = "";
    await resolve().catch((err: unknown) => {
      message = err instanceof Error ? err.message : String(err);
    });
    expect(message).toMatch(/s1/);
    expect(message).toMatch(/ssh-server-key/i);
    expect(message).toMatch(/reconnect/i);
    // Never leak the private key material.
    expect(message).not.toMatch(/PRIVATE/);
    expect(message).not.toMatch(/bad decrypt/);
  });
});

describe("canResolveServerGitCredential — matches the resolver verdict", () => {
  it("false in cloud", async () => {
    envMock.CLOUD_MODE = true;
    expect(await canResolveServerGitCredential("s1")).toBe(false);
  });
  it("false when no row", async () => {
    getByServer.mockResolvedValue(null);
    expect(await canResolveServerGitCredential("s1")).toBe(false);
  });
  it("token mode true only with stored material", async () => {
    getByServer.mockResolvedValue({ mode: "token", tokenEncrypted: "ENC:x" });
    expect(await canResolveServerGitCredential("s1")).toBe(true);
    getByServer.mockResolvedValue({ mode: "token", tokenEncrypted: null });
    expect(await canResolveServerGitCredential("s1")).toBe(false);
  });
  it("ssh-deploy-key is true without material (minted lazily at deploy)", async () => {
    getByServer.mockResolvedValue({ mode: "ssh-deploy-key" });
    expect(await canResolveServerGitCredential("s1")).toBe(true);
  });
});

describe("mutator cloud guard", () => {
  it("disconnect throws in CLOUD_MODE before touching any DB", async () => {
    envMock.CLOUD_MODE = true;
    await expect(disconnectServerGithub(ctx, "s1")).rejects.toThrow(/self-hosted/i);
    expect(listByServer).not.toHaveBeenCalled();
  });
});
