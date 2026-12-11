// Regression tests for the findings of the first security audit (PR #1).
import * as node from "node:crypto"

import { describe, expect, it } from "vite-plus/test"

import { kdfFromResponse } from "@/lib/api/identity"
import { CipherType, type SyncResponse } from "@/lib/api/types"
import { DecryptionError, parseEncString } from "@/lib/crypto/enc-string"
import { KdfType, WeakKdfError, assertKdfStrength } from "@/lib/crypto/kdf"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"
import { type VaultItem, decryptVault } from "@/lib/vault/decrypt"
import { iconHost } from "@/lib/vault/filter"
import { Route as vaultRoute } from "@/routes/vault"

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")

function encrypt(plaintext: string | Buffer, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

/** Type 0: AES-CBC with no MAC, only valid under a legacy 32-byte key. */
function encryptLegacy(plaintext: string, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key, iv)
  return `0.${b64(iv)}|${b64(Buffer.concat([cipher.update(plaintext), cipher.final()]))}`
}

function login(uri: string, extra: Partial<VaultItem> = {}): VaultItem {
  return {
    id: "item",
    type: CipherType.Login,
    name: "Item",
    notes: null,
    favorite: false,
    folderId: null,
    organizationId: null,
    collectionIds: [],
    reprompt: false,
    viewPassword: true,
    canEdit: true,
    canDelete: true,
    canRestore: true,
    revisionDate: "2026-12-01T10:00:00Z",
    deletedDate: null,
    broken: false,
    unsupported: false,
    login: { username: "someone", password: "hunter2", totp: "JBSWY3DPEHPK3PXP", uris: [uri], uriVerified: [true] },
    card: null,
    identity: null,
    sshKey: null,
    fields: [],
    encrypted: {
      id: "item",
      type: CipherType.Login,
      organizationId: null,
      folderId: null,
      name: "",
      notes: null,
      favorite: false,
      reprompt: 0,
      revisionDate: "2026-12-01T10:00:00Z",
      deletedDate: null,
    },
    ...extra,
  }
}

describe("icon requests (H1)", () => {
  it("asks for the icon of an ordinary website", () => {
    expect(iconHost(login("https://github.com/login"))).toBe("github.com")
    expect(iconHost(login("polimi.it"))).toBe("polimi.it")
  })

  it.each(["hunter2", "JBSWY3DPEHPK3PXP", "S3cure-but-fake!", "p@ssw0rd", "123", "10.0.0.1", "https://10.0.0.1"])(
    "never turns %s into an icon request",
    (uri) => {
      expect(iconHost(login(uri))).toBeNull()
    }
  )

  it("skips a website equal to another value of the item, as a swapped-in secret would be", () => {
    const item = login("example.org")
    expect(iconHost({ ...item, login: { ...item.login!, password: "example.org" } })).toBeNull()
    expect(iconHost({ ...item, fields: [{ name: "PIN", value: "Example.org", type: 1, linkedId: null }] })).toBeNull()
  })

  it("skips app URIs", () => {
    expect(iconHost(login("androidapp://com.example.app"))).toBeNull()
  })
})

describe("decrypted data in the router (H2)", () => {
  it("keeps the vault out of the route's loader data", async () => {
    const queryClient = { ensureQueryData: () => Promise.resolve({ items: ["secret"] }) }
    // The loader only reads `context.queryClient`; the rest of the router's loader context is irrelevant here.
    const loader: unknown = vaultRoute.options.loader
    expect(await (loader as (args: unknown) => Promise<unknown>)({ context: { queryClient } })).toBeUndefined()
    expect(vaultRoute.options.gcTime).toBe(0)
  })
})

describe("drafts stay out of the URL", () => {
  const validate = vaultRoute.options.validateSearch as (search: Record<string, unknown>) => unknown

  it("keeps only the editing flag and the type of a new item", () => {
    expect(validate({ item: "id", edit: true, name: "Bank", password: "hunter2", notes: "x" })).toEqual({
      filter: undefined,
      item: "id",
      edit: true,
      create: undefined,
    })
    expect(validate({ create: CipherType.Card })).toMatchObject({ create: CipherType.Card })
  })

  it("refuses types that can't be created and malformed flags", () => {
    expect(validate({ create: CipherType.SshKey, edit: "yes" })).toMatchObject({ create: undefined, edit: undefined })
    expect(validate({ create: "1" })).toMatchObject({ create: undefined })
  })
})

describe("KDF settings from the server (M3)", () => {
  it.each([
    { type: KdfType.Pbkdf2, iterations: 5000 },
    { type: KdfType.Pbkdf2, iterations: 100_000 },
    { type: KdfType.Pbkdf2, iterations: 599_999 },
    { type: KdfType.Pbkdf2, iterations: 1e15 },
    { type: KdfType.Pbkdf2, iterations: 600000.5 },
    { type: KdfType.Argon2id, iterations: 3, memory: 1048576, parallelism: 4 },
    { type: KdfType.Argon2id, iterations: 3, memory: 64, parallelism: 0 },
    { type: KdfType.Argon2id, iterations: 11, memory: 64, parallelism: 4 },
    // Below the floors: a server asking for these could brute-force the hash it receives.
    { type: KdfType.Argon2id, iterations: 3, memory: 15, parallelism: 4 },
    { type: KdfType.Argon2id, iterations: 3, memory: 1, parallelism: 4 },
    { type: KdfType.Argon2id, iterations: 1, memory: 64, parallelism: 4 },
    { type: KdfType.Argon2id, iterations: 3, memory: 64, parallelism: 17 },
    { type: KdfType.Argon2id, iterations: 3, memory: 16.5, parallelism: 4 },
  ] as const)("refuses %o", (kdf) => {
    expect(() => assertKdfStrength(kdf)).toThrow(WeakKdfError)
  })

  it("accepts the defaults", () => {
    expect(() => assertKdfStrength({ type: KdfType.Pbkdf2, iterations: 600000 })).not.toThrow()
    expect(() => assertKdfStrength({ type: KdfType.Argon2id, iterations: 3, memory: 64, parallelism: 4 })).not.toThrow()
  })

  it("accepts Argon2id at the edges of its range", () => {
    for (const kdf of [
      { iterations: 2, memory: 16, parallelism: 1 },
      { iterations: 10, memory: 1024, parallelism: 16 },
    ]) {
      expect(() => assertKdfStrength({ type: KdfType.Argon2id, ...kdf })).not.toThrow()
    }
  })

  it("refuses an unknown KDF type instead of falling back to PBKDF2", () => {
    expect(() => kdfFromResponse({ kdf: 7, kdfIterations: 600000 })).toThrow(WeakKdfError)
  })
})

describe("legacy keys (L1)", () => {
  it("refuses a 32-byte cipher key, which would accept unauthenticated values", async () => {
    const userKey = node.randomBytes(64)
    const legacyItemKey = node.randomBytes(32)
    const sync: SyncResponse = {
      profile: { id: "u", name: null, email: "a@example.org", key: "", privateKey: null, organizations: [] },
      folders: [],
      collections: [],
      ciphers: [
        {
          id: "forged",
          type: CipherType.SecureNote,
          organizationId: null,
          folderId: null,
          name: encryptLegacy("Your bank (forged)", legacyItemKey),
          notes: null,
          favorite: false,
          reprompt: 0,
          key: encrypt(legacyItemKey, userKey),
          revisionDate: "2026-12-01T10:00:00Z",
          deletedDate: null,
        },
      ],
    }
    const keys = { userKey: await importSymmetricKey(new Uint8Array(userKey)), privateKey: null, localPasswordHash: "" }
    const vault = await decryptVault(sync, keys)
    expect(vault.items[0]?.broken).toBe(true)
  })
})

describe("EncString parsing", () => {
  it.each(["2e0", " 2", "0x2", "+2"])("refuses the type %s", (type) => {
    expect(() => parseEncString(`${type}.AAAA|AAAA|AAAA`)).toThrow(DecryptionError)
  })
})
