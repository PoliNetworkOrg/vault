// The move guard (A-01): a move into an organization re-encrypts, under a key the organization holds, only values the
// user can see in the item or values checked to be of their kind. Planted values are encrypted with Node's crypto,
// an implementation independent of the client's.
import * as node from "node:crypto"

import { createElement, type ReactNode } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it, vi } from "vite-plus/test"

import { type Cipher, CipherType, FieldType } from "@/lib/api/types"
import { NotTextError, decryptString } from "@/lib/crypto/enc-string"
import { importSymmetricKey } from "@/lib/crypto/symmetric-key"

// The item view, with its rows drawing every value they are given in the clear (the real rows mask secrets until
// Show), and without what needs the app around it (actions, icon service, the code generator).
vi.mock("@/features/vault/field-row", () => {
  const row = (label: string, value: ReactNode) => createElement("div", null, `${label}: `, value)
  return {
    MASK: "••••",
    FieldGroup: ({ title, children }: { title?: string; children: ReactNode }) =>
      createElement("section", null, title, children),
    FieldRow: ({ label, value }: { label: string; value: string | null | undefined }) =>
      value ? row(label, value) : null,
    CustomFieldRow: ({ label, children }: { label: string; children: ReactNode }) => row(label, children),
    HiddenFieldRow: ({ label }: { label: string }) => row(label, "hidden by your organization"),
  }
})
vi.mock("@/features/vault/item-actions", () => ({ ItemActions: () => null, canEditItem: () => false }))
vi.mock("@/features/vault/item-icon", () => ({ ItemIcon: () => null }))
vi.mock("@/features/vault/totp-code", () => ({ TotpCode: () => "123 456" }))

const { ItemDetail } = await import("@/features/vault/item-detail")
const { PasswordHistoryRows } = await import("@/features/vault/history/password-history")
const { decryptCipher } = await import("./decrypt")
const { HISTORY_FILE_NAME, serializeHistoryFile } = await import("./history")
const { ShareRefusedError, newItemKey, rekeyItem } = await import("./item-key")
const { migrateToItemKey } = await import("./mutations")
const { decryptPasswordHistory } = await import("./password-history")
const { responseOnly } = await import("./payload")
const { buildShareRequest } = await import("./share")
const { ENTRY, ITEM_FIELDS, inspectMove, mayReencryptAt, movePolicy, shareObstacle, unrecognisedPlaces } =
  await import("./share-guard")

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64")

function encrypt(plaintext: string | Buffer, key: Buffer): string {
  const iv = node.randomBytes(16)
  const cipher = node.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

function decrypt(value: unknown, key: Buffer): Buffer {
  if (typeof value !== "string") throw new Error(`Not an EncString: ${String(value)}`)
  const [iv, data, mac] = value
    .slice(2)
    .split("|")
    .map((part) => Buffer.from(part, "base64")) as [Buffer, Buffer, Buffer]
  const expected = node.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  if (!node.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = node.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

const ITEM_ID = "11111111-1111-4111-8111-111111111111"
const options = { organizationId: "org-1", collectionIds: ["col-1"], userId: "user-1" }
const noDownloads = () => Promise.reject(new Error("No download expected"))

async function keys() {
  const userKey = node.randomBytes(64)
  const orgKey = node.randomBytes(64)
  return {
    userKey,
    orgKey,
    user: await importSymmetricKey(new Uint8Array(userKey)),
    org: await importSymmetricKey(new Uint8Array(orgKey)),
  }
}

/** Secrets the server holds only encrypted under the user key, as it could plant them in the item being moved. */
function victimSecrets(userKey: Buffer) {
  const privateKeyDer = node.randomBytes(1200)
  const otherItemKey = node.randomBytes(64)
  return {
    privateKeyDer,
    protectedPrivateKey: encrypt(privateKeyDer, userKey),
    otherItemKey,
    otherItemWrappedKey: encrypt(otherItemKey, userKey),
    keylessPassword: encrypt("keyless item C's password", userKey),
  }
}

/** A harmless keyless personal login the user decides to move. */
function harmless(userKey: Buffer, extra: Record<string, unknown> = {}): Cipher {
  return {
    id: ITEM_ID,
    type: CipherType.Login,
    organizationId: null,
    folderId: null,
    favorite: false,
    reprompt: 0,
    key: null,
    name: encrypt("Shared wifi", userKey),
    notes: null,
    login: { username: encrypt("guest", userKey), password: encrypt("guest-pass", userKey), totp: null, uris: null },
    fields: null,
    passwordHistory: null,
    collectionIds: [],
    revisionDate: "2026-01-01T00:00:00.000Z",
    creationDate: "2026-01-01T00:00:00.000Z",
    deletedDate: null,
    attachments: null,
    ...extra,
  } as Cipher
}

describe("the audit's proofs of concept (A-01)", () => {
  it("refuses a move whose attachment holds the account's private key and another item's key", async () => {
    const { userKey, user, org } = await keys()
    const secrets = victimSecrets(userKey)
    // What a malicious server answers to GET /api/ciphers/{id}: an attachment that never existed.
    const a = harmless(userKey, {
      attachments: [
        { id: "att1", fileName: secrets.protectedPrivateKey, key: secrets.otherItemWrappedKey, size: "100" },
      ],
    })
    expect(await shareObstacle(a, user, noDownloads)).toMatch(/attachments/)
    await expect(
      buildShareRequest({ cipher: a, userKey: user, orgKey: org, ...options, itemKey: await newItemKey(org) })
    ).rejects.toThrow(/attachments/)
    // Under its real name too: the key and contents are not this item's history.
    const named = harmless(userKey, {
      attachments: [
        { id: "att1", fileName: encrypt(HISTORY_FILE_NAME, userKey), key: secrets.protectedPrivateKey, size: "1" },
      ],
    })
    expect(await shareObstacle(named, user, noDownloads)).toMatch(/attachments/)
  })

  it("refuses a move holding passkeys, a linked field's value and another type's section", async () => {
    const { userKey, user } = await keys()
    const secrets = victimSecrets(userKey)
    const passkey = harmless(userKey, {
      login: {
        ...harmless(userKey).login,
        fido2Credentials: [
          {
            credentialId: encrypt("x", userKey),
            keyValue: secrets.protectedPrivateKey,
            creationDate: "2026-01-01T00:00:00.000Z",
          },
        ],
      },
    })
    const ssn = harmless(userKey, { identity: { ssn: secrets.keylessPassword } })
    const linked = harmless(userKey, {
      fields: [
        { type: FieldType.Linked, name: encrypt("n", userKey), value: secrets.otherItemWrappedKey, linkedId: 100 },
      ],
    })
    // The audit's item: all three at once, which the item view rendered as an ordinary login. Its linked field's
    // value, another item's key, isn't text, so the view now refuses it too (the vault marks the item broken).
    const all = harmless(userKey, { login: passkey.login, identity: ssn.identity, fields: linked.fields })
    await expect(decryptCipher(all, user)).rejects.toBeInstanceOf(NotTextError)
    expect(
      (await decryptCipher(harmless(userKey, { login: passkey.login, identity: ssn.identity }), user)).broken
    ).toBe(false)
    expect(await shareObstacle(passkey, user)).toMatch(/passkey/)
    // Another app's move has none of these checks: never suggested as a safe way round.
    expect(await shareObstacle(passkey, user)).toMatch(/another Bitwarden app .* at your own risk\.$/)
    expect(await shareObstacle(ssn, user)).toMatch(/another item type/)
    expect(await shareObstacle(linked, user)).toMatch(/linked field/)
    expect(await shareObstacle(all, user)).not.toBeNull()
  })
})

/** What the organization's key holder reads at `path` of a move's request: the new item key opens it. */
async function handedOver(cipher: Cipher, path: string, keyring: Awaited<ReturnType<typeof keys>>) {
  const request = await buildShareRequest({
    cipher,
    userKey: keyring.user,
    orgKey: keyring.org,
    ...options,
    itemKey: await newItemKey(keyring.org),
  })
  const itemKey = decrypt(request.cipher.key, keyring.orgKey)
  const value = path
    .split(".")
    .reduce<unknown>((entry, key) => (entry as Record<string, unknown>)?.[key], request.cipher)
  return decrypt(value, itemKey)
}

describe("the review's proofs of concept (B-1, B-2)", () => {
  it("V1: refuses a move whose masked password holds the account's private key", async () => {
    const keyring = await keys()
    const { userKey, user } = keyring
    const secrets = victimSecrets(userKey)
    const cipher = harmless(userKey, {
      login: { username: encrypt("guest", userKey), password: secrets.protectedPrivateKey, totp: null, uris: null },
    })
    // The view no longer shows it as replacement characters: the item is marked broken.
    await expect(decryptCipher(cipher, user)).rejects.toBeInstanceOf(NotTextError)
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/isn't text/)
    await expect(handedOver(cipher, "login.password", keyring)).rejects.toThrow(/isn't text/)
  })

  it("V2: refuses a move whose hidden field, notes or password history hold key material", async () => {
    const keyring = await keys()
    const { userKey, user } = keyring
    const secrets = victimSecrets(userKey)
    const plants = {
      notes: { notes: encrypt(node.randomBytes(300), userKey) },
      field: {
        fields: [
          { type: FieldType.Hidden, name: encrypt("PIN", userKey), value: secrets.otherItemWrappedKey, linkedId: null },
        ],
      },
      history: {
        passwordHistory: [{ password: foreign(userKey), lastUsedDate: "2026-01-01T00:00:00.000Z" }],
      },
    }
    for (const plant of Object.values(plants)) {
      const cipher = harmless(userKey, plant)
      expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/isn't text/)
      expect(await migrates(cipher, user)).toBe(false)
    }
    await expect(handedOver(harmless(userKey, plants.field), "fields.0.value", keyring)).rejects.toThrow(/isn't text/)
  })

  it.each([
    "correct-horse-battery-staple",
    "JBSWY3DPEHPK3PXP",
    "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&issuer=Bank",
  ])("V3: shows the authenticator key %s before a move hands it over", async (secret) => {
    const keyring = await keys()
    const { userKey, user } = keyring
    const cipher = harmless(userKey, {
      login: { username: encrypt("guest", userKey), password: null, totp: encrypt(secret, userKey), uris: null },
    })
    // Another item's passphrase or seed parses as an authenticator key: the user sees it, behind Show, and decides.
    const view = await rendered(cipher, user)
    expect(view).toContain("Authenticator key")
    expect(view).toContain(secret.replaceAll("&", "&amp;"))
    expect(await shareObstacle(cipher, user, noDownloads)).toBeNull()
    expect((await handedOver(cipher, "login.totp", keyring)).toString()).toBe(secret)
  })
})

// CR-15: the guard once named places by joining property names with "." and "[]", so a property the server named
// "login.password" matched the modelled place it spells, though the item view reads only the real `login.password`.
describe("property names that spell another place (CR-15)", () => {
  const variants: [string, (userKey: Buffer, secret: string) => Record<string, unknown>][] = [
    ['a top-level "login.password"', (userKey, secret) => ({ "login.password": encrypt(secret, userKey) })],
    ['a top-level "fields[].value"', (userKey, secret) => ({ "fields[].value": encrypt(secret, userKey) })],
    [
      'login["uris[]"]',
      (userKey, secret) => ({
        login: { ...harmless(userKey).login, "uris[]": { uri: encrypt(secret, userKey) } },
      }),
    ],
    [
      'a top-level "passwordHistory[]"',
      (userKey, secret) => ({ "passwordHistory[]": { password: encrypt(secret, userKey) } }),
    ],
  ]

  it.each(variants)("refuses %s, unseen in the view, for the move and the migrating edit", async (_, plant) => {
    const keyring = await keys()
    const { userKey, user, org } = keyring
    const secret = "keyless item B's real password"
    const cipher = harmless(userKey, plant(userKey, secret))
    // The item view never shows it: it reads only the real places.
    expect(await rendered(cipher, user)).not.toContain(secret)
    expect(unrecognisedPlaces(cipher)).not.toEqual([])
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/doesn't recognise/)
    await expect(
      buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey: await newItemKey(org) })
    ).rejects.toThrow(/doesn't recognise/)
    await expect(buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey: null })).rejects.toThrow(
      /doesn't recognise/
    )
    expect(await migrates(cipher, user)).toBe(false)
  })

  it.each(variants)("never re-encrypts %s, even past the guard", async (_, plant) => {
    const { userKey, user } = await keys()
    const cipher = harmless(userKey, plant(userKey, "keyless item B's real password"))
    await expect(
      rekeyItem({ body: editBody(cipher), attachments: [], from: user, to: await newItemKey(user) })
    ).rejects.toBeInstanceOf(ShareRefusedError)
  })

  it("refuses any property name that reads as a path, even without an EncString below it", async () => {
    const { userKey, user } = await keys()
    for (const name of ["a.b", "uris[]", "x]"]) {
      const cipher = harmless(userKey, { login: { ...harmless(userKey).login, [name]: "plain text" } })
      expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/doesn't recognise/)
      expect(await migrates(cipher, user)).toBe(false)
    }
  })

  it.each(["bankAccount", "driversLicense", "passport", "data", "secureNote"])(
    "refuses an EncString under the unknown top-level property %s",
    async (field) => {
      const { userKey, user } = await keys()
      const secret = encrypt("keyless item C's password", userKey)
      for (const value of [secret, { password: secret }, { login: { password: secret } }, [{ name: secret }]]) {
        const cipher = harmless(userKey, { [field]: value })
        expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/doesn't recognise/)
        expect(await migrates(cipher, user)).toBe(false)
      }
    }
  )

  it("allows EncStrings only under the top-level properties the item view reads", () => {
    const firstSegments = new Set(Object.keys(movePolicy).map((path) => path.split(".")[0]!.replace(/\[\]$/, "")))
    expect(new Set(ITEM_FIELDS)).toEqual(firstSegments)
    // What `decryptCipher` decrypts, beside the item's own key and its password history (`decryptPasswordHistory`).
    expect([...ITEM_FIELDS].sort()).toEqual(
      ["card", "fields", "identity", "key", "login", "name", "notes", "passwordHistory", "sshKey"].sort()
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Every place a move re-encrypts is shown in the item view or checked

const sections: Record<string, CipherType> = {
  login: CipherType.Login,
  card: CipherType.Card,
  identity: CipherType.Identity,
  sshKey: CipherType.SshKey,
}

/** A personal item of the type a path belongs to, with `value` at `path` (`[]`: the first entry of a list). */
function itemWith(path: string, value: string, userKey: Buffer, type?: CipherType): Cipher {
  const section = path.split(".")[0]!
  const cipher = harmless(userKey, {
    type: type ?? sections[section] ?? CipherType.Login,
    login: null,
  }) as Record<string, unknown>
  if (cipher.type === CipherType.Login) {
    cipher.login = { username: null, password: null, totp: null, uris: null }
  }
  let target = cipher
  const segments = path.split(".")
  segments.forEach((segment, index) => {
    const last = index === segments.length - 1
    if (segment.endsWith("[]")) {
      const key = segment.slice(0, -2)
      const entry =
        key === "fields"
          ? { type: FieldType.Text, name: null, value: null, linkedId: null }
          : key === "passwordHistory"
            ? { password: null, lastUsedDate: "2026-01-01T00:00:00.000Z" }
            : key === "uris"
              ? { uri: null, uriChecksum: null, match: null }
              : {}
      target[key] = [entry]
      target = entry as Record<string, unknown>
    } else if (last) {
      target[segment] = value
    } else {
      target[segment] = (target[segment] as Record<string, unknown> | null) ?? {}
      target = target[segment] as Record<string, unknown>
    }
  })
  return cipher as Cipher
}

const vault = {
  userId: "user-1",
  organizationKeys: {},
  items: [],
  folders: [],
  organizations: [],
  collections: [],
  policies: [],
  departedOrganizations: [],
}

/** The item view as the user sees it, every secret revealed; the password history as it is listed when opened. */
async function rendered(cipher: Cipher, user: Awaited<ReturnType<typeof keys>>["user"]): Promise<string> {
  const item = await decryptCipher(cipher, user)
  const view = renderToStaticMarkup(
    createElement(ItemDetail, {
      item,
      vault,
      onEdit: () => undefined,
      onDeleted: () => undefined,
      backLabel: "All items",
      onBack: () => undefined,
      stacked: false,
      focusGate: false,
      onEscape: () => undefined,
    })
  )
  const history = renderToStaticMarkup(
    createElement(PasswordHistoryRows, {
      item,
      entries: await decryptPasswordHistory(cipher, user),
      restorable: false,
      pending: null,
      onRestore: () => undefined,
    })
  )
  // The password history is listed only when the view offers it.
  return view.includes("previous value") ? view + history : view
}

/** A value planted from elsewhere: another item's key, under the same key as the moved item's values. */
const foreign = (userKey: Buffer) => encrypt(node.randomBytes(64), userKey)

/** The account's private key (PKCS#8 DER, about 1200 bytes), as the server holds it: under the user key. */
const privateKeyBlob = (userKey: Buffer) => encrypt(node.randomBytes(1200), userKey)

/** A marker the item view must show; an authenticator key must also parse as one, so its marker is base32. */
function markerFor(path: string): string {
  const random = node.randomBytes(8)
  if (path === "login.totp") {
    return [...random].map((byte) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[byte % 32]).join("") + "JBSWY3DPEHPK3PXP"
  }
  return `marker-${random.toString("hex")}`
}

/**
 * The body a migrating edit re-encrypts when the user changed nothing at the planted place: the item as the server
 * sent it, its bookkeeping left out (`buildCipherRequest` keeps unchanged values as they were).
 */
const editBody = (cipher: Cipher) =>
  Object.fromEntries(Object.entries(cipher).filter(([field]) => !responseOnly.has(field))) as Parameters<
    typeof migrateToItemKey
  >[1]

/** Whether an edit of `cipher` would give it a key of its own, re-encrypting every value (`migrateToItemKey`). */
async function migrates(cipher: Cipher, user: Awaited<ReturnType<typeof keys>>["user"]): Promise<boolean> {
  const result = await migrateToItemKey(cipher.id, editBody(cipher), cipher.attachments, { owner: user, item: user })
  return result !== null
}

describe("the move policy (A-01)", () => {
  const paths = Object.entries(movePolicy)

  it("covers the places Bitwarden's apps model", () => {
    expect(paths.length).toBeGreaterThan(40)
    expect(new Set(paths.map(([, rule]) => rule))).toEqual(new Set(["shown", "checked", "replaced", "refused"]))
  })

  it.each(paths.filter(([, rule]) => rule === "shown"))("shows %s in the item view, and moves it", async (path) => {
    const { userKey, user } = await keys()
    const marker = markerFor(path)
    const cipher = itemWith(path, encrypt(marker, userKey), userKey)
    expect(await rendered(cipher, user)).toContain(marker)
    expect(await shareObstacle(cipher, user, noDownloads)).toBeNull()
    expect(await migrates(cipher, user)).toBe(true)
  })

  // B-1: the view decodes text, the move re-encrypts bytes. Key material planted in a shown place would be shown as
  // replacement characters, if at all, and handed over byte for byte.
  it.each(
    paths
      .filter(([, rule]) => rule === "shown")
      .flatMap(([path]) => [
        [path, "another item's key", foreign] as const,
        [path, "the account's private key", privateKeyBlob] as const,
      ])
  )("refuses %s holding %s, for the move and the migrating edit", async (path, _, plant) => {
    const { userKey, user } = await keys()
    const cipher = itemWith(path, plant(userKey), userKey)
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/isn't text/)
    expect(await migrates(cipher, user)).toBe(false)
  })

  // Every C0 control character but tab, line feed and carriage return, each on its own (NUL alone included).
  const controlCharacters = Array.from({ length: 0x20 }, (_, code) => String.fromCharCode(code)).filter(
    (character) => !"\t\n\r".includes(character)
  )

  it.each(paths.filter(([, rule]) => rule === "shown"))(
    "refuses %s holding any one control character, naming the place, for the move and the migrating edit",
    async (path) => {
      const { userKey, user } = await keys()
      expect(controlCharacters).toHaveLength(29)
      for (const character of controlCharacters) {
        const cipher = itemWith(path, encrypt(`JBSWY3DP${character}EHPK3PXP`, userKey), userKey)
        const obstacle = await shareObstacle(cipher, user, noDownloads)
        expect(obstacle).toMatch(/contains control characters, for example from text pasted from a document/)
        expect(obstacle).toMatch(/remove them/)
        expect(obstacle).not.toMatch(/isn't text/)
        expect(await migrates(cipher, user)).toBe(false)
      }
    }
  )

  it.each(paths.filter(([path, rule]) => rule === "shown" && sections[path.split(".")[0]!] !== undefined))(
    "refuses %s on an item of another type, which the view doesn't show",
    async (path) => {
      const { userKey, user } = await keys()
      const own = sections[path.split(".")[0]!]
      const other = own === CipherType.Login ? CipherType.Card : CipherType.Login
      // Text: binary in a section the view doesn't show already marks the item broken (`NotTextError`).
      const cipher = itemWith(path, encrypt("another item's password", userKey), userKey, other)
      expect(await rendered(cipher, user)).not.toContain("another item's password")
      expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/another item type/)
    }
  )

  it.each(paths.filter(([, rule]) => rule === "checked" || rule === "refused"))(
    "refuses a foreign value in %s",
    async (path) => {
      const { userKey, user } = await keys()
      const planted = path === "key" ? encrypt(node.randomBytes(32), userKey) : foreign(userKey)
      expect(await shareObstacle(itemWith(path, planted, userKey), user, noDownloads)).not.toBeNull()
    }
  )

  it.each(paths.filter(([, rule]) => rule === "replaced"))(
    "never re-encrypts %s from what the server sent",
    async (path) => {
      const { userKey, orgKey, user, org } = await keys()
      const planted = foreign(userKey)
      const cipher = itemWith(path, planted, userKey)
      const request = await buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey: null })
      const sent = path
        .split(".")
        .reduce<unknown>((value, key) => (value as Record<string, unknown>)?.[key], request.cipher)
      if (sent !== null) expect(decrypt(sent, orgKey).equals(decrypt(planted, userKey))).toBe(false)
    }
  )
})

describe("refusals that say what to fix (C-1, C-2)", () => {
  it.each([
    ["name", "name"],
    ["notes", "notes"],
    ["login.password", "password"],
    ["login.totp", "authenticator key"],
    ["fields[].value", "custom fields"],
    ["passwordHistory[].password", "password history"],
    ["card.number", "card details"],
    ["identity.ssn", "identity details"],
    ["sshKey.privateKey", "SSH key"],
  ])("names %s as the %s holding control characters", async (path, place) => {
    const { userKey, user } = await keys()
    const cipher = itemWith(path, encrypt("JBSWY3DP\u000bEHPK3PXP", userKey), userKey)
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(new RegExp(`^This item's ${place} contains`))
  })

  it("keeps binary values apart: they aren't text, whatever the place", async () => {
    const { userKey, user } = await keys()
    const cipher = itemWith("notes", foreign(userKey), userKey)
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/isn't text/)
  })

  it.each(["\n", "\r", "\r\n", "\u0085", "\u2028", "\u2029"])(
    "refuses a name holding the line break %j, which the view clamps, and allows it in notes",
    async (lineBreak) => {
      const { userKey, user } = await keys()
      const named = harmless(userKey, { name: encrypt(`Shared wifi${lineBreak}PIN 4921`, userKey) })
      expect(await shareObstacle(named, user, noDownloads)).toMatch(/name has a line break/)
      expect(await migrates(named, user)).toBe(false)
      const noted = harmless(userKey, { notes: encrypt(`first${lineBreak}second\tthird`, userKey) })
      expect(await shareObstacle(noted, user, noDownloads)).toBeNull()
      expect(await migrates(noted, user)).toBe(true)
    }
  )
})

describe("values checked by kind", () => {
  it("accepts an item's own key, verification code key, checksums, yes/no and linked fields", async () => {
    const { userKey, user } = await keys()
    const itemKey = node.randomBytes(64)
    const sha = node.createHash("sha256").update("https://example.org").digest("base64")
    const cipher = harmless(itemKey, {
      key: encrypt(itemKey, userKey),
      login: {
        username: null,
        password: null,
        totp: encrypt("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP", itemKey),
        uris: [{ uri: encrypt("https://example.org", itemKey), uriChecksum: encrypt(sha, itemKey), match: null }],
      },
      fields: [
        { type: FieldType.Boolean, name: encrypt("Admin", itemKey), value: encrypt("true", itemKey), linkedId: null },
        { type: FieldType.Boolean, name: encrypt("Locked", itemKey), value: null, linkedId: null },
        { type: FieldType.Linked, name: encrypt("Login", itemKey), value: null, linkedId: 100 },
      ],
    })
    expect(await shareObstacle(cipher, user, noDownloads)).toBeNull()
    expect(await rendered(cipher, user)).toContain("Linked to Username")
  })

  it.each(["not a key!", "otpauth://totp/Bank:alice?issuer=Bank", "steam://!!"])(
    "refuses an authenticator key that is text but doesn't parse: %s",
    async (secret) => {
      const { userKey, user } = await keys()
      const cipher = harmless(userKey, {
        login: { username: null, password: null, totp: encrypt(secret, userKey), uris: null },
      })
      expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/authenticator key isn't one this app can read/)
      expect(await migrates(cipher, user)).toBe(false)
    }
  )

  it("refuses a yes/no field holding anything but true or false", async () => {
    const { userKey, user } = await keys()
    const cipher = harmless(userKey, {
      fields: [{ type: FieldType.Boolean, name: encrypt("On", userKey), value: encrypt("hunter2", userKey) }],
    })
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/yes\/no/)
  })

  it("refuses an item key of the wrong size; the move refuses one that doesn't open the item", async () => {
    const { userKey, user, org } = await keys()
    expect(await shareObstacle(harmless(userKey, { key: encrypt(node.randomBytes(32), userKey) }), user)).toMatch(
      /unexpected size/
    )
    const wrong = harmless(userKey, { key: encrypt(node.randomBytes(64), userKey) })
    await expect(
      buildShareRequest({ cipher: wrong, userKey: user, orgKey: org, ...options, itemKey: await newItemKey(org) })
    ).rejects.toThrow(/can't be opened/)
  })

  it("lets an empty list of passkeys through", async () => {
    const { userKey, user } = await keys()
    const cipher = harmless(userKey)
    cipher.login = { ...cipher.login!, fido2Credentials: [] }
    expect(await shareObstacle(cipher, user)).toBeNull()
  })
})

describe("attachments on a move (A-01)", () => {
  /** A history file of `id`, its key wrapped under `key`, read back by a reader that checks what it is asked for. */
  function historyFile(key: Buffer, id = ITEM_ID) {
    const raw = node.randomBytes(64)
    const attachment = { id: "hist-1", fileName: encrypt(HISTORY_FILE_NAME, key), key: encrypt(raw, key), size: "200" }
    const read = vi.fn(async (cipherId: string) => {
      expect(cipherId).toBe(ITEM_ID)
      return new TextEncoder().encode(serializeHistoryFile(id, []))
    })
    return { raw, attachment, read }
  }

  it("moves the item's own history file, re-wrapped from its checked key with a fresh name", async () => {
    const { userKey, orgKey, user, org } = await keys()
    const { raw, attachment, read } = historyFile(userKey)
    const cipher = harmless(userKey, { attachments: [attachment] })
    const inspection = await inspectMove(cipher, user, read)
    expect(inspection.obstacle).toBeNull()
    expect(read).toHaveBeenCalledTimes(1)

    const itemKey = await newItemKey(org)
    const request = await buildShareRequest({
      cipher,
      userKey: user,
      orgKey: org,
      ...options,
      itemKey,
      readAttachment: read,
    })
    const newKey = decrypt(request.cipher.key, orgKey)
    const sent = (request.cipher.attachments2 as Record<string, { fileName: string; key: string }>)["hist-1"]!
    expect(decrypt(sent.fileName, newKey).toString()).toBe(HISTORY_FILE_NAME)
    expect(sent.fileName).not.toBe(attachment.fileName)
    expect(decrypt(sent.key, newKey).equals(raw)).toBe(true)
  })

  it("refuses a history file of another item, one that doesn't parse, and one that can't be downloaded", async () => {
    const { userKey, user } = await keys()
    const other = historyFile(userKey, "22222222-2222-4222-8222-222222222222")
    expect(await shareObstacle(harmless(userKey, { attachments: [other.attachment] }), user, other.read)).toMatch(
      /attachments/
    )
    const { attachment } = historyFile(userKey)
    const garbage = async () => new TextEncoder().encode("another item's password")
    expect(await shareObstacle(harmless(userKey, { attachments: [attachment] }), user, garbage)).toMatch(/attachments/)
    const offline = async () => {
      throw new TypeError("Failed to fetch")
    }
    const errors = console.error
    console.error = () => undefined
    try {
      expect(await shareObstacle(harmless(userKey, { attachments: [attachment] }), user, offline)).toMatch(/Try again/)
    } finally {
      console.error = errors
    }
  })

  it("refuses an attachment whose key isn't 64 bytes, before downloading anything", async () => {
    const { userKey, user } = await keys()
    const read = vi.fn()
    const attachment = {
      id: "hist-1",
      fileName: encrypt(HISTORY_FILE_NAME, userKey),
      key: encrypt(node.randomBytes(1200), userKey),
      size: "200",
    }
    expect(await shareObstacle(harmless(userKey, { attachments: [attachment] }), user, read)).toMatch(/attachments/)
    expect(read).not.toHaveBeenCalled()
  })
})

describe("the authenticator key in the item view", () => {
  it("is withheld with the password where the organization hides passwords", async () => {
    const { userKey, user } = await keys()
    const cipher = harmless(userKey, {
      login: { username: null, password: encrypt("guest-pass", userKey), totp: encrypt("JBSWY3DPEHPK3PXP", userKey) },
    })
    const item = { ...(await decryptCipher(cipher, user)), viewPassword: false }
    const view = renderToStaticMarkup(
      createElement(ItemDetail, {
        item,
        vault,
        onEdit: () => undefined,
        onDeleted: () => undefined,
        backLabel: "All items",
        onBack: () => undefined,
        stacked: false,
        focusGate: false,
        onEscape: () => undefined,
      })
    )
    expect(view).toContain("Verification code: hidden by your organization")
    expect(view).not.toContain("JBSWY3DPEHPK3PXP")
    expect(view).not.toContain("Authenticator key")
  })
})

describe("the item view of a personal item", () => {
  it("shows the password and hidden fields whatever the server says about seeing them", async () => {
    const { userKey, user } = await keys()
    const cipher = harmless(userKey, {
      viewPassword: false,
      fields: [{ type: FieldType.Hidden, name: encrypt("PIN", userKey), value: encrypt("4321", userKey) }],
    })
    const view = await rendered(cipher, user)
    expect(view).toContain("guest-pass")
    expect(view).toContain("4321")
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Review 3: places below or beside the modelled ones, items of unknown types, and the second line on its own

/** Every EncString in `value` that opens under `key`, as text. */
async function openedUnder(value: unknown, key: Awaited<ReturnType<typeof keys>>["user"]): Promise<string[]> {
  const found: string[] = []
  const walk = (entry: unknown) => {
    if (typeof entry === "string" && entry.startsWith("2.")) found.push(entry)
    else if (entry !== null && typeof entry === "object") Object.values(entry).forEach(walk)
  }
  walk(value)
  const opened = await Promise.all(found.map((entry) => decryptString(entry, key).catch(() => null)))
  return opened.filter((text): text is string => text !== null)
}

describe("values nested where the policy expects a value or a list (F-5: M29, M30)", () => {
  /** The item with `change` applied to a copy of it, as the server could send it. */
  const variants: [string, (cipher: Record<string, unknown>, secret: string) => void][] = [
    [
      "login.password as an object",
      (cipher, secret) => void ((cipher.login as Record<string, unknown>).password = { x: secret }),
    ],
    [
      "login.password as a list",
      (cipher, secret) => void ((cipher.login as Record<string, unknown>).password = [secret]),
    ],
    [
      "login.username as an object",
      (cipher, secret) => void ((cipher.login as Record<string, unknown>).username = { toString: secret }),
    ],
    ["fields as an object of one field", (cipher, secret) => void (cipher.fields = { value: secret })],
    [
      "fields as an object of entries",
      (cipher, secret) => void (cipher.fields = { 0: { type: 0, name: null, value: secret } }),
    ],
    [
      "fields as a list of lists",
      (cipher, secret) => void (cipher.fields = [[{ type: 0, name: null, value: secret }]]),
    ],
    ["a field as a bare value", (cipher, secret) => void (cipher.fields = [secret])],
    [
      "a field's value as an object",
      (cipher, secret) => void (cipher.fields = [{ type: 0, name: null, value: { v: secret } }]),
    ],
    [
      "login.uris as an object",
      (cipher, secret) => void ((cipher.login as Record<string, unknown>).uris = { uri: secret }),
    ],
    ["a website as a bare value", (cipher, secret) => void ((cipher.login as Record<string, unknown>).uris = [secret])],
    [
      "login.uris as a list of lists",
      (cipher, secret) => void ((cipher.login as Record<string, unknown>).uris = [[{ uri: secret }]]),
    ],
    [
      "a website's uri as an object",
      (cipher, secret) => void ((cipher.login as Record<string, unknown>).uris = [{ uri: { u: secret } }]),
    ],
    ["passwordHistory as an object", (cipher, secret) => void (cipher.passwordHistory = { password: secret })],
    [
      "passwordHistory as a list of lists",
      (cipher, secret) => void (cipher.passwordHistory = [[{ password: secret }]]),
    ],
    ["a password history entry as a bare value", (cipher, secret) => void (cipher.passwordHistory = [secret])],
    ["notes as a list", (cipher, secret) => void (cipher.notes = [secret])],
    ["notes as an object", (cipher, secret) => void (cipher.notes = { x: secret })],
    ["login as a list", (cipher, secret) => void (cipher.login = [{ password: secret }])],
    ["login as a bare value", (cipher, secret) => void (cipher.login = secret)],
  ]

  it.each(variants)("refuses %s, for the move, the migrating edit and rekeyItem past the guard", async (_, plant) => {
    const { userKey, user, org } = await keys()
    const cipher = harmless(userKey) as unknown as Record<string, unknown>
    cipher.login = { ...(cipher.login as object) }
    plant(cipher, encrypt("keyless item B's real password", userKey))
    const planted = cipher as unknown as Cipher
    expect(unrecognisedPlaces(planted)).not.toEqual([])
    expect(await shareObstacle(planted, user, noDownloads)).toMatch(/doesn't recognise/)
    await expect(
      buildShareRequest({ cipher: planted, userKey: user, orgKey: org, ...options, itemKey: null })
    ).rejects.toThrow(/doesn't recognise/)
    expect(await migrates(planted, user)).toBe(false)
    // The second line on its own: a place below or beside a modelled one inherits nothing from it. It refuses, or
    // (a list of websites that isn't one) drops the value: nothing under the new key opens to it.
    const to = await newItemKey(user)
    const rekeyed = await rekeyItem({ body: editBody(planted), attachments: [], from: user, to }).catch(
      (error: unknown) => {
        expect(error).toBeInstanceOf(ShareRefusedError)
        return null
      }
    )
    if (rekeyed) expect(await openedUnder(rekeyed, to.key)).not.toContain("keyless item B's real password")
  })
})

describe("the second line behind the guard (F-4, F-5: M4b)", () => {
  it("never re-encrypts a passkey, even past the guard", async () => {
    const { userKey, user } = await keys()
    for (const field of ["keyValue", "rpId", "userName", "credentialId"]) {
      expect(mayReencryptAt(["login", "fido2Credentials", ENTRY, field], CipherType.Login)).toBe(false)
    }
    const cipher = harmless(userKey, {
      login: { ...harmless(userKey).login, fido2Credentials: [{ keyValue: foreign(userKey), counter: "0" }] },
    })
    await expect(
      rekeyItem({ body: editBody(cipher), attachments: [], from: user, to: await newItemKey(user) })
    ).rejects.toBeInstanceOf(ShareRefusedError)
  })

  it.each([
    ["card", "number", CipherType.Card],
    ["identity", "ssn", CipherType.Identity],
    ["sshKey", "privateKey", CipherType.SshKey],
    ["login", "password", CipherType.Login],
  ] as const)("re-encrypts %s only on its own type, even past the guard", async (section, field, own) => {
    const { userKey, user } = await keys()
    expect(mayReencryptAt([section, field], own)).toBe(true)
    for (const type of Object.values(CipherType).filter((other) => other !== own)) {
      expect(mayReencryptAt([section, field], type)).toBe(false)
      const cipher = harmless(userKey, { type, login: null, [section]: { [field]: foreign(userKey) } })
      await expect(
        rekeyItem({ body: editBody(cipher), attachments: [], from: user, to: await newItemKey(user) })
      ).rejects.toBeInstanceOf(ShareRefusedError)
    }
  })
})

describe("items of a type this app doesn't show (F-2)", () => {
  // A newer server's bank account, driver's license or passport, and anything else that isn't a type this app shows.
  const types: unknown[] = [0, 6, 7, 8, 9, -1, 1.5, null, true, "1", [1]]

  it.each([6, 7, 8, 42])("shows an item of type %i as unsupported, opening only its name", async (type) => {
    const { userKey, user } = await keys()
    const secret = "account number 1234"
    const cipher = harmless(userKey, {
      type,
      login: null,
      name: encrypt("Bank", userKey),
      notes: encrypt(secret, userKey),
      bankAccount: { accountNumber: encrypt(secret, userKey) },
      fields: [{ type: FieldType.Text, name: encrypt("PIN", userKey), value: encrypt(secret, userKey) }],
    })
    const item = await decryptCipher(cipher, user)
    expect(item).toMatchObject({ name: "Bank", unsupported: true, broken: false, notes: null, fields: [] })
    expect(item).toMatchObject({ canEdit: false, canDelete: false, canRestore: false })
    const view = await rendered(cipher, user)
    expect(view).toContain("Bank")
    expect(view).toContain("Unsupported item")
    expect(view).toContain("can&#x27;t show yet")
    expect(view).not.toContain(secret)
  })

  it.each(types)("refuses to move or re-key an item of type %j", async (type) => {
    const { userKey, user, org } = await keys()
    const cipher = harmless(userKey, { type, login: null, notes: encrypt("notes", userKey) })
    expect(await shareObstacle(cipher, user, noDownloads)).toMatch(/type this app can't show/)
    for (const itemKey of [null, await newItemKey(org)]) {
      await expect(buildShareRequest({ cipher, userKey: user, orgKey: org, ...options, itemKey })).rejects.toThrow(
        /type this app can't show/
      )
    }
    expect(await migrates(cipher, user)).toBe(false)
    expect(mayReencryptAt(["name"], type)).toBe(false)
    await expect(
      rekeyItem({ body: editBody(cipher), attachments: [], from: user, to: await newItemKey(user) })
    ).rejects.toBeInstanceOf(ShareRefusedError)
  })
})

describe("the item's name in the pane (F-3)", () => {
  it("shows a long name whole, wrapped, never clamped", async () => {
    const { userKey, user } = await keys()
    // A token-like single line, as a value moved into the name would be: far more than three lines of the title.
    const name = `otpauth://totp/${"x".repeat(400)}?secret=JBSWY3DPEHPK3PXP`
    const view = await rendered(harmless(userKey, { name: encrypt(name, userKey) }), user)
    const title = /<h2[^>]*data-item-title[^>]*>([^<]*)<\/h2>/.exec(view)
    expect(title?.[1]).toBe(name)
    expect(title?.[0]).not.toMatch(/line-clamp|truncate/)
    expect(title?.[0]).toMatch(/overflow-wrap:anywhere/)
  })
})
