import {
  type Cipher,
  CipherType,
  type IdentityField,
  type SyncResponse,
  identityFields,
  isCipherType,
} from "@/lib/api/types"
import { decryptBytes, decryptOptional, decryptString } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importAuthenticatedKey, takeAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import type { UnlockedKeys } from "@/lib/session"

import {
  type DepartedOrganization,
  type OrgKeyEvidence,
  type OrgKeyTrust,
  type OrgObservation,
  assessOrgKey,
  observeOrganizations,
  orgKeyPin,
} from "./org-trust"
import { type TrustStore, type WriteConfirmation, trustStore } from "./org-trust-store"
import { decryptUri } from "./uri-checksum"

export interface VaultField {
  name: string
  value: string
  type: number
  /** A linked field's target (`linkedFieldLabel`), as the server stored it; null for other fields. */
  linkedId: number | null
}

export interface VaultItem {
  id: string
  /** The item's type; for an `unsupported` item, the server's number, which is none of them. */
  type: CipherType
  name: string
  notes: string | null
  favorite: boolean
  folderId: string | null
  organizationId: string | null
  collectionIds: string[]
  /** The item asks for the master password again before showing its secrets. */
  reprompt: boolean
  /** The organization lets this member see the password, not only use it. */
  viewPassword: boolean
  /** The server lets this account change the item. Personal items are always editable. */
  canEdit: boolean
  /** The server lets this account move the item to the trash or delete it, and restore it from the trash. */
  canDelete: boolean
  canRestore: boolean
  revisionDate: string
  deletedDate: string | null
  /** The item could not be decrypted; only its id and dates are meaningful. */
  broken: boolean
  /**
   * The item is of a type this client doesn't show (a newer server's bank account, driver's license or passport, or
   * any other number): only its name is decrypted, and nothing can be written to it from here.
   */
  unsupported: boolean
  login: {
    username: string | null
    password: string | null
    totp: string | null
    /** The websites, without those whose checksum is invalid (`uri-checksum.ts`). */
    uris: string[]
    /**
     * Index-aligned with `uris`: the website's checksum is present and verified under the item's key. Only such a
     * website may be sent to the server (the icon request, `iconHost`).
     */
    uriVerified: boolean[]
  } | null
  card: {
    cardholderName: string | null
    brand: string | null
    number: string | null
    expMonth: string | null
    expYear: string | null
    code: string | null
  } | null
  identity: Partial<Record<IdentityField, string>> | null
  sshKey: { privateKey: string | null; publicKey: string | null; fingerprint: string | null } | null
  fields: VaultField[]
  /**
   * The item exactly as the server sent it, still encrypted. Edits are built from it so that fields this client
   * doesn't model survive (`payload.ts`). Holds no decrypted data.
   */
  encrypted: Cipher
}

export interface VaultOrganization {
  id: string
  name: string
  /** The account's role in it (`OrganizationRole`), or null when the server didn't say. */
  role: number | null
  /** What the organization's existing data says about its key (`org-trust.ts`). */
  evidence: OrgKeyEvidence
  /** Whether this device may encrypt for the organization: see `org-trust.ts`. */
  trust: OrgKeyTrust
  /** The user marked the key's fingerprint phrase as compared with another member, on this device (`org-trust.ts`). */
  compared: boolean
  /** How the user confirmed writing with the current key on this device; null: the first write will ask. */
  confirmed: WriteConfirmation | null
  /** It appeared on a device that already knew other organizations, and the user hasn't acknowledged it yet. */
  isNew: boolean
  /** It took another organization's name (`org-trust.ts`): writes are blocked until the user reviews it. */
  lookalike: boolean
  /** Its name before a rename the user hasn't acknowledged yet, or null. */
  renamedFrom: string | null
}

export interface VaultCollection {
  id: string
  organizationId: string
  name: string
  /** This member can't add, change or remove the collection's items. */
  readOnly: boolean
  hidePasswords: boolean
  manage: boolean
}

export interface VaultPolicy {
  organizationId: string
  type: number
  enabled: boolean
}

export interface Vault {
  /** The account's user id, which Vaultwarden requires as `encryptedFor` on every item written. */
  userId: string
  /** Organization keys as the server sent them, encrypted to this account's public key. */
  organizationKeys: Record<string, string>
  items: VaultItem[]
  folders: { id: string; name: string }[]
  organizations: VaultOrganization[]
  collections: VaultCollection[]
  policies: VaultPolicy[]
  /** Organizations this device knew that the latest sync no longer has, until the user acknowledges it. */
  departedOrganizations: DepartedOrganization[]
  /** The server's revision date when the vault was synced, in milliseconds (`revision.ts`); set by `vaultQuery`. */
  revision?: number | null
}

export const collator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true })

/** The key an item's values are encrypted with: its own cipher key if it has one, else its owner's key. */
export async function cipherKey(cipher: Cipher, ownerKey: SymmetricKey): Promise<SymmetricKey> {
  // Items with their own key (cipher key encryption) store it encrypted with the owner's key.
  return cipher.key ? takeAuthenticatedKey(await decryptBytes(cipher.key, ownerKey)) : ownerKey
}

/** The key of the item's owner: the account's user key, or the organization's key. */
export async function ownerKey(
  cipher: Pick<Cipher, "organizationId">,
  vault: Pick<Vault, "organizationKeys">,
  keys: UnlockedKeys
): Promise<SymmetricKey> {
  if (!cipher.organizationId) return keys.userKey
  const encrypted = vault.organizationKeys[cipher.organizationId]
  if (!encrypted || !keys.privateKey) throw new Error(`No key for organization ${cipher.organizationId}`)
  return takeAuthenticatedKey(await keys.privateKey.decrypt(encrypted))
}

export async function decryptCipher(cipher: Cipher, ownerKey: SymmetricKey): Promise<VaultItem> {
  const key = await cipherKey(cipher, ownerKey)
  // A type this client doesn't model: its name says which item it is, and nothing else of it is opened.
  if (!isCipherType(cipher.type)) return { ...baseItem(cipher), name: await decryptString(cipher.name, key) }
  const text = (value: string | null | undefined) => decryptOptional(value, key)

  const [name, notes, login, card, identity, sshKey, fields] = await Promise.all([
    decryptString(cipher.name, key),
    text(cipher.notes),
    cipher.login
      ? Promise.all([
          text(cipher.login.username),
          text(cipher.login.password),
          text(cipher.login.totp),
          Promise.all((cipher.login.uris ?? []).map((entry) => decryptUri(entry, key))),
        ]).then(([username, password, totp, decrypted]) => {
          const kept = decrypted.filter(
            (entry): entry is { uri: string; integrity: "verified" | "unchecked" } =>
              Boolean(entry.uri) && entry.integrity !== "invalid"
          )
          return {
            username,
            password,
            totp,
            uris: kept.map((entry) => entry.uri),
            uriVerified: kept.map((entry) => entry.integrity === "verified"),
          }
        })
      : null,
    cipher.card
      ? Promise.all([
          text(cipher.card.cardholderName),
          text(cipher.card.brand),
          text(cipher.card.number),
          text(cipher.card.expMonth),
          text(cipher.card.expYear),
          text(cipher.card.code),
        ]).then(([cardholderName, brand, number, expMonth, expYear, code]) => ({
          cardholderName,
          brand,
          number,
          expMonth,
          expYear,
          code,
        }))
      : null,
    cipher.identity
      ? Promise.all(identityFields.map(async (field) => [field, await text(cipher.identity?.[field])] as const)).then(
          (entries) =>
            Object.fromEntries(entries.filter((entry): entry is [IdentityField, string] => Boolean(entry[1])))
        )
      : null,
    cipher.sshKey
      ? Promise.all([
          text(cipher.sshKey.privateKey),
          text(cipher.sshKey.publicKey),
          text(cipher.sshKey.keyFingerprint),
        ]).then(([privateKey, publicKey, fingerprint]) => ({ privateKey, publicKey, fingerprint }))
      : null,
    Promise.all(
      (cipher.fields ?? []).map(async (field) => ({
        name: (await text(field.name)) ?? "",
        value: (await text(field.value)) ?? "",
        type: field.type,
        linkedId: typeof field.linkedId === "number" ? field.linkedId : null,
      }))
    ),
  ])

  return {
    ...baseItem(cipher),
    name,
    notes,
    login,
    card,
    identity,
    sshKey,
    fields,
  }
}

function baseItem(cipher: Cipher): VaultItem {
  // An item this client can't show can't be changed from here either: no edit, move, trash or restore.
  const unsupported = !isCipherType(cipher.type)
  const canEdit = (cipher.edit ?? true) && !unsupported
  return {
    id: cipher.id,
    type: cipher.type,
    name: "",
    notes: null,
    favorite: cipher.favorite,
    folderId: cipher.folderId,
    organizationId: cipher.organizationId,
    collectionIds: cipher.collectionIds ?? [],
    reprompt: cipher.reprompt === 1,
    // Only an organization withholds passwords: on a personal item the server can't hide a value from its owner, so
    // everything a move hands over is shown (`share-guard.ts`).
    viewPassword: cipher.organizationId ? (cipher.viewPassword ?? true) : true,
    canEdit,
    canDelete: canEdit && cipher.permissions?.delete !== false,
    canRestore: canEdit && cipher.permissions?.restore !== false,
    revisionDate: cipher.revisionDate,
    deletedDate: cipher.deletedDate,
    broken: false,
    unsupported,
    login: null,
    card: null,
    identity: null,
    sshKey: null,
    fields: [],
    encrypted: cipher,
  }
}

/**
 * Decrypts a sync response. One item that fails to decrypt is marked `broken` instead of failing the whole vault.
 * Each organization key is checked against this device's records and the organization's data (`org-trust.ts`), and
 * the sync's organizations are recorded in `store`.
 */
export async function decryptVault(
  sync: SyncResponse,
  keys: UnlockedKeys,
  store: TrustStore = trustStore
): Promise<Vault> {
  const orgKeys = new Map<string, SymmetricKey>()
  const orgPins = new Map<string, string>()
  // Keyed by ids the server chooses: no prototype, so an organization id of "constructor" finds no key.
  const organizationKeys = Object.create(null) as Vault["organizationKeys"]

  await Promise.all(
    sync.profile.organizations.map(async (organization) => {
      organizationKeys[organization.id] = organization.key
      if (!keys.privateKey || !organization.key) return
      try {
        const raw = await keys.privateKey.decrypt(organization.key)
        try {
          orgKeys.set(organization.id, await importAuthenticatedKey(raw))
          if (keys.pinKey) orgPins.set(organization.id, await orgKeyPin(keys.pinKey, organization.id, raw))
        } finally {
          raw.fill(0)
        }
      } catch (error) {
        console.error(error)
      }
    })
  )

  const [items, folders, collections] = await Promise.all([
    Promise.all(
      sync.ciphers.map(async (cipher) => {
        const ownerKey = cipher.organizationId ? orgKeys.get(cipher.organizationId) : keys.userKey
        try {
          if (!ownerKey) throw new Error(`No key for organization ${cipher.organizationId}`)
          return await decryptCipher(cipher, ownerKey)
        } catch (error) {
          console.error(error)
          return { ...baseItem(cipher), name: "Item that could not be decrypted", broken: true }
        }
      })
    ),
    Promise.all(
      sync.folders.map(async (folder) => ({
        id: folder.id,
        name: await decryptString(folder.name, keys.userKey).catch((error: unknown) => {
          console.error(error)
          return "Folder that could not be decrypted"
        }),
      }))
    ),
    Promise.all(
      sync.collections.map(async (collection) => {
        const key = orgKeys.get(collection.organizationId)
        let name: string | null = null
        if (key) {
          name = await decryptString(collection.name, key).catch((error: unknown) => {
            console.error(error)
            return null
          })
        }
        return {
          collection: {
            id: collection.id,
            organizationId: collection.organizationId,
            name: name ?? "Collection that could not be decrypted",
            readOnly: collection.readOnly ?? false,
            hidePasswords: collection.hidePasswords ?? false,
            manage: collection.manage ?? false,
          },
          verified: name !== null,
        }
      })
    ),
  ])

  // The shape checks: every collection name and item of an organization that its key opened (MAC verified), and
  // every one it couldn't.
  const evidence = new Map<string, OrgKeyEvidence>()
  const tally = (organizationId: string, verified: boolean) => {
    const entry = evidence.get(organizationId) ?? { verified: 0, failed: 0 }
    if (verified) entry.verified += 1
    else entry.failed += 1
    evidence.set(organizationId, entry)
  }
  for (const { collection, verified } of collections) tally(collection.organizationId, verified)
  for (const item of items) if (item.organizationId) tally(item.organizationId, !item.broken)

  const observed = sync.profile.organizations.map((organization) => ({
    id: organization.id,
    name: organization.name,
    pin: orgPins.get(organization.id) ?? null,
    evidence: evidence.get(organization.id) ?? { verified: 0, failed: 0 },
  }))
  // Without a pin key (it can't happen after an unlock) nothing is recorded and no key can be written with.
  const { organizations: observations, departed } = keys.pinKey
    ? await observeOrganizations(store, { pinKey: keys.pinKey, userKey: keys.userKey }, sync.profile.id, observed)
    : { organizations: new Map<string, OrgObservation>(), departed: [] }

  const organizations = sync.profile.organizations.map((organization, index): VaultOrganization => {
    const { pin, evidence: orgEvidence } = observed[index]!
    const observation = observations.get(organization.id) ?? {
      trust: assessOrgKey(null, null, orgEvidence),
      confirmed: null,
      isNew: false,
      lookalike: false,
      renamedFrom: null,
    }
    return {
      id: organization.id,
      name: organization.name,
      role: typeof organization.type === "number" ? organization.type : null,
      evidence: orgEvidence,
      trust: pin === null ? { status: "unavailable" } : observation.trust,
      compared: observation.confirmed === "compared",
      confirmed: observation.confirmed,
      isNew: observation.isNew,
      lookalike: observation.lookalike,
      renamedFrom: observation.renamedFrom,
    }
  })

  const byName = <T extends { name: string }>(a: T, b: T) => collator.compare(a.name, b.name)
  return {
    userId: sync.profile.id,
    organizationKeys,
    items: items.sort(byName),
    folders: folders.sort(byName),
    organizations: organizations.sort(byName),
    collections: collections.map((entry) => entry.collection).sort(byName),
    policies: (sync.policies ?? []).map((policy) => ({
      organizationId: policy.organizationId,
      type: policy.type,
      enabled: policy.enabled,
    })),
    departedOrganizations: departed,
  }
}

export { CipherType }
