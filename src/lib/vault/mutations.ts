import type { QueryClient } from "@tanstack/react-query"

import { ApiError } from "@/lib/api/client"
import type { Cipher } from "@/lib/api/types"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"
import { authedFetch, getEmail, getKeys } from "@/lib/session"

import { type Vault, type VaultItem, cipherKey, collator, decryptCipher, ownerKey } from "./decrypt"
import type { ItemDraft } from "./draft"
import type { PendingHistory } from "./history-store"
import { ShareRefusedError, itemKeysEnabled, newItemKey, rekeyItem } from "./item-key"
import { orgWriteKey } from "./org-guard"
import { type CipherRequest, buildCipherRequest } from "./payload"
import { vaultQuery } from "./query"
import { inspectMove } from "./share-guard"
import { type ItemSnapshot, sameSnapshot, snapshotFromDraft } from "./snapshot"

/** The history code (parsing, attachments) loads with the first edit, not with the vault. */
const historyStore = () => import("./history-store")

/** The item changed on the server since it was loaded; saving would overwrite someone else's change. */
export class ConflictError extends Error {
  constructor() {
    super("This item was changed somewhere else since you opened it.")
  }
}

const cipherPath = (id: string) => `/api/ciphers/${encodeURIComponent(id)}`

const jsonBody = (body: unknown): RequestInit => ({
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
})

/**
 * The keys of an existing item, resolved from its encrypted form at the moment of writing: its owner's key and the
 * key that encrypts its values (its item key, else the owner's key). An organization's key only through the guardrail
 * (`org-guard.ts`), so a changed or unconfirmed key writes nothing: neither the edit nor its version history file, nor
 * a restore or an Undo, which are edits too.
 */
export async function writeKeysFor(cipher: Cipher, vault: Vault): Promise<{ owner: SymmetricKey; item: SymmetricKey }> {
  const owner = cipher.organizationId ? await orgWriteKey(vault, cipher.organizationId) : getKeys().userKey
  return { owner, item: await cipherKey(cipher, owner) }
}

/** The key that encrypts an existing item's values, through the guardrail (`writeKeysFor`). */
export async function keyFor(cipher: Cipher, vault: Vault) {
  return (await writeKeysFor(cipher, vault)).item
}

/**
 * The key that decrypts an existing item, for reading only (its history, for one). Never encrypt with it: an
 * organization's key here has not been through the guardrail.
 */
export async function readKeyFor(cipher: Cipher, vault: Vault) {
  return cipherKey(cipher, await ownerKey(cipher, vault, getKeys()))
}

/** Creates a personal item, under an item key of its own where the server stores them (`item-key.ts`). */
export async function createItem(draft: ItemDraft, vault: Vault): Promise<Cipher> {
  const userKey = getKeys().userKey
  const itemKey = (await itemKeysEnabled()) ? await newItemKey(userKey) : null
  const body = await buildCipherRequest({
    draft,
    existing: null,
    key: itemKey?.key ?? userKey,
    wrappedItemKey: itemKey?.wrapped ?? null,
    userId: vault.userId,
    now: new Date(),
  })
  return authedFetch<Cipher>("/api/ciphers", { method: "POST", ...jsonBody(body) })
}

/**
 * An item without a key of its own gets one with its next edit, as current Bitwarden clients do: the whole edit
 * (built under the owner's key) is encrypted again under a new item key wrapped under `owner`, its version history
 * files re-wrapped (`rekeyItem`). A website keeps a checksum only if its own verified: one the user typed in this edit
 * has a fresh one (`buildCipherRequest`), one left as it was keeps what it had, and none is computed for a value the
 * user didn't type (`vouchedUris`). `attachments` are the item's as the server listed them just now.
 *
 * Re-encrypting under a new key is what a move into an organization does, so it passes the same guard first
 * (`inspectMove` in `share-guard.ts`): otherwise a value the server planted where the view doesn't show it would come
 * out verifying under the item's own key, laundered for the next move. An item the guard refuses, or that can't be
 * re-encrypted faithfully, is edited without the migration; null then. Exported for `share-guard.test.ts`.
 */
export async function migrateToItemKey(
  id: string,
  body: CipherRequest,
  attachments: Cipher["attachments"],
  keys: { owner: SymmetricKey; item: SymmetricKey }
): Promise<{ body: CipherRequest; key: SymmetricKey } | null> {
  const inspection = await inspectMove({ ...body, id, attachments }, keys.item)
  if (inspection.obstacle !== null) return null
  const itemKey = await newItemKey(keys.owner)
  try {
    const rekeyed = await rekeyItem({
      body,
      attachments: inspection.attachments,
      from: keys.item,
      to: itemKey,
    })
    return { body: { ...body, ...rekeyed, name: rekeyed.name as string }, key: itemKey.key }
  } catch (error) {
    if (!(error instanceof ShareRefusedError)) throw error
    console.error(error)
    return null
  }
}

export interface SavedEdit {
  /** The item as the server has it after the edit. */
  cipher: Cipher
  /** The item's values before the edit, for Undo; null when the edit changed nothing a version records (a favorite). */
  before: ItemSnapshot | null
  /** Whether the state before the edit went into the item's version history. */
  history: "saved" | "unchanged" | "failed"
}

/**
 * Saves an edit, with the item's previous state in its version history. The order is what keeps the history honest:
 *
 * 1. The item's current revision is checked exactly (Vaultwarden itself only refuses a copy more than a second out of
 *    date), so a stale edit stops before anything is written. The keys come through the guardrail; an item without a
 *    key of its own is given one with this edit, where the server stores them (`migrateToItemKey`).
 * 2. A new history file with the state being replaced is uploaded (`prepareHistory`), under the key the item has
 *    once the edit lands (the new item key, for a migrating edit). An edit never lands without its
 *    version. If the history can't be written (attachments disabled, storage full), the edit still goes ahead and
 *    the caller says so (`history: "failed"`).
 * 3. The edit is sent.
 * 4. Landed: the old history files are deleted. Refused: the new file is deleted, so no version describes a change
 *    that never happened. No answer: the item's revision decides which of the two it was.
 */
export async function updateItem(
  item: VaultItem,
  original: ItemDraft,
  draft: ItemDraft,
  vault: Vault,
  now = new Date()
): Promise<SavedEdit> {
  if (!item.canEdit) throw new Error("You can't edit this item")
  const cipher = item.encrypted
  let current = await authedFetch<Cipher>(cipherPath(cipher.id))
  if (current.revisionDate !== cipher.revisionDate) throw new ConflictError()

  const keys = await writeKeysFor(cipher, vault)
  // A history file an earlier refused edit left behind would keep the item from ever getting its own key.
  current = {
    ...current,
    attachments: await (await historyStore()).removeOrphanedHistory(cipher.id, current.attachments),
  }
  let body = await buildCipherRequest({
    draft,
    existing: { cipher, original },
    key: keys.item,
    userId: vault.userId,
    now,
  })
  let writeKey = keys.item
  if (!cipher.key && (await itemKeysEnabled())) {
    const migrated = await migrateToItemKey(cipher.id, body, current.attachments, keys)
    if (migrated) {
      body = migrated.body
      writeKey = migrated.key
    }
  }

  const before = snapshotFromDraft(original)
  const changed = !sameSnapshot(before, snapshotFromDraft(draft))
  let pending: PendingHistory | null = null
  if (changed) {
    try {
      const { prepareHistory } = await historyStore()
      pending = await prepareHistory({
        current,
        key: keys.item,
        writeKey,
        before,
        author: { id: vault.userId, email: getEmail() },
        now,
      })
    } catch (error) {
      console.error(error)
    }
  }

  let saved: Cipher
  try {
    saved = await authedFetch<Cipher>(cipherPath(cipher.id), { method: "PUT", ...jsonBody(body) })
  } catch (error) {
    if (pending) await settleFailedEdit(cipher, pending, error)
    if (error instanceof ApiError && error.status === 400 && /out of date/i.test(error.message)) {
      throw new ConflictError()
    }
    throw error
  }

  if (pending) {
    await (await historyStore()).commitHistory(pending)
    const gone = new Set(pending.replaced)
    saved = { ...saved, attachments: saved.attachments?.filter((attachment) => !gone.has(attachment.id)) ?? null }
  }
  return {
    cipher: saved,
    before: changed ? before : null,
    history: !changed ? "unchanged" : pending ? "saved" : "failed",
  }
}

/** After a failed save: keep the new history file only if the edit reached the server after all. */
async function settleFailedEdit(cipher: Cipher, pending: PendingHistory, error: unknown): Promise<void> {
  // A 4xx answer is a refusal: nothing changed.
  const refused = error instanceof ApiError && error.status >= 400 && error.status < 500
  let landed = false
  if (!refused) {
    try {
      landed = (await authedFetch<Cipher>(cipherPath(cipher.id))).revisionDate !== cipher.revisionDate
    } catch (check) {
      // Can't tell. Both files stay; the new version stays hidden while the item's revision is unchanged.
      console.error(check)
      return
    }
  }
  const { commitHistory, discardHistory } = await historyStore()
  if (landed) await commitHistory(pending)
  else await discardHistory(pending)
}

/** Moves an item to the trash and returns it as the server now has it. */
export async function trashItem(item: Pick<VaultItem, "id">): Promise<Cipher> {
  await authedFetch(`${cipherPath(item.id)}/delete`, { method: "PUT" })
  return authedFetch<Cipher>(cipherPath(item.id))
}

export function restoreItem(item: Pick<VaultItem, "id">): Promise<Cipher> {
  return authedFetch<Cipher>(`${cipherPath(item.id)}/restore`, { method: "PUT" })
}

/**
 * Erases an item from the server. Only items already in the trash: deleting is always trash first, so a slip of the
 * hand can be undone. The server keeps no copy; only a server backup can bring the item back.
 */
export async function deleteItemPermanently(item: Pick<VaultItem, "id" | "deletedDate">): Promise<void> {
  if (!item.deletedDate) throw new Error("Only items in the trash can be deleted permanently")
  await authedFetch(cipherPath(item.id), { method: "DELETE" })
}

/**
 * Puts the server's answer to a write into the decrypted vault in the query cache, instead of syncing everything
 * again. The cipher is decrypted like the ones from a sync; a failure marks it broken, as a sync would.
 */
export async function storeCipher(queryClient: QueryClient, cipher: Cipher): Promise<void> {
  const vault = queryClient.getQueryData(vaultQuery.queryKey)
  if (!vault) return
  let item: VaultItem
  try {
    item = await decryptCipher(cipher, await ownerKey(cipher, vault, getKeys()))
  } catch (error) {
    console.error(error)
    // Refetch rather than guess: the full sync marks what can't be decrypted.
    await queryClient.invalidateQueries({ queryKey: vaultQuery.queryKey })
    return
  }
  queryClient.setQueryData(vaultQuery.queryKey, (previous) => {
    if (!previous) return previous
    const items = previous.items.filter((candidate) => candidate.id !== item.id)
    items.push(item)
    items.sort((a, b) => collator.compare(a.name, b.name))
    return { ...previous, items }
  })
}

export function removeCipher(queryClient: QueryClient, id: string): void {
  queryClient.setQueryData(vaultQuery.queryKey, (previous) =>
    previous ? { ...previous, items: previous.items.filter((item) => item.id !== id) } : previous
  )
}
