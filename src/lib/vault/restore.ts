import type { Cipher } from "@/lib/api/types"
import { authedFetch } from "@/lib/session"

import type { Vault, VaultItem } from "./decrypt"
import { type ItemDraft, decryptDraft, draftChanged } from "./draft"
import { type HistoryVersion, applySnapshot, visibleVersions } from "./history"
import { loadHistory } from "./history-store"
import { type SavedEdit, keyFor, readKeyFor, updateItem } from "./mutations"
import { keyAllowsWrites, organizationOf } from "./organizations"
import {
  type PasswordHistoryEntry,
  type RestoreTarget,
  applyPasswordHistory,
  decryptPasswordHistory,
} from "./password-history"
import { type ItemSnapshot, RestoreError, snapshotFromDraft } from "./snapshot"
import { validateDraft } from "./validate"

/**
 * Who may put an old value back: only someone who may edit the item and see its passwords. A member whose
 * organization hides passwords could otherwise restore (and so learn, by trying) values they can't see.
 */
export function canRestore(item: VaultItem): boolean {
  return item.canEdit && item.viewPassword && !item.broken && item.deletedDate === null
}

/**
 * Whether restore and Undo are offered for the item: `canRestore`, and for an organization's item a key that writes
 * may use. A changed or unreadable organization key blocks every write to the organization (`org-guard.ts`); the
 * guard refuses the write itself either way, this only keeps the buttons from promising it.
 */
export function canRestoreHere(item: VaultItem, vault: Pick<Vault, "organizations">): boolean {
  if (!canRestore(item)) return false
  if (!item.organizationId) return true
  const organization = organizationOf(vault, item.organizationId)
  return organization !== undefined && keyAllowsWrites(organization)
}

export interface ItemHistory {
  /** The item as the server has it now; newer than the vault's copy when it changed since the last sync. */
  cipher: Cipher
  /** The item's versions, newest first, without entries of edits that never landed. */
  versions: HistoryVersion[]
  /** The item's values now, to compare versions with. */
  current: ItemSnapshot
  passwordHistory: PasswordHistoryEntry[]
  /** Some history file couldn't be read (damaged, or the download failed). */
  damaged: boolean
  /** Some history file comes from a newer version of this client. */
  newer: boolean
}

/**
 * Reads an item's history from the server: its version history file and its password history. Decrypted, so the
 * result lives only in React state or the query cache, never in storage.
 */
export async function loadItemHistory(item: VaultItem, vault: Vault): Promise<ItemHistory> {
  // The item as the server has it now: the list of attachments in the vault may be older than the last edit.
  const cipher = await authedFetch<Cipher>(`/api/ciphers/${encodeURIComponent(item.id)}`)
  // Reading only: a changed organization key blocks restoring, not looking.
  const key = await readKeyFor(cipher, vault)
  const [loaded, current, passwordHistory] = await Promise.all([
    loadHistory(cipher, key),
    decryptDraft(cipher, key),
    decryptPasswordHistory(cipher, key),
  ])
  return {
    cipher,
    versions: visibleVersions(loaded.versions, cipher.revisionDate),
    current: snapshotFromDraft(current),
    passwordHistory,
    damaged: loaded.damaged,
    newer: loaded.newer,
  }
}

async function restoreDraft(
  item: VaultItem,
  vault: Vault,
  change: (current: ItemDraft) => ItemDraft
): Promise<SavedEdit> {
  if (!canRestore(item)) throw new RestoreError("You can't change this item.")
  const key = await keyFor(item.encrypted, vault)
  const original = await decryptDraft(item.encrypted, key)
  const draft = change(original)
  if (!draftChanged(original, draft)) throw new RestoreError("The item already has these values.")
  // Values from the history pass the same checks as typed ones (lengths, websites, authenticator keys).
  const errors = Object.values(validateDraft(draft, original))
  if (errors.length > 0) throw new RestoreError(`This can't be restored: ${errors[0]}`)
  return updateItem(item, original, draft, vault)
}

/**
 * Puts a version back, all of it or one value (`path` from `DiffRow`), through the normal edit path: the item's
 * current state goes into the history first, so a restore can be undone like any edit.
 */
export function restoreVersion(
  item: VaultItem,
  vault: Vault,
  snapshot: ItemSnapshot,
  path = "all"
): Promise<SavedEdit> {
  const folderIds = new Set(vault.folders.map((folder) => folder.id))
  return restoreDraft(item, vault, (current) => applySnapshot(current, snapshot, path, { folderIds }))
}

/** Puts a previous password (or hidden field value) back; the value it replaces goes into the password history. */
export function restorePasswordHistory(
  item: VaultItem,
  vault: Vault,
  entry: string,
  target: RestoreTarget
): Promise<SavedEdit> {
  return restoreDraft(item, vault, (current) => applyPasswordHistory(current, entry, target))
}
