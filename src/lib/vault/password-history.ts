import { type Cipher, CipherType, FieldType } from "@/lib/api/types"
import { decryptString } from "@/lib/crypto/enc-string"
import type { SymmetricKey } from "@/lib/crypto/symmetric-key"

import type { ItemDraft } from "./draft"

/**
 * Bitwarden's password history: the item's previous passwords, and previous values of hidden custom fields stored as
 * "Field name: value". Every Bitwarden client adds to it when it changes a password, so it also covers edits made in
 * other apps. Newest first, at most `PASSWORD_HISTORY_LIMIT` entries.
 */
export interface PasswordHistoryEntry {
  value: string
  lastUsedDate: string
}

/** Where restoring an entry puts it: the login's password, or the hidden field it came from. */
export type RestoreTarget = { kind: "password" } | { kind: "field"; name: string; value: string }

export async function decryptPasswordHistory(cipher: Cipher, key: SymmetricKey): Promise<PasswordHistoryEntry[]> {
  const entries = cipher.passwordHistory ?? []
  return Promise.all(
    entries.map(async (entry) => ({
      value: await decryptString(entry.password, key),
      lastUsedDate: entry.lastUsedDate,
    }))
  )
}

/**
 * An entry "PIN: 1234" belongs to the item's hidden field "PIN" when it has one (the longest matching name wins);
 * anything else is a previous password, restorable only on a login.
 */
export function restoreTarget(
  entry: string,
  item: { type: CipherType; fields: { name: string; type: number }[] }
): RestoreTarget | null {
  const hidden = item.fields
    .filter((field) => field.type === FieldType.Hidden && field.name !== "")
    .sort((a, b) => b.name.length - a.name.length)
  for (const field of hidden) {
    const prefix = `${field.name}: `
    if (entry.startsWith(prefix)) return { kind: "field", name: field.name, value: entry.slice(prefix.length) }
  }
  return item.type === CipherType.Login ? { kind: "password" } : null
}

/** The draft that puts a history entry back. The edit then records the value it replaces in the history. */
export function applyPasswordHistory(current: ItemDraft, entry: string, target: RestoreTarget): ItemDraft {
  const draft = structuredClone(current)
  if (target.kind === "password") {
    draft.login.password = entry
    return draft
  }
  const field = draft.fields.find((candidate) => candidate.type === FieldType.Hidden && candidate.name === target.name)
  if (field) field.value = target.value
  return draft
}
