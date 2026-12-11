import { CipherType, type IdentityField } from "@/lib/api/types"

import type { CardDraft, ItemDraft } from "./draft"

/*
 * What a version of an item records. Kept apart from the rest of the history (`history.ts`, loaded on demand) because
 * every edit needs it.
 */

export interface SnapshotField {
  name: string
  value: string
  type: number
}

/** An item's values at one point in time: everything the editor can change, decrypted. */
export interface ItemSnapshot {
  type: CipherType
  name: string
  notes: string
  reprompt: boolean
  /** Folders are per account: shown and restored only when the folder is one of the viewer's own. */
  folderId: string | null
  login: { username: string; password: string; totp: string; uris: string[] } | null
  card: CardDraft | null
  identity: Record<IdentityField, string> | null
  fields: SnapshotField[]
}

export function snapshotFromDraft(draft: ItemDraft): ItemSnapshot {
  return {
    type: draft.type,
    name: draft.name,
    notes: draft.notes,
    reprompt: draft.reprompt,
    folderId: draft.folderId,
    login:
      draft.type === CipherType.Login
        ? {
            username: draft.login.username,
            password: draft.login.password,
            totp: draft.login.totp,
            uris: draft.login.uris.map((uri) => uri.value).filter((uri) => uri.trim() !== ""),
          }
        : null,
    card: draft.type === CipherType.Card ? { ...draft.card } : null,
    identity: draft.type === CipherType.Identity ? { ...draft.identity } : null,
    fields: draft.fields.map(({ name, value, type }) => ({ name, value, type })),
  }
}

/** Whether two snapshots hold the same values. A favorite toggle, for one, changes nothing a version records. */
export function sameSnapshot(a: ItemSnapshot, b: ItemSnapshot): boolean {
  return JSON.stringify(a) === JSON.stringify(b)
}

/** A version, or a value from one, that can't be put back; the message is for the user. */
export class RestoreError extends Error {}
