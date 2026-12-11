import { useQueryClient } from "@tanstack/react-query"
import { useEffect, useMemo, useState } from "react"

import { errorMessage } from "@/lib/errors"
import { getKeys } from "@/lib/session"
import { type Vault, type VaultItem, cipherKey, ownerKey } from "@/lib/vault/decrypt"
import { type CreatableType, type ItemDraft, decryptDraft, draftChanged, emptyDraft } from "@/lib/vault/draft"
import { ConflictError, type SavedEdit, createItem, storeCipher, updateItem } from "@/lib/vault/mutations"
import { WriteCancelledError } from "@/lib/vault/org-trust"
import { createOrgItem } from "@/lib/vault/org-writes"
import type { ItemOwner } from "@/lib/vault/organizations"
import { vaultQuery } from "@/lib/vault/query"
import { type DraftErrors, validateDraft } from "@/lib/vault/validate"

/**
 * What the form edits: an existing item, or a new one of a type. A new item's owner starts as the scope being looked
 * at (`defaultOwner`); null when the account can create items nowhere.
 */
export type FormTarget =
  | { kind: "edit"; item: VaultItem }
  | { kind: "create"; type: CreatableType; folderId: string | null; owner: ItemOwner | null }

interface Loaded {
  /** The item as it was when the form opened. Saving builds on this copy, never a newer one from a later sync. */
  item: VaultItem | null
  original: ItemDraft
  draft: ItemDraft
}

export type SaveState =
  | { status: "idle" }
  | { status: "saving" }
  | { status: "conflict" }
  | { status: "error"; message: string }

/**
 * The state and logic of the item form, apart from its markup. The draft is plain React state: it never reaches
 * storage, the URL or the query cache, and it is gone when the form unmounts (locking unmounts the whole vault).
 */
export function useItemForm(target: FormTarget, vault: Vault) {
  const queryClient = useQueryClient()
  const [loaded, setLoaded] = useState<Loaded | null>(() => {
    if (target.kind === "edit") return null
    const draft = emptyDraft(target.type, target.folderId)
    return { item: null, original: draft, draft }
  })
  const [loadError, setLoadError] = useState<string | null>(null)
  const [reloads, setReloads] = useState(0)
  const [submitted, setSubmitted] = useState(false)
  const [save, setSave] = useState<SaveState>({ status: "idle" })
  // Where a new item goes: the user's explicit choice in the form, kept apart from the draft (it isn't item data).
  const [owner, setOwnerState] = useState<ItemOwner | null>(target.kind === "create" ? target.owner : null)

  const editedItem = target.kind === "edit" ? target.item : null
  const editedId = editedItem?.id

  // Decrypts the item into a draft once per item (and per explicit reload), not on every sync, so a sync in the
  // background never replaces what the user is typing.
  useEffect(() => {
    if (!editedItem) return
    let current = true
    const snapshot = editedItem
    ;(async () => {
      const cipher = snapshot.encrypted
      const key = await cipherKey(cipher, await ownerKey(cipher, vault, getKeys()))
      const original = await decryptDraft(cipher, key)
      if (current) setLoaded({ item: snapshot, original, draft: structuredClone(original) })
    })().catch((error: unknown) => {
      console.error(error)
      if (current) setLoadError("This item couldn't be opened for editing.")
    })
    return () => {
      current = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reload only for another item or an explicit reload
  }, [editedId, reloads])

  const draft = loaded?.draft ?? null
  const isEdit = target.kind === "edit"
  const errors: DraftErrors = useMemo(() => {
    if (!loaded) return {}
    const found = validateDraft(loaded.draft, isEdit ? loaded.original : null)
    if (!isEdit && owner && owner.organizationId === undefined) {
      found["owner.organization"] = "Choose where to save the item."
    }
    if (!isEdit && owner?.organizationId && owner.collectionIds.length === 0) {
      found["owner.collections"] = "Choose at least one collection."
    }
    return found
  }, [loaded, isEdit, owner])
  const dirty = loaded ? draftChanged(loaded.original, loaded.draft) : false
  /** The item changed on the server (seen through a sync) since the form opened. */
  const changedElsewhere = Boolean(
    editedItem && loaded?.item && editedItem.encrypted.revisionDate !== loaded.item.encrypted.revisionDate
  )

  /** Changes the draft through a function that may mutate the copy it is given. */
  function update(recipe: (draft: ItemDraft) => void) {
    setLoaded((previous) => {
      if (!previous) return previous
      const next = structuredClone(previous.draft)
      recipe(next)
      return { ...previous, draft: next }
    })
    if (save.status === "error") setSave({ status: "idle" })
  }

  function setOwner(next: ItemOwner) {
    setOwnerState(next)
    if (save.status === "error") setSave({ status: "idle" })
  }

  /** Saves the draft; resolves to the saved item's id (and, for an edit, what it replaced), or null when not saved. */
  async function submit(): Promise<{ id: string; edit: SavedEdit | null } | null> {
    if (!loaded || save.status === "saving") return null
    setSubmitted(true)
    if (Object.keys(errors).length > 0) return null
    // An owner not chosen yet never falls back to the personal vault.
    if (!loaded.item && (!owner || owner.organizationId === undefined)) return null
    setSave({ status: "saving" })
    try {
      const { item, original, draft: current } = loaded
      const organizationId = owner?.organizationId
      // Both go through the organization key guardrail, which asks before the first write to an organization: an
      // edit of an organization's item (and its version history file) in `updateItem`, a new item in `createOrgItem`.
      const edit = item ? await updateItem(item, original, current, vault) : null
      const cipher = edit
        ? edit.cipher
        : organizationId
          ? await createOrgItem(current, vault, { organizationId, collectionIds: owner.collectionIds })
          : await createItem(current, vault)
      await storeCipher(queryClient, cipher)
      setSave({ status: "idle" })
      return { id: cipher.id, edit }
    } catch (error) {
      if (error instanceof WriteCancelledError) {
        setSave({ status: "idle" })
      } else if (error instanceof ConflictError) {
        setSave({ status: "conflict" })
      } else {
        console.error(error)
        setSave({ status: "error", message: errorMessage(error, "save") })
      }
      return null
    }
  }

  /** After a conflict: sync, then start over from the item as it is now. Discards the draft. */
  async function reload() {
    setSave({ status: "saving" })
    try {
      await queryClient.refetchQueries({ queryKey: vaultQuery.queryKey })
      setLoaded(null)
      setSubmitted(false)
      setSave({ status: "idle" })
      setReloads((count) => count + 1)
    } catch (error) {
      console.error(error)
      setSave({ status: "error", message: errorMessage(error, "sync") })
    }
  }

  return {
    draft,
    owner,
    setOwner,
    original: loaded?.original ?? null,
    loadError,
    update,
    errors: submitted ? errors : {},
    dirty,
    changedElsewhere,
    save,
    submit,
    reload,
  }
}

export type ItemForm = ReturnType<typeof useItemForm>
