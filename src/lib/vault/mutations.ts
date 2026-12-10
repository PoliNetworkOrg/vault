import type { QueryClient } from "@tanstack/react-query"

import { ApiError } from "@/lib/api/client"
import type { Cipher } from "@/lib/api/types"
import { authedFetch, getKeys } from "@/lib/session"

import { type Vault, type VaultItem, cipherKey, collator, decryptCipher, ownerKey } from "./decrypt"
import type { ItemDraft } from "./draft"
import { orgWriteKey } from "./org-guard"
import { buildCipherRequest } from "./payload"
import { vaultQuery } from "./query"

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
 * The key that encrypts an existing item's values, resolved from its encrypted form at the moment of writing. An
 * organization's key only through the guardrail (`org-guard.ts`), so a changed or unconfirmed key writes nothing.
 */
async function keyFor(cipher: Cipher, vault: Vault) {
  const owner = cipher.organizationId ? await orgWriteKey(vault, cipher.organizationId) : getKeys().userKey
  return cipherKey(cipher, owner)
}

/** Creates a personal item. New items are encrypted with the user key (see the PR on cipher key encryption). */
export async function createItem(draft: ItemDraft, vault: Vault): Promise<Cipher> {
  const body = await buildCipherRequest({
    draft,
    existing: null,
    key: getKeys().userKey,
    userId: vault.userId,
    now: new Date(),
  })
  return authedFetch<Cipher>("/api/ciphers", { method: "POST", ...jsonBody(body) })
}

/**
 * Saves an edit. Vaultwarden rejects a stale `lastKnownRevisionDate` only when it is more than a second behind, so
 * the item's current revision is checked exactly first; the server's own check still covers the moment in between.
 */
export async function updateItem(item: VaultItem, original: ItemDraft, draft: ItemDraft, vault: Vault) {
  if (!item.canEdit) throw new Error("You can't edit this item")
  const cipher = item.encrypted
  const current = await authedFetch<Cipher>(cipherPath(cipher.id))
  if (current.revisionDate !== cipher.revisionDate) throw new ConflictError()

  const body = await buildCipherRequest({
    draft,
    existing: { cipher, original },
    key: await keyFor(cipher, vault),
    userId: vault.userId,
    now: new Date(),
  })
  try {
    return await authedFetch<Cipher>(cipherPath(cipher.id), { method: "PUT", ...jsonBody(body) })
  } catch (error) {
    if (error instanceof ApiError && error.status === 400 && /out of date/i.test(error.message)) {
      throw new ConflictError()
    }
    throw error
  }
}

/** Moves an item to the trash and returns it as the server now has it. */
export async function trashItem(item: Pick<VaultItem, "id">): Promise<Cipher> {
  await authedFetch(`${cipherPath(item.id)}/delete`, { method: "PUT" })
  return authedFetch<Cipher>(cipherPath(item.id))
}

export function restoreItem(item: Pick<VaultItem, "id">): Promise<Cipher> {
  return authedFetch<Cipher>(`${cipherPath(item.id)}/restore`, { method: "PUT" })
}

export async function deleteItemPermanently(item: Pick<VaultItem, "id">): Promise<void> {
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
