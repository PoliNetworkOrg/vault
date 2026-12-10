import type { QueryClient } from "@tanstack/react-query"

import { errorMessage } from "@/lib/errors"
import { toast } from "@/lib/toast"
import type { VaultItem } from "@/lib/vault/decrypt"
import { ConflictError, type SavedEdit, restoreItem, storeCipher } from "@/lib/vault/mutations"
import { vaultQuery } from "@/lib/vault/query"
import { type ItemSnapshot, RestoreError } from "@/lib/vault/snapshot"

/** Who may undo an edit: the same people who may restore a version (`canRestore` in `restore.ts`). */
const mayUndo = (item: VaultItem) => item.canEdit && item.viewPassword && !item.broken

/** The id of an item's Undo toast; deleting the item forever dismisses it. */
export const undoToastId = (itemId: string) => `undo-${itemId}`

const historyFailed = "This change couldn't be added to the item's version history."

/**
 * The toast after an edit: "Item saved." with Undo, which puts the previous values back through the restore path (so
 * the undo is itself an edit with its own version). The values to put back stay in the toast's closure, in memory,
 * until the toast goes; locking dismisses every toast (`main.tsx`).
 */
export function announceEdit(queryClient: QueryClient, item: VaultItem, edit: SavedEdit, title: string): void {
  const before = edit.before
  toast({
    // One Undo per item: a newer change replaces the toast whose Undo it would conflict with.
    id: undoToastId(item.id),
    tone: edit.history === "failed" ? "warning" : "success",
    title,
    description: edit.history === "failed" ? historyFailed : undefined,
    action:
      before && mayUndo(item)
        ? { label: "Undo", onAction: () => void undoEdit(queryClient, item.id, before) }
        : undefined,
  })
}

/** The item as the vault in the query cache has it now: after the edit, and after any sync since. */
function latest(queryClient: QueryClient, id: string) {
  const vault = queryClient.getQueryData(vaultQuery.queryKey)
  const item = vault?.items.find((candidate) => candidate.id === id)
  return vault && item ? { vault, item } : null
}

export async function undoEdit(queryClient: QueryClient, id: string, before: ItemSnapshot): Promise<void> {
  const found = latest(queryClient, id)
  if (!found) {
    toast({ tone: "error", title: "Couldn't undo: the item is no longer in your vault." })
    return
  }
  try {
    const { restoreVersion } = await import("@/lib/vault/restore")
    const edit = await restoreVersion(found.item, found.vault, before)
    await storeCipher(queryClient, edit.cipher)
    toast({
      id: undoToastId(id),
      tone: edit.history === "failed" ? "warning" : "success",
      title: "Change undone.",
      description: edit.history === "failed" ? historyFailed : undefined,
    })
  } catch (error) {
    console.error(error)
    toast({
      tone: "error",
      title:
        error instanceof ConflictError
          ? "Couldn't undo: the item changed somewhere else. Open its history to restore a version."
          : `Couldn't undo. ${error instanceof RestoreError ? error.message : errorMessage(error, "action")}`,
    })
  }
}

/** Moving to the trash is undone by restoring the item, for as long as the toast is up. */
export function announceTrashed(queryClient: QueryClient, item: Pick<VaultItem, "id" | "canRestore">): void {
  toast({
    id: undoToastId(item.id),
    title: "Item moved to the trash.",
    action: item.canRestore
      ? {
          label: "Undo",
          onAction: () => {
            restoreItem(item)
              .then((cipher) => storeCipher(queryClient, cipher))
              .then(
                () => toast({ id: undoToastId(item.id), title: "Item restored." }),
                (error: unknown) => {
                  console.error(error)
                  toast({ tone: "error", title: `Couldn't restore the item. ${errorMessage(error, "action")}` })
                }
              )
          },
        }
      : undefined,
  })
}
