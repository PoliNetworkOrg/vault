import { useQueryClient } from "@tanstack/react-query"
import { Pencil, RotateCcw, Trash2 } from "lucide-react"
import { type FormEvent, useState } from "react"

import { Button } from "@/components/ui/button"
import { Dialog, DialogActions } from "@/components/ui/dialog"
import { Spinner } from "@/components/ui/spinner"
import { TextField } from "@/components/ui/text-field"
import { formText } from "@/lib/form"
import type { VaultItem } from "@/lib/vault/decrypt"
import { deleteItemPermanently, removeCipher, restoreItem, storeCipher, trashItem } from "@/lib/vault/mutations"

import { usePasswordCheck } from "./reprompt-gate"

type Action = "trash" | "restore" | "delete"
/** Actions that remove the item from view, and so ask first. Restoring doesn't. */
type ConfirmedAction = Exclude<Action, "restore">

const actionCopy: Record<ConfirmedAction, { title: string; description: string; confirm: string }> = {
  trash: {
    title: "Move to the trash?",
    description: "You can restore it from the trash later.",
    confirm: "Move to trash",
  },
  delete: {
    title: "Delete permanently?",
    description: "The item is erased from the server for good. This can't be undone.",
    confirm: "Delete permanently",
  },
}

/** Running an action against the server and putting its result into the vault. Separate from the buttons. */
function useItemAction(item: VaultItem, onDeleted: () => void) {
  const queryClient = useQueryClient()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function run(action: Action): Promise<boolean> {
    setPending(true)
    setError(null)
    try {
      if (action === "trash") await storeCipher(queryClient, await trashItem(item))
      else if (action === "restore") await storeCipher(queryClient, await restoreItem(item))
      else {
        await deleteItemPermanently(item)
        onDeleted()
        removeCipher(queryClient, item.id)
      }
      return true
    } catch (caught) {
      console.error(caught)
      setError(caught instanceof Error ? caught.message : "That didn't work. Try again.")
      return false
    } finally {
      setPending(false)
    }
  }

  return { run, pending, error, clearError: () => setError(null) }
}

/**
 * Edit, trash, restore and permanent delete for the item view. Moving to the trash and deleting are confirmed in a
 * dialog; items with master password re-prompt ask for the password in that dialog too. Editing them asks in the form.
 */
export function ItemActions({
  item,
  onEdit,
  onDeleted,
}: {
  item: VaultItem
  onEdit: () => void
  /** The item no longer exists: leave its page. */
  onDeleted: () => void
}) {
  const [confirming, setConfirming] = useState<ConfirmedAction | null>(null)
  const action = useItemAction(item, onDeleted)
  const password = usePasswordCheck()
  const inTrash = item.deletedDate !== null

  const canEdit = item.canEdit && !item.broken && !inTrash
  const actions: Action[] = inTrash
    ? [...(item.canRestore ? (["restore"] as const) : []), ...(item.canDelete ? (["delete"] as const) : [])]
    : item.canDelete
      ? ["trash"]
      : []

  async function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!confirming) return
    if (item.reprompt && !(await password.check(formText(event.currentTarget, "password")))) return
    if (await action.run(confirming)) setConfirming(null)
  }

  if (!canEdit && actions.length === 0) return null
  const copy = confirming ? actionCopy[confirming] : null

  return (
    <div className="flex flex-wrap items-center gap-2">
      {canEdit && (
        <Button size="sm" onClick={onEdit}>
          <Pencil /> Edit
        </Button>
      )}
      {actions.includes("restore") && (
        <Button
          size="sm"
          disabled={action.pending}
          onClick={() => {
            action.run("restore").catch((error: unknown) => console.error(error))
          }}
        >
          {action.pending && !confirming ? <Spinner /> : <RotateCcw />} Restore
        </Button>
      )}
      {actions.includes("trash") && (
        <Button size="sm" variant="danger" onClick={() => setConfirming("trash")}>
          <Trash2 /> Move to trash
        </Button>
      )}
      {actions.includes("delete") && (
        <Button size="sm" variant="danger" onClick={() => setConfirming("delete")}>
          <Trash2 /> Delete permanently
        </Button>
      )}

      {action.error && !confirming && (
        <p role="alert" className="w-full text-[13px] text-danger">
          {action.error}
        </p>
      )}

      <Dialog
        open={copy !== null}
        onClose={() => {
          if (action.pending) return
          setConfirming(null)
          action.clearError()
        }}
        title={copy?.title ?? ""}
        description={copy?.description}
      >
        <form onSubmit={confirm} className="flex flex-col gap-4">
          {item.reprompt && (
            <TextField
              label="Master password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              autoFocus
              error={password.error}
            />
          )}
          {action.error && (
            <p role="alert" className="rounded-lg bg-danger-bg px-3 py-2 text-[13px] text-danger">
              {action.error}
            </p>
          )}
          <DialogActions>
            <Button
              autoFocus={!item.reprompt}
              disabled={action.pending}
              onClick={() => {
                setConfirming(null)
                action.clearError()
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="danger" disabled={action.pending || password.pending}>
              {(action.pending || password.pending) && <Spinner />}
              {copy?.confirm}
            </Button>
          </DialogActions>
        </form>
      </Dialog>
    </div>
  )
}
