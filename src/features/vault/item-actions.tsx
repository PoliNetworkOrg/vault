import { useQueryClient } from "@tanstack/react-query"
import { Building2, Clipboard, Ellipsis, FolderTree, Pencil, RotateCcw, Star, Trash2, Type } from "lucide-react"
import { useCallback, useState } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { ConfirmDialog } from "@/components/ui/dialog"
import { type MenuItem, MenuButton } from "@/components/ui/menu"
import { TextField } from "@/components/ui/text-field"
import { cn } from "@/lib/cn"
import { copyValue } from "@/lib/copy"
import { errorMessage } from "@/lib/errors"
import { getKeys } from "@/lib/session"
import { dismissToast, toast } from "@/lib/toast"
import { type Vault, type VaultItem, cipherKey, ownerKey } from "@/lib/vault/decrypt"
import { decryptDraft } from "@/lib/vault/draft"
import {
  ConflictError,
  deleteItemPermanently,
  removeCipher,
  restoreItem,
  storeCipher,
  trashItem,
  updateItem,
} from "@/lib/vault/mutations"
import { canEditHere, canShare, itemAccess } from "@/lib/vault/organizations"

import { announceTrashed, undoToastId } from "./history/undo"
import { LargeTypeDialog } from "./large-type-dialog"
import { CollectionsDialog, ShareDialog } from "./org-dialogs"
import { usePasswordCheck } from "./reprompt-gate"

type Action = "trash" | "restore" | "delete"
/** Actions that ask first: deleting forever always, moving to the trash only for protected items (master password). */
type ConfirmedAction = Exclude<Action, "restore">

function actionCopy(action: ConfirmedAction, name: string) {
  return action === "trash"
    ? {
        title: "Move to the trash?",
        description: "Enter your master password to move this protected item to the trash. You can restore it later.",
        confirm: "Move to trash",
        tone: "neutral" as const,
      }
    : {
        title: `Delete “${name}” forever?`,
        description:
          "It is erased from the server, with its history. This can't be undone from this app: only a backup of the server could bring it back.",
        confirm: "Delete forever",
        tone: "danger" as const,
      }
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
      if (action === "trash") {
        await storeCipher(queryClient, await trashItem(item))
        announceTrashed(queryClient, item)
      } else if (action === "restore") {
        await storeCipher(queryClient, await restoreItem(item))
        toast({ title: "Item restored." })
      } else {
        await deleteItemPermanently(item)
        onDeleted()
        removeCipher(queryClient, item.id)
        dismissToast(undoToastId(item.id))
        toast({ title: "Item deleted forever." })
      }
      return true
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "action"))
      if (action !== "delete") toast({ tone: "error", title: errorMessage(caught, "action") })
      return false
    } finally {
      setPending(false)
    }
  }

  return { run, pending, error, clearError: () => setError(null) }
}

/**
 * Stars or unstars an item through the same edit path as the form: the item is rebuilt from its encrypted copy with
 * only `favorite` changed, nothing is re-encrypted, and a newer change on the server is refused rather than
 * overwritten.
 */
function useFavorite(item: VaultItem, vault: Vault) {
  const queryClient = useQueryClient()
  const [pending, setPending] = useState(false)

  async function toggle() {
    setPending(true)
    try {
      const cipher = item.encrypted
      const key = await cipherKey(cipher, await ownerKey(cipher, vault, getKeys()))
      const original = await decryptDraft(cipher, key)
      const draft = { ...structuredClone(original), favorite: !item.favorite }
      await storeCipher(queryClient, (await updateItem(item, original, draft, vault)).cipher)
      toast({ title: item.favorite ? "Removed from favorites." : "Added to favorites." })
    } catch (caught) {
      console.error(caught)
      toast({
        tone: "error",
        title:
          caught instanceof ConflictError
            ? "Couldn't change favorites: the item changed somewhere else. Sync and try again."
            : `Couldn't change favorites. ${errorMessage(caught, "action")}`,
      })
    } finally {
      setPending(false)
    }
  }

  return { toggle, pending }
}

export interface ItemActionsProps {
  item: VaultItem
  vault: Vault
  /** The item's values are on screen (not behind the re-prompt gate). */
  unlocked: boolean
  onEdit: () => void
  /** The item no longer exists: leave its page. */
  onDeleted: () => void
  /** "hero": Edit and Restore as buttons; "bar": icons only, for the phone's top bar. */
  layout: "hero" | "bar"
  /** The organization being looked at, the default target of "Move to an organization". */
  preferredOrganizationId?: string | null
}

/**
 * The item's actions: the favorite toggle, Edit, and a `⋯` menu (large type, copy name, then Move to trash last); in
 * the trash, Restore and Delete forever. Moving to the trash happens at once, with Undo in the toast (protected items
 * ask for the master password first); deleting forever exists only in the trash, behind a confirmation.
 */
export function ItemActions({
  item,
  vault,
  unlocked,
  onEdit,
  onDeleted,
  layout,
  preferredOrganizationId,
}: ItemActionsProps) {
  const [confirming, setConfirming] = useState<ConfirmedAction | null>(null)
  const [largeType, setLargeType] = useState(false)
  const [organizing, setOrganizing] = useState<"share" | "collections" | null>(null)
  const action = useItemAction(item, onDeleted)
  const favorite = useFavorite(item, vault)
  const password = usePasswordCheck()
  const inTrash = item.deletedDate !== null
  const writable = canEditHere(item, vault)
  const closeLargeType = useCallback(() => setLargeType(false), [])

  async function confirm(form: HTMLFormElement) {
    if (!confirming) return
    if (item.reprompt) {
      const value = new FormData(form).get("password")
      if (!(await password.check(typeof value === "string" ? value : ""))) return
    }
    if (await action.run(confirming)) setConfirming(null)
  }

  const passwordValue = item.viewPassword ? item.login?.password : null
  const menu: MenuItem[] = []
  if (!inTrash && unlocked && passwordValue) {
    menu.push({ label: "Show password in large type", icon: <Type aria-hidden />, onSelect: () => setLargeType(true) })
  }
  if (!item.broken) {
    menu.push({
      label: "Copy item name",
      icon: <Clipboard aria-hidden />,
      onSelect: () => void copyValue(item.name, "Item name"),
    })
  }
  if (unlocked && canShare(item, vault)) {
    menu.push({
      label: "Move to an organization…",
      icon: <Building2 aria-hidden />,
      onSelect: () => setOrganizing("share"),
    })
  }
  if (!inTrash && !item.broken && itemAccess(item, vault).canEditCollections) {
    menu.push({ label: "Collections…", icon: <FolderTree aria-hidden />, onSelect: () => setOrganizing("collections") })
  }
  if (inTrash && layout === "bar" && item.canRestore) {
    menu.push({ label: "Restore", icon: <RotateCcw aria-hidden />, onSelect: () => void action.run("restore") })
  }
  const destructive: MenuItem[] = []
  if (!inTrash && item.canDelete) {
    destructive.push({
      label: "Move to trash",
      icon: <Trash2 aria-hidden />,
      danger: true,
      onSelect: () => (item.reprompt ? setConfirming("trash") : void action.run("trash")),
    })
  }
  if (inTrash && item.canDelete && layout === "bar") {
    destructive.push({
      label: "Delete forever",
      icon: <Trash2 aria-hidden />,
      danger: true,
      onSelect: () => setConfirming("delete"),
    })
  }
  const sections = [{ items: menu }, { items: destructive }].filter((section) => section.items.length > 0)
  const copy = confirming ? actionCopy(confirming, item.name) : null
  const starToggle = writable && unlocked

  return (
    <div className={cn("flex items-center", layout === "hero" ? "gap-2" : "gap-0.5")}>
      {starToggle ? (
        <IconButton
          label={item.favorite ? "Favorite" : "Add to favorites"}
          pressed={item.favorite}
          disabled={favorite.pending}
          onClick={() => void favorite.toggle()}
        >
          <Star className={cn(item.favorite && "fill-current text-accent")} />
        </IconButton>
      ) : (
        item.favorite && (
          <span className="grid size-10 place-items-center text-fg-muted" title="Favorite">
            <Star aria-label="Favorite" className="size-4 fill-current" />
          </span>
        )
      )}
      {layout === "hero" && writable && (
        <Button size="sm" onClick={onEdit} className="h-9">
          <Pencil /> Edit
        </Button>
      )}
      {layout === "hero" && inTrash && item.canRestore && (
        <Button
          size="sm"
          className="h-9"
          loading={action.pending && !confirming}
          onClick={() => void action.run("restore")}
        >
          <RotateCcw /> Restore
        </Button>
      )}
      {layout === "hero" && inTrash && item.canDelete && (
        <Button size="sm" variant="danger" className="h-9" onClick={() => setConfirming("delete")}>
          <Trash2 /> Delete forever
        </Button>
      )}
      {sections.length > 0 && (
        <MenuButton
          label="More actions"
          sections={sections}
          className="inline-flex size-10 items-center justify-center rounded-pn-3 text-fg-muted transition-colors duration-[120ms] hover:bg-hover hover:text-fg aria-expanded:bg-hover pointer-coarse:size-11"
        >
          <Ellipsis aria-hidden className="size-4" />
        </MenuButton>
      )}

      {action.error && !confirming && (
        <p role="alert" className="sr-only">
          {action.error}
        </p>
      )}

      <ConfirmDialog
        open={copy !== null}
        onCancel={() => {
          setConfirming(null)
          action.clearError()
        }}
        onConfirm={(form) => void confirm(form)}
        title={copy?.title ?? ""}
        description={copy?.description}
        confirmLabel={copy?.confirm ?? ""}
        icon={Trash2}
        tone={copy?.tone ?? "danger"}
        pending={action.pending || password.pending}
      >
        {(item.reprompt || action.error) && (
          <div className="flex flex-col gap-3">
            {item.reprompt && (
              <TextField
                label="Master password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                autoFocus
                revealable
                error={password.error}
              />
            )}
            {action.error && (
              <p role="alert" className="rounded-pn-4 bg-danger-bg px-3 py-2 text-[13px] text-danger">
                {action.error}
              </p>
            )}
          </div>
        )}
      </ConfirmDialog>

      {organizing === "share" && (
        <ShareDialog
          item={item}
          vault={vault}
          open
          onClose={() => setOrganizing(null)}
          preferredOrganizationId={preferredOrganizationId}
        />
      )}
      {organizing === "collections" && (
        <CollectionsDialog item={item} vault={vault} open onClose={() => setOrganizing(null)} />
      )}

      {passwordValue && (
        <LargeTypeDialog
          open={largeType}
          onClose={closeLargeType}
          title={`${item.name}: password`}
          value={passwordValue}
        />
      )}
    </div>
  )
}

/** For the list of hero buttons on a phone: the full-width Edit under the cards. */
export function canEditItem(item: VaultItem, vault: Vault): boolean {
  return canEditHere(item, vault)
}
