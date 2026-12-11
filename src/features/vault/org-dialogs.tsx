import { useQueryClient } from "@tanstack/react-query"
import { Building2, FolderTree } from "lucide-react"
import { useState } from "react"

import { Button } from "@/components/ui/button"
import { Dialog, DialogActions } from "@/components/ui/dialog"
import { SelectField } from "@/components/ui/select-field"
import { errorMessage } from "@/lib/errors"
import { toast } from "@/lib/toast"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"
import { storeCipher } from "@/lib/vault/mutations"
import { WriteCancelledError } from "@/lib/vault/org-trust"
import { shareItem, updateItemCollections } from "@/lib/vault/org-writes"
import { confirmedHere, keyAllowsWrites, targetOrganizations, writableCollections } from "@/lib/vault/organizations"

import { CollectionPicker } from "./collection-picker"

const defaultCollections = (vault: Vault, organizationId: string) => {
  const writable = writableCollections(vault, organizationId)
  return writable.length === 1 && writable[0] ? [writable[0].id] : []
}

/**
 * Moves a personal item into an organization: which organization, which collections. The item is encrypted again
 * under the organization's key, through the guardrail; it can't come back to My vault, as in every Bitwarden app.
 */
export function ShareDialog({
  item,
  vault,
  open,
  onClose,
  preferredOrganizationId,
}: {
  item: VaultItem
  vault: Vault
  open: boolean
  onClose: () => void
  /** The organization being looked at, if any. */
  preferredOrganizationId?: string | null
}) {
  const queryClient = useQueryClient()
  const targets = targetOrganizations(vault)
  // The organization being looked at, else the only one there is or the only one confirmed on this device; with
  // several and no clear choice, the user picks (never the first by name, which the server controls).
  const confirmed = targets.filter(confirmedHere)
  const initial =
    targets.find((organization) => organization.id === preferredOrganizationId) ??
    (targets.length === 1 ? targets[0] : confirmed.length === 1 ? confirmed[0] : undefined)
  const [organizationId, setOrganizationId] = useState(initial?.id ?? "")
  const [collectionIds, setCollectionIds] = useState(() => (initial ? defaultCollections(vault, initial.id) : []))
  const [submitted, setSubmitted] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const organization = targets.find((candidate) => candidate.id === organizationId)
  const collectionError = submitted && collectionIds.length === 0 ? "Choose at least one collection." : null
  const organizationError = submitted && !organization ? "Choose an organization." : null
  const blocked = organization && !keyAllowsWrites(organization)

  async function submit() {
    setSubmitted(true)
    if (!organization || collectionIds.length === 0 || blocked) return
    setPending(true)
    setError(null)
    try {
      const cipher = await shareItem(item, vault, { organizationId, collectionIds })
      await storeCipher(queryClient, cipher)
      toast({ title: `Item moved to ${organization.name}.` })
      onClose()
    } catch (caught) {
      if (!(caught instanceof WriteCancelledError)) {
        console.error(caught)
        setError(errorMessage(caught, "action"))
      }
    } finally {
      setPending(false)
    }
  }

  return (
    <>
      <Dialog
        open={open}
        onClose={() => {
          if (!pending) onClose()
        }}
        title="Move to an organization"
        icon={Building2}
        size="md"
        dismissOnBackdrop={false}
        description={
          <div className="flex flex-col gap-2">
            <p>
              Everyone with access to the collections you choose will see this item and its version history, and members
              who manage them can change it. Items can't be moved back to My vault.
            </p>
            <p>
              Before moving it, open the item and reveal every hidden value, and the password history: a compromised
              server could have put another item's secret there.
            </p>
          </div>
        }
      >
        <form
          noValidate
          className="flex flex-col gap-5"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          {targets.length > 1 ? (
            <SelectField
              label="Organization"
              value={organizationId}
              error={organizationError}
              onChange={(event) => {
                setOrganizationId(event.target.value)
                setCollectionIds(defaultCollections(vault, event.target.value))
              }}
            >
              {!organization && (
                <option value="" disabled>
                  Choose an organization
                </option>
              )}
              {targets.map((target) => (
                <option key={target.id} value={target.id}>
                  {target.name}
                </option>
              ))}
            </SelectField>
          ) : (
            organization && (
              <p className="flex items-center gap-2 text-sm">
                <Building2 aria-hidden className="size-4 text-fg-muted" />
                {organization.name}
              </p>
            )
          )}
          {blocked && (
            <p role="alert" className="rounded-pn-4 bg-danger-bg px-3 py-2 text-[13px] text-danger">
              {organization.lookalike
                ? `${organization.name} has the same name as another organization, so nothing can be saved there.`
                : `${organization.name}'s key changed since this device last saw it, so nothing can be saved there.`}{" "}
              Review it from the warning above the list.
            </p>
          )}
          {organization && (
            <CollectionPicker
              vault={vault}
              organizationId={organization.id}
              value={collectionIds}
              onChange={setCollectionIds}
              error={collectionError}
            />
          )}
          {error && (
            <p role="alert" className="rounded-pn-4 bg-danger-bg px-3 py-2 text-[13px] text-danger">
              {error}
            </p>
          )}
          <DialogActions>
            <Button disabled={pending} onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={pending} disabled={!organization || Boolean(blocked)}>
              {pending ? "Moving…" : "Move item"}
            </Button>
          </DialogActions>
        </form>
      </Dialog>
    </>
  )
}

/** Changes which of the organization's collections an item is in. */
export function CollectionsDialog({
  item,
  vault,
  open,
  onClose,
}: {
  item: VaultItem
  vault: Vault
  open: boolean
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const organizationId = item.organizationId ?? ""
  const writable = new Set(writableCollections(vault, organizationId).map((collection) => collection.id))
  const locked = item.collectionIds.filter((id) => !writable.has(id))
  const [collectionIds, setCollectionIds] = useState(() => item.collectionIds.filter((id) => writable.has(id)))
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const empty = collectionIds.length + locked.length === 0

  async function submit() {
    if (empty) return
    setPending(true)
    setError(null)
    try {
      await storeCipher(queryClient, await updateItemCollections(item, vault, collectionIds))
      toast({ title: "Collections saved." })
      onClose()
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "action"))
    } finally {
      setPending(false)
    }
  }

  return (
    <Dialog
      open={open}
      onClose={() => {
        if (!pending) onClose()
      }}
      title="Collections"
      icon={FolderTree}
      size="md"
      dismissOnBackdrop={false}
      description={<p>Choose where this item is shared in its organization.</p>}
    >
      <form
        noValidate
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
      >
        <CollectionPicker
          vault={vault}
          organizationId={organizationId}
          value={collectionIds}
          onChange={setCollectionIds}
          locked={locked}
          error={empty ? "Choose at least one collection." : null}
        />
        {error && (
          <p role="alert" className="rounded-pn-4 bg-danger-bg px-3 py-2 text-[13px] text-danger">
            {error}
          </p>
        )}
        <DialogActions>
          <Button disabled={pending} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={pending} disabled={empty}>
            {pending ? "Saving…" : "Save collections"}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  )
}
