import { type QueryClient, useQueryClient } from "@tanstack/react-query"
import { Copy, FingerprintPattern, ShieldAlert } from "lucide-react"
import { useEffect, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { ConfirmDialog, Dialog } from "@/components/ui/dialog"
import { InlineAlert } from "@/components/ui/inline-alert"
import { copyValue } from "@/lib/copy"
import { errorMessage } from "@/lib/errors"
import { toast } from "@/lib/toast"
import type { Vault, VaultOrganization } from "@/lib/vault/decrypt"
import {
  acknowledgeOrganizationNotices,
  confirmOrgKey,
  reviewLookalike,
  setWriteConfirmer,
} from "@/lib/vault/org-guard"
import type { WriteConfirmationRequest } from "@/lib/vault/org-trust"
import type { WriteConfirmation } from "@/lib/vault/org-trust-store"
import { vaultQuery } from "@/lib/vault/query"

import { Phrase } from "./org-fingerprint"

/**
 * The guardrail's side of the UI (`src/lib/vault/org-trust.ts`): the confirmation before the first write to an
 * organization, the warning when an organization's key changed and the deliberate way to trust a new one, and the
 * notices about organizations that appear, imitate a known one, or disappear.
 */

/** Changes one organization of the vault in memory, after a decision this device just recorded. */
export function patchOrganization(queryClient: QueryClient, id: string, patch: Partial<VaultOrganization>) {
  queryClient.setQueryData(vaultQuery.queryKey, (previous) =>
    previous
      ? {
          ...previous,
          organizations: previous.organizations.map((entry) => (entry.id === id ? { ...entry, ...patch } : entry)),
        }
      : previous
  )
}

/** After trusting a key: sync, so the vault's trust state is computed again from the new pin. */
function useResync() {
  const queryClient = useQueryClient()
  return () => queryClient.refetchQueries({ queryKey: vaultQuery.queryKey })
}

/** "Trust the new key", behind a checkbox the user has to tick. */
function ChangedKeyDialog({
  vault,
  organization,
  onClose,
}: {
  vault: Vault
  organization: VaultOrganization | null
  onClose: () => void
}) {
  const [checked, setChecked] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const resync = useResync()
  const name = organization?.name ?? ""

  async function trust() {
    if (!organization || !checked) return
    setPending(true)
    setError(null)
    try {
      await confirmOrgKey(vault, organization.id)
      await resync()
      toast({ title: `${name}'s new key is trusted on this device.` })
      setChecked(false)
      onClose()
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "action"))
    } finally {
      setPending(false)
    }
  }

  return (
    <ConfirmDialog
      open={organization !== null}
      onCancel={() => {
        setChecked(false)
        setError(null)
        onClose()
      }}
      onConfirm={() => void trust()}
      title={`${name}'s key changed`}
      icon={ShieldAlert}
      tone="danger"
      cancelLabel="Keep blocking"
      confirmLabel="Trust the new key"
      pending={pending}
      description={
        <div className="flex flex-col gap-2">
          <p>
            The server now gives this account a different key for {name} than the one this device saw before. An
            organization's key rarely changes. If the server was tampered with, whoever did it could read everything
            saved to {name} with the new key.
          </p>
          <p>
            Until you trust it, nothing can be saved to {name} from this device. Items you can already see stay
            readable. Ask an owner of {name} whether they changed the key before you continue. The next time you save to{" "}
            {name}, you'll see the new key's fingerprint phrase to compare.
          </p>
        </div>
      }
    >
      <Checkbox
        name="confirm"
        label={`An owner of ${name} told me they changed its key`}
        checked={checked}
        onChange={(event) => setChecked(event.target.checked)}
        required
      />
      {error && (
        <p role="alert" className="rounded-pn-4 bg-danger-bg px-3 py-2 text-[13px] text-danger">
          {error}
        </p>
      )}
    </ConfirmDialog>
  )
}

/** Lets a look-alike organization be written to, behind a checkbox, after the user checked with an owner. */
function LookalikeDialog({ organization, onClose }: { organization: VaultOrganization | null; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [checked, setChecked] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const name = organization?.name ?? ""

  async function allow() {
    if (!organization || !checked) return
    setPending(true)
    setError(null)
    try {
      await reviewLookalike(organization.id, organization.name)
      patchOrganization(queryClient, organization.id, { lookalike: false })
      toast({ title: `Saving to ${name} is no longer blocked on this device.` })
      setChecked(false)
      onClose()
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "action"))
    } finally {
      setPending(false)
    }
  }

  return (
    <ConfirmDialog
      open={organization !== null}
      onCancel={() => {
        setChecked(false)
        setError(null)
        onClose()
      }}
      onConfirm={() => void allow()}
      title={`Is ${name} who it says it is?`}
      icon={ShieldAlert}
      tone="danger"
      cancelLabel="Keep blocking"
      confirmLabel="Allow saving to it"
      pending={pending}
      description={
        <div className="flex flex-col gap-2">
          <p>
            Another organization, in your vault now or one this device knew, is also called {name}, and this one is new
            or was just renamed to that name. A tampered server could create or rename an organization to collect what
            you save, and hide the real one.
          </p>
          <p>
            Its items stay readable. Ask an owner of {name} whether this organization is theirs before you allow saving
            to it.
          </p>
        </div>
      }
    >
      <Checkbox
        name="confirm"
        label={`An owner of ${name} told me this organization is theirs`}
        checked={checked}
        onChange={(event) => setChecked(event.target.checked)}
        required
      />
      {error && (
        <p role="alert" className="rounded-pn-4 bg-danger-bg px-3 py-2 text-[13px] text-danger">
          {error}
        </p>
      )}
    </ConfirmDialog>
  )
}

/** Dismisses the notices of these organizations, on this device and in the vault in memory. */
function useAcknowledge() {
  const queryClient = useQueryClient()
  return async (ids: string[]) => {
    try {
      await acknowledgeOrganizationNotices(ids)
      queryClient.setQueryData(vaultQuery.queryKey, (previous) =>
        previous
          ? {
              ...previous,
              organizations: previous.organizations.map((entry) =>
                ids.includes(entry.id) ? { ...entry, isNew: false, renamedFrom: null } : entry
              ),
              departedOrganizations: previous.departedOrganizations.filter((entry) => !ids.includes(entry.id)),
            }
          : previous
      )
    } catch (error) {
      console.error(error)
      toast({ tone: "error", title: errorMessage(error, "action") })
    }
  }
}

const listFormat = new Intl.ListFormat("en", { type: "conjunction" })
const listNames = (names: string[]) => listFormat.format(names)

/**
 * Alerts above the list, most serious first: a changed key, a look-alike organization (both block saving to it, one
 * alert each, with its own review), organizations that disappeared, renamed ones, and ones that are new on this device
 * (one alert for each group, dismissed together, so a sync that changes several doesn't push the list off a phone's
 * screen).
 */
export function OrgKeyAlerts({ vault }: { vault: Vault }) {
  const [reviewing, setReviewing] = useState<VaultOrganization | null>(null)
  const [reviewingLookalike, setReviewingLookalike] = useState<VaultOrganization | null>(null)
  const acknowledge = useAcknowledge()
  const changed = vault.organizations.filter((organization) => organization.trust.status === "changed")
  const lookalikes = vault.organizations.filter(
    (organization) => organization.lookalike && organization.trust.status !== "changed"
  )
  const fresh = vault.organizations.filter((organization) => organization.isNew && !organization.lookalike)
  const renamed = vault.organizations.filter(
    (organization) => organization.renamedFrom !== null && !organization.isNew && !organization.lookalike
  )
  const departed = vault.departedOrganizations
  const dismiss = (ids: string[]) => (
    <Button size="sm" variant="ghost" onClick={() => void acknowledge(ids)}>
      Dismiss
    </Button>
  )
  const notices = changed.length + lookalikes.length + fresh.length + renamed.length + departed.length
  if (notices === 0 && !reviewing && !reviewingLookalike) {
    return null
  }
  return (
    <>
      {changed.map((organization) => (
        <InlineAlert
          key={organization.id}
          action={
            <Button size="sm" variant="ghost" className="text-danger" onClick={() => setReviewing(organization)}>
              Review
            </Button>
          }
        >
          <p>
            <strong className="font-semibold">{organization.name}'s key changed</strong> since this device last saw it.
            Saving to {organization.name} is blocked.
          </p>
        </InlineAlert>
      ))}
      {lookalikes.map((organization) => (
        <InlineAlert
          key={organization.id}
          action={
            <Button
              size="sm"
              variant="ghost"
              className="text-danger"
              onClick={() => setReviewingLookalike(organization)}
            >
              Review
            </Button>
          }
        >
          <p>
            <strong className="font-semibold">
              {organization.renamedFrom === null
                ? `Another organization called ${organization.name}`
                : `${organization.renamedFrom} is now called ${organization.name}`}
            </strong>
            , a name another organization already has. Saving to it is blocked until you review it.
          </p>
        </InlineAlert>
      ))}
      {departed.length > 0 && (
        <InlineAlert tone="warning" action={dismiss(departed.map((organization) => organization.id))}>
          <p>
            <strong className="font-semibold">
              {listNames(departed.map((organization) => organization.name ?? "An organization this device knew"))}
            </strong>{" "}
            {departed.length === 1 ? "is" : "are"} no longer in your vault. If you didn't leave{" "}
            {departed.length === 1 ? "it" : "them"}, tell an admin: the server may be hiding{" "}
            {departed.length === 1 ? "it" : "them"} from you.
          </p>
        </InlineAlert>
      )}
      {renamed.length > 0 && (
        <InlineAlert tone="info" action={dismiss(renamed.map((organization) => organization.id))}>
          <p>
            <strong className="font-semibold">
              {listNames(
                renamed.map((organization) => `${organization.renamedFrom} is now called ${organization.name}`)
              )}
              .
            </strong>{" "}
            If you didn't expect {renamed.length === 1 ? "this rename" : "these renames"}, ask an admin before saving
            there.
          </p>
        </InlineAlert>
      )}
      {fresh.length > 0 && (
        <InlineAlert tone="info" action={dismiss(fresh.map((organization) => organization.id))}>
          <p>
            <strong className="font-semibold">
              You're now in {listNames(fresh.map((organization) => organization.name))}.
            </strong>{" "}
            If you didn't expect to join {fresh.length === 1 ? "it" : "them"}, don't save anything there and ask an
            admin.
          </p>
        </InlineAlert>
      )}
      <ChangedKeyDialog vault={vault} organization={reviewing} onClose={() => setReviewing(null)} />
      <LookalikeDialog organization={reviewingLookalike} onClose={() => setReviewingLookalike(null)} />
    </>
  )
}

const unverifiedReason = (request: WriteConfirmationRequest) => {
  const why =
    request.unverified === "failed"
      ? `Some of ${request.name}'s items or collections don't open with this key, so this device couldn't check it.`
      : request.unverified === "no-data"
        ? `${request.name} has no items or collections yet that this device could check the key against.`
        : null
  return why && `${why} Until you compare the phrase, every save to ${request.name} asks first.`
}

/**
 * The question before the first write to an organization on this device, wherever the write starts (the form, a move,
 * collections, a restore, Undo, a favorite): every one gets its key through `orgWriteKey`, which asks here. Render
 * once, inside the unlocked vault; locking unmounts it and cancels a pending question.
 */
export function OrgWriteConfirmHost() {
  const queryClient = useQueryClient()
  const [request, setRequest] = useState<WriteConfirmationRequest | null>(null)
  const answer = useRef<((value: WriteConfirmation | null) => void) | null>(null)

  useEffect(() => {
    const unregister = setWriteConfirmer(
      (next) =>
        new Promise<WriteConfirmation | null>((resolve) => {
          answer.current?.(null)
          answer.current = resolve
          setRequest(next)
        }),
      // What the guard recorded once it checked the records again, not what the dialog asked: an unverified key saved
      // to without comparing, or one whose pin went meanwhile, is confirmed for this one write only.
      ({ organizationId, confirmed }) =>
        patchOrganization(queryClient, organizationId, {
          confirmed,
          compared: confirmed === "compared",
          ...(confirmed && { trust: { status: "trusted" } }),
        })
    )
    return () => {
      unregister()
      answer.current?.(null)
      answer.current = null
    }
  }, [queryClient])

  function settle(value: WriteConfirmation | null) {
    answer.current?.(value)
    answer.current = null
    setRequest(null)
  }

  const name = request?.name ?? ""
  const reason = request ? unverifiedReason(request) : null
  return (
    <Dialog
      open={request !== null}
      onClose={() => settle(null)}
      title={`First save to ${name} from this device`}
      icon={FingerprintPattern}
      dismissOnBackdrop={false}
      description={
        <p>
          Check that this device has {name}'s real key: compare this phrase with another member before saving, in person
          or over a channel you trust. If it differs, cancel and tell an admin.
        </p>
      }
    >
      {request && (
        <div className="flex flex-col gap-3">
          <Phrase words={request.words} />
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
            <p className="text-[13px] text-fg-muted">Each member sees the same phrase for the same key.</p>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => void copyValue(request.words.join("-"), "Fingerprint phrase")}
              className="ml-auto"
            >
              <Copy aria-hidden />
              Copy phrase
            </Button>
          </div>
          {reason && <InlineAlert tone="warning">{reason}</InlineAlert>}
        </div>
      )}
      <div className="flex flex-col-reverse gap-2 shell:flex-row shell:items-center">
        <Button variant="ghost" onClick={() => settle("not-compared")} className="shell:mr-auto">
          Save without comparing
        </Button>
        <div className="flex justify-end gap-2">
          <Button autoFocus onClick={() => settle(null)}>
            Cancel
          </Button>
          <Button variant="primary" onClick={() => settle("compared")}>
            I've compared it
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
