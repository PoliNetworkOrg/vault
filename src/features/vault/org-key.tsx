import { useQueryClient } from "@tanstack/react-query"
import { ShieldAlert } from "lucide-react"
import { useCallback, useRef, useState } from "react"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { ConfirmDialog } from "@/components/ui/dialog"
import { InlineAlert } from "@/components/ui/inline-alert"
import { errorMessage } from "@/lib/errors"
import { toast } from "@/lib/toast"
import type { Vault, VaultOrganization } from "@/lib/vault/decrypt"
import { confirmOrgKey } from "@/lib/vault/org-guard"
import { OrgKeyUnverifiedError } from "@/lib/vault/org-trust"
import { vaultQuery } from "@/lib/vault/query"

/**
 * The guardrail's side of the UI (`src/lib/vault/org-trust.ts`): the warning when an organization's key changed,
 * the deliberate way to trust a new one, and the confirmation before writing with a key nothing could verify.
 */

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
            readable. Ask an owner of {name} whether they changed the key before you continue.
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

/** One alert per organization whose key changed, at the top of the list, with a way to review it. */
export function OrgKeyAlerts({ vault }: { vault: Vault }) {
  const [reviewing, setReviewing] = useState<VaultOrganization | null>(null)
  const changed = vault.organizations.filter((organization) => organization.trust.status === "changed")
  if (changed.length === 0 && !reviewing) return null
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
      <ChangedKeyDialog vault={vault} organization={reviewing} onClose={() => setReviewing(null)} />
    </>
  )
}

/** The user declined to trust an unverified key: the write was not sent, and nothing needs saying. */
export class WriteCancelledError extends Error {
  constructor() {
    super("Cancelled")
    this.name = "WriteCancelledError"
  }
}

/**
 * Runs a write that may meet an unverified organization key: the write is refused first (nothing sent), the user is
 * asked, and only after a yes is the key pinned and the write run again. Render `dialog` once.
 */
export function useGuardedWrite(vault: Vault) {
  const [asking, setAsking] = useState<VaultOrganization | null>(null)
  const [pending, setPending] = useState(false)
  const answer = useRef<((confirmed: boolean) => void) | null>(null)

  const ask = (organizationId: string) =>
    new Promise<boolean>((resolve) => {
      const organization = vault.organizations.find((candidate) => candidate.id === organizationId) ?? null
      if (!organization) return resolve(false)
      answer.current = resolve
      setAsking(organization)
    })

  const run = useCallback(
    async <T,>(write: () => Promise<T>): Promise<T> => {
      try {
        return await write()
      } catch (error) {
        if (!(error instanceof OrgKeyUnverifiedError)) throw error
        if (!(await ask(error.organizationId))) throw new WriteCancelledError()
        return write()
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `ask` only reads the vault passed in
    [vault]
  )

  const reason =
    asking?.trust.status === "unverified" && asking.trust.reason === "failed"
      ? `Some of ${asking.name}'s items or collections don't open with the key the server gave this account.`
      : `${asking?.name ?? ""} has no items or collections yet that this device could check its key against.`

  const dialog = (
    <ConfirmDialog
      open={asking !== null}
      onCancel={() => {
        answer.current?.(false)
        answer.current = null
        setAsking(null)
      }}
      onConfirm={() => {
        if (!asking) return
        setPending(true)
        confirmOrgKey(vault, asking.id)
          .then(
            () => answer.current?.(true),
            (error: unknown) => {
              console.error(error)
              answer.current?.(false)
            }
          )
          .finally(() => {
            answer.current = null
            setPending(false)
            setAsking(null)
          })
      }}
      title={`Save to ${asking?.name ?? ""} anyway?`}
      icon={ShieldAlert}
      tone="danger"
      confirmLabel="Trust the key and save"
      pending={pending}
      description={
        <div className="flex flex-col gap-2">
          <p>{reason}</p>
          <p>
            If the server was tampered with, whoever did it could read what you save. Continue only if you expect this,
            for example in a new organization. This device will remember the key and warn you if it changes.
          </p>
        </div>
      }
    />
  )

  return { run, dialog }
}
