import { useQueryClient } from "@tanstack/react-query"
import { Copy, FingerprintPattern, ShieldCheck } from "lucide-react"
import { useEffect, useState } from "react"

import { Button } from "@/components/ui/button"
import { Dialog, DialogActions } from "@/components/ui/dialog"
import { InlineAlert } from "@/components/ui/inline-alert"
import { Skeleton } from "@/components/ui/skeleton"
import { copyValue } from "@/lib/copy"
import { errorMessage } from "@/lib/errors"
import { toast } from "@/lib/toast"
import type { Vault, VaultOrganization } from "@/lib/vault/decrypt"
import { markOrgCompared, orgFingerprintPhrase } from "@/lib/vault/org-guard"
import type { OrgKeyFingerprint } from "@/lib/vault/org-trust"
import { vaultQuery } from "@/lib/vault/query"

/**
 * The organization key's fingerprint phrase (`src/lib/crypto/fingerprint.ts`): members compare it with each other to
 * check they hold the same key, which a tampered server can't fake. Reading never waits for it. The first write from
 * this device shows the phrase and asks (`OrgWriteConfirmHost`); "Save without comparing" is allowed there, so the
 * nudge to compare stays until the user marks the key compared.
 */

/** Whether the organization's row asks the user to compare the phrase: a usable key not compared on this device. */
export function needsComparison(organization: VaultOrganization): boolean {
  const { status } = organization.trust
  return (status === "trusted" || status === "unverified") && !organization.compared
}

function StatusNote({ organization }: { organization: VaultOrganization }) {
  const name = organization.name
  switch (organization.trust.status) {
    case "changed":
      return (
        <InlineAlert>
          This is the phrase of the key the server gives you now, which differs from the one this device trusted. Saving
          to {name} is blocked until you review it from the alert above the list.
        </InlineAlert>
      )
    case "unverified":
      return (
        <p className="text-[13px] text-fg-muted">
          This device couldn't check the key against {name}'s items yet. If the phrases match, marking it compared also
          makes this device trust the key, for saving too.
        </p>
      )
    case "trusted":
      return organization.compared ? (
        <p className="flex items-center gap-1.5 text-[13px] font-medium text-success">
          <ShieldCheck aria-hidden className="size-4 shrink-0" />
          Compared on this device.
        </p>
      ) : (
        <p className="text-[13px] text-fg-muted">
          {organization.confirmed === "not-compared"
            ? "Saved to without comparing on this device."
            : "Not compared yet on this device."}
        </p>
      )
    default:
      return null
  }
}

/** The phrase as words joined by hyphens; a line may break after a hyphen, never inside a word. */
export function Phrase({ words }: { words: string[] }) {
  return (
    <p
      aria-label={words.join(" ")}
      className="rounded-pn-4 border bg-surface px-4 py-3 font-mono text-[15px] leading-7 text-fg select-all"
    >
      {words.map((word, index) => (
        <span key={`${index}-${word}`} className="whitespace-nowrap">
          {word}
          {index < words.length - 1 && "-"}
          {index < words.length - 1 && <wbr />}
        </span>
      ))}
    </p>
  )
}

export function OrgKeyDialog({
  vault,
  organizationId,
  onClose,
}: {
  vault: Vault
  organizationId: string | null
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const organization = vault.organizations.find((candidate) => candidate.id === organizationId) ?? null
  const encryptedKey = organizationId ? vault.organizationKeys[organizationId] : undefined
  const [fingerprint, setFingerprint] = useState<OrgKeyFingerprint | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)

  // Computed again for every key the server hands out; the wordlist loads with the first phrase.
  useEffect(() => {
    setFingerprint(null)
    setError(null)
    if (!organizationId || !encryptedKey) return
    let current = true
    orgFingerprintPhrase(vault, organizationId).then(
      (result) => current && setFingerprint(result),
      (caught: unknown) => {
        console.error(caught)
        if (current) setError(errorMessage(caught, "generic"))
      }
    )
    return () => {
      current = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the phrase depends on the organization and its key only
  }, [organizationId, encryptedKey])

  async function markCompared() {
    if (!organization || !fingerprint) return
    setPending(true)
    setError(null)
    try {
      await markOrgCompared(vault, organization.id, fingerprint.pin)
      // The mark (and, for an unverified key, the pin it set) is on this device; the vault in memory follows.
      queryClient.setQueryData(vaultQuery.queryKey, (previous) =>
        previous
          ? {
              ...previous,
              organizations: previous.organizations.map((entry) =>
                entry.id === organization.id
                  ? { ...entry, compared: true, confirmed: "compared" as const, trust: { status: "trusted" as const } }
                  : entry
              ),
            }
          : previous
      )
      toast({ title: `${organization.name}'s key is marked as compared on this device.` })
      onClose()
    } catch (caught) {
      console.error(caught)
      setError(errorMessage(caught, "action"))
    } finally {
      setPending(false)
    }
  }

  const name = organization?.name ?? ""
  const canMark =
    organization !== null &&
    fingerprint !== null &&
    !organization.compared &&
    (organization.trust.status === "trusted" || organization.trust.status === "unverified")

  return (
    <Dialog
      open={organization !== null}
      onClose={() => {
        if (!pending) onClose()
      }}
      title={`${name}'s key fingerprint`}
      icon={FingerprintPattern}
      closeButton
      description={
        <p>
          Compare this phrase with another member, in person or over a channel you trust. If it differs, don't save
          anything to {name} and tell an admin.
        </p>
      }
    >
      {organization?.trust.status === "unavailable" || (organization && !encryptedKey) ? (
        <InlineAlert>This device can't open {name}'s key, so there is no phrase to compare.</InlineAlert>
      ) : (
        <div className="flex flex-col gap-3">
          {fingerprint ? (
            <Phrase words={fingerprint.words} />
          ) : error ? null : (
            <div aria-busy className="flex flex-col gap-2 rounded-pn-4 border px-4 py-3.5">
              <span className="sr-only">Computing the phrase…</span>
              <Skeleton className="h-4 w-full" />
              <Skeleton className="h-4 w-2/3" />
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
            {organization && <StatusNote organization={organization} />}
            <Button
              size="sm"
              variant="ghost"
              disabled={!fingerprint}
              onClick={() => fingerprint && void copyValue(fingerprint.words.join("-"), "Fingerprint phrase")}
              className="ml-auto"
            >
              <Copy aria-hidden />
              Copy phrase
            </Button>
          </div>
        </div>
      )}
      {error && <InlineAlert>{error}</InlineAlert>}
      <DialogActions>
        <Button onClick={onClose} disabled={pending} autoFocus={!canMark}>
          Close
        </Button>
        {canMark && (
          <Button variant="primary" loading={pending} onClick={() => void markCompared()}>
            I've compared it
          </Button>
        )}
      </DialogActions>
    </Dialog>
  )
}
