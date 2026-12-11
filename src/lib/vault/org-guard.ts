import { getKeys } from "@/lib/session"
import { UserFacingError } from "@/lib/user-error"

import type { Vault, VaultOrganization } from "./decrypt"
import {
  type GuardContext,
  type GuardedOrganization,
  type WriteConfirmationRequest,
  acknowledgeOrganizations,
  clearLookalike,
  markOrgKeyCompared,
  orgKeyFingerprint,
  orgKeyForWrite,
  trustOrgKey,
} from "./org-trust"
import { type WriteConfirmation, trustStore } from "./org-trust-store"

/** Asks the user to confirm a first write to an organization (`org-trust.ts`); null when they cancel. */
export type WriteConfirmer = (request: WriteConfirmationRequest) => Promise<WriteConfirmation | null>

let confirmer: WriteConfirmer | null = null
/** One question per organization at a time: writes that meet the same unconfirmed key share the answer. */
const asking = new Map<string, Promise<WriteConfirmation | null>>()

/**
 * Registers the UI that asks before a first write (`OrgWriteConfirmHost`). Every write path meets the question
 * through `orgWriteKey`, wherever it starts; with nothing registered, such writes are refused instead. Returns the
 * unregistration.
 */
export function setWriteConfirmer(next: WriteConfirmer | null): () => void {
  confirmer = next
  return () => {
    if (confirmer === next) confirmer = null
  }
}

function confirm(request: WriteConfirmationRequest): Promise<WriteConfirmation | null> {
  const current = confirmer
  if (!current) return Promise.resolve(null)
  let answer = asking.get(request.organizationId)
  if (!answer) {
    answer = current(request).finally(() => asking.delete(request.organizationId))
    asking.set(request.organizationId, answer)
  }
  return answer
}

/** The guard's view of the signed-in account: its pin key, its private key, this device's records and the UI. */
function guardContext(): GuardContext {
  const keys = getKeys()
  return {
    pinKey: keys.pinKey,
    unwrap: (encrypted) => {
      if (!keys.privateKey) throw new UserFacingError("This account has no private key to open organization keys with.")
      return keys.privateKey.decrypt(encrypted)
    },
    store: trustStore,
    confirm: confirmer ? confirm : undefined,
  }
}

function guarded(
  vault: Pick<Vault, "organizations" | "organizationKeys">,
  organizationId: string
): GuardedOrganization {
  const organization: VaultOrganization | undefined = vault.organizations.find(
    (candidate) => candidate.id === organizationId
  )
  const encryptedKey = vault.organizationKeys[organizationId]
  if (!organization || !encryptedKey) throw new UserFacingError("You're not a member of this organization.")
  return { id: organization.id, name: organization.name, encryptedKey, evidence: organization.evidence }
}

/**
 * The key to encrypt an organization's data with, through the guardrail (`org-trust.ts`): every write that encrypts
 * under an organization key gets it here and nowhere else. The first write on this device asks the user first.
 */
export function orgWriteKey(vault: Vault, organizationId: string) {
  return orgKeyForWrite(guarded(vault, organizationId), guardContext())
}

/** The user trusted a changed key they checked with an owner. */
export function confirmOrgKey(vault: Vault, organizationId: string) {
  return trustOrgKey(guarded(vault, organizationId), guardContext())
}

/** The user reviewed an organization with a known organization's name and lets it be written to. */
export function reviewLookalike(organizationId: string) {
  return clearLookalike(organizationId, guardContext())
}

/** The user saw the "new organization" or "no longer in your vault" notices of these organizations. */
export function acknowledgeOrganizationNotices(organizationIds: readonly string[]) {
  return acknowledgeOrganizations(organizationIds, guardContext())
}

/** The fingerprint phrase of the organization's current key, to compare with other members (`fingerprint.ts`). */
export function orgFingerprintPhrase(vault: Vault, organizationId: string) {
  return orgKeyFingerprint(guarded(vault, organizationId), guardContext())
}

/** The user compared the phrase of the key with `pin` and it matched: marked on this device's records. */
export function markOrgCompared(vault: Vault, organizationId: string, pin: string) {
  return markOrgKeyCompared(guarded(vault, organizationId), guardContext(), pin)
}
