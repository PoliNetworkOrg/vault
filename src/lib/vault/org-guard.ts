import { getKeys } from "@/lib/session"
import { UserFacingError } from "@/lib/user-error"

import type { Vault, VaultOrganization } from "./decrypt"
import {
  type GuardContext,
  type GuardedOrganization,
  markOrgKeyCompared,
  orgKeyFingerprint,
  orgKeyForWrite,
  pinStore,
  trustOrgKey,
} from "./org-trust"

/** The guard's view of the signed-in account: its pin key, its private key and this device's pins. */
function guardContext(vault: Pick<Vault, "userId">): GuardContext {
  const keys = getKeys()
  return {
    userId: vault.userId,
    pinKey: keys.pinKey,
    unwrap: (encrypted) => {
      if (!keys.privateKey) throw new UserFacingError("This account has no private key to open organization keys with.")
      return keys.privateKey.decrypt(encrypted)
    },
    store: pinStore,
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
 * under an organization key gets it here and nowhere else.
 */
export function orgWriteKey(vault: Vault, organizationId: string) {
  return orgKeyForWrite(guarded(vault, organizationId), guardContext(vault))
}

/** The user confirmed the organization's current key (an unverified one, or a changed one they checked). */
export function confirmOrgKey(vault: Vault, organizationId: string) {
  return trustOrgKey(guarded(vault, organizationId), guardContext(vault))
}

/** The fingerprint phrase of the organization's current key, to compare with other members (`fingerprint.ts`). */
export function orgFingerprintPhrase(vault: Vault, organizationId: string) {
  return orgKeyFingerprint(guarded(vault, organizationId), guardContext(vault))
}

/** The user compared the phrase of the key with `pin` and it matched: marked on this device's pin record. */
export function markOrgCompared(vault: Vault, organizationId: string, pin: string) {
  return markOrgKeyCompared(guarded(vault, organizationId), guardContext(vault), pin)
}
