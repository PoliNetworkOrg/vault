import { bytesToBase64, concatBytes, utf8ToBytes } from "@/lib/crypto/encoding"
import type { Bytes } from "@/lib/crypto/encoding"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"
import { UserFacingError } from "@/lib/user-error"

/**
 * The guardrail in front of every write that encrypts under an organization key.
 *
 * The threat: Vaultwarden knows each account's public key, so a compromised server (or database) can wrap a key of
 * its own choosing to the account and present it as the organization's key. Everything this client then encrypts
 * "for the organization" would be readable by the attacker. Reading is not the problem (data encrypted under the
 * real key just fails to decrypt); writing is. So before encrypting under an organization key:
 *
 * 1. **Shape checks.** The key is 64 bytes and opens the organization's existing data: collection names and items
 *    decrypt and MAC-verify. A swapped key can't open data encrypted under the real one. A key that opens nothing,
 *    or fails on anything, is "unverified": writing needs an explicit confirmation.
 * 2. **Trust on first use, per device.** `HMAC-SHA256(pinKey, orgId ‖ orgKey)` is kept in localStorage per account
 *    and organization, with `pinKey` derived from the user key (HKDF, info string of its own). It reveals nothing
 *    about the key and the server can't compute it without the user key. Every sync recomputes it: a different key
 *    blocks all writes to the organization until the user deliberately trusts the new one.
 *
 * The first sighting pins silently only when the shape checks pass, and it happens before this device has written
 * anything into the organization, so whatever verified was not encrypted by this device under that key.
 */

const PIN_INFO = "PoliNetwork Vault organization key pin v1"
const STORAGE_PREFIX = "org-key-pin"

/** The pin key: HKDF-SHA256 over the raw user key (empty salt, an info string of its own). Never leaves memory. */
export async function derivePinKey(userKey: Bytes): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", userKey, "HKDF", false, ["deriveKey"])
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8ToBytes(PIN_INFO) },
    ikm,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"]
  )
}

/**
 * `HMAC-SHA256(pinKey, utf8(orgId) ‖ orgKey)`, base64. The key has a fixed length (64 bytes) and comes last, so the
 * concatenation can't be read two ways; binding the id means one organization's key can't stand in for another's.
 */
export async function orgKeyPin(pinKey: CryptoKey, organizationId: string, orgKey: Bytes): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", pinKey, concatBytes(utf8ToBytes(organizationId), orgKey))
  return bytesToBase64(new Uint8Array(mac))
}

/** Where pins are kept. Pins are not secret, but they must outlive a session: localStorage. */
export interface PinStore {
  get(userId: string, organizationId: string): string | null
  set(userId: string, organizationId: string, pin: string): void
}

const storageKey = (userId: string, organizationId: string) => `${STORAGE_PREFIX}:${userId}:${organizationId}`

/**
 * localStorage, with an in-memory copy for browsers that refuse storage (private windows): there a pin lasts only
 * until the tab closes, and the shape checks are all that protect the next session.
 */
export function createPinStore(storage: () => Storage | undefined = () => globalThis.localStorage): PinStore {
  const memory = new Map<string, string>()
  return {
    get(userId, organizationId) {
      const key = storageKey(userId, organizationId)
      try {
        const stored = storage()?.getItem(key)
        if (stored) return stored
      } catch (error) {
        console.error(error)
      }
      return memory.get(key) ?? null
    },
    set(userId, organizationId, pin) {
      const key = storageKey(userId, organizationId)
      memory.set(key, pin)
      try {
        storage()?.setItem(key, pin)
      } catch (error) {
        console.error(error)
      }
    },
  }
}

export const pinStore = createPinStore()

/** What the organization's existing data says about the key: how many values it opened, and how many it couldn't. */
export interface OrgKeyEvidence {
  verified: number
  failed: number
}

export type OrgKeyTrust =
  /** The pin matches, or this is the first sighting and the shape checks passed (pinned now). */
  | { status: "trusted" }
  /** Nothing is pinned and the shape checks didn't pass: writing needs an explicit confirmation. */
  | { status: "unverified"; reason: "no-data" | "failed" }
  /** The key differs from the pinned one: every write to the organization is blocked until the user trusts it. */
  | { status: "changed" }
  /** The key couldn't be opened at all (no private key, wrong size): nothing can be written. */
  | { status: "unavailable" }

export function shapeChecksPass(evidence: OrgKeyEvidence): boolean {
  return evidence.verified > 0 && evidence.failed === 0
}

/** The trust decision for one organization key: `pin` is null when the key couldn't be opened. */
export function assessOrgKey(pin: string | null, stored: string | null, evidence: OrgKeyEvidence): OrgKeyTrust {
  if (pin === null) return { status: "unavailable" }
  if (stored !== null) return stored === pin ? { status: "trusted" } : { status: "changed" }
  if (shapeChecksPass(evidence)) return { status: "trusted" }
  return { status: "unverified", reason: evidence.failed > 0 ? "failed" : "no-data" }
}

/** The organization's key changed since this device pinned it. Writes are refused until the user trusts it. */
export class OrgKeyChangedError extends UserFacingError {
  readonly organizationId: string
  constructor(organizationId: string, name: string) {
    super(`The key of ${name} changed since this device last saw it. Changes to ${name} are blocked.`)
    this.organizationId = organizationId
  }
}

/** The organization's key couldn't be verified and the user hasn't confirmed it yet. */
export class OrgKeyUnverifiedError extends UserFacingError {
  readonly organizationId: string
  constructor(organizationId: string, name: string) {
    super(`The key of ${name} couldn't be verified. Confirm it before saving items to ${name}.`)
    this.organizationId = organizationId
  }
}

/** What the guard needs to know about an organization, from the decrypted vault. */
export interface GuardedOrganization {
  id: string
  name: string
  /** The organization key as the server sent it, wrapped to this account's public key. */
  encryptedKey: string
  evidence: OrgKeyEvidence
}

export interface GuardContext {
  userId: string
  pinKey: CryptoKey | null | undefined
  /** Unwraps an organization key with the account's private key. */
  unwrap: (encryptedKey: string) => Promise<Bytes>
  store: PinStore
}

/**
 * The organization key to encrypt with, checked at the moment of writing rather than trusted from an earlier sync.
 * The key is unwrapped again, its pin recomputed and compared with the stored one; with nothing stored, only passing
 * shape checks pin it. Throws `OrgKeyChangedError` or `OrgKeyUnverifiedError` instead of returning a doubtful key.
 */
export async function orgKeyForWrite(organization: GuardedOrganization, context: GuardContext): Promise<SymmetricKey> {
  if (!context.pinKey) {
    throw new UserFacingError("This session can't verify organization keys. Lock the vault and unlock it again.")
  }
  const raw = await context.unwrap(organization.encryptedKey)
  // Organization keys are always 64 bytes (AES-256 + HMAC-SHA256); anything else is refused outright.
  const key = await importAuthenticatedKey(raw)
  const pin = await orgKeyPin(context.pinKey, organization.id, raw)
  const stored = context.store.get(context.userId, organization.id)
  const trust = assessOrgKey(pin, stored, organization.evidence)
  if (trust.status === "changed") throw new OrgKeyChangedError(organization.id, organization.name)
  if (trust.status === "unverified") throw new OrgKeyUnverifiedError(organization.id, organization.name)
  if (stored === null) context.store.set(context.userId, organization.id, pin)
  return key
}

/**
 * The user's deliberate "trust this key": after confirming an unverified key, or a changed one (an organization key
 * rotation they have checked with an owner). Pins the key as it is now.
 */
export async function trustOrgKey(organization: GuardedOrganization, context: GuardContext): Promise<void> {
  if (!context.pinKey) {
    throw new UserFacingError("This session can't verify organization keys. Lock the vault and unlock it again.")
  }
  const raw = await context.unwrap(organization.encryptedKey)
  if (raw.length !== 64) throw new Error(`Expected a 64-byte key, got ${raw.length} bytes`)
  context.store.set(context.userId, organization.id, await orgKeyPin(context.pinKey, organization.id, raw))
}
