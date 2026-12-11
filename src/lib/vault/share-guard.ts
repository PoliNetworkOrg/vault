import { type Cipher, identityFields } from "@/lib/api/types"
import { DecryptionError, decryptBytes } from "@/lib/crypto/enc-string"
import { type SymmetricKey, importAuthenticatedKey } from "@/lib/crypto/symmetric-key"

import { responseOnly } from "./payload"
import { decryptUri } from "./uri-checksum"

/**
 * Where an item may hold EncStrings that a move into an organization re-encrypts: the fields Bitwarden's apps model,
 * with `[]` for any entry of a list. Everything else the server sent is kept as it is, but an EncString anywhere else
 * refuses the move (`shareObstacle`).
 */
const knownPaths = new Set([
  "name",
  "notes",
  "key",
  "login.username",
  "login.password",
  "login.totp",
  // Older servers and clients read the first website from here.
  "login.uri",
  "login.uris[].uri",
  "login.uris[].uriChecksum",
  ...[
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "rpName",
    "userHandle",
    "userName",
    "userDisplayName",
    "counter",
    "discoverable",
  ].map((field) => `login.fido2Credentials[].${field}`),
  "fields[].name",
  "fields[].value",
  "passwordHistory[].password",
  ...["cardholderName", "brand", "number", "expMonth", "expYear", "code"].map((field) => `card.${field}`),
  ...identityFields.map((field) => `identity.${field}`),
  "sshKey.privateKey",
  "sshKey.publicKey",
  "sshKey.keyFingerprint",
])

/** A serialized EncString, the same test the share path re-encrypts by: `<type>.<base64>` parts joined by `|`. */
const ENC_STRING = /^\d+\.[A-Za-z0-9+/]+={0,2}(\|[A-Za-z0-9+/]+={0,2})*$/

/**
 * The paths of the item where an EncString sits outside the fields this client models (`knownPaths`). Server
 * bookkeeping that a move doesn't send back (`responseOnly`) is skipped, attachments included: a move re-wraps only
 * their names and keys, explicitly.
 */
export function unmodelledEncStrings(cipher: Cipher): string[] {
  const found: string[] = []
  const walk = (value: unknown, path: string) => {
    if (typeof value === "string") {
      if (ENC_STRING.test(value) && !knownPaths.has(path)) found.push(path)
    } else if (Array.isArray(value)) {
      for (const entry of value) walk(entry, `${path}[]`)
    } else if (value !== null && typeof value === "object") {
      for (const [key, entry] of Object.entries(value)) walk(entry, path ? `${path}.${key}` : key)
    }
  }
  for (const [key, value] of Object.entries(cipher)) if (!responseOnly.has(key)) walk(value, key)
  return found
}

/**
 * Why a personal item must not be moved into an organization, or null. A move decrypts the item's values and encrypts
 * them for the organization, so it must only touch what the user can see in the item:
 *
 * - An EncString outside the modelled fields would be re-encrypted too, unseen. A malicious server could plant other
 *   items' values there and read them back under the organization's key (or show them to every member).
 * - A website whose checksum is invalid is hidden from the user (`uri-checksum.ts`), so it would be moved unseen too.
 *
 * Values that don't open are left to the move itself, which refuses them.
 */
export async function shareObstacle(cipher: Cipher, userKey: SymmetricKey): Promise<string | null> {
  if (unmodelledEncStrings(cipher).length > 0) {
    return (
      "This item holds encrypted data this app doesn't recognise, and moving it would hand that data to the " +
      "organization. Move it with another Bitwarden app."
    )
  }
  try {
    let key = userKey
    if (cipher.key) {
      const raw = await decryptBytes(cipher.key, userKey)
      if (raw.length !== 64) return null
      key = await importAuthenticatedKey(raw)
    }
    for (const entry of cipher.login?.uris ?? []) {
      if ((await decryptUri(entry, key)).integrity === "invalid") {
        return (
          "One of this item's websites failed its integrity check, so this app hides it and won't move it. Move " +
          "the item with another Bitwarden app."
        )
      }
    }
  } catch (error) {
    if (!(error instanceof DecryptionError)) throw error
    console.error(error)
  }
  return null
}
