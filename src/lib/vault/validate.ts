import { CipherType, type IdentityField, identityFields } from "@/lib/api/types"
import { encryptedLength } from "@/lib/crypto/enc-string"
import { utf8ToBytes } from "@/lib/crypto/encoding"
import { parseTotp } from "@/lib/crypto/totp"

import type { ItemDraft } from "./draft"

/**
 * Limits on the *encrypted* length of each value, as Bitwarden's server enforces them (Vaultwarden enforces the one
 * on notes). Checking them here turns a refused save into a message next to the field.
 */
export const encryptedLimits = {
  name: 1000,
  notes: 10000,
  short: 1000,
  uri: 10000,
  fieldName: 1000,
  fieldValue: 5000,
} as const

/** Error messages keyed by field path (`name`, `login.uris.<id>`, `fields.<id>.value`, `card.expMonth`…). */
export type DraftErrors = Record<string, string>

function tooLong(text: string, limit: number): boolean {
  return encryptedLength(utf8ToBytes(text).length) > limit
}

/** Whether a TOTP value is one this client can generate codes for, as the item view would show them. */
export function validTotp(value: string): boolean {
  try {
    return parseTotp(value).secret.length > 0
  } catch {
    return false
  }
}

/**
 * Whether a website is acceptable: no spaces or control characters, and parseable as a URL, with `https://` assumed
 * when there is no scheme. App URIs (`androidapp://…`) pass; only http(s) ones become links (`safeHref`).
 */
export function validUri(value: string): boolean {
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(value)) return false
  try {
    new URL(value.includes("://") ? value : `https://${value}`)
    return true
  } catch {
    return false
  }
}

/** The same rule as the item view: only http(s) URIs, or ones without a scheme, become links. */
export function safeHref(uri: string): string | null {
  try {
    const url = new URL(uri.includes("://") ? uri : `https://${uri}`)
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null
  } catch {
    return null
  }
}

export const identityLabels: Record<IdentityField, string> = {
  title: "Title",
  firstName: "First name",
  middleName: "Middle name",
  lastName: "Last name",
  username: "Username",
  company: "Company",
  email: "Email",
  phone: "Phone",
  address1: "Address",
  address2: "Address 2",
  address3: "Address 3",
  city: "City",
  state: "State or province",
  postalCode: "Postal code",
  country: "Country",
  ssn: "Social security number",
  passportNumber: "Passport number",
  licenseNumber: "License number",
}

/**
 * What a linked field stands for, by its `linkedId` (Bitwarden's `LinkedIdType`): the field of the item it fills in
 * when Bitwarden's apps autofill. Null for an id this client doesn't know.
 */
export function linkedFieldLabel(linkedId: number | null): string | null {
  if (linkedId === null) return null
  const login: Record<number, string> = { 100: "Username", 101: "Password" }
  const card: Record<number, string> = {
    300: "Cardholder name",
    301: "Expiration month",
    302: "Expiration year",
    303: "Security code",
    304: "Brand",
    305: "Number",
  }
  const identity: Record<number, string> = {
    400: identityLabels.title,
    401: identityLabels.middleName,
    402: identityLabels.address1,
    403: identityLabels.address2,
    404: identityLabels.address3,
    405: identityLabels.city,
    406: identityLabels.state,
    407: identityLabels.postalCode,
    408: identityLabels.country,
    409: identityLabels.company,
    410: identityLabels.email,
    411: identityLabels.phone,
    412: identityLabels.ssn,
    413: identityLabels.username,
    414: identityLabels.passportNumber,
    415: identityLabels.licenseNumber,
    416: identityLabels.firstName,
    417: identityLabels.lastName,
    418: "Full name",
  }
  return login[linkedId] ?? card[linkedId] ?? identity[linkedId] ?? null
}

/**
 * Checks a draft before it is encrypted. Formats (TOTP, websites, expiry) are checked only for values the user
 * changed, so an item saved by another client with a value this one wouldn't accept can still be edited elsewhere.
 */
export function validateDraft(draft: ItemDraft, original: ItemDraft | null): DraftErrors {
  const errors: DraftErrors = {}
  const changed = (before: string | undefined, after: string) => original === null || before !== after
  const limit = (path: string, text: string, max: number) => {
    if (tooLong(text, max)) errors[path] = "This is too long."
  }

  if (!draft.name.trim()) errors.name = "Give the item a name."
  else limit("name", draft.name, encryptedLimits.name)
  limit("notes", draft.notes, encryptedLimits.notes)

  if (draft.type === CipherType.Login) {
    const login = draft.login
    limit("login.username", login.username, encryptedLimits.short)
    limit("login.password", login.password, encryptedLimits.short)
    if (login.totp.trim() && changed(original?.login.totp, login.totp) && !validTotp(login.totp)) {
      errors["login.totp"] = "Enter a base32 key, an otpauth:// URI or a steam:// key."
    } else limit("login.totp", login.totp, encryptedLimits.short)

    for (const entry of login.uris) {
      const path = `login.uris.${entry.id}`
      const before = original?.login.uris.find((uri) => uri.source !== null && uri.source === entry.source)?.value
      const uri = entry.value.trim()
      if (uri && changed(before, entry.value) && !validUri(uri)) errors[path] = "Enter a website like example.org."
      else limit(path, uri, encryptedLimits.uri)
    }
  }

  if (draft.type === CipherType.Card) {
    const card = draft.card
    for (const field of ["cardholderName", "brand", "number", "code"] as const) {
      limit(`card.${field}`, card[field], encryptedLimits.short)
    }
    if (card.number && changed(original?.card.number, card.number) && !/^[\d -]{1,64}$/.test(card.number)) {
      errors["card.number"] = "Use digits only."
    }
    if (card.code && changed(original?.card.code, card.code) && !/^\d{3,4}$/.test(card.code)) {
      errors["card.code"] = "Enter the 3 or 4 digits on the card."
    }
    if (card.expMonth && changed(original?.card.expMonth, card.expMonth)) {
      const month = Number(card.expMonth)
      if (!/^\d{1,2}$/.test(card.expMonth) || month < 1 || month > 12) errors["card.expMonth"] = "Pick a month."
    }
    if (card.expYear && changed(original?.card.expYear, card.expYear)) {
      const year = Number(card.expYear)
      if (!/^\d{4}$/.test(card.expYear) || year < 1970 || year > 2199) {
        errors["card.expYear"] = "Enter a four-digit year."
      }
    }
  }

  if (draft.type === CipherType.Identity) {
    for (const field of identityFields) limit(`identity.${field}`, draft.identity[field], encryptedLimits.short)
  }

  for (const field of draft.fields) {
    limit(`fields.${field.id}.name`, field.name, encryptedLimits.fieldName)
    limit(`fields.${field.id}.value`, field.value, encryptedLimits.fieldValue)
  }

  return errors
}
