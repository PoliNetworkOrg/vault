import { ApiError } from "@/lib/api/client"
import { WeakKdfError } from "@/lib/crypto/kdf"
import { WrongPasswordError } from "@/lib/session"
import { UserFacingError } from "@/lib/user-error"

/** What the user was doing when the error happened; picks the fallback sentence. */
export type ErrorContext = "sign-in" | "two-factor" | "unlock" | "sync" | "save" | "action" | "send-code" | "generic"

const fallbacks: Record<ErrorContext, string> = {
  "sign-in": "Couldn't sign in. Try again.",
  "two-factor": "Couldn't check the code. Try again.",
  unlock: "Couldn't unlock the vault. Try again.",
  sync: "Couldn't sync.",
  save: "Couldn't save the item.",
  action: "That didn't work. Try again.",
  "send-code": "Couldn't send the code. Try again.",
  generic: "Something went wrong. Try again.",
}

export const messages = {
  wrongCredentials: "Wrong email or master password.",
  wrongCode: "That code didn't work. Check that your device's clock is right and try again.",
  rateLimited: "Too many attempts. Wait a minute, then try again.",
  offline: "Couldn't reach the server. Check your connection and try again.",
  wrongPassword: "That's not your master password.",
  weakKdf: "The server asked for key settings this client doesn't accept, so it didn't send your password.",
} as const

const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/
const IPV6 = /\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b/i
const TIMESTAMP = /\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|\b\d{2}:\d{2}:\d{2}\b/
const GENERATED = /^The server answered with status \d+$/

/**
 * A server message that is worth showing as it is: short, in a sentence, and free of server internals (IP addresses,
 * timestamps, stack traces). Anything else is replaced by our own copy.
 */
export function informativeServerText(text: string | null | undefined): string | null {
  const trimmed = text?.trim()
  if (!trimmed || trimmed.length > 160 || GENERATED.test(trimmed)) return null
  if (IPV4.test(trimmed) || IPV6.test(trimmed) || TIMESTAMP.test(trimmed)) return null
  if (/\n|\bat \S+:\d+|Error:|Exception|panic/i.test(trimmed)) return null
  return trimmed
}

function isNetworkFailure(error: unknown): boolean {
  // fetch rejects with a TypeError when the request never got an answer (offline, DNS, refused connection).
  return error instanceof TypeError && /fetch|network|load failed/i.test(error.message)
}

/**
 * The sentence to show for an error: what happened and what to do, in our words. Never the server's time, the
 * client's IP address, a stack trace or any decrypted value.
 */
export function errorMessage(error: unknown, context: ErrorContext = "generic"): string {
  if (error instanceof WrongPasswordError) return messages.wrongPassword
  if (error instanceof WeakKdfError) return messages.weakKdf
  if (error instanceof UserFacingError) return error.message
  if (isNetworkFailure(error)) return messages.offline

  if (error instanceof ApiError) {
    if (error.status === 429) return messages.rateLimited
    const text = error.message
    if (/username or password is incorrect/i.test(text)) return messages.wrongCredentials
    if (/invalid totp code|two.?factor|invalid.*(code|token)/i.test(text)) return messages.wrongCode
    if (error.status >= 500) return `${fallbacks[context]} The server had a problem; try again later.`
    const detail = informativeServerText(text)
    if (detail && context !== "sign-in" && context !== "two-factor") {
      return `${fallbacks[context].replace(/ Try again\.$/, "")} ${/[.!?]$/.test(detail) ? detail : `${detail}.`}`
    }
  }
  return fallbacks[context]
}
