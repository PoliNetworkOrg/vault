import { ApiError } from "@/lib/api/client"
import { WeakKdfError } from "@/lib/crypto/kdf"
import { WrongPasswordError } from "@/lib/session"
import { SsoFlowError } from "@/lib/sso"
import { UserFacingError } from "@/lib/user-error"

/** What the user was doing when the error happened; picks the fallback sentence. */
export type ErrorContext =
  | "sign-in"
  | "sso"
  | "set-password"
  | "invite"
  | "two-factor"
  | "unlock"
  | "sync"
  | "save"
  | "action"
  | "send-code"
  | "generic"

const fallbacks: Record<ErrorContext, string> = {
  "sign-in": "Couldn't sign in. Try again.",
  sso: "Couldn't sign in with single sign-on. Try again.",
  "set-password": "Couldn't set your master password. Try again.",
  invite: "Open the invitation link again, or ask an admin for a new one.",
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
  ssoRequired: "This server only accepts single sign-on. Sign in with your organization account.",
  ssoNoAccount: "There's no account for you on this server. Ask an administrator to invite you, then sign in again.",
  ssoDomain: "Accounts with your email address can't sign in to this server. Ask an administrator.",
  ssoExistingAccount:
    "An account with your email address already exists and can't be linked to this sign-in. Ask an administrator.",
  ssoEmailUnverified: "Your identity provider hasn't verified your email address. Verify it there, then sign in again.",
  ssoDisabledUser: "This account has been disabled. Ask an administrator.",
  ssoExpired: "The sign-in took too long or was already used. Sign in again.",
  ssoRefused: "Your identity provider refused the sign-in. Sign in again, or ask an administrator.",
  ssoServerSetup: "The server's single sign-on isn't set up correctly. Ask an administrator.",
  ssoUnavailable: "This server doesn't offer single sign-on.",
  ssoOtherTab: "This sign-in wasn't started in this tab, or it was changed on the way. Sign in again.",
  accountInitialized: "This account already has a master password. Sign in again.",
  inviteOtherAccount: "The invitation was sent to another email address. Sign in with that account.",
  inviteAccepted: "You've already accepted this invitation.",
  inviteRecovery: "This organization requires account recovery enrollment, which this client doesn't support.",
} as const

/** Vaultwarden's single sign-on and invitation errors (1.37), in our words. */
const ssoErrors: [RegExp, string][] = [
  [/sso sign-in is required/i, messages.ssoRequired],
  [/signups are disabled|missing invitation/i, messages.ssoNoAccount],
  [/email domain not allowed/i, messages.ssoDomain],
  [/existing (non )?sso user with same email/i, messages.ssoExistingAccount],
  [/email is not verified|verify your email with your provider/i, messages.ssoEmailUnverified],
  [/user has been disabled/i, messages.ssoDisabledUser],
  [
    /invalid code cannot retrieve sso auth|missing authorization provider return|binding mismatch/i,
    messages.ssoExpired,
  ],
  [/sso authorization failed/i, messages.ssoRefused],
  [
    /email verification status|does not send email verification|neither id token nor userinfo/i,
    messages.ssoServerSetup,
  ],
  [/sso sign-in is not available/i, messages.ssoUnavailable],
  [/account already initialized/i, messages.accountInitialized],
  [/issued to a different account/i, messages.inviteOtherAccount],
  [/already accepted the invitation/i, messages.inviteAccepted],
  [/reset password key is required/i, messages.inviteRecovery],
]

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
  if (error instanceof SsoFlowError) return error.reason === "expired" ? messages.ssoExpired : messages.ssoOtherTab

  if (error instanceof ApiError) {
    if (error.status === 429) return messages.rateLimited
    const text = error.message
    const sso = ssoErrors.find(([pattern]) => pattern.test(text))
    if (sso) return sso[1]
    if (/username or password is incorrect/i.test(text)) return messages.wrongCredentials
    if (/invalid totp code|two.?factor|invalid.*(code|token)/i.test(text)) return messages.wrongCode
    if (error.status >= 500) return `${fallbacks[context]} The server had a problem; try again later.`
    const detail = informativeServerText(text)
    if (detail && context !== "sign-in" && context !== "sso" && context !== "two-factor") {
      return `${fallbacks[context].replace(/ Try again\.$/, "")} ${/[.!?]$/.test(detail) ? detail : `${detail}.`}`
    }
  }
  return fallbacks[context]
}
