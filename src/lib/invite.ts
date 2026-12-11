/**
 * Organization invitations. When Vaultwarden sends email, an invitation is a link to
 * `{DOMAIN}/#/accept-organization/?organizationId=…&organizationUserId=…&token=…`, and joining takes a call of its own:
 * - an account without a master password yet (created by single sign-on) joins when it sets one, by naming the
 *   organization (`orgIdentifier` in `/api/accounts/set-password`);
 * - an account that has one accepts with the token, once signed in (`acceptPendingInvite`).
 * Without email, Vaultwarden accepts every pending invitation when the master password is set, and there is no link.
 *
 * Accepting only says yes: an organization admin still confirms the member, which is when the organization's key is
 * shared. Organizations that require account recovery enrollment are refused, since enrolling would hand the user key
 * to a key the server provides.
 */
import { authedFetch } from "@/lib/session"

const STORAGE_KEY = "orgInvite"
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** What the link carries. Not secret beyond the token, which works only for the invited, signed-in account. */
export interface OrgInvite {
  organizationId: string
  organizationUserId: string
  organizationName: string
  email: string
  token: string
}

export function parseInvite(query: string): OrgInvite | null {
  const params = new URLSearchParams(query)
  const organizationId = params.get("organizationId") ?? ""
  const organizationUserId = params.get("organizationUserId") ?? ""
  const token = params.get("token") ?? ""
  if (!ID.test(organizationId) || !ID.test(organizationUserId) || !token) return null
  return {
    organizationId,
    organizationUserId,
    organizationName: (params.get("organizationName") ?? "").slice(0, 100),
    email: params.get("email") ?? "",
    token,
  }
}

/**
 * Takes an invitation link out of the URL before the router reads it, keeping it for this tab until the account is
 * signed in. Call it once, before creating the router.
 */
export function captureInvite(location: Location, history: History): void {
  const match = /^#\/accept-organization\/?\?(.*)$/.exec(location.hash)
  if (!match) return
  const invite = parseInvite(match[1] ?? "")
  try {
    if (invite) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(invite))
  } catch (error) {
    console.error(error)
  }
  history.replaceState(null, "", `${location.pathname}${location.search}#/`)
}

export function pendingInvite(): OrgInvite | null {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY)
    return raw ? parseInvite(new URLSearchParams(JSON.parse(raw) as Record<string, string>).toString()) : null
  } catch (error) {
    console.error(error)
    return null
  }
}

export function clearInvite(): void {
  try {
    sessionStorage.removeItem(STORAGE_KEY)
  } catch (error) {
    console.error(error)
  }
}

/**
 * Accepts the invitation this tab was opened with, for the signed-in account. The invitation is dropped whatever the
 * answer: a refused one won't be accepted by asking again. Resolves to the organization's name, or null when there
 * was nothing to accept.
 */
export async function acceptPendingInvite(): Promise<string | null> {
  const invite = pendingInvite()
  if (!invite) return null
  clearInvite()
  await authedFetch(
    `/api/organizations/${encodeURIComponent(invite.organizationId)}/users/${encodeURIComponent(invite.organizationUserId)}/accept`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: invite.token, resetPasswordKey: null }),
    }
  )
  return invite.organizationName || "the organization"
}
