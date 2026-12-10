import { redirect } from "@tanstack/react-router"

import { type SessionStatus, getStatus } from "@/lib/session"
import type { VaultFilter } from "@/lib/vault/filter"

const home: Record<SessionStatus, "/login" | "/lock" | "/vault"> = {
  "signed-out": "/login",
  locked: "/lock",
  unlocked: "/vault",
}

/**
 * Where the vault was when it locked: the open item's id and the filter, both already in the URL. Carried through
 * `/lock?item=…&filter=…` so unlocking reopens the item. Never the search text, a draft or anything decrypted.
 */
export interface ResumeTarget {
  item?: string
  filter?: VaultFilter
}

/**
 * For a route's `beforeLoad`: sends the page where the session's state belongs unless it is `allowed` there. Moving
 * between the vault and the lock screen keeps `resume`.
 */
export function requireStatus(allowed: SessionStatus, resume: ResumeTarget = {}): void {
  const status = getStatus()
  if (status === allowed) return
  const search = { item: resume.item, filter: resume.filter }
  if (status === "locked") throw redirect({ to: "/lock", search, replace: true })
  if (status === "unlocked") throw redirect({ to: "/vault", search, replace: true })
  throw redirect({ to: "/login", replace: true })
}

export function homeFor(status: SessionStatus) {
  return home[status]
}

export function parseResume(search: Record<string, unknown>, parseFilter: (value: unknown) => VaultFilter) {
  const filter = parseFilter(search.filter)
  return {
    item: typeof search.item === "string" && search.item ? search.item : undefined,
    filter: filter === "all" ? undefined : filter,
  } satisfies ResumeTarget
}
