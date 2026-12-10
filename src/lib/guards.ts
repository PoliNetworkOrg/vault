import { redirect } from "@tanstack/react-router"

import { type SessionStatus, getStatus } from "@/lib/session"

const home: Record<SessionStatus, "/login" | "/lock" | "/vault"> = {
  "signed-out": "/login",
  locked: "/lock",
  unlocked: "/vault",
}

/** For a route's `beforeLoad`: sends the page where the session's state belongs unless it is `allowed` there. */
export function requireStatus(allowed: SessionStatus): void {
  const status = getStatus()
  if (status !== allowed) throw redirect({ to: home[status], replace: true })
}

export function homeFor(status: SessionStatus) {
  return home[status]
}
