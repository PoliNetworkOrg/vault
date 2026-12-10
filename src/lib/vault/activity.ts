import { authedFetch } from "@/lib/session"

/**
 * What the server itself records about an organization item: Vaultwarden's event log, when the server has
 * `ORG_EVENTS_ENABLED` and the viewer is an admin or owner of the organization (others get an empty list). Unlike
 * the version history, it covers changes made in every app, but holds no values: only who did what, and when.
 */
export const ActivityType = {
  Created: 1100,
  Updated: 1101,
  Deleted: 1102,
  Shared: 1105,
  CollectionsUpdated: 1106,
  Trashed: 1115,
  Restored: 1116,
} as const

const shown = new Set<number>(Object.values(ActivityType))

export interface ActivityEvent {
  type: number
  date: string
  /** The acting account's email when the server lists the organization's members to this viewer, else its id. */
  actor: string | null
}

interface EventList {
  data?: { type?: unknown; date?: unknown; actingUserId?: unknown }[] | null
}

interface MemberList {
  data?: { userId?: unknown; email?: unknown }[] | null
}

const DAY = 24 * 60 * 60 * 1000

export async function loadServerActivity(
  item: { id: string; organizationId: string | null },
  now = new Date()
): Promise<ActivityEvent[]> {
  if (!item.organizationId) return []
  const range = new URLSearchParams({
    start: new Date(now.getTime() - 180 * DAY).toISOString(),
    end: now.toISOString(),
  })
  const events = await authedFetch<EventList>(`/api/ciphers/${encodeURIComponent(item.id)}/events?${range}`)
  const relevant = (events.data ?? []).filter(
    (event): event is { type: number; date: string; actingUserId?: unknown } =>
      typeof event.type === "number" && shown.has(event.type) && typeof event.date === "string"
  )
  if (relevant.length === 0) return []

  const emails = new Map<string, string>()
  try {
    const members = await authedFetch<MemberList>(
      `/api/organizations/${encodeURIComponent(item.organizationId)}/users/mini-details`
    )
    for (const member of members.data ?? []) {
      if (typeof member.userId === "string" && typeof member.email === "string") emails.set(member.userId, member.email)
    }
  } catch (error) {
    // Only managers may list members; the ids are shown instead.
    console.error(error)
  }
  return relevant.map((event) => {
    const actor = typeof event.actingUserId === "string" ? event.actingUserId : null
    return { type: event.type, date: event.date, actor: actor ? (emails.get(actor) ?? actor) : null }
  })
}
