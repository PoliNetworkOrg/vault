import { useQuery } from "@tanstack/react-query"

import { formatDateTime } from "@/lib/format"
import { ActivityType, loadServerActivity } from "@/lib/vault/activity"
import type { VaultItem } from "@/lib/vault/decrypt"

const labels: Record<number, string> = {
  [ActivityType.Created]: "Created",
  [ActivityType.Updated]: "Edited",
  [ActivityType.Deleted]: "Deleted forever",
  [ActivityType.Shared]: "Moved to the organization",
  [ActivityType.CollectionsUpdated]: "Collections changed",
  [ActivityType.Trashed]: "Moved to the trash",
  [ActivityType.Restored]: "Restored from the trash",
}

/**
 * The organization's event log for the item, when the server keeps one and lets this account read it: every change,
 * from any app, with who made it. Shown only when there is something to show.
 */
export function ServerActivity({ item }: { item: Pick<VaultItem, "id" | "organizationId" | "revisionDate"> }) {
  const activity = useQuery({
    queryKey: ["item-activity", item.id, item.revisionDate],
    queryFn: () => loadServerActivity(item),
    staleTime: 0,
    gcTime: 0,
    retry: false,
  })
  const events = activity.data ?? []
  if (events.length === 0) return null
  return (
    <section aria-label="Activity on the server" className="flex flex-col gap-2">
      <h3 className="px-1 text-sm font-semibold">Activity on the server</h3>
      <p className="px-1 text-[13px] text-fg-muted">
        Your organization's event log: changes from every app, without their values.
      </p>
      <ol className="divide-y overflow-hidden rounded-pn-5 border bg-surface text-sm">
        {events.slice(0, 20).map((event, index) => (
          <li key={`${event.date}-${index}`} className="flex flex-wrap items-baseline gap-x-2 px-4 py-2.5">
            <span className="font-medium">{labels[event.type]}</span>
            <span className="min-w-0 truncate text-fg-muted">{event.actor ? `by ${event.actor}` : ""}</span>
            <span className="ml-auto text-[12px] text-fg-muted tabular-nums">{formatDateTime(event.date)}</span>
          </li>
        ))}
      </ol>
    </section>
  )
}
