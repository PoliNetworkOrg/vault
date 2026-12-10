import { createFileRoute } from "@tanstack/react-router"

import { UnlockPage } from "@/features/auth/unlock-page"
import { type ResumeTarget, parseResume, requireStatus } from "@/lib/guards"
import { parseFilter } from "@/lib/vault/filter"

export const Route = createFileRoute("/lock")({
  validateSearch: (search: Record<string, unknown>): ResumeTarget => parseResume(search, parseFilter),
  beforeLoad: ({ search }) => requireStatus("locked", search),
  component: UnlockPage,
})
