import { createFileRoute } from "@tanstack/react-router"

import { UnlockPage } from "@/features/auth/unlock-page"
import { requireStatus } from "@/lib/guards"

export const Route = createFileRoute("/lock")({
  beforeLoad: () => requireStatus("locked"),
  component: UnlockPage,
})
