import { createFileRoute } from "@tanstack/react-router"

import { SettingsPage } from "@/features/settings/settings-page"
import { requireStatus } from "@/lib/guards"

export const Route = createFileRoute("/settings")({
  beforeLoad: () => requireStatus("unlocked"),
  component: SettingsPage,
})
