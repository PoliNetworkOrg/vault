import { createFileRoute, redirect } from "@tanstack/react-router"

import { homeFor } from "@/lib/guards"
import { getStatus } from "@/lib/session"

export const Route = createFileRoute("/")({
  beforeLoad: () => {
    throw redirect({ to: homeFor(getStatus()), replace: true })
  },
})
