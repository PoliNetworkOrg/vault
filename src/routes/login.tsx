import { createFileRoute } from "@tanstack/react-router"

import { LoginPage } from "@/features/auth/login-page"
import { requireStatus } from "@/lib/guards"

export const Route = createFileRoute("/login")({
  beforeLoad: () => requireStatus("signed-out"),
  component: LoginPage,
})
