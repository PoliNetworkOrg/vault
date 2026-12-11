import { createFileRoute } from "@tanstack/react-router"

import { SsoPage } from "@/features/auth/sso-page"
import { requireStatus } from "@/lib/guards"

/** Where single sign-on comes back to (via `public/sso-connector.html`). Its code and state never reach the router. */
export const Route = createFileRoute("/sso")({
  beforeLoad: () => requireStatus("signed-out"),
  component: SsoPage,
})
