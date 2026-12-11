import "./styles.css"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { RouterProvider } from "@tanstack/react-router"
import { StrictMode } from "react"
import { createRoot } from "react-dom/client"

import { errorMessage } from "@/lib/errors"
import { acceptPendingInvite, captureInvite } from "@/lib/invite"
import { getStatus, subscribe } from "@/lib/session"
import { captureSsoCallback } from "@/lib/sso"
import { startThemeSync } from "@/lib/theme"
import { dismissAllToasts, toast } from "@/lib/toast"

import { createAppRouter } from "./router"

// Keeps the page in step with the theme preference and, under "System", with the operating system, on every page.
startThemeSync()

// Before the router reads the URL: a single sign-on callback's code and an invitation's token are taken out of it.
captureSsoCallback(window.location, window.history)
captureInvite(window.location, window.history)

const queryClient = new QueryClient()
const router = createAppRouter(queryClient)

// Decrypted data lives only while the vault is unlocked. On lock or sign-out the route guards first move the page to
// the lock or sign-in screen, so the vault page unmounts instead of refetching, then the cache is dropped.
subscribe(() => {
  // An Undo toast holds the values it would put back: it goes at once, with the rest of the decrypted data.
  if (getStatus() !== "unlocked") dismissAllToasts()
  router
    .invalidate()
    .catch((error: unknown) => console.error(error))
    .finally(() => {
      if (getStatus() !== "unlocked") {
        queryClient.clear()
        router.clearCache()
      }
    })
  // An invitation link opened while signed out is accepted once the account is signed in and unlocked.
  if (getStatus() === "unlocked") {
    acceptPendingInvite()
      .then((organization) => {
        if (organization) {
          toast({ title: `Invitation to ${organization} accepted.`, description: "An admin confirms new members." })
        }
      })
      .catch((error: unknown) => {
        console.error(error)
        toast({ tone: "error", title: "Couldn't accept the invitation.", description: errorMessage(error, "invite") })
      })
  }
})

const root = document.getElementById("root")
if (!root) throw new Error("Missing #root")

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>
)
