import { Link } from "@tanstack/react-router"
import { CircleAlert, SearchX } from "lucide-react"

import { errorMessage } from "@/lib/errors"

/** A page that failed to load, or doesn't exist. Shows our words, never the raw error. */
export function RouteError({ error, notFound = false }: { error?: unknown; notFound?: boolean }) {
  if (error) console.error(error)
  const Icon = notFound ? SearchX : CircleAlert
  return (
    <main className="flex min-h-dvh justify-center bg-bg px-4 pt-[max(3rem,12vh)]">
      <div className="flex h-fit max-w-sm flex-col items-center gap-3 text-center">
        <span className="grid size-10 place-items-center rounded-pn-4 bg-muted text-fg-muted">
          <Icon aria-hidden className="size-5" />
        </span>
        <h1 className="text-2xl font-semibold">{notFound ? "This page doesn't exist" : "Something went wrong"}</h1>
        <p className="text-fg-muted">
          {notFound ? "The address may be mistyped, or the page has moved." : errorMessage(error)}
        </p>
        <Link to="/" className="font-medium text-accent underline-offset-2 hover:underline">
          Back to the vault
        </Link>
      </div>
    </main>
  )
}
