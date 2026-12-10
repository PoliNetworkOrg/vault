import { Link } from "@tanstack/react-router"

export function RouteError({ error }: { error: unknown }) {
  console.error(error)
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="flex max-w-sm flex-col items-center gap-3 text-center">
        <h1 className="text-xl font-semibold">Something went wrong</h1>
        <p className="text-fg-muted">{error instanceof Error ? error.message : "An unexpected error occurred."}</p>
        <Link to="/" className="font-medium text-accent hover:underline">
          Back to the vault
        </Link>
      </div>
    </main>
  )
}
