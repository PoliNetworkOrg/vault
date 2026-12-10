import type { QueryClient } from "@tanstack/react-query"
import { Outlet, createRootRouteWithContext } from "@tanstack/react-router"

import { RouteError } from "@/components/route-error"
import { Toaster } from "@/components/ui/toaster"
import { TooltipHost } from "@/components/ui/tooltip"

function Root() {
  return (
    <>
      <Outlet />
      <Toaster />
      <TooltipHost />
    </>
  )
}

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  component: Root,
  errorComponent: RouteError,
  notFoundComponent: () => <RouteError notFound />,
})
