import type { ReactNode } from "react"

import { cn } from "@/lib/cn"

/**
 * A key name. Decorative next to a labelled control (`aria-hidden`), and hidden on touch screens, where there is no
 * keyboard to press it on.
 */
export function Kbd({
  children,
  className,
  decorative = true,
}: {
  children: ReactNode
  className?: string
  decorative?: boolean
}) {
  return (
    <kbd
      aria-hidden={decorative || undefined}
      className={cn(
        "inline-flex h-5 min-w-5 items-center justify-center rounded-pn-1 border border-line-strong px-1 font-mono text-[12px] leading-none font-normal text-fg-muted pointer-coarse:hidden",
        className
      )}
    >
      {children}
    </kbd>
  )
}
