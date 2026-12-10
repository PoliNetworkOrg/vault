import type { LucideIcon } from "lucide-react"
import type { ReactNode } from "react"

import { cn } from "@/lib/cn"

/** What an empty view is, why it's empty, and the one thing to do next. */
export function EmptyState({
  icon: Icon,
  title,
  children,
  action,
  className,
}: {
  icon: LucideIcon
  title: string
  children?: ReactNode
  action?: ReactNode
  className?: string
}) {
  return (
    <div className={cn("flex flex-col items-center gap-3 px-6 pt-12 pb-6 text-center", className)}>
      <span className="grid size-10 place-items-center rounded-pn-4 bg-muted text-fg-muted">
        <Icon aria-hidden className="size-5" />
      </span>
      <div className="flex max-w-72 flex-col gap-1">
        <h2 className="text-[15px] font-semibold">{title}</h2>
        {children && <p className="text-[13px] text-fg-muted">{children}</p>}
      </div>
      {action}
    </div>
  )
}
