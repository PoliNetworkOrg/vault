import { CircleAlert, CircleCheck, Info, TriangleAlert } from "lucide-react"
import type { ReactNode } from "react"

import { cn } from "@/lib/cn"

const tones = {
  danger: { icon: CircleAlert, className: "bg-danger-bg text-danger" },
  warning: { icon: TriangleAlert, className: "bg-warning-bg text-warning" },
  info: { icon: Info, className: "bg-info-bg text-info" },
  success: { icon: CircleCheck, className: "bg-success-bg text-success" },
}

/**
 * Something that persists or needs action: a load or save error, a notice about the item. Danger alerts are
 * announced (`role="alert"`); the others are read in place.
 */
export function InlineAlert({
  tone = "danger",
  children,
  action,
  className,
}: {
  tone?: keyof typeof tones
  children: ReactNode
  /** One button, usually Retry. */
  action?: ReactNode
  className?: string
}) {
  const { icon: Icon, className: toneClass } = tones[tone]
  return (
    <div
      role={tone === "danger" ? "alert" : undefined}
      className={cn("flex items-start gap-2.5 rounded-pn-4 px-3 py-2.5 text-[13px]", toneClass, className)}
    >
      <Icon aria-hidden className="mt-px size-4 shrink-0" />
      <div className="flex min-w-0 flex-1 flex-col gap-2">{children}</div>
      {action && <div className="-my-1 shrink-0">{action}</div>}
    </div>
  )
}
