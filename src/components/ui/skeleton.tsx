import { cn } from "@/lib/cn"

export function Skeleton({ className }: { className?: string }) {
  return <span aria-hidden className={cn("pn-skeleton block rounded-pn-2 bg-muted", className)} />
}
