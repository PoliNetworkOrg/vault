import logoUrl from "@/assets/logo.png"
import { cn } from "@/lib/cn"

export function Logo({ className }: { className?: string }) {
  return <img src={logoUrl} alt="" width={28} height={28} className={cn("size-7 shrink-0 rounded-pn-2", className)} />
}

export function Brand() {
  return (
    <span className="flex items-center gap-2.5">
      <Logo />
      <span className="text-[15px] font-semibold">Vault</span>
    </span>
  )
}
