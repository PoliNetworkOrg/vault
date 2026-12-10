import type { ReactNode } from "react"

import logoUrl from "@/assets/logo.png"

/**
 * Sign-in and unlock: one 400px card, pinned at a fixed distance from the top rather than centred, so it doesn't jump
 * when an error appears under a field.
 */
export function AuthLayout({
  title,
  description,
  children,
}: {
  title: string
  description: ReactNode
  children: ReactNode
}) {
  return (
    <main className="flex min-h-dvh justify-center bg-bg px-4 pt-[max(2rem+env(safe-area-inset-top),8dvh)] pb-[calc(2.5rem+env(safe-area-inset-bottom))] shell:pt-[max(3rem+env(safe-area-inset-top),12dvh)]">
      <div className="flex h-fit w-full max-w-[400px] flex-col gap-6">
        <div className="flex items-center gap-3">
          <img src={logoUrl} alt="" width={40} height={40} className="size-10 rounded-pn-4" />
          <span className="text-[15px] font-semibold">PoliNetwork Vault</span>
        </div>
        <section className="flex flex-col gap-6 rounded-pn-6 border bg-surface p-6 shell:p-8">
          <header className="flex flex-col gap-1">
            <h1 className="text-[22px] font-semibold shell:text-2xl">{title}</h1>
            <div className="text-fg-muted">{description}</div>
          </header>
          {children}
        </section>
      </div>
    </main>
  )
}

/** After a refused submit: the wrong value is selected, so typing replaces it. */
export function selectField(input: HTMLInputElement | null) {
  requestAnimationFrame(() => {
    input?.focus()
    input?.select()
  })
}
