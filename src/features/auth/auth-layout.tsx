import type { ReactNode } from "react"

import logoUrl from "@/assets/logo.png"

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
    <main className="grid min-h-dvh place-items-center bg-bg px-4 py-10">
      <div className="flex w-full max-w-[400px] flex-col gap-6">
        <div className="flex items-center gap-3">
          <img src={logoUrl} alt="" width={40} height={40} className="size-10 rounded-lg" />
          <span className="text-[15px] font-semibold">PoliNetwork Vault</span>
        </div>
        <section className="flex flex-col gap-6 rounded-xl border bg-surface p-6 shell:p-8">
          <header className="flex flex-col gap-1">
            <h1 className="text-xl font-semibold">{title}</h1>
            <p className="text-fg-muted">{description}</p>
          </header>
          {children}
        </section>
      </div>
    </main>
  )
}

export function FormError({ message }: { message: string | null }) {
  if (!message) return null
  return (
    <p role="alert" className="rounded-lg bg-danger-bg px-3 py-2 text-[13px] text-danger">
      {message}
    </p>
  )
}

export function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong. Try again."
}
