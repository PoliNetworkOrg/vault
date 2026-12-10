import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"

import { Brand, Logo } from "./brand"

/** The shell while the vault decrypts: the same panes and 56px rows as the loaded page, so nothing jumps. */
export function VaultSkeleton() {
  return (
    <div className="flex h-dvh overflow-hidden">
      <aside className="hidden w-60 shrink-0 flex-col border-r bg-panel wide:flex">
        <div className="flex h-16 items-center px-5">
          <Brand />
        </div>
        <div className="flex flex-col gap-3 px-6 pt-2">
          {[0, 1, 2, 3, 4].map((index) => (
            <Skeleton key={index} className="h-4 w-32" />
          ))}
        </div>
      </aside>
      <div className="hidden w-16 shrink-0 flex-col items-center border-r bg-nav py-3 shell:flex wide:hidden">
        <span className="grid size-10 place-items-center">
          <Logo />
        </span>
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="box-content flex h-14 shrink-0 items-center border-b bg-nav px-4 pt-[env(safe-area-inset-top)] shell:hidden">
          <Brand />
        </header>
        <div className="flex min-h-0 flex-1">
          <section
            aria-busy="true"
            aria-label="Items"
            className="flex w-full min-w-0 flex-col border-r bg-surface shell:w-80 wide:w-[360px] desk:w-[400px]"
          >
            <div className="flex flex-col gap-3 border-b px-4 pt-4 pb-3">
              <p role="status" className="flex h-9 items-center gap-2 text-fg-muted">
                <Spinner /> Decrypting your vault…
              </p>
              <Skeleton className="h-4 w-20" />
              <Skeleton className="h-10 w-full rounded-pn-3" />
            </div>
            <div className="flex flex-col p-2">
              {Array.from({ length: 8 }, (_, index) => (
                <div key={index} className="flex h-14 items-center gap-3 px-3">
                  <Skeleton className="size-9 rounded-pn-3" />
                  <div className="flex flex-1 flex-col gap-1.5">
                    <Skeleton className="h-3.5 w-2/5" />
                    <Skeleton className="h-3 w-3/5" />
                  </div>
                </div>
              ))}
            </div>
          </section>
          <div className="hidden flex-1 bg-bg shell:block" />
        </div>
      </div>
    </div>
  )
}
