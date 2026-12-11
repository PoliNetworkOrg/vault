import { CircleAlert, CircleCheck, Info, TriangleAlert, X } from "lucide-react"
import { useEffect, useRef, useState, useSyncExternalStore } from "react"

import { getPendingClearDueAt, subscribePendingClear } from "@/lib/clipboard"
import { cn } from "@/lib/cn"
import { TOAST_DURATION, type Toast, dismissToast, getToasts, onToastShown, subscribeToasts } from "@/lib/toast"

const icons = {
  success: { icon: CircleCheck, className: "text-success" },
  info: { icon: Info, className: "text-info" },
  warning: { icon: TriangleAlert, className: "text-warning" },
  error: { icon: CircleAlert, className: "text-danger" },
}

function usePendingClearDueAt(): number | null {
  return useSyncExternalStore(subscribePendingClear, getPendingClearDueAt)
}

/** The live second line of a copy toast: a countdown while the clipboard holds the value, then "cleared". */
function ClipboardStatus({ fallback }: { fallback?: string }) {
  const dueAt = usePendingClearDueAt()
  const [now, setNow] = useState(Date.now)
  const [seenPending, setSeenPending] = useState(dueAt !== null)
  useEffect(() => {
    if (dueAt !== null) setSeenPending(true)
    if (dueAt === null) return
    const interval = setInterval(() => setNow(Date.now()), 250)
    return () => clearInterval(interval)
  }, [dueAt])

  if (dueAt === null) return <>{seenPending ? "Clipboard cleared." : fallback}</>
  const seconds = Math.ceil((dueAt - now) / 1000)
  if (seconds <= 0) return <>Clears when you come back to this tab.</>
  return (
    <span className="tabular-nums">
      Clears in{" "}
      {seconds >= 60 ? `${Math.floor(seconds / 60)} min ${String(seconds % 60).padStart(2, "0")} s` : `${seconds} s`}
    </span>
  )
}

function ToastItem({ toast }: { toast: Toast }) {
  const { icon: Icon, className } = icons[toast.tone]
  const [paused, setPaused] = useState(false)
  const persistent = toast.tone === "error"

  useEffect(() => {
    if (persistent || paused) return
    const timeout = setTimeout(() => dismissToast(toast.id), toast.duration)
    return () => clearTimeout(timeout)
  }, [toast.id, toast.version, toast.duration, persistent, paused])

  return (
    <li
      key={toast.version}
      onPointerEnter={() => setPaused(true)}
      onPointerLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      className="pn-toast-in pointer-events-auto flex w-full items-start gap-3 rounded-pn-5 border bg-surface-raised px-4 py-3 shadow-float shell:w-96"
    >
      <Icon aria-hidden className={cn("mt-0.5 size-4 shrink-0", className)} />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <p className="text-sm font-medium">{toast.title}</p>
        {(toast.description || toast.clipboard) && (
          <p className="text-[12px] text-fg-muted">
            {toast.clipboard ? <ClipboardStatus fallback={toast.description} /> : toast.description}
          </p>
        )}
      </div>
      {toast.action && (
        <button
          type="button"
          onClick={() => {
            dismissToast(toast.id)
            toast.action?.onAction()
          }}
          className="-my-1 inline-flex h-8 shrink-0 items-center rounded-pn-2 px-2.5 text-sm font-medium text-accent transition-colors duration-[120ms] hover:bg-hover pointer-coarse:h-11"
        >
          {toast.action.label}
        </button>
      )}
      {persistent && (
        <button
          type="button"
          aria-label="Dismiss"
          data-tooltip="Dismiss"
          onClick={() => dismissToast(toast.id)}
          className="-my-1 -mr-2 inline-flex size-8 shrink-0 items-center justify-center rounded-pn-2 text-fg-muted hover:bg-hover hover:text-fg pointer-coarse:size-11"
        >
          <X aria-hidden className="size-4" />
        </button>
      )}
    </li>
  )
}

/**
 * The toast stack, bottom centre above the safe area. Screen readers hear each toast once through two live regions
 * that are always in the page (polite, and assertive for errors); the visible stack isn't live, so the countdown
 * doesn't chatter.
 */
export function Toaster() {
  const toasts = useSyncExternalStore(subscribeToasts, getToasts)
  const politeRef = useRef<HTMLDivElement>(null)
  const assertiveRef = useRef<HTMLDivElement>(null)

  useEffect(
    () =>
      onToastShown((shown) => {
        const region = shown.tone === "error" ? assertiveRef.current : politeRef.current
        if (!region) return
        const text = [shown.title, shown.description].filter(Boolean).join(" ")
        // Emptied first, so the same message twice in a row is announced twice.
        // Emptied again once read, so a stale message isn't found later by browsing the page.
        region.textContent = ""
        setTimeout(() => {
          region.textContent = text
        }, 50)
        setTimeout(() => {
          if (region.textContent === text) region.textContent = ""
        }, TOAST_DURATION + 50)
      }),
    []
  )

  return (
    <>
      <div ref={politeRef} aria-live="polite" aria-atomic="true" className="sr-only" />
      <div ref={assertiveRef} aria-live="assertive" aria-atomic="true" className="sr-only" />
      {toasts.length > 0 && (
        <section
          aria-label="Notifications"
          className="pointer-events-none fixed inset-x-0 bottom-0 z-50 flex justify-center px-4 pb-[calc(1rem+env(safe-area-inset-bottom))]"
        >
          <ol className="flex w-full flex-col items-center gap-2">
            {toasts.map((entry) => (
              <ToastItem key={entry.id} toast={entry} />
            ))}
          </ol>
        </section>
      )}
    </>
  )
}
