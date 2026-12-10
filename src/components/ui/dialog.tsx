import { type ReactNode, useEffect, useId, useRef } from "react"

import { cn } from "@/lib/cn"

interface DialogProps {
  open: boolean
  /** Called when the dialog asks to close: Esc, or a button that calls it. */
  onClose: () => void
  title: string
  description?: ReactNode
  children?: ReactNode
  className?: string
}

/**
 * A modal dialog on the native `<dialog>` element: the browser traps focus, makes the rest of the page inert and
 * closes it on Esc. The first focusable element inside, or the one with `autoFocus`, gets focus when it opens.
 */
export function Dialog({ open, onClose, title, description, children, className }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const descriptionId = useId()

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open && !dialog.open) dialog.showModal()
    else if (!open && dialog.open) dialog.close()
  }, [open])

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      onCancel={(event) => {
        // Esc: let React state decide, so the dialog never closes behind the state's back.
        event.preventDefault()
        onClose()
      }}
      // Esc inside the dialog belongs to it, not to the page underneath (the form's own Esc handler).
      onKeyDown={(event) => event.stopPropagation()}
      className={cn(
        "m-auto w-[calc(100%-2rem)] max-w-md rounded-xl border bg-raised p-0 text-fg shadow-float backdrop:bg-black/40",
        className
      )}
    >
      {open && (
        <div className="flex flex-col gap-4 p-5">
          <header className="flex flex-col gap-1">
            <h2 id={titleId} className="text-[15px] font-semibold">
              {title}
            </h2>
            {description && (
              <div id={descriptionId} className="text-fg-muted">
                {description}
              </div>
            )}
          </header>
          {children}
        </div>
      )}
    </dialog>
  )
}

/** The button row at the bottom of a dialog. */
export function DialogActions({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap justify-end gap-2 pt-1">{children}</div>
}
