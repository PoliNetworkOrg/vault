import { X } from "lucide-react"
import { type ReactNode, useEffect, useId, useRef } from "react"
import { createPortal } from "react-dom"

import { cn } from "@/lib/cn"

import { IconButton } from "./button"

interface DialogProps {
  open: boolean
  /** Called when the dialog asks to close: Esc, a click on the backdrop, the close button, or a button that calls it. */
  onClose: () => void
  title: string
  description?: ReactNode
  /** Shows a close button in the header, for dialogs without a Cancel button of their own (settings). */
  closeButton?: boolean
  children?: ReactNode
  className?: string
}

/**
 * A modal dialog on the native `<dialog>` element: the browser traps focus, makes the rest of the page inert and
 * returns focus to what opened it. The first focusable element inside, or the one with `autoFocus`, gets focus when it
 * opens. Rendered into `<body>`, so it stays visible when the part of the layout that opened it is hidden (the
 * sidebar and the mobile top bar swap at a breakpoint).
 */
export function Dialog({ open, onClose, title, description, closeButton = false, children, className }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const descriptionId = useId()

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open && !dialog.open) dialog.showModal()
    else if (!open && dialog.open) dialog.close()
  }, [open])

  return createPortal(
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      onCancel={(event) => {
        // Esc: let React state decide, so the dialog never closes behind the state's back.
        event.preventDefault()
        onClose()
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
      // Esc inside the dialog belongs to it, not to the page underneath (the form's own Esc handler). React events
      // bubble through portals to the component tree, so this still matters here.
      onKeyDown={(event) => event.stopPropagation()}
      className={cn(
        "m-auto w-[calc(100%-2rem)] max-w-md rounded-xl border bg-raised p-0 text-fg shadow-float backdrop:bg-black/40",
        className
      )}
    >
      {open && (
        <div className="flex flex-col gap-4 p-5">
          <header className="flex items-start justify-between gap-2">
            <div className="flex flex-col gap-1">
              <h2 id={titleId} className="text-[15px] font-semibold">
                {title}
              </h2>
              {description && (
                <div id={descriptionId} className="text-fg-muted">
                  {description}
                </div>
              )}
            </div>
            {closeButton && (
              <IconButton label="Close" size="sm" onClick={onClose} className="-mt-1.5 -mr-2">
                <X />
              </IconButton>
            )}
          </header>
          {children}
        </div>
      )}
    </dialog>,
    document.body
  )
}

/** The button row at the bottom of a dialog. */
export function DialogActions({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap justify-end gap-2 pt-1">{children}</div>
}
