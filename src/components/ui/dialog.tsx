import { type LucideIcon, X } from "lucide-react"
import { type ReactNode, useEffect, useId, useRef } from "react"
import { createPortal } from "react-dom"

import { cn } from "@/lib/cn"

import { Button, IconButton } from "./button"

interface DialogProps {
  open: boolean
  /** Called when the dialog asks to close: Esc, a click on the backdrop, the close button, or a button that calls it. */
  onClose: () => void
  title: string
  description?: ReactNode
  /** Shows a close button in the header, for dialogs without a Cancel button of their own. */
  closeButton?: boolean
  /** A 40px tile before the title, for confirmations; danger-tinted for destructive ones. */
  icon?: LucideIcon
  tone?: "neutral" | "danger"
  /** Confirmations don't close on a backdrop click. */
  dismissOnBackdrop?: boolean
  size?: "sm" | "md" | "lg"
  children?: ReactNode
  className?: string
}

const sizes = { sm: "shell:max-w-[460px]", md: "shell:max-w-lg", lg: "shell:max-w-2xl" }

/**
 * A modal dialog on the native `<dialog>` element: the browser traps focus, makes the rest of the page inert and
 * returns focus to what opened it. The first focusable element inside, or the one with `autoFocus`, gets focus when it
 * opens. Rendered into `<body>`, so it stays visible when the part of the layout that opened it is hidden. Below
 * 760px it is a bottom sheet.
 */
export function Dialog({
  open,
  onClose,
  title,
  description,
  closeButton = false,
  icon: Icon,
  tone = "neutral",
  dismissOnBackdrop = true,
  size = "sm",
  children,
  className,
}: DialogProps) {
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
      data-sheet
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      onCancel={(event) => {
        // Esc: let React state decide, so the dialog never closes behind the state's back.
        event.preventDefault()
        onClose()
      }}
      onClick={(event) => {
        if (dismissOnBackdrop && event.target === event.currentTarget) onClose()
      }}
      // Esc inside the dialog belongs to it, not to the page underneath (the form's own Esc handler). React events
      // bubble through portals to the component tree, so this still matters here.
      onKeyDown={(event) => event.stopPropagation()}
      className={cn(
        "pn-dialog max-h-[calc(100dvh-max(2rem,env(safe-area-inset-top)+0.5rem))] w-full max-w-none overflow-y-auto border bg-surface-raised p-0 text-fg shadow-modal backdrop:bg-scrim",
        // Bottom sheet on phones, centred panel from 760px.
        "mx-0 mt-auto mb-0 rounded-t-pn-6 pb-[env(safe-area-inset-bottom)] shell:m-auto shell:w-[calc(100%-2rem)] shell:rounded-pn-6 shell:pb-0",
        sizes[size],
        className
      )}
    >
      {open && (
        <div className="flex flex-col gap-5 p-5 shell:p-6">
          <header className="flex items-start gap-3">
            {Icon && (
              <span
                className={cn(
                  "grid size-10 shrink-0 place-items-center rounded-pn-4",
                  tone === "danger" ? "bg-danger-bg text-danger" : "bg-muted text-fg-muted"
                )}
              >
                <Icon aria-hidden className="size-5" />
              </span>
            )}
            <div className="flex min-w-0 flex-1 flex-col gap-1">
              <h2 id={titleId} className="text-lg font-semibold">
                {title}
              </h2>
              {description && (
                <div id={descriptionId} className="text-fg-muted">
                  {description}
                </div>
              )}
            </div>
            {closeButton && (
              <IconButton label="Close" size="sm" onClick={onClose} className="-mt-1 -mr-2">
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

/** The button row at the bottom of a dialog: right-aligned, side by side at every width. */
export function DialogActions({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap justify-end gap-2">{children}</div>
}

/**
 * Asks before something that can't be taken back, or that loses work: "{Verb} {object}?", one sentence on the
 * consequence, Cancel (focused) and the action. Doesn't close on a backdrop click.
 */
export function ConfirmDialog({
  open,
  onCancel,
  onConfirm,
  title,
  description,
  confirmLabel,
  cancelLabel = "Cancel",
  icon,
  tone = "danger",
  pending = false,
  children,
}: {
  open: boolean
  onCancel: () => void
  /** Gets the confirmation's form, to read the fields it holds. */
  onConfirm: (form: HTMLFormElement) => void
  title: string
  description: ReactNode
  confirmLabel: string
  cancelLabel?: string
  icon?: LucideIcon
  tone?: "neutral" | "danger"
  pending?: boolean
  /** Fields the confirmation needs (the master password for a protected item); the first one takes focus. */
  children?: ReactNode
}) {
  return (
    <Dialog
      open={open}
      onClose={() => {
        if (!pending) onCancel()
      }}
      title={title}
      description={description}
      icon={icon}
      tone={tone}
      dismissOnBackdrop={false}
    >
      <form
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          onConfirm(event.currentTarget)
        }}
      >
        {children}
        <DialogActions>
          <Button autoFocus={!children} disabled={pending} onClick={onCancel}>
            {cancelLabel}
          </Button>
          <Button type="submit" variant={tone === "danger" ? "danger-solid" : "primary"} loading={pending}>
            {confirmLabel}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  )
}
