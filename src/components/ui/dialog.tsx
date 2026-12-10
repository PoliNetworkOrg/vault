import { X } from "lucide-react"
import { type ReactNode, useEffect, useId, useRef } from "react"
import { createPortal } from "react-dom"

import { IconButton } from "./button"

/**
 * A modal dialog on the native `<dialog>`: the browser traps focus, closes it on Escape and returns focus to what
 * opened it. Clicking the backdrop closes it too. Rendered into `<body>`, so it stays visible when the part of the
 * layout that opened it is hidden (the sidebar and the mobile top bar swap at a breakpoint).
 */
export function Dialog({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean
  onClose: () => void
  title: string
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()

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
      onClose={onClose}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
      className="m-auto w-[min(100%-2rem,24rem)] rounded-xl bg-raised text-fg shadow-float backdrop:bg-black/40"
    >
      <div className="flex flex-col gap-4 p-5">
        <div className="-mt-1.5 -mr-2 flex items-center justify-between gap-2">
          <h2 id={titleId} className="text-[15px] font-semibold">
            {title}
          </h2>
          <IconButton label="Close" size="sm" onClick={onClose}>
            <X />
          </IconButton>
        </div>
        {children}
      </div>
    </dialog>,
    document.body
  )
}
