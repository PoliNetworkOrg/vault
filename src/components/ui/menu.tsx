import { type ComponentProps, type ReactNode, useEffect, useId, useRef, useState } from "react"

import { cn } from "@/lib/cn"

export interface MenuItem {
  label: string
  icon?: ReactNode
  onSelect: () => void
}

/**
 * A button that opens a list of actions (the ARIA menu button pattern): arrow keys move between items, Esc and a
 * click outside close it and return focus to the button.
 */
export function MenuButton({
  label,
  items,
  children,
  className,
  align = "end",
  ...buttonProps
}: {
  label: string
  items: MenuItem[]
  children: ReactNode
  className?: string
  align?: "start" | "end"
} & Omit<ComponentProps<"button">, "children" | "className">) {
  const [open, setOpen] = useState(false)
  const buttonRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const menuId = useId()

  const focusItem = (index: number) => {
    const entries = menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]')
    if (!entries?.length) return
    entries[(index + entries.length) % entries.length]?.focus()
  }

  useEffect(() => {
    if (!open) return
    focusItem(0)
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node
      if (!menuRef.current?.contains(target) && !buttonRef.current?.contains(target)) setOpen(false)
    }
    document.addEventListener("pointerdown", onPointerDown)
    return () => document.removeEventListener("pointerdown", onPointerDown)
  }, [open])

  const close = () => {
    setOpen(false)
    buttonRef.current?.focus()
  }

  return (
    <div className="relative">
      <button
        {...buttonProps}
        ref={buttonRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={label}
        title={label}
        onClick={() => setOpen(!open)}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown") {
            event.preventDefault()
            setOpen(true)
          }
        }}
        className={className}
      >
        {children}
      </button>
      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label={label}
          onKeyDown={(event) => {
            const entries = [...(menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])]
            const index = entries.indexOf(document.activeElement as HTMLElement)
            if (event.key === "ArrowDown") focusItem(index + 1)
            else if (event.key === "ArrowUp") focusItem(index - 1)
            else if (event.key === "Home") focusItem(0)
            else if (event.key === "End") focusItem(entries.length - 1)
            else if (event.key === "Escape" || event.key === "Tab") close()
            else return
            event.preventDefault()
            event.stopPropagation()
          }}
          className={cn(
            "absolute top-full z-20 mt-1 flex min-w-44 flex-col rounded-lg border bg-raised p-1 shadow-float",
            align === "end" ? "right-0" : "left-0"
          )}
        >
          {items.map((item) => (
            <button
              key={item.label}
              type="button"
              role="menuitem"
              tabIndex={-1}
              onClick={() => {
                setOpen(false)
                item.onSelect()
              }}
              className="flex h-9 items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium text-fg hover:bg-hover focus-visible:bg-hover focus-visible:outline-none [&_svg]:size-4 [&_svg]:text-fg-muted"
            >
              {item.icon}
              {item.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
