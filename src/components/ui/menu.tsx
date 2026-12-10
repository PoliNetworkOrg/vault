import { Check } from "lucide-react"
import { type ComponentProps, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { createPortal } from "react-dom"

import { cn } from "@/lib/cn"

import { type Align, useAnchoredPosition } from "./floating"

export interface MenuItem {
  label: string
  icon?: ReactNode
  /** A short muted line after the label ("Synced 2 min ago", a count). */
  hint?: string
  onSelect: () => void
  /** Destructive: danger text. Keep these last, after a separator. */
  danger?: boolean
  /** A choice among siblings (menuitemradio), checked when it is the current one. */
  checked?: boolean
  disabled?: boolean
}

export interface MenuSection {
  /** A small heading over the section's items. */
  title?: string
  items: MenuItem[]
}

/**
 * A button that opens a list of actions (the ARIA menu button pattern): arrow keys, Home and End move between items,
 * Esc, Tab and a click outside close it and return focus to the button. Sections are divided by a line. The menu
 * floats in `<body>` next to the button, so scrolling panes never clip it.
 */
export function MenuButton({
  label,
  items,
  sections,
  children,
  className,
  align = "end",
  header,
  tooltip = true,
  ...buttonProps
}: {
  label: string
  /** One section of items. */
  items?: MenuItem[]
  sections?: MenuSection[]
  children: ReactNode
  className?: string
  align?: Align
  /** Text above the first section (the account menu's email). */
  header?: ReactNode
  /** Shows the label as a tooltip; off for buttons whose visible text already says it. */
  tooltip?: boolean
} & Omit<ComponentProps<"button">, "children" | "className">) {
  const [open, setOpen] = useState(false)
  const buttonRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const menuId = useId()
  const groups = sections ?? [{ items: items ?? [] }]
  useAnchoredPosition(buttonRef, menuRef, open, "bottom", align)

  const entries = () => [...(menuRef.current?.querySelectorAll<HTMLElement>('[role^="menuitem"]:not(:disabled)') ?? [])]
  const focusItem = (index: number) => {
    const list = entries()
    if (list.length) list[(index + list.length) % list.length]?.focus()
  }

  useEffect(() => {
    if (!open) return
    const checked = entries().findIndex((entry) => entry.getAttribute("aria-checked") === "true")
    focusItem(Math.max(0, checked))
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
    <>
      <button
        {...buttonProps}
        ref={buttonRef}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={buttonProps["aria-label"] ?? label}
        data-tooltip={tooltip && !open ? label : undefined}
        onClick={() => setOpen(!open)}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault()
            setOpen(true)
          }
        }}
        className={className}
      >
        {children}
      </button>
      {open &&
        createPortal(
          <div
            ref={menuRef}
            id={menuId}
            role="menu"
            aria-label={label}
            onKeyDown={(event) => {
              const list = entries()
              const index = list.indexOf(document.activeElement as HTMLElement)
              if (event.key === "ArrowDown") focusItem(index + 1)
              else if (event.key === "ArrowUp") focusItem(index - 1)
              else if (event.key === "Home") focusItem(0)
              else if (event.key === "End") focusItem(list.length - 1)
              else if (event.key === "Escape" || event.key === "Tab") close()
              else return
              event.preventDefault()
              event.stopPropagation()
            }}
            className="pn-float-in fixed top-0 left-0 z-40 flex max-h-[min(32rem,calc(100dvh-1rem))] max-w-[calc(100vw-1rem)] min-w-52 flex-col overflow-y-auto rounded-pn-4 border bg-surface-raised p-1 shadow-float"
          >
            {header != null && <div className="px-2.5 pt-1.5 pb-2 text-[12px] text-fg-muted">{header}</div>}
            {groups.map((group, groupIndex) => (
              <div
                key={group.title ?? groupIndex}
                role="group"
                aria-label={group.title}
                className={cn("flex flex-col", (groupIndex > 0 || header != null) && "mt-1 border-t pt-1")}
              >
                {group.title && (
                  <div
                    aria-hidden
                    className="truncate px-2.5 pt-1.5 pb-1 text-[11px] font-medium tracking-[0.04em] text-fg-muted uppercase"
                  >
                    {group.title}
                  </div>
                )}
                {group.items.map((item) => (
                  <button
                    key={item.label}
                    type="button"
                    role={item.checked === undefined ? "menuitem" : "menuitemradio"}
                    aria-checked={item.checked}
                    disabled={item.disabled}
                    tabIndex={-1}
                    onClick={() => {
                      setOpen(false)
                      buttonRef.current?.focus()
                      item.onSelect()
                    }}
                    className={cn(
                      "flex min-h-9 items-center gap-2.5 rounded-pn-2 px-2.5 text-left text-[13px] font-medium transition-colors duration-[120ms] hover:bg-hover focus-visible:bg-hover focus-visible:outline-none disabled:opacity-50 pointer-coarse:min-h-11 [&_svg]:size-4 [&_svg]:shrink-0",
                      item.danger ? "text-danger" : "text-fg [&_svg]:text-fg-muted"
                    )}
                  >
                    {item.icon}
                    <span className="min-w-0 flex-1 truncate">{item.label}</span>
                    {item.hint && (
                      <span className="shrink-0 text-[12px] font-normal text-fg-muted tabular-nums">{item.hint}</span>
                    )}
                    {item.checked !== undefined && (
                      <Check aria-hidden className={cn("!text-accent", !item.checked && "invisible")} />
                    )}
                  </button>
                ))}
              </div>
            ))}
          </div>,
          document.body
        )}
    </>
  )
}
