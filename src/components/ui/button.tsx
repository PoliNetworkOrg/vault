import type { ComponentProps } from "react"

import { cn } from "@/lib/cn"

import { Spinner } from "./spinner"

const variants = {
  primary: "bg-accent-solid text-accent-solid-fg hover:bg-accent-solid-hover",
  outline: "border border-line-strong bg-surface text-fg hover:border-hover-line hover:bg-hover",
  ghost: "text-fg-muted hover:bg-hover hover:text-fg",
  /** Destructive actions in page content: an outline with danger text. Hover is the same blue as every hover. */
  danger: "border border-line-strong bg-surface text-danger hover:border-hover-line hover:bg-hover",
  /** Only inside a confirmation dialog. */
  "danger-solid": "bg-danger-solid text-white hover:bg-danger-solid-hover",
}

const sizes = {
  md: "h-10 px-4 text-sm",
  sm: "h-8 px-3 text-[13px]",
}

export interface ButtonProps extends ComponentProps<"button"> {
  variant?: keyof typeof variants
  size?: keyof typeof sizes
  /** Shows a spinner in place of the leading icon and disables the button; pass the pending label as children. */
  loading?: boolean
}

/** Text button. 40px (md) or 32px (sm), at least 44px on touch screens. Presses down 1px. */
export function Button({
  variant = "outline",
  size = "md",
  loading = false,
  className,
  type = "button",
  disabled,
  children,
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        "inline-flex shrink-0 items-center justify-center gap-2 rounded-pn-3 font-medium whitespace-nowrap transition-[background-color,border-color,color,transform] duration-[120ms] ease-out select-none active:translate-y-px disabled:pointer-events-none disabled:opacity-50 pointer-coarse:min-h-11 [&_svg]:size-4 [&_svg]:shrink-0",
        loading && "[&>svg:not(.pn-spinner)]:hidden",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    >
      {loading && <Spinner className="pn-spinner" />}
      {children}
    </button>
  )
}

export interface IconButtonProps extends ComponentProps<"button"> {
  /** The accessible name, also shown as the tooltip. */
  label: string
  size?: "sm" | "md"
  /** For toggles (favorite, reveal): announced as pressed or not. */
  pressed?: boolean
  /** Where the tooltip goes; the rail puts it beside the button. */
  tooltipSide?: "bottom" | "right"
}

/** A square, icon-only button: 40px (md) or 32px (sm), 44px on touch screens. Never presses down. */
export function IconButton({
  label,
  className,
  size = "md",
  pressed,
  tooltipSide,
  type = "button",
  ...props
}: IconButtonProps) {
  return (
    <button
      type={type}
      aria-label={label}
      aria-pressed={pressed}
      data-tooltip={label}
      data-tooltip-side={tooltipSide}
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded-pn-3 text-fg-muted transition-[background-color,color,opacity] duration-[120ms] ease-out hover:bg-hover hover:text-fg disabled:pointer-events-none disabled:opacity-50 pointer-coarse:size-11 [&_svg]:size-4",
        size === "md" ? "size-10" : "size-8",
        className
      )}
      {...props}
    />
  )
}
