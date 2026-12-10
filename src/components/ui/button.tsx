import type { ComponentProps } from "react"

import { cn } from "@/lib/cn"

const variants = {
  primary: "bg-accent-solid text-accent-solid-fg hover:bg-accent-solid-hover",
  secondary: "border border-line-strong bg-surface text-fg hover:bg-hover",
  ghost: "text-fg-muted hover:bg-hover hover:text-fg",
  danger: "border border-line-strong bg-surface text-danger hover:bg-danger-bg",
}

const sizes = {
  md: "h-10 px-4 text-sm",
  sm: "h-8 px-3 text-[13px]",
}

export interface ButtonProps extends ComponentProps<"button"> {
  variant?: keyof typeof variants
  size?: keyof typeof sizes
}

export function Button({ variant = "secondary", size = "md", className, type = "button", ...props }: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex shrink-0 items-center justify-center gap-2 rounded-lg font-medium whitespace-nowrap transition-colors duration-100 select-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    />
  )
}

/** A square, icon-only button. `label` is its accessible name and tooltip. */
export function IconButton({
  label,
  className,
  size = "md",
  type = "button",
  ...props
}: ComponentProps<"button"> & { label: string; size?: "sm" | "md" }) {
  return (
    <button
      type={type}
      aria-label={label}
      title={label}
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded-lg text-fg-muted transition-colors duration-100 hover:bg-hover hover:text-fg disabled:opacity-50 [&_svg]:size-4",
        size === "md" ? "size-10" : "size-8",
        className
      )}
      {...props}
    />
  )
}
