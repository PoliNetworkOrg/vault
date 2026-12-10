import { useNavigate } from "@tanstack/react-router"
import { Keyboard, LogOut, Monitor, Moon, RefreshCw, Settings, Sun } from "lucide-react"
import { useEffect, useState } from "react"

import { MenuButton } from "@/components/ui/menu"
import { cn } from "@/lib/cn"
import { formatAgo, initialsOf } from "@/lib/format"
import { getEmail, signOut } from "@/lib/session"
import { type ThemePreference, setThemePreference, themeLabels, useThemePreference } from "@/lib/theme"

import { useVaultShell } from "./shell-context"

const themeIcons = { system: Monitor, light: Sun, dark: Moon }

function useNow(intervalMs: number): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const interval = setInterval(() => setNow(Date.now()), intervalMs)
    return () => clearInterval(interval)
  }, [intervalMs])
  return now
}

export function Avatar({ email, className }: { email: string | null; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn(
        "grid size-8 shrink-0 place-items-center rounded-full bg-accent-soft text-[12px] font-semibold text-accent",
        className
      )}
    >
      {initialsOf(email)}
    </span>
  )
}

/**
 * The account's menu, from the sidebar footer, the rail or the phone's top bar: Settings, keyboard shortcuts, Sync,
 * the theme, and Sign out last. Signing out needs the master password and two-step login to undo, so it is never a
 * one-tap button beside Lock.
 */
export function AccountMenu({ variant }: { variant: "sidebar" | "avatar" }) {
  const email = getEmail()
  const navigate = useNavigate()
  const shell = useVaultShell()
  const theme = useThemePreference()
  const now = useNow(30_000)

  return (
    <MenuButton
      label="Account"
      align={variant === "sidebar" ? "start" : "end"}
      tooltip={variant !== "sidebar"}
      header={<span className="block truncate">{email}</span>}
      sections={[
        {
          items: [
            { label: "Settings", icon: <Settings aria-hidden />, onSelect: () => void navigate({ to: "/settings" }) },
            { label: "Keyboard shortcuts", icon: <Keyboard aria-hidden />, onSelect: shell.openShortcuts },
            {
              label: shell.syncing ? "Syncing…" : "Sync now",
              icon: <RefreshCw aria-hidden className={cn(shell.syncing && "animate-spin")} />,
              hint: shell.syncing ? undefined : `Synced ${formatAgo(shell.syncedAt, now)}`,
              disabled: shell.syncing,
              onSelect: shell.sync,
            },
          ],
        },
        {
          title: "Theme",
          items: (Object.keys(themeLabels) as ThemePreference[]).map((value) => {
            const Icon = themeIcons[value]
            return {
              label: themeLabels[value],
              icon: <Icon aria-hidden />,
              checked: theme === value,
              onSelect: () => setThemePreference(value),
            }
          }),
        },
        { items: [{ label: "Sign out", icon: <LogOut aria-hidden />, danger: true, onSelect: signOut }] },
      ]}
      className={cn(
        "flex items-center rounded-pn-3 transition-colors duration-[120ms] hover:bg-hover aria-expanded:bg-hover",
        variant === "sidebar"
          ? "h-10 min-w-0 flex-1 gap-2.5 px-1.5 text-left"
          : "size-10 justify-center pointer-coarse:size-11"
      )}
      aria-label={`Account: ${email ?? ""}`}
    >
      <Avatar email={email} className={variant === "avatar" ? "size-7" : undefined} />
      {variant === "sidebar" && <span className="min-w-0 flex-1 truncate text-[13px] font-medium">{email}</span>}
    </MenuButton>
  )
}
