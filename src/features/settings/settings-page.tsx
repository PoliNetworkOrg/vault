import { Link } from "@tanstack/react-router"
import { ChevronLeft } from "lucide-react"
import { type ReactNode, useRef } from "react"

import { Button } from "@/components/ui/button"
import { SegmentedControl } from "@/components/ui/segmented-control"
import { SelectField } from "@/components/ui/select-field"
import { Switch } from "@/components/ui/switch"
import { lastVaultLocation } from "@/features/vault/last-location"
import {
  CLEAR_DELAYS,
  type ClearDelay,
  formatClearDelay,
  parseClearDelay,
  serializeClearDelay,
  setClearDelay,
} from "@/lib/clipboard"
import { useClearDelay } from "@/lib/clipboard-hooks"
import { useIdleLock } from "@/lib/hooks/use-idle-lock"
import { setSingleKeyShortcuts, useSingleKeyShortcuts } from "@/lib/preferences"
import { getEmail, signOut } from "@/lib/session"
import { THEME_PREFERENCES, setThemePreference, themeLabels, useThemePreference } from "@/lib/theme"
import { toast } from "@/lib/toast"

function SettingsSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="flex flex-col gap-4 rounded-pn-5 border bg-surface p-5">
      <h2 className="text-[15px] font-semibold">{title}</h2>
      {children}
    </section>
  )
}

function delayLabel(delay: ClearDelay): string {
  return delay === null ? "Never" : `After ${formatClearDelay(delay)}`
}

/**
 * Per-browser preferences: theme, clipboard clearing, keyboard. They save as they change (localStorage: preferences,
 * never secrets), with one "Settings saved." toast per visit.
 */
export function SettingsPage() {
  useIdleLock()
  const theme = useThemePreference()
  const clearDelay = useClearDelay()
  const singleKey = useSingleKeyShortcuts()
  const toasted = useRef(false)
  const back = lastVaultLocation()

  const saved = () => {
    if (toasted.current) return
    toasted.current = true
    toast({ id: "settings", title: "Settings saved." })
  }

  return (
    <main className="min-h-dvh bg-bg px-4 pt-[calc(1rem+env(safe-area-inset-top))] pb-[calc(4rem+env(safe-area-inset-bottom))] shell:px-8 shell:pt-[calc(2rem+env(safe-area-inset-top))]">
      <div className="mx-auto flex max-w-[640px] flex-col gap-6">
        <div className="flex flex-col gap-1">
          <Link
            to="/vault"
            search={{ item: back.item, filter: back.filter }}
            className="-ml-1 inline-flex h-9 items-center gap-0.5 self-start rounded-pn-3 pr-2 pl-0.5 text-[13px] font-medium text-fg-muted hover:bg-hover hover:text-fg pointer-coarse:h-11"
          >
            <ChevronLeft aria-hidden className="size-4" /> Vault
          </Link>
          <h1 className="text-[22px] font-semibold shell:text-2xl">Settings</h1>
          <p className="text-fg-muted">Saved in this browser for {getEmail()}.</p>
        </div>

        <SettingsSection title="Appearance">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span id="theme-label" className="text-sm font-medium">
              Theme
            </span>
            <SegmentedControl
              label="Theme"
              options={THEME_PREFERENCES.map((value) => ({ value, label: themeLabels[value] }))}
              value={theme}
              onChange={(value) => {
                setThemePreference(value)
                saved()
              }}
            />
          </div>
          <p className="-mt-2 text-[13px] text-fg-muted">System follows your device's light or dark setting.</p>
        </SettingsSection>

        <SettingsSection title="Clipboard">
          <SelectField
            label="Clear copied values"
            hint="Passwords, codes and other values you copy are removed from the clipboard after this time, and when the vault locks. Your browser may only allow it while this tab is in front; otherwise it happens when you come back."
            value={serializeClearDelay(clearDelay)}
            onChange={(event) => {
              setClearDelay(parseClearDelay(event.target.value))
              saved()
            }}
          >
            {CLEAR_DELAYS.map((delay) => (
              <option key={serializeClearDelay(delay)} value={serializeClearDelay(delay)}>
                {delayLabel(delay)}
              </option>
            ))}
          </SelectField>
        </SettingsSection>

        <SettingsSection title="Security">
          <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
            <span className="text-sm font-medium">Lock after</span>
            <span className="text-sm text-fg-muted">15 minutes idle</span>
          </div>
          <p className="-mt-2 text-[13px] text-fg-muted">
            The vault also locks when you reload the page or close the tab. Unlocking needs only your master password.
          </p>
        </SettingsSection>

        <SettingsSection title="Keyboard">
          <Switch
            label="Single-key shortcuts"
            hint="/ searches the list and ? shows every shortcut. Turn them off if they get in the way of speech input or a screen reader."
            checked={singleKey}
            onChange={(on) => {
              setSingleKeyShortcuts(on)
              saved()
            }}
          />
        </SettingsSection>

        <div className="mt-4">
          <SettingsSection title="Sign out">
            <p className="-mt-2 text-[13px] text-fg-muted">
              Removes your session from this browser. You'll need your master password and two-step login to sign back
              in.
            </p>
            <Button variant="danger" onClick={signOut} className="self-end">
              Sign out
            </Button>
          </SettingsSection>
        </div>
      </div>
    </main>
  )
}
