import { Link } from "@tanstack/react-router"
import { Keyboard } from "lucide-react"
import type { ReactNode } from "react"

import { Dialog } from "@/components/ui/dialog"
import { Kbd } from "@/components/ui/kbd"
import { useSingleKeyShortcuts } from "@/lib/preferences"

import { modKey } from "./sidebar"

const groups: { title: string; rows: { keys: ReactNode[][]; does: string; singleKey?: boolean }[] }[] = [
  {
    title: "Anywhere",
    rows: [
      { keys: [[modKey, "K"]], does: "Search items, filters and actions" },
      { keys: [["/"]], does: "Search the list", singleKey: true },
      { keys: [["?"]], does: "Show these shortcuts", singleKey: true },
    ],
  },
  {
    title: "Item list",
    rows: [
      { keys: [["↑"], ["↓"]], does: "Previous or next item" },
      { keys: [["Home"], ["End"]], does: "First or last item" },
      { keys: [["PgUp"], ["PgDn"]], does: "Ten items up or down" },
      { keys: [["Enter"]], does: "Move into the item" },
      { keys: [["Esc"]], does: "Back to the list, or clear the search" },
    ],
  },
  {
    title: "Item",
    rows: [
      { keys: [["Enter"]], does: "Copy the focused value" },
      { keys: [[modKey, "Enter"]], does: "Save while editing" },
      { keys: [["Esc"]], does: "Cancel editing" },
    ],
  },
]

/** The keyboard shortcuts, from `?`, the account menu and the palette. */
export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const singleKey = useSingleKeyShortcuts()
  return (
    <Dialog open={open} onClose={onClose} title="Keyboard shortcuts" icon={Keyboard} closeButton size="md">
      <div className="flex flex-col gap-5">
        {groups.map((group) => (
          <section key={group.title} className="flex flex-col gap-1">
            <h3 className="text-[13px] font-semibold text-fg-muted">{group.title}</h3>
            <dl className="flex flex-col divide-y">
              {group.rows
                .filter((row) => singleKey || !row.singleKey)
                .map((row) => (
                  <div key={row.does} className="flex min-h-10 items-center justify-between gap-4 py-1.5">
                    <dt className="text-sm">{row.does}</dt>
                    <dd className="flex shrink-0 items-center gap-1.5 text-[12px] text-fg-muted">
                      {row.keys.map((combo, index) => (
                        <span key={index} className="flex items-center gap-1">
                          {index > 0 && <span aria-hidden>or</span>}
                          {combo.map((key, keyIndex) => (
                            <Kbd key={keyIndex} decorative={false} className="pointer-coarse:inline-flex">
                              {key}
                            </Kbd>
                          ))}
                        </span>
                      ))}
                    </dd>
                  </div>
                ))}
            </dl>
          </section>
        ))}
        <p className="text-[13px] text-fg-muted">
          {singleKey
            ? "Single-key shortcuts (/ and ?) can be turned off in "
            : "Single-key shortcuts are off. Turn them on in "}
          <Link to="/settings" className="font-medium text-accent underline underline-offset-2">
            Settings
          </Link>
          .
        </p>
      </div>
    </Dialog>
  )
}
