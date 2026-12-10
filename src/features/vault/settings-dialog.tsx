import { Dialog } from "@/components/ui/dialog"
import { SelectField } from "@/components/ui/select-field"
import { CLEAR_DELAYS, formatClearDelay, parseClearDelay, serializeClearDelay, setClearDelay } from "@/lib/clipboard"
import { useClearDelay } from "@/lib/clipboard-hooks"

/** Per-browser preferences. */
export function SettingsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const clearDelay = useClearDelay()
  return (
    <Dialog open={open} onClose={onClose} title="Settings" closeButton>
      <SelectField
        label="Clear copied values"
        hint="Empties the clipboard this long after you copy from the vault, or sooner if the vault locks. Saved in this browser."
        value={serializeClearDelay(clearDelay)}
        onChange={(event) => setClearDelay(parseClearDelay(event.target.value))}
      >
        {CLEAR_DELAYS.map((delay) => (
          <option key={serializeClearDelay(delay)} value={serializeClearDelay(delay)}>
            {delay === null ? "Never" : `After ${formatClearDelay(delay)}`}
          </option>
        ))}
      </SelectField>
    </Dialog>
  )
}
