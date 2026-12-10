import { RefreshCw } from "lucide-react"
import { useId } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { PASSWORD_LENGTH } from "@/lib/generator"

import { usePasswordGenerator } from "./use-password-generator"

export function PasswordGenerator({ onUse, onClose }: { onUse: (password: string) => void; onClose: () => void }) {
  const { options, password, change, regenerate } = usePasswordGenerator()
  const lengthId = useId()

  return (
    <div role="group" aria-label="Password generator" className="flex flex-col gap-4 rounded-lg border bg-sunken p-4">
      <div className="flex items-center gap-2">
        <output
          aria-live="polite"
          aria-label="Generated password"
          className="min-w-0 flex-1 font-mono text-[14px] break-all"
        >
          {password}
        </output>
        <IconButton label="Generate another" onClick={regenerate}>
          <RefreshCw />
        </IconButton>
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor={lengthId} className="text-[13px] font-medium">
          Length: <span className="tabular-nums">{options.length}</span>
        </label>
        <input
          id={lengthId}
          type="range"
          min={PASSWORD_LENGTH.min}
          max={PASSWORD_LENGTH.max}
          value={options.length}
          onChange={(event) => change({ length: Number(event.target.value) })}
          className="accent-[var(--pn-accent-solid)]"
        />
      </div>
      <div className="grid grid-cols-1 gap-2.5 shell:grid-cols-2">
        <Checkbox
          label="Uppercase (A–Z)"
          checked={options.uppercase}
          onChange={(event) => change({ uppercase: event.target.checked })}
        />
        <Checkbox
          label="Lowercase (a–z)"
          checked={options.lowercase}
          onChange={(event) => change({ lowercase: event.target.checked })}
        />
        <Checkbox
          label="Digits (0–9)"
          checked={options.digits}
          onChange={(event) => change({ digits: event.target.checked })}
        />
        <Checkbox
          label="Symbols (!@#$…)"
          checked={options.symbols}
          onChange={(event) => change({ symbols: event.target.checked })}
        />
        <Checkbox
          label="Avoid ambiguous characters"
          hint="Leaves out I, l, O, 0 and 1."
          checked={options.avoidAmbiguous}
          onChange={(event) => change({ avoidAmbiguous: event.target.checked })}
        />
      </div>
      <div className="flex flex-wrap justify-end gap-2">
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
        <Button size="sm" variant="primary" onClick={() => onUse(password)}>
          Use this password
        </Button>
      </div>
    </div>
  )
}
