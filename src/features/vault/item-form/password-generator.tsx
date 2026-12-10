import { Check, RefreshCw } from "lucide-react"
import { useId } from "react"

import { Button, IconButton } from "@/components/ui/button"
import { Switch } from "@/components/ui/switch"
import { SecretText } from "@/features/vault/field-row"
import { PASSWORD_LENGTH } from "@/lib/generator"

import { usePasswordGenerator } from "./use-password-generator"

/** Generates a password with `crypto.getRandomValues`, entirely in the browser. Opens under the password field. */
export function PasswordGenerator({ onUse, onClose }: { onUse: (password: string) => void; onClose: () => void }) {
  const { options, password, change, regenerate } = usePasswordGenerator()
  const lengthId = useId()

  return (
    <div
      role="group"
      aria-label="Password generator"
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.preventDefault()
          event.stopPropagation()
          onClose()
        }
      }}
      className="pn-float-in flex flex-col gap-4 rounded-pn-4 border bg-sunken p-4"
    >
      <div className="flex items-start gap-2 rounded-pn-3 border bg-surface py-2 pr-1 pl-3">
        <output
          aria-live="polite"
          aria-label="Generated password"
          className="min-w-0 flex-1 self-center font-mono text-[15px] font-medium break-all"
        >
          <SecretText value={password} />
        </output>
        <IconButton label="Generate another" size="sm" onClick={regenerate}>
          <RefreshCw />
        </IconButton>
      </div>
      <div className="flex flex-col gap-2">
        <div className="flex items-center justify-between gap-3">
          <label htmlFor={lengthId} className="text-[13px] font-medium">
            Length
          </label>
          <input
            type="number"
            aria-label="Length in characters"
            min={PASSWORD_LENGTH.min}
            max={PASSWORD_LENGTH.max}
            value={options.length}
            onChange={(event) => {
              const length = Number(event.target.value)
              if (Number.isFinite(length) && length > 0) change({ length })
            }}
            className="h-8 w-16 rounded-pn-2 border border-line-strong bg-surface px-2 text-right text-base tabular-nums pointer-fine:text-sm"
          />
        </div>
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
      <div className="grid grid-cols-1 gap-x-6 gap-y-3 shell:grid-cols-2">
        <Switch label="A–Z" checked={options.uppercase} onChange={(uppercase) => change({ uppercase })} />
        <Switch label="a–z" checked={options.lowercase} onChange={(lowercase) => change({ lowercase })} />
        <Switch label="0–9" checked={options.digits} onChange={(digits) => change({ digits })} />
        <Switch label="!@#$…" checked={options.symbols} onChange={(symbols) => change({ symbols })} />
        <Switch
          label="Avoid ambiguous characters"
          hint="Leaves out I, l, O, 0 and 1."
          checked={options.avoidAmbiguous}
          onChange={(avoidAmbiguous) => change({ avoidAmbiguous })}
          className="shell:col-span-2"
        />
      </div>
      <div className="flex flex-wrap justify-end gap-2">
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
        <Button size="sm" variant="primary" onClick={() => onUse(password)}>
          <Check /> Use password
        </Button>
      </div>
    </div>
  )
}
