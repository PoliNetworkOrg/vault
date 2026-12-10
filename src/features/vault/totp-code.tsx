import { Check, Copy } from "lucide-react"
import { useEffect, useMemo, useState } from "react"

import { IconButton } from "@/components/ui/button"
import { cn } from "@/lib/cn"
import { type TotpConfig, generateTotp, parseTotp, secondsRemaining } from "@/lib/crypto/totp"

import { useCopied, valueButton } from "./field-row"

function useNow(): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    // Tick on the second boundary, so the countdown and the code change together.
    let interval: ReturnType<typeof setInterval> | undefined
    const timeout = setTimeout(
      () => {
        setNow(Date.now())
        interval = setInterval(() => setNow(Date.now()), 1000)
      },
      1000 - (Date.now() % 1000)
    )
    return () => {
      clearTimeout(timeout)
      clearInterval(interval)
    }
  }, [])
  return now
}

/** The ring empties over the period. The tick that starts a new period jumps to full without sweeping back. */
function Countdown({ remaining, period }: { remaining: number; period: number }) {
  const radius = 8
  const circumference = 2 * Math.PI * radius
  const rollover = remaining === period
  return (
    <svg
      viewBox="0 0 20 20"
      className={cn("size-5 -rotate-90", remaining <= 5 ? "text-warning-solid" : "text-accent")}
      aria-hidden
    >
      <circle cx="10" cy="10" r={radius} fill="none" stroke="var(--pn-line-strong)" strokeWidth="2.5" />
      <circle
        cx="10"
        cy="10"
        r={radius}
        fill="none"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeDasharray={circumference}
        strokeDashoffset={circumference * (1 - remaining / period)}
        className={cn(!rollover && "transition-[stroke-dashoffset] duration-1000 ease-linear")}
      />
    </svg>
  )
}

/** "165103" → "165 103", easier to read and type. */
export function groupCode(code: string): string {
  return code.length >= 6
    ? `${code.slice(0, Math.floor(code.length / 2))} ${code.slice(Math.floor(code.length / 2))}`
    : code
}

/** The current code, generated in the browser. Lives only while the item is open. */
export function useTotpCode(config: TotpConfig | null): { code: string | null; remaining: number } {
  const now = useNow()
  const period = config?.period ?? 30
  const step = Math.floor(now / 1000 / period)
  const [code, setCode] = useState<string | null>(null)

  useEffect(() => {
    if (!config) return
    let current = true
    generateTotp(config, step * period * 1000).then(
      (next) => current && setCode(next),
      (error: unknown) => console.error(error)
    )
    return () => {
      current = false
    }
  }, [config, step, period])

  return { code, remaining: config ? secondsRemaining(config, now) : 0 }
}

export function parseTotpSafely(secret: string): TotpConfig | null {
  try {
    return parseTotp(secret)
  } catch (error) {
    console.error(error)
    return null
  }
}

/** The verification code row's content: the code (click to copy), the countdown and a copy icon. */
export function TotpCode({ secret }: { secret: string }) {
  const config = useMemo(() => parseTotpSafely(secret), [secret])
  const { code, remaining } = useTotpCode(config)
  const [copied, copy] = useCopied()

  if (!config) return <p className="text-[13px] text-danger">This authenticator key isn't valid.</p>
  const grouped = code ? groupCode(code) : null

  return (
    <div className="flex items-center gap-3">
      <button
        type="button"
        data-field-value
        disabled={!code}
        aria-label={grouped ? `Copy verification code: ${grouped}` : "Verification code loading"}
        onClick={() => code && copy(code, "Verification code")}
        className={cn(valueButton, "font-mono text-xl font-medium tracking-wider tabular-nums")}
      >
        {grouped ?? "··· ···"}
      </button>
      <span className="flex items-center gap-1.5 text-[13px] text-fg-muted tabular-nums">
        <Countdown remaining={remaining} period={config.period} />
        <span aria-label={`${remaining} seconds left`}>{remaining} s</span>
      </span>
      <IconButton
        label="Copy verification code"
        tabIndex={-1}
        aria-hidden
        disabled={!code}
        onClick={() => code && copy(code, "Verification code")}
        className="-my-2 ml-auto -mr-1 can-hover:opacity-0 can-hover:group-hover/field:opacity-100 can-hover:group-focus-within/field:opacity-100"
      >
        {copied ? <Check className="text-accent" /> : <Copy />}
      </IconButton>
    </div>
  )
}
