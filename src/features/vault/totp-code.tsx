import { useEffect, useMemo, useState } from "react"

import { CopyButton } from "@/components/ui/copy-button"
import { cn } from "@/lib/cn"
import { type TotpConfig, generateTotp, parseTotp, secondsRemaining } from "@/lib/crypto/totp"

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

function Countdown({ remaining, period }: { remaining: number; period: number }) {
  const radius = 8
  const circumference = 2 * Math.PI * radius
  return (
    <svg
      viewBox="0 0 20 20"
      className={cn("size-5 -rotate-90", remaining <= 5 ? "text-danger" : "text-accent")}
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
        className="transition-[stroke-dashoffset] duration-1000 ease-linear"
      />
    </svg>
  )
}

function TotpValue({ config }: { config: TotpConfig }) {
  const now = useNow()
  const step = Math.floor(now / 1000 / config.period)
  const [code, setCode] = useState<string | null>(null)

  useEffect(() => {
    let current = true
    generateTotp(config, step * config.period * 1000).then(
      (next) => current && setCode(next),
      (error: unknown) => console.error(error)
    )
    return () => {
      current = false
    }
  }, [config, step])

  const remaining = secondsRemaining(config, now)
  const grouped = code && code.length >= 6 ? `${code.slice(0, code.length / 2)} ${code.slice(code.length / 2)}` : code

  return (
    <div className="flex items-center gap-3">
      <span className="font-mono text-[15px] tracking-wider tabular-nums">{grouped ?? "··· ···"}</span>
      <span className="flex items-center gap-1.5 text-[13px] text-fg-muted tabular-nums">
        <Countdown remaining={remaining} period={config.period} />
        {remaining}s
      </span>
      <span className="ml-auto">{code && <CopyButton value={code} label="Copy verification code" />}</span>
    </div>
  )
}

export function TotpCode({ secret }: { secret: string }) {
  const config = useMemo(() => {
    try {
      return parseTotp(secret)
    } catch (error) {
      console.error(error)
      return null
    }
  }, [secret])

  if (!config) return <p className="text-[13px] text-danger">The saved authenticator key isn't valid.</p>
  return <TotpValue config={config} />
}
