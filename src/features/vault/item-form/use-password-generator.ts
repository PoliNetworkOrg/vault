import { useState } from "react"

import { type PasswordOptions, clampLength, defaultPasswordOptions, generatePassword } from "@/lib/generator"

/** Generator options and the current suggestion. Kept in memory for as long as the form is open. */
export function usePasswordGenerator() {
  const [options, setOptions] = useState<PasswordOptions>(defaultPasswordOptions)
  const [password, setPassword] = useState(() => generatePassword(defaultPasswordOptions))

  function change(patch: Partial<PasswordOptions>) {
    const next = { ...options, ...patch, length: clampLength(patch.length ?? options.length) }
    // At least one kind of character stays enabled: unticking the last one is ignored.
    if (!next.uppercase && !next.lowercase && !next.digits && !next.symbols) return
    setOptions(next)
    setPassword(generatePassword(next))
  }

  return { options, password, change, regenerate: () => setPassword(generatePassword(options)) }
}
