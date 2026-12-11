/** Dates in metadata: "10 Dec 2026, 21:53", en-GB, in the browser's time zone. Never relative. */
export function formatDateTime(value: string | number | Date, timeZone?: string): string {
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return ""
  return new Intl.DateTimeFormat("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
    timeZone,
  }).format(date)
}

/** "21:53", for "Showing the vault from 21:53". */
export function formatTime(value: number | Date, timeZone?: string): string {
  return new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone }).format(
    value
  )
}

/** "just now", "2 min ago", "3 h ago", for the last sync. */
export function formatAgo(then: number, now: number): string {
  const seconds = Math.max(0, Math.round((now - then) / 1000))
  if (seconds < 60) return "just now"
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} h ago`
  return `${Math.floor(hours / 24)} d ago`
}

const plural = new Intl.PluralRules("en")

/** "1 item", "47 items", and "19 of 47 items" while a search narrows the list. */
export function formatCount(shown: number, total: number, noun = { one: "item", other: "items" }): string {
  const word = (count: number) => (plural.select(count) === "one" ? noun.one : noun.other)
  return shown === total ? `${shown} ${word(total)}` : `${shown} of ${total} ${word(total)}`
}

/** A card number in groups of four, for reading it out: "4111 1111 1111 1111". Amex-style 15 digits: 4-6-5. */
export function groupCardNumber(number: string): string {
  const digits = number.replace(/\s+/g, "")
  if (!/^\d+$/.test(digits)) return number
  if (digits.length === 15) return [digits.slice(0, 4), digits.slice(4, 10), digits.slice(10)].join(" ")
  return digits.replace(/(\d{4})(?=\d)/g, "$1 ")
}

export type CharacterClass = "letter" | "digit" | "symbol" | "space"

/** Splits a revealed secret into runs of letters, digits and symbols, so each class can be told apart. */
export function characterRuns(text: string): { text: string; kind: CharacterClass }[] {
  const runs: { text: string; kind: CharacterClass }[] = []
  for (const character of text) {
    const kind: CharacterClass = /\p{L}/u.test(character)
      ? "letter"
      : /\p{N}/u.test(character)
        ? "digit"
        : /\s/.test(character)
          ? "space"
          : "symbol"
    const last = runs.at(-1)
    if (last?.kind === kind) last.text += character
    else runs.push({ text: character, kind })
  }
  return runs
}

/** Up to two initials from an email address, for the account avatar: "mario.rossi@…" → "MR". */
export function initialsOf(email: string | null): string {
  const local = (email ?? "").split("@")[0] ?? ""
  const parts = local.split(/[._\-+]+/).filter(Boolean)
  const letters = (parts.length > 1 ? [parts[0], parts[1]] : [local]).map((part) => part?.charAt(0) ?? "")
  return letters.join("").toUpperCase().slice(0, 2) || "?"
}

/** How long an item has been in the trash, for its row and its banner: "today", "yesterday", "3 days". */
export function trashAge(deletedDate: string, now: number): string {
  const deleted = new Date(deletedDate)
  if (Number.isNaN(deleted.getTime())) return ""
  const startOfDay = (time: number) => {
    const date = new Date(time)
    date.setHours(0, 0, 0, 0)
    return date.getTime()
  }
  const days = Math.max(0, Math.round((startOfDay(now) - startOfDay(deleted.getTime())) / 86_400_000))
  if (days === 0) return "today"
  if (days === 1) return "yesterday"
  return `${days} days`
}
