/**
 * Copying values to the clipboard, and clearing them again after a delay so a copied password doesn't stay there
 * indefinitely. Framework-independent; the React side is in `clipboard-hooks.ts`.
 *
 * The copied value stays in this module's memory only until it is cleared, so the clear can check it is still the
 * clipboard's content. It is never stored or logged.
 */

/** How long a copied value stays on the clipboard, in seconds, or `null` for never. */
export type ClearDelay = 10 | 30 | 60 | 120 | 300 | null

export const CLEAR_DELAYS: readonly ClearDelay[] = [10, 30, 60, 120, 300, null]

export const DEFAULT_CLEAR_DELAY: ClearDelay = 60

const STORAGE_KEY = "clipboard-clear"

export function formatClearDelay(delay: ClearDelay): string {
  if (delay === null) return "Never"
  if (delay < 60) return `${delay} seconds`
  const minutes = delay / 60
  return minutes === 1 ? "1 minute" : `${minutes} minutes`
}

/** The preference as stored, and as a form value. */
export function serializeClearDelay(delay: ClearDelay): string {
  return delay === null ? "never" : String(delay)
}

/** Reads a stored or submitted preference; anything unknown is the default. */
export function parseClearDelay(raw: string | null): ClearDelay {
  if (raw === "never") return null
  const delay = CLEAR_DELAYS.find((candidate) => candidate !== null && String(candidate) === raw)
  return delay === undefined ? DEFAULT_CLEAR_DELAY : delay
}

function readPreference(): ClearDelay {
  try {
    return parseClearDelay(localStorage.getItem(STORAGE_KEY))
  } catch {
    // No storage (private mode, blocked, tests): the default applies.
    return DEFAULT_CLEAR_DELAY
  }
}

interface Pending {
  value: string
  copiedAt: number
  /** When the value is due to be cleared (wall-clock ms). */
  dueAt: number
  timer: ReturnType<typeof setTimeout>
}

let clearDelay = readPreference()
let pending: Pending | null = null
/** Bumped when a copy starts, so a clear already in flight doesn't overwrite the new value. */
let generation = 0
let attempt: Promise<void> | null = null
let readPermission: Promise<PermissionStatus | null> | null = null
const listeners = new Set<() => void>()
/** Listeners to the pending clear (a copy scheduled one, it was cleared or replaced), for the UI's countdown. */
const pendingListeners = new Set<() => void>()

function notifyPending(): void {
  for (const listener of pendingListeners) listener()
}

/** When the value on the clipboard is due to be cleared (wall-clock ms), or null when nothing is waiting. */
export function getPendingClearDueAt(): number | null {
  return pending?.dueAt ?? null
}

export function subscribePendingClear(listener: () => void): () => void {
  pendingListeners.add(listener)
  return () => pendingListeners.delete(listener)
}

export function getClearDelay(): ClearDelay {
  return clearDelay
}

export function subscribeClearDelay(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

/** Changes the preference, for this browser. A value already on the clipboard follows the new delay. */
export function setClearDelay(delay: ClearDelay): void {
  clearDelay = delay
  try {
    localStorage.setItem(STORAGE_KEY, serializeClearDelay(delay))
  } catch (error) {
    console.error(error)
  }
  if (pending) {
    if (delay === null) settle()
    else schedule(pending, pending.copiedAt + delay * 1000)
  }
  for (const listener of listeners) listener()
}

/** Whether a copied value is waiting to be cleared. */
export function hasPendingClear(): boolean {
  return pending !== null
}

/**
 * Copies `value` and schedules the clipboard to be cleared after the preferred delay. Resolves with that delay, so
 * the caller can say when the clipboard will be cleared. Copying again replaces the pending value and its timer.
 */
export async function copyToClipboard(value: string): Promise<ClearDelay> {
  generation++
  await navigator.clipboard.writeText(value)
  settle()
  const delay = clearDelay
  if (delay === null) return null

  const now = Date.now()
  pending = { value, copiedAt: now, dueAt: now + delay * 1000, timer: setTimeout(retryIfDue, delay * 1000) }
  watch(true)
  notifyPending()
  // Asked now so the answer is ready when the clear is due. Querying a permission never prompts.
  readPermission ??= queryReadPermission()
  return delay
}

/** Clears a pending value right away (lock, sign-out). Does nothing when nothing is pending. */
export function clearClipboardNow(): Promise<void> {
  if (!pending) return Promise.resolve()
  pending.dueAt = Date.now()
  clearTimeout(pending.timer)
  return attemptClear()
}

function schedule(entry: Pending, dueAt: number): void {
  clearTimeout(entry.timer)
  entry.dueAt = dueAt
  entry.timer = setTimeout(retryIfDue, Math.max(0, dueAt - Date.now()))
  notifyPending()
}

function settle(): void {
  if (!pending) return
  clearTimeout(pending.timer)
  pending = null
  watch(false)
  notifyPending()
}

/**
 * Compares wall-clock time rather than trusting the timer alone: timers pause while the computer sleeps, and a clear
 * that failed (the page wasn't focused) is retried here when the page gets focus back.
 */
function retryIfDue(): void {
  if (pending && Date.now() >= pending.dueAt) void attemptClear()
}

function onPageHide(): void {
  // Best effort: once the page is gone nothing is left to clear the value later. Browsers often refuse clipboard
  // writes from a page that is being hidden, so this may not succeed.
  if (pending) void clearClipboardNow()
}

function watch(on: boolean): void {
  if (typeof window === "undefined" || typeof document === "undefined") return
  const method = on ? "addEventListener" : "removeEventListener"
  window[method]("focus", retryIfDue)
  window[method]("pagehide", onPageHide)
  document[method]("visibilitychange", retryIfDue)
}

function attemptClear(): Promise<void> {
  attempt ??= clear().finally(() => {
    attempt = null
  })
  return attempt
}

async function clear(): Promise<void> {
  const entry = pending
  if (!entry) return
  const started = generation
  // Something newer was copied, or the clear was cancelled, while waiting on the browser.
  const superseded = () => pending !== entry || generation !== started

  try {
    if (!(await clipboardMayHold(entry.value))) {
      if (!superseded()) settle()
      return
    }
    if (superseded()) return
    await navigator.clipboard.writeText("")
    if (!superseded()) settle()
  } catch (error) {
    // Usually the page isn't focused. The value stays pending, and the focus and visibility listeners retry.
    console.error(error)
  }
}

/**
 * Whether the clipboard may still hold `value`, so clearing it doesn't wipe something the user copied elsewhere.
 *
 * The clipboard can be read only when the user has already granted `clipboard-read` (Chromium-based browsers, after a
 * paste prompt). Reading without that permission would prompt, so it is never attempted. Without it, or where the
 * browser doesn't support querying the permission (Firefox, Safari), there is no way to tell, and the clipboard is
 * cleared unconditionally: this may wipe something the user copied from another app after copying here.
 */
async function clipboardMayHold(value: string): Promise<boolean> {
  const status = await (readPermission ??= queryReadPermission())
  if (status?.state !== "granted") return true
  // A failure (the page isn't focused) is thrown on, so the clear is retried like a failed write.
  const current = await navigator.clipboard.readText()
  // Some platforms convert line endings on the way through the clipboard.
  return normalize(current) === normalize(value)
}

function normalize(text: string): string {
  return text.replace(/\r\n?/g, "\n")
}

async function queryReadPermission(): Promise<PermissionStatus | null> {
  try {
    // The status object stays live: its `state` follows later changes to the permission.
    return await navigator.permissions.query({ name: "clipboard-read" as PermissionName })
  } catch (error) {
    // Unsupported permission name (Firefox, Safari) or no Permissions API: the clipboard can't be read.
    console.error(error)
    return null
  }
}
