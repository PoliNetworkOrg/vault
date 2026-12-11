/**
 * App-wide toasts: short confirmations of what the user just did. Framework-independent; `Toaster` renders them.
 * A toast never carries a secret: it names the field ("Password copied."), never the value.
 */

export type ToastTone = "success" | "info" | "warning" | "error"

export interface ToastInput {
  /** A toast with the same id replaces the previous one (one clipboard toast at a time). */
  id?: string
  tone?: ToastTone
  title: string
  description?: string
  /** Follows the clipboard's pending clear: "Clears in 42 s", then "Clipboard cleared.". */
  clipboard?: boolean
  /** One button, such as Undo. Choosing it closes the toast. */
  action?: ToastAction
  /** How long the toast stays, in milliseconds; `TOAST_DURATION` by default, `UNDO_DURATION` with an Undo. */
  duration?: number
}

export interface ToastAction {
  label: string
  onAction: () => void
}

export interface Toast extends Required<Pick<ToastInput, "id" | "tone" | "title">> {
  description?: string
  clipboard: boolean
  action?: ToastAction
  duration: number
  /** Bumped when a toast with the same id is shown again, so its timer restarts. */
  version: number
}

/** At most this many toasts are on screen; the oldest leaves first. */
export const MAX_TOASTS = 3
/** How long a toast stays; errors stay until closed. */
export const TOAST_DURATION = 4000
/** A toast with an Undo stays longer, so there is time to change one's mind. */
export const UNDO_DURATION = 10_000

let toasts: Toast[] = []
let counter = 0
const listeners = new Set<() => void>()
const announcers = new Set<(toast: Toast) => void>()

function emit(): void {
  for (const listener of listeners) listener()
}

export function toast(input: ToastInput): string {
  const id = input.id ?? `toast-${++counter}`
  const previous = toasts.find((entry) => entry.id === id)
  const next: Toast = {
    id,
    tone: input.tone ?? "success",
    title: input.title,
    description: input.description,
    clipboard: input.clipboard ?? false,
    action: input.action,
    duration: input.duration ?? (input.action ? UNDO_DURATION : TOAST_DURATION),
    version: (previous?.version ?? 0) + 1,
  }
  toasts = [...toasts.filter((entry) => entry.id !== id), next].slice(-MAX_TOASTS)
  emit()
  for (const announce of announcers) announce(next)
  return id
}

export function dismissToast(id: string): void {
  if (!toasts.some((entry) => entry.id === id)) return
  toasts = toasts.filter((entry) => entry.id !== id)
  emit()
}

/** Also on lock and sign-out: an Undo holds the values it would restore, which must not outlive the session. */
export function dismissAllToasts(): void {
  if (toasts.length === 0) return
  toasts = []
  emit()
}

export function getToasts(): Toast[] {
  return toasts
}

export function subscribeToasts(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

/** Called once per toast shown, for the screen-reader announcement. */
export function onToastShown(announce: (toast: Toast) => void): () => void {
  announcers.add(announce)
  return () => announcers.delete(announce)
}
