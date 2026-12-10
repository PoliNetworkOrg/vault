import { copyToClipboard, formatClearDelay } from "@/lib/clipboard"
import { toast } from "@/lib/toast"

/** "Password" → "Password copied.": the toast names the field, never the value. */
export function copiedTitle(label: string): string {
  const text = label.trim() || "Value"
  return `${text.charAt(0).toUpperCase()}${text.slice(1)} copied.`
}

/**
 * Copies a value from the vault and confirms it with a toast that counts down to the clipboard being cleared.
 * Resolves to whether the copy worked; a failure is shown as an error toast, never thrown.
 */
export async function copyValue(value: string, label: string): Promise<boolean> {
  try {
    const delay = await copyToClipboard(value)
    toast({
      id: "clipboard",
      title: copiedTitle(label),
      description: delay === null ? undefined : `Clears in ${formatClearDelay(delay)}.`,
      clipboard: delay !== null,
    })
    return true
  } catch (error) {
    console.error(error)
    toast({ id: "clipboard", tone: "error", title: "Couldn't copy. Select the value and copy it yourself." })
    return false
  }
}
