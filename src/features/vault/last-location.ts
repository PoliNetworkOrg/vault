import type { ResumeTarget } from "@/lib/guards"

/** The item and filter last open in the vault, for Settings' back link. Memory only; ids only. */
let last: ResumeTarget = {}

export function rememberVaultLocation(location: ResumeTarget): void {
  last = { item: location.item, filter: location.filter }
}

export function lastVaultLocation(): ResumeTarget {
  return last
}
