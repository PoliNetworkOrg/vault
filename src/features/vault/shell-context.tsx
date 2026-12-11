import { createContext, useContext } from "react"

/** What the vault's chrome (sidebar, rail, top bar, menus, palette) can ask the page to do. */
export interface VaultShell {
  openPalette: () => void
  /** Phone: opens the navigation drawer (every filter, folder, collection and Trash). */
  openNav: () => void
  openShortcuts: () => void
  /** Opens an organization's key fingerprint (`org-fingerprint.tsx`). */
  openOrgKey: (organizationId: string) => void
  sync: () => void
  syncing: boolean
  /** When the vault was last fetched from the server (ms). */
  syncedAt: number
}

export const VaultShellContext = createContext<VaultShell | null>(null)

export function useVaultShell(): VaultShell {
  const shell = useContext(VaultShellContext)
  if (!shell) throw new Error("useVaultShell outside the vault page")
  return shell
}
