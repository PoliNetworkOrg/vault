import { ChevronRight, History } from "lucide-react"
import { Suspense, lazy, useId, useState } from "react"

import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import type { Vault, VaultItem } from "@/lib/vault/decrypt"

// Loaded when first opened: the item view itself doesn't need the history code.
const PasswordHistoryList = lazy(() =>
  import("./password-history").then((module) => ({ default: module.PasswordHistoryList }))
)
const VersionHistoryDialog = lazy(() =>
  import("./version-history-dialog").then((module) => ({ default: module.VersionHistoryDialog }))
)

function Loading() {
  return (
    <p role="status" className="flex items-center gap-2 px-4 py-3 text-[13px] text-fg-muted">
      <Spinner /> Decrypting…
    </p>
  )
}

/**
 * The item's history, at the end of its values: its password history (previous passwords and hidden field values,
 * decrypted only when asked for) and the version history dialog.
 */
export function HistorySection({ item, vault }: { item: VaultItem; vault: Vault }) {
  const titleId = useId()
  const [passwordsShown, setPasswordsShown] = useState(false)
  const [versionsOpen, setVersionsOpen] = useState(false)
  if (item.broken || item.unsupported) return null
  // Like the password itself: members who may not see passwords don't see their history either.
  const count = item.viewPassword ? (item.encrypted.passwordHistory?.length ?? 0) : 0

  return (
    <>
      {count > 0 && (
        <section aria-labelledby={titleId} className="flex flex-col gap-2">
          <h3 id={titleId} className="px-1 text-sm font-semibold">
            Password history
          </h3>
          <div className="overflow-hidden rounded-pn-5 border bg-surface">
            {passwordsShown ? (
              <Suspense fallback={<Loading />}>
                <PasswordHistoryList item={item} vault={vault} />
              </Suspense>
            ) : (
              <button
                type="button"
                onClick={() => setPasswordsShown(true)}
                className="flex min-h-14 w-full items-center gap-2 px-4 text-left text-sm transition-colors duration-[120ms] hover:bg-hover"
              >
                <span className="flex-1">Show {count === 1 ? "1 previous value" : `${count} previous values`}</span>
                <ChevronRight aria-hidden className="size-4 text-fg-muted" />
              </button>
            )}
          </div>
        </section>
      )}
      <div>
        <Button variant="ghost" size="sm" onClick={() => setVersionsOpen(true)} className="-ml-2">
          <History /> Version history
        </Button>
      </div>
      {versionsOpen && (
        <Suspense fallback={null}>
          <VersionHistoryDialog item={item} vault={vault} onClose={() => setVersionsOpen(false)} />
        </Suspense>
      )}
    </>
  )
}
