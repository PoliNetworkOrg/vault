import { useState } from "react"

import { cn } from "@/lib/cn"
import type { VaultItem } from "@/lib/vault/decrypt"
import { primaryHost } from "@/lib/vault/filter"

import { typeIcons } from "./sidebar"

/** A login's website icon from Vaultwarden's icon service, else the item type's icon. */
export function ItemIcon({ item, size = "md" }: { item: VaultItem; size?: "md" | "lg" }) {
  const host = primaryHost(item)
  const [failed, setFailed] = useState(false)
  const Icon = typeIcons[item.type]
  const box = size === "lg" ? "size-12 rounded-xl" : "size-8 rounded-lg"

  return (
    <span className={cn("grid shrink-0 place-items-center border bg-sunken text-fg-muted", box)}>
      {host && !failed ? (
        <img
          src={`/icons/${encodeURIComponent(host)}/icon.png`}
          alt=""
          loading="lazy"
          decoding="async"
          onError={() => setFailed(true)}
          className={size === "lg" ? "size-7" : "size-[18px]"}
        />
      ) : (
        <Icon aria-hidden className={size === "lg" ? "size-6" : "size-4"} />
      )}
    </span>
  )
}
