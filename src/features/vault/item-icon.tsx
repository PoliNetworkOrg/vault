import { FileQuestionMark } from "lucide-react"
import { useState } from "react"

import { cn } from "@/lib/cn"
import type { VaultItem } from "@/lib/vault/decrypt"
import { iconHost } from "@/lib/vault/filter"

import { typeIcons } from "./nav"

const sizes = {
  sm: { box: "size-6 rounded-pn-2", image: "size-4", icon: "size-3.5" },
  md: { box: "size-9 rounded-pn-3", image: "size-[22px]", icon: "size-[18px]" },
  lg: { box: "size-14 rounded-pn-5", image: "size-8", icon: "size-7" },
}

/**
 * A login's website icon from Vaultwarden's icon service, else the item type's icon. Favicons sit on a light tile in
 * both themes, so dark marks stay visible; the host comes only from `iconHost`, which refuses anything that could leak
 * another value of the item.
 */
export function ItemIcon({ item, size = "md" }: { item: VaultItem; size?: keyof typeof sizes }) {
  const host = iconHost(item)
  const [failed, setFailed] = useState(false)
  const Icon = item.unsupported ? FileQuestionMark : typeIcons[item.type]
  const classes = sizes[size]
  const favicon = host && !failed

  return (
    <span
      className={cn(
        "grid shrink-0 place-items-center shadow-media",
        favicon ? "bg-favicon-bg" : "bg-sunken text-fg-muted",
        classes.box
      )}
    >
      {favicon ? (
        <img
          src={`/icons/${encodeURIComponent(host)}/icon.png`}
          alt=""
          loading="lazy"
          decoding="async"
          onError={() => setFailed(true)}
          className={classes.image}
        />
      ) : (
        <Icon aria-hidden className={classes.icon} />
      )}
    </span>
  )
}
