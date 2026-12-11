# Design

The living design document for PoliNetwork Vault: the rules, tokens, components and layouts the UI is built from.
Change it together with the code. It extends PoliNetwork's house style (the admin dashboard's `docs/design.md`):
one accent, borders separate and shadows float, motion confirms what the user did. Tokens are the `--pn-*` custom
properties in `src/styles.css`; type is DM Sans and DM Mono, bundled through `@fontsource`.

## 1. Principles

- **One accent.** Brand blue marks the one primary action, the selection and focus. Everything else is neutral;
  success, warning and danger appear only where they mean something (a strength level, a failed save).
- **Borders for static surfaces, shadows only for floating layers** (menus, tooltips, toasts, dialogs, the palette).
- **Motion only for changes the user caused**, short and interruptible, and none with `prefers-reduced-motion`.
- **Every control works from the keyboard** with a visible focus ring; every icon-only control has a label and a
  tooltip; announcements go through the toast live regions.
- **Secrets stay masked until asked for**, are never in a toast, tooltip, title or error, and leave the screen on lock.
  The security invariants in `AGENTS.md` win over anything in this document.
- **Copy is short and plain** (§2.12): sentence case, no exclamation marks, errors say what to do next.

### Patterns taken from other password managers

The item list with a strong selection and ↑/↓ navigation, the hero item header, fields as labelled rows that copy on
click with actions on hover or focus, the large-type password view, the command palette (⌘K / Ctrl+K), category
navigation with counts, favourites, metadata at the end of the item, empty states, the password-strength meter and copy
toasts. Not adopted: breach reports (a third-party host), travel mode, a vault switcher (organizations already play
that role) and autofill (not possible from a web page).

## 2. Layouts and components

### 2.1 Layout per breakpoint

Surfaces follow "borders separate": the sidebar/rail on `--pn-panel` with a right border, the list on `--pn-surface`
with a right border, the item pane on the `--pn-bg` canvas holding bordered `--pn-surface` cards.

| Width (`@theme` in `src/styles.css`) | Layout                                                                   |
| ------------------------------------ | ------------------------------------------------------------------------ |
| below 760px                          | phone: one pane at a time, top bar, navigation drawer, floating New item |
| `shell:` 760px (47.5rem)             | tablet: 64px rail, list 288px, item beside it                            |
| `lg:` 1024px (64rem)                 | the list widens to 320px                                                 |
| `wide:` 1100px (68.75rem)            | desktop: 240px sidebar, list 360px                                       |
| `desk:` 1440px (90rem)               | list 400px                                                               |

The window decides the shell; **the item pane's own width decides its content.** The pane (`<section aria-label="Item">`
in `vault-page.tsx`) is a size container, and the hero, the editor and its grids use container queries: `@md` (448px)
shows the editor's type icon and keeps a row's move/remove buttons beside its input, `@lg` (512px) puts the hero's
actions beside the title and lays out two-column grids (folder and organization, identity fields, the generator's
switches). At 760–1000px the pane beside the list is narrower than a phone, so window breakpoints alone squeezed a
title into "GitHu / b". Use a container query, not a window breakpoint, for anything inside the pane.

Mobile basics, for every page:

- The viewport meta has `viewport-fit=cover`; the bars, lists, sheets, drawer, toasts and the floating button pad
  themselves with `env(safe-area-inset-*)`, and `#root` pads left and right for a phone held sideways.
- Heights use `dvh` (`h-dvh`, `min-h-dvh`), never `vh`, so the browser's own bars don't cut the page off.
- Inputs, selects and textareas are 16px on coarse pointers (`fieldControl`), so iOS doesn't zoom in on focus.
- Every tap target is at least 44px on coarse pointers: buttons, icon buttons, menu items, pills, drawer links, the
  reveal and generate buttons inside fields, palette rows; a field's value grows its hit area with a transparent
  `::before` so the text doesn't move.
- Nothing is hover-only: actions that fade in on hover (`can-hover:`) are always visible on touch, and tooltips and
  `Kbd` hints don't show on touch.
- No horizontal scrolling of the page from 320px up (only the filter pills scroll sideways, inside their row).

#### Desktop, ≥1100px

```
┌────────────────────┬──────────────────────────────┬─────────────────────────────────────────────────────┐
│ (PN) Vault         │ All items            [+ New ▾]│                                                     │ 64px headers
│                    │ 47 items                      │   ┌────┐  PoliMi Webmail                ☆  [Edit] ⋯ │ hero
│▌⧉ All items     47 │ [🔍 Search logins, cards… / ] │   │ ◎  │  Login · Università                          │
│ ☆ Favorites      5 │──────────────────────────────│   └────┘                                            │
│                    │ ┌──┐ Agenzia delle Entrate    │   ┌───────────────────────────────────────────────┐ │
│ TYPES              │ └──┘ RSSMRA00A01F205X         │   │ Username                                      │ │
│ ⊕ Logins        43 │ ┌──┐ Airbnb                   │   │ 10712345@polimi.it                       ⎘    │ │ ⎘ on hover/focus
│ ▢ Cards          1 │ └──┘ mario.rossi@gmail.com    │   ├───────────────────────────────────────────────┤ │
│ ▤ Identities     1 │ ┌──┐ Association Wi-Fi    🔒  │   │ Password                                      │ │
│ ▯ Secure notes   2 │ └──┘                          │   │ ••••••••••••                          👁  ⎘   │ │ 👁 always visible
│                    │▌┌──┐ PoliMi Webmail       ★   │   ├───────────────────────────────────────────────┤ │
│ FOLDERS            │ └──┘ 10712345@polimi.it       │   │ Verification code                             │ │
│ ▭ PoliNetwork   13 │ ┌──┐ Prepaid card             │   │ 165 103   ◔ 25 s                         ⎘    │ │
│ ▭ Social         6 │ └──┘ Visa, •••• 1111          │   ├───────────────────────────────────────────────┤ │
│                    │                               │   │ Authenticator key                             │ │ the key, masked
│                    │                               │   │ ••••••••••••                          👁  ⎘   │ │ like the password
│                    │                               │   └───────────────────────────────────────────────┘ │
│ ▭ Università     2 │  …                            │   Websites                                          │
│ ▭ No folder     26 │                               │   ┌───────────────────────────────────────────────┐ │
│                    │                               │   │ https://www.polimi.it                   ↗  ⎘  │ │
│ 🗑 Trash            │                               │   └───────────────────────────────────────────────┘ │
│                    │                               │   Custom fields                                     │
│────────────────────│                               │   ┌ … ┐                                             │
│ (MR) tester@ex… ▾ 🔒│                              │   Last edited 10 Dec 2026, 21:53                   │
└────────────────────┴──────────────────────────────┴─────────────────────────────────────────────────────┘
  sidebar 240px          list 360px (400 from 1440)     item pane: content max 720px, 32px padding, left-aligned
```

- Sidebar footer: an account button (avatar initials + email, truncated with `title`) opening `AccountMenu`, and a
  separate Lock icon button. Theme and Sign out leave the footer.
- List header (64px + search row): `h1` 18/600 = filter name; context line 13px muted = "47 items" (or "19 of 47
  items" while searching, admin §7 Count); "New item" primary (with a type menu); Sync moves into
  the account menu and the palette, and runs on unlock and on focus after 5 minutes.
- Item pane: the hero header, then cards. Content is **left-aligned** at 32px padding with a 720px max width, so the
  header lines up with the cards and doesn't drift on wide screens.
- A login's authenticator key has a row of its own under the verification code: masked, with Show and copy, like the
  password, and hidden with it when the organization hides passwords. Every value a move into an organization hands
  over is on screen somewhere (AGENTS.md).
- No-selection placeholder (only when the list has items): centred 15/600 "Select an item" with one muted line
  "↑ ↓ to move through the list · / to search · ⌘K for everything".

#### Tablet, 760–1099px

```
┌────┬──────────────────────────┬────────────────────────────────────────┐
│(PN)│ Social ▾         [+ New] │  ┌────┐  Instagram            ☆ [Edit] ⋯│
│ ⌘K │ 6 of 47 items            │  │ ◎  │  Login · Social                 │
│────│ [🔍 Search…            ] │  └────┘                                 │
│▌⧉  │──────────────────────────│  ┌───────────────────────────────────┐ │
│ ☆  │▌┌──┐ Discord             │  │ Username                          │ │
│    │ └──┘ mario#1234          │  │ mario.rossi                   ⎘   │ │
│    │ ┌──┐ Google              │  ├───────────────────────────────────┤ │
│    │ └──┘ mario.rossi@gmail…  │  │ Password                          │ │
│    │  …                       │  │ ••••••••••••              👁  ⎘   │ │
│ 🔒 │                          │  └───────────────────────────────────┘ │
│(MR)│                          │                                        │
└────┴──────────────────────────┴────────────────────────────────────────┘
 rail 64   list 288 (320 from 1024) item pane (flex, 24px padding)
```

- The sidebar collapses into a 64px rail like the admin's: logo (All items), Search (opens the palette), All items,
  Favorites, then a divider, and Lock + account avatar at the bottom. Tooltips on every rail icon.
- Folders, types, collections and Trash live in the list title, which becomes a menu button ("Social ▾", the `h1`'s
  text inside a button) listing the same groups as the desktop sidebar, with counts.
- List and item are side by side; the back link disappears at this width.
- The pane is 380–460px wide here, so the hero stacks: icon and title on one line, then ★, Edit and `⋯` under them
  (beside the title from a 512px pane). The editor drops the type icon below a 448px pane and keeps one column below
  512px.

#### Phone, below 760px

```
List                                   Item                                  Editing
┌──────────────────────────────────┐   ┌──────────────────────────────────┐   ┌──────────────────────────────────┐
│ ☰ (PN) Vault          🔍  🔒 (MR) │   │ ‹ Social               ☆   ⋯     │   │ ‹ Cancel     Edit item           │ 56px top bar
│ All items                        │   │ ┌────┐                           │   │ Name                             │
│ 47 items                         │   │ │ ◎  │ Instagram                 │   │ [Instagram                     ] │
│ [🔍 Search…                     ]│   │ └────┘ Login · Social            │   │ ┌──────────────────────────────┐ │
│ (All)(★ Favorites)(Logins)(Cards)›│   │ ┌──────────────────────────────┐ │   │ │ Username                     │ │
│ ┌──┐ Agenzia delle Entrate       │   │ │ Username                     │ │   │ │ [mario.rossi               ] │ │
│ └──┘ RSSMRA00A01F205X            │   │ │ mario.rossi              ⎘   │ │   │ │ Password                     │ │
│ ┌──┐ Airbnb                      │   │ ├──────────────────────────────┤ │   │ │ [••••••••••••   👁 ⚄ ]       │ │
│ └──┘ mario.rossi@gmail.com       │   │ │ Password                     │ │   │ │ ▰▰▰▱ Good                    │ │
│  …                               │   │ │ ••••••••••••          👁  ⎘  │ │   │ └──────────────────────────────┘ │
│                             ╭──╮ │   │ └──────────────────────────────┘ │   │  …                               │
│                             │＋│ │   │ [          Edit item          ] │   │┌────────────────────────────────┐│
│                             ╰──╯ │   │ Last edited 10 Dec 2026, 21:53  │   ││ [Cancel]          [Save item]  ││ sticky footer
└──────────────────────────────────┘   └──────────────────────────────────┘   └────────────────────────────────┘
```

- Top bar 56px: the drawer's ☰ button, logo, palette search, Lock, account avatar (menu: Settings, Theme, Sync, Sign
  out). On an item the bar is the item's own: back + parent filter name, ★ and `⋯`. The list title `h1` is visible
  under the bar.
- Navigation drawer (`NavDrawer` in `sidebar.tsx`): the sidebar's places, types, folders, collections and Trash, with
  counts, in a native modal `<dialog>` from the left edge, `min(320px, 100vw − 48px)` wide, on `--pn-panel` with
  `--pn-shadow-modal` over the scrim. It opens on the current place (focused), closes on Esc, the scrim, its close
  button or a followed link, returns focus to the button that opened it, and closes itself if the window widens past
  760px.
- Filters: horizontally scrolling pills under the search (All, Favorites, then non-empty types) and a final "More"
  pill opening the drawer. The current pill stays in view (admin §2).
- New item is a 56px round floating button (`--pn-accent-solid`, `--pn-shadow-float`) at the bottom right, 16px plus
  the safe area from the edges, opening the same type menu upwards; the list header has no New item button on phones,
  and the list pads its end so the last row scrolls clear of it. Not shown in Trash or on an item.
- Opening an item pushes a history entry (the item is in the URL), so the browser's back gesture returns to the list.
- Item view: full width, the back button names where it goes ("‹ Social"), the hero stacks, Edit is a full-width
  `outline` button under the cards. Copy, reveal and open are always visible (no hover), 44px targets.
- Respect `env(safe-area-inset-*)` for the top bar, the sticky footer and toasts.

### 2.2 Type scale

DM Sans (variable, optical sizing) for text, DM Mono for secrets, codes, identifiers and `kbd`. Weights 400/500/600
only, never changing on hover or selection. Numbers and dates `tabular-nums`. No italics. Uppercase only for
sidebar group titles (admin panel rule).

| Size / weight             | Use                                                                       |
| ------------------------- | ------------------------------------------------------------------------- |
| 11/500 uppercase, +0.04em | sidebar group titles (`--pn-fg-muted`)                                    |
| 12/400                    | field labels, captions, meta, counts, kbd (DM Mono), toast secondary line |
| 13/400                    | list subtitles, context lines, hints, errors                              |
| 14/400 · 14/500           | body, field values, inputs, sidebar items · list item names, buttons      |
| 15/500 DM Mono            | revealed secrets and card numbers (grouped `4111 1111 1111 1111`)         |
| 15/600                    | card titles inside cards (editor, settings), empty-state titles in a pane |
| 18/600                    | list `h1` (desktop, tablet), dialog titles                                |
| 20/500 DM Mono            | verification code                                                         |
| 22/600 · 24/600           | item title on phone · item title (hero), auth page title, settings `h1`   |
| 40/500 DM Mono            | large-type cells                                                          |

Inputs are 16px on coarse pointers (keeps iOS from zooming), 14px otherwise. Headings `text-wrap: balance`, body
`pretty`.

### 2.3 Spacing

4px grid (4, 8, 12, 16, 20, 24, 32, 48); lay out with `gap`.

- Sidebar: 12px side padding, 36px items (38 on the admin; keep 36 for density with counts), 16px between groups.
- List: header 16px padding; rows 56px, 12px horizontal padding, 12px icon-to-text gap, 8px list padding.
- Item pane: 32px padding (24 tablet, 16 phone); 24px between the hero and the first card and between cards; group
  titles 8px above their card.
- Field rows: min 56px, 16px horizontal, 8px vertical; actions 8px apart.
- Cards: radius `--pn-r-5` (12px), 1px `--pn-line`; inner rows divided by `--pn-line`.
- Auth: card 400px max, 32px padding (24 phone), top offset `max(48px, 12vh)` instead of centring (no jump on
  error).

### 2.4 Component inventory

New (N) and changed (C) primitives. States listed are the ones to implement; every hover is `--pn-hover` /
`--pn-hover-line` (admin §5), every focus is the global ring unless noted.

| Component                                          | N/C             | Anatomy and rules                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | States                                                                                                                                                                                                                                                               |
| -------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Button`                                           | C               | Variants `primary`, `outline` (rename of `secondary`), `ghost`, `danger`. md 40px, sm 32px, 44px min on coarse pointers. Text buttons press `translateY(1px)`. Loading: spinner replaces the leading icon, label changes ("Saving…"), width doesn't change.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | rest, hover, active, focus-visible, disabled (50%), loading                                                                                                                                                                                                          |
| `IconButton`                                       | C               | Always `aria-label` + tooltip with the same text (replace `title` with the `Tooltip` primitive). `aria-pressed` for toggles (favourite, reveal).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | as Button, plus pressed                                                                                                                                                                                                                                              |
| `Tooltip`                                          | N               | Raised surface, `--pn-shadow-float`, `--pn-r-2`, 12px text; 100ms delay, siblings instant within 300ms (admin §6). One delegated host (`TooltipHost`) reads `data-tooltip` from the hovered or focused control and places itself with `placeFloating` (`src/components/ui/floating.ts`); not shown on touch.                                                                                                                                                                                                                                                                                                                                                                                                                                   | hidden, shown                                                                                                                                                                                                                                                        |
| `Kbd`                                              | N               | 12px DM Mono, `--pn-r-1`, 1px `--pn-line-strong`, `--pn-fg-muted`; `aria-hidden` when it decorates a labelled control. Hidden on coarse pointers.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | —                                                                                                                                                                                                                                                                    |
| `TextField`                                        | C               | Adds `type="password"` reveal toggle (eye inside the field, 32px), optional Caps Lock hint ("Caps Lock is on", 13px warning text) on master-password fields, `trailing` slot for actions (generate). Error: `aria-invalid`, danger border, message under the field with `role="alert"`; value selected on a failed submit.                                                                                                                                                                                                                                                                                                                                                                                                                     | rest, hover (`--pn-hover-line` border), focus (border + soft ring), invalid, disabled, read-only                                                                                                                                                                     |
| `Select`, `Switch`, `Textarea`, `SegmentedControl` | N               | Needed by the editor and settings. Native `<select>` styled like `TextField`; `Switch` is `<button role="switch">`; `Textarea` auto-grows to 12 lines then scrolls; segmented = radio group with roving focus.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | rest, hover, focus, checked, disabled, invalid                                                                                                                                                                                                                       |
| `InlineAlert`                                      | N               | Replaces `FormError` and the sync-failure strip. Tones danger/warning/info/success, icon on the left, optional action (Retry). `role="alert"` only for danger.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | per tone                                                                                                                                                                                                                                                             |
| `Toast` + `toast()`                                | N               | One region bottom-centre (16px from the bottom + safe area), at most 3 stacked, untinted raised surface, `--pn-shadow-float`, `--pn-r-5`, tone on the icon only, 4 s (errors stay until closed). Optional action (accent text button after the message, e.g. Undo): the toast then stays 10 s, and the action dismisses it before it runs. Toasts about one item share an id (`undo-{itemId}`), so a newer one replaces the older instead of stacking; every toast is dismissed on lock and sign-out, since an Undo holds the values it would put back. Copy toast: "{Label} copied." + optional second line "Clears in {n} s" counting down. One `aria-live="polite"` region (errors `assertive`). **Never contains a secret value.**         | entering, visible, leaving, error with close button                                                                                                                                                                                                                  |
| `ItemRow`                                          | C               | 56px; `ItemIcon` 36px; name 14/500 truncated with `title`; subtitle 13 muted; trailing ★ (favourite) and 🔒 (re-prompt) at 14px muted. Focus ring **inset** (`outline-offset: -2px`) so `content-visibility` can't clip it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | rest, hover, selected (`--pn-row-selected` + 3px `--pn-accent` bar on the left, inside the radius), selected+focused (both), broken (name in `--pn-danger-fg`, "Couldn't decrypt" subtitle), unsupported type (`FileQuestionMark` tile, "Unsupported item" subtitle) |
| `ItemList`                                         | C               | `role="listbox"` with `aria-activedescendant`; one tab stop. Keys in §2.8. Scrolls the selection into view on load and after search. Keeps the selected item when it is still in the filtered results; otherwise selects nothing.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | loading (8 skeleton rows), empty (`EmptyState`), results, no results                                                                                                                                                                                                 |
| `ItemIcon`                                         | C               | Tiles 36 (list), 56 (hero), 24 (palette). Favicon tiles: `--pn-favicon-bg` + `--pn-media-ring`; type tiles: `--pn-sunken` + Lucide icon in `--pn-fg-muted`. Same `iconHost` guard everywhere (palette included).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | favicon, type fallback, image error → fallback                                                                                                                                                                                                                       |
| `ItemHeader`                                       | N               | Hero: tile 56, title 24/600 (wraps, never clamped: the pane shows the whole name; the list row truncates it), meta 13 muted "Type · Location", right (from a 512px pane; under the title below it): ★ toggle, Edit (`outline`), `⋯` `Menu`. Phone: stacked, actions in the top bar and an Edit button at the end. Trash banner (`InlineAlert` warning: "Moved to the trash today, {date}." or "In the trash for {n} days, since {date}.") and "Couldn't decrypt" (danger) sit under it. An item of a type this app doesn't show (a newer server's bank account or passport) shows only its name, "Unsupported item" as its type and an info `InlineAlert` saying so, with no Edit, ★, Move, Collections or trash actions.                      | view, trash, broken, unsupported                                                                                                                                                                                                                                     |
| `FieldGroup`                                       | C (was `Card`)  | Optional title (14/600 `--pn-fg`, outside, 8px above) + bordered card. Titles only when a type has more than one group (Login: none for the first card, "Websites", "Custom fields", "Notes"). A secure note has one group and no title (fixes "Notes / Notes").                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | —                                                                                                                                                                                                                                                                    |
| `FieldRow`                                         | C (was `Field`) | `<div role="group" aria-labelledby>` or `<dt>/<dd>`: label 12 muted; value as a `<button>` "Copy {label}" with the value (or mask) as its text, wrapping; actions right. Secret rows: mask of 12 dots, reveal (always visible), copy. Revealed secrets use character classes (digits `--pn-accent`, symbols `--pn-fg-muted`). Multiline values: selectable text, explicit Copy. URI rows: value is a link-styled button that copies; ↗ opens. Org-hidden values: "Hidden by your organization" muted, no actions (organization items only: a personal item always shows its values). Custom fields without a value show "Empty" muted, and linked fields "Linked to {field}" muted, so nothing an item holds is off screen (`CustomFieldRow`). | rest, hover (row tint, copy icon in), focus-within, revealed, copied (toast only), hidden-by-org                                                                                                                                                                     |
| `TotpRow`                                          | C               | Code 20/500 DM Mono "165 103", countdown ring 20px + "25 s" 13 muted; ring `--pn-accent`, `--pn-warning-solid` in the last 5 s (not danger: nothing is wrong); no transition on the rollover tick; reduced motion: no transition. Whole code is click-to-copy.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | counting, last-5s, invalid key ("This authenticator key isn't valid.")                                                                                                                                                                                               |
| `RepromptGate`                                     | C               | Lock icon tile 40, "This item is protected" 15/600, one line, password field (with Show toggle) + "Unlock item" primary. Focuses the field only when opened by click or Enter, not by arrow keys.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | locked, checking, wrong password (field error), unlocked                                                                                                                                                                                                             |
| `LargeTypeDialog`                                  | N               | Native `<dialog>`, title "{Item} password", wrapping grid of 48×64 cells (40 DM Mono) with 12px index; Close button and Esc. Closes on lock and on `visibilitychange` → hidden.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | open                                                                                                                                                                                                                                                                 |
| `NavDrawer`                                        | N               | Phone only. The sidebar's nav groups in a native modal `<dialog>` from the left edge, full height (`100dvh`), safe-area padded; 44px links; header with the logo (the dialog's name) and a Close button. See §2.1 Phone.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | closed, open                                                                                                                                                                                                                                                         |
| `Menu`                                             | N               | Portal with fixed positioning (`useAnchoredPosition`), roving focus, items 36px, `--pn-r-2`, raised surface, float shadow; destructive items in danger text.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | closed, open, item hover/focus, disabled                                                                                                                                                                                                                             |
| `AccountMenu`                                      | N               | From the sidebar footer / rail / top-bar avatar: email (muted, truncated), Settings, Theme (System / Light / Dark), Sync now ("Synced 2 min ago" as the item's hint), divider, Sign out.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | —                                                                                                                                                                                                                                                                    |
| `CommandPalette`                                   | N               | Native `<dialog>` 560px wide, 15vh from the top (full-screen sheet on phone); 52px input "Search items, folders and actions"; sections Items (max 8), Filters, Actions; ↑/↓, Enter, → or Tab for item actions, Esc closes (clears first). Opens from ⌘K/Ctrl+K, the rail/top-bar search icon. Empty: "No items or actions match".                                                                                                                                                                                                                                                                                                                                                                                                              | closed, open, no results, item actions                                                                                                                                                                                                                               |
| `EmptyState`                                       | N               | 40px muted icon tile, title 15/600, one 13px muted sentence, optional `ghost`/`outline` action. Centred in its column, 48px from the top.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | —                                                                                                                                                                                                                                                                    |
| `Skeleton`                                         | N               | `--pn-muted` blocks, opacity pulse 1.4s (off with reduced motion). `ListSkeleton` = 8 rows of 56px; labelled "Decrypting your vault…".                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | —                                                                                                                                                                                                                                                                    |
| `StrengthMeter`                                    | N               | Four 4px segments (`--pn-r-full`), filled with `--pn-danger-solid` (Weak), `--pn-warning-solid` (Fair), `--pn-success-solid` (Good, Strong), empty segments `--pn-muted`; label to the right 12/500 in the matching `-fg` tone; `aria-live="polite"` on the label, debounced 300ms. Hidden while the field is empty.                                                                                                                                                                                                                                                                                                                                                                                                                           | empty, weak, fair, good, strong, estimating (label "Checking…")                                                                                                                                                                                                      |
| `PasswordGenerator`                                | N               | Disclosure panel under the password field, opened by the ⚄ button: preview (DM Mono, regenerate ↻), Length slider 12–128 (default 20) with a number input, switches A–Z, a–z, 0–9, !@#; "Use password" primary. Uses `crypto.getRandomValues`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | —                                                                                                                                                                                                                                                                    |
| `ConfirmDialog`                                    | N               | Admin §7 copy: "Discard changes?" · "Your edits to this item will be lost." · Keep editing / Discard.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | —                                                                                                                                                                                                                                                                    |
| `HistorySection`                                   | N               | Last section of the item body (behind the re-prompt gate). "Password history" title + a ghost "Show {n} previous values" button that lazy-loads `PasswordHistoryList`: `FieldRow` secret rows labelled "{Password or field name} · replaced {date}", masked, with reveal, copy and a Restore icon button (↺) for users who may restore. Hidden for `hidePasswords` users. Then a ghost "Version history" button that lazy-loads the dialog.                                                                                                                                                                                                                                                                                                    | collapsed, loading, list, restoring                                                                                                                                                                                                                                  |
| `VersionHistoryDialog`                             | N               | `Dialog` lg with close button, description "Changes made in other apps aren't recorded here." Left: versions newest first, "Before the last change by {you or email}" / "Before a change by …" + date. Right: changed rows only, "This version" and "Now" per row, secrets masked with per-row Show, per-row Restore, and "Restore this version" (primary) at the bottom. Alerts instead of Restore for read-only, `hidePasswords`, trashed and stale items; an info alert when a history file can't be read. Retention note at the end, then "Activity on the server" for organization items when the event log answers.                                                                                                                      | loading, empty, list, damaged, newer format, restoring                                                                                                                                                                                                               |
| `SettingsSection`                                  | N               | Admin Settings template: card with 15/600 title, 20px padding, rows of label + control + hint.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | —                                                                                                                                                                                                                                                                    |

Drop: the raw `title` attribute tooltips, `FormError`, the sync-failure strip.

### 2.5 Token additions

Extend `src/styles.css`. The first block copies names and values from the admin dashboard, so shared components look
the same in both tools; the second is vault-specific. Mix with `color-mix(in oklab, …)` only (admin §4).

```css
:root {
  /* Shared with the admin dashboard */
  --pn-surface-raised: var(--pn-n-0);
  --pn-nav: var(--pn-n-0); /* rail and phone top bar */
  --pn-nav-active: var(--pn-n-200);
  --pn-accent-hover: var(--pn-brand-700);
  --pn-accent-soft-hover: var(--pn-brand-100);
  --pn-hover-line: color-mix(in oklab, var(--pn-accent) 40%, var(--pn-line-strong));
  --pn-success-fg: #00642b;
  --pn-success-bg: #e8f9eb;
  --pn-success-solid: #007835;
  --pn-warning-solid: #8e5300;
  --pn-danger-solid-hover: #8c2d28;
  --pn-info-fg: var(--pn-brand-700);
  --pn-info-bg: var(--pn-brand-50);
  --pn-scrim: oklch(0.16 0.02 250 / 0.4);
  --pn-shadow-modal:
    0 0 0 1px oklch(0.22 0.024 250 / 0.06), 0 4px 8px oklch(0.22 0.024 250 / 0.04),
    0 24px 48px oklch(0.22 0.024 250 / 0.12);
  --pn-media-ring: inset 0 0 0 1px oklch(0 0 0 / 0.1);
  --pn-r-1: 4px;
  --pn-r-2: 6px;
  --pn-r-3: 8px;
  --pn-r-4: 10px;
  --pn-r-5: 12px;
  --pn-r-full: 999px;
  --pn-ease-in: cubic-bezier(0.4, 0, 1, 1);
  --pn-ease-move: cubic-bezier(0.45, 0, 0.2, 1);

  /* Vault */
  --pn-row-selected: var(--pn-brand-100); /* with a 3px --pn-accent bar; the fill alone is too faint */
  --pn-favicon-bg: var(--pn-n-0);
  --pn-secret-digit: var(--pn-accent);
  --pn-secret-symbol: var(--pn-fg-muted);
}

.dark {
  --pn-surface-raised: #192028; /* same as the existing --pn-raised */
  --pn-nav: #060b11;
  --pn-nav-active: oklch(1 0 0 / 0.08);
  --pn-accent-hover: var(--pn-brand-200);
  --pn-accent-soft-hover: var(--pn-brand-950);
  --pn-hover: color-mix(in oklab, var(--pn-brand-300) 7%, var(--pn-surface-raised));
  --pn-hover-line: color-mix(in oklab, var(--pn-accent) 35%, var(--pn-line-strong));
  --pn-success-fg: #83d494;
  --pn-success-bg: #122d19;
  --pn-success-solid: #83d494;
  --pn-warning-solid: #f3ad66;
  --pn-danger-solid-hover: #a83e37;
  --pn-info-fg: var(--pn-brand-300);
  --pn-info-bg: var(--pn-brand-900);
  --pn-scrim: oklch(0 0 0 / 0.6);
  --pn-shadow-modal: 0 0 0 1px var(--pn-line-strong), 0 24px 48px oklch(0 0 0 / 0.6);
  --pn-media-ring: inset 0 0 0 1px oklch(1 0 0 / 0.1);

  --pn-row-selected: var(--pn-brand-900);
  --pn-favicon-bg: oklch(0.94 0.005 250); /* a dimmed white, so dark favicons stay legible */
}

@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }
}
```

Map each new variable in the `@theme inline` block (`--color-surface-raised`, `--color-row-selected`,
`--color-success`, `--radius-pn-5`, …). `--pn-raised` can become an alias of `--pn-surface-raised` and be removed once
nothing reads it. Leave `--pn-fg-subtle` as it is (shared), but stop using it for information.

### 2.6 Iconography

- Lucide only, already bundled; import icons individually. 16px in rows, buttons and the sidebar; 20px in the rail
  and the top bar; 14px for trailing row glyphs. Default stroke width.
- Colour: `--pn-fg-muted` at rest, `--pn-fg` on hover, `--pn-accent` only for the active sidebar/rail item and the
  copied check. Never colour an icon to decorate.
- Type icons (Globe login, CreditCard card, IdCard identity, StickyNote note, KeyRound SSH key), plus
  Folder, FolderOpen (No folder), Building2 (organization), FolderTree (collection), UserRound (My vault),
  TriangleAlert (organization key changed), FingerprintPattern (organization key fingerprint),
  ShieldQuestionMark (key not compared yet), Star, Trash2, Lock (re-prompt, lock), Eye/EyeOff, Copy/Check,
  ExternalLink (open), Dices (generate), RefreshCw (sync, regenerate), Ellipsis (`⋯`), ChevronDown (menus),
  Search, Settings, LogOut.
- Favicons are user data, the only multicolour marks; always in a `--pn-favicon-bg` tile with `--pn-media-ring`, so a
  white or dark favicon has an edge in both themes. No other images or illustrations, no brand marks besides
  PoliNetwork's logo.
- Every icon-only control has an `aria-label` and a tooltip with the same text; decorative icons `aria-hidden`.

### 2.7 Motion

Follow admin §6. In this app:

| Element                                                                                    | Motion                                                                                       |
| ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| Hover on rows, sidebar, buttons                                                            | `background-color`, `color` 120ms `--pn-ease-out`; explicit `transition-property`            |
| Row copy icon appearing on hover/focus                                                     | opacity 120ms; no movement                                                                   |
| Copy check swap                                                                            | icon swap, 1.5 s, no bounce                                                                  |
| Toast                                                                                      | in: opacity + `translateY(8px → 0)` 160ms `--pn-ease-out`; out: opacity 120ms `--pn-ease-in` |
| Menu, tooltip, palette, generator panel                                                    | opacity + scale .97→1 from the trigger, 160ms in / 120ms out                                 |
| Dialog (large type, confirm), phone bottom sheet                                           | opacity (+ scale .97, or slide up on phone) 200ms in / 150ms out, scrim fades                |
| Phone navigation drawer                                                                    | slides in from the left edge 220ms `--pn-ease-out`, scrim fades; closes without motion       |
| TOTP ring                                                                                  | linear 1 s per tick; no transition on the rollover tick; none with reduced motion            |
| Skeleton                                                                                   | opacity pulse 1.4s, the only loop besides spinners                                           |
| Strength meter                                                                             | segment fill colour 150ms; no width animation                                                |
| Theme switch                                                                               | the admin's View Transition reveal if it is cheap to port; otherwise none                    |
| Selecting items, ↑/↓, filtering, search results, opening an item, reveal/hide, lock/unlock | **none**                                                                                     |

### 2.8 Keyboard

| Key                           | Where                    | Action                                                                                        |
| ----------------------------- | ------------------------ | --------------------------------------------------------------------------------------------- |
| `/`                           | anywhere outside a field | focus the list search (existing)                                                              |
| ⌘K / Ctrl+K                   | anywhere                 | open the command palette                                                                      |
| ↓ / ↑                         | search field, list       | from search: move to the first result; in the list: select the next/previous item and show it |
| Home / End, PageUp / PageDown | list                     | first/last, ±10 rows                                                                          |
| Enter                         | list                     | move focus to the item's first field row (or the re-prompt field)                             |
| Esc                           | search with text         | clear the search (existing)                                                                   |
| Esc                           | item pane                | return focus to the selected row; on phone/tablet-stacked views, go back to the list          |
| Esc                           | dialogs, palette, menus  | close (palette: clear the query first)                                                        |
| Enter / Space                 | a field value            | copy it (the value is a button)                                                               |
| ⌘↵ / Ctrl+Enter               | editor                   | save                                                                                          |
| Esc                           | editor                   | cancel; with unsaved changes, "Discard changes?"                                              |
| `?`                           | anywhere outside a field | keyboard shortcuts dialog                                                                     |

No overrides of browser or OS shortcuts (⌘C, ⌘F, ⌘L, Ctrl+Shift+C…). Copy-password-style shortcuts live in the
palette instead ("GitHub › Copy password"). Settings has "Single-key shortcuts" (`/`, `?`) on by default, with a switch
to turn them off.

### 2.9 Editing form (fits the system above)

The editor replaces the item pane's content (desktop/tablet) or the whole screen (phone); same column, same cards, so
view and edit line up field for field.

```
┌─────────────────────────────────────────────────────────────────────┐
│  ┌────┐  [PoliMi Webmail                                  ]  ☆     │ Name field, 18px text, in the hero
│  │ ◎  │  Login · Folder [Università        ▾]                       │
│  └────┘                                                             │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │ Username                                                      │ │
│  │ [10712345@polimi.it                                         ] │ │
│  │ Password                                                      │ │
│  │ [S3cure-but-fake!                              👁  ⚄ ]       │ │ ⚄ opens the generator
│  │ ▰▰▰▱  Good                                                    │ │ StrengthMeter
│  │ Authenticator key                                             │ │
│  │ [otpauth://totp/…                                          ] │ │ hint: "Paste the setup key or otpauth link"
│  │ 165 103  ◔ 25 s   (live preview once the key parses)         │ │
│  └───────────────────────────────────────────────────────────────┘ │
│  Websites                                                           │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │ [https://www.polimi.it                               ]  ⋯  ✕ │ │ ⋯: match detection
│  │ [+ Add website]                                               │ │ ghost
│  └───────────────────────────────────────────────────────────────┘ │
│  Custom fields                                                      │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │ [Text ▾] [Name           ] [Value                      ]  ✕  │ │
│  │ [+ Add field]                                                 │ │
│  └───────────────────────────────────────────────────────────────┘ │
│  Notes                                                              │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │ [                                                           ] │ │
│  └───────────────────────────────────────────────────────────────┘ │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │ Ask for the master password                            (○ ) │ │ Switch + hint
│  │ Shows this item only after the master password is entered.   │ │
│  └───────────────────────────────────────────────────────────────┘ │
├─────────────────────────────────────────────────────────────────────┤
│                                       [Cancel]   [Save item  ⌘↵]   │ sticky footer, surface + top border
└─────────────────────────────────────────────────────────────────────┘
```

- Fields are `TextField`s inside the same `FieldGroup` cards; labels above inputs (13/500), hints under (13 muted).
  Card rows keep 16px padding; inputs 40px (44 on touch).
- Title: "Edit item" / "New login" etc. is the sticky footer's context on phone ("‹ Cancel · Edit item"); on desktop
  the hero's name field is the title.
- Validation on submit, not on blur: Name required ("Enter a name."), URIs parse ("Enter a web address or an app
  link."), TOTP key parses ("This isn't an authenticator key or otpauth link."). Focus the first invalid field;
  `InlineAlert` at the top for server errors ("Couldn't save the item." + server detail when informative).
- Saving: primary shows "Saving…" with a spinner; on success the view returns with a toast "Item saved." (or
  "{Name} created."); focus returns to the item's hero title.
- The organization-hidden password and fields stay read-only ("Hidden by your organization") and are sent back
  unchanged.
- Leaving with changes (Esc, Cancel, selecting another item, filter change, lock): `ConfirmDialog` "Discard
  changes?". On lock the draft is dropped without asking (it is decrypted data).
- "New item" in the list header (primary, menu of non-hidden types) opens the same form for the chosen type.
- Security: the form state is component state only (never sessionStorage/localStorage, no "restore draft"), the
  submit sends `encryptedFor`, and nothing typed leaves the page except the encrypted payload. Don't derive the icon
  request from the unsaved URI (the `iconHost` guard needs the saved item).

### 2.10 Settings page and the clipboard-clear setting

Route `/#/settings` (guarded like `/vault`), reached from the account menu and the palette; admin "Settings"
template: one column, 640px max, `SectionSettings` cards, 20px padding, the destructive card last.

```
┌──────────────────────────────────────────────────────────────┐
│ ‹ Vault                                                      │
│ Settings                                                     │ h1 24/600
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Appearance                                               │ │
│ │ Theme                       [ System | Light | Dark ]    │ │ SegmentedControl
│ └──────────────────────────────────────────────────────────┘ │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Clipboard                                                │ │
│ │ Clear copied values after                [ 30 seconds ▾] │ │ Never, 10 s, 20 s, 30 s, 1 min, 2 min, 5 min
│ │ Passwords, codes and other values you copy are removed   │ │ hint 13 muted
│ │ from the clipboard after this time, if this tab is still │ │
│ │ open. Your browser may only allow it while the tab is in │ │
│ │ front.                                                   │ │
│ └──────────────────────────────────────────────────────────┘ │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Security                                                 │ │
│ │ Lock after                              15 minutes idle  │ │ read-only for now
│ └──────────────────────────────────────────────────────────┘ │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Your fingerprint phrase                                  │ │
│ │ When an admin confirms you as a member of an             │ │ hint 13 muted: when to use it, not secret,
│ │ organization, they compare this phrase with the one…     │ │ same in every Bitwarden app
│ │ ┌──────────────────────────────────────────────────────┐ │ │
│ │ │ unfailing-spearman-hardwired-depth-rage              │ │ │ Phrase: DM Mono 15, bordered --pn-surface
│ │ └──────────────────────────────────────────────────────┘ │ │
│ │                                         [⧉ Copy phrase]  │ │ ghost sm; skeleton while it loads. In
│ │                                                          │ │ place of phrase and button, an InlineAlert when
│ │                                                          │ │ the token's user id isn't the one pinned on this
│ │                                                          │ │ device (changed, or nothing pinned)
│ └──────────────────────────────────────────────────────────┘ │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Organizations                                            │ │ only with organizations
│ │ Compare each organization's key fingerprint with another │ │ hint 13 muted
│ │ member, so you know the server hasn't given you a key of │ │
│ │ its own.                                                 │ │
│ │ PoliNetwork                          [Key fingerprint]   │ │ secondary, opens the fingerprint dialog
│ │ Key not compared yet                                     │ │ status, 12 muted: or "Saved to without comparing
│ │                                                          │ │ the key", "Key compared on this device"; danger
│ │                                                          │ │ for "Key changed" / "Same name as another
│ │                                                          │ │ organization: saving is blocked"
│ └──────────────────────────────────────────────────────────┘ │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Keyboard                                                 │ │
│ │ Single-key shortcuts (/ and ?)                   ( ●)   │ │ Switch
│ └──────────────────────────────────────────────────────────┘ │
│                                                              │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ Sign out                                                 │ │ destructive card last, no red border
│ │ Removes your session from this browser. You'll need your │ │
│ │ master password and two-step login to sign back in.      │ │
│ │                                          [Sign out]      │ │ danger variant
│ │ ──────────────────────────────────────────────────────── │ │ border-t
│ │ Signing out everywhere ends every session of your        │ │ hint 13 muted
│ │ account: other browsers, the Bitwarden apps and this one.│ │
│ │                               [Sign out everywhere]      │ │ danger variant → ConfirmDialog with the
│ └──────────────────────────────────────────────────────────┘ │ master password, which the server checks
└──────────────────────────────────────────────────────────────┘
```

- Settings save on change (no Save button) with a "Settings saved." toast only for the first change in a visit;
  they live in `localStorage` (they are preferences, not secrets).
- Clipboard behaviour the UI promises: after a copy, the toast says "{Label} copied." + "Clears in 1 minute" (live
  countdown, `tabular-nums`); when the timer ends the app writes an empty string only if the last thing _this app_
  copied is still its own copy (track the copy id; it can't read the clipboard without a permission prompt) and the
  toast, if still visible, changes to "Clipboard cleared.". If the write fails (tab not focused), keep a pending clear
  and retry on the next `focus`/`visibilitychange`; never show an error for it. Lock and sign-out clear immediately.
- Default: 1 minute. "Never" turns clearing off.

### 2.11 Recovery: trash, password history and versions

- Trash first: Delete in the menu moves the item to the trash, the toast offers Undo for 10 s, and the trash restores
  in one click. List rows in the trash say "Deleted today", "Deleted yesterday" or "Deleted {n} days ago".
- Password history comes from the server (5 values, any app). Restore goes through the normal edit, so the value it
  replaces joins the history.
- Versions are written by this client only, before each edit, into an encrypted attachment
  (`version-history.pnvault.json`): up to 30 versions, none older than 180 days, the 5 most recent always kept. A
  restore, of a whole version or of one field, is an edit with its own Undo. The dialog always says that changes made in
  other apps aren't recorded.
- Who may restore: users who can edit the item and see its passwords. `hidePasswords` users see no password history
  and no hidden values in versions. For an organization's item, restore and Undo are writes like any other: a changed
  organization key hides them (§2.13), and the version file is written under the organization's key.

### 2.12 Copy guidelines

Admin §7 applies: sentence case, verb first, no "please", "successfully", exclamation marks or "Are you sure". US
spelling in the UI ("Favorites", matching the API and existing copy).

- **Vocabulary:** item (not entry/cipher), login, card, identity, secure note, SSH key, folder, collection,
  organization, master password, verification code (not TOTP/OTP), authenticator key, two-step login, website (not
  URI), lock/unlock, sign in/sign out, single sign-on (not SSO).
- **Errors** say what happened and what to do, in our words. Map known server messages:

  | Server / case                                  | Shown                                                                           |
  | ---------------------------------------------- | ------------------------------------------------------------------------------- |
  | "Username or password is incorrect. Try again" | "Wrong email or master password." (on the password field)                       |
  | "Invalid TOTP code! Server time: … IP: …"      | "That code didn't work. Check that your device's clock is right and try again." |
  | Rate limited (429)                             | "Too many attempts. Wait a minute, then try again."                             |
  | Network failure                                | "Couldn't reach the server. Check your connection and try again."               |
  | Wrong password on unlock / re-prompt           | "That's not your master password."                                              |
  | Sync failed                                    | InlineAlert "Couldn't sync. Showing the vault from {time}." + Retry             |
  | "SSO sign-in is required"                      | Sign-in page offers single sign-on only                                         |
  | Single sign-on refused (signups, domain…)      | One sentence per case: who can fix it (`errors.ts`)                             |
  | Single sign-on answer not from this tab        | "This sign-in wasn't started in this tab… Sign in again."                       |
  | Clipboard write failed                         | toast error "Couldn't copy. Select the value and copy it yourself."             |

  Never show server time, IP addresses, stack traces or any decrypted value in an error.

- **Toasts:** "Password copied.", "Verification code copied.", "Item saved." (Undo), "Item moved to the trash."
  (Undo), "Item restored.", "Item deleted forever.", "Change undone.", "Version restored.", "Password restored." (Undo).
  When the version history couldn't be written, the save toast is a warning with the second line "This change couldn't
  be added to the item's version history."
- **Deleting forever** is offered only in the trash: `ConfirmDialog` "Delete “{name}” forever?" · "It is erased from the
  server, with its history. This can't be undone from this app: only a backup of the server could bring it back." ·
  Cancel / Delete forever (danger). Moving to the trash asks nothing (the toast has Undo), except for re-prompt items,
  which ask for the master password first.
- **Empty states:**
  - No items at all: "No items yet" · "Items you add here, or in any Bitwarden app, appear after a sync." · New item
  - Search: "No items match “{query}”" · "Search looks at names, usernames, websites, card brands and identity
    names." · Clear search (ghost)
  - Favorites: "No favorites yet" · "Star an item to keep it here."
  - Folder/type/collection: "No {things} here" · one line on how items get there
  - Trash: "Trash is empty" · "Deleted items stay here until you delete them for good."
- **Counts:** "47 items"; while narrowed "19 of 47 items" (`Intl.PluralRules`).
- **Dates:** "10 Dec 2026, 21:53" (en-GB, browser time zone), never relative in metadata.
- **Labels:** the two-step field is "Verification code" with the hint "The 6-digit code from your authenticator app.";
  the search placeholder is "Search items"; the back link names its destination ("‹ Social").
- `document.title` stays "PoliNetwork Vault" on every screen: item names in the title would land in browser history
  and synced tabs.

### 2.13 Organizations

Organizations are where PoliNetwork keeps its shared items, so they come first.

- **Sidebar and drawer.** With at least one organization, the first group is "Vaults": each organization (Building2)
  with its collections nested below by the "/" in their names (FolderTree, `collectionTree` in
  `src/lib/vault/organizations.ts`), then "My vault" (UserRound). My vault is left out when the "Remove individual
  vault" policy applies and it is empty. "All vaults" (All items, Favorites), Types, Folders and Trash follow. Rows with
  children have a chevron button ("Expand Admins" / "Collapse Admins", `aria-expanded`) before the link; children
  indent 16px a level. Expanded rows are remembered per device (`vault-nav-expanded`). An organization's count covers
  its items; a collection's count covers its own items and those of the collections nested in it, each item once,
  and so does its filter. Without organizations the sidebar keeps its earlier layout. The rail and the filter pills
  show the top-level places only; the title menu (tablet) lists the whole tree, labelled with full paths.
- **Landing.** The vault opens on the last place chosen on this device (`vault-filter:<user id>` in localStorage, ids
  only), if it still exists; otherwise on the only organization, if there is exactly one; otherwise on All items.
- **Rows and item.** A row shows the item's collection path at its right (FolderTree, muted, "+n" for more than one);
  a row without a subtitle shows it under the name. The item's subtitle reads "Login · PoliNetwork · Folder". Under the
  hero, chips say where the item lives (organization, each collection path, or "My vault" when the account has
  organizations) and what this account may do: "Read only" or "Can edit", "Password hidden", "Can manage". Chips are
  28px pills with a 1px border, 12px muted text, not buttons.
- **Search scope.** The placeholder names the place ("Search PoliNetwork"). While searching a place, a line under the
  field says "Searching Social/Instagram." with a link button "Search all items (n)", and "Searching all items. Only
  Social/Instagram" once widened. A search with no results in the place offers the same widening as its action.
- **Owner and collections in the item form.** New items get an Owner select beside Folder: each organization the
  account can add to, then My vault unless the policy forbids it (the hint says "Your organization's policy keeps every
  item in the organization."). It defaults to the current place; outside an organization, under that policy, it
  defaults to an organization only when exactly one is confirmed on this device, else it starts on a disabled "Choose
  an organization" option and saving says "Choose where to save the item." under the select. Organizations that can't
  be saved to stay listed, disabled, with "(key changed, blocked)" or "(under review, blocked)". For an organization, a "Collections" card lists its
  writable collections as nested checkboxes (`CollectionPicker`); the filtered collection starts ticked, at least one
  is required ("Choose at least one collection."), and the hint says "Everyone with access to a ticked collection can
  see the item." Collections whose passwords are hidden say so at the right. Editing shows the organization and
  collections read-only, with a pointer to the ⋯ menu.
- **⋯ menu.** "Move to an organization…" on personal items (once a re-prompt item is unlocked) opens a dialog: what
  moving means (members of the chosen collections will see it and its version history; it can't be moved back), a
  second paragraph asking to open the item and reveal every hidden value, and the password history, first (a
  compromised server could have put another item's secret there), an organization select when there is more than one, and the
  collection picker; the primary action is "Move item", the toast "Item moved to
  {organization}.". "Collections…" on organization items the account may re-file opens the picker with the current
  collections ticked; collections the account can't change stay ticked and disabled ("Can't change").
- **Personal ownership policy.** Personal items stay readable; their detail shows an info alert that they can't be
  changed here and can be moved to the organization from the ⋯ menu. New items can only go to an organization; when
  there is nowhere to add items, New item is hidden.
- **Changed organization key.** The organization's row shows TriangleAlert (`--pn-danger`); the list shows a danger
  `InlineAlert` "{Organization}'s key changed since this device last saw it. Saving to {organization} is blocked." with
  a Review button. Review opens `ChangedKeyDialog`: what happened and why it matters, a required checkbox "An owner of
  {organization} told me they changed its key", "Keep blocking" (default) and a danger "Trust the new key". The Owner
  select lists such an organization disabled, and the item's history offers no Restore.
- **First save to an organization.** `OrgWriteConfirmHost` (`src/features/vault/org-key.tsx`, mounted once in the
  vault) answers every write's first-save question, whatever started it. Dialog with FingerprintPattern: "First save to
  {organization} from this device", "Check that this device has {organization}'s real key: compare this phrase with
  another member before saving, in person or over a channel you trust. If it differs, cancel and tell an admin.", the
  phrase as in the fingerprint dialog, "Each member sees the same phrase for the same key." with a ghost "Copy phrase",
  and for a key that can't be checked a warning `InlineAlert` saying why and that every save asks until it is
  compared. Buttons: Cancel (focused) and a primary "I've compared it" on the right, a ghost "Save without comparing"
  on the left (on phones, a full-width row under the other two). Cancel and Esc save nothing ("Nothing was saved.").
- **Look-alike organization.** A danger `InlineAlert` "**Another organization called {name}**, a name another
  organization already has. Saving to it is blocked until you review it." (for a rename, "**{old} is now called
  {name}**, …") with Review, which opens `LookalikeDialog` ("Is {name} who it says it is?", ShieldAlert): what a
  tampered server could do, a required checkbox "An owner of {name} told me this organization is theirs", "Keep
  blocking" (default) and a danger "Allow saving to it".
- **Organizations that come and go.** One warning `InlineAlert` for every organization that disappeared from the sync
  ("{A, B and C} are no longer in your vault. If you didn't leave them, tell an admin: the server may be hiding them
  from you.") and one info alert for the new ones on a device that already knew others ("You're now in {name}. If you
  didn't expect to join it, don't save anything there and ask an admin."), and one info alert for renames ("{old} is
  now called {name}. If you didn't expect this rename, ask an admin before saving there."), each with a single Dismiss.
  Alerts stack most serious first: changed key, look-alike, gone, renamed, new.
- **Key fingerprint.** Each available organization's sidebar row has a trailing 28px button (36px wide on touch, the
  row's height) that opens `OrgKeyDialog` (`src/features/vault/org-fingerprint.tsx`), also reached from Settings →
  Organizations. The dialog (FingerprintPattern in the header) says "Compare this phrase with another member, in person
  or over a channel you trust. If it differs, don't save anything to {organization} and tell an admin.", then the
  six-word phrase in DM Mono 15px in a bordered `--pn-surface` box, words joined by "-" and breaking only after one,
  then a status line ("Not compared yet on this device." / "Compared on this device." in success, ShieldCheck) with a
  ghost "Copy phrase". Footer: "Close" and, until compared, a primary "I've compared it", which stores the mark and
  toasts "{Organization}'s key is marked as compared on this device.". For an unverified key the status explains that
  the mark also trusts the key; a changed key shows the danger alert and no mark.
- **Not compared yet.** A nudge, never a gate: until the key is compared on this device the sidebar button stays
  visible with ShieldQuestionMark ("Key not compared yet" tooltip, the label adds ", not compared yet"), and an
  organization's list header adds "· Key not compared yet" after the count, a link-style button that opens the dialog.
  Once compared, the button shows FingerprintPattern on row hover and focus only (always on touch) and the header line
  goes away. Reading is never blocked by it. An organization saved to without comparing says "Saved to without
  comparing the key" in Settings and keeps the nudge.

---

## 3. Constraints

**Vaultwarden's CSP and same origin.**

- No inline `<script>`, no `eval`/`new Function`, no third-party hosts for scripts, fonts, images or API calls.
  Theme bootstrapping stays in `public/theme-init.js`.
- Avoid libraries that inject `<style>` elements at runtime (some toast and animation libraries do): whether they work
  depends on `style-src` allowing `'unsafe-inline'`, which we shouldn't rely on. React `style={…}` props are fine
  (they go through the CSSOM, which CSP doesn't block). Check new dependencies against the header Vaultwarden sends.
- Fonts stay bundled through `@fontsource` (DM Sans variable, DM Mono 400/500); no new families.
- Favicons only from `/icons/{host}/icon.png` through `iconHost`. If the fallback icon is ever detected by fetching
  the icon instead of using `<img>`, it must be the same single same-origin request, and object URLs need `img-src
  blob:` in the CSP (verify first; until then Vaultwarden's own fallback icon is shown as is).
- No breach checks (Have I Been Pwned) or any other external call from the strength meter or generator.

**Performance.**

- No component library. Native `<dialog>` (focus trap, Esc, inert background) covers dialogs, sheets and the palette;
  menus and tooltips are portals placed by `placeFloating` (`src/components/ui/floating.ts`, about 40 lines with
  tests), so `@floating-ui/dom` wasn't needed. Toasts are a small store (`src/lib/toast.ts`) and one `Toaster`.
- The editor, the command palette and the strength meter (zxcvbn-ts, ~240 kB gz of dictionaries) are lazy chunks.
- zxcvbn-ts only via dynamic `import()` when the editor opens (`src/lib/strength.ts`).
- Keep `content-visibility: auto` on rows (it's why 47 or 2,000 rows scroll smoothly), with the inset focus ring.
  Add virtualization (`@tanstack/react-virtual`, ~5 kB) only if vaults over ~5,000 items show jank.
- Lucide icons imported one by one (tree-shaken).

**Security invariants (AGENTS.md).**

- Nothing decrypted is persisted: no draft restore, no "recently viewed" stored anywhere but memory, no query
  persister. Settings in `localStorage` are preferences only.
- Toasts, tooltips, error messages, `aria-live` text and `document.title` never contain secret values; toasts name
  the field ("Password copied."), not the value. Item names stay out of the title.
- Route loaders keep returning nothing; new routes (`/settings`, the editor) read from the query cache.
- Decrypted values never shape a request: the palette, list and hero all go through `ItemIcon`/`iconHost`; the
  editor doesn't request an icon for an unsaved URI.
- Re-prompt items reveal and copy nothing (palette included) until the master password is re-entered.
- Large-type dialogs, revealed values and editor drafts close or clear on lock, and the clipboard is cleared on lock
  and sign-out when the setting is on.
- Error messages carry no secret material and no server internals.
- No production hostnames in code, docs or tests; examples use `vault.example.org`.

## 4. Not built yet

- Matching Vaultwarden's fallback favicon to the Lucide type icon: it needs either a fetch of the icon or a CSP
  change (see §3).
- "Remember this device" on two-step login: by decision, nothing persists beyond `sessionStorage`.
- A configurable idle-lock delay: Settings shows the fixed 15 minutes read-only.
- Virtualized rows: `content-visibility: auto` is enough for the vault sizes seen so far.
