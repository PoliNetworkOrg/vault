# Agent instructions

See [README.md](README.md) for what the client does, how to run it and the project layout.

## Security invariants

- **Nothing secret leaves the browser.** The master password, the master key and every decrypted key or value stay in
  memory. Only the server's own encrypted values (protected user key, private key) and tokens go to sessionStorage
  (`src/lib/session.ts`); decrypted data lives only in the TanStack Query cache, which is cleared on lock and sign-out
  (`src/main.tsx`). localStorage holds only preferences, the last filter (ids, no names) and the organization trust
  book (`src/lib/vault/org-trust-store.ts`): per organization id, a key pin (an HMAC that reveals nothing about the
  key), this device's write confirmation ("compared" or "not-compared"), what this device has seen of it, and its name
  as a type 2 EncString under the user key, never in clear.
  Never persist decrypted data, add a query persister, or log values. Raw key bytes nothing else needs are wiped once
  imported (`takeAuthenticatedKey`, the user key in `openKeys`, an organization key in `orgKeyForWrite`).
  Two short-lived sessionStorage exceptions, neither vault data: a single sign-on's state and PKCE verifier until its
  answer arrives (`src/lib/sso.ts`), and an organization invitation link until it is accepted (`src/lib/invite.ts`).
- **Single sign-on authenticates, it doesn't unlock.** The vault is still opened with the master password, locally.
  Check the returned `state` against the tab's flow before exchanging a code, keep the state suffix `_pnvault` (a
  reverse proxy matches it, see the README), and keep codes out of the router and the history (`captureSsoCallback`).
  Never enroll in an organization's account recovery: that encrypts the user key to a key the server provides.
  With a deployment's `ssoOrigin` (`/client-config.json`, `src/lib/runtime-config.ts`, written at container start from
  `VAULT_SSO_ORIGIN` and served by nginx, never proxied), `authorizeUrl` refuses any other identity origin; a file that
  exists but can't be read refuses single sign-on. Run-time settings only ever restrict: build-time protections
  (`VITE_SSO_ONLY`, `VITE_REQUIRE_ITEM_KEYS`) are never turned off from there.
  A build with `VITE_SSO_ONLY=true` (`src/lib/build-config.ts`, the published image's default) has no master password
  sign-in and no email code with a password hash: decide it at build time, never from a server answer, and keep
  `startSignIn` and `sendEmailLoginCode` refusing it too.
- **Revocation reaches an open tab.** The vault page checks `/api/accounts/revision-date` every 90 seconds while
  visible (`src/lib/vault/revision.ts`): a newer revision syncs, a session the server refuses signs out, and a sync
  drops the cached history of items it no longer has (`pruneDetachedQueries`). New per-item queries holding decrypted
  data use the `item-history` or `item-activity` key shape, or are added to the pruning.
- **A master password hash for the server uses the session's KDF.** Signing out everywhere (`signOutEverywhere`,
  `src/lib/session.ts`) sends `hashMasterKey(…, 1)` derived with the KDF settings the session unlocked with, after
  checking the password locally; never after a fresh `prelogin`, whose settings the server could cheapen. Any future
  call that sends the hash (password or KDF change) does the same.
- **Route loaders return no decrypted data.** The router keeps loader data in its match cache after a page is left,
  out of reach of the query cache's clearing. Loaders only warm the query cache (`src/routes/vault.tsx`).
- **Decrypted values never shape a request.** EncStrings are not bound to their field, so a malicious server can swap
  an item's encrypted password into its website. Anything sent to the server that derives from decrypted data must
  go through a guard like `iconHost` (`src/lib/vault/filter.ts`). Error messages carry no secret material. A
  website reaches the icon service only when its `uriChecksum` is present and verifies under the key that decrypts the
  item (`src/lib/vault/uri-checksum.ts`): the server can't forge one for a value it moved there. A website whose
  checksum is invalid is dropped from the view and the draft; one without a checksum is shown but never sent. Every
  website the user types gets a fresh checksum, and an unchanged website keeps its stored entry: never compute a
  checksum for a value the user didn't type, which would vouch for a moved one. That holds for a change of key too
  (moves, migrating edits: see item keys below), and for restores and Undo: a version records which of its websites
  verified (`uriVerified`, history format 2; a version 1 file reads as none verified), and a website the item no
  longer has comes back with a checksum only if it verified in the version or verifies in the item now, otherwise
  without one (`restoreUris`, `unvouched`).
- **Verify before decrypting.** Type 2 EncStrings are MAC-checked before decryption; unauthenticated type 0 values are
  refused under any key with a MAC key (`src/lib/crypto/enc-string.ts`). Keep the KDF range in `src/lib/crypto/kdf.ts`
  (KDF settings come from the server before sign-in). Every key is 64 bytes, the user key included: a type 0 protected
  user key or a 32-byte user key is refused at sign-in and unlock (`openUserKey`, `src/lib/crypto/account-keys.ts`),
  so a server can't downgrade an account to unauthenticated encryption. Such an account is migrated in a stock
  Bitwarden client.
- **Writes keep what they don't model.** An edit is built from the encrypted item as the server sent it
  (`VaultItem.encrypted`), re-encrypting only the values that changed under the key that decrypts the item
  (`src/lib/vault/payload.ts`). Never rebuild an item from the view model: passkeys, password history, URI match
  settings, linked fields, attachments, the item key and fields from newer servers would be lost. Every value is
  encrypted as a type 2 EncString with a fresh IV (`encryptString`), never type 0.
- **Writes into organizations only through the guardrail.** Every write that encrypts under an organization key
  (creating an item there, moving a personal item in, editing an organization's item, and with an edit its version
  history file, every restore and every Undo) and every collection change (`updateItemCollections`) gets the key from
  `orgWriteKey` (`src/lib/vault/org-guard.ts`), never by unwrapping `profile.organizations[].key` itself. The server
  knows each account's public key and could hand out an organization key of its own choosing, so each device keeps a
  trust book (`src/lib/vault/org-trust.ts`, `org-trust-store.ts`):
  - **Namespaced by a value the server can't choose.** The book's storage key is
    `org-trust:` + base64url(`HMAC-SHA256(namespaceKey, "pnvault org-trust namespace v1")`), with `namespaceKey`
    derived from the user key with HKDF under an info string of its own, beside `pinKey` (`derivePinKey`): the two
    never share a key. Never key trust records by `profile.id`, the email or anything else from the server. Records
    from the old per-user-id layout, and books named under `pinKey` before the namespace key, are migrated once: the
    old pins are merged into the book even when the unlock created it first (the account pin), and the book then says
    so (`legacyMigrated`). The old records are looked up under the user id the server sends, so an id with no records
    never settles the migration while records exist under other ids: those of organizations in the sync are tried (a
    match migrates, a mismatch is "changed", never a first sighting), the book stays unmarked, and records of other
    ids are never removed. The limit: an account sharing an organization with another account of the same device,
    without old records of its own for it, sees its key as changed until it trusts it. Old records are removed only
    once the book holding them is stored, by the save that migrates or by this page's next successful one
    (`whenStored`); a former-namespace book only once the current one is stored (`stored`), never because this page
    holds a copy in memory. The store's `save` reports a refused write; reads then reconcile this page's copy with
    what storage holds (`mergeBooks`), so another tab's records and sticky flags survive this page's next save: a pin
    is never dropped (of two different pins, the stored one stays), the stronger confirmation wins, and look-alike,
    unresolved and doubt marks stay.
  - **Pins detect changes, they don't grant trust.** A key that passes the shape checks is pinned on read
    (`HMAC-SHA256(pinKey, orgId || orgKey)`). A key that differs from the pin blocks every write to that organization
    until the user deliberately trusts it (the next write then asks again).
  - **The first write asks, always.** Until this device has a write confirmation for the pinned key, `orgWriteKey`
    awaits the confirmer that `OrgWriteConfirmHost` registers: it names the organization, shows its fingerprint phrase
    and asks to compare it. "I've compared it" records "compared"; "Save without comparing" records "not-compared" and
    the nudge stays; Cancel sends nothing (`WriteCancelledError`). With no confirmer registered, the write is refused.
    A key that doesn't open the organization's existing data, or that has none, is "unverified": it is pinned only once
    compared, so until then every write asks. Saving to it without comparing marks it (`doubted`, every such key kept,
    not only the latest): what this device wrote under it then opens at the next sync, and must not count as evidence
    that pins it. A mark storage refuses would be gone after a reload, so then nothing is written
    (`DoubtNotStoredError`). The cached trust state follows the guard's final decision (`GuardContext.settled`), never
    the dialog's answer. The shape checks only
    catch a careless swap: a server that forged the key can serve data it encrypted under it, so they never replace
    the phrase. The gate is checked again after the user answers, and that second answer is the one acted on; a
    comparison made meanwhile is recorded even when another tab already allowed the write. A missing record (cleared
    storage, another browser) is a first sighting:
    never trusted, always asked. Writes waiting at the same time share one question only when they met the same key
    (`confirmFirstWrite` dedupes by organization id and pin): an answer given for one key's phrase never covers another.
  - **Organizations are tracked by id.** An organization that disappears from the sync is reported (never silently
    forgotten). An organization whose name (NFKC, case and spaces folded) is already another's, one the book knew or
    another in the same sync, and that didn't have that name on this device (a new id, a rename, both of two first seen
    together) is a look-alike: every write to it is blocked until the user reviews it, and the flag stays until then.
    The review clears the flag only for the name it showed (`clearLookalike` compares it with the stored name), so a
    rename while the dialog is open voids the approval. Names are decrypted from the same read of the book that is
    written back, never from an earlier one. If the bounded retry leaves a remembered name unopened (another tab kept
    rewriting the book), no "not a look-alike" decision is taken from that read: an organization that didn't keep its
    own name is marked `unresolved`, its writes are blocked and its new name isn't stored until a full read decides. The book's dictionaries have no prototype, and an organization id that
    isn't `[A-Za-z0-9-]` (or is `constructor`, `prototype`) never gets a record, so it is never written to.
    A rename is announced ("X is now called Y", the old name kept encrypted as `renamedFrom` until acknowledged), and
    a new organization on a device that already knew others gets a notice. None of this blocks reading.
  - **Routing never guesses.** New items default to the organization or collection the user is viewing; elsewhere to
    the personal vault, or, under the personal-ownership policy, to an organization only when exactly one is confirmed
    on this device (`defaultOwner`); otherwise the form asks the user to choose. Never default to `targets[0]`, never
    fall back to the personal vault when an organization was required. The organization and collections of a write
    come from the user's explicit choice in the form, or from the stored item, never from decrypted or other
    untrusted data. Moving an item out of an organization is not supported.
  - **A move hands over only what the user can see.** A change of key (a move into an organization, an edit giving
    an item its own key) decrypts every value and encrypts it again under a key others may hold, so a server that
    planted another value there (another item's key, the account's private key) would read it back. `inspectMove`
    (`src/lib/vault/share-guard.ts`) runs first in `shareItem`, `buildShareRequest` and `migrateToItemKey`. Every place
    a change of key re-encrypts is in `movePolicy`, as `shown` (the item view shows it, secrets behind Show, the
    authenticator key included, and it decodes as text: strict UTF-8 without control characters other than tab and
    line breaks, and a name without line breaks, which the views fold into one line; the item pane shows the whole
    name, never clamped; decrypted once in `checkShown`, whose refusals name
    the place and say what to fix, apart from binary values, which aren't text at all), `checked` (it must decrypt to its kind: a 64-byte item key, a
    checksum that matches; the authenticator key must also parse and a yes/no field be "true" or "false"),
    `replaced` or `refused` (passkeys, which this client doesn't show). Places are paths of segments, matched segment
    by segment, never joined into one string: a property the server names `"login.password"` is not the password
    field. Any property name holding `.`, `[` or `]`, and any EncString under a top-level property other than
    `ITEM_FIELDS` (what `decryptCipher` and the password history read, and the item key), refuses the move; and
    `reencryptTree` refuses an EncString at any place `mayReencryptAt` doesn't allow, even past the guard. The view
    decrypts text strictly too
    (`decryptString` throws `NotTextError`): binary plaintext, such as a key planted where text belongs, marks the
    item broken instead of being shown as replacement characters while a move would re-encrypt its bytes. A linked
    field holding a value, an EncString anywhere else, a section of another item type, or any attachment other than the
    item's own version history (its name, a 64-byte key, and contents that download, MAC-verify and parse as this
    item's history) refuses the move; a migrating edit then goes ahead without the migration, so this client never
    launders a planted value under a fresh item key. History files are re-wrapped from their checked key with a fresh
    encryption of the constant name, never from what the server sent. A personal item always shows its password (the
    server's `viewPassword` applies to organizations only). Add a place to `movePolicy` only with its rendering or its
    check: `share-guard.test.ts` renders the item view, and plants key material (64 random bytes, a 1200-byte blob)
    in every place, for the move and the migrating edit. What the format can't rule out: every value of an item
    without its own key is under the user key, so the server can swap a text value of another such item (its
    password, its notes) into a shown place of this one. It is on screen, secrets behind Show, so the user can see it
    before moving (the move dialog asks the user to reveal them); items with keys of their own can't exchange values
    this way. Nor can a history file be tied to a version: a server can serve an older history file of the same item
    (`parseHistoryFile` checks only the item id), bringing back versions since pruned. Accepted: they are this item's
    own past values, shown in its version history before a move. The refusal never points to another
    Bitwarden app as a way round: those move everything without these checks (`ANOTHER_APP`).
- **Every item gets a key of its own.** New items, items moved into an organization and keyless items on their next
  edit get a 64-byte item key from `crypto.getRandomValues`, wrapped as a type 2 EncString under the owner's key (the
  user key, or the organization key from `orgWriteKey`) by `newItemKey` (`src/lib/vault/item-key.ts`); only 64-byte
  item keys are accepted. Gate: the server's `/api/config` version is 2024.2.0 or later (`itemKeysEnabled`, as the
  Bitwarden clients check it), only upwards: once seen, `itemKeys` in the trust book makes it sticky, and a build with
  `VITE_REQUIRE_ITEM_KEYS=true` (the image) requires it. Then a server reporting otherwise gets its writes refused
  (`ItemKeysRefusedError`), never a keyless item; never let the server's answer turn item keys off. Re-keying an item
  (`rekeyItem`) re-encrypts the whole encrypted item as the server sent it, after the move guard above, and re-wraps
  its checked history files in the same request (`attachments2`); anything the guard refuses or a value that doesn't
  open refuses the move into an organization, and makes an edit go ahead without migrating. A migrating edit keeps the history order below, with
  the new history file uploaded under the new item key. A change of key never creates a checksum (`vouchedUris`): a
  website keeps one only if it verified under the old key, one without stays without (no icon), one with an invalid
  checksum is dropped, and `login.uri` is the first website kept, never the server's copy.
- **The fingerprint compares, it doesn't decide.** Each organization's key has a phrase (`orgFingerprint`,
  `src/lib/crypto/fingerprint.ts`: HKDF-SHA256 over the key, bound to the organization id, mapped without modulo bias
  onto the EFF large wordlist; the algorithm is versioned and documented in the README). Changing it changes every
  member's phrase: bump the label's version. Marking a key compared (`markOrgKeyCompared`, `src/lib/vault/org-trust.ts`)
  only applies to the pin shown, refuses a changed key, and pins an unverified key, since the user compared it out of
  band. The nudge never blocks reading or writing. The wordlist is loaded lazily and must stay out of the main bundle.
- **The account fingerprint matches Bitwarden's, byte for byte.** "Your fingerprint phrase" in Settings
  (`src/lib/crypto/account-fingerprint.ts`) is what an admin compares before confirming a member, in any Bitwarden
  client: `HKDF-Expand(SHA-256(spki), utf8(userId), 32)`, five EFF words. The public key is derived from the decrypted
  private key, never taken from the server; the user id is the access token's `sub` (`getUserId`). Keep the
  known-answer test against the stock CLI passing. The phrase resists a substituted key only with a user id the
  server couldn't choose afterwards: the `sub` is pinned in the trust book at set-password or the first unlock
  (`pinAccountId`, `src/lib/vault/account-trust.ts`), never moved by a later sighting, and the phrase is shown only
  while `checkAccountId` says the current `sub` is the pinned one. Never claim the phrase defeats a server that
  chooses user ids.
- **History is an edit's companion, never a side door.** Version history is an encrypted attachment on the item,
  under the key that encrypts the item's edits (`keyFor` in `src/lib/vault/mutations.ts`, so through the guardrail for
  organizations). Keep the order in `updateItem`: upload the new history file, send the edit, then delete the old
  files; a refused edit deletes the new file, and if that deletion fails, the file's id is kept in memory and its
  deletion retried at the item's next edit or move (`removeOrphanedHistory`). Restores and Undo go through `updateItem` like any edit, so they need
  the same permissions (edit and see passwords) and the same key; reading history uses `readKeyFor` and never
  encrypts. Moving an item into an organization re-wraps its history files, checked to be this item's history, or
  refuses the move; the move dialog says the history goes along.
- **Drafts live in React state only.** Not in storage, the URL (only `?edit=true` or `?create=<type>`) or the query
  cache; locking unmounts the form and discards them. Inputs in the item form set `autoComplete="off"` and
  `spellCheck={false}`, so typed values reach neither the browser's autofill history nor a spell-checking service.
- **Same origin only.** The client calls relative paths and is served by Vaultwarden in production. It must stay
  within Vaultwarden's Content Security Policy: no inline scripts or styles injected as scripts, no `eval`, no
  third-party hosts for scripts, fonts, images or API calls. No workers (`worker-src 'none'` in the image), and no
  HTML or script from strings: the image enforces Trusted Types with no policy allowed (`trusted-types 'none'`), so
  such a sink, `dangerouslySetInnerHTML` included, breaks the page. Scripts load only from the client's own files
  (`$client_scripts` in `docker/nginx/default.conf.template`: `/assets/`, `/theme-init.js`, `/sso-connector.js`), never
  from a proxied path: a new script file outside `/assets/` goes in that list, with a case in `scripts/test-image.mjs`.
- **The server's answers never act as the client's origin.** In the image, every proxied path
  (`docker/nginx/default.conf.template`) refuses service worker script fetches, drops the server's CSP,
  `Service-Worker-Allowed`, `Clear-Site-Data`, HSTS, reporting, `WWW-Authenticate`, `Set-Cookie`, `Refresh`, `Link`,
  `Alt-Svc` and `Origin-Agent-Cluster` headers, ignores `X-Accel-*`, never forwards `Cookie`, keeps a redirect only as a
  same-origin path (`$same_origin_location`), and sends a `sandbox` CSP with `nosniff` and `Origin-Agent-Cluster: ?1`.
  A new proxied path goes in the same `location`, under the same rules; never add one without them. A header rule
  changes with a case in `scripts/test-image.mjs` (`pnpm test:image`, run by CI against a hostile upstream). The README says
  which deployment mode this protects. The client's address for Vaultwarden (`X-Real-IP`) comes from `X-Forwarded-For`
  only through the proxies in `TRUSTED_PROXY_CIDRS` (`docker/entrypoint/15-real-ip.sh`, which refuses anything but
  address ranges, and is empty by default: no proxy trusted until a deployment names its ingress's network): never
  `set_real_ip_from` for every address, which would let any client pick its rate-limit address. `test:image` checks
  every refused start against a control that runs with the same settings minus the bad value.
- **No production hostnames.** Never write a real Vaultwarden instance's address in code, docs, tests, commits or
  pull requests. Use `vault.example.org` or the local server from `compose.yaml`.

## Conventions

- Tooling is Vite+ (`vp`): `pnpm check`, `pnpm typecheck` and `pnpm test` must pass. Import test helpers from
  `vite-plus/test`.
- Pin what the build pulls in: base images by digest (`FROM image:tag@sha256:…`), actions by commit SHA with the
  version in a comment, pnpm by the `+sha512.…` hash in `packageManager` (taken from the registry's integrity, updated
  with the version), dependencies through the lockfile. Keep `minimumReleaseAge` in `pnpm-workspace.yaml`; a package
  that must skip it goes in `minimumReleaseAgeExclude` with the reason. The published image keeps its immutable
  `sha-<commit>` tag and its build provenance attestation (`.github/workflows/docker.yml`).
- Every `catch` that handles an error logs it with `console.error(error)` unless the error is an expected user
  mistake (a wrong password).
- Crypto changes need tests against an independent implementation (Node's `crypto`) and, for protocol changes,
  `pnpm test:integration` against the local Vaultwarden.
- Writes to the API must send `encryptedFor` (the user id) with items; Vaultwarden refuses items without it. Edits send
  `lastKnownRevisionDate` and are checked against the item's current revision first (`src/lib/vault/mutations.ts`):
  Vaultwarden itself only refuses a copy more than a second out of date.
- UI follows [docs/design.md](docs/design.md) and PoliNetwork's design tokens (`--pn-*` in `src/styles.css`): one
  accent, borders for static surfaces, shadows only for floating layers, motion only for changes the user caused. Update
  the document when a rule, token or component changes.
