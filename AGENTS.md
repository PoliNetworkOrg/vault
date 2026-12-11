# Agent instructions

See [README.md](README.md) for what the client does, how to run it and the project layout.

## Security invariants

- **Nothing secret leaves the browser.** The master password, the master key and every decrypted key or value stay in
  memory. Only the server's own encrypted values (protected user key, private key) and tokens go to sessionStorage
  (`src/lib/session.ts`); decrypted data lives only in the TanStack Query cache, which is cleared on lock and sign-out
  (`src/main.tsx`). localStorage holds only preferences, the last filter (ids, no names) and organization key pins
  (HMACs that reveal nothing about the keys). Never persist decrypted data, add a query persister, or log values.
  Two short-lived sessionStorage exceptions, neither vault data: a single sign-on's state and PKCE verifier until its
  answer arrives (`src/lib/sso.ts`), and an organization invitation link until it is accepted (`src/lib/invite.ts`).
- **Single sign-on authenticates, it doesn't unlock.** The vault is still opened with the master password, locally.
  Check the returned `state` against the tab's flow before exchanging a code, keep the state suffix `_pnvault` (a
  reverse proxy matches it, see the README), and keep codes out of the router and the history (`captureSsoCallback`).
  Never enroll in an organization's account recovery: that encrypts the user key to a key the server provides.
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
  website this client writes gets a fresh checksum, and an unchanged website keeps its stored entry: never compute a
  checksum for a value the user didn't type, which would vouch for a moved one.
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
  history file, every restore and every Undo) gets the key from `orgWriteKey`
  (`src/lib/vault/org-guard.ts`), never by unwrapping `profile.organizations[].key` itself. The server knows each
  account's public key and could hand out an organization key of its own choosing, so the key is pinned per device on
  first sight (`HMAC-SHA256(pinKey, orgId || orgKey)` in localStorage, `pinKey` derived from the user key with HKDF,
  `src/lib/vault/org-trust.ts`) and checked again at every write. A key that differs from the pin blocks every write
  to that organization, collection changes included, until the user deliberately trusts it; a key that doesn't open
  the organization's existing data is "unverified" and each write asks first. Only a key that passed those checks is
  pinned without asking. The organization and collections of a write come from the user's explicit choice in the
  form, or from the stored item, never from decrypted or other untrusted data. Moving an item out of an organization
  is not supported. A move into an organization re-encrypts only what the user can see in the item: `shareObstacle`
  (`src/lib/vault/share-guard.ts`) runs first in `buildShareRequest` and refuses an item with an EncString outside the
  modelled fields (`knownPaths`) or a website hidden for its invalid checksum, since a server could plant other items'
  values there and read them back under the organization's key. Extend `knownPaths` only for fields the item view
  shows.
- **History is an edit's companion, never a side door.** Version history is an encrypted attachment on the item,
  under the key that encrypts the item's edits (`keyFor` in `src/lib/vault/mutations.ts`, so through the guardrail for
  organizations). Keep the order in `updateItem`: upload the new history file, send the edit, then delete the old
  files; a refused edit deletes the new file. Restores and Undo go through `updateItem` like any edit, so they need
  the same permissions (edit and see passwords) and the same key; reading history uses `readKeyFor` and never
  encrypts. Moving an item into an organization re-wraps its attachments, history included, or refuses the move.
- **Drafts live in React state only.** Not in storage, the URL (only `?edit=true` or `?create=<type>`) or the query
  cache; locking unmounts the form and discards them. Inputs in the item form set `autoComplete="off"` and
  `spellCheck={false}`, so typed values reach neither the browser's autofill history nor a spell-checking service.
- **Same origin only.** The client calls relative paths and is served by Vaultwarden in production. It must stay
  within Vaultwarden's Content Security Policy: no inline scripts or styles injected as scripts, no `eval`, no
  third-party hosts for scripts, fonts, images or API calls. No workers (`worker-src 'none'` in the image), and no
  HTML or script from strings: the image reports Trusted Types violations, and none should appear.
- **The server's answers never act as the client's origin.** In the image, every proxied path
  (`docker/nginx/default.conf.template`) refuses service worker script fetches, drops the server's CSP,
  `Service-Worker-Allowed`, `Clear-Site-Data`, HSTS and reporting headers, and sends a `sandbox` CSP with `nosniff`. A
  new proxied path goes in the same `location`, under the same rules; never add one without them. The README says
  which deployment mode this protects.
- **No production hostnames.** Never write a real Vaultwarden instance's address in code, docs, tests, commits or
  pull requests. Use `vault.example.org` or the local server from `compose.yaml`.

## Conventions

- Tooling is Vite+ (`vp`): `pnpm check`, `pnpm typecheck` and `pnpm test` must pass. Import test helpers from
  `vite-plus/test`.
- Pin what the build pulls in: base images by digest (`FROM image:tag@sha256:…`), actions by commit SHA with the
  version in a comment, dependencies through the lockfile. Keep `minimumReleaseAge` in `pnpm-workspace.yaml`; a package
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
