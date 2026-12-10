# Agent instructions

See [README.md](README.md) for what the client does, how to run it and the project layout.

## Security invariants

- **Nothing secret leaves the browser.** The master password, the master key and every decrypted key or value stay in
  memory. Only the server's own encrypted values (protected user key, private key) and tokens go to sessionStorage
  (`src/lib/session.ts`); decrypted data lives only in the TanStack Query cache, which is cleared on lock and sign-out
  (`src/main.tsx`). localStorage holds only preferences, the last filter (ids, no names) and organization key pins
  (HMACs that reveal nothing about the keys). Never persist decrypted data, add a query persister, or log values.
- **Route loaders return no decrypted data.** The router keeps loader data in its match cache after a page is left,
  out of reach of the query cache's clearing. Loaders only warm the query cache (`src/routes/vault.tsx`).
- **Decrypted values never shape a request.** EncStrings are not bound to their field, so a malicious server can swap
  an item's encrypted password into its website. Anything sent to the server that derives from decrypted data must
  go through a guard like `iconHost` (`src/lib/vault/filter.ts`). Error messages carry no secret material.
- **Verify before decrypting.** Type 2 EncStrings are MAC-checked before decryption; unauthenticated type 0 values are
  accepted only with a legacy key (`src/lib/crypto/enc-string.ts`). Keep the KDF range in `src/lib/crypto/kdf.ts`
  (KDF settings come from the server before sign-in), and keep cipher and organization keys at 64 bytes; only the
  user key may be a legacy 32-byte key.
- **Writes keep what they don't model.** An edit is built from the encrypted item as the server sent it
  (`VaultItem.encrypted`), re-encrypting only the values that changed under the key that decrypts the item
  (`src/lib/vault/payload.ts`). Never rebuild an item from the view model: passkeys, password history, URI match
  settings, linked fields, attachments, the item key and fields from newer servers would be lost. Every value is
  encrypted as a type 2 EncString with a fresh IV (`encryptString`), never type 0.
- **Writes into organizations only through the guardrail.** Every write that encrypts under an organization key
  (creating an item there, moving a personal item in, editing an organization's item) gets the key from `orgWriteKey`
  (`src/lib/vault/org-guard.ts`), never by unwrapping `profile.organizations[].key` itself. The server knows each
  account's public key and could hand out an organization key of its own choosing, so the key is pinned per device on
  first sight (`HMAC-SHA256(pinKey, orgId || orgKey)` in localStorage, `pinKey` derived from the user key with HKDF,
  `src/lib/vault/org-trust.ts`) and checked again at every write. A key that differs from the pin blocks every write
  to that organization, collection changes included, until the user deliberately trusts it; a key that doesn't open
  the organization's existing data is "unverified" and each write asks first. Only a key that passed those checks is
  pinned without asking. The organization and collections of a write come from the user's explicit choice in the
  form, or from the stored item, never from decrypted or other untrusted data. Moving an item out of an organization
  is not supported.
- **Drafts live in React state only.** Not in storage, the URL (only `?edit=true` or `?create=<type>`) or the query
  cache; locking unmounts the form and discards them. Inputs in the item form set `autoComplete="off"` and
  `spellCheck={false}`, so typed values reach neither the browser's autofill history nor a spell-checking service.
- **Same origin only.** The client calls relative paths and is served by Vaultwarden in production. It must stay
  within Vaultwarden's Content Security Policy: no inline scripts or styles injected as scripts, no `eval`, no
  third-party hosts for scripts, fonts, images or API calls.
- **No production hostnames.** Never write a real Vaultwarden instance's address in code, docs, tests, commits or
  pull requests. Use `vault.example.org` or the local server from `compose.yaml`.

## Conventions

- Tooling is Vite+ (`vp`): `pnpm check`, `pnpm typecheck` and `pnpm test` must pass. Import test helpers from
  `vite-plus/test`.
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
