# Agent instructions

See [README.md](README.md) for what the client does, how to run it and the project layout.

## Security invariants

- **Nothing secret leaves the browser.** The master password, the master key and every decrypted key or value stay in
  memory. Only the server's own encrypted values (protected user key, private key) and tokens go to sessionStorage
  (`src/lib/session.ts`); decrypted data lives only in the TanStack Query cache, which is cleared on lock and sign-out
  (`src/main.tsx`). Never persist decrypted data, add a query persister, or log values.
- **Verify before decrypting.** Type 2 EncStrings are MAC-checked before decryption; unauthenticated type 0 values are
  accepted only with a legacy key (`src/lib/crypto/enc-string.ts`). Keep the KDF minimums in `src/lib/crypto/kdf.ts`:
  KDF settings come from the server before sign-in.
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
- Writes to the API must send `encryptedFor` (the user id) with items; Vaultwarden refuses items without it.
- UI follows PoliNetwork's design tokens (`--pn-*` in `src/styles.css`): one accent, borders for static surfaces,
  shadows only for floating layers, motion only for changes the user caused.
