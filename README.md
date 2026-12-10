# PoliNetwork Vault

A web client for [Vaultwarden](https://github.com/dani-garcia/vaultwarden), restyled to match the rest of
PoliNetwork's tools. It talks to an unmodified Vaultwarden server through the Bitwarden client API, and is meant to
grow features on top of what the stock web vault offers.

## How it works

Vaultwarden stores only encrypted data. Everything a person sees in the vault is decrypted in their browser, from a key
derived from their master password, and the server never receives that password or the keys. This client follows the
same model:

- It is a static single-page app (Vite, React, TanStack Router and Query). There is no server-side rendering and no
  backend of its own: rendering on a server would mean handing it either plaintext or keys, and the server has neither.
- Keys are derived and items decrypted with the Web Crypto API (Argon2id through WebAssembly, loaded only for accounts
  that use it), following the Bitwarden protocol, so existing accounts, items and organizations work as they are.
- The build output can replace Vaultwarden's bundled web vault (`WEB_VAULT_FOLDER`), so the client is served from the
  same origin as the API and needs no CORS configuration. Routes live in the URL hash (`/#/vault`) because Vaultwarden
  serves the web vault as static files with no fallback to `index.html`.

## What it does today

- Sign in with the master password (PBKDF2 or Argon2id accounts), with two-step login through an authenticator app,
  email or YubiKey OTP.
- Browse and search the vault: logins, cards, identities, secure notes and SSH keys, filtered by type, folder,
  favorites, organization collection or trash.
- Item details as labelled rows: click a value to copy it (a toast says when the clipboard clears), reveal hidden
  values on request, show a password in large type, live TOTP codes and website icons.
- Keyboard first: ↑/↓ and Enter in the list, `/` to search, Esc to go back, ⌘K / Ctrl+K for a command palette over
  items, filters and actions, and `?` for the list of shortcuts.
- Copied values are cleared from the clipboard after a delay (1 minute by default, adjustable per browser in
  Settings) and when the vault locks.
- A Settings page (`/#/settings`) for the theme, the clipboard delay and single-key shortcuts.
- Items from organizations, including items with their own cipher key.
- Lock (manual, on reload and after 15 minutes idle), unlock without contacting the server and come back to the item
  that was open, sign out. Items marked for master password re-prompt ask for the password again.
- Create logins, secure notes, cards and identities in the personal vault, optionally in a folder, and edit items of
  every type (SSH keys except their key material): name, notes, favorite, folder, master password re-prompt, custom
  fields, websites (add, remove, reorder), TOTP keys, card and identity fields. Organization items can be edited where
  the organization allows it; read-only items say so.
- A password generator (12 to 128 characters, chosen character sets, no ambiguous characters on request) and a
  strength meter, both in the browser.
- Deleting is trash-first: an item moves to the trash with an Undo in the toast, comes back from the trash in one click,
  and is deleted forever only from the trash, after a confirmation. The trash shows how long each item has been there.
- Password history in the item (masked, revealed on request, with the date each value was replaced), with Restore.
- Version history for items edited in this client: who changed an item and when, a comparison of any earlier version
  with the current one (hidden values stay masked until revealed), and restoring a whole version or a single field.
  Every save shows an Undo in its toast. For organization items, the server's own event log is shown when the account
  may read it.
- Desktop, tablet and phone layouts; light, dark and system themes; reduced motion honoured.

Items are encrypted in the browser before they are sent. An edit re-encrypts only what changed and keeps everything the
client doesn't show (passkeys, password history, URI match settings, attachments…), and a stale edit is refused rather
than overwriting a newer change.

## Recovery

What this client can bring back, and what it can't:

- **The trash.** Deleting an item moves it to the trash, where it stays until someone deletes it forever (or the server
  empties the trash, if `TRASH_AUTO_DELETE_DAYS` is set). Restoring it brings back everything, attachments included.
- **Password history.** The server keeps the last 5 passwords and hidden custom field values of every item, whichever
  app changed them. Restoring one is an edit, so the value it replaces joins the history.
- **Versions.** Before each edit, this client saves the item as it was into an encrypted attachment on the item,
  `version-history.pnvault.json`, encrypted like any Bitwarden attachment and readable by everyone who can read the item.
  It keeps up to 30 versions, drops those older than 180 days, and always keeps the 5 most recent. Changes made in other
  apps (the stock web vault, the browser extension, the mobile apps) aren't recorded, and the author of a version is
  whoever the editing client says it is. Restoring a version is itself an edit, so it can be undone too.
- **Items deleted forever** are erased from the server with their attachments, history included. Only a backup of the
  server's database (and its attachments folder) can bring them back.

## Development

You need Node 24.7 or later, pnpm 10 (`corepack enable`) and, for a local server, Docker.

```sh
pnpm install
cp .env.example .env.local
docker compose up -d   # a disposable Vaultwarden on 127.0.0.1:8099
pnpm seed              # a test account with sample items
pnpm dev
```

Open http://localhost:5173 and sign in as `tester@example.org` with the password `correct horse battery staple`.

The dev server proxies `/api`, `/identity`, `/icons`, `/notifications` and `/attachments` to `VAULT_PROXY_TARGET`, so the client
talks to the server as if it were served by it. Point it at another server only with an account you can afford to
test with.

| Command                 | What it does                                                         |
| ----------------------- | -------------------------------------------------------------------- |
| `pnpm dev`              | Development server                                                   |
| `pnpm build`            | Production build in `dist/`                                          |
| `pnpm check`            | Format check, lint and type-aware checks (Vite+: Oxfmt, Oxlint)      |
| `pnpm typecheck`        | TypeScript                                                           |
| `pnpm test`             | Unit tests (crypto against Node's implementation, decryption, edits) |
| `pnpm test:integration` | Signs in to the local Vaultwarden, decrypts, creates and edits items |

## Deployment

There are two ways to run the client in front of a Vaultwarden server.

**Docker image.** Every push to `main` publishes `ghcr.io/polinetworkorg/vault:latest` (amd64 and arm64). The image is
nginx serving the build on port 8080 and proxying `/api`, `/identity`, `/icons`, `/notifications` and `/attachments` to the
server set in
`VAULTWARDEN_UPSTREAM` (default `http://vaultwarden:80`), so the client stays same-origin. The admin panel is not
proxied. `/healthz` answers for probes. This lets the client run on its own hostname next to the stock web vault, on
the same server and data:

```sh
docker run -p 8080:8080 -e VAULTWARDEN_UPSTREAM=http://vaultwarden:80 ghcr.io/polinetworkorg/vault:latest
# or, against the development server: docker compose --profile web up -d --build  →  http://127.0.0.1:8180
```

Single sign-on on a hostname other than the server's `DOMAIN` needs one extra rule at the proxy in front of `DOMAIN`.
Vaultwarden always sends the browser back to `DOMAIN/sso-connector.html`, so the rule sends requests to that path whose
`state` ends in `_pnvault` (only this client makes those) on to the client's own `/sso-connector.html`, query
unchanged.

**Served by Vaultwarden.** Build, then let Vaultwarden serve the output instead of its bundled web vault:

```sh
pnpm build
# Vaultwarden configuration
WEB_VAULT_ENABLED=true
WEB_VAULT_FOLDER=/path/to/dist
```

With Docker, mount `dist/` into the container and set `WEB_VAULT_FOLDER` to the mount point. The build is also in the
image at `/usr/share/nginx/html`. The admin panel (`/admin`) and the API are unaffected.

Either way the build respects Vaultwarden's Content Security Policy: no inline scripts, no `eval`, fonts bundled. The
image sends a stricter subset of that policy, so a build that works there works under Vaultwarden too.

## Project layout

```
src/
  lib/crypto/    KDF, EncString, RSA and TOTP on Web Crypto
  lib/api/       Bitwarden client API calls and response types
  lib/session.ts sign-in, tokens, lock and unlock; keys stay in memory
  lib/vault/     decrypting a sync into view models, filters and search; drafts, edit payloads and writes;
                 password and version history
  routes/        TanStack Router file routes: /login, /lock, /vault, /settings
  features/      pages: auth (sign-in, unlock), vault (list, item, item form, palette) and settings
  components/ui/ shared primitives
```

UI rules, tokens and components are in [docs/design.md](docs/design.md).

## License

[GNU General Public License v3.0](LICENSE).

This project is not affiliated with Bitwarden, Inc. or the Vaultwarden project.
