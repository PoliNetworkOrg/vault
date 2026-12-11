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

- Sign in with the master password (PBKDF2 from 600,000 iterations, or Argon2id), with two-step login through an
  authenticator app, email or YubiKey OTP. A build with `VITE_SSO_ONLY=true` leaves this out entirely (see
  [Single sign-on only builds](#single-sign-on-only-builds)).
- Single sign-on through the server's OpenID Connect provider (Vaultwarden's `SSO_ENABLED`, including `SSO_ONLY`),
  then unlock with the master password, which single sign-on doesn't replace. Accounts created by single sign-on
  choose their master password on first sign-in; organization invitations are accepted along the way.
- Browse and search the vault: logins, cards, identities, secure notes and SSH keys, filtered by organization, nested
  collection, My vault, type, folder, favorites or trash. Organizations and their collections come first; with one
  organization the vault opens on it, and each device remembers the last place. Search covers the current place and
  widens to everything in one click. Rows and items show where an item lives and what the account may do with it.
- Item details as labelled rows: click a value to copy it (a toast says when the clipboard clears), reveal hidden
  values on request, show a password in large type, live TOTP codes and website icons. Icons are fetched only for
  websites whose checksum verifies, so a server can't learn a value by moving it into the website; a website whose
  checksum doesn't match is hidden, as in Bitwarden's apps.
- Keyboard first: ↑/↓ and Enter in the list, `/` to search, Esc to go back, ⌘K / Ctrl+K for a command palette over
  items, filters and actions, and `?` for the list of shortcuts.
- Copied values are cleared from the clipboard after a delay (1 minute by default, adjustable per browser in
  Settings) and when the vault locks.
- A Settings page (`/#/settings`) for the theme, the clipboard delay and single-key shortcuts, and "Sign out
  everywhere", which ends every session of the account on every device after asking for the master password again.
- Items from organizations, including items with their own cipher key. Items this client creates, moves into an
  organization or edits get a key of their own, as the current Bitwarden clients do: see
  [Item keys](#item-keys).
- A fingerprint phrase for each organization's key, six words to compare with another member, with a per-device mark
  once compared, asked for before the first save to an organization on each device, and the account's own fingerprint
  phrase, as every Bitwarden client shows it: see [Organization key fingerprints](#organization-key-fingerprints).
- Writes into organizations: create an item in an organization's collections, move a personal item into an
  organization (every value encrypted again under its key, attachments and version history included), and change an
  item's collections, as far as the account's access allows. The "Remove individual vault" policy is honoured. Every
  write is guarded against a server swapping the organization's key: see
  [Organization trust on each device](#organization-trust-on-each-device). A move refuses an item holding encrypted
  data outside the fields this client shows, or a website hidden for its checksum, since a server could have planted
  another item's values there to have them handed to the organization.
- Lock (manual, on reload and after 15 minutes idle), unlock without contacting the server and come back to the item
  that was open, sign out. While the vault is open and the tab visible, the client asks the server every 90 seconds
  whether anything changed: a change syncs the vault (removal from an organization takes its items off the screen),
  and a session the server ended (signed out everywhere, device removed) signs out. Items marked for master password re-prompt ask for the password again.
- Create logins, secure notes, cards and identities in the personal vault or an organization, optionally in a folder, and edit items of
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
client doesn't show (passkeys, URI match settings, attachments…), and a stale edit is refused rather
than overwriting a newer change.

### Account settings that need another Bitwarden client

This client doesn't change account security settings yet. These need the stock web vault, or a Bitwarden desktop,
browser or mobile app, signed in to the same server:

- changing the master password;
- the encryption key settings (KDF), including raising PBKDF2 to 600,000 iterations, below which this client refuses
  to sign in;
- two-step login (setting up or removing an authenticator app, email, YubiKey or recovery code);
- the list of devices, and removing one;
- migrating an account whose keys are in a pre-2019 format, which this client refuses.

"Sign out everywhere" is here. So keep the stock web vault, or another client, reachable for your users: in
particular, serving this client through `WEB_VAULT_FOLDER` replaces the stock web vault on that server.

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
  whoever the editing client says it is. Restoring a version is itself an edit, so it can be undone too. An item
  moved into an organization keeps its versions. A version records which websites had a valid checksum (format 2); a
  restored website gets a checksum again only if it had one then or has one now, so a restore never vouches for a
  value a server moved into a website. Files of format 1 are still read, as if no website had been checked.
- **Items deleted forever** are erased from the server with their attachments, history included. Only a backup of the
  server's database (and its attachments folder) can bring them back.

## Item keys

Every item this client writes gets a key of its own, the way the current Bitwarden clients write items (cipher key
encryption, server version 2024.2.0 and later):

- A new item, personal or in an organization, gets 64 random bytes from `crypto.getRandomValues`, wrapped as a type 2
  EncString (AES-256-CBC with a fresh IV, HMAC-SHA256) under the key of its owner: the user key, or the
  organization's key through the guardrail. Its values, attachment keys and version history are encrypted under it.
- Moving a personal item into an organization gives it a fresh item key, wrapped under the organization's key, and
  encrypts every value again under it: password history, custom fields, URI checksums and the version history file
  (whose key is re-wrapped). Anything that can't be carried over faithfully (a value that doesn't open) stops the move
  with a message instead of losing data.
- A move hands the organization only what the item shows. The Bitwarden format doesn't tie an encrypted value to its
  place, so a malicious server could put another value encrypted under the same key (another item's key, the
  account's private key) where this client doesn't show it, or where it shows only a mask, and read it back after
  the move. So every value a move re-encrypts is either shown in the item view, and decodes as text (strict UTF-8,
  no control characters but tabs and line breaks: keys are binary; the name on one line, as the view shows it), or
  checked to be of its kind (an item key of 64
  bytes, a website checksum that matches). The authenticator key is shown too, behind Show, and must also parse; a
  yes/no field must be yes or no. The view reads text just as strictly: an item holding binary data where text
  belongs is shown as one that couldn't be decrypted, not as garbled characters. The client refuses to move an item
  holding a passkey (this client doesn't show passkeys), a linked field with a value, data of another item type, a
  value that isn't text, encrypted data anywhere the item view doesn't read (a property it doesn't know, or one
  whose name only spells a known place, like `"login.password"`), or an attachment other than its own version
  history (checked by downloading it and reading it as this item's history). It says the item can't be moved safely
  here, and doesn't suggest another Bitwarden app as a way round: their move has none of these checks and hands the
  organization everything the item holds, seen or not, so moving it there is at your own risk. What can't be ruled
  out is a text value swapped in from another item without a key of its own (all their values are under the user
  key): another item's password in this item's password field, or its notes in a hidden field. It is on screen,
  secrets behind Show: check an item, revealing its secrets, before moving it. The move dialog says so. Nor can the
  client tell an older version history file of the same item from the current one: a server can serve one back, with
  versions since pruned. Those are this item's own past values, which its version history shows before a move, so
  nothing of another item's goes along.
- Editing an item without a key gives it one, as current Bitwarden clients do: the edit is built as usual, then the
  whole item is encrypted again under a new key, its version history files are re-wrapped in the same request, and the
  new version history file is uploaded under the new key before the edit is sent. An item that can't be carried over
  faithfully, or that a move would refuse for the reasons above, is edited without a key, as before: this client never
  gives a planted value the look of the item's own.
- A change of key never vouches for a website. A website keeps its checksum only if the checksum verified under the
  old key; one without a checksum stays without one (shown here, but no icon is fetched for it), and one whose checksum
  is wrong is dropped, as it is from the view. Otherwise a value the server moved into the website would come out of
  the change looking verified. Bitwarden's apps hide a website without a checksum on an item with a key: typing the
  website again in the item form gives it a checksum.
- The gate is the server's reported version (`/api/config`, 2024.2.0 or later, as the Bitwarden clients check it),
  and it only goes one way. Once a device has seen the account's server store item keys, it records so in its trust
  book and never writes an item without one again: a server that later reports an older version, or doesn't answer,
  gets its writes refused instead. Items without keys keep every value under one key with nothing tying a value to
  its item, which is what a malicious server needs to move values between items (see the move guard above). The
  published image is built with `VITE_REQUIRE_ITEM_KEYS=true` (the `Dockerfile` default), which refuses keyless writes
  from the start; elsewhere (`pnpm build`), a server that never reported item keys gets items without them, which
  every server and client reads. An item the move guard refuses is still edited without a key: the alternative would
  be to refuse the edit.

## Organization key fingerprints

The server hands each member the organization's key, wrapped to the member's public key, and the server chooses
which public key that is. A member can't tell from the key alone that it's the one the other members have, so the
client shows a phrase derived from it, to compare with another member in person or over a channel they trust. A
matching phrase means the same key. The phrase is in the organization's info dialog (the fingerprint button next to
the organization in the sidebar, or Settings → Organizations). Once compared, "I've compared it" stores a mark on this
device, inside the organization's key pin, so a different key resets it. Until then the sidebar and the list header
show a small "Key not compared yet", which never blocks reading.

The phrase, version 1 (`src/lib/crypto/fingerprint.ts`):

1. `salt = SHA-256(UTF-8("pnvault org fingerprint v1"))`, `info = UTF-8(lowercase(organization id))`.
2. `okm = HKDF-SHA256(ikm = the 64-byte organization key, salt, info, length = 128 bytes)`.
3. Read `okm` as big-endian 16-bit numbers. Skip any number of 62208 (8 × 7776) or more, map the others to
   `number mod 7776`, which is uniform over the list, and take those words from the
   [EFF large wordlist](https://www.eff.org/dice) (7776 words) until there are 6. Join them with `-`.

Six words carry 77.5 bits. A server that doesn't know the real key can only guess at a phrase; one that learns a
member's phrase would need a key whose phrase matches it, about 2^77 HKDF evaluations. The phrase depends only on the
key and the organization id, so every member sees the same words, and they reveal nothing usable about the key.

### Organization trust on each device

Each device keeps a small trust book in localStorage (`src/lib/vault/org-trust.ts`, `org-trust-store.ts`), stored
under `org-trust:` followed by an HMAC of a fixed label under a key derived from the user key. The server can't
choose or predict that name, so a server that changes the account's id or email can't hand the device a fresh,
empty book. Per organization id it holds the key's pin (an HMAC), this device's write confirmation, whether the
organization is new or gone, and the organization's name encrypted under the user key.

- **The first save to an organization asks.** Creating, moving in, editing, changing collections, restoring a version
  or Undo: the first one on a device shows the organization's name and fingerprint phrase and asks to compare it with
  another member. "I've compared it" marks the key compared; "Save without comparing" goes ahead and keeps the nudge;
  Cancel saves nothing. A key this device can't check against the organization's existing data asks at every save
  until it is compared; what this device saved under it without comparing never counts as that data (if the device
  can't store that mark, "Save without comparing" saves nothing and says so). The check
  against existing data only catches a careless swap: a server that forged the key can also serve data it encrypted
  under it. The fingerprint phrase is the real check. If the book is cleared (by the browser, the user or a `Clear-Site-Data` header), the next save
  asks again: a missing record is never trusted.
- **A changed key blocks saving** to that organization until the user, after checking with an owner, trusts the new
  key. The next save then shows the new phrase.
- **A look-alike organization blocks saving.** An organization that takes a name already in use (compared without
  case, extra spaces or Unicode compatibility differences) could be a tampered server's copy, made to collect what
  members save: a new one with the name of an organization this device knew, a known one renamed to another's name,
  or two first seen together with one name (both are flagged: the device can't tell which is real). Saving to it is
  blocked until the user reviews it, and the approval holds only for the name the review showed: if the organization
  is renamed while the dialog is open, nothing is allowed. Homoglyphs from other scripts are not caught: the phrase is
  the real check.
- **Comings, goings and renames are reported.** An organization that disappears from the sync, a renamed one ("X is
  now called Y"), and a new one on a device that already knew others each get a notice above the list. None blocks
  reading.
- **No silent routing.** Under the personal-ownership policy, a new item goes to an organization by default only when
  exactly one is confirmed on this device; otherwise the form asks where to save it.

### Account fingerprint

Settings → "Your fingerprint phrase" shows the phrase an admin compares before confirming a new member, the same one
every Bitwarden client shows (`src/lib/crypto/account-fingerprint.ts`): the public key is derived from the decrypted
private key (never taken from the server), then `HKDF-Expand(SHA-256(spki), info = UTF-8(user id), 32 bytes)` is read
as a big-endian number and turned into five words of the same EFF large wordlist, `mod 7776` from the least
significant end, joined with `-`. The user id is the access token's `sub`. A known-answer test checks it against
`bw get fingerprint me` from the official Bitwarden CLI.

**What the phrase does and doesn't prove.** It has about 64.6 bits, but both sides take the user id from the server:
this client from the token's `sub`, the admin's client from the member list. A server that wants an organization's
key can keep a key pair of its own and search two lists at once (user ids under the member's real key, user ids
under its own) until two phrases match: about 2^33 tries, hours on one computer. It then gives one id to the member
and the other to the admin, the phrases match, and the admin wraps the organization key to the server's key. This is
Bitwarden's format, and Bitwarden's weakness too; the phrase resists a substituted key only if the user id was fixed
before the key pair existed.

So this client pins the `sub` on each device (`src/lib/vault/account-trust.ts`, in the trust book, as an HMAC under the
pin key): at set-password for an account single sign-on creates (that token is issued before the key pair exists, so
matching then needs a search against one fixed phrase, about 2^64), otherwise at the first unlock on the device.
Settings shows the phrase only while the current token's `sub` equals the pin, and a warning instead when it differs
or nothing is pinned. An admin should confirm a member only with the phrase read from a device that shows it, ideally
the one the account was created on.

## Development

You need Node 24.7 or later, pnpm 10 (`corepack enable`) and, for a local server, Docker.

```sh
pnpm install
cp .env.example .env.local
docker compose up -d   # a disposable Vaultwarden on 127.0.0.1:8099
pnpm seed              # a test account with sample items
pnpm seed:org          # an organization with nested collections and a second member
pnpm dev
```

Open http://localhost:5173 and sign in as `tester@example.org` with the password `correct horse battery staple`.
After `pnpm seed:org`, `member@example.org` (same password) sees the organization as a plain member: read-only Board,
hidden passwords in Treasury, writable Social and Events, and the "Remove individual vault" policy.

The dev server proxies `/api`, `/identity`, `/icons`, `/notifications` and `/attachments` to `VAULT_PROXY_TARGET`, so the client
talks to the server as if it were served by it. Point it at another server only with an account you can afford to
test with.

| Command                 | What it does                                                                |
| ----------------------- | --------------------------------------------------------------------------- |
| `pnpm dev`              | Development server                                                          |
| `pnpm build`            | Production build in `dist/`                                                 |
| `pnpm check`            | Format check, lint and type-aware checks (Vite+: Oxfmt, Oxlint)             |
| `pnpm typecheck`        | TypeScript                                                                  |
| `pnpm test`             | Unit tests (crypto against Node's implementation, decryption, edits)        |
| `pnpm test:integration` | Against the local Vaultwarden, with fresh accounts each run (it seeds them) |

### Single sign-on

`compose.yaml` has a second, SSO-only Vaultwarden under the `sso` profile, with a mock OpenID Connect provider
([mock-oauth2-server](https://github.com/navikt/mock-oauth2-server)), an email catcher and an nginx imitating the
production ingress (`dev/sso/proxy.conf.template`):

```sh
pnpm build             # Vaultwarden serves dist/ (WEB_VAULT_FOLDER), as in production
docker compose --profile sso up -d sso-idp sso-mail sso-vaultwarden sso-proxy
```

| Address               | What                                                                 |
| --------------------- | -------------------------------------------------------------------- |
| http://127.0.0.1:8106 | Vaultwarden (`DOMAIN`) serving the client, single sign-on only       |
| http://127.0.0.1:8107 | Identity provider: any user name; put the email in the claims, below |
| http://127.0.0.1:8111 | Email sent by the server (invitations, new devices)                  |

At the provider's form, enter a user name and claims such as `{"email": "alice@example.org", "email_verified": true}`.
The first sign-in creates the account and asks for a master password. `SSO_ONLY=false`, `SSO_SIGNUPS_ALLOWED=false` or
`SSO_AUTH_ONLY_NOT_SESSION=false` in the environment of `docker compose up` change those settings.

To try a client on another host than `DOMAIN`, as a deployment behind a separate host would run it, serve it with
the dev server pointed at the SSO Vaultwarden and turn on the bounce rule:

```sh
SSO_BOUNCE_ORIGIN=http://localhost:8112 docker compose --profile sso up -d sso-proxy
VAULT_PROXY_TARGET=http://127.0.0.1:8106 PORT=8112 pnpm dev   # then open http://localhost:8112
```

`VAULT_TEST_SSO_SERVER=http://127.0.0.1:8106 pnpm test src/lib/integration.test.ts` runs the single sign-on
integration tests, filling the provider's form over HTTP.

## Deployment

There are two ways to run the client in front of a Vaultwarden server.

**Docker image.** Every push to `main` publishes `ghcr.io/polinetworkorg/vault:latest` (amd64 and arm64). The image is
nginx serving the build on port 8080 and proxying `/api`, `/identity`, `/icons`, `/notifications` and `/attachments` to the
server set in
`VAULTWARDEN_UPSTREAM` (default `http://vaultwarden:80`), so the client stays same-origin. The admin panel is not
proxied. `/healthz` answers for probes. This lets the client run on its own hostname next to the stock web vault, on
the same server and data:

```sh
docker run -p 8080:8080 -e VAULTWARDEN_UPSTREAM=http://vaultwarden:80 \
  -e VAULT_SSO_ORIGIN=https://vault.example.org ghcr.io/polinetworkorg/vault@sha256:<digest>
# or, against the development server: docker compose --profile web up -d --build  →  http://127.0.0.1:8180
```

The published image signs in only with single sign-on, and doesn't start without `VAULT_SSO_ORIGIN` (see
[Hold single sign-on to your server's address](#single-sign-on-1)).

Single sign-on on a hostname other than the server's `DOMAIN` needs one extra rule at the proxy in front of `DOMAIN`;
see [Single sign-on](#single-sign-on-1).

**The client's address.** Vaultwarden counts login attempts per address and logs it; by default it reads
`X-Real-IP`. The image sets that header to the client's own address, taken from `X-Forwarded-For` only through the
proxies in `TRUSTED_PROXY_CIDRS` (space- or comma-separated ranges), walking back past each trusted one
(`real_ip_recursive`). It is empty by default, which trusts no proxy: every client then shares the ingress's address
and its rate limit. Set it to your ingress's network (a Kubernetes deployment, its pod network, e.g. `10.244.0.0/16`),
not to whole private ranges: any peer that reaches the image directly from a trusted range chooses its own address.
A client that reaches the image through a proxy outside it can't choose its address. `X-Forwarded-For` goes on
as the chain the proxies reported plus the one that connected. Other headers pass unchanged, Cloudflare's
`CF-Connecting-IP` included, for a Vaultwarden configured with `IP_HEADER=CF-Connecting-IP`: that header is only as
trustworthy as the ingress, which must accept traffic from Cloudflare alone or set it itself. A value that isn't a
list of ranges, or a range that trusts every address (`0.0.0.0/0`, `::/0`), stops the container at start.

Leave Vaultwarden's `IP_HEADER` at its default, `X-Real-IP`, or set it to `CF-Connecting-IP` behind Cloudflare. Never
set it to `X-Forwarded-For` behind this image: the image passes on the chain the client sent with the connecting
address appended, and Vaultwarden takes the leftmost address, which the client chooses, so every request could pick
its own rate-limit bucket and log entry.

**Deploy by digest, and check where it came from.** A tag can move, a digest can't: deploy the manifest's digest
(`ghcr.io/polinetworkorg/vault@sha256:…`). Each build is tagged `latest` and `sha-<commit>` (the first seven
characters of the commit it was built from, never reused), and the workflow's summary lists the manifest's digest.
Every published image carries a signed build provenance attestation tying the multi-architecture manifest's digest to
this repository's workflow and commit (the per-architecture images it points to are pushed unattested, so verify and
deploy the manifest's digest, not theirs):

```sh
gh attestation verify oci://ghcr.io/polinetworkorg/vault@sha256:<digest> --repo PoliNetworkOrg/vault
```

A digest that doesn't verify wasn't built by this repository's workflow.

PoliNetwork deploys continuously: its Flux follows `latest`, resolves it to a digest (the ImagePolicy's
`status.latestRef.digest`) and puts that digest into the deployment, so every build of `main` goes live without
another review. The attestation can be checked against the deployed digest with the command above, after the rollout,
not before it. The risk this leaves is accepted: whoever can change `main` or the workflow (a compromised account, a
malicious merge) ships code to every user's browser on the next build. It is held down by branch protection on `main`
and review of every change, the workflows included. The stricter alternative is to deploy only a digest committed to
the deployment's Git repository in a reviewed change, after `gh attestation verify` passes for it; nothing then goes
live that no one approved for deployment.

The build itself is pinned too: the base images by digest, the workflows' actions by commit, pnpm itself by hash
(`packageManager` in `package.json`, checked by corepack), and the dependencies by the lockfile. pnpm installs no package version published less than a week ago (`minimumReleaseAge` in
`pnpm-workspace.yaml`), which keeps out most malicious releases, since they are usually found and pulled within days.
Dependabot proposes the updates weekly, one grouped pull request per ecosystem, with the same one-week delay.

The build ships its source maps (`build.sourcemap` in `vite.config.ts`), in the image too: the code is GPL and public,
so they reveal nothing, and they make a user's error report readable. A deliberate choice, not an oversight.

**Served by Vaultwarden.** Build, then let Vaultwarden serve the output instead of its bundled web vault:

```sh
pnpm build
# Vaultwarden configuration
WEB_VAULT_ENABLED=true
WEB_VAULT_FOLDER=/path/to/dist
```

With Docker, mount `dist/` into the container and set `WEB_VAULT_FOLDER` to the mount point. The build is also in the
image at `/usr/share/nginx/html`. The admin panel (`/admin`) and the API are unaffected.

### Single sign-on only builds

`VITE_SSO_ONLY=true` at build time (`VITE_SSO_ONLY=true pnpm build`, or `--build-arg VITE_SSO_ONLY=true` for the
image) removes the master password sign-in form and the email code that goes with it from the app. Signing in with
the master password sends the server a hash derived with key settings the server itself announces beforehand, so a
malicious server could ask for cheap settings and brute-force the hash. With single sign-on the master password only
unlocks the vault, in the browser, and nothing derived from it reaches the server. Because the switch is in the build,
no answer from the server can bring the form back.

**The published image is single sign-on only** (`VITE_SSO_ONLY` defaults to `true` in the `Dockerfile`): it is built for
PoliNetwork's server, where `SSO_ONLY=true`. For a server that signs in with the master password, build the image with
`--build-arg VITE_SSO_ONLY=false` (`compose.yaml`'s `web` profile does, for the development server). `pnpm build`
defaults to `false`.

Either way the build respects Vaultwarden's Content Security Policy: no inline scripts, no `eval`, fonts bundled. The
image sends a stricter subset of that policy, so a build that works there works under Vaultwarden too.

### Against a malicious server: which mode protects what

The client is built to keep the vault safe from a malicious or compromised Vaultwarden (see [AGENTS.md](AGENTS.md)).
That holds only when the server can't change the client's code, so the two modes differ:

- **Docker image, on its own host: the protected mode.** The image serves the client's files itself. The server's
  answers on the proxied paths share the client's origin, so the image strips what would let them act as that origin:
  service worker script fetches are refused (`Service-Worker: script` → 403); the server's `Content-Security-Policy`,
  `Service-Worker-Allowed`, `X-Content-Type-Options`, `X-Frame-Options`, `Clear-Site-Data`, `Strict-Transport-Security`
  and reporting headers (`NEL`, `Report-To`, `Reporting-Endpoints`) are removed; and every proxied answer gets
  `Content-Security-Policy: default-src 'none'; sandbox; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`
  and `X-Frame-Options: DENY`, so any HTML the server returns runs with no script, in an opaque origin. The client's
  own policy adds `worker-src 'none'`, loads scripts only from the client's own files (`/assets/`, `/theme-init.js`,
  `/sso-connector.js`: a file the server answers can't run as the client's script even if some bug let a page name
  it) and enforces Trusted Types with no policy allowed (`require-trusted-types-for 'script'; trusted-types 'none'`):
  nothing can turn a string into HTML or script. The server can't make the browser show its own sign-in dialog on the client's
  host (`WWW-Authenticate` is removed: what the user typed there, likely the master password, would go to the server),
  set or read cookies there (`Set-Cookie` removed, `Cookie` never forwarded), send the browser elsewhere (`Refresh`
  removed, and a redirect keeps only its path on this host, or is dropped when it isn't a plain path), preload
  anything (`Link`, `Alt-Svc`) or steer the image's nginx (`X-Accel-*` ignored). Both locations send
  `Origin-Agent-Cluster: ?1`. `pnpm test:image` (run by CI) starts the image in front of a fake server that sends every
  one of these headers and checks what comes out. Dropping `Clear-Site-Data` also keeps the server from wiping this device's
  [organization trust records](#organization-trust-on-each-device): the client would ask again rather than trust a
  key, but the pins that would show a swapped key would be gone. Run it on a host the Vaultwarden administrators don't control, ideally
  managed by other people.
- **Served by Vaultwarden (`WEB_VAULT_FOLDER`): no protection against a malicious server.** The server delivers the
  JavaScript itself and can replace it, so every defence in the client is moot there. Use it only when the server is
  trusted as much as the client.

Rules for whoever runs the ingress (Traefik, Cloudflare, another nginx) in front of the client's host:

- **Set HSTS there.** Neither the image nor Vaultwarden sends `Strict-Transport-Security`; the image is plain HTTP
  behind a TLS-terminating ingress. Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on the
  client's host (Cloudflare: SSL/TLS → Edge Certificates → HSTS), and preload it once stable.
- **Proxy the API only through the image.** If the ingress routes `/api`, `/identity`, `/icons`, `/notifications` or
  `/attachments` on the client's host to Vaultwarden directly, it must apply the same header rules as
  `docker/nginx/default.conf.template`, or the protection is gone. Don't add a second, laxer route to Vaultwarden on
  that host.
- **Pass the `Host` header through, and say the scheme.** The image names the client's script files with the host the
  browser asked for, so the ingress must forward `Host` unchanged, and send `X-Forwarded-Proto: https` for the scheme
  (Traefik does both by default). A rewritten `Host` blocks every script: the page stays blank, it never loosens the
  policy. Without `X-Forwarded-Proto` the sources say `http://`, which browsers still match on the `https://` page
  (Content Security Policy Level 3 allows the upgrade). A `Host` that isn't a plain host name and port gets `'self'`.

**Unlock only on the client's host.** Single sign-on goes through the server's own address and back (see below), so
a malicious server could end a genuine sign-in on a look-alike page of its own that asks for the master password. The
master password belongs only on the client's known host (`https://vault.example.org`): check the address bar before
unlocking. A password manager that fills it only on that origin does the checking for you.

### Single sign-on

Nothing to configure in the client: it asks the server whether single sign-on is on (`/identity/sso/prevalidate`)
and whether it is the only way in, and finds the server's canonical address (`DOMAIN`) in `/api/config`. Sign-in
starts with a full-page navigation to `{DOMAIN}/identity/connect/authorize` (Vaultwarden binds the flow to a cookie on
that origin) and Vaultwarden always ends it at `{DOMAIN}/sso-connector.html`, which `public/sso-connector.html` hands
to the app.

When the client is served from another host than `DOMAIN` (with `/api`, `/identity`, `/icons`, `/notifications` and
`/attachments` proxied to the same Vaultwarden), the ingress of `DOMAIN` must send the end of the flow back to it:

- requests to `{DOMAIN}/sso-connector.html` whose `state` parameter matches `_pnvault$` are redirected to
  `https://<client host>/sso-connector.html` with the same query. This client's states are 256 random bits in
  base64url followed by `_pnvault`; the stock web vault's states never end that way, so its sign-ins are untouched.
- With that rule in place, a copy of this client served by Vaultwarden on `DOMAIN` itself would have its sign-ins
  sent to the other host and refused there (the flow belongs to the tab that started it). Run one or the other.

The `state` is checked against the one stored for the tab before the code is exchanged, flows expire after 10 minutes,
and the PKCE verifier and state are deleted from sessionStorage as soon as the answer arrives.

**Hold single sign-on to your server's address.** The address in `/api/config` comes from the server, so a tampered
one could start the sign-in on a page of its own. Set `VAULT_SSO_ORIGIN` on the image to `DOMAIN`'s origin (for
example `-e VAULT_SSO_ORIGIN=https://vault.example.org`): the container writes it to `/client-config.json`, which nginx
serves itself (never proxied, so the server can't answer for it), and the client then refuses to start single sign-on
anywhere else. It is set when the container starts, not in the build, so no deployment's address is in this
repository or the public image. A value that isn't a bare `http(s)://host[:port]` stops the container, and so does an
unset one in an image built single sign-on only (the published one), unless `VAULT_SSO_ORIGIN_UNRESTRICTED=true` says
on purpose that single sign-on may go where the server says (development; the compose `web` profile sets it). Without
the file (development, a build served by Vaultwarden itself), the client goes where the server says; a file that
exists but can't be read stops single sign-on rather than dropping the restriction.

## Project layout

```
src/
  lib/crypto/    KDF, EncString, RSA and TOTP on Web Crypto
  lib/api/       Bitwarden client API calls and response types
  lib/session.ts sign-in (password and single sign-on), tokens, lock and unlock; keys stay in memory
  lib/sso.ts     single sign-on state, PKCE and the callback; lib/invite.ts organization invitation links
  lib/vault/     decrypting a sync into view models, filters and search; drafts, edit payloads and writes;
                 password and version history
  routes/        TanStack Router file routes: /login, /sso, /lock, /vault, /settings
  features/      pages: auth (sign-in, unlock), vault (list, item, item form, palette) and settings
  components/ui/ shared primitives
```

UI rules, tokens and components are in [docs/design.md](docs/design.md).

## License

[GNU General Public License v3.0](LICENSE).

The fingerprint wordlist (`src/lib/crypto/eff-large-wordlist.txt`) is the
[EFF large wordlist](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) by the Electronic
Frontier Foundation, words only, under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).

This project is not affiliated with Bitwarden, Inc. or the Vaultwarden project.
