# PoliNetwork Vault

A web client for [Vaultwarden](https://github.com/dani-garcia/vaultwarden), restyled to match the rest of
PoliNetwork's tools. It talks to an unmodified Vaultwarden server through the Bitwarden client API, and is meant to
grow features on top of what the stock web vault offers.

## How it works

Vaultwarden stores only encrypted data. Everything a person sees in the vault is decrypted in their browser, from a key
derived from their master password, and the server never receives that password or the keys. This client follows the
same model:

- It is a static single-page app. There is no server-side rendering and no backend of its own: rendering on a server
  would mean handing it either plaintext or keys, and the server has neither.
- Keys are derived and items decrypted with the Web Crypto API (Argon2id through WebAssembly), following the Bitwarden
  protocol, so existing accounts, items and organizations work as they are.
- The build output can replace Vaultwarden's bundled web vault (`WEB_VAULT_FOLDER`), so the client is served from the
  same origin as the API and needs no CORS configuration.

## Status

Early development. See the open issues and pull requests for what is being worked on.

## License

[GNU General Public License v3.0](LICENSE).

This project is not affiliated with Bitwarden, Inc. or the Vaultwarden project.
