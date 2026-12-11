/**
 * Settings fixed when the client is built, which no answer from the server can change.
 *
 * `VITE_SSO_ONLY=true`: single sign-on is the only way in. The master password sign-in form, and the email code that
 * goes with it, are left out of the app: both send a hash of the master password derived with KDF settings the server
 * chooses before sign-in (`prelogin`), so a malicious server could ask for a cheap one and brute-force it. With single
 * sign-on the master password only unlocks the vault, locally, and nothing derived from it reaches the server.
 */
export const SSO_ONLY: boolean = import.meta.env.VITE_SSO_ONLY === "true"
