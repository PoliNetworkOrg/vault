#!/bin/sh
# Runs at container start. Writes /etc/nginx/client-config.json, the client's run-time settings
# (src/lib/runtime-config.ts), from the environment. nginx serves it at /client-config.json itself, never from the
# Vaultwarden server, so the server can't supply or change it.
#
# VAULT_SSO_ORIGIN: the only origin single sign-on may start at (Vaultwarden's DOMAIN, e.g. https://vault.example.org).
# Empty: wherever the server's /api/config says. An image built single sign-on only (/etc/vault/sso-only, the
# published one) refuses to start without it, unless VAULT_SSO_ORIGIN_UNRESTRICTED=true says so on purpose
# (development): there single sign-on is the only way in, so a missing restriction is a missing protection.
set -eu

origin="${VAULT_SSO_ORIGIN-}"
origin="${origin%/}"
if [ -z "$origin" ] && [ "$(cat /etc/vault/sso-only 2>/dev/null || true)" = true ] &&
    [ "${VAULT_SSO_ORIGIN_UNRESTRICTED-}" != true ]; then
    echo "$0: VAULT_SSO_ORIGIN is required: set it to Vaultwarden's DOMAIN (e.g. https://vault.example.org)," \
        "or VAULT_SSO_ORIGIN_UNRESTRICTED=true to let single sign-on start wherever the server says" >&2
    exit 1
fi
fail() {
    echo "$0: VAULT_SSO_ORIGIN: not an origin (https://host or https://host:port): $origin" >&2
    exit 1
}
if [ -n "$origin" ]; then
    # Nothing but what an origin holds (no quote, space or newline can reach the JSON), then its exact shape.
    case "$origin" in
        *[!A-Za-z0-9.:/-]*) fail ;;
    esac
    printf '%s' "$origin" | grep -Eq '^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$' || fail
    printf '{"ssoOrigin":"%s"}\n' "$origin" > /etc/nginx/client-config.json
else
    printf '{}\n' > /etc/nginx/client-config.json
fi
