#!/bin/sh
# Runs at container start, before the nginx image's envsubst (20-…). Writes /etc/nginx/conf.d/real-ip.conf: the
# client's address for Vaultwarden comes from X-Forwarded-For, but only through proxies in TRUSTED_PROXY_CIDRS (the
# ingress), so a client can't choose the address its login attempts are counted under. Separate ranges with spaces
# or commas. Empty or unset, the default, trusts no proxy (Vaultwarden then sees the ingress's address): a deployment
# names its ingress's network, never a whole private range any peer on the network could connect from.
set -eu

ranges=$(printf '%s' "${TRUSTED_PROXY_CIDRS-}" | tr ',' ' ')
out=/etc/nginx/conf.d/real-ip.conf

config="# Generated at start from TRUSTED_PROXY_CIDRS (docker/entrypoint/15-real-ip.sh)."
for range in $ranges; do
    # Only what an address or a range can contain: nothing that could end the directive or start another.
    case "$range" in
        *[!0-9A-Fa-f:./]*)
            echo "$0: TRUSTED_PROXY_CIDRS: not an address range: $range" >&2
            exit 1
            ;;
    esac
    # A /0 trusts every address (0.0.0.0/0, ::/0): any client could then choose its own, and its rate limit.
    case "$range" in
        */*)
            case "${range##*/}" in
                *[!0]* | "") ;;
                *)
                    echo "$0: TRUSTED_PROXY_CIDRS: $range trusts every address; name the ingress's network" >&2
                    exit 1
                    ;;
            esac
            ;;
    esac
    config="$config
set_real_ip_from $range;"
done
if [ -n "$ranges" ]; then
    config="$config
real_ip_header X-Forwarded-For;
real_ip_recursive on;"
fi
printf '%s\n' "$config" > "$out"
