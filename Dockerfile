# Builds the client and serves it with nginx, which also proxies the Vaultwarden API so the client stays same-origin.
# The static build alone is in /usr/share/nginx/html, for serving it from Vaultwarden itself (WEB_VAULT_FOLDER).
# Base images are pinned by digest (Dependabot keeps them current): a tag can be moved to other contents.
FROM node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS builder
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=cache,id=pnpm,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY . .
# Single sign-on as the only way in, with no master password sign-in form for a server to bring back (see the README).
# The published image is built for PoliNetwork, which signs in only with single sign-on; build with
# `--build-arg VITE_SSO_ONLY=false` for a server that signs in with the master password.
ARG VITE_SSO_ONLY=true
# Every item written gets a key of its own: a server can't make this client write items without one (see the README).
ARG VITE_REQUIRE_ITEM_KEYS=true
RUN VITE_SSO_ONLY=${VITE_SSO_ONLY} VITE_REQUIRE_ITEM_KEYS=${VITE_REQUIRE_ITEM_KEYS} pnpm build
# What the runner's entrypoint needs to know about the build: single sign-on only requires VAULT_SSO_ORIGIN.
RUN mkdir -p /build-info && printf '%s\n' "${VITE_SSO_ONLY}" > /build-info/sso-only

FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6 AS runner
# Where the Vaultwarden server answers, without a trailing slash.
ENV VAULTWARDEN_UPSTREAM=http://vaultwarden:80
# The proxies whose X-Forwarded-For is believed (the ingress), so Vaultwarden sees each client's own address: the
# private ranges by default. Set it to the ingress's network (or empty, to trust none). See the README.
ENV TRUSTED_PROXY_CIDRS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7"
COPY --chmod=755 docker/entrypoint/15-real-ip.sh /docker-entrypoint.d/15-real-ip.sh
# The only origin single sign-on may start at, Vaultwarden's DOMAIN (e.g. https://vault.example.org). Set at run time,
# so no deployment's address is in the image. A single sign-on only build refuses to start without it, unless
# VAULT_SSO_ORIGIN_UNRESTRICTED=true (development: wherever the server says). See the README.
ENV VAULT_SSO_ORIGIN=""
COPY --from=builder /build-info/sso-only /etc/vault/sso-only
COPY --chmod=755 docker/entrypoint/16-client-config.sh /docker-entrypoint.d/16-client-config.sh
COPY docker/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY docker/nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 8080
