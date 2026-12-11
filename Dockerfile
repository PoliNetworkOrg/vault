# Builds the client and serves it with nginx, which also proxies the Vaultwarden API so the client stays same-origin.
# The static build alone is in /usr/share/nginx/html, for serving it from Vaultwarden itself (WEB_VAULT_FOLDER).
FROM node:24-slim AS builder
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN --mount=type=cache,id=pnpm,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY . .
# Single sign-on as the only way in, with no master password sign-in form for a server to bring back (see the README).
# The published image is built for PoliNetwork, which signs in only with single sign-on; build with
# `--build-arg VITE_SSO_ONLY=false` for a server that signs in with the master password.
ARG VITE_SSO_ONLY=true
RUN VITE_SSO_ONLY=${VITE_SSO_ONLY} pnpm build

FROM nginxinc/nginx-unprivileged:1.29-alpine AS runner
# Where the Vaultwarden server answers, without a trailing slash.
ENV VAULTWARDEN_UPSTREAM=http://vaultwarden:80
COPY docker/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY docker/nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 8080
