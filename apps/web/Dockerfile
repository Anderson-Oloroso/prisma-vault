# syntax=docker/dockerfile:1.7

FROM node:22-alpine AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN corepack enable && corepack prepare pnpm@10.12.1 --activate
WORKDIR /app

FROM base AS build
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/crypto/package.json packages/crypto/
COPY apps/web/package.json apps/web/
RUN pnpm install --frozen-lockfile --filter @prisma-vault/shared --filter @prisma-vault/crypto --filter @prisma-vault/web

COPY packages/shared packages/shared
COPY packages/crypto packages/crypto
COPY apps/web apps/web
RUN pnpm --filter @prisma-vault/shared build && \
    pnpm --filter @prisma-vault/crypto build && \
    pnpm --filter @prisma-vault/web build

FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime
COPY --chown=nginx:nginx infra/docker/nginx.web.conf /etc/nginx/conf.d/default.conf
COPY --from=build --chown=nginx:nginx /app/apps/web/dist /usr/share/nginx/html

USER nginx
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget --spider -q http://127.0.0.1:8080/ || exit 1
