# syntax=docker/dockerfile:1.7

FROM node:22-alpine AS base
RUN apk add --no-cache openssl
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN corepack enable && corepack prepare pnpm@10.12.1 --activate
WORKDIR /app

FROM base AS build
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/
COPY apps/api/package.json apps/api/
RUN pnpm install --frozen-lockfile --filter @prisma-vault/shared --filter @prisma-vault/api

COPY packages/shared/tsconfig.json packages/shared/
COPY packages/shared/src packages/shared/src
COPY apps/api/tsconfig.json apps/api/tsconfig.build.json apps/api/
COPY apps/api/prisma apps/api/prisma
COPY apps/api/src apps/api/src
RUN pnpm --filter @prisma-vault/shared build && \
    pnpm --filter @prisma-vault/api exec prisma generate && \
    pnpm --filter @prisma-vault/api build

FROM node:22-alpine AS runtime
RUN apk add --no-cache openssl
ENV NODE_ENV=production
WORKDIR /app

RUN addgroup -S prisma && adduser -S prisma -G prisma
COPY --from=build --chown=prisma:prisma /app/package.json /app/pnpm-lock.yaml /app/pnpm-workspace.yaml ./
COPY --from=build --chown=prisma:prisma /app/node_modules ./node_modules
COPY --from=build --chown=prisma:prisma /app/packages/shared/package.json /app/packages/shared/
COPY --from=build --chown=prisma:prisma /app/packages/shared/dist /app/packages/shared/dist
COPY --from=build --chown=prisma:prisma /app/packages/shared/node_modules /app/packages/shared/node_modules
COPY --from=build --chown=prisma:prisma /app/apps/api/package.json /app/apps/api/
COPY --from=build --chown=prisma:prisma /app/apps/api/dist /app/apps/api/dist
COPY --from=build --chown=prisma:prisma /app/apps/api/prisma /app/apps/api/prisma
COPY --from=build --chown=prisma:prisma /app/apps/api/node_modules /app/apps/api/node_modules

USER prisma
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:4000/api/v1/health/live').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "apps/api/dist/server.js"]
