# Ragnarøk client frontend — self-contained Next.js standalone image wired to the
# ARGUS backend. The backend URL is read at runtime (server-only), so it is NOT
# baked in; set BACKEND_URL / BACKEND_API_KEY on the running container.
ARG NODE_VERSION=22
ARG APP_PORT=3000

FROM node:${NODE_VERSION}-bookworm AS builder
WORKDIR /app

# pnpm via corepack (project uses pnpm; pnpm-lock.yaml is the source of truth).
RUN corepack enable

COPY package.json pnpm-lock.yaml* pnpm-workspace.yaml* ./
RUN pnpm install --frozen-lockfile --prefer-offline || pnpm install --no-frozen-lockfile

COPY . .
RUN pnpm build

FROM node:${NODE_VERSION}-bookworm-slim AS runner
WORKDIR /app

ARG APP_PORT
ENV NODE_ENV=production
ENV PORT=${APP_PORT}
ENV HOSTNAME="0.0.0.0"

RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 nextjs

COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs

EXPOSE ${APP_PORT}

# The client app's own liveness endpoint (distinct from the backend's /api/v1/health).
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://localhost:'+process.env.PORT+'/api/status').then(r => r.ok ? process.exit(0) : process.exit(1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
