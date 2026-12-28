# Ragnarøk client frontend — container image for the ARGUS stack.
#
# NOTE: we deliberately run `next start` against the full node_modules rather than
# Next's `output: "standalone"` bundle. With pnpm, the standalone file-tracing
# drops some transitive *runtime* deps (e.g. @swc/helpers), so `node server.js`
# crashes with MODULE_NOT_FOUND. Keeping the real node_modules + `next start` is
# deterministic. The backend URL is read at runtime (server-only), so it is NOT
# baked in; set BACKEND_URL / BACKEND_API_KEY on the running container.
ARG NODE_VERSION=22
ARG APP_PORT=3000

FROM node:${NODE_VERSION}-bookworm AS build
WORKDIR /app

# pnpm via corepack (project uses pnpm; pnpm-lock.yaml is the source of truth).
RUN corepack enable

COPY . .
RUN pnpm install --frozen-lockfile --prefer-offline || pnpm install --no-frozen-lockfile
RUN pnpm build

ARG APP_PORT
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=${APP_PORT}
ENV HOSTNAME=0.0.0.0

EXPOSE ${APP_PORT}

# The client app's own liveness endpoint (distinct from the backend's /api/v1/health).
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/api/status').then(r => r.ok ? process.exit(0) : process.exit(1)).catch(() => process.exit(1))"

CMD ["pnpm", "exec", "next", "start", "-H", "0.0.0.0", "-p", "3000"]
