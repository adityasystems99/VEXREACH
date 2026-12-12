# relay-web: production Next.js image (multi-stage, standalone output, non-root).
#
# Build (from this directory):
#   docker build -t relay-web:local .
# Run:
#   docker run --rm -p 127.0.0.1:3001:3001 \
#     -e RELAY_PROMETHEUS_URL=http://<prometheus-host>:9090 relay-web:local
#
# Server-only runtime configuration is read per request from the container
# environment and never reaches the browser bundle. NEXT_PUBLIC_* values are
# inlined into the browser bundle at build time, so they are build args and must
# never carry secrets.
ARG NODE_IMAGE=node:24-alpine

FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# Exact lockfile install; dev dependencies are needed only to build.
RUN npm ci --no-audit --no-fund

FROM ${NODE_IMAGE} AS build
WORKDIR /app
ARG NEXT_PUBLIC_PROTOCOL_NAME=
ARG NEXT_PUBLIC_PROTOCOL_CODENAME=
ARG NEXT_PUBLIC_PROTOCOL_REPO_URL=
ARG NEXT_PUBLIC_RELAY_API_BASE_URL=
ENV NEXT_TELEMETRY_DISABLED=1 \
    NEXT_OUTPUT=standalone \
    NEXT_PUBLIC_PROTOCOL_NAME=${NEXT_PUBLIC_PROTOCOL_NAME} \
    NEXT_PUBLIC_PROTOCOL_CODENAME=${NEXT_PUBLIC_PROTOCOL_CODENAME} \
    NEXT_PUBLIC_PROTOCOL_REPO_URL=${NEXT_PUBLIC_PROTOCOL_REPO_URL} \
    NEXT_PUBLIC_RELAY_API_BASE_URL=${NEXT_PUBLIC_RELAY_API_BASE_URL}
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3001
# Application files stay root-owned and read-only to the runtime user. The
# standalone output carries only the traced production dependencies; no
# devDependencies, sources or package manager caches are copied.
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
RUN addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app \
    && mkdir -p /app/.next/cache && chown 10001:10001 /app/.next/cache
USER 10001:10001
EXPOSE 3001
# Liveness of this web server only (the landing page is statically prerendered);
# backend availability is reported by the app's own API routes, not here.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+process.env.PORT+'/',{signal:AbortSignal.timeout(4000)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "server.js"]
