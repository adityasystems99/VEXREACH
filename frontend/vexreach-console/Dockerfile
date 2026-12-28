# vexreach-console: production Next.js image (multi-stage, standalone output, non-root).
#
# Build (from this directory):
#   docker build -t vexreach-console:local .
# Run:
#   docker run --rm -p 127.0.0.1:3002:3000 \
#     -e VEXREACH_API_BASE_URL=http://<api-host>:8000 -e VEXREACH_API_TOKEN=<viewer token> \
#     vexreach-console:local
#
# All configuration is server-side runtime environment, read per request; nothing
# is inlined into the browser bundle, so the image carries no backend URL or token.
ARG NODE_IMAGE=node:24-alpine

FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# Exact lockfile install; dev dependencies are needed only to build.
RUN npm ci --no-audit --no-fund

FROM ${NODE_IMAGE} AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1 \
    NEXT_OUTPUT=standalone
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# Unit tests (node:test, no extra dependencies) gate the image, so CI's image build runs them.
RUN npm test && npm run build

FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
# Application files stay root-owned and read-only to the runtime user.
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
COPY --from=build /app/public ./public
RUN addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app \
    && mkdir -p /app/.next/cache && chown 10001:10001 /app/.next/cache
USER 10001:10001
EXPOSE 3000
# Liveness of this web server only (/livez never touches the backend); backend
# status is shown on the console's overview page.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+process.env.PORT+'/livez',{signal:AbortSignal.timeout(4000)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "server.js"]
