# syntax=docker/dockerfile:1
FROM oven/bun:1-slim AS base
WORKDIR /app

# Install production dependencies first for optimal layer caching
FROM base AS deps
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

# Final lean runtime image
FROM base AS runner
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV WATCH_DB_PATH=/data/watch-leases.sqlite

# Ensure persistent volume mount directory exists (works even before volume is attached)
RUN mkdir -p /data /app/data

COPY --from=deps /app/node_modules ./node_modules
COPY package.json tsconfig.json ./
COPY src ./src
COPY scripts/serve.ts ./scripts/serve.ts

EXPOSE 4020

# Railway injects PORT automatically; scripts/serve.ts binds 0.0.0.0:$PORT cleanly
CMD ["bun", "scripts/serve.ts"]
