# syntax=docker/dockerfile:1
FROM node:22-alpine AS base
RUN npm install -g pnpm@12.25.1 --no-fund --no-audit
WORKDIR /app
COPY package.json pnpm-lock.yaml ./

FROM base AS build
# esbuild (via tsx, dev only) needs no install script for `tsc`.
RUN pnpm install --frozen-lockfile --config.strict-dep-builds=false
COPY tsconfig.json ./
COPY src ./src
COPY test ./test
RUN pnpm build

FROM base AS deps
RUN pnpm install --frozen-lockfile --prod

FROM node:22-alpine
# The runtime needs only `node`. The bundled npm/corepack/yarn carry their own dependency trees
# (e.g. an old cross-spawn flagged by the builder's image scan), so they are removed.
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
# PORT is left to the platform (Be My Agent Builder default 8000; the server falls back to 8000).
ENV NODE_ENV=production HOST=0.0.0.0
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist/src ./dist/src
COPY package.json ./
USER node
EXPOSE 8000
CMD ["node", "dist/src/server.js"]
