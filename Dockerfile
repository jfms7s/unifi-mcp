# Build and deps stages run on $BUILDPLATFORM so no npm runs under QEMU; production deps must stay free of native addons and install scripts.
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS deps
WORKDIR /app
COPY package*.json ./
# Fails the build if a production dependency ships a native addon.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
    && ! find node_modules -name '*.node' | grep -q .

FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
# Numeric uid: a Kubernetes runAsNonRoot check can't resolve `node`.
USER 1000:1000
EXPOSE 3000
ENV UNIFI_MCP_TRANSPORT=http
CMD ["node", "dist/index.js"]
