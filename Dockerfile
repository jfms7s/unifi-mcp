# Build and deps stages run on $BUILDPLATFORM so no npm runs under QEMU; production deps must stay free of native addons and install scripts.
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS deps
WORKDIR /app
COPY package*.json ./
# Fails the build if a production dependency ships a native addon.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
    && ! find node_modules -name '*.node' | grep -q .

FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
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
