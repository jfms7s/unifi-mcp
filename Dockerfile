# The build stage only compiles TypeScript to platform-independent JavaScript,
# so it runs natively on the builder. Under QEMU, its full `npm ci` (dev deps
# included) intermittently died with "qemu: uncaught target signal 4 (Illegal
# instruction)" and hung the arm64 build until the job was cancelled.
# The deps stage runs natively for the same reason, and the runtime stage only
# copies, so no `npm` runs under emulation. Installing production dependencies
# on the build platform is safe only because none of them is native or
# platform-specific and none has an install script: if one is ever added, the
# deps stage must move back to the target platform. The digest pins the
# multi-arch index (amd64 and arm64), not a single-platform manifest.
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
# Fails the build if a production dependency ever ships a native addon: this tree is installed on the
# build platform without install scripts and copied as is into every target platform's image.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force \
    && ! find node_modules -name '*.node' | grep -q .

FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
# Numeric, not `USER node`: a Kubernetes runAsNonRoot check can't resolve a
# user name to a uid. 1000:1000 is node:24-alpine's `node` user.
USER 1000:1000
EXPOSE 3000
ENV UNIFI_MCP_TRANSPORT=http
CMD ["node", "dist/index.js"]
