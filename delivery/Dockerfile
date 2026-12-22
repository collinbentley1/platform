FROM --platform=$BUILDPLATFORM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS dependencies
WORKDIR /app
COPY package.json bun.lock bunfig.toml ./
RUN bun ci --no-env-file --ignore-scripts --registry=https://registry.npmjs.org

FROM dependencies AS build
COPY . .
RUN bun --no-env-file run verify:ci && mkdir -p /app/.local

FROM dependencies AS production-dependencies
ARG TARGETARCH
ARG TARGETOS
RUN if [ "$TARGETARCH" = "amd64" ]; then target_cpu=x64; else target_cpu="$TARGETARCH"; fi; rm -rf node_modules && bun ci --cpu="$target_cpu" --os="$TARGETOS" --production --no-env-file --ignore-scripts --registry=https://registry.npmjs.org

FROM oven/bun:1.5.0-distroless@sha256:68cb4fac8a13b70a8f4921ef471fef7978959debf5b7381210665a873b354df2
WORKDIR /app
ENV NODE_ENV=production PORT=8080
COPY --from=production-dependencies --chown=1000:1000 /app/node_modules ./node_modules
COPY --from=production-dependencies --chown=1000:1000 /app/package.json /app/bun.lock ./
COPY --from=build --chown=1000:1000 /app/dist ./dist
COPY --from=build --chown=1000:1000 /app/.local ./.local
USER 1000:1000
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/bun"]
CMD ["--no-env-file", "dist/server.js"]
