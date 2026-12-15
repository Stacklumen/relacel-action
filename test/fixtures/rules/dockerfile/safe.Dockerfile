# syntax=docker/dockerfile:1.7
FROM node:20.11-bookworm AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
RUN npm run build

FROM gcr.io/distroless/nodejs20-debian12@sha256:4f1c3a0d2b9e8f7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b AS runtime-base

FROM node:20.11-bookworm-slim
ARG APP_VERSION=1.4.2
ENV NODE_ENV=production
ENV DB_PASSWORD_FILE=/run/secrets/db_password
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -fsSL https://downloads.example.com/agent.tgz -o /opt/agent.tgz \
    && echo "4f1c3a0d2b9e8f7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b  /opt/agent.tgz" | sha256sum -c - \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:4f1c3a0d2b9e8f7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b https://downloads.example.com/plugin.tgz /opt/plugins/
COPY --from=build /src/dist /app
EXPOSE 8080
RUN useradd --system --uid 10001 app
USER root
RUN chown -R app /app
USER 10001
HEALTHCHECK --interval=30s --timeout=3s CMD curl -fsS http://localhost:8080/healthz || exit 1
CMD ["node", "/app/server.js"]
