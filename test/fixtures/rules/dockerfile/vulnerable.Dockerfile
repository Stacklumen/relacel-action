# syntax=docker/dockerfile:1.7
FROM node:20.11-bookworm AS build
# ruleid: relacel.dockerfile.hardcoded-credentials.secret-build-arg
ARG NPM_TOKEN
WORKDIR /src
# ruleid: relacel.dockerfile.hardcoded-credentials.copy-secret-file
COPY .npmrc ./
COPY package.json package-lock.json ./
RUN npm ci
# ruleid: relacel.dockerfile.iac-privileged.insecure-build-step
RUN --security=insecure npm run test:integration
RUN npm run build

# ruleid: relacel.dockerfile.iac-unpinned-image.base-image-unpinned, relacel.dockerfile.iac-healthcheck.missing-healthcheck
FROM ubuntu:latest
# ruleid: relacel.dockerfile.hardcoded-credentials.env-secret
ENV DB_PASSWORD=Pr0duction-Passw0rd
ENV NODE_ENV=production
# ruleid: relacel.dockerfile.tls-verification-disabled.insecure-download
RUN apt-get update && apt-get install -y curl ca-certificates && curl -fsSLk https://downloads.example.com/agent.tgz -o /opt/agent.tgz
# ruleid: relacel.dockerfile.code-injection.pipe-to-shell
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
# ruleid: relacel.dockerfile.code-injection.remote-add-unverified, relacel.dockerfile.iac-insecure-transport.plain-http-download
ADD http://downloads.example.com/tools.tgz /opt/tools/
# ruleid: relacel.dockerfile.code-injection.remote-add-unverified
ADD https://downloads.example.com/plugin.tgz /opt/plugins/
COPY --from=build /src/dist /app
# ruleid: relacel.dockerfile.iac-open-ingress.expose-admin-port
EXPOSE 8080 22
# ruleid: relacel.dockerfile.iac-root-user.user-root
USER root
CMD ["node", "/app/server.js"]
