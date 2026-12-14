# SPDX-License-Identifier: AGPL-3.0-only
# Multi-stage Dockerfile building DuckDuck's single static Go binary + Hermès-orange React SPA.

# Stage 1: Build React + TypeScript SPA
FROM node:24-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: Build Go single binary (AGPL-3.0-only core + Apache-2.0 sdk)
FROM golang:1.26-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
COPY sdk/ ./sdk/
COPY clients/ ./clients/
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY spec/ ./spec/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/duckduck ./cmd/duckduck

# Stage 3: Minimal non-root runtime image (read-only rootfs ready)
FROM alpine:3.21
RUN addgroup -g 10001 -S duckduck && adduser -u 10001 -S -G duckduck duckduck \
 && apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /out/duckduck /usr/local/bin/duckduck
COPY --from=web-builder /src/web/dist /app/web/dist
COPY spec/registries /app/spec/registries
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/duckduck"]
CMD ["up", "--listen", "0.0.0.0:8080", "--data-dir", "/var/lib/duckduck", "--static-dir", "/app/web/dist"]
