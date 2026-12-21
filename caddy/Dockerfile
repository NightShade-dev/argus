# Caddy собирается здесь, а не берётся готовым: официальный образ выходит реже, чем
# исправления Go и зависимостей (2.11.9 на 2026-12-22 — 22 HIGH/CRITICAL в trivy).
# Обновление: cd caddy && go get github.com/caddyserver/caddy/v2@latest && go mod tidy.
# Базовые образы пришпилены по digest (см. collector/Dockerfile — как обновлять).
ARG REGISTRY=docker.io
FROM ${REGISTRY}/library/golang:1.26.12@sha256:52edb89cb5abbbf414688a978cbeda6092857274330dcc81ffb7fa02d2f4c555 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /caddy .

# busybox, а не distroless: entrypoint.sh нужны sh, awk, tr, cut, grep.
FROM ${REGISTRY}/library/busybox:1.37-musl@sha256:fc6dddc4c44b1bfe37f41cae8e67d1693828e8f42a91862816d7953e2c9d3f23
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /caddy /usr/bin/caddy
# Как в официальном образе: CA и сертификаты — в /data, autosave.json — в /config.
ENV XDG_CONFIG_HOME=/config XDG_DATA_HOME=/data
EXPOSE 8443 8089 8445
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
