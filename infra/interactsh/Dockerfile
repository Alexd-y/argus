# syntax=docker/dockerfile:1
# E2d (PLAN 2026-12-22 §8.6): self-hosted interactsh OAST server.
#
# projectdiscovery publishes NO Docker image — build from source at a pinned
# upstream tag. The binary is pure Go (CGO disabled) so the runtime stage is
# a static scratch image (~15 MB, no shell, no package manager).
#
# TLS: the service runs with -skip-acme and serves the self-signed pair from
# gen-tls.sh (mounted read-only at /etc/interactsh).
ARG INTERACTSH_VERSION=v1.4.1
FROM golang:1.26-alpine AS build
ARG INTERACTSH_VERSION
RUN apk add --no-cache git \
    && git clone --depth 1 --branch "${INTERACTSH_VERSION}" \
        https://github.com/projectdiscovery/interactsh /src
WORKDIR /src
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /interactsh ./cmd/interactsh-server

FROM scratch
COPY --from=build /interactsh /interactsh
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# 80 = HTTP (register/poll API + http:// payload callbacks), 443 = HTTPS
# (https:// callbacks), 53 = DNS interaction listener. All internal to the
# compose networks (backend + argus_oast); no host ports are published.
EXPOSE 80 443 53 53/udp
ENTRYPOINT ["/interactsh"]