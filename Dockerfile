# Multi-stage build for Aegis Zero-Trust binaries
FROM golang:1.27-alpine AS builder

WORKDIR /src
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/aegis-gateway ./cmd/gateway && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/aegis-killswitch ./cmd/killswitch && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/aegis-cli ./cmd/cli

FROM alpine:3.25
LABEL org.opencontainers.image.source="https://github.com/Aryanshanu/aegis" \
      org.opencontainers.image.description="Aegis: the policy gate and kill switch for AI agents" \
      org.opencontainers.image.licenses="MIT"
RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -H -u 10001 aegis

WORKDIR /app
COPY --from=builder /out/aegis-gateway /usr/local/bin/aegis-gateway
COPY --from=builder /out/aegis-killswitch /usr/local/bin/aegis-killswitch
COPY --from=builder /out/aegis-cli /usr/local/bin/aegis-cli
COPY policies ./policies

RUN mkdir -p /app/forensics && chown -R aegis:aegis /app
USER aegis

EXPOSE 8080
ENTRYPOINT ["aegis-gateway"]
