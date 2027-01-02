FROM golang:1.26-alpine AS builder

ARG VERSION=dev

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/mbaybarsk/openbadger/internal/version.Version=${VERSION}" \
    -o /out/openbadger ./cmd/openbadger

FROM alpine:3.22

RUN apk add --no-cache ca-certificates tzdata libcap && \
    addgroup -S openbadger && \
    adduser -S -G openbadger openbadger && \
    mkdir -p /app /var/lib/openbadger && \
    chown -R openbadger:openbadger /app /var/lib/openbadger

WORKDIR /app

COPY --from=builder /out/openbadger /usr/local/bin/openbadger

RUN setcap cap_net_raw+ep /usr/local/bin/openbadger && \
    apk del libcap

USER openbadger

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/readyz >/dev/null || exit 1

ENTRYPOINT ["openbadger"]
CMD ["server"]
