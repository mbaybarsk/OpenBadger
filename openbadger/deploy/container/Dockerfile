FROM golang:1.26-alpine AS builder

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/openbadger ./cmd/openbadger

FROM alpine:3.22

RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S openbadger && \
    adduser -S -G openbadger openbadger && \
    mkdir -p /app /var/lib/openbadger && \
    chown -R openbadger:openbadger /app /var/lib/openbadger

WORKDIR /app

COPY --from=builder /out/openbadger /usr/local/bin/openbadger

USER openbadger

EXPOSE 8080

ENTRYPOINT ["openbadger"]
CMD ["server"]
