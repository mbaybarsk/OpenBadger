.PHONY: build build-windows test vet lint tidy migrate run install docker-build docker-up docker-down docker-logs

BINARY := bin/openbadger
WINDOWS_BINARY := bin/openbadger-windows-amd64.exe
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/mbaybarsk/openbadger/internal/version.Version=$(VERSION)
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DOCKER_COMPOSE ?= docker compose
COMPOSE_FILE := deploy/compose/compose.yml

build:
	mkdir -p $(dir $(BINARY))
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/openbadger

build-windows:
	mkdir -p $(dir $(WINDOWS_BINARY))
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(WINDOWS_BINARY) ./cmd/openbadger

test:
	go test ./...

vet:
	go vet ./...

lint:
	golangci-lint run

tidy:
	go mod tidy

migrate: build
	./$(BINARY) migrate

run: build
	./$(BINARY) server

install: build
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 "$(BINARY)" "$(DESTDIR)$(BINDIR)/openbadger"

docker-build:
	$(DOCKER_COMPOSE) -f $(COMPOSE_FILE) build

docker-up:
	$(DOCKER_COMPOSE) -f $(COMPOSE_FILE) up -d --build

docker-down:
	$(DOCKER_COMPOSE) -f $(COMPOSE_FILE) down

docker-logs:
	$(DOCKER_COMPOSE) -f $(COMPOSE_FILE) logs -f openbadger
