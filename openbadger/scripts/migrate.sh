#!/usr/bin/env sh
set -eu

exec go run ./cmd/openbadger migrate
