# OpenBadger Install and First Run

## Prerequisites

- **Docker & Docker Compose** (recommended), or
- **Go 1.26+** for building from source.
- For ICMP scanning on Linux, grant `CAP_NET_RAW` (included in `deploy/compose/compose.yml`).

## Option 1: Docker Compose (Recommended)

```bash
cd openbadger
cp deploy/compose/openbadger.env.example deploy/compose/openbadger.env
```

Edit `deploy/compose/openbadger.env` and set:
- `OPENBADGER_SERVER_ADMIN_PASSWORD`
- `OPENBADGER_SERVER_ADMIN_SESSION_SECRET`
- `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY` (generate with `openssl rand -base64 32`)

Start OpenBadger:

```bash
make docker-up
```

Open `http://localhost:8080` and sign in with your configured admin credentials. Database migrations run automatically on startup and persist data in the `openbadger_data` Docker volume (`/var/lib/openbadger/openbadger.db`).

## Option 2: Run Single Binary Locally

```bash
cd openbadger
make build

export OPENBADGER_DATABASE_PATH=./data/openbadger.db
export OPENBADGER_SERVER_ADMIN_USERNAME=admin
export OPENBADGER_SERVER_ADMIN_PASSWORD=change-me
export OPENBADGER_SERVER_ADMIN_SESSION_SECRET=change-me-session-secret
export OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY=$(openssl rand -base64 32)

./bin/openbadger
```

## CLI Modes

- `openbadger` (or `openbadger server`): Applies pending SQLite migrations and starts the Web UI, HTTP API, cron scheduler, and in-process scan worker pool.
- `openbadger migrate`: Applies pending SQLite migrations and exits.
- `openbadger --version`: Prints version information.