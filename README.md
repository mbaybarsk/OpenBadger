<p align="center">
  <img src="Logo.png" alt="OpenBadger" width="200"/>
</p>

# OpenBadger

OpenBadger is a free, open-source, single-binary, agentless local network scanner that helps small businesses discover devices, build hardware inventories, and comply with security frameworks—with the relentless attitude of a badger that simply doesn't give up until every little device is discovered.

## Highlights

- **Single-binary monolith**: Web UI, HTTP API, cron scheduler, active scan worker pool, and correlation engine run in one static Go binary (`CGO_ENABLED=0`).
- **Zero external database**: Backed by embedded SQLite (`modernc.org/sqlite`) in WAL mode with automatic schema migrations on startup.
- **Active agentless discovery**: Discovers and inventories devices via **ICMP**, **SNMP (v2c/v3)**, **SSH**, and **WinRM**.
- **Evidence-based asset correlation**: Normalizes protocol observations and correlates them into durable assets using strong, medium, and weak identifiers.
- **Optional logical sites/groups**: Organize local subnets and VLANs cleanly without remote-collector complexity.

## Quick Start

```bash
cd openbadger
cp deploy/compose/openbadger.env.example deploy/compose/openbadger.env
# Edit openbadger.env with your own admin password, session secret, and encryption key
make docker-up
```

Or run locally:

```bash
cd openbadger
export OPENBADGER_DATABASE_PATH=./data/openbadger.db
export OPENBADGER_SERVER_ADMIN_USERNAME=admin
export OPENBADGER_SERVER_ADMIN_PASSWORD=change-me
export OPENBADGER_SERVER_ADMIN_SESSION_SECRET=change-me-session-secret
export OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY=$(openssl rand -base64 32)
make run
```

See [docs/architecture.md](docs/architecture.md) and [docs/install-and-first-run.md](docs/install-and-first-run.md) for details.
