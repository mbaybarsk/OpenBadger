# OpenBadger Architecture

## 1. Overview

OpenBadger is a **single-binary, zero-CGO Go monolith** designed for agentless active discovery and hardware inventory on a local network.

All subsystems run in one process backed by an embedded **SQLite** database:

- **Web UI & HTTP API**: Admin login, overview dashboard, jobs, schedules, assets, asset detail, and CSV export.
- **Scheduler**: Evaluates cron schedules, enqueues scan jobs, and enforces observation retention.
- **In-Process Scan Worker Pool**: Claims queued jobs and executes active protocol scans directly (**ICMP**, **SNMP**, **SSH**, **WinRM**).
- **Observation & Correlation Engine**: Stores normalized observations and correlates them into assets and sightings.
- **Embedded SQLite**: Single-file storage in WAL mode with automatic embedded migrations on startup.

## 2. High-Level Flow

```text
+---------------------------------------------------------------+
|                      OpenBadger Monolith                      |
|---------------------------------------------------------------|
|  Web UI & HTTP API  |  Cron Scheduler  |  Scan Worker Pool    |
|                     |                  |  (ICMP/SNMP/SSH/WinRM)|
|---------------------------------------------------------------|
|              Observation & Correlation Engine                 |
|---------------------------------------------------------------|
|             Embedded SQLite (WAL mode, 1 file)                |
+---------------------------------------------------------------+
```

## 3. Core Concepts

- **Site (Optional Logical Group)**: A lightweight label (pre-seeded with `default`) used to group local subnets, VLANs, floors, or buildings.
- **Target Range**: CIDR range with optional exclusions.
- **Credential Profile**: Encrypted-at-rest protocol credentials for SNMPv2c/v3, SSH, or WinRM.
- **Scan Profile**: Protocol capability (`icmp`, `snmp`, `ssh`, `winrm`), timeout, retry count, concurrency, rate limit, and optional credential profile.
- **Schedule**: Recurring cron rule linking a target range and a scan profile.
- **Job**: Queued unit of scan work claimed and executed in-process by the worker pool.
- **Observation**: Immutable normalized evidence emitted by a protocol scanner.
- **Asset & Sightings**: Correlated representation of a device built from strong (serial number, BIOS/system UUID, SNMP engine ID, SSH host key fingerprint), medium (MAC, hostname), and weak (IP) identifiers.

## 4. Supported Active Protocols

- **ICMP**: IPv4 echo liveness checks (requires `CAP_NET_RAW` / root on Linux).
- **SNMP (v2c / v3)**: System metadata, interfaces, ARP, and bridge/FDB tables.
- **SSH**: Linux/Unix host inventory (hostname, FQDN, OS, kernel, architecture, host key fingerprint, machine ID) via password or private key auth.
- **WinRM**: Windows host inventory (hostname, domain, OS, manufacturer, model, serial number, BIOS/system UUID, network addresses) via HTTPS (or explicitly allowed HTTP).

## 5. Security & Persistence

- Credentials are encrypted at rest with AES-GCM (`OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY`) and redacted in API responses.
- SQLite runs with `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, and `PRAGMA busy_timeout = 5000`.
- Builds statically with `CGO_ENABLED=0` and ships as a single container with one persistent volume for the SQLite database.
