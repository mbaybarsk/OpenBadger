# OpenBadger Install and First Run

## Prerequisites

- **Docker & Docker Compose** (recommended), or
- **Go 1.26+** if building from source (`CGO_ENABLED=0`, zero C compiler required).
- For **ICMP** discovery on Linux, OpenBadger needs `CAP_NET_RAW` (pre-configured in the official `Dockerfile` via `setcap cap_net_raw+ep` and in `deploy/compose/compose.yml` via `cap_add: [NET_RAW]`).
- For **L2 ARP** neighbor discovery and automatic local subnet detection inside Docker on Linux, use `network_mode: host`.

---

## Option 1: Docker Compose (Recommended)

```bash
cd openbadger
cp deploy/compose/openbadger.env.example deploy/compose/openbadger.env
```

Edit `deploy/compose/openbadger.env` and set strong, unique values for:

- `OPENBADGER_SERVER_ADMIN_USERNAME` (default: `admin`)
- `OPENBADGER_SERVER_ADMIN_PASSWORD`
- `OPENBADGER_SERVER_ADMIN_SESSION_SECRET` (at least 16+ random characters)
- `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY` (32-byte base64 key, generated with `openssl rand -base64 32`)

Start OpenBadger:

```bash
make docker-up
```

Key container details in `openbadger/deploy/compose/compose.yml` and `openbadger/deploy/container/Dockerfile`:

- **Non-root execution**: Runs as the unprivileged `openbadger` user with `cap_net_raw+ep` on `/usr/local/bin/openbadger` and `cap_add: [NET_RAW]` for raw IPv4 ICMP probes.
- **Persistent storage**: Embedded SQLite database is stored in the `openbadger_data` volume at `/var/lib/openbadger/openbadger.db` (WAL mode; migrations `0001`–`0009` apply automatically on startup).
- **Healthcheck**: Built-in `HEALTHCHECK` polls `http://127.0.0.1:8080/readyz` every 30 seconds to confirm the HTTP server and SQLite connection are ready.
- **Host networking for L2 ARP (Linux)**: On Linux hosts, uncomment `network_mode: host` (and comment out `ports:`) in `deploy/compose/compose.yml` if you want L2 ARP neighbor discovery and automatic local subnet detection across host network interfaces.

Open `http://localhost:8080` and sign in with your configured bootstrap admin credentials.

---

## Option 2: Run Single Binary Locally (or Build from Source)

```bash
cd openbadger
make build

export OPENBADGER_DATABASE_PATH=./data/openbadger.db
export OPENBADGER_SERVER_ADMIN_USERNAME=admin
export OPENBADGER_SERVER_ADMIN_PASSWORD=replace-with-strong-password
export OPENBADGER_SERVER_ADMIN_SESSION_SECRET=$(openssl rand -hex 32)
export OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY=$(openssl rand -base64 32)

./bin/openbadger
```

On Linux, if you run the binary as a non-root user and want ICMP scanning without `sudo`, grant `CAP_NET_RAW` to the binary:

```bash
sudo setcap cap_net_raw+ep ./bin/openbadger
```

On Windows, build with `make build-windows` (or `go build -o bin/openbadger.exe ./cmd/openbadger`) and run `.\bin\openbadger.exe`.

---

## CLI Modes

The single `openbadger` binary supports four modes:

| Command | Description |
| --- | --- |
| `openbadger` or `openbadger server` | Applies pending embedded SQLite migrations and starts the Web UI, HTTP API, `/mcp` Streamable HTTP endpoint, cron scheduler, and in-process scan worker pool. |
| `openbadger migrate` | Applies any pending embedded SQLite migrations against `OPENBADGER_DATABASE_PATH` and exits. |
| `openbadger mcp` | Runs the native MCP server over stdio — either proxying a remote `/mcp` endpoint (`--url`, `--token`) or reading a local SQLite database directly (`--database`, optional `--read-only`). See [docs/mcp.md](mcp.md). |
| `openbadger --version` | Prints the binary name and build version and exits. |

---

## First-Run Operational Notes

### Bootstrap Admin Password Lifecycle

`OPENBADGER_SERVER_ADMIN_USERNAME` and `OPENBADGER_SERVER_ADMIN_PASSWORD` are used to **bootstrap the initial local administrator account only when the `local_users` table is empty** (i.e., on a brand-new database).

Once the initial admin account exists in SQLite:

- Changing `OPENBADGER_SERVER_ADMIN_PASSWORD` in your environment file will **not** overwrite the stored bcrypt password hash in SQLite.
- To rotate the admin password, create additional local users, or enroll TOTP MFA + recovery codes, go to **Settings → SSO & Accounts** in the Web UI.
- At least one active local administrator account is preserved by default so you cannot accidentally lock yourself out.

### Reverse Proxy Configuration (HTTPS, SSO & Rate Limiting)

When deploying OpenBadger behind a TLS-terminating reverse proxy (such as Caddy, Nginx, or Traefik):

1. Set `OPENBADGER_SERVER_PUBLIC_URL` to your external URL (for example, `https://openbadger.example.com`). This is used to construct OIDC/SSO callback redirect URIs and to register your trusted origin for cross-origin CSRF protection.
2. Set `OPENBADGER_SERVER_TRUST_PROXY_HEADERS=true` **only** when OpenBadger is unreachable directly from untrusted clients and all traffic passes through your trusted reverse proxy. This allows OpenBadger to honor `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-For`, and `X-Real-IP` for secure cookies, HSTS headers, SSO redirect URLs, and accurate per-client login rate limiting.
3. Ensure your reverse proxy forwards `Host`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For` cleanly.

Example Caddy snippet:

```caddyfile
openbadger.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### SQLite Backup & Restore

OpenBadger runs SQLite in WAL mode (`openbadger.db`, plus active `-wal` and `-shm` sidecar files). Never copy a live `openbadger.db` file with `cp` while the server is writing.

#### Taking a Consistent Online Backup

Use either of the built-in `VACUUM INTO` snapshot endpoints (safe while discovery scans are running):

- **Web UI**: Go to **Settings → Security & Integrations → SQLite Database Backup** and click **Download SQLite Backup (.db)** (`/settings/backup/download`).
- **HTTP API** (requires an `admin`-scoped Bearer token):
  ```bash
  curl -fSL -H "Authorization: Bearer $OPENBADGER_ADMIN_TOKEN" \
    -o openbadger-backup-$(date +%F).db \
    http://127.0.0.1:8080/api/v1/admin/backup
  ```

> **Important**: Also back up your `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY` securely in a password manager or secret vault. Encrypted credential profiles, SSO client secrets, and notification secrets stored inside the SQLite database cannot be decrypted without the same key.

#### Restoring from a Backup

1. **Stop OpenBadger** (`make docker-down` or stop the `openbadger` service/process).
2. **Replace the database file** with your backup snapshot (`openbadger.db`).
3. **Remove any stale WAL/SHM files** next to the database (`openbadger.db-wal` and `openbadger.db-shm`) so SQLite does not attempt to replay old journal frames onto the restored file.
   ```bash
   # Example for a local deployment
   rm -f ./data/openbadger.db-wal ./data/openbadger.db-shm
   cp openbadger-backup-YYYY-MM-DD.db ./data/openbadger.db
   ```
   For Docker Compose, copy the backup into the `openbadger_data` volume (for example using a temporary Alpine container mounted on `openbadger_data:/var/lib/openbadger`) and remove `/var/lib/openbadger/openbadger.db-wal` and `/var/lib/openbadger/openbadger.db-shm` while the `openbadger` container is stopped.
4. **Ensure the same `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY`** is configured.
5. **Start OpenBadger** (`make docker-up` or `./bin/openbadger`) and verify `/readyz` returns `{"status":"ready"}`.

---

## First Scan Walkthrough

1. Sign in at `http://localhost:8080` and rotate the bootstrap admin password (and optionally enroll TOTP MFA) under **Settings → SSO & Accounts**.
2. Go to **Settings → Saved Targets** and click a detected local subnet chip or enter a target CIDR (with any exclusions).
3. Go to **Settings → Credentials** to add encrypted SNMPv2c/v3, SSH, WinRM, SMB, or Active Directory credential profiles (and enable **Auto-Badger** participation if desired).
4. Launch an **Auto-Badger** or protocol-specific scan from the dashboard or **Saved Targets**, or configure a recurring cron job under **Schedules**.
5. Inspect results in **Assets**, **IPAM**, **Topology**, **Events**, and **Reports**, or connect an AI assistant via [docs/mcp.md](mcp.md).
