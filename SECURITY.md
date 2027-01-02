# Security Policy

## Supported Versions

Security fixes are provided for the latest minor/patch release on the active release line:

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, report vulnerabilities responsibly using **GitHub Private Vulnerability Reporting** (Security tab → **Report a vulnerability** on the repository).

When submitting a report, please include as much of the following as possible:

- Affected OpenBadger version (`openbadger --version`) and deployment mode (Docker, Linux binary, Windows binary, MCP stdio/HTTP)
- Clear description of the vulnerability and potential impact
- Step-by-step reproduction instructions or a minimal proof of concept
- Any suggested mitigations or fixes, if known

We aim to acknowledge reports within **5 business days** and will coordinate remediation and disclosure timing with the reporter once the issue is confirmed and patched.

## Deployment Security Best Practices

OpenBadger handles sensitive network inventory data and active discovery credentials. Follow these practices in production deployments:

1. **Generate strong, unique secrets before first start**:
   - Generate a unique 32-byte base64 `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY` (`openssl rand -base64 32`) and back it up securely outside the database volume.
   - Generate a strong random `OPENBADGER_SERVER_ADMIN_SESSION_SECRET` (at least 32 random bytes).
   - Set a strong initial `OPENBADGER_SERVER_ADMIN_PASSWORD` and rotate it (and enroll **TOTP MFA**) under **Settings → SSO & Accounts** after first login.
2. **Terminate TLS via a trusted reverse proxy**:
   - Always serve OpenBadger over HTTPS in production behind a reverse proxy (Caddy, Nginx, Traefik) and restrict direct network access to port `8080`.
   - Set `OPENBADGER_SERVER_PUBLIC_URL=https://your-host` and enable `OPENBADGER_SERVER_TRUST_PROXY_HEADERS=true` **only** when clients cannot bypass the reverse proxy.
3. **Apply least privilege to credentials and API tokens**:
   - Use dedicated read-only discovery accounts for SNMPv3, SSH, WinRM, SMB, and Active Directory LDAP/LDAPS rather than domain/root superuser accounts wherever possible.
   - Prefer HTTPS (`5986`) for WinRM and LDAPS (`636`) for Active Directory.
   - Issue `read` or `metrics` API tokens for integrations and AI MCP assistants whenever write/scan permissions are not needed, and set token expiration dates.
4. **Keep debug and public metrics disabled unless required**:
   - Leave `OPENBADGER_SERVER_DEBUG_ENDPOINTS=false` and `OPENBADGER_SERVER_METRICS_PUBLIC=false` in production.
5. **Protect SQLite backups**:
   - Database backups contain inventory records and AES-GCM encrypted credential ciphertexts; store backups encrypted with restricted access and separate from `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY`.
6. **Run with minimal OS privileges**:
   - Keep the container running as the non-root `openbadger` user with only `CAP_NET_RAW` (required for raw ICMP echo probes) rather than `privileged: true` or root.
