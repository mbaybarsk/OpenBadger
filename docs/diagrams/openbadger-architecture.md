# OpenBadger High-Level Architecture

```mermaid
flowchart LR
    subgraph clients["Users, Automation & AI"]
        browser["Admin / Viewer Browser<br/>Local Auth + TOTP MFA / OIDC SSO"]
        integrations["Automation & Monitoring<br/>Prometheus / Ansible / NetBox / Webhooks"]
        ai["AI Assistants (MCP)<br/>Claude / Codex / Antigravity"]
    end

    subgraph monolith["OpenBadger Single-Binary Monolith (Go, CGO_ENABLED=0)"]
        web["Web UI & HTTP API<br/>/api/v1/*, /ipam, /topology, /reports, /metrics, /readyz"]
        mcp["Native MCP Server<br/>/mcp (Streamable HTTP) &amp; openbadger mcp (stdio)"]
        scheduler["Cron Scheduler, Retention &amp; Alerts<br/>Webhook / Slack / Discord / Teams / SMTP"]
        worker["In-Process Scan Worker Pool<br/>Auto-Badger, ICMP, ARP/DNS, Fingerprint,<br/>SNMP v2c/v3, SSH, WinRM, SMB, AD LDAP/LDAPS"]
        correlator["Observation &amp; Correlation Engine<br/>Strong / Medium / Weak Identifiers"]
        db[("Embedded SQLite<br/>modernc.org/sqlite (WAL mode)<br/>Encrypted Secrets (AES-GCM)")]

        web --> db
        mcp --> db
        scheduler --> db
        worker --> correlator
        correlator --> db
        correlator --> scheduler
    end

    subgraph network["Local Network &amp; Logical Sites / VLANs"]
        hosts["Servers &amp; Workstations<br/>Linux (SSH) / Windows (WinRM, SMB) / AD"]
        netdev["Network Infrastructure<br/>Switches, Routers, APs, Printers (SNMP, LLDP/CDP)"]
        other["Local Subnets &amp; Services<br/>ICMP, L2 ARP/DNS, TCP/HTTP/TLS"]
    end

    browser -->|HTTPS / Session Cookie| web
    integrations -->|Bearer Token / Exports| web
    ai -->|Streamable HTTP or stdio| mcp

    worker -->|Active Agentless Scans| hosts
    worker -->|Active Agentless Scans| netdev
    worker -->|Active Agentless Scans| other
```
