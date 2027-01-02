# OpenBadger Observation and Scan Flow

```mermaid
sequenceDiagram
    autonumber

    participant User as Admin / AI Client (UI, API, MCP)
    participant Server as Web UI / API / MCP
    participant Scheduler as Cron Scheduler & Retention
    participant Worker as In-Process Scan Worker Pool
    participant Correlator as Observation & Correlation Engine
    participant DB as Embedded SQLite (WAL)
    participant Target as Network Targets (Subnets / Hosts / Switches)
    participant Notify as Alert Channels (Webhook / Slack / Discord / Teams / SMTP)

    User->>Server: Configure sites, target ranges, encrypted credentials, scan profiles, schedules
    Server->>DB: Persist configuration (secrets encrypted via AES-GCM)

    alt Scheduled Discovery
        Scheduler->>DB: Evaluate due cron schedules & enqueue scan job
    else On-Demand Discovery
        User->>Server: Trigger scan (UI, API, or MCP start_scan)
        Server->>DB: Enqueue scan job
    end

    Worker->>DB: Claim queued job & decrypt scoped credentials in memory
    Worker->>Target: Run active protocol scan (Auto-Badger, ICMP, ARP/DNS, Fingerprint, SNMP, SSH, WinRM, SMB, AD)
    Target-->>Worker: Protocol responses, tables (ARP/FDB/LLDP/CDP), hardware & OS facts

    Worker->>Correlator: Emit normalized immutable observations
    Correlator->>DB: Store observations
    Correlator->>DB: Correlate into provisional/verified assets, sightings & topology links
    Correlator->>DB: Record change/alert events (new_device, mac_ip_drift, ssh_host_key_changed)
    Correlator-->>Notify: Dispatch matching alert notifications

    Worker->>DB: Mark job completed with summary & findings
    Scheduler->>DB: Check offline critical assets & enforce observation retention

    User->>Server: Inspect Assets, IPAM, Topology, Events, Compliance Reports, or Export CSV/Ansible/NetBox
    Server->>DB: Query correlated inventory
```
