# Aviatrix Splunk Apps

Security visibility and analytics for **Aviatrix Distributed Cloud Firewall** in Splunk. Provides CIM-compliant field extractions and pre-built dashboards for SIEM/SOC teams.

## Screenshots

![Security Overview](screenshots/01_overview.png)

![Traffic Analysis](screenshots/02_traffic_analysis.png)

![Threat Detection](screenshots/03_threat_detection.png)

![VPN Sessions](screenshots/07_vpn_sessions.png)

## Apps

This repository contains two Splunk apps, designed to be installed together:

### TA-aviatrix (Technology Add-on)

Field extractions, lookups, and CIM data normalization for Aviatrix logs ingested via HEC.

**Supported sourcetypes:**

| Sourcetype | Description |
|---|---|
| `aviatrix:firewall:l4` | DCF L4 micro-segmentation logs |
| `aviatrix:firewall:l7` | DCF L7 TLS/SNI inspection logs |
| `aviatrix:firewall:fqdn` | FQDN egress filtering logs (**deprecated** in 2.2.0; parsed by the TA, not shown in the app) |
| `aviatrix:ids` | Suricata IDS alerts (EVE JSON) |
| `aviatrix:gateway:network` | Gateway network statistics |
| `aviatrix:gateway:system` | Gateway CPU/memory/disk statistics |
| `aviatrix:controller:audit` | Controller API audit logs |
| `aviatrix:vpn:session` | User VPN session connect/disconnect |
| `aviatrix:firewall:tls` | DCF 10.2+ TLS ClientHello records from the L4 path (2.3.0-dev, demo pre-release) |

**CIM data models:** Network Traffic, Intrusion Detection, Change Analysis, Performance, Network Sessions, Authentication

### aviatrix-security (Visualization App)

Pre-built dashboards for monitoring Aviatrix Cloud Firewall activity.

**Dashboards:**

- **Security Overview** -- KPIs, threat timeline, top blocked destinations, gateway block rates
- **Traffic Analysis** -- Distributed Cloud Firewall (L4/L7) traffic patterns, top sources/destinations, protocol breakdown
- **Threat Detection** -- IDS alert severity, signature analysis, source/destination correlation
- **Policy Enforcement** -- L7 policy hits, allow/deny ratios, domain analysis
- **Gateway Health** -- CPU, memory, disk, network throughput per gateway
- **Audit Trail** -- Controller API changes, user activity, success/failure tracking
- **VPN Sessions** -- User VPN connections: open sessions, top users by time and data, client versions, source locations
- **Vendor Follow-up** (2.3.0-dev) -- track the post-quantum question per external server
- **Crypto Posture** (example dashboard, 2.3.0-dev) -- post-quantum readiness from DCF 10.2 TLS ClientHello logging: Crypto-BOM by gateway and client, client -> server connections with the likely fix (client vs server), external servers not offered post-quantum, live posture, drift, legacy TLS offenders. See [Crypto Posture](#crypto-posture-dcf-102-tls-clienthello-logging) below.

## Log Ingestion

These apps are designed to work with the [Aviatrix SIEM Connector](https://github.com/AviatrixSystems/aviatrix-siem-connector), which parses Aviatrix Syslog messages and posts them to Splunk via HEC (HTTP Event Collector).

## Crypto Posture (DCF 10.2 TLS ClientHello logging)

DCF 10.2 can log what each client **offers** in its TLS ClientHello (versions, ciphers, key-exchange groups, key shares, ALPN, SNI; on L7 also JA4 and ECH). It never logs the negotiated values or the server certificate, so the dashboard rates **client-side** readiness only. Enable it per rule: a TLS profile with `tls_log_fields_extension = ["TLS_LOG_FIELDS_ALL"]` on a rule with logging on.

The SIEM connector normalizes the records to ECS/OpenTelemetry `tls.client.*` (offered values) plus `aviatrix.tls.*` (posture). L4 records arrive as `aviatrix:firewall:tls`; L7 events keep `aviatrix:firewall:l7` and gain the same fields. The TA exposes short search names (`tls_posture`, `tls_max_version`, `tls_pqc`, `tls_client_groups`, ...) and derives the posture itself when the connector did not.

| `tls_posture` | Meaning |
|---|---|
| `pqc_ready` | hybrid/pure ML-KEM key share sent (e.g. X25519MLKEM768) |
| `pqc_capable` | ML-KEM listed in supported groups, no key share |
| `pqc_draft` | only the obsolete X25519Kyber768Draft00 |
| `classical` | TLS 1.2/1.3 with classical key exchange |
| `legacy` | SSLv3/TLS 1.0/1.1 offered, or a weak cipher (RC4, 3DES, NULL, EXPORT, anon) |
| `unknown` | nothing parsable |

L4 records are parsed from the first packet of the ClientHello. When one has no key share and the ClientHello was cut short (the gateway's `CLIENT_HELLO_TRUNCATED` flag on 10.2.0-1000.2086+, `tls_client_hello_truncated`; without the flag, a TLS 1.3 offer), it is marked `tls_parse_confidence=low` and left out of the PQC-ready KPI. Truncation alone is not low: large ML-KEM ClientHellos are truncated but keep their group ids.

**No enrichment required.** The dashboard identifies clients by IP and the DCF gateway that logged them (gateways map back to their VPC/VNet and cloud account), and servers by TLS server name, else destination IP; both are tagged internal/external. Workload and dependency names are planned for the log pipeline, not the app.

**Likely fix per connection.** For each client -> server pair the dashboard compares what the client offers with the strongest offer any caller sends that server, and with the client's best offer anywhere: *Upgrade client*, *Fix client config for this server*, *Check server* (every caller does better elsewhere), or *Upgrade client (server unverified)*. This is inferred from client offers only (DCF does not log the ServerHello).

**Vendor follow-up:** the *Vendor Follow-up* page (KV store collection `aviatrix_vendor_followup`, one record per server) tracks the post-quantum question for external servers no client offers post-quantum: vendor, status (Not asked, Asked, Roadmap received, Vendor says PQ supported, Won't support, Closed), owner, due date and notes. Clicking a row in *External servers not offered post-quantum* opens it; the status shows back on the Crypto Posture dashboard. Status is what the team recorded, not an observation. Saving needs write access to the app's KV store (admin or power by default).

**Alert:** `Aviatrix - New legacy TLS client` (ships disabled) fires when a client starts offering legacy TLS after 5+ quiet minutes.

**Sample data:** `tools/tls/send_sample_events.py` sends contract-shaped events for the demo personas to HEC (`--backfill`, `--live`, `--flip-after`, `--regression-after`).

## Requirements

- Splunk Enterprise 8.0+ or Splunk Cloud
- [Aviatrix SIEM Connector](https://github.com/AviatrixSystems/aviatrix-siem-connector) for log ingestion
- CIM Add-on 4.0+ (for data model acceleration)

## Installation

See [DEPLOYMENT.md](DEPLOYMENT.md) for detailed deployment instructions.

**Quick start:**

```bash
# Package the apps
tar -czf TA-aviatrix.tgz TA-aviatrix
tar -czf aviatrix-security.tgz aviatrix-security

# Upload via Splunk Web UI:
# Apps > Manage Apps > Install app from file
# Install TA-aviatrix first, then aviatrix-security
```

## License

Apache License 2.0 -- see [LICENSE](LICENSE).
