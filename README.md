# QuantumAudit

**Official Project Title:** *Evidence-Based PQC Readiness and HNDL Risk Scanner for TLS Endpoints*

**Project Phase Status:** Phase 5 Complete (Controlled PQC Research and Hybrid Handshake Testing Laboratory — Essential Core). Phase 6 is a planned future development stage and is **not** yet implemented.

---

## Abstract

Cryptographic transitions to Post-Quantum Cryptography (PQC) are driven not only by the eventual arrival of fault-tolerant quantum computers, but also by **Harvest-Now, Decrypt-Later (HNDL)** adversaries who record classical encrypted traffic today for future decryption. Many existing TLS diagnostic utilities either report only classical compliance (treating TLS 1.3 or AES-256 as sufficient) or emit binary "quantum-safe" claims without verifiable handshake evidence.

**QuantumAudit** is an academic, evidence-based web application prototype built in Python and Flask that inspects authorized TLS endpoints, separates directly observed handshake telemetry from business planning assumptions, optionally probes TLS 1.3 hybrid key exchange (`X25519MLKEM768`) via OpenSSL 3.5+, calculates HNDL scheduling priority using Mosca's `X + Y > Z` inequality, parses limited unencrypted handshake metadata from PCAP/PCAPNG captures, tracks remediation workflows, and generates ReportLab PDF audit reports.

---

## Problem Statement

1. **Lack of Evidence-Grounded PQC Visibility:** Administrators cannot easily verify whether an endpoint actually negotiated a hybrid post-quantum key-exchange group or fell back to classical ECDHE.
2. **Conflation of Classical TLS Modernization with PQC Readiness:** Endpoints running TLS 1.3 and AES-256 with classical X25519 key exchange remain vulnerable to HNDL interception against long-lived confidential data.
3. **Disconnected Risk Planning and Technical Telemetry:** Organizations lack a transparent mechanism that combines directly observable cryptographic evidence with data confidentiality lifetimes (`X`), migration lead times (`Y`), and assumed threat horizons (`Z`).
4. **Overstated PCAP Claims:** Passive packet inspection tools often fail to clearly communicate that TLS 1.3 handshake messages after `ServerHello` are encrypted and unobservable without session keys.

---

## Existing System

Traditional TLS inspection tools (such as generic SSL checkers or manual `openssl s_client` invocations) suffer from the following limitations for academic and enterprise PQC transition planning:
- Single-purpose CLI output without persistent asset inventories, historical scan comparisons, or remediation action tracking.
- No integration of Mosca's `X + Y > Z` HNDL planning model alongside technical observations.
- Binary pass/fail grading rather than domain-by-domain evidence, confidence levels (`Confirmed`, `Partial`, `Unknown`), and explicit limitations.
- Frequent conflation of certificate trust-chain validation with hostname/IP SAN verification, or treating skipped hostname checks as verified.

---

## Proposed System

**QuantumAudit** provides an integrated, role-protected web platform that:
1. **Separates Technical Evidence from Business Assumptions:** Keeps live cryptographic observations independent of user-supplied `X`, `Y`, `Z` planning parameters.
2. **Enforces Conservative Classification:** Never labels an endpoint "PQC-ready" solely for running TLS 1.3 or AES-256; reports `"Hybrid observed for this scan"` only when an OpenSSL handshake explicitly confirms the hybrid group.
3. **Separates Certificate Chain Validation from Hostname/IP SAN Verification:** Independently records CA trust-chain status, hostname/IP SAN match status, expiry, and certificate parsing errors.
4. **Hardens Operational Security:** Protects routes with authentication, RBAC (`admin`, `analyst`, `viewer`), CSRF tokens, safe local redirects, strict input validation, SQLite foreign-key enforcement, and safe subprocess argument lists (`shell=False`).

---

## System Requirements

### Hardware Requirements
- **Processor:** Dual-core x64/ARM64 CPU (1.8 GHz or higher)
- **Memory (RAM):** 4 GB minimum (8 GB recommended)
- **Disk Space:** 500 MB free space (for Python virtual environment, SQLite database, and PDF exports)
- **Network:** Loopback interface (`127.0.0.1`) for local lab testing; authorized LAN/internet access only for permitted endpoints

### Software Requirements
- **Operating System:** Windows 11 (64-bit) — primary verified platform; also compatible with Linux and macOS
- **Python:** Python 3.10+ (verified on Python 3.13.7)
- **OpenSSL (Optional for Hybrid Probe):** OpenSSL 3.5+ supporting `X25519MLKEM768` (e.g., `C:\Program Files\Git\mingw64\bin\openssl.exe` from Git for Windows)
- **Web Browser:** Modern Chromium, Edge, or Firefox browser

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend Framework** | Python 3, Flask 3.1 |
| **ORM & Database** | SQLAlchemy 2.x, SQLite (with `PRAGMA foreign_keys=ON`) |
| **Live TLS Inspection** | Python `ssl` / `socket` + `cryptography` X.509 parser |
| **Hybrid PQC Probe** | Optional OpenSSL CLI wrapper (`subprocess.run(..., shell=False)`) |
| **PCAP Parsing** | Scapy 2.x with directional TCP stream reassembly |
| **PDF Reporting** | ReportLab 5.x |
| **Security & Auth** | Werkzeug salted password hashing, session cookies (`HttpOnly`, `SameSite=Lax`), CSRF tokens, RBAC |
| **Frontend** | HTML5, CSS3, Vanilla JavaScript |
| **Testing** | Pytest 9.x |

---

## Module Descriptions

1. **Asset Inventory (`assets/service.py`, `core/validation.py`):** CRUD management of authorized TLS endpoints with strict validation of hostnames, IPv4/IPv6 addresses, ports, sensitivity levels, and `X`, `Y`, `Z` parameters.
2. **Live TLS Scanner (`scanning/tls_scanner.py`):** Performs real TCP and TLS handshakes with SNI for DNS hostnames, separate CA chain verification vs. hostname/IP SAN verification, expiry extraction, and explicit DER parsing error recording.
3. **Hybrid PQC Handshake Probe (`scanning/hybrid_probe.py`):** Detects OpenSSL binary capabilities (`list -tls-groups`), executes timeout-guarded `s_client` probes for `X25519MLKEM768`, and classifies outcomes strictly into `Hybrid group confirmed`, `Classical group negotiated`, `Probe unavailable`, or `Inconclusive`.
4. **Evidence-Based Readiness Assessment (`assessment/readiness.py`):** Generates findings with `Finding`, `Evidence`, `Confidence`, and `Limitations` across *TLS Protocol*, *Symmetric Cipher*, *Key-Exchange Group*, *Certificate*, and *Overall Assessment Completeness*.
5. **HNDL Risk Calculator (`assessment/hndl.py`):** Evaluates Mosca's `X + Y > Z` rule and computes a transparent deterministic Planning Urgency Score (`0–100`) — explicitly documented as a scheduling index, not an attack probability.
6. **Migration Recommendation Engine (`migration/recommendations.py`):** Derives deterministic recommendations from stored findings and provides administrator-reviewed reference configuration templates (Nginx, Apache, OpenSSL).
7. **Migration Action Tracking (`migration/service.py`):** Tracks remediation items (`Open` -> `Planned` -> `In Progress` -> `Verified`) with relational validation ensuring linked scans belong to the target asset.
8. **Scan History & Comparison (`history/comparison.py`):** Compares any two scans of an asset (`Changed`, `Unchanged`, `Added`, `Removed`, `Unknown`) without inferring unverified improvements.
9. **PCAP Analysis (`assessment/pcap_analyzer.py`, `web/routes/pcap.py`):** Validates `.pcap`/`.pcapng` extensions, file sizes, and magic headers; reassembles TCP streams; extracts visible plaintext `ClientHello`/`ServerHello` metadata; marks encrypted post-ServerHello TLS 1.3 records as `Unknown / Not visible in capture`.
10. **Dashboard & Authentication (`web/routes/dashboard.py`, `web/routes/auth.py`, `core/security.py`):** Displays KPIs, continuous monitoring summary, expiring certificates, prioritized assets, open actions, recent scans, and enforces login + role-based authorization (`admin`, `analyst`, `viewer`) + CSRF protection + multi-analyst asset isolation.
11. **Continuous Monitoring & Scheduler (`monitoring/service.py`, `monitoring/engine.py`, `monitoring/scheduler.py`, `web/routes/monitoring.py`):** Persists recurring schedules (`MonitoringSchedule`) and execution audit logs (`MonitoringExecution`) in SQLite. Supports 6h/12h/24h/7d presets, pause/resume/disable controls, single-instance background execution (`instance/.scheduler.lock` + `WERKZEUG_RUN_MAIN` reloader guard), process-local per-asset scan locks, and full target-policy/DNS-pinning enforcement.
12. **Cryptographic Change Detection & Alert Management (`monitoring/change_detection.py`, `monitoring/alerts.py`, `web/routes/alerts.py`):** Compares consecutive successful scans of the same asset across 12 TLS/certificate/hybrid properties, classifies severity conservatively (`Critical`, `High`, `Medium`, `Informational`, `Unknown`), evaluates certificate expiry thresholds (`30d`, `14d`, `7d`, `Expired`), deduplicates unresolved alerts using deterministic SHA-256 fingerprints, preserves resolved history, and enforces RBAC + analyst alert isolation.
13. **Cryptographic Risk Intelligence & Migration Prioritization (`assessment/risk_intelligence.py`, `migration/prioritization.py`, `web/routes/risk.py`):** Evaluates endpoint telemetry, Mosca HNDL urgency, business sensitivity, and unresolved alerts into an explainable deterministic 0–100 Risk Score (`Critical`, `High`, `Medium`, `Low`, `Insufficient Evidence`), keeps TLS key exchange strictly separate from X.509 certificate signatures, ranks fleet assets by migration priority (`P1`–`P4` / `Assess Baseline First`), builds an 8-stage evidence-based migration roadmap, and stores versioned historical `RiskAssessment` snapshots (`methodology_version = Phase4-v2`, `schema_version = 7`).
14. **Controlled PQC Research Laboratory (`lab/profiles.py`, `lab/runner.py`, `lab/comparison.py`, `lab/service.py`, `web/routes/lab.py`):** Provides whitelisted classical and hybrid ML-KEM handshake profiles (`X25519`, `P-256`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `TLSv1.2`), executes rate-limited, DNS-pinned OpenSSL CLI trials (`shell=False`, max 6 profiles / 10 trials per profile), measures end-to-end probe duration (`time.perf_counter()`), keeps key exchange strictly separate from classical X.509 certificate authentication, records `Probe unavailable` for unsupported groups, compares Classical vs. Hybrid outcomes from persisted `LabTrial` rows (`schema_version = 8`), and exports Lab Experiment PDF reports.
15. **PDF Reporting (`reporting/pdf_report.py`):** Exports structured ReportLab PDFs covering scope, telemetry, chain/hostname verification status, safe HNDL math, Phase 4 risk intelligence & methodology versions, recommendations, actions, scan comparisons, Phase 5 Lab experiment reports, tool versions, and academic disclaimers.

---

## System Architecture

```text
quantumaudit/
  app.py                    # Flask application factory, startup DB upgrade, security hooks
  config.py                 # Env config, secret key persistence, cookie flags, OpenSSL resolution
  requirements.txt          # Python package dependencies
  .env.example              # Environment configuration template
  core/
    validation.py           # Host, IP, port, numeric, enum, and filename validators
    target_policy.py        # SSRF policy, single-shot DNS pinning, and ScanRateLimiter
    security.py             # CSRF tokens, safe redirects, password hashing, RBAC & isolation
    logging_config.py       # Console logging configuration (no secrets logged)
  monitoring/
    service.py              # Schedule validation, presets, enable/pause/resume/disable
    engine.py               # Worker-ready due-schedule runner & process-local per-asset lock
    scheduler.py            # Single-instance background scheduler + OS file lock
    change_detection.py     # Consecutive successful scan diff engine & cert expiry thresholds
    alerts.py               # Deduplicated SecurityAlert lifecycle & scan integration
  lab/
    profiles.py             # Phase 5: Whitelisted classical & hybrid ML-KEM experiment profiles
    runner.py               # Phase 5: Safe OpenSSL CLI trial executor, timing & cert auth separation
    comparison.py           # Phase 5: Classical vs Hybrid trial aggregation & compatibility analysis
    service.py              # Phase 5: Lab orchestration, RBAC/SSRF enforcement & persistence
  storage/
    database.py             # SQLAlchemy engine, SQLite PRAGMA foreign_keys=ON, idempotent migrations
    models.py               # User, SchemaMeta, Asset, ScanResult, Monitoring*, CryptographicChange, SecurityAlert
  assets/service.py         # Asset CRUD, scan pipeline orchestration, clearly labeled demo seeder
  scanning/
    tls_scanner.py          # Python ssl/socket + cryptography X.509 certificate inspector
    hybrid_probe.py         # Shell-safe OpenSSL CLI X25519MLKEM768 probe
  assessment/
    hndl.py                 # Mosca X + Y > Z calculator, safe missing-input evaluator, urgency score
    readiness.py            # Evidence-based classification & confidence scoring
    risk_intelligence.py    # Phase 4: Explainable 0-100 risk engine & historical RiskAssessment tracking
    pcap_analyzer.py        # Scapy limited TLS PCAP/PCAPNG analyzer
  migration/
    recommendations.py      # Evidence-driven recommendations & labeled config templates
    prioritization.py       # Phase 4: Deterministic migration priority ranking & 8-stage roadmap
    service.py              # MigrationAction relational validation & workflow service
  history/comparison.py     # Scan-to-scan evidence diff engine
  reporting/pdf_report.py   # ReportLab PDF report builder
  web/
    routes/                 # auth, dashboard, assets, actions, pcap, reports blueprints
    templates/              # Jinja2 templates with CSRF tokens
    static/                 # CSS & JavaScript
  sample_data/              # Synthetic public-safe PCAP fixtures & generator
  tests/                    # Automated unit, integration, security, and DB migration tests
```

---

## Transparent HNDL Urgency Score Formula

```text
Planning Urgency Score (0–100) = Timeline Pressure (0–60)
                               + Data Sensitivity Weight (5–25)
                               + Environment Weight (3–15)
```

- **Timeline Pressure (`0–60`)**: Let `ratio = (X + Y) / max(Z, 0.1)`.
  - If `X + Y > Z`: `40 + min(20, (ratio - 1) * 20)`
  - If `X + Y <= Z`: `min(35, ratio * 35)`
- **Data Sensitivity:** `low = 5`, `moderate = 12`, `high = 20`, `critical = 25`
- **Environment:** `lab = 3`, `other = 7`, `staging = 10`, `production = 15`
- **Notice:** `Z` is a user assumption, not a forecast, and this score is a prioritization heuristic rather than a probability of compromise.

---

## Installation Instructions (Windows 11)

1. Open PowerShell inside the `quantumaudit` directory:
   ```powershell
   cd C:\Myproject\QuantumAudit\quantumaudit
   ```
2. Create and activate a virtual environment (if not already present):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
4. *(Optional)* Copy `.env.example` to `.env` to customize settings such as `QUANTUM_AUDIT_OPENSSL_BIN`:
   ```powershell
   Copy-Item .env.example .env
   ```

---

## Execution Instructions

Start the Flask web server:

```powershell
cd C:\Myproject\QuantumAudit\quantumaudit
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser:
1. **First-Run Setup:** If no users exist in the database yet, QuantumAudit automatically routes you to `/auth/setup` to create the initial **Administrator (`admin`)** account (password minimum 10 characters with at least one letter and one digit).
2. **Role-Based Access Control:** Administrators can visit **Users** (`/auth/users`) to create `analyst` (read/write/scan/monitor) or `viewer` (read-only + PDF export) accounts.
3. **Continuous Monitoring Scheduler (Single-Instance Model):**
   - By default (`QUANTUM_AUDIT_SCHEDULER_ENABLED=true`), a single background scheduler thread starts inside `app.py`, protected by `instance/.scheduler.lock` and a `WERKZEUG_RUN_MAIN` reloader guard so duplicate schedulers never spawn.
   - Configure limits in `.env`: `QUANTUM_AUDIT_SCHEDULER_POLL_SECONDS=30`, `QUANTUM_AUDIT_MIN_INTERVAL_MINUTES=60`, `QUANTUM_AUDIT_MAX_INTERVAL_MINUTES=43200`, `QUANTUM_AUDIT_MAX_SCHEDULES_PER_USER=20`, `QUANTUM_AUDIT_MAX_SCANS_PER_TICK=10`.
   - **Shutdown:** Press `Ctrl+C` in PowerShell; the scheduler's `atexit` handler stops the background thread cleanly and releases `instance/.scheduler.lock`. If a process terminates abruptly, any stale `is_running=1` flags in `monitoring_schedules` are automatically cleared on next startup.

*(Headless option: set `QUANTUM_AUDIT_ADMIN_USER` and `QUANTUM_AUDIT_ADMIN_PASSWORD` in `.env` before first startup.)*

---

## Database Upgrade Instructions

QuantumAudit automatically runs idempotent schema upgrades on startup inside `init_db()` (`storage/database.py`):
- Existing records in `assets`, `scan_results`, `assessment_findings`, `migration_actions`, and `pcap_analyses` are **preserved**.
- Phase 1–5 schema updates add separated certificate columns (`cert_chain_verified`, `cert_hostname_verified`, `resolved_ip`, etc.), ownership columns (`assets.created_by_user_id`, `pcap_analyses.uploaded_by_user_id`), Phase 2 tables (`monitoring_schedules`, `monitoring_executions`), Phase 3 tables (`cryptographic_changes`, `security_alerts`), Phase 4 historical tracking (`risk_assessments` with `methodology_version` preserving legacy `Phase4-v1` records alongside `Phase4-v2`), and Phase 5 lab tables (`lab_experiments`, `lab_trials`), recording `schema_version = 8` in `schema_meta`.
- Legacy IP-literal scans where hostname checking was previously skipped are conservatively backfilled with `cert_hostname_verified = 0` and `cert_verified = 0` rather than falsely retaining full verification.
- Recommended before upgrading an important database file: back up `instance\quantumaudit.db`, then run `.\.venv\Scripts\python.exe app.py` (or import `create_app()`).

---

## Testing Instructions

### 1. Automated Test Suite (Verified)
```powershell
cd C:\Myproject\QuantumAudit\quantumaudit
.\.venv\Scripts\python.exe -m pytest tests -v
```
Covers validation, HNDL math, readiness classification, scan comparison, PCAP parsing, local TLS scanning (with separated chain vs. IP SAN verification and expired-cert detection), CSRF enforcement, open-redirect blocking, RBAC roles, SQLite foreign keys, schema migration preservation, and PDF export.

### 2. Manual Controlled Local Lab Testing (Recommended for Viva)
Start a local hybrid-capable OpenSSL 3.5+ test server in a second PowerShell window:
```powershell
& "C:\Program Files\Git\mingw64\bin\openssl.exe" req -x509 -newkey rsa:2048 `
  -keyout "$env:TEMP\lab_key.pem" -out "$env:TEMP\lab_cert.pem" `
  -days 30 -nodes -subj "/CN=127.0.0.1"

& "C:\Program Files\Git\mingw64\bin\openssl.exe" s_server `
  -accept 127.0.0.1:8443 `
  -cert "$env:TEMP\lab_cert.pem" -key "$env:TEMP\lab_key.pem" `
  -tls1_3 -groups X25519MLKEM768:X25519 -www
```
Register `127.0.0.1` port `8443` in QuantumAudit and run **Run Live TLS Scan** to observe `Hybrid observed for this scan` (`X25519MLKEM768`).

### 3. Phase 3 College Demonstration Scenario (Windows 11)
Reproduce live configuration-change detection and alert management without fabricated data:
1. Generate a temporary `localhost` certificate with SAN (`lab_cert.pem` / `lab_key.pem`) and start OpenSSL 3.5.7 in **hybrid TLS 1.3** mode on `127.0.0.1:8443`:
   ```powershell
   & "C:\Program Files\Git\mingw64\bin\openssl.exe" req -x509 -newkey rsa:2048 `
     -keyout "$env:TEMP\lab_key.pem" -out "$env:TEMP\lab_cert.pem" `
     -days 20 -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

   & "C:\Program Files\Git\mingw64\bin\openssl.exe" s_server `
     -accept 127.0.0.1:8443 -cert "$env:TEMP\lab_cert.pem" -key "$env:TEMP\lab_key.pem" `
     -tls1_3 -groups X25519MLKEM768:X25519 -www
   ```
2. Register `localhost` port `8443` in QuantumAudit and click **Run Live TLS Scan** (Scan #1 establishes baseline: `TLSv1.3`, `X25519MLKEM768` confirmed, and triggers a `30 days` certificate expiry alert because validity is 20 days).
3. Stop `s_server` (`Ctrl+C`) and restart it on `127.0.0.1:8443` in **classical TLS 1.2** mode (removing hybrid key exchange and downgrading TLS):
   ```powershell
   & "C:\Program Files\Git\mingw64\bin\openssl.exe" s_server `
     -accept 127.0.0.1:8443 -cert "$env:TEMP\lab_cert.pem" -key "$env:TEMP\lab_key.pem" `
     -tls1_2 -www
   ```
4. Re-scan `localhost:8443` (Scan #2).
5. Open **Alerts** (`/alerts`) in the top navbar: inspect the newly generated **Critical** alerts (*Confirmed TLS protocol downgrade* and *Loss of previously confirmed hybrid key exchange*), click **Inspect** to view the direct evidence and Scan #1 vs. Scan #2 links, and click **Resolve Alert**.

### 4. Phase 4 Risk Scoring & Migration Prioritization Methodology
- **Explainable Risk Score (`0–100`, `assessment/risk_intelligence.py`):**
  `Risk Score = clamp(Technical Exposure + HNDL & Business Weight + Active Alert Pressure - Mitigations, 0, 100)`
  - *TLS Key Exchange vs. Certificate Signatures Separated:* Classical key exchange (`+22`) vs. confirmed hybrid KEX (`-4` mitigation); classical RSA/ECDSA certificates still contribute `+8` PKI modernization exposure (weak RSA `<2048` / ECC `<224` / SHA-1/MD5 `+12`; expired cert `+15`, `<=7d` `+10`, `8–30d` `+5`; failed CA chain `+10`, failed SAN `+10`; verified trust `>30d` `-2`). TLS 1.2 (`+12`) / legacy TLS (`+22`) vs. TLS 1.3 baseline (`-1`); symmetric cipher classified by exact encryption cipher token (`TLS_AES_128_GCM_SHA256` -> AES-128 `+5`; `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256` -> 256-bit AEAD `-2`; weak ciphers `+14`).
  - *HNDL & Business:* Mosca `X + Y > Z` (`+14` to `+22`) vs. within horizon (`0` to `+11`), Sensitivity (`critical +12`, `high +8`, `moderate +4`, `low +1`), Environment (`production +5`, `staging +3`, `other +2`, `lab 0`). Unresolved alerts add up to `+15` (`Critical +10`, `High +6`, `Medium +3`).
  - *Technical vs. HNDL Completeness:* Technical Risk Score & Category (`Critical >= 45`, `High >= 30`, `Medium >= 15`, `Low < 15`) are calculated independently so missing HNDL `X/Y/Z` values never hide observed technical findings, while HNDL stays explicitly `Insufficient Data` (`Evidence Confidence = Partial`). Missing/unavailable KEX probes contribute `0` points (`Partial` confidence). Missing essential TLS telemetry classifies as **`Insufficient Evidence`**.
  - *Thresholds:* Overall **Critical** (`>= 75.0`), **High** (`55.0–74.9`), **Medium** (`30.0–54.9`), **Low** (`< 30.0`), **Insufficient Evidence**.
- **Migration Priority Score (`0–100`, `migration/prioritization.py`):**
  `Priority Score = 0.45 * Risk Score + 0.35 * HNDL Urgency + Alert Escalation (0–10) + Readiness Gap (0–10)` (or `Risk Score + Alert Escalation + Readiness Gap` directly from independently supported evidence when HNDL inputs are unavailable, with zero `0.80` reduction and zero incomplete-evidence penalty, paired with `uncertainty_notes` and an explicit `assessment_requirement`) -> **Immediate (P1)** `>= 75`, **Near-Term (P2)** `55–74.9`, **Planned (P3)** `30–54.9`, **Monitor (P4)** `< 30`, or **Assess Baseline First** when essential technical evidence is missing.
- **Viewing Phase 4 in UI:** Open **Risk Intelligence** (`/risk`) for fleet rankings, or open any asset and click **Risk Intelligence & Roadmap** (`/assets/<id>/risk`) to inspect contributing factors, the 8-stage roadmap, and historical risk comparisons (`Increased` / `Decreased` / `Remained unchanged`).

### 5. Environment-Specific Limitations in Testing
- External internet/production endpoints are not tested automatically in `pytest` to avoid network dependency and unauthorized scanning.
- On Windows, `Git\usr\bin\openssl.exe` (MSYS2 runtime) can fail inside restricted subprocess environments (`0xC0000022`); QuantumAudit prioritizes native `Git\mingw64\bin\openssl.exe` (`OpenSSL 3.5.7`) or `OpenSSL-Win64`.

---

## Known Limitations

- **Point-in-Time Single-Session Observation:** Live TLS scans observe one negotiated connection per run and do not enumerate every supported cipher suite or backend load-balancer node.
- **Classical Authentication Remains:** Confirming `X25519MLKEM768` secures key exchange only; standard TLS X.509 certificates (RSA/ECDSA) remain classical until post-quantum certificate authentication is standardized and deployed.
- **OpenSSL Dependency for Hybrid Probing:** Python's standard `ssl` module does not expose TLS 1.3 negotiated group names; hybrid probing requires a compatible OpenSSL 3.5+ binary.
- **Encrypted TLS 1.3 PCAP Boundary:** Passive PCAP inspection cannot read encrypted post-`ServerHello` handshake messages and marks them as `Unknown / Not visible in capture`.
- **Single-Node SQLite & Process-Local Locking:** Suitable for academic/lab and single-instance deployments. Per-asset scan locking (`monitoring/engine.py`) is process-local (`threading.Lock`) and relies on the single-scheduler-instance lock file (`instance/.scheduler.lock`). Multi-worker or multi-host coordination is not implemented and would require PostgreSQL + distributed locks.
- **No External Alert Dispatch:** Phase 3 stores and manages alerts inside QuantumAudit only; email, webhook, and SIEM notifications are not implemented.

---

## Future Development Roadmap (Planned — Not Yet Implemented)

- **Phase 6:** Advanced Reporting, Final Testing, and Deployment.
