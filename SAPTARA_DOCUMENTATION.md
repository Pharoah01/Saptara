# SAPTARA — Complete Project Documentation

> Start with the [project README](./README.md) for a quick start and a guide to this reference.

> Seven relics. Seven roles. One system.

**Version:** 2.0.0
**Last Updated:** December 2026
**Language:** Python 3.11+
**License:** SAPTARA Academic and Research License

---

## Contents

### Concepts

- [Project overview](#1-project-overview)
- [Architecture](#2-architecture)
- [Pipeline](#3-pipeline)
- [Services](#4-services)

### Operating SAPTARA

- [API reference](#5-api-reference)
- [Monitoring stack](#6-monitoring-stack)
- [CLI reference](#7-cli-reference)
- [Configuration](#8-configuration)
- [Database schema](#9-database-schema)

### Background

- [Comparison with existing tools](#10-novelty--comparison-with-existing-tools)
- [Technical glossary](#11-technical-glossary)
- [Abbreviations](#12-abbreviations)

---

## 1. Project Overview

SAPTARA (Security Assessment Pipeline with Threat Analysis, Reconnaissance, and Automation) is a production-ready, microservices-based web application vulnerability assessment framework. It runs a fixed three-stage pipeline — **Scanner → Simulator → Validator** — against any HTTP/HTTPS target.

Every test result is:
- Persisted to PostgreSQL with IST timestamps
- Exposed through authenticated REST APIs
- Accessible via a professional command-line interface
- Observable through Prometheus metrics, Loki logs, and Grafana dashboards

### Design Philosophy

SAPTARA is built around three principles:

- **Pipeline integrity** — stages always run in order: Scanner finds, Simulator exploits, Validator confirms. The Simulator never runs blind; it receives the Scanner's findings and selects only relevant attack scenarios.
- **Persistence first** — every result is checkpointed to the database before the next stage begins. A service restart does not lose in-progress work.
- **Observable by default** — every service exposes Prometheus metrics, structured logs shipped to Loki, and a Grafana dashboard that auto-provisions on first boot.

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     CLIENT LAYER                        │
│         CLI (saptara)  ·  REST  ·  CI/CD Pipeline      │
└──────────────────────┬──────────────────────────────────┘
                       │  POST /orchestrate
┌──────────────────────▼──────────────────────────────────┐
│                  ORCHESTRATOR :8000                     │
│         Coordinates pipeline · Checkpoints to DB       │
└──────┬───────────────┬───────────────────┬──────────────┘
       │               │                   │
  POST /scan     POST /simulate      POST /validate
       │               │                   │
┌──────▼──────┐  ┌─────▼──────┐  ┌────────▼──────┐
│ Scanner     │  │ Simulator  │  │  Validator    │
│ :8001       │→→│ :8003      │→→│  :8002        │
│ 22 OWASP    │  │ Multi-step │  │  8 defence    │
│ categories  │  │ exploits   │  │  checks       │
└──────┬──────┘  └─────┬──────┘  └────────┬──────┘
       │               │                   │
       └───────────────┴───────────────────┘
                       │  persist results
┌──────────────────────▼──────────────────────────────────┐
│              INFRASTRUCTURE LAYER                       │
│   PostgreSQL :5432  ·  Redis :6379  ·  Prometheus :9090 │
│   Grafana :3000     ·  Loki :3100   ·  Promtail         │
│   Redis Exporter :9121 · Postgres Exporter :9187        │
└─────────────────────────────────────────────────────────┘
```

### Service Port Map

| Service            | Port | Role                          |
|--------------------|------|-------------------------------|
| Orchestrator       | 8000 | Pipeline coordinator          |
| Scanner            | 8001 | Vulnerability discovery       |
| Validator          | 8002 | Defence confirmation          |
| Simulator          | 8003 | Multi-step exploit simulation |
| **Dashboard**      | 3001 | **Web UI (Next.js)**          |
| PostgreSQL         | 5432 | Persistent storage            |
| Redis              | 6379 | Cache / session store         |
| Prometheus         | 9090 | Metrics collection            |
| Loki               | 3100 | Log aggregation               |
| Grafana            | 3000 | Dashboards                    |
| Redis Exporter     | 9121 | Redis → Prometheus bridge     |
| Postgres Exporter  | 9187 | Postgres → Prometheus bridge  |

---

## 3. Pipeline

The pipeline is fixed and sequential. It cannot be reordered.

```
Stage 1: Scanner
  └─ Probes target across 22 OWASP-mapped categories
  └─ Injects real HTTP payloads
  └─ Produces a list of confirmed vulnerable categories

Stage 2: Simulator
  └─ Receives Scanner findings
  └─ Selects only relevant attack scenarios (never runs blind)
  └─ Executes multi-step exploit confirmation

Stage 3: Validator
  └─ Independently confirms presence of security defences
  └─ Runs 8 defence checks regardless of Scanner findings
```

### Stage Transition Logic

The Orchestrator maps Scanner findings to Simulator scenarios:

| Scanner Categories Found                                          | Simulator Scenarios Triggered          |
|-------------------------------------------------------------------|----------------------------------------|
| sql_injection, authentication_bypass, command_injection, xxe, ssrf, idor, broken_access_control, auth_flow_testing | advanced_attacks                |
| file_upload_security, cors_misconfiguration, path_traversal, api_security | penetration_testing                    |
| Any finding                                                       | basic_attacks (always included)        |

---

## 4. Services

### 4.1 Scanner — The Seeker

Probes the target across 28 test methods covering 22 OWASP Top 10 (2025) categories.

**Categories:**

| Category               | OWASP 2025 Mapping                         |
|------------------------|---------------------------------------------|
| sql_injection          | A05:2025 — Injection                        |
| xss                    | A05:2025 — Injection                        |
| command_injection      | A05:2025 — Injection                        |
| xxe_injection          | A05:2025 — Injection                        |
| path_traversal         | A01:2025 — Broken Access Control            |
| authentication_bypass  | A01:2025 — Broken Access Control            |
| api_enumeration        | A01:2025 — Broken Access Control            |
| idor                   | A01:2025 — Broken Access Control            |
| broken_access_control  | A01:2025 — Broken Access Control            |
| ssl_tls_security       | A04:2025 — Cryptographic Failures           |
| information_disclosure | A04:2025 — Cryptographic Failures           |
| security_headers       | A02:2025 — Security Misconfiguration        |
| cors_misconfiguration  | A02:2025 — Security Misconfiguration        |
| rate_limiting          | A07:2025 — Authentication Failures          |
| csrf_protection        | A07:2025 — Authentication Failures          |
| auth_flow_testing      | A07:2025 — Authentication Failures          |
| file_upload_security   | A08:2025 — Software or Data Integrity       |
| ssrf                   | A10:2025 — Mishandling of Exceptions        |
| api_security           | A06:2025 — Insecure Design                  |
| supply_chain           | A03:2025 — Software Supply Chain Failures   |
| error_handling         | A10:2025 — Mishandling of Exceptions        |
| bot_detection          | General                                     |

**SQL Injection variants:** error-based, time-based blind, union-based.

**IDOR / Broken Access Control testing:**
- 38 ID payload variants (sequential integers, UUIDs, base64-encoded, MongoDB ObjectIds, boundary values, hash-like IDs)
- 26 endpoint templates covering user profiles, financial resources, documents, communications, and admin functions
- State-changing method tests (PUT/PATCH/DELETE on cross-user resources)
- Sensitive field detection (PII, financial data, credentials)

**Broken Access Control testing (NEW):**
- Privilege escalation via parameter tampering (47 payloads: role injection, permission manipulation, financial tampering, status manipulation)
- Access control bypass via 23 HTTP header variants (IP spoofing, URL rewrite, method override)
- HTTP method override bypass (X-HTTP-Method-Override, X-HTTP-Method, X-Method-Override)
- Path manipulation bypass (18 variants: case variation, encoding, null bytes, traversal, double slashes)
- Function-level access control probing (15 admin function tests)

**API Security testing (NEW):**
- GraphQL introspection detection (6 query variants: full schema, types, queries, mutations, subscriptions, user type sniffing)
- GraphQL attack queries (14 payloads: batch abuse, recursive DoS, alias enumeration, fragment abuse, directive abuse, SQLi via variables, mutation exploitation, field suggestion info leak)
- GraphQL endpoint discovery (10 common paths)
- REST API content-type confusion (4 variants: JSON→XML, XML→JSON, form→JSON, multipart→JSON)
- HTTP request smuggling indicators (CL.TE, TE.CL, TE.TE obfuscation, H2.CL)
- JSON injection / prototype pollution (3 variants: duplicate keys, __proto__, nested overflow)
- API versioning bypass (4 techniques: path-based, header-based, accept header)
- API endpoint discovery with method probing (15 endpoints × OPTIONS + dangerous method detection)
- API error handling disclosure (5 error trigger probes)

**Authentication Flow testing (NEW):**
- OAuth/OIDC bypass (13 payloads: redirect_uri manipulation, missing state, code reuse, client credential stuffing, scope escalation)
- Password reset flow abuse (10 payloads: token predictability, host header poisoning, email injection, IDOR on reset, user enumeration)
- MFA bypass (10 payloads: skip verification step, code brute force, disable via profile, backup code abuse)
- Session management abuse (9 payloads: fixation, JWT alg=none, empty signature, expired token, kid injection, jwk injection, logout invalidation)
- User enumeration via auth responses (4 probes + timing difference analysis)
- Auth endpoint discovery (22 common authentication paths)

### 4.2 Simulator — The Challenger

Executes multi-step attacks that single-pass scanners cannot perform.

**Attack scenarios:**

| Scenario ID         | Attacks Included                                                                                      |
|---------------------|-------------------------------------------------------------------------------------------------------|
| basic_attacks       | Second-order SQLi, Stored XSS (post then retrieve), Session fixation, HTTP verb tampering            |
| advanced_attacks    | Mass assignment / privilege escalation, CSRF token bypass (3 variants), Race conditions on one-time actions, IDOR enumeration across 5 resource types, JWT RS256→HS256 algorithm confusion, **Account takeover via password reset chain**, **MFA bypass → resource access chain**, **Session fixation → authenticated access chain** |
| penetration_testing | GraphQL introspection and batch query abuse, Insecure direct file download, **IDOR cross-user data modification (5 write scenarios)**, **Privilege escalation chain (register→escalate→admin)**, **Horizontal access via parameter pollution (5 variants)**, **GraphQL mutation chain exploitation**, **GraphQL recursive query DoS**, **REST content-type smuggling + XXE** |

### 4.3 Validator — The Guardian

Independently confirms the presence of 8 security defences.

| Check                  | What it confirms                              |
|------------------------|-----------------------------------------------|
| Bot protection         | WAF / bot detection is active                 |
| Rate limiting          | Repeated requests are throttled               |
| CSRF enforcement       | CSRF tokens are required and validated        |
| Session cookie security| HttpOnly, Secure, SameSite flags are set      |
| Input validation       | Malformed input is rejected at the boundary   |
| Security headers       | CSP, HSTS, X-Frame-Options etc. are present   |
| Robots.txt             | Sensitive paths are disallowed                |
| Security middleware    | Framework-level security middleware is active |

### 4.4 Orchestrator — The Conductor

Coordinates the pipeline. Responsibilities:
- Accepts scan requests from the CLI or REST clients
- Starts Scanner, waits for completion, extracts findings
- Maps findings to Simulator scenarios, starts Simulator
- Starts Validator after Simulator completes
- Checkpoints progress to PostgreSQL after each stage
- Restores in-memory state from DB on restart

---

## 5. API Reference

All protected endpoints require the header:

```
X-API-Key: <your-api-key>
```

A `401 Unauthorized` is returned if the key is missing or invalid.

---

### 5.1 Orchestrator API — Port 8000

#### GET /

Public. Returns service identity.

**Response 200**
```json
{
  "service": "Security Testing Orchestrator",
  "status": "healthy",
  "version": "2.0.0"
}
```

---

#### GET /health

Public. Checks health of all downstream services.

**Response 200**
```json
{
  "status": "healthy",
  "timestamp": "2026-05-06T20:21:13+05:30",
  "service": "orchestrator",
  "version": "2.0.0",
  "services": {
    "scanner":   { "status": "healthy", "response_time": 0.012 },
    "validator": { "status": "healthy", "response_time": 0.009 },
    "simulator": { "status": "healthy", "response_time": 0.011 }
  }
}
```

`status` is `"degraded"` if any downstream service is unreachable.

---

#### POST /orchestrate 🔒

Starts the full Scanner → Simulator → Validator pipeline.

**Request Body**
```json
{
  "config": {
    "target_url": "https://example.com",
    "target_name": "Example App",
    "test_categories": ["sql_injection", "xss", "security_headers"],
    "intensity": "medium",
    "timeout": 10,
    "delay": 0.5,
    "max_concurrent": 5,
    "retry_attempts": 3,
    "verbose": false,
    "save_evidence": true,
    "output_format": "json",
    "auth_token": null,
    "auth_headers": null,
    "custom_headers": null,
    "custom_payloads": null,
    "excluded_endpoints": null,
    "requests_per_second": null,
    "user_agent": "SAPTARA/2.0 (Authorized Testing)"
  }
}
```

**ScanConfig fields**

| Field                | Type                  | Required | Default                                    | Description                              |
|----------------------|-----------------------|----------|--------------------------------------------|------------------------------------------|
| target_url           | string                | Yes      | —                                          | Must start with http:// or https://      |
| target_name          | string                | No       | null                                       | Human-readable label                     |
| test_categories      | array[TestCategory]   | No       | all 22 categories                          | Categories to run                        |
| intensity            | light / medium / heavy| No       | medium                                     | Controls payload count and timing        |
| timeout              | integer (1–300)       | No       | 10                                         | Per-request timeout in seconds           |
| delay                | float (0–10)          | No       | 0.5                                        | Delay between requests in seconds        |
| max_concurrent       | integer               | No       | 5                                          | Max parallel requests                    |
| retry_attempts       | integer               | No       | 3                                          | Retries on request failure               |
| verbose              | boolean               | No       | false                                      | Verbose logging                          |
| save_evidence        | boolean               | No       | true                                       | Persist evidence to DB                   |
| output_format        | json / xml / csv      | No       | json                                       | Result format                            |
| auth_token           | string                | No       | null                                       | Bearer token for authenticated targets   |
| auth_headers         | object                | No       | null                                       | Custom auth headers                      |
| custom_headers       | object                | No       | null                                       | Extra headers on every request           |
| custom_payloads      | object                | No       | null                                       | Override default payloads per category   |
| excluded_endpoints   | array[string]         | No       | null                                       | Paths to skip                            |
| requests_per_second  | float                 | No       | null                                       | Rate cap                                 |
| scan_mode            | hybrid / tools_only / payloads_only | No | hybrid                      | Real tools/APIs vs built-in probes       |
| enabled_tools        | array[string]         | No       | null (auto-select)                         | Specific tools/APIs to execute           |
| sqlmap_api_url       | string                | No       | null                                       | Optional sqlmapapi REST server URL       |
| user_agent           | string                | No       | SAPTARA/2.0 (Authorized Testing)           | User-Agent header                        |

**Intensity behaviour**

| Level  | Max payloads | Max endpoints | Min delay | Timeout |
|--------|-------------|---------------|-----------|---------|
| light  | 5           | 10            | 1.0s      | 15s     |
| medium | 15          | 25            | config    | config  |
| heavy  | unlimited   | unlimited     | 0.2s      | 5s      |

**Response 200**
```json
{
  "orchestration_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "Pipeline started: Scanner → Simulator → Validator",
  "pipeline": ["scanner", "simulator", "validator"],
  "started_at": "2026-05-06T20:21:13+05:30"
}
```

---

#### GET /orchestration/{orchestration_id}/status 🔒

Poll pipeline progress.

**Path parameter:** `orchestration_id` — UUID returned by POST /orchestrate

**Response 200**
```json
{
  "orchestration_id": "550e8400-e29b-41d4-a716-446655440000",
  "config": { "target_url": "https://example.com", "..." : "..." },
  "status": "running",
  "progress": 33.0,
  "current_stage": "simulator",
  "service_results": {
    "scanner": { "status": "completed", "service_id": "...", "results": {} }
  },
  "started_at": "2026-05-06T20:21:13+05:30",
  "completed_at": null,
  "error": null
}
```

**Status values:** `running` · `completed` · `failed` · `cancelled` · `interrupted`

**Progress milestones:** 0% → start, 5% → scanner running, 33% → scanner done, 66% → simulator done, 100% → all done

---

#### GET /orchestration/{orchestration_id}/results 🔒

Fetch full pipeline results including all three stages.

**Response 200** — same shape as `/status` but `service_results` contains full result payloads from all completed stages.

---

#### DELETE /orchestration/{orchestration_id} 🔒

Cancel a running pipeline.

**Response 200**
```json
{
  "message": "Orchestration 550e8400-... cancelled",
  "status": "cancelled"
}
```

---

#### GET /orchestration 🔒

List all orchestrations (in-memory + DB-restored).

**Response 200**
```json
{
  "orchestrations": [
    {
      "orchestration_id": "550e8400-...",
      "config": { "target_url": "https://example.com" },
      "status": "completed",
      "progress": 100.0,
      "current_stage": "done",
      "started_at": "2026-05-06T20:21:13+05:30",
      "completed_at": "2026-05-06T20:35:00+05:30"
    }
  ]
}
```

---

#### GET /services 🔒

Live health check of all downstream services.

**Response 200**
```json
{
  "services": {
    "scanner":   { "url": "http://scanner:8001",   "status": "healthy", "response_time": 0.012 },
    "validator": { "url": "http://validator:8002", "status": "healthy", "response_time": 0.009 },
    "simulator": { "url": "http://simulator:8003", "status": "healthy", "response_time": 0.011 }
  }
}
```

---

### 5.2 Scanner API — Port 8001

#### GET /health

Public.

**Response 200**
```json
{ "status": "healthy", "timestamp": "2026-05-06T20:21:13+05:30", "service": "scanner", "version": "2.0.0" }
```

---

#### POST /scan 🔒

Start a vulnerability scan.

**Request Body**
```json
{
  "config": { "target_url": "https://example.com", "intensity": "medium" },
  "callback_url": null
}
```

| Field        | Type   | Required | Description                              |
|--------------|--------|----------|------------------------------------------|
| config       | ScanConfig | Yes  | See ScanConfig table in §5.1             |
| callback_url | string | No       | Webhook URL to notify on completion      |

**Response 200**
```json
{
  "scan_id": "7f3d9a1b-...",
  "status": "running",
  "message": "Scan started successfully",
  "started_at": "2026-05-06T20:21:13+05:30"
}
```

---

#### GET /scan/{scan_id}/status 🔒

**Response 200**
```json
{
  "scan_id": "7f3d9a1b-...",
  "status": "completed",
  "progress": 100.0,
  "results_count": 142,
  "vulnerabilities_found": 7,
  "started_at": "2026-05-06T20:21:13+05:30",
  "completed_at": "2026-05-06T20:28:45+05:30"
}
```

---

#### GET /scan/{scan_id}/results 🔒

Returns full scan record including all TestResult objects.

**Response 200**
```json
{
  "scan_id": "7f3d9a1b-...",
  "config": { "target_url": "https://example.com" },
  "status": "completed",
  "progress": 100.0,
  "results": [
    {
      "id": "test-uuid",
      "category": "sql_injection",
      "test_name": "Error-based SQL Injection",
      "status": "vulnerable",
      "vulnerability_level": "critical",
      "target_url": "https://example.com/login",
      "method": "POST",
      "payload": "' OR '1'='1",
      "response_code": 500,
      "response_time": 0.23,
      "response_size": 4096,
      "timestamp": "2026-05-06T20:22:01+05:30",
      "duration": 0.25,
      "service_name": "scanner",
      "details": "SQL error string detected in response",
      "evidence": { "matched_pattern": "You have an error in your SQL syntax" },
      "recommendations": "Use parameterised queries. Never concatenate user input into SQL.",
      "metadata": {}
    }
  ],
  "vulnerabilities_found": 7,
  "started_at": "2026-05-06T20:21:13+05:30",
  "completed_at": "2026-05-06T20:28:45+05:30"
}
```

**TestResult fields**

| Field              | Type               | Description                                      |
|--------------------|--------------------|--------------------------------------------------|
| id                 | string (UUID)      | Unique test identifier                           |
| category           | string             | Test category (e.g. sql_injection)               |
| test_name          | string             | Specific test name                               |
| status             | TestStatus         | pending/running/passed/failed/blocked/vulnerable/error/skipped |
| vulnerability_level| VulnerabilityLevel | critical/high/medium/low/info (null if not vuln) |
| target_url         | string             | URL that was tested                              |
| method             | string             | HTTP method used                                 |
| payload            | string             | Payload injected                                 |
| response_code      | integer            | HTTP status code received                        |
| response_time      | float              | Seconds                                          |
| response_size      | integer            | Bytes                                            |
| timestamp          | datetime (ISO8601) | When the test ran                                |
| duration           | float              | Total test duration in seconds                   |
| service_name       | string             | Which microservice ran this test                 |
| details            | string             | Human-readable finding description               |
| evidence           | object             | Raw evidence (matched patterns, headers, etc.)   |
| recommendations    | string             | Remediation guidance                             |
| metadata           | object             | Extra service-specific data                      |

---

#### DELETE /scan/{scan_id} 🔒

Cancel a running scan.

**Response 200**
```json
{ "message": "Scan 7f3d9a1b-... cancelled" }
```

---

#### GET /scans 🔒

List all scans.

**Response 200**
```json
{
  "scans": [
    {
      "scan_id": "7f3d9a1b-...",
      "target_url": "https://example.com",
      "status": "completed",
      "progress": 100.0,
      "started_at": "2026-05-06T20:21:13+05:30",
      "completed_at": "2026-05-06T20:28:45+05:30"
    }
  ]
}
```

---

### 5.3 Simulator API — Port 8003

#### POST /simulate 🔒

Start a multi-step attack simulation.

**Request Body**
```json
{
  "config": { "target_url": "https://example.com", "intensity": "medium" },
  "attack_scenarios": ["basic_attacks", "advanced_attacks"],
  "callback_url": null
}
```

| Field            | Type          | Required | Default                                  | Description                        |
|------------------|---------------|----------|------------------------------------------|------------------------------------|
| config           | ScanConfig    | Yes      | —                                        | See ScanConfig table in §5.1       |
| attack_scenarios | array[string] | No       | ["basic_attacks", "advanced_attacks"]    | Scenario IDs to run                |
| callback_url     | string        | No       | null                                     | Webhook on completion              |

**Valid scenario IDs:** `basic_attacks` · `advanced_attacks` · `penetration_testing`

**Response 200**
```json
{
  "simulation_id": "a1b2c3d4-...",
  "status": "running",
  "message": "Simulation started successfully",
  "started_at": "2026-05-06T20:29:00+05:30"
}
```

---

#### GET /simulate/{simulation_id}/status 🔒

**Response 200**
```json
{
  "simulation_id": "a1b2c3d4-...",
  "status": "completed",
  "progress": 100.0,
  "attacks_simulated": 38,
  "started_at": "2026-05-06T20:29:00+05:30",
  "completed_at": "2026-05-06T20:33:12+05:30"
}
```

---

#### GET /simulate/{simulation_id}/results 🔒

Returns full simulation record. `results` array contains TestResult objects (same schema as Scanner, §5.2).

---

#### GET /scenarios 🔒

List available attack scenarios.

**Response 200**
```json
{
  "scenarios": [
    { "id": "basic_attacks",       "name": "Basic Attack Simulation",    "description": "Common web application attacks" },
    { "id": "advanced_attacks",    "name": "Advanced Attack Simulation",  "description": "Sophisticated attack patterns" },
    { "id": "penetration_testing", "name": "Penetration Testing",         "description": "Comprehensive penetration testing" }
  ]
}
```

---

### 5.4 Validator API — Port 8002

#### POST /validate 🔒

Start a defence validation run.

**Request Body**
```json
{
  "config": { "target_url": "https://example.com", "intensity": "medium" },
  "callback_url": null
}
```

**Response 200**
```json
{
  "validation_id": "f9e8d7c6-...",
  "status": "running",
  "message": "Validation started successfully",
  "started_at": "2026-05-06T20:33:15+05:30"
}
```

---

#### GET /validate/{validation_id}/status 🔒

**Response 200**
```json
{
  "validation_id": "f9e8d7c6-...",
  "status": "completed",
  "progress": 100.0,
  "features_validated": 8,
  "started_at": "2026-05-06T20:33:15+05:30",
  "completed_at": "2026-05-06T20:34:50+05:30"
}
```

---

#### GET /validate/{validation_id}/results 🔒

Returns full validation record. `results` array contains TestResult objects (same schema as Scanner, §5.2).

---

### 5.5 Common Error Responses

| HTTP Status | When                                      | Body                                                    |
|-------------|-------------------------------------------|---------------------------------------------------------|
| 401         | Missing or invalid X-API-Key header       | `{ "detail": "Invalid or missing API key" }`            |
| 404         | scan_id / orchestration_id not found      | `{ "detail": "Scan not found" }`                        |
| 422         | Request body validation failure           | `{ "detail": [{ "loc": [...], "msg": "...", "type": "..." }] }` |
| 500         | Unhandled internal error                  | `{ "detail": "Internal server error" }`                 |

---

## 6. Monitoring Stack

### 6.1 Components

| Component         | Image                                    | Port | Purpose                                    |
|-------------------|------------------------------------------|------|--------------------------------------------|
| Prometheus        | prom/prometheus                          | 9090 | Scrapes and stores metrics from all services |
| Loki              | grafana/loki                             | 3100 | Aggregates logs from all containers        |
| Promtail          | grafana/promtail                         | 9080 | Collects Docker container logs → Loki      |
| Grafana           | grafana/grafana                          | 3000 | Dashboards (auto-provisioned)              |
| Redis Exporter    | oliver006/redis_exporter                 | 9121 | Exposes Redis metrics to Prometheus        |
| Postgres Exporter | prometheuscommunity/postgres-exporter    | 9187 | Exposes PostgreSQL metrics to Prometheus   |

### 6.2 Prometheus Metrics (Custom)

All SAPTARA services expose these metrics at `GET /metrics`:

| Metric                                  | Type      | Labels                        | Description                          |
|-----------------------------------------|-----------|-------------------------------|--------------------------------------|
| saptara_scans_total                     | Counter   | service                       | Total scans started                  |
| saptara_tests_total                     | Counter   | service, category, status     | Individual tests executed            |
| saptara_vulnerabilities_found_total     | Counter   | service, severity             | Vulnerabilities detected             |
| saptara_scan_duration_seconds           | Histogram | service                       | Full scan duration                   |
| saptara_http_request_duration_seconds   | Histogram | service, method               | Outbound HTTP request latency        |
| saptara_active_scans                    | Gauge     | service                       | Currently running scans              |

### 6.3 Alerting Rules

Defined in `monitoring/alerts.yml`:

**SAPTARA Services**
- `ServiceDown` — any service unreachable for > 1 minute (critical)
- `HighActiveScans` — more than 10 concurrent scans (warning)
- `HighVulnerabilityRate` — > 5 vulnerabilities/sec detected (warning)
- `SlowScanDuration` — average scan > 120s (warning)

**Redis**
- `RedisDown` — Redis unreachable (critical)
- `RedisHighMemory` — memory usage > 85% (warning)
- `RedisHighConnections` — > 100 connected clients (warning)

**PostgreSQL**
- `PostgresDown` — database unreachable (critical)
- `PostgresHighConnections` — > 80 active connections (warning)
- `PostgresDeadlocks` — any deadlock detected (warning)

### 6.4 Grafana Dashboard

Auto-provisioned at startup. No manual import needed.

**URL:** http://localhost:3000
**Credentials:** admin / saptara_vision

Dashboard sections:

| Section       | Panels                                                                 |
|---------------|------------------------------------------------------------------------|
| Overview      | Total Scans, Vulnerabilities Found, Tests Executed, Active Scans, Services Up |
| Scan Activity | Scans over time by service, Tests over time by status                  |
| Vulnerabilities | By severity over time, By category (Scanner)                         |
| Performance   | Average scan duration by service, Outbound HTTP latency               |
| Redis         | Status, Connected clients, Memory %, Total keys, Memory graph, Commands/sec |
| PostgreSQL    | Status, Active connections, Deadlock rate, Connections by state, Transactions/sec |
| Logs (Loki)   | All service logs, ERROR logs only, Log rate by service                |

### 6.5 Log Format

Services use loguru with the format:

```
2026-05-06 20:21:13 | INFO     | module:function:line | message
```

Promtail parses this with a regex pipeline stage and extracts `level` and `service` as Loki labels, enabling filtering like:

```logql
{service="scanner"} |= "ERROR"
{service=~"orchestrator|scanner"} | level = "WARNING"
```

---

## 7. CLI Reference

Install:
```bash
pip install -e .
```

### Global Options

| Option                  | Default                   | Description              |
|-------------------------|---------------------------|--------------------------|
| --orchestrator-url URL  | http://localhost:8000     | Orchestrator base URL    |
| -k / --api-key KEY      | env: API_KEYS             | API key                  |
| -v / --verbose          | false                     | Verbose output           |
| -h / --help             | —                         | Show help                |

### Commands

#### saptara health

Check health of all services.

```bash
saptara health
```

---

#### saptara scan

Launch a full pipeline scan.

```bash
saptara scan --target <url> [OPTIONS]
```

| Option                    | Default | Description                                      |
|---------------------------|---------|--------------------------------------------------|
| -t / --target URL         | —       | Target URL (required)                            |
| -i / --intensity LEVEL    | medium  | light / medium / heavy                           |
| -c / --category NAME      | all     | Category to include (repeatable)                 |
| --wait                    | false   | Block until scan completes                       |
| --timeout SECONDS         | 10      | Per-request timeout                              |

**Examples:**
```bash
# Full scan, medium intensity, wait for results
saptara scan -t https://target.com --wait

# Light scan, specific categories only
saptara scan -t https://target.com -i light \
  -c sql_injection -c xss -c security_headers --wait
```

---

#### saptara status

Show scan status.

```bash
saptara status <orchestration_id> [--watch]
```

`--watch` polls every 5 seconds until the scan completes.

---

#### saptara results

Fetch and display results.

```bash
saptara results <orchestration_id> [--format json|table] [--save PATH]
```

| Option          | Default | Description                    |
|-----------------|---------|--------------------------------|
| --format        | table   | Output format: json or table   |
| --save PATH     | —       | Save JSON to file              |

---

#### saptara cancel

Cancel a running scan.

```bash
saptara cancel <orchestration_id>
```

---

#### saptara list-scans

List all scan jobs.

```bash
saptara list-scans
```

---

## 8. Configuration

All configuration is via environment variables. Copy `.env.example` to `.env`.

| Variable          | Default                                                                 | Description                              |
|-------------------|-------------------------------------------------------------------------|------------------------------------------|
| API_KEYS          | saptara-dev-key-change-me                                               | Comma-separated valid API keys           |
| DATABASE_URL      | postgresql+asyncpg://saptara_keeper:seven_relics_unite@database:5432/saptara_knowledge | SQLAlchemy async URL |
| SCANNER_URL       | http://scanner:8001                                                     | Scanner service URL                      |
| VALIDATOR_URL     | http://validator:8002                                                   | Validator service URL                    |
| SIMULATOR_URL     | http://simulator:8003                                                   | Simulator service URL                    |
| ORCHESTRATOR_URL  | http://localhost:8000                                                   | Used by the CLI                          |
| LOG_LEVEL         | INFO                                                                    | DEBUG / INFO / WARNING / ERROR           |
| TZ                | Asia/Kolkata                                                            | Timezone for all timestamps              |

Generate a strong API key:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

---

## 9. Database Schema

Two tables in PostgreSQL database `saptara_knowledge`.

### scan_jobs

Stores one row per service per scan (orchestrator, scanner, simulator, validator each write their own row).

| Column              | Type      | Description                                      |
|---------------------|-----------|--------------------------------------------------|
| scan_id             | UUID (PK) | Unique scan identifier                           |
| service_name        | string    | orchestrator / scanner / simulator / validator   |
| target_url          | string    | Target that was scanned                          |
| status              | string    | running / completed / failed / cancelled         |
| progress            | float     | 0.0 – 100.0                                      |
| results_count       | integer   | Number of test results                           |
| vulnerabilities_found | integer | Count of vulnerable/failed results               |
| config              | JSONB     | Full ScanConfig snapshot                         |
| service_results     | JSONB     | Orchestrator: results from all three stages      |
| started_at          | timestamp | IST timestamp                                    |
| completed_at        | timestamp | IST timestamp (null if still running)            |
| error               | string    | Error message if status = failed                 |

### scan_results

Stores one row per individual test result.

| Column             | Type      | Description                                      |
|--------------------|-----------|--------------------------------------------------|
| id                 | UUID (PK) | Unique test result identifier                    |
| scan_id            | UUID (FK) | References scan_jobs.scan_id                     |
| service_name       | string    | Which service ran this test                      |
| category           | string    | Test category                                    |
| test_name          | string    | Specific test name                               |
| status             | string    | TestStatus value                                 |
| vulnerability_level| string    | VulnerabilityLevel value (nullable)              |
| target_url         | string    | URL tested                                       |
| method             | string    | HTTP method                                      |
| payload            | string    | Sanitised payload (null bytes removed)           |
| response_code      | integer   | HTTP response code                               |
| response_time      | float     | Seconds                                          |
| details            | string    | Sanitised finding description                    |
| evidence           | JSONB     | Raw evidence object                              |
| recommendations    | string    | Sanitised remediation text                       |

**Note:** `sanitize()` strips null bytes from all string fields before insertion to prevent PostgreSQL errors from binary payloads.

### Useful Queries

```sql
-- Recent scan jobs
SELECT scan_id, service_name, status, results_count, vulnerabilities_found, started_at
FROM scan_jobs ORDER BY started_at DESC LIMIT 10;

-- Vulnerabilities from a specific scan
SELECT category, test_name, status, vulnerability_level, details
FROM scan_results
WHERE scan_id = '<your-scan-id>'
  AND status IN ('vulnerable', 'failed')
ORDER BY vulnerability_level;

-- Vulnerability count by severity across all scans
SELECT vulnerability_level, COUNT(*) as count
FROM scan_results
WHERE status = 'vulnerable'
GROUP BY vulnerability_level
ORDER BY count DESC;
```

---

## 10. Novelty — Comparison with Existing Tools

### 10.1 Existing Tools Overview

| Tool          | Type                    | Approach                                                    |
|---------------|-------------------------|-------------------------------------------------------------|
| OWASP ZAP     | DAST scanner            | Proxy-based, single-pass active/passive scanning            |
| Burp Suite    | DAST scanner + proxy    | Manual + automated, proxy-intercept model                   |
| Nikto         | Web scanner             | Single-pass HTTP probe, signature-based                     |
| Metasploit    | Exploitation framework  | Manual exploit selection, no automated pipeline             |
| Nuclei        | Template-based scanner  | YAML templates, single-pass, no exploit confirmation        |
| Nessus        | Vulnerability scanner   | Network-level, agent-based, no web app exploit simulation   |
| w3af          | Web app scanner         | Plugin-based, single-process, no microservice architecture  |

### 10.2 Where SAPTARA Differs

#### 1. Fixed Three-Stage Pipeline with Feedback Loop

Every other tool listed above is a single-pass scanner. They probe, report, and stop. SAPTARA runs three distinct stages where **each stage feeds the next**:

- The Scanner's findings determine which Simulator scenarios run.
- The Simulator only attempts exploits that the Scanner confirmed as potentially vulnerable — it never wastes time on irrelevant attack paths.
- The Validator runs independently to confirm whether defences are actually in place, not just assumed.

No existing open-source tool implements this feedback-driven pipeline as a first-class architectural feature.

#### 2. Multi-Step Exploit Simulation

Tools like Nikto and Nuclei fire single HTTP requests and check responses. SAPTARA's Simulator executes **multi-step attack chains** that require state across multiple requests:

- **Stored XSS**: POST a payload, then GET a different page to confirm it executes.
- **Second-order SQL injection**: Insert a payload, trigger it via a separate action.
- **Race conditions**: Send concurrent requests to exploit one-time-use logic.
- **JWT algorithm confusion (RS256 → HS256)**: Forge a token using the public key as the HMAC secret.
- **CSRF token bypass**: Three distinct bypass variants, not just a header check.
- **IDOR enumeration**: Systematically probe 5 resource types for access control failures.

Burp Suite Pro can do some of this manually. No open-source tool does it automatically as part of a pipeline.

#### 3. Microservices Architecture

SAPTARA is the only open-source web security tool built as a proper microservices system:

- Each stage is an independent service with its own API, its own database writes, and its own Prometheus metrics.
- Services can be scaled, replaced, or extended independently.
- The Orchestrator is decoupled from execution — it coordinates but does not scan.

ZAP, Nikto, w3af, and Nuclei are all monolithic single-process tools.

#### 4. Persistence and Crash Recovery

All tools above lose their state if the process is killed mid-scan. SAPTARA checkpoints every stage result to PostgreSQL before proceeding. On restart, the Orchestrator and all services restore their in-memory cache from the database. A scan interrupted at the Simulator stage does not re-run the Scanner.

#### 5. Production-Grade Observability

No existing open-source scanner ships with:
- Prometheus metrics on every service
- Loki log aggregation with structured label extraction
- A Grafana dashboard that auto-provisions on first boot (no manual import)
- Alerting rules for service health, vulnerability rates, Redis, and PostgreSQL

Burp Suite Enterprise has dashboards, but it is a commercial product.

#### 6. API-First Design

SAPTARA is fully API-driven. Every operation — start scan, check status, fetch results, cancel — is a REST call. This makes it natively integrable into CI/CD pipelines, security automation workflows, and custom tooling. ZAP has an API but it was added later and is not the primary interface. Nikto and Nuclei are CLI-only.

#### 7. Authenticated Target Support

ScanConfig supports `auth_token`, `auth_headers`, and `custom_headers`, allowing SAPTARA to test authenticated endpoints that require a session or bearer token. Most free scanners either do not support this or require complex proxy configuration.

### 10.3 Summary Table

| Feature                              | SAPTARA | ZAP  | Burp Suite | Nikto | Nuclei | Metasploit |
|--------------------------------------|---------|------|------------|-------|--------|------------|
| Multi-stage pipeline with feedback   | ✅      | ❌   | ❌         | ❌    | ❌     | ❌         |
| Multi-step exploit simulation        | ✅      | ❌   | ✅ (manual)| ❌    | ❌     | ✅ (manual)|
| Microservices architecture           | ✅      | ❌   | ❌         | ❌    | ❌     | ❌         |
| Crash recovery / DB persistence      | ✅      | ❌   | ❌         | ❌    | ❌     | ❌         |
| Built-in Prometheus + Grafana        | ✅      | ❌   | ❌ (paid)  | ❌    | ❌     | ❌         |
| API-first design                     | ✅      | ⚠️   | ⚠️         | ❌    | ❌     | ❌         |
| Authenticated target support         | ✅      | ✅   | ✅         | ⚠️    | ⚠️     | ✅         |
| Open source                          | ✅      | ✅   | ❌         | ✅    | ✅     | ✅         |
| OWASP Top 10 2025 coverage           | ✅      | ✅   | ✅         | ⚠️    | ⚠️     | ⚠️         |
| JWT algorithm confusion attack       | ✅      | ❌   | ✅ (manual)| ❌    | ❌     | ❌         |
| Race condition testing               | ✅      | ❌   | ✅ (manual)| ❌    | ❌     | ❌         |

✅ = supported natively · ⚠️ = partial / requires configuration · ❌ = not supported

---

## 11. Technical Glossary

**API Key Authentication**
A simple authentication mechanism where a secret string is passed in a request header (`X-API-Key`). The server validates it against a list of known keys. SAPTARA uses this to protect all write and read endpoints.

**Async / Asyncio**
Python's built-in concurrency model using coroutines. SAPTARA uses `async/await` throughout so that waiting for HTTP responses does not block the process — multiple tests can be in-flight simultaneously.

**Background Task (FastAPI)**
A function that runs after the HTTP response is sent. SAPTARA uses this to start scans without making the client wait — the API returns immediately with a scan ID, and the scan runs in the background.

**CORS (Cross-Origin Resource Sharing)**
A browser security mechanism that controls which origins can make requests to a server. A misconfigured CORS policy (e.g., `Access-Control-Allow-Origin: *` with credentials) can allow malicious sites to make authenticated requests on behalf of a user.

**CSRF (Cross-Site Request Forgery)**
An attack where a malicious site tricks a user's browser into making an authenticated request to another site. Defences include CSRF tokens (unique per-session values that must be submitted with state-changing requests) and `SameSite` cookie attributes.

**DAST (Dynamic Application Security Testing)**
Testing a running application by sending real HTTP requests and observing responses. Contrasted with SAST (static analysis of source code). SAPTARA is a DAST tool.

**Docker Compose**
A tool for defining and running multi-container Docker applications. SAPTARA's entire stack — 11 services — is defined in a single `docker-compose.yml` and started with one command.

**FastAPI**
A modern Python web framework for building APIs. It uses Python type hints to auto-generate OpenAPI documentation and validate request/response schemas. All four SAPTARA services are built with FastAPI.

**Grafana**
An open-source analytics and visualisation platform. SAPTARA uses it to display dashboards sourced from Prometheus (metrics) and Loki (logs).

**GraphQL Introspection**
A feature of GraphQL APIs that allows clients to query the schema itself — discovering all types, queries, and mutations. If left enabled in production, it gives attackers a complete map of the API surface.

**IDOR (Insecure Direct Object Reference)**
A vulnerability where an application exposes internal object identifiers (e.g., `/user/1234`) without verifying that the requesting user is authorised to access that object. An attacker can enumerate IDs to access other users' data.

**IST (Indian Standard Time)**
UTC+5:30. All SAPTARA timestamps are stored and displayed in IST using a shared `timezone.py` utility.

**JWT (JSON Web Token)**
A compact, URL-safe token format used for authentication. A JWT has three parts: header (algorithm), payload (claims), and signature. The RS256→HS256 algorithm confusion attack exploits servers that accept both algorithms — an attacker signs a token with the server's public key using HMAC, and the server verifies it thinking it is a symmetric signature.

**Loki**
A log aggregation system by Grafana Labs. Unlike Elasticsearch, Loki indexes only labels (not the full log content), making it lightweight. Logs are queried using LogQL.

**LogQL**
Loki's query language. Similar to PromQL but for logs. Supports label filtering (`{service="scanner"}`) and line filtering (`|= "ERROR"`).

**Microservices**
An architectural style where an application is built as a collection of small, independently deployable services, each responsible for a specific function. SAPTARA has four application services (Orchestrator, Scanner, Simulator, Validator) plus infrastructure services.

**Null-byte Sanitisation**
Removing `\x00` (null byte) characters from strings before inserting into PostgreSQL. Null bytes in text fields cause PostgreSQL to reject the insert. SAPTARA's `sanitize()` function strips them from all payload, details, and recommendations fields.

**OWASP Top 10**
A standard awareness document published by the Open Web Application Security Project listing the ten most critical web application security risks. SAPTARA V2 maps all 22 test categories to the 2025 edition of this list.

**Payload**
In security testing, a specially crafted input string designed to trigger a vulnerability. For example, `' OR '1'='1` is a SQL injection payload. SAPTARA maintains a payload database in `payloads.py`.

**Pipeline**
A sequence of processing stages where the output of one stage becomes the input of the next. SAPTARA's pipeline is Scanner → Simulator → Validator, and this order is fixed.

**PostgreSQL**
An open-source relational database. SAPTARA uses it as the persistent store for all scan jobs and test results, accessed via SQLAlchemy with the asyncpg driver.

**Prometheus**
An open-source monitoring system that scrapes metrics from HTTP endpoints at regular intervals and stores them as time-series data. SAPTARA services expose metrics at `/metrics` in the Prometheus exposition format.

**PromQL**
Prometheus Query Language. Used to query and aggregate time-series metrics. Example: `rate(saptara_scans_total[5m])` gives the per-second scan rate over the last 5 minutes.

**Promtail**
A log collection agent by Grafana Labs. It tails log files or Docker container logs and ships them to Loki with labels attached.

**Race Condition**
A vulnerability where the outcome of an operation depends on the timing of concurrent requests. For example, a "use once" coupon code that can be redeemed multiple times if two requests arrive simultaneously before either is marked as used.

**Redis**
An in-memory data structure store used as a cache, message broker, or session store. SAPTARA includes Redis as "The Messenger" in its architecture.

**REST (Representational State Transfer)**
An architectural style for APIs using standard HTTP methods (GET, POST, PUT, DELETE) and stateless request/response cycles. All SAPTARA service APIs are RESTful.

**Second-order SQL Injection**
A SQL injection variant where the payload is stored in the database first (appearing safe), then retrieved and used unsafely in a later query. Single-pass scanners miss this because the injection and execution happen in separate requests.

**Session Fixation**
An attack where an attacker sets a known session ID before the victim authenticates, then uses that same ID to hijack the authenticated session.

**SQLAlchemy**
A Python SQL toolkit and ORM. SAPTARA uses the async version (`AsyncSession`) with the `asyncpg` driver for non-blocking database operations.

**SSRF (Server-Side Request Forgery)**
A vulnerability where an attacker can make the server issue HTTP requests to internal resources (e.g., `http://169.254.169.254/` for cloud metadata) by supplying a URL as input.

**Stored XSS (Cross-Site Scripting)**
An XSS variant where the malicious script is stored on the server (e.g., in a comment or profile field) and executed when another user views the page. Contrasted with reflected XSS, where the payload is in the URL and only affects the user who clicks it.

**UUID (Universally Unique Identifier)**
A 128-bit identifier formatted as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`. SAPTARA uses UUIDs as primary keys for all scan jobs and test results.

**Uvicorn**
An ASGI web server for Python. SAPTARA services run on Uvicorn, which handles the async event loop and HTTP connections.

**WAF (Web Application Firewall)**
A security layer that filters and monitors HTTP traffic between a web application and the internet. SAPTARA's Validator checks whether a WAF or bot protection layer is active.

**XXE (XML External Entity) Injection**
A vulnerability in XML parsers that allows an attacker to read local files or make server-side requests by defining a custom XML entity that references an external resource.

---

## 12. Abbreviations

| Abbreviation | Full Form                                              |
|--------------|--------------------------------------------------------|
| API          | Application Programming Interface                     |
| ASGI         | Asynchronous Server Gateway Interface                  |
| CORS         | Cross-Origin Resource Sharing                          |
| CSRF         | Cross-Site Request Forgery                             |
| CSP          | Content Security Policy                                |
| DAST         | Dynamic Application Security Testing                  |
| DB           | Database                                               |
| DNS          | Domain Name System                                     |
| DNSBL        | DNS-based Blackhole List                               |
| HSTS         | HTTP Strict Transport Security                         |
| HTTP         | Hypertext Transfer Protocol                            |
| HTTPS        | Hypertext Transfer Protocol Secure                     |
| IDOR         | Insecure Direct Object Reference                       |
| IST          | Indian Standard Time                                   |
| JSON         | JavaScript Object Notation                             |
| JSONB        | JSON Binary (PostgreSQL storage format)                |
| JWT          | JSON Web Token                                         |
| LogQL        | Loki Query Language                                    |
| ORM          | Object-Relational Mapper                               |
| OWASP        | Open Web Application Security Project                  |
| PK           | Primary Key                                            |
| FK           | Foreign Key                                            |
| PromQL       | Prometheus Query Language                              |
| REST         | Representational State Transfer                        |
| SAPTARA      | Security Assessment Pipeline with Threat Analysis, Reconnaissance, and Automation |
| SAST         | Static Application Security Testing                    |
| SQL          | Structured Query Language                              |
| SQLi         | SQL Injection                                          |
| SSL          | Secure Sockets Layer                                   |
| SSRF         | Server-Side Request Forgery                            |
| TLS          | Transport Layer Security                               |
| TZ           | Timezone                                               |
| URL          | Uniform Resource Locator                               |
| UUID         | Universally Unique Identifier                          |
| WAF          | Web Application Firewall                               |
| XSS          | Cross-Site Scripting                                   |
| XXE          | XML External Entity                                    |
| YAML         | YAML Ain't Markup Language                             |

---

*"In unity, the seven relics find their strength."*
