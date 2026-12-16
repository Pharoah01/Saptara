# Changelog

All notable changes to **SAPTARA** are documented in this file.

## [2.0.0] - 2026-12-16

### Added
- **Real Security Tools & Threat-Intel API Engine** (`shared/utils/tool_runner.py`, `services/scanner/tool_integrations.py`):
  - **Nuclei** (`-jsonl`) template scanning mapped to OWASP 2025 categories
  - **SQLMap** CLI & **sqlmapapi** REST integration (`SQLMAP_API_URL` / `sqlmap_api_url`)
  - **SSLyze** JSON analysis for weak TLS protocols, Heartbleed, CCS Injection, and ROBOT
  - **WafW00f** WAF & bot-mitigation fingerprinting in both Scanner and Validator
  - **WhatWeb** technology fingerprinting chained into **OSV.dev** (`api.osv.dev/v1/querybatch`) live CVE/GHSA lookup
  - **Nikto**, **FFUF**, and **Nmap** structured output integrations
  - **crt.sh** Certificate Transparency API & **dnspython** SPF/DMARC/CAA DNS security checks
- **Scan Execution Modes** (`ScanMode`: `hybrid`, `tools_only`, `payloads_only`) and `enabled_tools` filtering on `ScanConfig`.
- **Tool Discovery API & CLI**: `GET /tools` on Scanner & Orchestrator, `GET /api/tools` in Dashboard, and `saptara tools` + `--mode`/`--tools`/`--version` flags in `cli.py`.
- **Next.js 14 Web Dashboard** (`dashboard/` on port `3001`) with scan launcher, live pipeline status, results explorer, history, targets, and tool readiness view.
- **OWASP Top 10 (2025) Coverage** expanded from 17 to 22 categories (`broken_access_control`, `api_security`, `auth_flow_testing`, `supply_chain`, `error_handling`) plus multi-step simulator chains.

### Fixed
- Updated `cli.py` `ALL_CATEGORIES` from 17 to all 22 OWASP 2025 categories so CLI scans no longer omit the 5 V2 categories.
- Fixed `services/orchestrator/main.py` `_findings_to_scenarios` category normalization so human-readable Scanner `TestResult.category` labels properly trigger Simulator `advanced_attacks` and `penetration_testing`.
- Fixed `docker-compose.yml` `scanner` service `SERVICE_NAME` environment variable (`simulator` -> `scanner`).

### Changed
- Revised framework version from `1.0.0` to `2.0.0` across `setup.py`, all FastAPI microservices, `cli.py`, `dashboard`, `ScanConfig` user-agent (`SAPTARA/2.0`), `README.md`, and `SAPTARA_DOCUMENTATION.md`.

## [1.0.0] - 2026-04-14

### Added
- Initial release of SAPTARA microservices pipeline (Orchestrator, Scanner, Simulator, Validator), CLI (`saptara`), PostgreSQL/Redis persistence, and Prometheus/Loki/Grafana monitoring.
