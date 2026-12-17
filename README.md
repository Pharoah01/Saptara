# SAPTARA

**Automated web application security assessment framework**

SAPTARA runs a fixed **Scanner → Simulator → Validator** pipeline, stores assessment results in PostgreSQL, and provides a CLI, REST APIs, and a web dashboard.

[![Version](https://img.shields.io/badge/Version-2.0.0-purple)](./CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green?logo=fastapi)](https://fastapi.tiangolo.com)
[![Dashboard](https://img.shields.io/badge/Dashboard-Next.js%2014-black?logo=next.js)](./dashboard)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docker.com)
[![License](https://img.shields.io/badge/License-SAPTARA%20Academic-orange)](./LICENSE)

> **Authorization required:** Run assessments only against systems you own or are explicitly authorized to test.

## Documentation

This README is the project entry point. The [complete project documentation](./SAPTARA_DOCUMENTATION.md) contains the detailed reference.

| If you need to… | Go to… |
|---|---|
| Understand the architecture and pipeline | [Architecture and services](./SAPTARA_DOCUMENTATION.md#2-architecture) · [Pipeline](./SAPTARA_DOCUMENTATION.md#3-pipeline) |
| Configure or run the API | [Configuration](./SAPTARA_DOCUMENTATION.md#8-configuration) · [API reference](./SAPTARA_DOCUMENTATION.md#5-api-reference) |
| Use the command-line interface | [CLI reference](./SAPTARA_DOCUMENTATION.md#7-cli-reference) |
| Set up monitoring or inspect stored results | [Monitoring](./SAPTARA_DOCUMENTATION.md#6-monitoring-stack) · [Database schema](./SAPTARA_DOCUMENTATION.md#9-database-schema) |
| Look up project terms | [Glossary](./SAPTARA_DOCUMENTATION.md#11-technical-glossary) |

## Quick start

### Requirements

- Docker Engine 24.0+ and Docker Compose v2
- Python 3.11+ for the CLI

### Start the services

```bash
git clone https://github.com/Pharoah01/Saptara.git
cd Saptara
cp .env.example .env
```

Set a unique `API_KEYS` value in `.env`; do not commit the file or share the key. Then build and start the stack:

```bash
docker compose build
docker compose up -d
curl http://localhost:8000/health
```

Install the CLI when needed:

```bash
python -m pip install -e .
saptara --help
```

See [Configuration](./SAPTARA_DOCUMENTATION.md#8-configuration) for environment variables and [CLI reference](./SAPTARA_DOCUMENTATION.md#7-cli-reference) for commands.

## Development

Run the test suite with:

```bash
python -m pytest tests/ -v
```

## Repository layout

```text
dashboard/              Next.js web dashboard
services/               Orchestrator, scanner, simulator, and validator
shared/                 Shared models, utilities, authentication, and database code
monitoring/             Prometheus, Grafana, and log-aggregation configuration
tests/                  Python test suite
README.md               Project entry point and quick start
SAPTARA_DOCUMENTATION.md Detailed architecture and API reference
```

## License

See [LICENSE](./LICENSE) for the SAPTARA Academic and Research License.
