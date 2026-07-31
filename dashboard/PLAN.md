# SAPTARA Web Dashboard — Architecture & Page Plan

> The Eighth Relic — The Eye (Drishti)

---

## Technology Stack

| Layer | Choice | Rationale |
|-------|--------|-----------|
| Framework | **Next.js 14 (App Router)** | SSR for fast loads, API routes for proxy, React ecosystem |
| Styling | **Tailwind CSS + shadcn/ui** | Consistent design system, dark-mode ready, accessible |
| Charts | **Recharts** | Lightweight, composable, works with React |
| State | **TanStack Query (React Query)** | Caching, polling, background refetch for live scan status |
| HTTP | **Axios** | Clean API client with interceptors for auth |
| Icons | **Lucide React** | Consistent icon set, tree-shakeable |
| Port | **3001** | Avoids conflict with Grafana (3000) |

---

## Service Integration

```
┌─────────────────────────────────────────────────────┐
│              WEB DASHBOARD :3001                     │
│   Next.js · Tailwind · shadcn/ui · Recharts         │
└──────────────────────┬──────────────────────────────┘
                       │  /api/* proxy routes
                       │
┌──────────────────────▼──────────────────────────────┐
│              ORCHESTRATOR :8000                      │
│   Existing REST API (no changes needed)             │
│                                                     │
│   Endpoints consumed:                               │
│   ├── GET  /health                                  │
│   ├── POST /orchestrate                             │
│   ├── GET  /orchestration                           │
│   ├── GET  /orchestration/{id}/status               │
│   ├── GET  /orchestration/{id}/results              │
│   ├── DELETE /orchestration/{id}                    │
│   └── GET  /services                                │
└─────────────────────────────────────────────────────┘
                       │
         ┌─────────────┼─────────────┐
         │             │             │
    Scanner       Simulator     Validator
     :8001          :8003         :8002
```

**Key Principle:** The dashboard is a pure consumer of the existing Orchestrator API. No backend modifications required. Authentication is handled by proxying the API key through Next.js API routes (never exposed to the browser).

---

## Pages & Components

### 1. Dashboard (Home) — `/`

**Purpose:** At-a-glance overview of security posture.

**Sections:**
- **Stats Cards** — Total scans, Active scans, Total vulnerabilities found, Critical count
- **Recent Scans** — Last 5 scans with status, target, severity breakdown (mini bar chart)
- **Severity Distribution** — Donut chart (Critical/High/Medium/Low)
- **Category Heatmap** — Which OWASP categories have the most findings
- **Service Health** — Live status of Scanner, Simulator, Validator, DB

**API Calls:**
- `GET /orchestration` → scan history
- `GET /health` → service status
- `GET /orchestration/{id}/results` → aggregate results for charts

---

### 2. New Scan — `/scan/new`

**Purpose:** Configure and launch a new assessment.

**Sections:**
- **Target Input** — URL field with protocol auto-detection, optional target name
- **Category Selection** — Checkbox grid of all 20 categories with OWASP mapping labels
  - Quick presets: "All", "OWASP Top 10 Core", "Injection Only", "Access Control", "Auth & Session"
- **Intensity Picker** — Radio: Light / Medium / Heavy with description tooltips
- **Advanced Options** (collapsible):
  - Custom headers (key-value pairs)
  - Auth token / Bearer token field
  - Timeout, delay, max concurrent
  - Excluded endpoints (comma-separated)
  - Custom user agent
- **Launch Button** — Starts scan, redirects to live status page

**API Calls:**
- `POST /orchestrate` with assembled ScanConfig

---

### 3. Scan Status (Live) — `/scan/{id}`

**Purpose:** Real-time pipeline progress monitoring.

**Sections:**
- **Pipeline Stepper** — Visual 3-step flow: Scanner → Simulator → Validator
  - Each step shows: running/completed/failed state with elapsed time
  - Animated pulse on active stage
- **Progress Bar** — Percentage with stage label
- **Live Log Feed** — Streaming updates (poll every 2s)
- **Quick Stats** — Tests run so far, vulnerabilities found so far
- **Actions** — Cancel button, View Results (when done)

**API Calls:**
- `GET /orchestration/{id}/status` (polled every 2-3s via React Query)
- `GET /orchestration/{id}/results` (on completion)

---

### 4. Results — `/scan/{id}/results`

**Purpose:** Full findings exploration and analysis.

**Sections:**
- **Summary Bar** — Total / Vulnerable / Passed / Blocked / Errors
- **Severity Chart** — Bar chart by severity level
- **Stage Tabs** — Scanner | Simulator | Validator (filter results per stage)
- **Findings Table** — Sortable, filterable table:
  - Columns: Status, Severity, Category, Test Name, Endpoint, Response Code, Time
  - Filters: Status dropdown, Severity dropdown, Category dropdown, Search
  - Expandable rows showing: Full details, Payload, Recommendations, Evidence
- **Category Breakdown** — Accordion by category with pass/fail/vuln counts
- **Export Options** — Download JSON, Download PDF report, Copy to clipboard

**API Calls:**
- `GET /orchestration/{id}/results`

---

### 5. Scan History — `/history`

**Purpose:** All past scans with comparison.

**Sections:**
- **Scan Table** — Sortable list of all scans:
  - Columns: Target, Status, Progress, Categories, Findings (Critical/High/Med/Low), Duration, Date
  - Row click → navigates to results
- **Filters** — By target, status, date range, severity
- **Comparison Mode** — Select 2 scans → side-by-side diff of findings (new/fixed/persistent)
- **Target Grouping** — Group scans by target domain to see trends over time

**API Calls:**
- `GET /orchestration`
- `GET /orchestration/{id}/results` (for comparison)

---

### 6. Targets — `/targets`

**Purpose:** Manage and track recurring targets.

**Sections:**
- **Target List** — Saved targets with last scan date, last findings summary
- **Add Target** — Quick form: URL + name + default intensity + default categories
- **Target Detail** — Scan history for a specific target, trend charts (findings over time)
- **Quick Scan** — One-click re-scan with saved settings

**Storage:** LocalStorage or browser IndexedDB (no backend changes needed). Optionally persisted via a simple JSON config file.

---

### 7. Settings — `/settings`

**Purpose:** Dashboard configuration.

**Sections:**
- **API Configuration** — Orchestrator URL, API key (stored in session/env)
- **Appearance** — Dark/Light mode toggle, accent color
- **Notifications** — Browser notifications on scan completion
- **Export Defaults** — Default format, auto-save location

---

## Shared Components

| Component | Usage |
|-----------|-------|
| `SeverityBadge` | Colored pill: CRITICAL (red), HIGH (orange), MEDIUM (yellow), LOW (green) |
| `StatusIcon` | Icon + color per status: VULN, PASS, BLOCKED, ERROR |
| `PipelineStepper` | 3-step visual progress indicator |
| `StatsCard` | Metric card with icon, value, label, trend arrow |
| `FindingsTable` | Reusable sortable/filterable data table |
| `CategoryChip` | OWASP category tag with color |
| `ServiceHealthDot` | Green/yellow/red dot with tooltip |
| `LoadingStates` | Skeleton loaders for all data-dependent sections |
| `EmptyStates` | Friendly messaging when no data exists |

---

## Docker Integration

```yaml
# Addition to docker-compose.yml
dashboard:
  build:
    context: ./dashboard
    dockerfile: Dockerfile
  ports:
    - "3001:3001"
  environment:
    - ORCHESTRATOR_URL=http://orchestrator:8000
    - API_KEY=${API_KEYS:-saptara-dev-key-change-me}
  depends_on:
    - orchestrator
  networks:
    - saptara-network
```

---

## File Structure

```
dashboard/
├── Dockerfile
├── package.json
├── next.config.js
├── tailwind.config.js
├── tsconfig.json
├── .env.local.example
├── public/
│   └── favicon.ico
├── src/
│   ├── app/
│   │   ├── layout.tsx              # Root layout (nav, theme)
│   │   ├── page.tsx                # Dashboard home
│   │   ├── scan/
│   │   │   ├── new/page.tsx        # New scan form
│   │   │   └── [id]/
│   │   │       ├── page.tsx        # Live scan status
│   │   │       └── results/page.tsx # Full results view
│   │   ├── history/page.tsx        # Scan history
│   │   ├── targets/page.tsx        # Target management
│   │   └── settings/page.tsx       # Settings
│   ├── components/
│   │   ├── ui/                     # shadcn/ui primitives
│   │   ├── layout/
│   │   │   ├── Sidebar.tsx
│   │   │   ├── Header.tsx
│   │   │   └── Footer.tsx
│   │   ├── dashboard/
│   │   │   ├── StatsCards.tsx
│   │   │   ├── RecentScans.tsx
│   │   │   ├── SeverityChart.tsx
│   │   │   └── CategoryHeatmap.tsx
│   │   ├── scan/
│   │   │   ├── ScanForm.tsx
│   │   │   ├── CategorySelector.tsx
│   │   │   ├── PipelineStepper.tsx
│   │   │   └── LiveProgress.tsx
│   │   ├── results/
│   │   │   ├── FindingsTable.tsx
│   │   │   ├── SeverityBadge.tsx
│   │   │   ├── StatusIcon.tsx
│   │   │   ├── CategoryBreakdown.tsx
│   │   │   └── FindingDetail.tsx
│   │   └── shared/
│   │       ├── StatsCard.tsx
│   │       ├── ServiceHealth.tsx
│   │       └── LoadingStates.tsx
│   ├── lib/
│   │   ├── api.ts                  # API client (axios instance)
│   │   ├── types.ts                # TypeScript interfaces matching backend models
│   │   └── utils.ts                # Helpers (formatters, color mappers)
│   └── hooks/
│       ├── useScanStatus.ts        # React Query hook for polling scan status
│       ├── useScanResults.ts       # React Query hook for results
│       └── useServiceHealth.ts     # React Query hook for health
└── README.md
```

---

## API Proxy Pattern (Security)

The dashboard uses Next.js API routes as a proxy to avoid exposing the API key to the browser:

```
Browser → /api/orchestrate (Next.js API route) → Orchestrator :8000/orchestrate
```

```typescript
// src/app/api/orchestrate/route.ts
export async function POST(req: Request) {
  const body = await req.json();
  const resp = await fetch(`${process.env.ORCHESTRATOR_URL}/orchestrate`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": process.env.API_KEY!,
    },
    body: JSON.stringify(body),
  });
  return Response.json(await resp.json(), { status: resp.status });
}
```

---

## Responsive Design

- **Desktop** (≥1024px): Full sidebar navigation, multi-column layouts
- **Tablet** (768–1023px): Collapsible sidebar, stacked cards
- **Mobile** (≤767px): Bottom navigation, single column, swipeable cards

---

## Color Scheme (Dark Mode Default)

| Element | Color |
|---------|-------|
| Background | `#0f1117` (near-black) |
| Card background | `#1a1d27` |
| Primary accent | `#06b6d4` (cyan-500) |
| Critical | `#ef4444` (red-500) |
| High | `#f97316` (orange-500) |
| Medium | `#eab308` (yellow-500) |
| Low | `#22c55e` (green-500) |
| Passed | `#06b6d4` (cyan-500) |
| Text primary | `#f8fafc` (slate-50) |
| Text secondary | `#94a3b8` (slate-400) |
