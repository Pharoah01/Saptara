from __future__ import annotations

import html
import json
from typing import Any, Dict, List

from .vapt_standards import compute_vapt_summary
from .vapt_advisory import build_vapt_advisory_program


def _collect_results(orchestration: Dict[str, Any]) -> List[Dict[str, Any]]:
    svc_results = orchestration.get("service_results") or {}
    items: List[Dict[str, Any]] = []
    for svc in ("scanner", "simulator", "validator"):
        batch = ((svc_results.get(svc) or {}).get("results") or {}).get("results") or []
        items.extend(batch)
    return items


def generate_markdown_report(orchestration: Dict[str, Any]) -> str:
    cfg = orchestration.get("config") or {}
    target = cfg.get("target_url", "Unknown")
    summary = compute_vapt_summary(orchestration)
    results = _collect_results(orchestration)
    issues = [r for r in results if r.get("status") in ("vulnerable", "failed")]

    lines = [
        f"# SAPTARA v2.0.0 — VAPT Assessment Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Orchestration ID:** `{orchestration.get('orchestration_id', '')}`",
        f"- **Overall Risk Rating:** **{summary['risk_rating']}** (Max CVSS: `{summary['max_cvss']}`)",
        f"- **Scan Mode:** `{cfg.get('scan_mode', 'hybrid')}` | **Intensity:** `{cfg.get('intensity', 'medium')}`",
        f"- **Tools Used:** {', '.join(f'`{t}`' for t in summary['tools_used']) or '`saptara-engine`'}",
        "",
        "## Executive Summary",
        "",
        f"| Total Checks | Vulnerable | Failed Defenses | Passed/Blocked | Critical | High | Medium | Low |",
        f"|---|---|---|---|---|---|---|---|",
        f"| {summary['total_checks']} | {summary['status_counts']['vulnerable']} | "
        f"{summary['status_counts']['failed']} | "
        f"{summary['status_counts']['passed'] + summary['status_counts']['blocked']} | "
        f"{summary['severity_counts']['critical']} | {summary['severity_counts']['high']} | "
        f"{summary['severity_counts']['medium']} | {summary['severity_counts']['low']} |",
        "",
        "## Detailed Findings & Execution Proof",
        "",
    ]

    if not issues:
        lines.append("_No exploitable vulnerabilities or failed defensive checks were recorded._")
    else:
        for idx, r in enumerate(issues, 1):
            meta = r.get("metadata") or {}
            ev = r.get("evidence") or {}
            tool = meta.get("tool") or ev.get("tool") or "saptara-engine"
            sev = (r.get("vulnerability_level") or "info").upper()
            lines.extend([
                f"### {idx}. [{sev}] {r.get('test_name', 'Finding')}",
                f"- **Category:** {r.get('category')} | **Phase:** {meta.get('vapt_phase', r.get('service_name'))} | **Tool:** `{tool}`",
                f"- **Standard:** {meta.get('owasp_2025', '—')} | **{meta.get('cwe', '—')}** | **CVSS:** `{meta.get('cvss_score', '—')}`",
                f"- **Request:** `{r.get('method', 'GET')} {r.get('target_url', '')}` (HTTP `{r.get('response_code', '—')}`, `{r.get('response_time') or 0:.2f}s`)",
                f"- **What Happened:** {r.get('details') or '—'}",
            ])
            if r.get("payload"):
                lines.append(f"- **Probe / Payload:** `{r.get('payload')}`")
            if ev:
                lines.append(f"- **Proof / Evidence:** `{json.dumps(ev, default=str)}`")
            if r.get("recommendations"):
                lines.append(f"- **Remediation:** {r.get('recommendations')}")
            lines.append("")

    advisory = build_vapt_advisory_program(orchestration)
    lines.extend(["## VAPT Security Advisory & Hardening Roadmap", ""])
    if not advisory["advisories"]:
        lines.append("_All evaluated security controls met baseline expectations._")
    else:
        for adv in advisory["advisories"]:
            lines.extend([
                f"### [{adv['priority']} · {adv['sla']}] {adv['title']}",
                f"- **Occurrences:** {adv['occurrences']} | **CWE:** {adv.get('cwe') or '—'} | **Max CVSS:** `{adv['max_cvss']}`",
                f"- **Root Cause:** {adv['root_cause']}",
                f"- **Business Impact:** {adv['business_impact']}",
                "- **Remediation Steps:**",
            ])
            for step in adv["remediation_steps"]:
                lines.append(f"  1. {step}")
            if adv.get("hardening_snippet"):
                lines.extend(["- **Hardening Example:**", "  ```", f"  {adv['hardening_snippet']}", "  ```"])
            lines.extend([f"- **Retest Verification:** {adv['verification_steps']}", ""])

    return "\n".join(lines)


def generate_html_report(orchestration: Dict[str, Any]) -> str:
    cfg = orchestration.get("config") or {}
    target = html.escape(str(cfg.get("target_url", "Unknown")))
    oid = html.escape(str(orchestration.get("orchestration_id", "")))
    summary = compute_vapt_summary(orchestration)
    results = _collect_results(orchestration)
    issues = [r for r in results if r.get("status") in ("vulnerable", "failed")]

    rows_html = []
    for r in issues:
        meta = r.get("metadata") or {}
        ev = r.get("evidence") or {}
        tool = html.escape(str(meta.get("tool") or ev.get("tool") or "saptara-engine"))
        sev = html.escape(str((r.get("vulnerability_level") or "info").upper()))
        ev_json = html.escape(json.dumps(ev, indent=2, default=str))
        payload = html.escape(str(r.get("payload") or ""))
        rows_html.append(
            f"""
            <div class="finding">
              <div class="finding-head">
                <span class="badge sev-{sev.lower()}">{sev}</span>
                <strong>{html.escape(str(r.get('test_name', '')))}</strong>
                <span class="meta">{html.escape(str(r.get('category', '')))} · {tool} · {html.escape(str(meta.get('cwe', '')))} · CVSS {html.escape(str(meta.get('cvss_score', '—')))}</span>
              </div>
              <p class="req"><code>{html.escape(str(r.get('method', 'GET')))} {html.escape(str(r.get('target_url', '')))}</code> · HTTP {html.escape(str(r.get('response_code', '—')))}</p>
              <p><strong>What happened:</strong> {html.escape(str(r.get('details', '')))}</p>
              {f'<p><strong>Probe / Payload:</strong> <code>{payload}</code></p>' if payload else ''}
              <pre>{ev_json}</pre>
              {f'<p class="rec"><strong>Remediation:</strong> {html.escape(str(r.get("recommendations", "")))}</p>' if r.get("recommendations") else ''}
            </div>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>SAPTARA VAPT Report — {target}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b0d12; color: #e5e7eb; margin: 0; padding: 32px; line-height: 1.5; }}
  h1, h2 {{ margin: 0 0 12px; }}
  .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin: 20px 0 28px; }}
  .card {{ background: #141821; border: 1px solid #262c3a; border-radius: 8px; padding: 12px 14px; }}
  .card span {{ display: block; font-size: 12px; color: #9ca3af; }}
  .card strong {{ font-size: 20px; }}
  .finding {{ background: #141821; border: 1px solid #262c3a; border-radius: 8px; padding: 16px; margin-bottom: 14px; }}
  .finding-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px; }}
  .meta {{ color: #9ca3af; font-size: 12px; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #7c2d12; color: #fed7aa; }}
  .sev-medium {{ background: #78350f; color: #fde68a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .sev-info {{ background: #374151; color: #e5e7eb; }}
  pre {{ background: #0b0d12; border: 1px solid #262c3a; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
  code {{ color: #93c5fd; }}
  .rec {{ color: #86efac; }}
</style>
</head>
<body>
  <h1>SAPTARA v2.0.0 — VAPT Report</h1>
  <p>Target: <code>{target}</code> · Job ID: <code>{oid}</code> · Risk Rating: <strong>{summary['risk_rating']}</strong> (Max CVSS {summary['max_cvss']})</p>
  <div class="summary">
    <div class="card"><span>Total Checks</span><strong>{summary['total_checks']}</strong></div>
    <div class="card"><span>Vulnerable</span><strong>{summary['status_counts']['vulnerable']}</strong></div>
    <div class="card"><span>Critical</span><strong>{summary['severity_counts']['critical']}</strong></div>
    <div class="card"><span>High</span><strong>{summary['severity_counts']['high']}</strong></div>
    <div class="card"><span>Medium</span><strong>{summary['severity_counts']['medium']}</strong></div>
    <div class="card"><span>Low</span><strong>{summary['severity_counts']['low']}</strong></div>
  </div>
  <h2>Findings &amp; Proof ({len(issues)})</h2>
  {''.join(rows_html) if rows_html else '<p>No vulnerabilities or failed checks recorded.</p>'}
  {''.join([
      '<h2>VAPT Security Advisory &amp; Hardening Roadmap</h2>',
      *(
          f'<div class="finding"><div class="finding-head"><span class="badge sev-{html.escape(a["severity"])}">{html.escape(a["priority"])} · {html.escape(a["sla"])}</span><strong>{html.escape(a["title"])}</strong><span class="meta">{a["occurrences"]} finding(s) · {html.escape(str(a.get("cwe") or ""))}</span></div><p><strong>Root Cause:</strong> {html.escape(a["root_cause"])}</p><p><strong>Impact:</strong> {html.escape(a["business_impact"])}</p><ul>'
          + ''.join(f'<li>{html.escape(s)}</li>' for s in a['remediation_steps'])
          + '</ul>'
          + (f'<pre>{html.escape(a["hardening_snippet"])}</pre>' if a.get('hardening_snippet') else '')
          + f'<p class="rec"><strong>Verification:</strong> {html.escape(a["verification_steps"])}</p></div>'
          for a in build_vapt_advisory_program(orchestration)["advisories"]
      )
  ])}
</body>
</html>"""


def generate_sarif_report(orchestration: Dict[str, Any]) -> Dict[str, Any]:
    """Generate SARIF 2.1.0 JSON payload for CI/CD and code-scanning integration."""
    results = _collect_results(orchestration)
    issues = [r for r in results if r.get("status") in ("vulnerable", "failed")]
    rules: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }

    for r in issues:
        meta = r.get("metadata") or {}
        rule_id = f"{meta.get('cwe', 'SAPTARA')}:{r.get('category', 'finding').replace(' ', '_').lower()}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": r.get("category", "Security Finding"),
                "shortDescription": {"text": r.get("test_name", rule_id)},
                "help": {"text": r.get("recommendations") or "Review and remediate."},
                "properties": {
                    "owasp_2025": meta.get("owasp_2025"),
                    "cwe": meta.get("cwe"),
                    "cvss": meta.get("cvss_score"),
                },
            }
        sev = (r.get("vulnerability_level") or "medium").lower()
        sarif_results.append({
            "ruleId": rule_id,
            "level": level_map.get(sev, "warning"),
            "message": {
                "text": f"{r.get('test_name')}: {r.get('details')} | Target: {r.get('method')} {r.get('target_url')}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r.get("target_url", "about:blank")}
                }
            }],
            "properties": {
                "tool": meta.get("tool"),
                "evidence": r.get("evidence"),
                "payload": r.get("payload"),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SAPTARA",
                    "version": "2.0.0",
                    "rules": list(rules.values()),
                }
            },
            "results": sarif_results,
        }],
    }
