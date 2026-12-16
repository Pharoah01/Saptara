#!/usr/bin/env python3
"""
SAPTARA — Automated Web Application Vulnerability Assessment Framework
Design and Implementation of an Automated Web Application Vulnerability
Assessment Framework Using Microservices Architecture
"""

import os
import re
import shutil
import sys
import click
import httpx
import json
import time
from datetime import datetime
from zoneinfo import ZoneInfo
from typing import Dict, Any

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.json import JSON
from rich.text import Text
from rich.rule import Rule
from rich import box
from dotenv import load_dotenv

load_dotenv()

# CRITICAL: Cap Rich console width to avoid 200+ col edge-to-edge stretched boxes on wide terminals.
UI_WIDTH = max(72, min(shutil.get_terminal_size((96, 30)).columns, 96))
console = Console(width=UI_WIDTH)

DEFAULT_ORCHESTRATOR_URL = os.getenv("ORCHESTRATOR_URL", "http://localhost:8000")
DEFAULT_API_KEY = os.getenv("API_KEYS", "").split(",")[0].strip()

_IST = ZoneInfo("Asia/Kolkata")

BANNER = r"""
 ____    _    ____ _____  _    ____      _
/ ___|  / \  |  _ \_   _|/ \  |  _ \   / \
\___ \ / _ \ | |_) || | / _ \ | |_) | / _ \
 ___) / ___ \|  __/ | |/ ___ \|  _ < / ___ \
|____/_/   \_\_|    |_/_/   \_\_| \_\/_/   \_\

  Automated Web Application Vulnerability Assessment Framework
  Scanner  →  Simulator  →  Validator  |  v2.0.0
"""

STAGE_COLORS = {
    "scanner":   "cyan",
    "simulator": "yellow",
    "validator": "green",
}

STATUS_ICONS = {
    "passed":     "[green]PASS[/green]",
    "blocked":    "[blue]BLKD[/blue]",
    "vulnerable": "[red]VULN[/red]",
    "failed":     "[red]FAIL[/red]",
    "error":      "[yellow]ERR [/yellow]",
    "skipped":    "[dim]SKIP[/dim]",
    "running":    "[cyan]RUN [/cyan]",
    "completed":  "[green]DONE[/green]",
    "interrupted":"[yellow]INTR[/yellow]",
}

SEVERITY_COLORS = {
    "critical": "[bold red]CRITICAL[/bold red]",
    "high":     "[red]HIGH    [/red]",
    "medium":   "[yellow]MEDIUM  [/yellow]",
    "low":      "[green]LOW     [/green]",
    "info":     "[blue]INFO    [/blue]",
    "":         "[dim]  —     [/dim]",
}

ALL_CATEGORIES = [
    "sql_injection", "xss", "command_injection", "xxe_injection",
    "ssti", "nosql_injection", "crlf_injection",
    "authentication_bypass", "api_enumeration", "idor", "broken_access_control",
    "ssl_tls_security", "information_disclosure", "js_secrets",
    "security_headers", "cors_misconfiguration", "cache_poisoning", "subdomain_takeover",
    "rate_limiting", "csrf_protection", "auth_flow_testing", "websocket_security",
    "file_upload_security", "deserialization", "cloud_storage", "ssrf",
    "api_security", "http_smuggling", "supply_chain", "error_handling",
    "path_traversal", "bot_detection",
]


#--- Helpers ---

def _print_banner():
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")


def _now_ist() -> str:
    return datetime.now(_IST).strftime("%Y-%m-%d %H:%M:%S IST")


def auth_headers(ctx) -> dict:
    key = ctx.obj.get("api_key", "")
    if not key:
        console.print("[red]  [!] No API key set. Use --api-key or set API_KEYS in .env[/red]")
        raise SystemExit(1)
    return {"X-API-Key": key}


def _save_results(data: dict) -> str:
    os.makedirs("results", exist_ok=True)
    target = data.get("config", {}).get("target_url", "unknown")
    domain = re.sub(r"https?://", "", target).rstrip("/").replace("/", "_")
    domain = re.sub(r"[^\w\-.]", "_", domain)
    timestamp = datetime.now(_IST).strftime("%Y%m%d_%H%M%S")
    path = os.path.join("results", f"{domain}_{timestamp}.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str)
    return path


#--- CLI group ---

@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option("2.0.0", "-V", "--version", prog_name="saptara")
@click.option("--orchestrator-url", default=DEFAULT_ORCHESTRATOR_URL,
              metavar="URL",
              help=f"Orchestrator URL  [default: {DEFAULT_ORCHESTRATOR_URL}]")
@click.option("--api-key", "-k", default=DEFAULT_API_KEY, envvar="API_KEYS",
              metavar="KEY",
              help="API key  [env: API_KEYS]")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
@click.pass_context
def cli(ctx, orchestrator_url, api_key, verbose):
    """
    \b
    SAPTARA — Web Application Vulnerability Assessment
    ===================================================
    Pipeline: Scanner -> Simulator -> Validator

    \b
    Quick start:
      saptara scan -t https://target.com --wait
      saptara status <id> --watch
      saptara results <id>

    \b
    Set API_KEYS in .env to skip --api-key on every command.
    """
    ctx.ensure_object(dict)
    ctx.obj["orchestrator_url"] = orchestrator_url
    ctx.obj["api_key"] = api_key
    ctx.obj["verbose"] = verbose


#--- health ---

@cli.command()
@click.pass_context
def health(ctx):
    """Check health of all services."""
    _print_banner()
    url = ctx.obj["orchestrator_url"]
    console.print(Rule("[bold]Service Health Check[/bold]"))
    console.print(f"  [dim]Endpoint : {url}/health[/dim]")
    console.print(f"  [dim]Time     : {_now_ist()}[/dim]\n")

    try:
        with console.status("  Probing services..."):
            response = httpx.get(f"{url}/health", timeout=10.0)

        if response.status_code != 200:
            console.print(f"  [red][!] Health check failed: HTTP {response.status_code}[/red]")
            return

        data = response.json()
        overall = data.get("status", "unknown")
        color = "green" if overall == "healthy" else "red"
        console.print(f"  Overall Status : [{color}]{overall.upper()}[/{color}]\n")

        table = Table(box=box.SIMPLE_HEAD, show_edge=False, padding=(0, 2))
        table.add_column("SERVICE",       style="bold white",  width=20)
        table.add_column("STATUS",        width=12)
        table.add_column("RESPONSE TIME", style="dim",         width=14)
        table.add_column("ENDPOINT",      style="dim")

        svc_map = {
            "scanner":   ("Scanner",   "http://localhost:8001"),
            "validator": ("Validator", "http://localhost:8002"),
            "simulator": ("Simulator", "http://localhost:8003"),
        }

        rt = f"{response.elapsed.total_seconds():.3f}s"
        table.add_row("Orchestrator", "[green]HEALTHY[/green]", rt, url)

        for svc, svc_data in data.get("services", {}).items():
            st = svc_data.get("status", "unknown")
            rt = f"{svc_data.get('response_time', 0):.3f}s"
            name, ep = svc_map.get(svc, (svc.title(), "—"))
            status_str = "[green]HEALTHY[/green]" if st == "healthy" else \
                         "[red]UNHEALTHY[/red]" if st == "unhealthy" else \
                         "[yellow]UNREACHABLE[/yellow]"
            table.add_row(name, status_str, rt, ep)

        console.print(table)

    except httpx.ConnectError:
        console.print(f"  [red][!] Cannot connect to orchestrator at {url}[/red]")
        console.print("  [dim]Is the stack running?  docker compose up -d[/dim]")
    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


#--- tools ---

@cli.command()
@click.pass_context
def tools(ctx):
    """List real security tools and external API integrations."""
    _print_banner()
    url = ctx.obj["orchestrator_url"]
    key = ctx.obj.get("api_key", "")
    tools_data = None

    if key:
        try:
            resp = httpx.get(f"{url}/tools", headers={"X-API-Key": key}, timeout=5.0)
            if resp.status_code == 200:
                tools_data = resp.json().get("tools")
        except Exception:
            pass

    if tools_data is None:
        from shared.utils.tool_runner import discover_tools
        tools_data = discover_tools()
        console.print(Rule("[bold]Real Security Tools & APIs[/bold]  [dim](local probe)[/dim]"))
    else:
        console.print(Rule("[bold]Real Security Tools & APIs[/bold]  [dim](scanner service)[/dim]"))

    table = Table(box=box.SIMPLE_HEAD, show_edge=False, padding=(0, 2))
    table.add_column("TOOL", style="bold white", width=15)
    table.add_column("KIND", style="dim", width=9)
    table.add_column("STATUS", width=13)
    table.add_column("DESCRIPTION")

    for name, info in tools_data.items():
        avail = "[green]AVAILABLE[/green]" if info.get("available") else "[dim]MISSING[/dim]"
        table.add_row(name, info.get("kind", "—"), avail, info.get("description", ""))

    console.print(table)


#--- scan ---

@cli.command()
@click.option("--target",    "-t", required=True, metavar="URL",
              help="Target URL to scan  (e.g. https://example.com)")
@click.option("--intensity", "-i",
              type=click.Choice(["light", "medium", "heavy"]), default="medium",
              show_default=True, help="Scan intensity level")
@click.option("--mode", "-m",
              type=click.Choice(["hybrid", "tools_only", "payloads_only"]), default="hybrid",
              show_default=True, help="Execution mode (hybrid: real tools/APIs + engine)")
@click.option("--tools", multiple=True, metavar="TOOL",
              help="Specific real tool/API to run (repeatable, e.g. --tools nuclei --tools sslyze)")
@click.option("--sqlmap-api-url", default=None, metavar="URL",
              help="Optional sqlmapapi REST server URL")
@click.option("--categories", "-c", multiple=True, metavar="CATEGORY",
              help="Test category to include (repeatable). Omit for all.")
@click.option("--wait", "-w", is_flag=True,
              help="Block until pipeline completes and print results")
@click.pass_context
def scan(ctx, target, intensity, mode, tools, sqlmap_api_url, categories, wait):
    """
    Launch a full vulnerability assessment pipeline.

    \b
    Pipeline stages:
      [1] Scanner   — 32-category OWASP 2025 VAPT scan (real tools/APIs + probes)
      [2] Simulator — multi-step exploit confirmation
      [3] Validator — security defence verification

    \b
    Examples:
      saptara scan -t https://example.com
      saptara scan -t https://example.com -i light --mode tools_only --wait
      saptara scan -t https://example.com -c sql_injection -c xss --wait

    \b
    Available categories (22):
      sql_injection         xss                     command_injection
      xxe_injection         authentication_bypass   api_enumeration
      idor                  broken_access_control   ssl_tls_security
      information_disclosure security_headers       cors_misconfiguration
      rate_limiting         csrf_protection         auth_flow_testing
      file_upload_security  ssrf                    api_security
      supply_chain          error_handling          path_traversal
      bot_detection
    """
    _print_banner()
    url = ctx.obj["orchestrator_url"]
    headers = auth_headers(ctx)

    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    cats = list(categories) if categories else ALL_CATEGORIES

    config_payload: Dict[str, Any] = {
        "target_url": target,
        "test_categories": cats,
        "intensity": intensity,
        "scan_mode": mode,
        "verbose": ctx.obj["verbose"],
    }
    if tools:
        config_payload["enabled_tools"] = list(tools)
    if sqlmap_api_url:
        config_payload["sqlmap_api_url"] = sqlmap_api_url

    payload = {"config": config_payload}

    console.print(Rule("[bold]Scan Configuration[/bold]"))
    console.print(f"  Target     : [bold cyan]{target}[/bold cyan]")
    console.print(f"  Intensity  : [yellow]{intensity}[/yellow]")
    console.print(f"  Mode       : [magenta]{mode}[/magenta]")
    if tools:
        console.print(f"  Tools      : {', '.join(tools)}")
    console.print(f"  Categories : {len(cats)} selected")
    console.print(f"  Pipeline   : [cyan]Scanner[/cyan] → [yellow]Simulator[/yellow] → [green]Validator[/green]")
    console.print(f"  Started    : {_now_ist()}\n")

    try:
        with console.status("  Submitting scan to orchestrator..."):
            resp = httpx.post(f"{url}/orchestrate", json=payload,
                              headers=headers, timeout=30.0)

        if resp.status_code != 200:
            console.print(f"  [red][!] Failed (HTTP {resp.status_code}): {resp.text}[/red]")
            return

        result = resp.json()
        oid = result["orchestration_id"]

        console.print(f"  [green][+] Pipeline accepted[/green]")
        console.print(f"  Job ID     : [bold]{oid}[/bold]\n")

        if wait:
            _wait_for_completion(url, oid, headers, verbose=ctx.obj.get("verbose", False))
        else:
            console.print(Rule())
            console.print("  [dim]Track progress:[/dim]")
            console.print(f"    python cli.py status {oid} --watch")
            console.print(f"    python cli.py results {oid}")

    except httpx.ConnectError:
        console.print(f"  [red][!] Cannot connect to orchestrator at {url}[/red]")
    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


#--- status ---

@cli.command()
@click.argument("orchestration_id")
@click.option("--watch", "-w", is_flag=True,
              help="Refresh every 3s until scan completes")
@click.pass_context
def status(ctx, orchestration_id, watch):
    """
    Show status of a scan job.

    \b
    Examples:
      saptara status <id>
      saptara status <id> --watch
    """
    url = ctx.obj["orchestrator_url"]
    headers = auth_headers(ctx)

    def _fetch_and_render() -> str:
        resp = httpx.get(f"{url}/orchestration/{orchestration_id}/status",
                         headers=headers, timeout=10.0)
        if resp.status_code != 200:
            console.print(f"  [red][!] HTTP {resp.status_code}: {resp.text}[/red]")
            return "error"

        d = resp.json()
        st = d.get("status", "unknown")
        prog = d.get("progress", 0.0)
        stage = d.get("current_stage", "—")

        filled = int(prog / 5)
        bar = "[green]" + "█" * filled + "[/green]" + "[dim]" + "░" * (20 - filled) + "[/dim]"

        console.print(Rule(f"[bold]Scan Status[/bold]  [dim]{_now_ist()}[/dim]"))
        console.print(f"  Job ID       : [bold]{orchestration_id}[/bold]")
        console.print(f"  Status       : {STATUS_ICONS.get(st, st)}  [bold]{st.upper()}[/bold]")
        console.print(f"  Progress     : {bar}  {prog:.1f}%")
        console.print(f"  Stage        : [cyan]{stage}[/cyan]")
        if d.get("current_task"):
            console.print(f"  Active Task  : [dim]{d['current_task']}[/dim]")
        live_stats = d.get("live_stats") or {}
        if live_stats:
            console.print(
                f"  Live Stats   : {live_stats.get('tests_run', 0)} checks · "
                f"[red]{live_stats.get('vulns_found', 0)} issues[/red]"
            )
        live_events = d.get("live_events") or []
        if live_events:
            console.print("  Recent Background Activity:")
            for evt in live_events[-8:]:
                console.print(f"    [dim]• {evt}[/dim]")

        if d.get("started_at"):
            console.print(f"  Started      : {d['started_at']}")
        if d.get("completed_at"):
            console.print(f"  Completed    : {d['completed_at']}")
        if d.get("error"):
            console.print(f"  [red]  Error    : {d['error']}[/red]")

        svc_results = d.get("service_results", {})
        if svc_results:
            console.print()
            console.print("  Stage Results:")
            for svc in ["scanner", "simulator", "validator"]:
                svc_d = svc_results.get(svc)
                if svc_d:
                    svc_st = svc_d.get("status", "—")
                    color = STAGE_COLORS.get(svc, "white")
                    icon = "[green]✓[/green]" if svc_st == "completed" else \
                           "[red]✗[/red]" if svc_st == "failed" else "[yellow]…[/yellow]"
                    console.print(f"    {icon} [{color}]{svc.capitalize():<12}[/{color}] {svc_st}")

        return st

    try:
        if not watch:
            _print_banner()
            _fetch_and_render()
        else:
            _print_banner()
            console.print("  [dim]Live mode — Ctrl+C to stop[/dim]\n")
            while True:
                console.clear()
                _print_banner()
                st = _fetch_and_render()
                if st in ("completed", "failed", "cancelled", "error"):
                    break
                time.sleep(3)
    except KeyboardInterrupt:
        console.print("\n  [yellow][!] Watch stopped[/yellow]")
    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


#--- results ---

@cli.command()
@click.argument("orchestration_id")
@click.option("--format", "-f", type=click.Choice(["table", "json", "markdown", "html", "sarif"]),
              default="table", show_default=True, help="Output / report format")
@click.option("--save", "-s", metavar="PATH",
              help="Save to specific path  [default: results/<domain>_<ts>.<ext>]")
@click.pass_context
def results(ctx, orchestration_id, format, save):
    _print_banner()
    url = ctx.obj["orchestrator_url"]
    headers = auth_headers(ctx)

    try:
        if format in ("markdown", "html", "sarif"):
            with console.status(f"  Generating {format.upper()} VAPT report..."):
                resp = httpx.get(
                    f"{url}/orchestration/{orchestration_id}/report",
                    params={"format": format},
                    headers=headers,
                    timeout=15.0,
                )
            if resp.status_code != 200:
                console.print(f"  [red][!] HTTP {resp.status_code}: {resp.text}[/red]")
                return
            ext = "md" if format == "markdown" else "sarif.json" if format == "sarif" else "html"
            os.makedirs("results", exist_ok=True)
            path = save or os.path.join("results", f"vapt_{orchestration_id[:8]}.{ext}")
            with open(path, "w", encoding="utf-8") as f:
                f.write(resp.text)
            if format == "markdown":
                console.print(resp.text)
            console.print(f"\n  [green][+] {format.upper()} VAPT report saved → {path}[/green]")
            return

        with console.status("  Fetching results..."):
            resp = httpx.get(f"{url}/orchestration/{orchestration_id}/results",
                             headers=headers, timeout=10.0)

        if resp.status_code != 200:
            console.print(f"  [red][!] HTTP {resp.status_code}: {resp.text}[/red]")
            return

        data = resp.json()

        if format == "json":
            console.print(JSON(json.dumps(data, indent=2, default=str)))
        else:
            _display_results_table(data, verbose=ctx.obj.get("verbose", False))

        path = save or _save_results(data)
        if save:
            with open(save, "w") as f:
                json.dump(data, f, indent=2, default=str)

        console.print(f"\n  [green][+] Results saved → {path}[/green]")

    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


@cli.command()
@click.argument("orchestration_id")
@click.pass_context
def advisory(ctx, orchestration_id):
    """Display the VAPT Security Advisory & Hardening Program for a scan."""
    _print_banner()
    url = ctx.obj["orchestrator_url"]
    headers = auth_headers(ctx)
    try:
        resp = httpx.get(f"{url}/orchestration/{orchestration_id}/advisory", headers=headers, timeout=10.0)
        if resp.status_code != 200:
            console.print(f"  [red][!] HTTP {resp.status_code}: {resp.text}[/red]")
            return
        adv_prog = resp.json()
        _display_advisory_program(adv_prog)
    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


def _display_advisory_program(adv_prog: Dict[str, Any]):
    console.print()
    console.print(Rule("[bold]VAPT Security Advisory & Hardening Program[/bold]"))
    console.print(
        f"  Advisories: {adv_prog.get('total_advisories', 0)}  "
        f"([red]P0: {adv_prog.get('p0_immediate', 0)}[/red] · "
        f"[yellow]P1: {adv_prog.get('p1_urgent', 0)}[/yellow] · "
        f"P2: {adv_prog.get('p2_planned', 0)} · P3: {adv_prog.get('p3_hardening', 0)})"
    )

    for ctrl in adv_prog.get("strategic_controls", []):
        st = "[red]ACTION REQUIRED[/red]" if ctrl.get("status") == "ACTION_REQUIRED" else "[green]BASELINE OK[/green]"
        console.print(f"  • {ctrl.get('domain')}: {st} — [dim]{ctrl.get('guidance')}[/dim]")

    for adv in adv_prog.get("advisories", []):
        steps_txt = "\n".join(f"  {i}. {s}" for i, s in enumerate(adv.get("remediation_steps", []), 1))
        lines = [
            f"[bold]Root Cause    :[/bold] {adv.get('root_cause')}",
            f"[bold]Impact        :[/bold] {adv.get('business_impact')}",
            f"[bold]Remediation   :[/bold]\n{steps_txt}",
        ]
        if adv.get("hardening_snippet"):
            lines.append(f"[bold]Hardening     :[/bold] [cyan]{adv.get('hardening_snippet')}[/cyan]")
        lines.append(f"[bold]Verification  :[/bold] [green]{adv.get('verification_steps')}[/green]")
        console.print(Panel(
            "\n".join(lines),
            title=f"[{adv.get('priority')} · {adv.get('sla')}] {adv.get('title')} ({adv.get('occurrences')}x)",
            title_align="left",
            border_style="red" if adv.get("priority") == "P0" else "yellow" if adv.get("priority") == "P1" else "blue",
            padding=(0, 1),
        ))


#--- cancel ---

@cli.command()
@click.argument("orchestration_id")
@click.pass_context
def cancel(ctx, orchestration_id):
    """Cancel a running scan."""
    url = ctx.obj["orchestrator_url"]
    headers = auth_headers(ctx)
    try:
        resp = httpx.delete(f"{url}/orchestration/{orchestration_id}",
                            headers=headers, timeout=10.0)
        if resp.status_code == 200:
            data = resp.json()
            console.print(f"  [yellow][!] {data.get('message', 'Cancelled')}[/yellow]")
        else:
            console.print(f"  [red][!] HTTP {resp.status_code}: {resp.text}[/red]")
    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


#--- list-scans ---

@cli.command(name="list-scans")
@click.pass_context
def list_scans(ctx):
    """List all scan jobs."""
    _print_banner()
    url = ctx.obj["orchestrator_url"]
    headers = auth_headers(ctx)

    try:
        with console.status("  Loading scan history..."):
            resp = httpx.get(f"{url}/orchestration", headers=headers, timeout=10.0)

        if resp.status_code != 200:
            console.print(f"  [red][!] HTTP {resp.status_code}: {resp.text}[/red]")
            return

        scans = resp.json().get("orchestrations", [])
        console.print(Rule(f"[bold]Scan History[/bold]  ({len(scans)} jobs)"))

        if not scans:
            console.print("  [dim]No scans found.[/dim]")
            return

        table = Table(box=box.SIMPLE_HEAD, show_edge=False, padding=(0, 2))
        table.add_column("JOB ID",    style="cyan",  width=14)
        table.add_column("TARGET",    style="bold",  width=35)
        table.add_column("STATUS",    width=12)
        table.add_column("PROGRESS",  width=8)
        table.add_column("STAGE",     style="dim",   width=12)
        table.add_column("STARTED",   style="dim")

        for s in scans:
            oid = s.get("orchestration_id", "")[:12] + "…"
            target = s.get("config", {}).get("target_url", "—")
            if len(target) > 33:
                target = target[:30] + "…"
            st = s.get("status", "—")
            prog = f"{s.get('progress', 0):.0f}%"
            stage = s.get("current_stage", "—")
            started = str(s.get("started_at", "—"))[:19]
            status_str = "[green]COMPLETED[/green]" if st == "completed" else \
                         "[red]FAILED[/red]"    if st == "failed"    else \
                         "[cyan]RUNNING[/cyan]"  if st == "running"   else \
                         f"[dim]{st.upper()}[/dim]"
            table.add_row(oid, target, status_str, prog, stage, started)

        console.print(table)

    except Exception as e:
        console.print(f"  [red][!] Error: {e}[/red]")


#--- _wait_for_completion ---

def _wait_for_completion(url: str, oid: str, headers: dict, verbose: bool = False):
    console.print(Rule("[bold]Pipeline Execution[/bold]"))

    stage_order = ["scanner", "simulator", "validator"]
    stage_done: Dict[str, bool] = {s: False for s in stage_order}
    seen_events: set = set()

    with Progress(
        SpinnerColumn(),
        TextColumn("  [bold]{task.description}[/bold]"),
        BarColumn(bar_width=30),
        TextColumn("{task.percentage:>5.1f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task("Initialising...", total=100)

        while True:
            try:
                resp = httpx.get(f"{url}/orchestration/{oid}/status",
                                 headers=headers, timeout=10.0)
                if resp.status_code == 200:
                    d = resp.json()
                    st = d.get("status", "")
                    prog = d.get("progress", 0)
                    stage = d.get("current_stage", "")
                    cur_task = d.get("current_task") or ""
                    stats = d.get("live_stats") or {}
                    t_run = stats.get("tests_run", 0)
                    v_found = stats.get("vulns_found", 0)

                    for evt in d.get("live_events") or []:
                        if evt not in seen_events:
                            seen_events.add(evt)
                            progress.console.print(f"  [dim]▸ {evt}[/dim]")

                    stage_label = {
                        "scanner":   "[cyan]Stage 1/3 Scanner[/cyan]",
                        "simulator": "[yellow]Stage 2/3 Simulator[/yellow]",
                        "validator": "[green]Stage 3/3 Validator[/green]",
                        "done":      "[green]Finalising[/green]",
                    }.get(stage, stage)

                    desc = stage_label or "Running..."
                    if cur_task and st == "running":
                        desc = f"{desc} · [dim]{cur_task}[/dim] ({t_run} checks, {v_found} issues)"

                    progress.update(task, completed=prog, description=desc)

                    svc_results = d.get("service_results", {})
                    for svc in stage_order:
                        if svc in svc_results and not stage_done[svc]:
                            svc_st = svc_results[svc].get("status", "")
                            color = STAGE_COLORS.get(svc, "white")
                            icon = "[green]✓[/green]" if svc_st == "completed" else "[red]✗[/red]"
                            progress.console.print(
                                f"  {icon} [{color}]{svc.capitalize():<12}[/{color}]  {svc_st.upper()}"
                            )
                            stage_done[svc] = True

                    if st in ("completed", "failed", "cancelled"):
                        if st == "failed" and d.get("error"):
                            progress.console.print(
                                f"\n  [red][!] Pipeline failed: {d['error']}[/red]"
                            )
                        break
            except Exception:
                break
            time.sleep(1.5)

    try:
        resp = httpx.get(f"{url}/orchestration/{oid}/results",
                         headers=headers, timeout=10.0)
        if resp.status_code != 200:
            return
        data = resp.json()
        _display_results_table(data, verbose=verbose)
        path = _save_results(data)
        console.print(f"\n  [green][+] All results saved → {path}[/green]")
        console.print(f"  [dim]Job ID : {oid}[/dim]")
        console.print(f"  [dim]Use 'python cli.py results {oid}' to view again[/dim]")
    except Exception as e:
        console.print(f"  [red][!] Could not fetch results: {e}[/red]")


#--- _display_results_table ---

def _group_findings(items: list, verbose: bool) -> list:
    if verbose or len(items) <= 10:
        return [(r, 1, [r.get("payload")] if r.get("payload") else [], [r.get("target_url")] if r.get("target_url") else []) for r in items]

    grouped: Dict[tuple, Dict[str, Any]] = {}
    order = []
    for r in items:
        st = r.get("status", "")
        cat = r.get("category", "")
        sev = r.get("vulnerability_level") or ""
        code = r.get("response_code")
        rec = r.get("recommendations") or ""
        if st == "error":
            det_head = (r.get("details") or "").split(":")[-1].strip()[:60]
            key = (st, cat, sev, code, det_head)
        else:
            key = (st, cat, sev, code, r.get("target_url") or "", rec)

        if key not in grouped:
            grouped[key] = {
                "rep": r,
                "count": 0,
                "payloads": [],
                "targets": [],
            }
            order.append(key)
        entry = grouped[key]
        entry["count"] += 1
        p = r.get("payload")
        if p and p not in entry["payloads"] and len(entry["payloads"]) < 4:
            entry["payloads"].append(p)
        t = r.get("target_url")
        if t and t not in entry["targets"] and len(entry["targets"]) < 3:
            entry["targets"].append(t)

    return [(grouped[k]["rep"], grouped[k]["count"], grouped[k]["payloads"], grouped[k]["targets"]) for k in order]


def _display_results_table(data: Dict[str, Any], verbose: bool = False):
    total_tests = 0
    total_vulns = 0
    total_failed = 0

    summary = data.get("vapt_summary")
    if summary:
        tools_str = ", ".join(summary.get("tools_used") or []) or "saptara-engine"
        console.print()
        console.print(Rule("[bold]VAPT Assessment Overview[/bold]"))
        console.print(
            f"  Risk Rating : [bold]{summary.get('risk_rating', '—')}[/bold]  "
            f"(Max CVSS: {summary.get('max_cvss', 0.0)})"
        )
        console.print(f"  Tools Used  : [cyan]{tools_str}[/cyan]")

    for svc in ["scanner", "simulator", "validator"]:
        svc_data = data.get("service_results", {}).get(svc)
        if not svc_data:
            continue

        results = svc_data.get("results", {}).get("results", [])
        color = STAGE_COLORS.get(svc, "white")

        console.print()
        console.print(Rule(
            f"[bold {color}]  {svc.upper()}  [/bold {color}]"
            f"[dim]  {len(results)} tests[/dim]"
        ))

        if not results:
            st = svc_data.get("status", "unknown")
            console.print(f"  [dim]No results  (status: {st})[/dim]")
            continue

        from collections import defaultdict
        cat_stats: Dict[str, Dict] = defaultdict(lambda: {"total": 0, "vuln": 0, "fail": 0, "pass": 0})
        for r in results:
            cat = r.get("category", "unknown")
            st  = r.get("status", "")
            cat_stats[cat]["total"] += 1
            if st == "vulnerable":
                cat_stats[cat]["vuln"] += 1
            elif st == "failed":
                cat_stats[cat]["fail"] += 1
            elif st in ("passed", "blocked"):
                cat_stats[cat]["pass"] += 1

        cat_table = Table(box=box.SIMPLE_HEAD, show_edge=False, padding=(0, 1))
        cat_table.add_column("CATEGORY",    style="dim",   width=32)
        cat_table.add_column("TOTAL",       width=7,  justify="right")
        cat_table.add_column("PASS",        width=7,  justify="right")
        cat_table.add_column("FAIL",        width=7,  justify="right")
        cat_table.add_column("VULN",        width=7,  justify="right")

        for cat, s in sorted(cat_stats.items()):
            vuln_str = f"[red]{s['vuln']}[/red]"   if s["vuln"]  else "[dim]0[/dim]"
            fail_str = f"[yellow]{s['fail']}[/yellow]" if s["fail"] else "[dim]0[/dim]"
            pass_str = f"[green]{s['pass']}[/green]"  if s["pass"] else "[dim]0[/dim]"
            cat_table.add_row(cat, str(s["total"]), pass_str, fail_str, vuln_str)

        console.print(cat_table)

        # CRITICAL: Render exact behavior and evidence proof cleanly inside capped CLI width.
        attention = [r for r in results if r.get("status") in ("vulnerable", "failed", "error")]
        if attention:
            grouped = _group_findings(attention, verbose=verbose)
            hdr_note = f"{len(attention)} findings" if len(grouped) == len(attention) else f"{len(attention)} findings, {len(grouped)} unique groups — pass -v for all"
            console.print(f"  [bold]Exact Findings & Proof ({hdr_note}):[/bold]")
            for idx, (r, count, payloads, targets) in enumerate(grouped, 1):
                st = r.get("status", "")
                sev = r.get("vulnerability_level") or ""
                meta = r.get("metadata") or {}
                ev = r.get("evidence") or {}
                tool = meta.get("tool") or ev.get("tool") or "saptara-engine"
                cwe = meta.get("cwe") or "—"
                cvss = meta.get("cvss_score")
                owasp = meta.get("owasp_2025") or ""
                code = r.get("response_code")
                rt = r.get("response_time")
                req_line = f"{r.get('method', 'GET')} {r.get('target_url', '')}"
                if len(targets) > 1:
                    req_line += f" (+{len(targets) - 1} more)"
                if code is not None:
                    req_line += f" → HTTP {code}"
                if rt is not None and count == 1:
                    req_line += f" ({rt:.2f}s)"

                body_lines = [
                    f"[bold]What   :[/bold] {r.get('details') or '—'}",
                    f"[bold]Target :[/bold] [cyan]{req_line}[/cyan]",
                    f"[bold]Std    :[/bold] {tool} | {owasp or r.get('category', '')} | {cwe}"
                    + (f" | CVSS {cvss}" if cvss else ""),
                ]
                if payloads:
                    p_str = ", ".join(str(x) for x in payloads)
                    if count > len(payloads):
                        p_str += f", ... ({count} total)"
                    body_lines.append(f"[bold]Probe  :[/bold] [yellow]{p_str}[/yellow]")
                proof_items = {
                    k: v for k, v in ev.items()
                    if v is not None and k not in ("tool", "http_method", "target_url", "response_code", "response_time_s", "probe_input")
                }
                if proof_items:
                    proof_json = json.dumps(proof_items, default=str)
                    if not verbose and len(proof_json) > 180:
                        proof_json = proof_json[:177] + "..."
                    body_lines.append(f"[bold]Proof  :[/bold] {proof_json}")
                if r.get("recommendations"):
                    body_lines.append(f"[bold]Fix    :[/bold] [green]{r.get('recommendations')}[/green]")

                header_sev = SEVERITY_COLORS.get(sev, SEVERITY_COLORS[""]).strip()
                count_badge = f" ×{count}" if count > 1 else ""
                console.print(Panel(
                    "\n".join(body_lines),
                    title=f"#{idx} {STATUS_ICONS.get(st, st)} [{header_sev}] {r.get('test_name', '')}{count_badge}",
                    title_align="left",
                    border_style="red" if st == "vulnerable" else "yellow",
                    padding=(0, 1),
                ))

        vuln_c  = sum(1 for r in results if r.get("status") == "vulnerable")
        fail_c  = sum(1 for r in results if r.get("status") == "failed")
        pass_c  = sum(1 for r in results if r.get("status") in ("passed", "blocked"))
        total_tests += len(results)
        total_vulns += vuln_c
        total_failed += fail_c

        console.print(
            f"  [green]{pass_c} passed[/green]  "
            f"[red]{vuln_c} vulnerable[/red]  "
            f"[yellow]{fail_c} failed[/yellow]"
        )

    console.print()
    console.print(Rule("[bold]Summary[/bold]"))
    console.print(f"  Total tests      : {total_tests}")
    console.print(f"  Vulnerable       : [red]{total_vulns}[/red]")
    console.print(f"  Failed checks    : [yellow]{total_failed}[/yellow]")
    console.print(f"  Completed at     : {_now_ist()}")
    if data.get("advisory_program"):
        _display_advisory_program(data["advisory_program"])
    console.print(f"  [dim](Export full VAPT reports with: saptara results <id> -f html|markdown|sarif)[/dim]")


if __name__ == "__main__":
    cli(prog_name="saptara")
