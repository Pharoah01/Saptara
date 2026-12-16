"""
Real security tool & external threat-intelligence API runner.

Executes installed security binaries (nuclei, sqlmap, wafw00f, sslyze, whatweb,
nikto, ffuf, wapiti, nmap) safely without shell=True and queries external APIs
(OSV.dev, crt.sh, sqlmapapi, DNS) for real vulnerability data.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

from .logger import get_logger

logger = get_logger(__name__)


@dataclass
class ToolExecutionResult:
    """Normalized output from an external CLI tool execution."""

    tool: str
    command: List[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    timed_out: bool = False
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.error is None and not self.timed_out and self.returncode == 0


TOOL_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "nuclei": {
        "binary": "nuclei",
        "kind": "cli",
        "description": "ProjectDiscovery template-based vulnerability scanner",
        "categories": [
            "xss", "sql_injection", "ssrf", "xxe_injection", "command_injection",
            "path_traversal", "security_headers", "information_disclosure",
            "supply_chain", "api_security", "broken_access_control", "error_handling",
        ],
    },
    "sqlmap": {
        "binary": "sqlmap",
        "kind": "cli",
        "description": "Automated SQL injection detection and fingerprinting",
        "categories": ["sql_injection"],
    },
    "sqlmap_api": {
        "binary": None,
        "kind": "api",
        "description": "SQLMap REST API server (sqlmapapi)",
        "categories": ["sql_injection"],
    },
    "wafw00f": {
        "binary": "wafw00f",
        "kind": "cli",
        "description": "Web Application Firewall (WAF) & bot protection fingerprinting",
        "categories": ["bot_detection"],
    },
    "sslyze": {
        "binary": "sslyze",
        "kind": "cli",
        "description": "Deep SSL/TLS cipher, certificate, Heartbleed, and ROBOT analyzer",
        "categories": ["ssl_tls_security"],
    },
    "whatweb": {
        "binary": "whatweb",
        "kind": "cli",
        "description": "Web technology, framework, and component version fingerprinting",
        "categories": ["information_disclosure", "supply_chain"],
    },
    "nikto": {
        "binary": "nikto",
        "kind": "cli",
        "description": "Web server misconfiguration, dangerous files, and header scanner",
        "categories": ["security_headers", "information_disclosure", "error_handling"],
    },
    "ffuf": {
        "binary": "ffuf",
        "kind": "cli",
        "description": "Fast web fuzzer for API and sensitive endpoint enumeration",
        "categories": ["api_enumeration", "broken_access_control"],
    },
    "wapiti": {
        "binary": "wapiti",
        "kind": "cli",
        "description": "Black-box web application vulnerability scanner",
        "categories": ["xss", "sql_injection", "command_injection", "file_upload_security"],
    },
    "nmap": {
        "binary": "nmap",
        "kind": "cli",
        "description": "Network service & HTTP NSE security script scanner",
        "categories": ["ssl_tls_security", "api_enumeration", "security_headers"],
    },
    "subfinder": {
        "binary": "subfinder",
        "kind": "cli",
        "description": "Passive subdomain & external attack-surface discovery",
        "categories": ["api_enumeration", "information_disclosure"],
    },
    "osv_api": {
        "binary": None,
        "kind": "api",
        "description": "Google OSV.dev REST API for live CVE/GHSA dependency advisories",
        "categories": ["supply_chain"],
    },
    "crtsh_api": {
        "binary": None,
        "kind": "api",
        "description": "crt.sh Certificate Transparency API",
        "categories": ["ssl_tls_security"],
    },
    "dns_security": {
        "binary": None,
        "kind": "library",
        "description": "dnspython SPF, DMARC, and CAA record security verifier",
        "categories": ["security_headers", "ssl_tls_security"],
    },
}


def is_tool_available(tool_name: str, sqlmap_api_url: Optional[str] = None) -> bool:
    """Return True if a tool binary or API integration is available."""
    spec = TOOL_DEFINITIONS.get(tool_name)
    if not spec:
        return False
    if spec["kind"] == "cli":
        return shutil.which(spec["binary"]) is not None
    if tool_name == "sqlmap_api":
        return bool(sqlmap_api_url or os.getenv("SQLMAP_API_URL"))
    if tool_name == "dns_security":
        try:
            import dns.resolver  # noqa: F401
            return True
        except ImportError:
            return False
    # CRITICAL: Always available via httpx; no local binary required.
    return True


def discover_tools(sqlmap_api_url: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Inspect environment and return availability metadata for all supported tools/APIs."""
    discovered: Dict[str, Dict[str, Any]] = {}
    for name, spec in TOOL_DEFINITIONS.items():
        binary = spec["binary"]
        path = shutil.which(binary) if binary else None
        available = is_tool_available(name, sqlmap_api_url=sqlmap_api_url)
        discovered[name] = {
            "name": name,
            "kind": spec["kind"],
            "available": available,
            "path": path,
            "description": spec["description"],
            "categories": spec["categories"],
        }
    return discovered


async def run_tool_command(
    tool: str,
    args: List[str],
    timeout: float = 60.0,
    env_overrides: Optional[Dict[str, str]] = None,
) -> ToolExecutionResult:
    """Execute a security tool binary safely without a shell and capture output."""
    t0 = time.time()
    env = os.environ.copy()
    # CRITICAL: Force writable HOME so Nuclei/Subfinder config dirs do not fail on read-only HOME.
    env.setdefault("HOME", "/tmp")
    if env_overrides:
        env.update(env_overrides)

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return ToolExecutionResult(
                tool=tool,
                command=args,
                returncode=proc.returncode or 0,
                stdout=stdout_b.decode("utf-8", errors="replace"),
                stderr=stderr_b.decode("utf-8", errors="replace"),
                duration=time.time() - t0,
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.communicate()
            except Exception:
                pass
            return ToolExecutionResult(
                tool=tool,
                command=args,
                returncode=-1,
                duration=time.time() - t0,
                timed_out=True,
                error=f"{tool} timed out after {timeout}s",
            )
    except FileNotFoundError:
        return ToolExecutionResult(
            tool=tool,
            command=args,
            returncode=-1,
            duration=time.time() - t0,
            error=f"{tool} binary not found",
        )
    except Exception as exc:
        return ToolExecutionResult(
            tool=tool,
            command=args,
            returncode=-1,
            duration=time.time() - t0,
            error=str(exc),
        )


async def query_osv_api(
    packages: List[Dict[str, str]],
    timeout: float = 10.0,
) -> List[Dict[str, Any]]:
    """
    Query Google OSV.dev batch API for known vulnerabilities in discovered packages.

    Each item in `packages` should look like:
      {"name": "lodash", "version": "4.17.19", "ecosystem": "npm"}
    """
    if not packages:
        return []

    queries = []
    valid_packages = []
    for pkg in packages[:50]:
        name = (pkg.get("name") or "").strip()
        version = (pkg.get("version") or "").strip()
        ecosystem = (pkg.get("ecosystem") or "").strip()
        if not name or not version:
            continue
        q: Dict[str, Any] = {"package": {"name": name}, "version": version}
        if ecosystem:
            q["package"]["ecosystem"] = ecosystem
        queries.append(q)
        valid_packages.append(pkg)

    if not queries:
        return []

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                "https://api.osv.dev/v1/querybatch",
                json={"queries": queries},
            )
            if resp.status_code != 200:
                logger.warning(f"OSV API returned HTTP {resp.status_code}")
                return []
            payload = resp.json()
            results = payload.get("results", [])
            findings: List[Dict[str, Any]] = []
            for pkg, res in zip(valid_packages, results):
                vulns = res.get("vulns") or []
                if vulns:
                    findings.append({
                        "package": pkg,
                        "vulns": [
                            {
                                "id": v.get("id"),
                                "modified": v.get("modified"),
                            }
                            for v in vulns[:10]
                        ],
                    })
            return findings
    except Exception as exc:
        logger.debug(f"OSV API query failed: {exc}")
        return []


async def query_crtsh_api(domain: str, timeout: float = 10.0) -> List[Dict[str, Any]]:
    """Query crt.sh Certificate Transparency API for issued certificates of a domain."""
    if not domain:
        return []
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(
                "https://crt.sh/",
                params={"q": domain, "output": "json"},
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
            return data if isinstance(data, list) else []
    except Exception as exc:
        logger.debug(f"crt.sh API query failed for {domain}: {exc}")
        return []


def check_dns_security(domain: str) -> Dict[str, Any]:
    """Check SPF, DMARC, and CAA DNS records using dnspython."""
    out: Dict[str, Any] = {
        "domain": domain,
        "spf": [],
        "dmarc": [],
        "caa": [],
        "error": None,
    }
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0

        try:
            txt_ans = resolver.resolve(domain, "TXT")
            for rdata in txt_ans:
                val = "".join(
                    s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, "strings", [str(rdata)])
                )
                if val.lower().startswith("v=spf1"):
                    out["spf"].append(val)
        except Exception:
            pass

        try:
            dmarc_ans = resolver.resolve(f"_dmarc.{domain}", "TXT")
            for rdata in dmarc_ans:
                val = "".join(
                    s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, "strings", [str(rdata)])
                )
                if "v=dmarc1" in val.lower():
                    out["dmarc"].append(val)
        except Exception:
            pass

        try:
            caa_ans = resolver.resolve(domain, "CAA")
            for rdata in caa_ans:
                out["caa"].append(str(rdata))
        except Exception:
            pass

    except Exception as exc:
        out["error"] = str(exc)

    return out
