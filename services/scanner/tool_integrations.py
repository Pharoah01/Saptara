from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from shared.models import (
    IntensityLevel,
    ScanConfig,
    TestCategory,
    TestResult,
    TestStatus,
    VulnerabilityLevel,
)
from shared.utils import (
    check_dns_security,
    enrich_results,
    get_logger,
    is_tool_available,
    query_crtsh_api,
    query_osv_api,
    run_tool_command,
)

logger = get_logger(__name__)

_SEVERITY_MAP: Dict[str, VulnerabilityLevel] = {
    "critical": VulnerabilityLevel.CRITICAL,
    "high": VulnerabilityLevel.HIGH,
    "medium": VulnerabilityLevel.MEDIUM,
    "low": VulnerabilityLevel.LOW,
    "info": VulnerabilityLevel.INFO,
    "informational": VulnerabilityLevel.INFO,
}

_NUCLEI_TAG_TO_CATEGORY: Dict[str, str] = {
    "sqli": "SQL Injection",
    "xss": "XSS",
    "ssrf": "SSRF",
    "xxe": "XXE Injection",
    "rce": "Command Injection",
    "cmdi": "Command Injection",
    "lfi": "Path Traversal",
    "traversal": "Path Traversal",
    "idor": "IDOR",
    "auth": "Authentication Flow",
    "jwt": "Authentication Flow",
    "oauth": "Authentication Flow",
    "cors": "CORS Misconfiguration",
    "csrf": "CSRF Protection",
    "headers": "Security Headers",
    "ssl": "SSL/TLS Security",
    "tls": "SSL/TLS Security",
    "exposure": "Information Disclosure",
    "disclosure": "Information Disclosure",
    "config": "Security Headers",
    "misconfig": "Security Headers",
    "graphql": "API Security",
    "api": "API Security",
    "cve": "Supply Chain",
    "tech": "Information Disclosure",
}

_CATEGORY_TO_NUCLEI_TAGS: Dict[TestCategory, List[str]] = {
    TestCategory.SQL_INJECTION: ["sqli"],
    TestCategory.XSS: ["xss"],
    TestCategory.SSRF: ["ssrf"],
    TestCategory.XXE_INJECTION: ["xxe"],
    TestCategory.COMMAND_INJECTION: ["rce", "cmdi"],
    TestCategory.PATH_TRAVERSAL: ["lfi", "traversal"],
    TestCategory.IDOR: ["idor"],
    TestCategory.AUTHENTICATION_BYPASS: ["auth", "auth-bypass"],
    TestCategory.AUTH_FLOW_TESTING: ["auth", "jwt", "oauth"],
    TestCategory.BROKEN_ACCESS_CONTROL: ["idor", "exposure", "misconfig"],
    TestCategory.API_SECURITY: ["api", "graphql"],
    TestCategory.API_ENUMERATION: ["api", "exposure"],
    TestCategory.SECURITY_HEADERS: ["headers", "misconfig"],
    TestCategory.CORS_MISCONFIGURATION: ["cors"],
    TestCategory.CSRF_PROTECTION: ["csrf"],
    TestCategory.SSL_TLS_SECURITY: ["ssl", "tls"],
    TestCategory.INFORMATION_DISCLOSURE: ["exposure", "disclosure", "tech"],
    TestCategory.SUPPLY_CHAIN: ["cve", "exposure", "devops"],
    TestCategory.ERROR_HANDLING: ["misconfig", "exposure"],
    TestCategory.FILE_UPLOAD_SECURITY: ["upload", "rce"],
}


def _map_nuclei_category(tags: List[str], template_id: str) -> str:
    lower_tags = [t.lower() for t in tags]
    for tag in lower_tags:
        if tag in _NUCLEI_TAG_TO_CATEGORY:
            return _NUCLEI_TAG_TO_CATEGORY[tag]
    tid = template_id.lower()
    for key, cat in _NUCLEI_TAG_TO_CATEGORY.items():
        if key in tid:
            return cat
    return "Information Disclosure"


def parse_nuclei_jsonl(stdout: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        info = item.get("info") or {}
        template_id = item.get("template-id") or item.get("templateID") or "nuclei-check"
        name = info.get("name") or template_id
        sev_str = (info.get("severity") or "info").lower()
        sev = _SEVERITY_MAP.get(sev_str, VulnerabilityLevel.INFO)
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]

        matched_at = item.get("matched-at") or item.get("host") or target_url
        matcher = item.get("matcher-name") or ""
        extracted = item.get("extracted-results") or []
        description = info.get("description") or ""
        remediation = info.get("remediation") or "Review and remediate finding reported by Nuclei template."
        resp_snippet = (item.get("response") or "")[:400]
        req_snippet = (item.get("request") or "")[:400]

        is_info_only = sev == VulnerabilityLevel.INFO
        status = TestStatus.PASSED if is_info_only else TestStatus.VULNERABLE

        details_parts = [f"Nuclei matched '{template_id}' ({name}) at {matched_at}"]
        if matcher:
            details_parts.append(f"matcher={matcher}")
        if extracted:
            details_parts.append(f"observed={extracted[:3]}")
        if description:
            details_parts.append(description[:220])

        results.append(
            TestResult(
                id=f"{scan_id}-nuclei-{uuid.uuid4().hex[:12]}",
                category=_map_nuclei_category(tags, template_id),
                test_name=f"Nuclei: {name}",
                status=status,
                vulnerability_level=None if is_info_only else sev,
                target_url=matched_at,
                method=item.get("type", "http").upper(),
                payload=template_id,
                service_name="scanner",
                details=" | ".join(details_parts),
                evidence={
                    "tool": "nuclei",
                    "template_id": template_id,
                    "matcher": matcher or None,
                    "tags": tags,
                    "extracted": extracted[:5],
                    "request_excerpt": req_snippet or None,
                    "response_excerpt": resp_snippet or None,
                    "curl_command": item.get("curl-command"),
                },
                recommendations=remediation,
                metadata={"tool": "nuclei", "template_id": template_id},
            )
        )
    return results


def parse_wafw00f_json(stdout: str, target_url: str, scan_id: str, service_name: str = "scanner") -> List[TestResult]:
    results: List[TestResult] = []
    text = stdout.strip()
    if not text:
        return results

    # CRITICAL: wafw00f may print ASCII banner lines before the JSON array.
    json_start = min(
        [idx for idx in (text.find("["), text.find("{")) if idx != -1],
        default=-1,
    )
    if json_start == -1:
        return results
    try:
        data = json.loads(text[json_start:])
    except json.JSONDecodeError:
        return results

    entries = data if isinstance(data, list) else [data]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        detected = bool(entry.get("detected"))
        firewall = entry.get("firewall") or "None"
        manufacturer = entry.get("manufacturer") or "Unknown"
        url = entry.get("url") or target_url

        if detected:
            status = TestStatus.PASSED
            level = None
            details = f"wafw00f fingerprinted active WAF '{firewall}' ({manufacturer}) on {url}."
        else:
            status = TestStatus.VULNERABLE if service_name == "scanner" else TestStatus.FAILED
            level = VulnerabilityLevel.MEDIUM if service_name == "scanner" else None
            details = f"wafw00f sent trigger probes to {url} and observed no WAF signature or blocking response."

        results.append(
            TestResult(
                id=f"{scan_id}-wafw00f-{uuid.uuid4().hex[:12]}",
                category="Bot Detection" if service_name == "scanner" else "Bot Protection",
                test_name="WAF Fingerprinting (wafw00f)",
                status=status,
                vulnerability_level=level,
                target_url=url,
                method="GET",
                service_name=service_name,
                details=details,
                evidence={"tool": "wafw00f", "detected": detected, "firewall": firewall, "manufacturer": manufacturer},
                recommendations="Deploy and enforce a Web Application Firewall (WAF) and bot mitigation rules.",
                metadata={"tool": "wafw00f"},
            )
        )
    return results


def parse_sslyze_json(stdout: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    text = stdout.strip()
    if not text:
        return results
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return results

    server_results = data.get("server_scan_results") or []
    for srv in server_results:
        scan_res = srv.get("scan_result") or {}
        if not scan_res:
            continue

        proto_checks = [
            ("ssl_2_0_cipher_suites", "SSL 2.0", VulnerabilityLevel.CRITICAL),
            ("ssl_3_0_cipher_suites", "SSL 3.0", VulnerabilityLevel.CRITICAL),
            ("tls_1_0_cipher_suites", "TLS 1.0", VulnerabilityLevel.HIGH),
            ("tls_1_1_cipher_suites", "TLS 1.1", VulnerabilityLevel.MEDIUM),
        ]
        for key, label, sev in proto_checks:
            cmd = scan_res.get(key) or {}
            res = cmd.get("result") or {}
            accepted = res.get("accepted_cipher_suites") or []
            if accepted:
                cipher_names = [
                    (c.get("cipher_suite") or {}).get("name", "unknown")
                    for c in accepted[:5]
                ]
                results.append(
                    TestResult(
                        id=f"{scan_id}-sslyze-{key}-{uuid.uuid4().hex[:8]}",
                        category="SSL/TLS Security",
                        test_name=f"SSLyze: Deprecated {label} Supported",
                        status=TestStatus.VULNERABLE,
                        vulnerability_level=sev,
                        target_url=target_url,
                        method="TLS",
                        service_name="scanner",
                        details=f"Handshake succeeded using {label} with {len(accepted)} cipher(s): {', '.join(cipher_names)}",
                        evidence={"tool": "sslyze", "protocol": label, "accepted_ciphers": cipher_names},
                        recommendations=f"Disable {label} on the TLS terminator; allow only TLS 1.2 and TLS 1.3.",
                        metadata={"tool": "sslyze"},
                    )
                )
            elif cmd.get("status") == "COMPLETED":
                results.append(
                    TestResult(
                        id=f"{scan_id}-sslyze-{key}-{uuid.uuid4().hex[:8]}",
                        category="SSL/TLS Security",
                        test_name=f"SSLyze: {label} Disabled",
                        status=TestStatus.PASSED,
                        vulnerability_level=None,
                        target_url=target_url,
                        method="TLS",
                        service_name="scanner",
                        details=f"Server rejected all {label} cipher suites during TLS handshake.",
                        metadata={"tool": "sslyze"},
                    )
                )

        hb = (scan_res.get("heartbleed") or {}).get("result") or {}
        if hb:
            vuln = bool(hb.get("is_vulnerable_to_heartbleed"))
            results.append(
                TestResult(
                    id=f"{scan_id}-sslyze-heartbleed-{uuid.uuid4().hex[:8]}",
                    category="SSL/TLS Security",
                    test_name="SSLyze: Heartbleed (CVE-2014-0160)",
                    status=TestStatus.VULNERABLE if vuln else TestStatus.PASSED,
                    vulnerability_level=VulnerabilityLevel.CRITICAL if vuln else None,
                    target_url=target_url,
                    method="TLS",
                    service_name="scanner",
                    details="TLS heartbeat extension leaked server memory." if vuln else "Server rejected malformed TLS heartbeat payload.",
                    recommendations="Upgrade OpenSSL immediately and rotate TLS private keys." if vuln else None,
                    metadata={"tool": "sslyze"},
                )
            )

        ccs = (scan_res.get("openssl_ccs_injection") or {}).get("result") or {}
        if ccs:
            vuln = bool(ccs.get("is_vulnerable_to_ccs_injection"))
            results.append(
                TestResult(
                    id=f"{scan_id}-sslyze-ccs-{uuid.uuid4().hex[:8]}",
                    category="SSL/TLS Security",
                    test_name="SSLyze: OpenSSL CCS Injection (CVE-2014-0224)",
                    status=TestStatus.VULNERABLE if vuln else TestStatus.PASSED,
                    vulnerability_level=VulnerabilityLevel.HIGH if vuln else None,
                    target_url=target_url,
                    method="TLS",
                    service_name="scanner",
                    details="Early ChangeCipherSpec message accepted before key exchange." if vuln else "Early ChangeCipherSpec message rejected.",
                    recommendations="Upgrade OpenSSL to a patched release." if vuln else None,
                    metadata={"tool": "sslyze"},
                )
            )

        robot = (scan_res.get("robot") or {}).get("result") or {}
        if robot:
            robot_res = str(robot.get("robot_result") or "")
            vuln = "VULNERABLE" in robot_res and "NOT_VULNERABLE" not in robot_res
            results.append(
                TestResult(
                    id=f"{scan_id}-sslyze-robot-{uuid.uuid4().hex[:8]}",
                    category="SSL/TLS Security",
                    test_name="SSLyze: ROBOT RSA Oracle Attack",
                    status=TestStatus.VULNERABLE if vuln else TestStatus.PASSED,
                    vulnerability_level=VulnerabilityLevel.HIGH if vuln else None,
                    target_url=target_url,
                    method="TLS",
                    service_name="scanner",
                    details=f"RSA PKCS#1 v1.5 padding oracle probe returned: {robot_res}",
                    recommendations="Disable RSA key-exchange cipher suites; prefer ECDHE." if vuln else None,
                    metadata={"tool": "sslyze"},
                )
            )

    return results


def parse_whatweb_json(stdout: str, target_url: str, scan_id: str) -> Tuple[List[TestResult], List[Dict[str, str]]]:
    results: List[TestResult] = []
    detected_packages: List[Dict[str, str]] = []
    text = stdout.strip()
    if not text:
        return results, detected_packages

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    parsed.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    entries = parsed if isinstance(parsed, list) else [parsed]
    tech_summary: List[str] = []

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        plugins = entry.get("plugins") or {}
        for plugin_name, pdata in plugins.items():
            versions = pdata.get("version") if isinstance(pdata, dict) else None
            if versions:
                ver_list = versions if isinstance(versions, list) else [versions]
                for ver in ver_list:
                    tech_summary.append(f"{plugin_name}/{ver}")
                    lname = plugin_name.lower()
                    if lname in ("jquery", "bootstrap", "angular", "react", "vue", "lodash"):
                        detected_packages.append({"name": lname, "version": str(ver), "ecosystem": "npm"})
                    elif lname in ("django", "flask", "werkzeug"):
                        detected_packages.append({"name": lname, "version": str(ver), "ecosystem": "PyPI"})
            else:
                if plugin_name not in ("Country", "IP", "Title", "RedirectLocation"):
                    tech_summary.append(plugin_name)

    if tech_summary:
        results.append(
            TestResult(
                id=f"{scan_id}-whatweb-{uuid.uuid4().hex[:12]}",
                category="Information Disclosure",
                test_name="WhatWeb Technology Fingerprinting",
                status=TestStatus.PASSED,
                vulnerability_level=None,
                target_url=target_url,
                method="GET",
                service_name="scanner",
                details=f"WhatWeb identified {len(tech_summary)} component(s) in headers/HTML: {', '.join(tech_summary[:15])}",
                evidence={"tool": "whatweb", "technologies": tech_summary},
                recommendations="Minimize exposed Server/X-Powered-By version banners.",
                metadata={"tool": "whatweb"},
            )
        )

    return results, detected_packages


def parse_nikto_json(raw_json: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    if not raw_json.strip():
        return results
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return results

    items = data if isinstance(data, list) else [data]
    for host_entry in items:
        vulns = host_entry.get("vulnerabilities") or []
        for v in vulns[:50]:
            msg = v.get("msg") or "Nikto finding"
            nikto_id = str(v.get("id") or "nikto")
            url_path = v.get("url") or "/"
            method = v.get("method") or "GET"

            lower_msg = msg.lower()
            if any(k in lower_msg for k in ("header", "x-frame-options", "x-content-type", "hsts", "csp")):
                cat = "Security Headers"
                sev = VulnerabilityLevel.LOW
            elif any(k in lower_msg for k in ("debug", "stack", "trace", "phpinfo")):
                cat = "Error Handling"
                sev = VulnerabilityLevel.MEDIUM
            else:
                cat = "Information Disclosure"
                sev = VulnerabilityLevel.LOW

            results.append(
                TestResult(
                    id=f"{scan_id}-nikto-{nikto_id}-{uuid.uuid4().hex[:8]}",
                    category=cat,
                    test_name=f"Nikto [{nikto_id}]: {msg[:70]}",
                    status=TestStatus.VULNERABLE,
                    vulnerability_level=sev,
                    target_url=urljoin(target_url, url_path),
                    method=method,
                    service_name="scanner",
                    details=msg,
                    evidence={"tool": "nikto", "nikto_id": nikto_id, "osvdb": v.get("OSVDB")},
                    recommendations="Review server configuration and remediate the Nikto-reported exposure.",
                    metadata={"tool": "nikto", "nikto_id": nikto_id},
                )
            )
    return results


def parse_ffuf_json(stdout: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    if not stdout.strip():
        return results
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return results

    for hit in (data.get("results") or [])[:50]:
        status_code = hit.get("status")
        hit_url = hit.get("url") or target_url
        word = (hit.get("input") or {}).get("FUZZ", "")
        is_sensitive = any(
            k in str(word).lower()
            for k in (".env", ".git", "admin", "backup", "swagger", "openapi", "actuator", "graphql", "config")
        )
        vuln = status_code == 200 and is_sensitive
        results.append(
            TestResult(
                id=f"{scan_id}-ffuf-{uuid.uuid4().hex[:10]}",
                category="API Enumeration",
                test_name=f"FFUF Discovered: /{word} (HTTP {status_code})",
                status=TestStatus.VULNERABLE if vuln else TestStatus.PASSED,
                vulnerability_level=VulnerabilityLevel.HIGH if vuln else None,
                target_url=hit_url,
                method="GET",
                response_code=status_code,
                service_name="scanner",
                details=f"GET {hit_url} responded HTTP {status_code} ({hit.get('length', 0)} bytes, {hit.get('words', 0)} words).",
                evidence={"tool": "ffuf", "word": word, "status": status_code, "length": hit.get("length")},
                recommendations="Restrict or remove unintended administrative, debug, or metadata endpoints." if vuln else None,
                metadata={"tool": "ffuf"},
            )
        )
    return results


def parse_nmap_xml(xml_text: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    if not xml_text.strip():
        return results
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return results

    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.attrib.get("state") != "open":
            continue
        portid = port_el.attrib.get("portid", "")
        proto = port_el.attrib.get("protocol", "tcp")
        svc_el = port_el.find("service")
        svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
        product = svc_el.attrib.get("product", "") if svc_el is not None else ""
        version = svc_el.attrib.get("version", "") if svc_el is not None else ""

        results.append(
            TestResult(
                id=f"{scan_id}-nmap-port-{portid}-{uuid.uuid4().hex[:8]}",
                category="API Enumeration",
                test_name=f"Nmap Open Port {portid}/{proto} ({svc_name})",
                status=TestStatus.PASSED,
                vulnerability_level=None,
                target_url=target_url,
                method="TCP",
                service_name="scanner",
                details=f"TCP port {portid}/{proto} is OPEN — service={svc_name} {product} {version}".strip(),
                evidence={"tool": "nmap", "port": portid, "service": svc_name, "product": product, "version": version},
                metadata={"tool": "nmap"},
            )
        )

        for script_el in port_el.findall("script"):
            sid = script_el.attrib.get("id", "nse")
            sout = script_el.attrib.get("output", "")
            vuln_flag = any(k in sout.lower() for k in ("vulnerable", "weak", "rc4", "tls 1.0", "sslv3"))
            results.append(
                TestResult(
                    id=f"{scan_id}-nmap-{sid}-{uuid.uuid4().hex[:8]}",
                    category="SSL/TLS Security" if "ssl" in sid else "Security Headers",
                    test_name=f"Nmap NSE [{sid}] on port {portid}",
                    status=TestStatus.VULNERABLE if vuln_flag else TestStatus.PASSED,
                    vulnerability_level=VulnerabilityLevel.MEDIUM if vuln_flag else None,
                    target_url=target_url,
                    method="TCP",
                    service_name="scanner",
                    details=sout[:300],
                    evidence={"tool": "nmap", "script": sid, "output": sout[:1000]},
                    metadata={"tool": "nmap"},
                )
            )
    return results


def parse_sqlmap_output(stdout: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    if not stdout:
        return results

    param_blocks = re.findall(
        r"Parameter:\s+([^\n]+)\n(.*?)(?=\n---|\n\[|\Z)",
        stdout,
        flags=re.DOTALL,
    )
    if param_blocks:
        for param, body in param_blocks:
            types = re.findall(r"Type:\s+([^\n]+)", body)
            title = re.findall(r"Title:\s+([^\n]+)", body)
            payloads = re.findall(r"Payload:\s+([^\n]+)", body)
            results.append(
                TestResult(
                    id=f"{scan_id}-sqlmap-{uuid.uuid4().hex[:10]}",
                    category="SQL Injection",
                    test_name=f"SQLMap Confirmed SQLi on parameter '{param.strip()}'",
                    status=TestStatus.VULNERABLE,
                    vulnerability_level=VulnerabilityLevel.CRITICAL,
                    target_url=target_url,
                    method="GET/POST",
                    payload=payloads[0].strip() if payloads else (title[0].strip() if title else None),
                    service_name="scanner",
                    details=(
                        f"SQLMap exploited parameter '{param.strip()}' using "
                        f"{', '.join(t.strip() for t in types) or 'SQL injection'}"
                        + (f" ({title[0].strip()})" if title else "")
                    ),
                    evidence={
                        "tool": "sqlmap",
                        "parameter": param.strip(),
                        "types": [t.strip() for t in types],
                        "titles": [t.strip() for t in title],
                        "payloads": [p.strip() for p in payloads],
                    },
                    recommendations="Use parameterized queries / prepared statements and strict input validation.",
                    metadata={"tool": "sqlmap"},
                )
            )
    elif "all tested parameters do not appear to be injectable" in stdout.lower():
        results.append(
            TestResult(
                id=f"{scan_id}-sqlmap-{uuid.uuid4().hex[:10]}",
                category="SQL Injection",
                test_name="SQLMap Automated Scan",
                status=TestStatus.PASSED,
                vulnerability_level=None,
                target_url=target_url,
                method="GET/POST",
                service_name="scanner",
                details="SQLMap tested discovered parameters; none responded as SQL-injectable.",
                metadata={"tool": "sqlmap"},
            )
        )
    return results


def parse_subfinder_jsonl(stdout: str, target_url: str, scan_id: str) -> Tuple[List[TestResult], List[str]]:
    hosts: List[str] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                h = obj.get("host")
                if h:
                    hosts.append(str(h))
            except json.JSONDecodeError:
                pass
        else:
            hosts.append(line)
    unique_hosts = sorted(set(hosts))
    if not unique_hosts:
        return [], []
    return [
        TestResult(
            id=f"{scan_id}-subfinder-{uuid.uuid4().hex[:10]}",
            category="Reconnaissance",
            test_name=f"Subfinder Attack Surface ({len(unique_hosts)} host(s))",
            status=TestStatus.PASSED,
            vulnerability_level=None,
            target_url=target_url,
            method="OSINT",
            service_name="scanner",
            details=f"Subfinder discovered {len(unique_hosts)} subdomain(s): {', '.join(unique_hosts[:15])}",
            evidence={"tool": "subfinder", "count": len(unique_hosts), "hosts": unique_hosts[:50]},
            metadata={"tool": "subfinder"},
        )
    ], unique_hosts


def parse_wapiti_json(raw_json: str, target_url: str, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    if not raw_json.strip():
        return results
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return results

    vulns_by_cat = data.get("vulnerabilities") or {}
    sev_num_map = {4: VulnerabilityLevel.CRITICAL, 3: VulnerabilityLevel.HIGH, 2: VulnerabilityLevel.MEDIUM, 1: VulnerabilityLevel.LOW}

    for cat_name, entries in vulns_by_cat.items():
        if not isinstance(entries, list):
            continue
        lower = cat_name.lower()
        mapped_cat = (
            "SQL Injection" if "sql" in lower else
            "XSS" if "cross site scripting" in lower or "xss" in lower else
            "Command Injection" if "command" in lower or "exec" in lower else
            "Path Traversal" if "file" in lower or "traversal" in lower else
            "CSRF Protection" if "csrf" in lower else
            "SSRF" if "ssrf" in lower else
            "XXE Injection" if "xxe" in lower else
            "Security Headers" if "header" in lower or "csp" in lower or "cookie" in lower else
            "Information Disclosure"
        )
        for entry in entries[:25]:
            lvl = sev_num_map.get(entry.get("level"), VulnerabilityLevel.MEDIUM)
            method = entry.get("method") or "GET"
            path = entry.get("path") or "/"
            param = entry.get("parameter") or ""
            info = entry.get("info") or cat_name
            http_req = (entry.get("http_request") or "")[:500]
            curl_cmd = entry.get("curl_command") or None
            results.append(
                TestResult(
                    id=f"{scan_id}-wapiti-{uuid.uuid4().hex[:10]}",
                    category=mapped_cat,
                    test_name=f"Wapiti: {cat_name}" + (f" [{param}]" if param else ""),
                    status=TestStatus.VULNERABLE,
                    vulnerability_level=lvl,
                    target_url=urljoin(target_url, path),
                    method=method,
                    payload=param or None,
                    service_name="scanner",
                    details=f"Wapiti confirmed {cat_name} on {method} {path}" + (f" (param={param})" if param else "") + f": {info}",
                    evidence={
                        "tool": "wapiti",
                        "parameter": param or None,
                        "http_request": http_req or None,
                        "curl_command": curl_cmd,
                    },
                    recommendations="Validate and sanitize untrusted input and enforce secure defaults.",
                    metadata={"tool": "wapiti"},
                )
            )
    return results


def extract_packages_from_manifest(filename: str, content: str) -> List[Dict[str, str]]:
    packages: List[Dict[str, str]] = []
    lower = filename.lower()
    if "package.json" in lower:
        try:
            data = json.loads(content)
            for section in ("dependencies", "devDependencies"):
                deps = data.get(section) or {}
                if isinstance(deps, dict):
                    for name, ver in deps.items():
                        cleaned = re.sub(r"^[~^>=<\s]+", "", str(ver)).strip()
                        if cleaned and re.match(r"^\d+\.\d+", cleaned):
                            packages.append({"name": name, "version": cleaned, "ecosystem": "npm"})
        except json.JSONDecodeError:
            pass
    elif "requirements" in lower:
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", line)
            if m:
                packages.append({"name": m.group(1), "version": m.group(2), "ecosystem": "PyPI"})
    return packages


class RealToolSuite:
    def _tool_allowed(self, name: str, config: ScanConfig) -> bool:
        if config.enabled_tools is not None and name not in config.enabled_tools:
            return False
        return is_tool_available(name, sqlmap_api_url=config.sqlmap_api_url)

    async def _discover_attack_surface(self, config: ScanConfig, scan_id: str) -> Tuple[List[TestResult], List[str]]:
        """Crawl root HTML/robots/sitemap for real parameterized URLs & forms before deep scanning."""
        results: List[TestResult] = []
        discovered_urls: List[str] = [config.target_url]
        headers = {"User-Agent": config.user_agent}
        if config.auth_token:
            headers["Authorization"] = f"Bearer {config.auth_token}"
        if config.custom_headers:
            headers.update(config.custom_headers)

        forms_found: List[str] = []
        links_found: List[str] = []
        openapi_endpoints: List[Tuple[str, str, List[str]]] = []

        try:
            async with httpx.AsyncClient(timeout=float(min(config.timeout, 10)), follow_redirects=True, verify=False) as client:
                r = await client.get(config.target_url, headers=headers)
                body = r.text or ""
                for m in re.findall(r"""href=["']([^"'#]+)["']""", body, flags=re.IGNORECASE):
                    full = urljoin(config.target_url, m)
                    if urlparse(full).netloc == urlparse(config.target_url).netloc:
                        links_found.append(full)
                for action in re.findall(r"""<form[^>]+action=["']([^"']*)["']""", body, flags=re.IGNORECASE):
                    forms_found.append(urljoin(config.target_url, action or "/"))
                for param_url in links_found:
                    if "?" in param_url and param_url not in discovered_urls:
                        discovered_urls.append(param_url)

                from .vapt_modules import parse_openapi_spec
                for spec_path in ("/openapi.json", "/swagger.json", "/v3/api-docs"):
                    try:
                        sr = await client.get(urljoin(config.target_url, spec_path), headers=headers)
                        if sr.status_code == 200 and '"paths"' in sr.text:
                            openapi_endpoints.extend(parse_openapi_spec(sr.text))
                            for ep, param, _ in openapi_endpoints[:10]:
                                candidate = urljoin(config.target_url, f"{ep}?{param}=1")
                                if candidate not in discovered_urls:
                                    discovered_urls.append(candidate)
                            break
                    except Exception:
                        pass

                results.append(
                    TestResult(
                        id=f"{scan_id}-recon-surface-{uuid.uuid4().hex[:8]}",
                        category="Reconnaissance",
                        test_name="Attack Surface Crawl & Schema Discovery",
                        status=TestStatus.PASSED,
                        vulnerability_level=None,
                        target_url=config.target_url,
                        method="GET",
                        response_code=r.status_code,
                        service_name="scanner",
                        details=(
                            f"HTTP {r.status_code} on target root: discovered {len(set(links_found))} internal link(s), "
                            f"{len(forms_found)} HTML form(s), {len(openapi_endpoints)} OpenAPI route(s), "
                            f"and {len(discovered_urls) - 1} parameterized URL(s)."
                        ),
                        evidence={
                            "tool": "saptara-recon",
                            "status_code": r.status_code,
                            "server_header": r.headers.get("server"),
                            "links_sample": sorted(set(links_found))[:15],
                            "forms": forms_found[:10],
                            "openapi_routes": [e[0] for e in openapi_endpoints[:15]],
                            "parameterized_urls": discovered_urls[:10],
                        },
                        metadata={"tool": "saptara-recon"},
                    )
                )
        except Exception as exc:
            logger.debug(f"Attack surface crawl skipped: {exc}")

        return results, discovered_urls

    async def run_for_config(
        self,
        config: ScanConfig,
        scan_id: str,
        on_event: Optional[Callable[[str, Optional[List[TestResult]]], None]] = None,
    ) -> List[TestResult]:
        categories = set(config.test_categories)
        parsed_url = urlparse(config.target_url)
        hostname = parsed_url.hostname or ""
        port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)

        if on_event:
            on_event("Attack surface & OpenAPI discovery", None)
        recon_results, discovered_urls = await self._discover_attack_surface(config, scan_id)
        if on_event:
            on_event("Attack surface & OpenAPI discovery", recon_results)

        named_tasks: List[Tuple[str, Any]] = []

        if self._tool_allowed("subfinder", config) and hostname and not re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
            named_tasks.append(("subfinder", self._run_subfinder(config, hostname, scan_id)))

        if self._tool_allowed("wafw00f", config) and (
            TestCategory.BOT_DETECTION in categories or TestCategory.RATE_LIMITING in categories
        ):
            named_tasks.append(("wafw00f", self._run_wafw00f(config, scan_id)))

        if self._tool_allowed("whatweb", config) and (
            TestCategory.INFORMATION_DISCLOSURE in categories or TestCategory.SUPPLY_CHAIN in categories
        ):
            named_tasks.append(("whatweb+osv_api", self._run_whatweb_and_osv(config, scan_id)))

        if self._tool_allowed("sslyze", config) and parsed_url.scheme == "https" and TestCategory.SSL_TLS_SECURITY in categories:
            named_tasks.append(("sslyze", self._run_sslyze(config, hostname, port, scan_id)))

        if self._tool_allowed("nuclei", config):
            named_tasks.append(("nuclei", self._run_nuclei(config, categories, scan_id)))

        if (self._tool_allowed("sqlmap_api", config) or self._tool_allowed("sqlmap", config)) and TestCategory.SQL_INJECTION in categories:
            named_tasks.append(("sqlmap", self._run_sqlmap(config, discovered_urls[0], scan_id)))

        if self._tool_allowed("wapiti", config) and (
            TestCategory.XSS in categories
            or TestCategory.SQL_INJECTION in categories
            or TestCategory.COMMAND_INJECTION in categories
        ):
            named_tasks.append(("wapiti", self._run_wapiti(config, scan_id)))

        if self._tool_allowed("nikto", config) and (
            TestCategory.SECURITY_HEADERS in categories
            or TestCategory.INFORMATION_DISCLOSURE in categories
            or TestCategory.ERROR_HANDLING in categories
        ):
            named_tasks.append(("nikto", self._run_nikto(config, scan_id)))

        if self._tool_allowed("ffuf", config) and (
            TestCategory.API_ENUMERATION in categories or TestCategory.BROKEN_ACCESS_CONTROL in categories
        ):
            named_tasks.append(("ffuf", self._run_ffuf(config, scan_id)))

        if self._tool_allowed("nmap", config) and hostname and (
            TestCategory.API_ENUMERATION in categories or TestCategory.SSL_TLS_SECURITY in categories
        ):
            named_tasks.append(("nmap", self._run_nmap(config, hostname, port, scan_id)))

        if self._tool_allowed("dns_security", config) and hostname and "." in hostname and not hostname.endswith((".local", ".internal")) and not hostname.replace(".", "").isdigit():
            named_tasks.append(("dns_security", self._run_dns_checks(config, hostname, scan_id)))

        if self._tool_allowed("crtsh_api", config) and parsed_url.scheme == "https" and hostname and TestCategory.SSL_TLS_SECURITY in categories:
            named_tasks.append(("crtsh_api", self._run_crtsh(config, hostname, scan_id)))

        combined: List[TestResult] = list(recon_results)
        if named_tasks:
            async def _wrapped(tname: str, coro):
                try:
                    out = await coro
                except Exception as exc:
                    logger.warning(f"Real tool task {tname} error: {exc}")
                    out = []
                if on_event:
                    on_event(f"tool:{tname}", out or [])
                return out or []

            batches = await asyncio.gather(*[_wrapped(n, c) for n, c in named_tasks])
            for batch in batches:
                combined.extend(batch)

        return enrich_results(combined)

    async def _run_subfinder(self, config: ScanConfig, hostname: str, scan_id: str) -> List[TestResult]:
        res = await run_tool_command(
            "subfinder",
            ["subfinder", "-d", hostname, "-oJ", "-silent", "-timeout", str(min(config.timeout, 15))],
            timeout=25.0,
        )
        results, _ = parse_subfinder_jsonl(res.stdout, config.target_url, scan_id)
        return results

    async def _run_wafw00f(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        res = await run_tool_command(
            "wafw00f",
            ["wafw00f", config.target_url, "-f", "json", "-o", "-"],
            timeout=max(20.0, float(config.timeout * 3)),
        )
        if res.stdout:
            return parse_wafw00f_json(res.stdout, config.target_url, scan_id, service_name="scanner")
        return []

    async def _run_whatweb_and_osv(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        agg = "1" if config.intensity == IntensityLevel.LIGHT else "3"
        res = await run_tool_command(
            "whatweb",
            ["whatweb", config.target_url, f"-a{agg}", "--log-json=-", "-q"],
            timeout=max(25.0, float(config.timeout * 3)),
        )
        results, pkgs = parse_whatweb_json(res.stdout, config.target_url, scan_id)
        if pkgs and self._tool_allowed("osv_api", config):
            osv_hits = await query_osv_api(pkgs, timeout=float(config.timeout))
            for hit in osv_hits:
                pkg = hit["package"]
                ids = [v["id"] for v in hit["vulns"] if v.get("id")]
                results.append(
                    TestResult(
                        id=f"{scan_id}-osv-{uuid.uuid4().hex[:10]}",
                        category="Supply Chain",
                        test_name=f"OSV.dev CVE Check: {pkg['name']} {pkg['version']}",
                        status=TestStatus.VULNERABLE,
                        vulnerability_level=VulnerabilityLevel.HIGH,
                        target_url=config.target_url,
                        method="API",
                        service_name="scanner",
                        details=f"OSV.dev matched {pkg['name']}@{pkg['version']} ({pkg.get('ecosystem')}) to {len(ids)} known advisory(ies): {', '.join(ids[:5])}",
                        evidence={"tool": "osv_api", "package": pkg, "advisories": ids},
                        recommendations=f"Upgrade {pkg['name']} beyond vulnerable version {pkg['version']}.",
                        metadata={"tool": "osv_api"},
                    )
                )
        return results

    async def _run_sslyze(self, config: ScanConfig, hostname: str, port: int, scan_id: str) -> List[TestResult]:
        if not hostname:
            return []
        res = await run_tool_command(
            "sslyze",
            ["sslyze", "--json_out", "-", f"{hostname}:{port}"],
            timeout=max(30.0, float(config.timeout * 4)),
        )
        return parse_sslyze_json(res.stdout, config.target_url, scan_id)

    async def _run_nuclei(self, config: ScanConfig, categories: set, scan_id: str) -> List[TestResult]:
        tags: List[str] = []
        for cat in categories:
            tags.extend(_CATEGORY_TO_NUCLEI_TAGS.get(cat, []))
        unique_tags = sorted(set(tags))

        args = [
            "nuclei",
            "-u", config.target_url,
            "-jsonl",
            "-nc",
            "-duc",
            "-silent",
            "-timeout", str(min(config.timeout, 15)),
        ]
        if unique_tags:
            args.extend(["-tags", ",".join(unique_tags[:12])])
        if config.intensity == IntensityLevel.LIGHT:
            args.extend(["-rl", "25", "-c", "10"])
            timeout = 45.0
        elif config.intensity == IntensityLevel.MEDIUM:
            args.extend(["-rl", "50", "-c", "20"])
            timeout = 90.0
        else:
            timeout = 180.0

        if config.auth_token:
            args.extend(["-H", f"Authorization: Bearer {config.auth_token}"])
        if config.custom_headers:
            for k, v in list(config.custom_headers.items())[:5]:
                args.extend(["-H", f"{k}: {v}"])

        res = await run_tool_command("nuclei", args, timeout=timeout)
        return parse_nuclei_jsonl(res.stdout, config.target_url, scan_id)

    async def _run_sqlmap(self, config: ScanConfig, target_url: str, scan_id: str) -> List[TestResult]:
        api_url = config.sqlmap_api_url or os.getenv("SQLMAP_API_URL")
        if api_url:
            return await self._run_sqlmap_via_api(api_url.rstrip("/"), config, target_url, scan_id)

        level = "1" if config.intensity == IntensityLevel.LIGHT else "2" if config.intensity == IntensityLevel.MEDIUM else "3"
        risk = "1" if config.intensity != IntensityLevel.HEAVY else "2"
        timeout = 45.0 if config.intensity == IntensityLevel.LIGHT else 90.0

        with tempfile.TemporaryDirectory(prefix="saptara_sqlmap_") as tmpdir:
            args = [
                "sqlmap",
                "-u", target_url,
                "--batch",
                "--smart",
                "--forms",
                "--crawl=1",
                f"--level={level}",
                f"--risk={risk}",
                f"--timeout={min(config.timeout, 15)}",
                f"--output-dir={tmpdir}",
            ]
            if config.auth_token:
                args.extend(["--headers", f"Authorization: Bearer {config.auth_token}"])
            res = await run_tool_command("sqlmap", args, timeout=timeout)
            return parse_sqlmap_output(res.stdout, target_url, scan_id)

    async def _run_sqlmap_via_api(self, api_url: str, config: ScanConfig, target_url: str, scan_id: str) -> List[TestResult]:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                new_r = await client.get(f"{api_url}/task/new")
                if new_r.status_code != 200:
                    return []
                task_id = new_r.json().get("taskid")
                if not task_id:
                    return []
                try:
                    opts: Dict[str, Any] = {
                        "url": target_url,
                        "smart": True,
                        "level": 2 if config.intensity != IntensityLevel.LIGHT else 1,
                        "risk": 1,
                    }
                    if config.auth_token:
                        opts["headers"] = f"Authorization: Bearer {config.auth_token}"
                    await client.post(f"{api_url}/scan/{task_id}/start", json=opts)

                    for _ in range(30):
                        st = (await client.get(f"{api_url}/scan/{task_id}/status")).json()
                        if st.get("status") == "terminated":
                            break
                        await asyncio.sleep(2.0)

                    data_r = await client.get(f"{api_url}/scan/{task_id}/data")
                    data_items = data_r.json().get("data") or []
                    if data_items:
                        return [
                            TestResult(
                                id=f"{scan_id}-sqlmapapi-{uuid.uuid4().hex[:10]}",
                                category="SQL Injection",
                                test_name="SQLMap API Confirmed SQL Injection",
                                status=TestStatus.VULNERABLE,
                                vulnerability_level=VulnerabilityLevel.CRITICAL,
                                target_url=target_url,
                                method="GET/POST",
                                service_name="scanner",
                                details=f"sqlmapapi confirmed {len(data_items)} SQL injection vector(s) on {target_url}.",
                                evidence={"tool": "sqlmap_api", "data": data_items[:3]},
                                recommendations="Use parameterized queries / prepared statements.",
                                metadata={"tool": "sqlmap_api"},
                            )
                        ]
                    return [
                        TestResult(
                            id=f"{scan_id}-sqlmapapi-{uuid.uuid4().hex[:10]}",
                            category="SQL Injection",
                            test_name="SQLMap API Scan",
                            status=TestStatus.PASSED,
                            vulnerability_level=None,
                            target_url=target_url,
                            method="GET/POST",
                            service_name="scanner",
                            details="sqlmapapi completed without finding injectable parameters.",
                            metadata={"tool": "sqlmap_api"},
                        )
                    ]
                finally:
                    await client.get(f"{api_url}/task/{task_id}/delete")
        except Exception as exc:
            logger.warning(f"sqlmapapi execution failed: {exc}")
            return []

    async def _run_wapiti(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        max_sec = "30" if config.intensity == IntensityLevel.LIGHT else "60"
        with tempfile.TemporaryDirectory(prefix="saptara_wapiti_") as tmpdir:
            out_path = os.path.join(tmpdir, "wapiti.json")
            args = [
                "wapiti",
                "-u", config.target_url,
                "-f", "json",
                "-o", out_path,
                "--flush-session",
                "--max-scan-time", max_sec,
                "-dr", "2",
                "--no-bugreport",
            ]
            await run_tool_command("wapiti", args, timeout=float(int(max_sec) + 20))
            if os.path.exists(out_path):
                with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
                    return parse_wapiti_json(fh.read(), config.target_url, scan_id)
        return []

    async def _run_nikto(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        maxtime = "25" if config.intensity == IntensityLevel.LIGHT else "45"
        with tempfile.TemporaryDirectory(prefix="saptara_nikto_") as tmpdir:
            out_path = os.path.join(tmpdir, "nikto.json")
            args = [
                "nikto",
                "-h", config.target_url,
                "-Format", "json",
                "-o", out_path,
                "-maxtime", maxtime,
                "-nointeractive",
            ]
            await run_tool_command("nikto", args, timeout=float(int(maxtime) + 15))
            if os.path.exists(out_path):
                with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
                    return parse_nikto_json(fh.read(), config.target_url, scan_id)
        return []

    async def _run_ffuf(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        words = [
            "api", "api/v1", "api/v2", "graphql", "swagger", "swagger.json",
            "openapi.json", "docs", "admin", "health", "metrics", "actuator",
            ".env", ".git/config", "package.json", "requirements.txt", "robots.txt",
        ]
        if config.intensity == IntensityLevel.LIGHT:
            words = words[:10]

        with tempfile.TemporaryDirectory(prefix="saptara_ffuf_") as tmpdir:
            wl_path = os.path.join(tmpdir, "words.txt")
            with open(wl_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(words) + "\n")

            fuzz_url = config.target_url.rstrip("/") + "/FUZZ"
            args = [
                "ffuf",
                "-u", fuzz_url,
                "-w", wl_path,
                "-of", "json",
                "-o", "-",
                "-s",
                "-mc", "200,204,301,302,307,401,403",
                "-timeout", str(min(config.timeout, 10)),
            ]
            res = await run_tool_command("ffuf", args, timeout=30.0)
            return parse_ffuf_json(res.stdout, config.target_url, scan_id)

    async def _run_nmap(self, config: ScanConfig, hostname: str, port: int, scan_id: str) -> List[TestResult]:
        args = [
            "nmap",
            "-Pn",
            "-sV",
            "-p", f"{port},80,443,8080,8443",
            "--script", "http-headers,http-methods,ssl-enum-ciphers",
            "-oX", "-",
            hostname,
        ]
        res = await run_tool_command("nmap", args, timeout=45.0)
        if res.ok and res.stdout:
            return parse_nmap_xml(res.stdout, config.target_url, scan_id)
        return []

    async def _run_dns_checks(self, config: ScanConfig, hostname: str, scan_id: str) -> List[TestResult]:
        loop = asyncio.get_event_loop()
        dns_info = await loop.run_in_executor(None, check_dns_security, hostname)
        if dns_info.get("error"):
            return []

        results: List[TestResult] = []
        has_dmarc = bool(dns_info.get("dmarc"))
        has_caa = bool(dns_info.get("caa"))

        results.append(
            TestResult(
                id=f"{scan_id}-dns-dmarc-{uuid.uuid4().hex[:8]}",
                category="Security Headers",
                test_name="DNS DMARC Policy Check",
                status=TestStatus.PASSED if has_dmarc else TestStatus.VULNERABLE,
                vulnerability_level=None if has_dmarc else VulnerabilityLevel.LOW,
                target_url=config.target_url,
                method="DNS",
                service_name="scanner",
                details=f"DMARC record found: {dns_info['dmarc'][0]}" if has_dmarc else f"DNS TXT lookup on _dmarc.{hostname} returned no DMARC policy record.",
                evidence={"tool": "dns_security", "dmarc": dns_info["dmarc"], "spf": dns_info["spf"]},
                recommendations="Publish a DMARC TXT record at _dmarc.<domain> to prevent domain spoofing." if not has_dmarc else None,
                metadata={"tool": "dns_security"},
            )
        )

        results.append(
            TestResult(
                id=f"{scan_id}-dns-caa-{uuid.uuid4().hex[:8]}",
                category="SSL/TLS Security",
                test_name="DNS CAA Certificate Authority Check",
                status=TestStatus.PASSED if has_caa else TestStatus.VULNERABLE,
                vulnerability_level=None if has_caa else VulnerabilityLevel.LOW,
                target_url=config.target_url,
                method="DNS",
                service_name="scanner",
                details=f"CAA records: {', '.join(dns_info['caa'])}" if has_caa else f"DNS CAA query for {hostname} returned empty — any public CA can issue certificates.",
                evidence={"tool": "dns_security", "caa": dns_info["caa"]},
                recommendations="Add DNS CAA records to restrict which CAs may issue certificates for your domain." if not has_caa else None,
                metadata={"tool": "dns_security"},
            )
        )
        return results

    async def _run_crtsh(self, config: ScanConfig, hostname: str, scan_id: str) -> List[TestResult]:
        certs = await query_crtsh_api(hostname, timeout=float(config.timeout))
        if not certs:
            return []
        unique_names = sorted({
            n.strip()
            for c in certs[:50]
            for n in str(c.get("name_value", "")).splitlines()
            if n.strip()
        })
        return [
            TestResult(
                id=f"{scan_id}-crtsh-{uuid.uuid4().hex[:8]}",
                category="SSL/TLS Security",
                test_name="Certificate Transparency (crt.sh)",
                status=TestStatus.PASSED,
                vulnerability_level=None,
                target_url=config.target_url,
                method="API",
                service_name="scanner",
                details=f"crt.sh CT log query returned {len(certs)} certificate entry(ies) across {len(unique_names)} SAN name(s).",
                evidence={"tool": "crtsh_api", "cert_count": len(certs), "names_sample": unique_names[:15]},
                metadata={"tool": "crtsh_api"},
            )
        ]
