from __future__ import annotations

from typing import Any, Dict, Optional
from shared.models.test_result import TestResult, TestStatus, VulnerabilityLevel

CATEGORY_STANDARDS: Dict[str, Dict[str, Any]] = {
    "sql injection": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-89",
        "cwe_name": "Improper Neutralization of Special Elements used in an SQL Command",
        "cvss_base": {"critical": 9.8, "high": 8.6, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "xss": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-79",
        "cwe_name": "Improper Neutralization of Input During Web Page Generation",
        "cvss_base": {"critical": 8.8, "high": 7.4, "medium": 6.1, "low": 3.5},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    },
    "command injection": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-78",
        "cwe_name": "Improper Neutralization of Special Elements used in an OS Command",
        "cvss_base": {"critical": 9.8, "high": 8.8, "medium": 7.0, "low": 4.5},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "xxe injection": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-611",
        "cwe_name": "Improper Restriction of XML External Entity Reference",
        "cvss_base": {"critical": 9.1, "high": 8.2, "medium": 6.5, "low": 4.0},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
    },
    "path traversal": {
        "owasp_2025": "A01:2025 - Broken Access Control",
        "cwe": "CWE-22",
        "cwe_name": "Improper Limitation of a Pathname to a Restricted Directory",
        "cvss_base": {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "idor": {
        "owasp_2025": "A01:2025 - Broken Access Control",
        "cwe": "CWE-639",
        "cwe_name": "Authorization Bypass Through User-Controlled Key",
        "cvss_base": {"critical": 9.1, "high": 8.1, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    },
    "broken access control": {
        "owasp_2025": "A01:2025 - Broken Access Control",
        "cwe": "CWE-284",
        "cwe_name": "Improper Access Control",
        "cvss_base": {"critical": 9.1, "high": 8.2, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "authentication bypass": {
        "owasp_2025": "A07:2025 - Authentication Failures",
        "cwe": "CWE-287",
        "cwe_name": "Improper Authentication",
        "cvss_base": {"critical": 9.8, "high": 8.1, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "authentication flow": {
        "owasp_2025": "A07:2025 - Authentication Failures",
        "cwe": "CWE-287",
        "cwe_name": "Authentication & Session Flow Weakness",
        "cvss_base": {"critical": 9.4, "high": 8.1, "medium": 5.9, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "csrf protection": {
        "owasp_2025": "A07:2025 - Authentication Failures",
        "cwe": "CWE-352",
        "cwe_name": "Cross-Site Request Forgery",
        "cvss_base": {"critical": 8.8, "high": 8.0, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    },
    "rate limiting": {
        "owasp_2025": "A07:2025 - Authentication Failures",
        "cwe": "CWE-307",
        "cwe_name": "Improper Restriction of Excessive Authentication Attempts",
        "cvss_base": {"critical": 7.5, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    },
    "ssl/tls security": {
        "owasp_2025": "A04:2025 - Cryptographic Failures",
        "cwe": "CWE-326",
        "cwe_name": "Inadequate Encryption Strength",
        "cvss_base": {"critical": 9.1, "high": 7.4, "medium": 5.9, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "information disclosure": {
        "owasp_2025": "A04:2025 - Cryptographic Failures",
        "cwe": "CWE-200",
        "cwe_name": "Exposure of Sensitive Information to an Unauthorized Actor",
        "cvss_base": {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "security headers": {
        "owasp_2025": "A02:2025 - Security Misconfiguration",
        "cwe": "CWE-693",
        "cwe_name": "Protection Mechanism Failure",
        "cvss_base": {"critical": 7.5, "high": 6.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    },
    "cors misconfiguration": {
        "owasp_2025": "A02:2025 - Security Misconfiguration",
        "cwe": "CWE-942",
        "cwe_name": "Permissive Cross-domain Policy with Untrusted Domains",
        "cvss_base": {"critical": 8.8, "high": 7.5, "medium": 5.4, "low": 3.5},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
    },
    "supply chain": {
        "owasp_2025": "A03:2025 - Software Supply Chain Failures",
        "cwe": "CWE-1395",
        "cwe_name": "Dependency on Vulnerable Third-Party Component",
        "cvss_base": {"critical": 9.8, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "api security": {
        "owasp_2025": "A06:2025 - Insecure Design",
        "cwe": "CWE-285",
        "cwe_name": "Improper Authorization / API Design Weakness",
        "cvss_base": {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    },
    "api enumeration": {
        "owasp_2025": "A01:2025 - Broken Access Control",
        "cwe": "CWE-215",
        "cwe_name": "Insertion of Sensitive Information Into Debugging / API Metadata",
        "cvss_base": {"critical": 8.6, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "file upload security": {
        "owasp_2025": "A08:2025 - Software or Data Integrity Failures",
        "cwe": "CWE-434",
        "cwe_name": "Unrestricted Upload of File with Dangerous Type",
        "cvss_base": {"critical": 9.8, "high": 8.8, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "ssrf": {
        "owasp_2025": "A10:2025 - Mishandling of Exceptional Conditions",
        "cwe": "CWE-918",
        "cwe_name": "Server-Side Request Forgery",
        "cvss_base": {"critical": 9.8, "high": 8.6, "medium": 6.5, "low": 4.0},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    },
    "error handling": {
        "owasp_2025": "A10:2025 - Mishandling of Exceptional Conditions",
        "cwe": "CWE-209",
        "cwe_name": "Generation of Error Message Containing Sensitive Information",
        "cvss_base": {"critical": 7.5, "high": 6.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "bot detection": {
        "owasp_2025": "A07:2025 - Authentication Failures",
        "cwe": "CWE-799",
        "cwe_name": "Improper Control of Interaction Frequency",
        "cvss_base": {"critical": 7.5, "high": 6.5, "medium": 5.3, "low": 3.1},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    },
    "reconnaissance": {
        "owasp_2025": "Attack Surface Discovery",
        "cwe": "CWE-200",
        "cwe_name": "External Attack Surface Enumeration",
        "cvss_base": {"critical": 7.5, "high": 5.3, "medium": 4.3, "low": 2.6},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    },
    "ssti": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-1336",
        "cwe_name": "Improper Neutralization of Special Elements Used in a Template Engine",
        "cvss_base": {"critical": 9.8, "high": 8.6, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "nosql injection": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-943",
        "cwe_name": "Improper Neutralization of Special Elements in Data Query Logic",
        "cvss_base": {"critical": 9.8, "high": 8.2, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "crlf injection": {
        "owasp_2025": "A05:2025 - Injection",
        "cwe": "CWE-113",
        "cwe_name": "Improper Neutralization of CRLF Sequences in HTTP Headers",
        "cvss_base": {"critical": 8.8, "high": 7.4, "medium": 6.1, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    },
    "cache poisoning": {
        "owasp_2025": "A02:2025 - Security Misconfiguration",
        "cwe": "CWE-444",
        "cwe_name": "Web Cache Poisoning / Unkeyed Input Reflection",
        "cvss_base": {"critical": 8.6, "high": 7.5, "medium": 5.4, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
    },
    "deserialization": {
        "owasp_2025": "A08:2025 - Software or Data Integrity Failures",
        "cwe": "CWE-502",
        "cwe_name": "Deserialization of Untrusted Data",
        "cvss_base": {"critical": 9.8, "high": 8.1, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    "js secrets": {
        "owasp_2025": "A04:2025 - Cryptographic Failures",
        "cwe": "CWE-798",
        "cwe_name": "Use of Hard-coded Credentials in Client Assets",
        "cvss_base": {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "subdomain takeover": {
        "owasp_2025": "A02:2025 - Security Misconfiguration",
        "cwe": "CWE-350",
        "cwe_name": "Dangling DNS Record Leading to Subdomain Takeover",
        "cvss_base": {"critical": 9.1, "high": 8.2, "medium": 6.1, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
    "cloud storage": {
        "owasp_2025": "A01:2025 - Broken Access Control",
        "cwe": "CWE-732",
        "cwe_name": "Incorrect Permission Assignment for Critical Cloud Resource",
        "cvss_base": {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    },
    "websocket security": {
        "owasp_2025": "A07:2025 - Authentication Failures",
        "cwe": "CWE-1385",
        "cwe_name": "Missing Origin Validation in WebSockets",
        "cvss_base": {"critical": 8.8, "high": 7.5, "medium": 5.4, "low": 3.7},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
    },
    "http smuggling": {
        "owasp_2025": "A06:2025 - Insecure Design",
        "cwe": "CWE-444",
        "cwe_name": "Inconsistent Interpretation of HTTP Requests",
        "cvss_base": {"critical": 9.1, "high": 8.1, "medium": 6.5, "low": 4.3},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    },
}

_PHASE_BY_SERVICE: Dict[str, str] = {
    "scanner": "Vulnerability Assessment",
    "simulator": "Exploit Verification",
    "validator": "Defense Validation",
}


def enrich_test_result(result: TestResult) -> TestResult:
    """Attach OWASP 2025, CWE, CVSS v3.1 score, and VAPT phase metadata to a TestResult."""
    key = (result.category or "").strip().lower()
    spec = CATEGORY_STANDARDS.get(key)
    meta = dict(result.metadata or {})

    if spec:
        meta.setdefault("owasp_2025", spec["owasp_2025"])
        meta.setdefault("cwe", spec["cwe"])
        meta.setdefault("cwe_name", spec["cwe_name"])
        if result.status in (TestStatus.VULNERABLE, TestStatus.FAILED):
            sev = (result.vulnerability_level or VulnerabilityLevel.MEDIUM).value
            meta.setdefault("cvss_score", spec["cvss_base"].get(sev, 5.3))
            meta.setdefault("cvss_vector", spec["cvss_vector"])

    meta.setdefault("vapt_phase", _PHASE_BY_SERVICE.get(result.service_name, "Assessment"))
    meta.setdefault("tool", (result.evidence or {}).get("tool", "saptara-engine"))

    ev = dict(result.evidence or {})
    ev.setdefault("http_method", result.method)
    ev.setdefault("target_url", result.target_url)
    if result.response_code is not None:
        ev.setdefault("response_code", result.response_code)
    if result.response_time is not None:
        ev.setdefault("response_time_s", round(result.response_time, 3))
    if result.payload:
        ev.setdefault("probe_input", result.payload)

    result.metadata = meta
    result.evidence = ev
    return result


def enrich_results(results: list[TestResult]) -> list[TestResult]:
    return [enrich_test_result(r) for r in results]


def compute_vapt_summary(orchestration: Dict[str, Any]) -> Dict[str, Any]:
    """Build an executive VAPT risk summary from an orchestration record."""
    svc_results = orchestration.get("service_results") or {}
    all_findings: list[Dict[str, Any]] = []
    for svc in ("scanner", "simulator", "validator"):
        items = ((svc_results.get(svc) or {}).get("results") or {}).get("results") or []
        all_findings.extend(items)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts = {"vulnerable": 0, "failed": 0, "passed": 0, "blocked": 0, "error": 0}
    tools_used = set()
    owasp_hits: Dict[str, int] = {}
    max_cvss = 0.0

    for item in all_findings:
        st = (item.get("status") or "").lower()
        if st in status_counts:
            status_counts[st] += 1
        meta = item.get("metadata") or {}
        ev = item.get("evidence") or {}
        tool = meta.get("tool") or ev.get("tool")
        if tool:
            tools_used.add(tool)
        if st in ("vulnerable", "failed"):
            sev = (item.get("vulnerability_level") or "medium").lower()
            if sev in sev_counts:
                sev_counts[sev] += 1
            owasp = meta.get("owasp_2025")
            if owasp:
                owasp_hits[owasp] = owasp_hits.get(owasp, 0) + 1
            cvss = float(meta.get("cvss_score") or 0.0)
            if cvss > max_cvss:
                max_cvss = cvss

    risk_rating = (
        "CRITICAL" if sev_counts["critical"] > 0 else
        "HIGH" if sev_counts["high"] > 0 else
        "MEDIUM" if sev_counts["medium"] > 0 else
        "LOW" if sev_counts["low"] > 0 else
        "MINIMAL"
    )

    return {
        "total_checks": len(all_findings),
        "status_counts": status_counts,
        "severity_counts": sev_counts,
        "risk_rating": risk_rating,
        "max_cvss": max_cvss,
        "tools_used": sorted(tools_used),
        "owasp_breakdown": owasp_hits,
    }
