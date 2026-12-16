"""
Unit tests for SAPTARA V2 release:
- Version consistency (2.0.0) across services, CLI, and dashboard
- 22 OWASP 2025 categories alignment in CLI & ScanConfig
- Orchestrator scenario routing normalization
- Real security tool output parsers & ScanMode execution paths
"""

import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from shared.models import ScanConfig, ScanMode, TestCategory, TestResult, TestStatus, VulnerabilityLevel
from shared.utils.tool_runner import discover_tools, is_tool_available
from shared.utils.vapt_standards import compute_vapt_summary, enrich_test_result
from shared.utils.vapt_advisory import build_vapt_advisory_program
from shared.utils.vapt_report import generate_html_report, generate_markdown_report, generate_sarif_report
from services.scanner.scanner_engine import ScannerEngine
from services.scanner.vapt_modules import (
    analyze_bucket_response,
    analyze_cache_poisoning_response,
    analyze_crlf_response,
    analyze_deserialization_indicators,
    analyze_js_bundle,
    analyze_nosql_response,
    analyze_ssti_response,
    analyze_takeover_candidate,
    extract_cloud_buckets,
    parse_openapi_spec,
)
from services.scanner.tool_integrations import (
    extract_packages_from_manifest,
    parse_ffuf_json,
    parse_nikto_json,
    parse_nmap_xml,
    parse_nuclei_jsonl,
    parse_sqlmap_output,
    parse_sslyze_json,
    parse_subfinder_jsonl,
    parse_wafw00f_json,
    parse_wapiti_json,
    parse_whatweb_json,
)


ROOT = Path(__file__).resolve().parent.parent


def _ensure_shared_db_importable():
    """Allow importing FastAPI service modules in unit tests even when asyncpg is absent."""
    if "shared.db" in sys.modules:
        return
    if importlib.util.find_spec("asyncpg") is not None:
        return
    stub = types.ModuleType("shared.db")
    stub.init_db = AsyncMock()
    stub.AsyncSessionLocal = MagicMock()
    stub.ScanResultRow = MagicMock()
    stub.ScanJobRow = MagicMock()
    stub.sanitize = lambda v: v
    sys.modules["shared.db"] = stub


class TestV2VersionAndAlignment:
    def test_service_versions_are_2_0_0(self):
        _ensure_shared_db_importable()
        from services.orchestrator.main import app as orch_app
        from services.scanner.main import app as scan_app
        from services.simulator.main import app as sim_app
        from services.validator.main import app as val_app

        assert orch_app.version == "2.0.0"
        assert scan_app.version == "2.0.0"
        assert sim_app.version == "2.0.0"
        assert val_app.version == "2.0.0"

    def test_dashboard_package_version_is_2_0_0(self):
        pkg = json.loads((ROOT / "dashboard" / "package.json").read_text(encoding="utf-8"))
        assert pkg["version"] == "2.0.0"

    def test_cli_covers_all_32_categories(self):
        import cli

        expected = {c.value for c in TestCategory}
        assert len(expected) == 32
        assert set(cli.ALL_CATEGORIES) == expected
        assert "v2.0.0" in cli.BANNER

    def test_scan_config_v2_defaults(self):
        cfg = ScanConfig(target_url="https://example.com")
        assert cfg.scan_mode == ScanMode.HYBRID
        assert cfg.enabled_tools is None
        assert cfg.user_agent.startswith("SAPTARA/2.0")

    def test_orchestrator_findings_to_scenarios_normalizes_labels(self):
        _ensure_shared_db_importable()
        from services.orchestrator.main import _findings_to_scenarios

        scenarios = _findings_to_scenarios([
            {"category": "SQL Injection"},
            {"category": "API Security"},
        ])
        assert scenarios == ["basic_attacks", "advanced_attacks", "penetration_testing"]

        adv_only = _findings_to_scenarios([{"category": "Authentication Flow"}])
        assert adv_only == ["basic_attacks", "advanced_attacks"]


class TestRealToolParsers:
    def test_discover_tools_lists_cli_and_apis(self):
        tools = discover_tools(sqlmap_api_url="http://localhost:8775")
        assert "nuclei" in tools
        assert "osv_api" in tools
        assert tools["osv_api"]["available"] is True
        assert tools["sqlmap_api"]["available"] is True
        assert is_tool_available("osv_api") is True

    def test_parse_nuclei_jsonl(self):
        sample = "\n".join([
            json.dumps({
                "template-id": "cve-2023-1234",
                "matched-at": "https://example.com/api",
                "type": "http",
                "matcher-name": "status",
                "info": {
                    "name": "Example SQLi CVE",
                    "severity": "high",
                    "tags": ["sqli", "cve"],
                    "description": "SQL injection detected",
                },
            }),
            json.dumps({
                "template-id": "tech-detect",
                "matched-at": "https://example.com",
                "info": {"name": "Tech Stack", "severity": "info", "tags": ["tech"]},
            }),
        ])
        results = parse_nuclei_jsonl(sample, "https://example.com", "s1")
        assert len(results) == 2
        assert results[0].status == TestStatus.VULNERABLE
        assert results[0].vulnerability_level == VulnerabilityLevel.HIGH
        assert results[0].category == "SQL Injection"
        assert results[1].status == TestStatus.PASSED
        assert results[1].vulnerability_level is None

    def test_parse_wafw00f_json(self):
        sample = json.dumps([
            {"url": "https://example.com", "detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc."}
        ])
        results = parse_wafw00f_json(sample, "https://example.com", "s2")
        assert len(results) == 1
        assert results[0].status == TestStatus.PASSED
        assert "Cloudflare" in results[0].details

    def test_parse_sslyze_json(self):
        sample = json.dumps({
            "server_scan_results": [{
                "scan_result": {
                    "tls_1_0_cipher_suites": {
                        "status": "COMPLETED",
                        "result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_RSA_WITH_AES_128_CBC_SHA"}}]},
                    },
                    "tls_1_1_cipher_suites": {"status": "COMPLETED", "result": {"accepted_cipher_suites": []}},
                    "heartbleed": {"result": {"is_vulnerable_to_heartbleed": False}},
                    "robot": {"result": {"robot_result": "NOT_VULNERABLE_NO_ORACLE"}},
                }
            }]
        })
        results = parse_sslyze_json(sample, "https://example.com", "s3")
        by_name = {r.test_name: r for r in results}
        assert by_name["SSLyze: Deprecated TLS 1.0 Supported"].status == TestStatus.VULNERABLE
        assert by_name["SSLyze: TLS 1.1 Disabled"].status == TestStatus.PASSED
        assert by_name["SSLyze: Heartbleed (CVE-2014-0160)"].status == TestStatus.PASSED
        assert by_name["SSLyze: ROBOT RSA Oracle Attack"].status == TestStatus.PASSED

    def test_parse_whatweb_and_manifest_extraction(self):
        ww = json.dumps([{"plugins": {"jQuery": {"version": ["1.12.4"]}, "Nginx": {"version": ["1.24.0"]}}}])
        res, pkgs = parse_whatweb_json(ww, "https://example.com", "s4")
        assert len(res) == 1
        assert {"name": "jquery", "version": "1.12.4", "ecosystem": "npm"} in pkgs

        pkg_json = json.dumps({"dependencies": {"lodash": "^4.17.15", "express": "~4.18.2"}})
        extracted = extract_packages_from_manifest("/package.json", pkg_json)
        assert {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"} in extracted

        reqs = "Django==3.2.1\n# comment\nrequests==2.31.0\n"
        py_pkgs = extract_packages_from_manifest("/requirements.txt", reqs)
        assert {"name": "Django", "version": "3.2.1", "ecosystem": "PyPI"} in py_pkgs

    def test_parse_nikto_ffuf_nmap_sqlmap(self):
        nikto_raw = json.dumps([{"vulnerabilities": [{"id": "999", "msg": "X-Frame-Options header missing", "url": "/"}]}])
        assert parse_nikto_json(nikto_raw, "https://example.com", "s5")[0].category == "Security Headers"

        ffuf_raw = json.dumps({"results": [{"status": 200, "url": "https://example.com/.env", "length": 120, "input": {"FUZZ": ".env"}}]})
        ffuf_res = parse_ffuf_json(ffuf_raw, "https://example.com", "s5")
        assert ffuf_res[0].status == TestStatus.VULNERABLE

        nmap_xml = "<nmaprun><host><ports><port protocol='tcp' portid='443'><state state='open'/><service name='https' product='nginx'/></port></ports></host></nmaprun>"
        assert len(parse_nmap_xml(nmap_xml, "https://example.com", "s5")) == 1

        sqlmap_out = "Parameter: id (GET)\n    Type: boolean-based blind\n    Title: AND boolean-based blind\n---"
        sql_res = parse_sqlmap_output(sqlmap_out, "https://example.com?id=1", "s5")
        assert len(sql_res) == 1
        assert sql_res[0].vulnerability_level == VulnerabilityLevel.CRITICAL

    def test_parse_subfinder_and_wapiti(self):
        sf_out = '{"host":"api.example.com"}\n{"host":"admin.example.com"}\n'
        sf_res, hosts = parse_subfinder_jsonl(sf_out, "https://example.com", "s6")
        assert len(sf_res) == 1
        assert hosts == ["admin.example.com", "api.example.com"]

        wapiti_raw = json.dumps({
            "vulnerabilities": {
                "SQL Injection": [{
                    "level": 3,
                    "method": "GET",
                    "path": "/search",
                    "parameter": "q",
                    "info": "SQL syntax error reflected",
                    "http_request": "GET /search?q=' HTTP/1.1",
                    "curl_command": "curl 'https://example.com/search?q=%27'",
                }]
            }
        })
        w_res = parse_wapiti_json(wapiti_raw, "https://example.com", "s6")
        assert len(w_res) == 1
        assert w_res[0].category == "SQL Injection"
        assert w_res[0].evidence["curl_command"].startswith("curl ")

    def test_vapt_enrichment_and_reports(self):
        res = enrich_test_result(TestResult(
            id="v1",
            category="SQL Injection",
            test_name="SQLi on /login",
            status=TestStatus.VULNERABLE,
            vulnerability_level=VulnerabilityLevel.CRITICAL,
            target_url="https://example.com/login",
            method="POST",
            payload="' OR 1=1--",
            response_code=500,
            details="PostgreSQL syntax error returned in body",
            service_name="scanner",
            recommendations="Use parameterized queries.",
        ))
        assert res.metadata["cwe"] == "CWE-89"
        assert res.metadata["cvss_score"] == 9.8
        assert res.evidence["probe_input"] == "' OR 1=1--"

        orch = {
            "orchestration_id": "orch-12345678",
            "config": {"target_url": "https://example.com", "scan_mode": "hybrid", "intensity": "medium"},
            "service_results": {
                "scanner": {"status": "completed", "results": {"results": [res.model_dump() if hasattr(res, "model_dump") else res.dict()]}}
            },
        }
        summary = compute_vapt_summary(orch)
        assert summary["risk_rating"] == "CRITICAL"
        assert summary["max_cvss"] == 9.8

        md = generate_markdown_report(orch)
        html_doc = generate_html_report(orch)
        sarif = generate_sarif_report(orch)
        assert "CWE-89" in md and "PostgreSQL syntax error" in md
        assert "VAPT Security Advisory & Hardening Roadmap" in md
        assert "<html" in html_doc and "SAPTARA v2.0.0" in html_doc
        assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 1

        adv = build_vapt_advisory_program(orch)
        assert adv["total_advisories"] == 1
        assert adv["p0_immediate"] == 1
        assert adv["advisories"][0]["cwe"] == "CWE-89"
        assert len(adv["advisories"][0]["remediation_steps"]) >= 1

    def test_vapt_modules_analyzers(self):
        class Resp:
            def __init__(self, status=200, text="", headers=None):
                self.status = status
                self.text_content = text
                self.headers = headers or {}

        st, lvl, _ = analyze_ssti_response(Resp(200, "Result: 49"), "{{7*7}}", "49")
        assert st == TestStatus.VULNERABLE and lvl == VulnerabilityLevel.CRITICAL
        st_safe, _, _ = analyze_ssti_response(Resp(200, "Echo: {{7*7}} 49"), "{{7*7}}", "49")
        assert st_safe == TestStatus.PASSED

        st_nosql, lvl_nosql, _ = analyze_nosql_response(Resp(200, "x" * 100), 401, 10, "NoSQL $ne")
        assert st_nosql == TestStatus.VULNERABLE and lvl_nosql == VulnerabilityLevel.CRITICAL

        st_crlf, _, _ = analyze_crlf_response(Resp(302, "", {"X-Saptara-CRLF": "injected"}))
        assert st_crlf == TestStatus.VULNERABLE

        st_cache, _, _ = analyze_cache_poisoning_response(Resp(200, "https://canary.test", {"X-Cache": "HIT"}), "canary.test", "X-Forwarded-Host")
        assert st_cache == TestStatus.VULNERABLE

        st_deser, _, _, hits = analyze_deserialization_indicators(Resp(200, "rO0ABXNyABFqYXZh"), "/api/session")
        assert st_deser == TestStatus.VULNERABLE and hits

        secrets, api_paths = analyze_js_bundle("https://example.com/app.js", 'const k="AKIA1234567890ABCDEF"; fetch("/api/v2/admin")')
        assert len(secrets) == 1 and "/api/v2/admin" in api_paths

        assert analyze_takeover_candidate("sub.example.com", "sub.s3.amazonaws.com", 404, "NoSuchBucket") is not None
        buckets = extract_cloud_buckets("https://mybucket.s3.amazonaws.com/logo.png")
        assert len(buckets) == 1
        st_b, lvl_b, _ = analyze_bucket_response(buckets[0], 200, "<ListBucketResult><Name>mybucket</Name></ListBucketResult>")
        assert st_b == TestStatus.VULNERABLE and lvl_b == VulnerabilityLevel.CRITICAL

        specs = parse_openapi_spec(json.dumps({"paths": {"/api/items": {"get": {"parameters": [{"name": "id"}]}}}}))
        assert specs == [("/api/items", "id", ["GET"])]


class TestScannerToolsOnlyMode:
    def test_tools_only_skips_builtin_payloads(self):
        engine = ScannerEngine()
        fake_result = TestResult(
            id="t1",
            category="SQL Injection",
            test_name="Nuclei: SQLi",
            status=TestStatus.VULNERABLE,
            vulnerability_level=VulnerabilityLevel.HIGH,
            target_url="https://example.com",
            service_name="scanner",
        )
        cfg = ScanConfig(
            target_url="https://example.com",
            test_categories=[TestCategory.SQL_INJECTION],
            scan_mode=ScanMode.TOOLS_ONLY,
        )
        events = []
        with patch.object(engine.real_tools, "run_for_config", AsyncMock(return_value=[fake_result])) as mock_tools, \
             patch.object(engine, "_test_category", AsyncMock()) as mock_builtin:
            results = asyncio.run(engine.execute_scan(cfg, "scan-tools-only", progress_callback=events.append))

        mock_tools.assert_awaited_once()
        mock_builtin.assert_not_called()
        assert results == [fake_result]
        assert any("Running" in (e.get("event") or "") for e in events)


class TestUnreachableMockResponseHandling:
    def test_get_response_error_helper(self):
        from shared.utils.http_client import MockResponse, get_response_error
        from unittest.mock import Mock

        err_resp = MockResponse("Connection refused")
        assert get_response_error(err_resp) == "Connection refused"

        ok_mock = Mock()
        ok_mock.status = 200
        assert get_response_error(ok_mock) is None

        zero_mock = Mock()
        zero_mock.status = 0
        assert "HTTP 0" in (get_response_error(zero_mock) or "")

    def test_unreachable_target_reports_error_not_vulnerable_or_failed(self):
        from shared.utils.http_client import MockResponse
        from services.scanner.vapt_modules import (
            analyze_ssti_response,
            analyze_crlf_response,
            analyze_cache_poisoning_response,
        )
        from services.validator.validator_engine import ValidatorEngine

        down = MockResponse("Cannot connect to host localhost:3001")
        cfg = ScanConfig(
            target_url="http://localhost:3001",
            test_categories=[TestCategory.SECURITY_HEADERS, TestCategory.BOT_DETECTION],
            scan_mode=ScanMode.PAYLOADS_ONLY,
        )

        scanner = ScannerEngine()
        assert scanner._analyze_sql_response(down, "' OR 1=1", 0.0)[0] == TestStatus.ERROR
        assert analyze_ssti_response(down, "{{7*7}}", "49")[0] == TestStatus.ERROR
        assert analyze_crlf_response(down)[0] == TestStatus.ERROR
        assert analyze_cache_poisoning_response(down, "c.test", "X-Host")[0] == TestStatus.ERROR

        class FakeClient:
            def __init__(self, *_args, **_kwargs):
                pass
            async def __aenter__(self):
                return self
            async def __aexit__(self, *_args):
                return False
            async def make_async_request(self, *_args, **_kwargs):
                return down

        with patch("services.scanner.scanner_engine.SecurityHTTPClient", FakeClient):
            hdr_results = asyncio.run(scanner._test_security_headers(cfg, "scan-down"))
            bot_results = asyncio.run(scanner._test_bot_detection(cfg, "scan-down"))

        assert hdr_results and all(r.status == TestStatus.ERROR for r in hdr_results)
        assert not any(r.status == TestStatus.VULNERABLE for r in hdr_results)
        assert bot_results and all(r.status == TestStatus.ERROR for r in bot_results)
        assert not any(r.status == TestStatus.VULNERABLE for r in bot_results)

        validator = ValidatorEngine()
        with patch("services.validator.validator_engine.SecurityHTTPClient", FakeClient):
            val_hdr = asyncio.run(validator._validate_security_headers(cfg, "val-down"))
            val_bot = asyncio.run(validator._validate_bot_protection(cfg, "val-down"))

        assert val_hdr and all(r.status == TestStatus.ERROR for r in val_hdr)
        assert val_bot and all(r.status == TestStatus.ERROR for r in val_bot)

    def test_simulator_and_bot_detection_false_positive_guards(self):
        from services.simulator.simulator_engine import SimulatorEngine

        class Resp:
            def __init__(self, status=200, text="", headers=None):
                self.status = status
                self.text_content = text
                self.headers = headers or {}
                self.error = None

        class StubClient:
            def __init__(self, handler):
                self._handler = handler
            async def __aenter__(self):
                return self
            async def __aexit__(self, *_args):
                return False
            async def make_async_request(self, method, endpoint, *args, **kwargs):
                return self._handler(method, endpoint, args, kwargs)

        # 1. Next.js 308 relative trailing-slash redirect must NOT trigger Open Redirect,
        #    while external Location https://evil.com must trigger Open Redirect.
        #    Next.js 404 body mentioning javascript:alert(1) outside attributes must NOT trigger XSS.
        def sim_handler(method, endpoint, args, kwargs):
            payload = args[0] if args else kwargs.get("payload", "")
            if endpoint == "/api/auth/logout/":
                return Resp(308, "", {"location": f"/api/auth/logout?next={payload}"})
            if endpoint == "/redirect":
                return Resp(302, "", {"location": "https://evil.com"})
            if endpoint == "/api/search/":
                return Resp(404, f"<div>Route not found: /api/search/?q={payload}</div>")
            return Resp(404, "Not found")

        cfg = ScanConfig(target_url="http://dashboard:3001", intensity="light")
        sim = SimulatorEngine()
        with patch("services.simulator.simulator_engine.SecurityHTTPClient", lambda _c: StubClient(sim_handler)):
            sim_results = asyncio.run(sim._simulate_basic_attacks(cfg, "sim-fp-guard"))

        by_name = [r for r in sim_results if r.category == "Open Redirect"]
        assert any(r.target_url.endswith("/api/auth/logout/") and r.status == TestStatus.PASSED for r in by_name)
        assert any(r.target_url.endswith("/redirect") and r.status == TestStatus.VULNERABLE for r in by_name)

        xss_res = [r for r in sim_results if r.category == "XSS — Exploit Confirmation" and r.payload == "javascript:alert(1)"]
        assert xss_res and all(r.status == TestStatus.PASSED for r in xss_res)

        # 2. Bot detection must NOT treat HTTP 200 HTML containing "robots" or "bottom" as blocked.
        def bot_handler(_method, endpoint, _args, _kwargs):
            if endpoint == "/":
                return Resp(200, "<html><meta name='robots'><div class='bottom-0'>Hello</div></html>")
            return Resp(403, "Access denied: automated scanner blocked")

        scanner = ScannerEngine()
        with patch("services.scanner.scanner_engine.SecurityHTTPClient", lambda _c: StubClient(bot_handler)), \
             patch.object(scanner.payload_db, "get_malicious_user_agents", return_value=["sqlmap/1.0"]):
            bot_results = asyncio.run(scanner._test_bot_detection(cfg, "bot-fp-guard"))

        root_bot = [r for r in bot_results if r.target_url == "http://dashboard:3001/"]
        api_bot = [r for r in bot_results if "/api/" in r.target_url]
        assert len(root_bot) == 1 and root_bot[0].status == TestStatus.VULNERABLE
        assert api_bot and all(r.status == TestStatus.PASSED for r in api_bot)
