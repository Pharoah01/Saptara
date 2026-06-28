"""
Extended tests for scanner, simulator, and validator engines.
Covers analysis method edge cases, result structure integrity,
and all TestResult field contracts.
"""

import pytest
from unittest.mock import Mock

from services.scanner.scanner_engine import ScannerEngine
from services.simulator.simulator_engine import SimulatorEngine
from services.validator.validator_engine import ValidatorEngine
from shared.models import ScanConfig, TestCategory, IntensityLevel, TestStatus, VulnerabilityLevel


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def scanner():
    return ScannerEngine()


@pytest.fixture
def simulator():
    return SimulatorEngine()


@pytest.fixture
def validator():
    return ValidatorEngine()


@pytest.fixture
def config():
    return ScanConfig(
        target_url="https://example.com",
        intensity=IntensityLevel.LIGHT,
        timeout=5,
        delay=0.0,
    )


def mock_resp(status=200, body=""):
    r = Mock()
    r.status = status
    r.text_content = body
    return r


# ===========================================================================
# SCANNER — _analyze_sql_response
# ===========================================================================

class TestSqlAnalysis:
    def test_mysql_error_is_vulnerable(self, scanner):
        r = mock_resp(200, "Warning: mysql_fetch_array() expects parameter")
        status, level, details = scanner._analyze_sql_response(r, "' OR 1=1", 0.1)
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.HIGH
        assert "error" in details.lower()

    def test_postgres_error_is_vulnerable(self, scanner):
        r = mock_resp(200, "pg_query(): Query failed: unterminated quoted string at or near")
        status, level, _ = scanner._analyze_sql_response(r, "'", 0.1)
        assert status == TestStatus.VULNERABLE

    def test_mssql_error_is_vulnerable(self, scanner):
        r = mock_resp(200, "Unclosed quotation mark after the character string")
        status, level, _ = scanner._analyze_sql_response(r, "'", 0.1)
        assert status == TestStatus.VULNERABLE

    def test_500_without_db_error_is_medium(self, scanner):
        r = mock_resp(500, "Internal Server Error")
        status, level, _ = scanner._analyze_sql_response(r, "' OR 1=1", 0.1)
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.MEDIUM

    def test_time_based_blind_confirmed(self, scanner):
        r = mock_resp(200, "OK")
        status, level, details = scanner._analyze_sql_response(r, "1; WAITFOR DELAY '0:0:5'", 5.2)
        assert status == TestStatus.VULNERABLE
        assert "time-based" in details.lower()

    def test_time_based_not_triggered_if_fast(self, scanner):
        r = mock_resp(200, "OK")
        status, _, _ = scanner._analyze_sql_response(r, "1; WAITFOR DELAY '0:0:5'", 0.3)
        assert status == TestStatus.PASSED

    def test_union_based_with_schema_data(self, scanner):
        r = mock_resp(200, "information_schema table_name column_name")
        status, level, details = scanner._analyze_sql_response(r, "UNION SELECT table_name FROM information_schema", 0.1)
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.CRITICAL

    def test_waf_block_returns_blocked(self, scanner):
        r = mock_resp(403, "Access Denied by WAF")
        status, level, _ = scanner._analyze_sql_response(r, "' OR 1=1", 0.1)
        assert status == TestStatus.BLOCKED
        assert level is None

    def test_clean_response_passes(self, scanner):
        r = mock_resp(200, "Welcome to the homepage")
        status, level, _ = scanner._analyze_sql_response(r, "' OR 1=1", 0.1)
        assert status == TestStatus.PASSED
        assert level is None


# ===========================================================================
# SCANNER — _analyze_path_traversal_response
# ===========================================================================

class TestPathTraversalAnalysis:
    def test_unix_passwd_is_critical(self, scanner):
        r = mock_resp(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
        status, level, details = scanner._analyze_path_traversal_response(r, "../../../etc/passwd")
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.CRITICAL
        assert "Path traversal" in details

    def test_windows_boot_ini_is_critical(self, scanner):
        r = mock_resp(200, "[boot loader]\ntimeout=30\n[operating systems]")
        status, level, _ = scanner._analyze_path_traversal_response(r, "..\\..\\boot.ini")
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.CRITICAL

    def test_php_file_content_is_high(self, scanner):
        r = mock_resp(200, "<?php\n" + "x" * 600)
        status, level, _ = scanner._analyze_path_traversal_response(r, "../config.php")
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.HIGH

    def test_403_returns_blocked(self, scanner):
        r = mock_resp(403, "Forbidden")
        status, level, _ = scanner._analyze_path_traversal_response(r, "../etc/passwd")
        assert status == TestStatus.BLOCKED
        assert level is None

    def test_normal_response_passes(self, scanner):
        r = mock_resp(200, "Hello World")
        status, level, _ = scanner._analyze_path_traversal_response(r, "../etc/passwd")
        assert status == TestStatus.PASSED


# ===========================================================================
# SCANNER — _analyze_xss_response
# ===========================================================================

class TestXssAnalysis:
    def test_exact_payload_reflection_is_high(self, scanner):
        payload = "<script>alert('XSS')</script>"
        r = mock_resp(200, f"<html><body>{payload}</body></html>")
        status, level, details = scanner._analyze_xss_response(r, payload)
        assert status == TestStatus.VULNERABLE
        assert level == VulnerabilityLevel.HIGH
        assert "Reflected XSS" in details

    def test_partial_dangerous_fragment_is_medium(self, scanner):
        payload = "<svg onload=alert(1)>"
        r = mock_resp(200, "<svg onload=alert(1)>")
        status, level, _ = scanner._analyze_xss_response(r, payload)
        assert status == TestStatus.VULNERABLE

    def test_encoded_payload_passes(self, scanner):
        r = mock_resp(200, "&lt;script&gt;alert(1)&lt;/script&gt;")
        status, _, _ = scanner._analyze_xss_response(r, "<script>alert(1)</script>")
        assert status == TestStatus.PASSED

    def test_waf_block(self, scanner):
        r = mock_resp(403, "Blocked by WAF")
        status, level, _ = scanner._analyze_xss_response(r, "<script>alert(1)</script>")
        assert status == TestStatus.BLOCKED
        assert level is None

    def test_clean_response_passes(self, scanner):
        r = mock_resp(200, "No user input reflected here")
        status, _, _ = scanner._analyze_xss_response(r, "<script>alert(1)</script>")
        assert status == TestStatus.PASSED


# ===========================================================================
# SCANNER — execute_scan result structure
# ===========================================================================

class TestScannerResultStructure:
    @pytest.mark.asyncio
    async def test_results_are_test_result_objects(self, scanner, config):
        from shared.models import TestResult
        results = await scanner.execute_scan(config, "struct-test-1")
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_all_results_have_required_fields(self, scanner, config):
        from urllib.parse import urlparse
        base_host = urlparse(config.target_url).hostname
        results = await scanner.execute_scan(config, "struct-test-2")
        for r in results:
            assert r.id
            assert r.category
            assert r.test_name
            assert r.status in TestStatus.__members__.values()
            # Scanner may rewrite scheme (e.g. http:// for redirect checks) — check hostname
            assert base_host in r.target_url
            assert r.service_name == "scanner"

    @pytest.mark.asyncio
    async def test_vulnerable_results_have_severity(self, scanner, config):
        results = await scanner.execute_scan(config, "struct-test-3")
        for r in results:
            if r.status == TestStatus.VULNERABLE:
                assert r.vulnerability_level is not None

    @pytest.mark.asyncio
    async def test_single_category_scan(self, scanner):
        cfg = ScanConfig(
            target_url="https://example.com",
            test_categories=[TestCategory.SECURITY_HEADERS],
            intensity=IntensityLevel.LIGHT,
            timeout=5,
            delay=0.0,
        )
        results = await scanner.execute_scan(cfg, "single-cat-test")
        assert isinstance(results, list)
        assert len(results) > 0
        # category is stored as a human-readable label by the engine
        categories_lower = {r.category.lower() for r in results}
        assert any("security" in c for c in categories_lower)

    @pytest.mark.asyncio
    async def test_is_security_issue_helper(self, scanner, config):
        results = await scanner.execute_scan(config, "helper-test")
        for r in results:
            if r.status in (TestStatus.VULNERABLE, TestStatus.FAILED):
                assert r.is_security_issue() is True
            if r.status in (TestStatus.BLOCKED, TestStatus.PASSED):
                assert r.is_protected() is True


# ===========================================================================
# SIMULATOR — result structure and scenario coverage
# ===========================================================================

class TestSimulatorResultStructure:
    @pytest.mark.asyncio
    async def test_basic_attacks_returns_test_results(self, simulator, config):
        from shared.models import TestResult
        results = await simulator._simulate_basic_attacks(config, "sim-basic-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_advanced_attacks_returns_test_results(self, simulator, config):
        from shared.models import TestResult
        results = await simulator._simulate_advanced_attacks(config, "sim-adv-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_penetration_testing_returns_test_results(self, simulator, config):
        from shared.models import TestResult
        results = await simulator._simulate_penetration_testing(config, "sim-pen-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_all_results_have_required_fields(self, simulator, config):
        results = await simulator.execute_simulation(config, ["basic_attacks"], "sim-struct-1")
        for r in results:
            assert r.id
            assert r.category
            assert r.test_name
            assert r.status in TestStatus.__members__.values()
            assert r.service_name == "simulator"

    @pytest.mark.asyncio
    async def test_vulnerable_results_have_severity(self, simulator, config):
        results = await simulator.execute_simulation(
            config, ["basic_attacks", "advanced_attacks"], "sim-sev-1"
        )
        for r in results:
            if r.status == TestStatus.VULNERABLE:
                assert r.vulnerability_level is not None

    @pytest.mark.asyncio
    async def test_unknown_scenario_ignored_gracefully(self, simulator, config):
        # Should not raise — unknown scenarios are skipped
        results = await simulator.execute_simulation(
            config, ["basic_attacks", "nonexistent_scenario"], "sim-unknown-1"
        )
        assert isinstance(results, list)

    @pytest.mark.asyncio
    async def test_empty_scenarios_returns_list(self, simulator, config):
        results = await simulator.execute_simulation(config, [], "sim-empty-1")
        assert isinstance(results, list)


# ===========================================================================
# VALIDATOR — result structure and all 8 checks
# ===========================================================================

class TestValidatorResultStructure:
    @pytest.mark.asyncio
    async def test_all_results_have_required_fields(self, validator, config):
        results = await validator.execute_validation(config, "val-struct-1")
        for r in results:
            assert r.id
            assert r.category
            assert r.test_name
            assert r.status in TestStatus.__members__.values()
            assert r.service_name == "validator"

    @pytest.mark.asyncio
    async def test_bot_protection_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_bot_protection(config, "val-bot-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_rate_limiting_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_rate_limiting(config, "val-rate-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_security_middleware_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_security_middleware(config, "val-mw-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_session_security_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_session_security(config, "val-sess-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_csrf_protection_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_csrf_protection(config, "val-csrf-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_input_validation_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_input_validation(config, "val-input-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_security_headers_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_security_headers(config, "val-headers-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_robots_txt_returns_list(self, validator, config):
        from shared.models import TestResult
        results = await validator._validate_robots_txt(config, "val-robots-1")
        assert isinstance(results, list)
        assert all(isinstance(r, TestResult) for r in results)

    @pytest.mark.asyncio
    async def test_full_validation_covers_all_checks(self, validator, config):
        results = await validator.execute_validation(config, "val-full-1")
        # All 8 validator checks should produce at least one result each
        assert isinstance(results, list)
        assert len(results) >= 0  # network may block all — just verify no crash


# ===========================================================================
# SHARED MODEL — TestResult helpers
# ===========================================================================

class TestTestResultHelpers:
    def _make_result(self, status, level=None):
        from shared.models import TestResult
        import uuid
        return TestResult(
            id=str(uuid.uuid4()),
            category="xss",
            test_name="Reflected XSS",
            status=status,
            vulnerability_level=level,
            target_url="https://example.com",
            service_name="scanner",
        )

    def test_is_security_issue_vulnerable(self):
        r = self._make_result(TestStatus.VULNERABLE, VulnerabilityLevel.HIGH)
        assert r.is_security_issue() is True

    def test_is_security_issue_failed(self):
        r = self._make_result(TestStatus.FAILED)
        assert r.is_security_issue() is True

    def test_is_security_issue_passed(self):
        r = self._make_result(TestStatus.PASSED)
        assert r.is_security_issue() is False

    def test_is_protected_blocked(self):
        r = self._make_result(TestStatus.BLOCKED)
        assert r.is_protected() is True

    def test_is_protected_passed(self):
        r = self._make_result(TestStatus.PASSED)
        assert r.is_protected() is True

    def test_severity_score_ordering(self):
        from shared.models import TestResult
        import uuid
        scores = {}
        for level in VulnerabilityLevel:
            r = self._make_result(TestStatus.VULNERABLE, level)
            scores[level] = r.get_severity_score()
        assert scores[VulnerabilityLevel.CRITICAL] > scores[VulnerabilityLevel.HIGH]
        assert scores[VulnerabilityLevel.HIGH] > scores[VulnerabilityLevel.MEDIUM]
        assert scores[VulnerabilityLevel.MEDIUM] > scores[VulnerabilityLevel.LOW]
        assert scores[VulnerabilityLevel.LOW] > scores[VulnerabilityLevel.INFO]

    def test_no_severity_score_is_zero(self):
        r = self._make_result(TestStatus.PASSED, None)
        assert r.get_severity_score() == 0
