"""
Shared utilities for the security testing suite
"""

from .logger import get_logger, setup_logging
from .http_client import SecurityHTTPClient, get_response_error
from .timezone import now_ist, IST
from .tool_runner import (
    ToolExecutionResult,
    discover_tools,
    is_tool_available,
    run_tool_command,
    query_osv_api,
    query_crtsh_api,
    check_dns_security,
)
from .vapt_standards import enrich_test_result, enrich_results, compute_vapt_summary
from .vapt_report import generate_markdown_report, generate_html_report, generate_sarif_report
from .vapt_advisory import build_vapt_advisory_program

__all__ = [
    'get_logger',
    'setup_logging',
    'SecurityHTTPClient',
    'get_response_error',
    'now_ist',
    'IST',
    'ToolExecutionResult',
    'discover_tools',
    'is_tool_available',
    'run_tool_command',
    'query_osv_api',
    'query_crtsh_api',
    'check_dns_security',
    'enrich_test_result',
    'enrich_results',
    'compute_vapt_summary',
    'generate_markdown_report',
    'generate_html_report',
    'generate_sarif_report',
    'build_vapt_advisory_program',
]