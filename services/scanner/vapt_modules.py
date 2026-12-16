from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from shared.models import ScanConfig, TestResult, TestStatus, VulnerabilityLevel
from shared.utils import SecurityHTTPClient, get_logger, get_response_error

logger = get_logger(__name__)

_SECRET_PATTERNS: List[Tuple[str, str, VulnerabilityLevel]] = [
    ("AWS Access Key ID", r"AKIA[0-9A-Z]{16}", VulnerabilityLevel.CRITICAL),
    ("Stripe Live Secret Key", r"sk_live_[0-9a-zA-Z]{20,}", VulnerabilityLevel.CRITICAL),
    ("GitHub Personal Access Token", r"gh[pousr]_[A-Za-z0-9_]{30,}", VulnerabilityLevel.CRITICAL),
    ("Slack Token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", VulnerabilityLevel.HIGH),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", VulnerabilityLevel.HIGH),
    ("Private Key Material", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", VulnerabilityLevel.CRITICAL),
    ("Hardcoded Bearer / JWT", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", VulnerabilityLevel.MEDIUM),
]

_TAKEOVER_FINGERPRINTS: List[Tuple[str, str, str]] = [
    ("amazonaws.com", "NoSuchBucket", "AWS S3 Bucket"),
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    ("cloudfront.net", "Bad request", "AWS CloudFront"),
    ("fastly.net", "Fastly error: unknown domain", "Fastly"),
    ("shopify.com", "Sorry, this shop is currently unavailable", "Shopify"),
]

_CLOUD_BUCKET_REGEX = re.compile(
    r"https?://(?:[a-z0-9.\-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/[a-z0-9.\-]+|storage\.googleapis\.com/[a-z0-9.\-_]+|[a-z0-9.\-]+\.blob\.core\.windows\.net/[a-z0-9.\-]+)",
    re.IGNORECASE,
)


def parse_openapi_spec(spec_text: str) -> List[Tuple[str, str, List[str]]]:
    """Extract (path, first_query_or_body_field, methods) tuples from OpenAPI/Swagger JSON."""
    endpoints: List[Tuple[str, str, List[str]]] = []
    try:
        data = json.loads(spec_text)
    except json.JSONDecodeError:
        return endpoints
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return endpoints
    for path, path_item in list(paths.items())[:40]:
        if not isinstance(path_item, dict):
            continue
        methods: List[str] = []
        param_name = "q"
        for verb in ("get", "post", "put", "patch", "delete"):
            if verb in path_item and isinstance(path_item[verb], dict):
                methods.append(verb.upper())
                params = path_item[verb].get("parameters") or []
                if params and isinstance(params[0], dict) and params[0].get("name"):
                    param_name = str(params[0]["name"])
        if methods:
            endpoints.append((str(path), param_name, methods))
    return endpoints


def analyze_ssti_response(resp: Any, payload: str, expected: str) -> Tuple[TestStatus, Optional[VulnerabilityLevel], str]:
    err = get_response_error(resp)
    if err:
        return TestStatus.ERROR, None, err
    body = getattr(resp, "text_content", "") or ""
    code = getattr(resp, "status", 0)
    if code == 403:
        return TestStatus.BLOCKED, None, "WAF/filter blocked SSTI probe with HTTP 403."
    # CRITICAL: Require evaluated math output WITHOUT echoing the raw template syntax to avoid false positives.
    if expected in body and payload not in body:
        return (
            TestStatus.VULNERABLE,
            VulnerabilityLevel.CRITICAL,
            f"Template engine evaluated '{payload}' into '{expected}' in HTTP {code} response body.",
        )
    lower = body.lower()
    for err in ("jinja2.exceptions", "templatesyntaxerror", "twig_error", "freemarker.template", "velocityexception"):
        if err in lower:
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.HIGH,
                f"Template parser exception '{err}' triggered by '{payload}' (HTTP {code}).",
            )
    return TestStatus.PASSED, None, f"Payload '{payload}' was not evaluated (HTTP {code})."


def analyze_nosql_response(
    resp: Any,
    baseline_status: int,
    baseline_len: int,
    payload_desc: str,
) -> Tuple[TestStatus, Optional[VulnerabilityLevel], str]:
    err = get_response_error(resp)
    if err:
        return TestStatus.ERROR, None, err
    body = getattr(resp, "text_content", "") or ""
    lower = body.lower()
    code = getattr(resp, "status", 0)
    if code == 403:
        return TestStatus.BLOCKED, None, "NoSQL probe blocked with HTTP 403."
    for err in ("mongoerror", "cast to objectid failed", "bson", "syntaxerror: unexpected token", "e11000"):
        if err in lower:
            return (
                TestStatus.VULNERABLE,
                VulnerabilityLevel.HIGH,
                f"NoSQL/MongoDB error '{err}' exposed during {payload_desc} probe (HTTP {code}).",
            )
    if baseline_status in (401, 403) and code == 200 and len(body) > baseline_len + 30:
        return (
            TestStatus.VULNERABLE,
            VulnerabilityLevel.CRITICAL,
            f"Authentication/filter bypass via {payload_desc}: HTTP {baseline_status} ({baseline_len}B) -> HTTP 200 ({len(body)}B).",
        )
    return TestStatus.PASSED, None, f"No NoSQL operator evaluation observed for {payload_desc} (HTTP {code})."


def analyze_crlf_response(resp: Any, marker_header: str = "x-saptara-crlf") -> Tuple[TestStatus, Optional[VulnerabilityLevel], str]:
    err = get_response_error(resp)
    if err:
        return TestStatus.ERROR, None, err
    headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
    code = getattr(resp, "status", 0)
    if marker_header in headers:
        return (
            TestStatus.VULNERABLE,
            VulnerabilityLevel.HIGH,
            f"Injected response header '{marker_header}: {headers[marker_header]}' returned by server (HTTP {code}).",
        )
    set_cookie = headers.get("set-cookie", "").lower()
    if "saptara_crlf=" in set_cookie:
        return (
            TestStatus.VULNERABLE,
            VulnerabilityLevel.HIGH,
            f"CRLF sequence injected arbitrary Set-Cookie header into HTTP {code} response.",
        )
    return TestStatus.PASSED, None, f"CRLF sequences were rejected or neutralized (HTTP {code})."


def analyze_cache_poisoning_response(
    resp: Any,
    canary_host: str,
    header_used: str,
) -> Tuple[TestStatus, Optional[VulnerabilityLevel], str]:
    err = get_response_error(resp)
    if err:
        return TestStatus.ERROR, None, err
    headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
    body = getattr(resp, "text_content", "") or ""
    code = getattr(resp, "status", 0)
    cache_hdrs = {k: headers[k] for k in ("x-cache", "cf-cache-status", "age", "x-varnish", "x-proxy-cache") if k in headers}
    reflected_in_body = canary_host in body
    reflected_in_location = canary_host in headers.get("location", "")
    if reflected_in_body or reflected_in_location:
        sev = VulnerabilityLevel.HIGH if cache_hdrs else VulnerabilityLevel.MEDIUM
        where = "Location header" if reflected_in_location else "response body"
        return (
            TestStatus.VULNERABLE,
            sev,
            f"Unkeyed header '{header_used}: {canary_host}' reflected in {where} (HTTP {code}; cache headers={cache_hdrs or 'none'}).",
        )
    return TestStatus.PASSED, None, f"Unkeyed header '{header_used}' not reflected (HTTP {code})."


def analyze_deserialization_indicators(
    resp: Any,
    source_label: str,
) -> Tuple[TestStatus, Optional[VulnerabilityLevel], str, List[str]]:
    err = get_response_error(resp)
    if err:
        return TestStatus.ERROR, None, err, []
    headers = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
    body = getattr(resp, "text_content", "") or ""
    combined = body + "\n" + headers.get("set-cookie", "")
    hits: List[str] = []

    if "rO0AB" in combined or "aced0005" in combined.lower():
        hits.append("Java Serialized Object (rO0AB / ACED0005)")
    if re.search(r'O:\d+:"[A-Za-z0-9_\\]+":\d+:\{', combined):
        hits.append("PHP Object Serialization")
    if "gASV" in combined and re.search(r"gASV[A-Za-z0-9+/=]{16,}", combined):
        hits.append("Python Pickle Base64 Stream")
    if "__VIEWSTATE" in body and "__VIEWSTATEGENERATOR" not in body:
        hits.append("ASP.NET ViewState without generator/MAC indicator")

    if hits:
        return (
            TestStatus.VULNERABLE,
            VulnerabilityLevel.HIGH,
            f"Detected serialized object pattern(s) on {source_label}: {', '.join(hits)}.",
            hits,
        )
    return TestStatus.PASSED, None, f"No unsafe serialized object formats detected on {source_label}.", []


def analyze_js_bundle(js_url: str, content: str) -> Tuple[List[Dict[str, str]], List[str]]:
    """Return (secret_findings, discovered_api_paths) from a JS asset."""
    secrets: List[Dict[str, str]] = []
    for label, pattern, sev in _SECRET_PATTERNS:
        m = re.search(pattern, content)
        if m:
            raw = m.group(0)
            masked = raw[:6] + "..." + raw[-4:] if len(raw) > 12 else "***"
            secrets.append({"type": label, "severity": sev.value, "masked_match": masked, "url": js_url})

    api_paths = sorted(set(re.findall(r"""["'](/api/[a-zA-Z0-9_\-/]+)["']""", content)))[:30]
    return secrets, api_paths


def analyze_takeover_candidate(host: str, cname: str, status: int, body: str) -> Optional[Dict[str, str]]:
    lower_cname = cname.lower()
    for provider_suffix, sig, provider_name in _TAKEOVER_FINGERPRINTS:
        if provider_suffix in lower_cname and sig.lower() in (body or "").lower():
            return {
                "host": host,
                "cname": cname,
                "provider": provider_name,
                "signature": sig,
                "http_status": str(status),
            }
    return None


def extract_cloud_buckets(text: str) -> List[str]:
    return sorted(set(_CLOUD_BUCKET_REGEX.findall(text or "")))


def analyze_bucket_response(bucket_url: str, status: int, body: str) -> Tuple[TestStatus, Optional[VulnerabilityLevel], str]:
    if status == 200 and any(marker in (body or "") for marker in ("<ListBucketResult", "<EnumerationResults", '"kind": "storage#objects"')):
        return (
            TestStatus.VULNERABLE,
            VulnerabilityLevel.CRITICAL,
            f"Public cloud storage bucket listing exposed at {bucket_url} (HTTP 200).",
        )
    if status in (401, 403):
        return TestStatus.PASSED, None, f"Bucket {bucket_url} enforces private ACL (HTTP {status})."
    return TestStatus.PASSED, None, f"Bucket {bucket_url} returned HTTP {status} without public listing."


async def scan_ssti(config: ScanConfig, scan_id: str, extra_endpoints: Optional[List[Tuple[str, str, List[str]]]] = None) -> List[TestResult]:
    results: List[TestResult] = []
    probes = [
        ("{{7*7}}", "49", "Jinja2/Twig"),
        ("${7*7}", "49", "Freemarker/EL"),
        ("<%= 7*7 %>", "49", "ERB/EJS"),
        ("#{7*7}", "49", "Ruby/SpringEL"),
    ]
    endpoints = list(extra_endpoints or []) + [("/", "q", ["GET"]), ("/search", "q", ["GET"]), ("/api/render", "template", ["POST"])]
    ic = config.get_intensity_config()
    if ic["max_endpoints"]:
        endpoints = endpoints[: min(ic["max_endpoints"], 8)]

    async with SecurityHTTPClient(config) as client:
        for ep, field, methods in endpoints:
            for method in methods[:1]:
                for payload, expected, engine_hint in probes:
                    t0 = time.time()
                    resp = None
                    try:
                        inject_as = "query" if method == "GET" else "json"
                        resp = await client.make_async_request(method, ep, payload, inject_as=inject_as, field_name=field)
                        st, lvl, details = analyze_ssti_response(resp, payload, expected)
                    except Exception as e:
                        st, lvl, details = TestStatus.ERROR, None, str(e)
                    results.append(TestResult(
                        id=f"{scan_id}-ssti-{uuid.uuid4().hex[:10]}",
                        category="SSTI",
                        test_name=f"SSTI ({engine_hint}) {method} {ep} [{field}]",
                        status=st,
                        vulnerability_level=lvl,
                        target_url=urljoin(config.target_url, ep),
                        method=method,
                        payload=payload,
                        response_code=getattr(resp, "status", None),
                        response_time=time.time() - t0,
                        service_name="scanner",
                        details=details,
                        evidence={"tool": "saptara-vapt", "engine_hint": engine_hint, "expected_eval": expected},
                        recommendations="Pass user input strictly as template data variables, never template source.",
                    ))
    return results


async def scan_nosql_injection(config: ScanConfig, scan_id: str, extra_endpoints: Optional[List[Tuple[str, str, List[str]]]] = None) -> List[TestResult]:
    results: List[TestResult] = []
    endpoints = list(extra_endpoints or []) + [("/api/auth/login/", "username", ["POST"]), ("/api/users/", "q", ["GET"])]
    ic = config.get_intensity_config()
    if ic["max_endpoints"]:
        endpoints = endpoints[: min(ic["max_endpoints"], 6)]

    async with SecurityHTTPClient(config) as client:
        for ep, field, methods in endpoints:
            method = methods[0]
            base_resp = await client.make_async_request(method, ep, "saptara_baseline_991", inject_as="query" if method == "GET" else "json", field_name=field)
            b_status = getattr(base_resp, "status", 0)
            b_len = len(getattr(base_resp, "text_content", "") or "")

            json_probes = [
                ("NoSQL $ne bypass", {field: {"$ne": ""}, "password": {"$ne": ""}}),
                ("NoSQL $gt bypass", {field: {"$gt": ""}, "password": {"$gt": ""}}),
                ("NoSQL $regex probe", {field: {"$regex": ".*"}}),
            ]
            for label, body_obj in json_probes:
                t0 = time.time()
                resp = None
                try:
                    resp = await client.make_async_request("POST", ep, json_body=body_obj)
                    st, lvl, details = analyze_nosql_response(resp, b_status, b_len, label)
                except Exception as e:
                    st, lvl, details = TestStatus.ERROR, None, str(e)
                results.append(TestResult(
                    id=f"{scan_id}-nosql-{uuid.uuid4().hex[:10]}",
                    category="NoSQL Injection",
                    test_name=f"{label} → {ep}",
                    status=st,
                    vulnerability_level=lvl,
                    target_url=urljoin(config.target_url, ep),
                    method="POST",
                    payload=json.dumps(body_obj),
                    response_code=getattr(resp, "status", None),
                    response_time=time.time() - t0,
                    service_name="scanner",
                    details=details,
                    evidence={"tool": "saptara-vapt", "baseline_status": b_status, "baseline_length": b_len},
                    recommendations="Validate primitive input types and strip keys beginning with '$' or '.'.",
                ))
    return results


async def scan_crlf_injection(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    probes = [
        ("Query CRLF Header", "https://example.com%0d%0aX-Saptara-CRLF:injected"),
        ("Set-Cookie CRLF", "test%0d%0aSet-Cookie:saptara_crlf=1"),
    ]
    endpoints = [("/", "next"), ("/redirect", "url"), ("/login", "next")]

    async with SecurityHTTPClient(config) as client:
        for ep, field in endpoints:
            for label, payload in probes:
                t0 = time.time()
                resp = None
                try:
                    resp = await client.make_async_request("GET", ep, payload, inject_as="query", field_name=field, allow_redirects=False)
                    st, lvl, details = analyze_crlf_response(resp)
                except Exception as e:
                    st, lvl, details = TestStatus.ERROR, None, str(e)
                results.append(TestResult(
                    id=f"{scan_id}-crlf-{uuid.uuid4().hex[:10]}",
                    category="CRLF Injection",
                    test_name=f"{label} → {ep} [{field}]",
                    status=st,
                    vulnerability_level=lvl,
                    target_url=urljoin(config.target_url, ep),
                    method="GET",
                    payload=payload,
                    response_code=getattr(resp, "status", None),
                    response_time=time.time() - t0,
                    service_name="scanner",
                    details=details,
                    evidence={"tool": "saptara-vapt", "response_headers": dict(getattr(resp, "headers", {}) or {})},
                    recommendations="Reject CR/LF characters before writing user input into HTTP headers.",
                ))
    return results


async def scan_cache_poisoning(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    canary = f"saptara-cache-{uuid.uuid4().hex[:6]}.example"
    unkeyed_headers = ["X-Forwarded-Host", "X-Original-URL", "X-Forwarded-Scheme", "X-Host"]

    async with SecurityHTTPClient(config) as client:
        for hdr in unkeyed_headers:
            cb = f"cb={uuid.uuid4().hex[:6]}"
            t0 = time.time()
            resp = None
            try:
                resp = await client.make_async_request("GET", f"/?{cb}", headers={hdr: canary}, allow_redirects=False)
                st, lvl, details = analyze_cache_poisoning_response(resp, canary, hdr)
            except Exception as e:
                st, lvl, details = TestStatus.ERROR, None, str(e)
            results.append(TestResult(
                id=f"{scan_id}-cache-{uuid.uuid4().hex[:10]}",
                category="Cache Poisoning",
                test_name=f"Unkeyed Header Reflection ({hdr})",
                status=st,
                vulnerability_level=lvl,
                target_url=config.target_url,
                method="GET",
                payload=f"{hdr}: {canary}",
                response_code=getattr(resp, "status", None),
                response_time=time.time() - t0,
                service_name="scanner",
                details=details,
                evidence={"tool": "saptara-vapt", "header_tested": hdr, "canary": canary},
                recommendations="Strip untrusted forwarding headers or include them in cache keys.",
            ))
    return results


async def scan_deserialization(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    endpoints = ["/", "/login", "/api/session", "/api/user"]
    async with SecurityHTTPClient(config) as client:
        for ep in endpoints:
            t0 = time.time()
            resp = None
            try:
                resp = await client.make_async_request("GET", ep)
                st, lvl, details, hits = analyze_deserialization_indicators(resp, ep)
            except Exception as e:
                st, lvl, details, hits = TestStatus.ERROR, None, str(e), []
            results.append(TestResult(
                id=f"{scan_id}-deser-{uuid.uuid4().hex[:10]}",
                category="Deserialization",
                test_name=f"Serialized Object Exposure → {ep}",
                status=st,
                vulnerability_level=lvl,
                target_url=urljoin(config.target_url, ep),
                method="GET",
                response_code=getattr(resp, "status", None),
                response_time=time.time() - t0,
                service_name="scanner",
                details=details,
                evidence={"tool": "saptara-vapt", "patterns": hits},
                recommendations="Replace native object serialization with JSON and cryptographic integrity checks.",
            ))
    return results


async def scan_js_secrets(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    async with SecurityHTTPClient(config) as client:
        root_resp = await client.make_async_request("GET", "/")
        root_err = get_response_error(root_resp)
        if root_err:
            return [TestResult(
                id=f"{scan_id}-jsec-err-{uuid.uuid4().hex[:10]}",
                category="JS Secrets",
                test_name="JS Bundle Discovery",
                status=TestStatus.ERROR,
                vulnerability_level=None,
                target_url=config.target_url,
                method="GET",
                response_code=getattr(root_resp, "status", None),
                service_name="scanner",
                details=f"Could not fetch root HTML to discover JS bundles: {root_err}",
            )]
        body = getattr(root_resp, "text_content", "") or ""
        scripts = sorted(set(re.findall(r"""<script[^>]+src=["']([^"']+)["']""", body, flags=re.IGNORECASE)))[:12]

        for src in scripts:
            js_url = urljoin(config.target_url, src)
            t0 = time.time()
            js_resp = await client.make_async_request("GET", js_url if urlparse(js_url).netloc == urlparse(config.target_url).netloc else src)
            js_err = get_response_error(js_resp)
            if js_err:
                results.append(TestResult(
                    id=f"{scan_id}-jsec-{uuid.uuid4().hex[:10]}",
                    category="JS Secrets",
                    test_name=f"JS Bundle Secret Scan: {src[:50]}",
                    status=TestStatus.ERROR,
                    vulnerability_level=None,
                    target_url=js_url,
                    method="GET",
                    response_code=getattr(js_resp, "status", None),
                    response_time=time.time() - t0,
                    service_name="scanner",
                    details=f"Failed to fetch JS bundle {js_url}: {js_err}",
                ))
                continue
            js_body = getattr(js_resp, "text_content", "") or ""
            secrets, api_paths = analyze_js_bundle(js_url, js_body)

            if secrets:
                for sec in secrets:
                    results.append(TestResult(
                        id=f"{scan_id}-jsec-{uuid.uuid4().hex[:10]}",
                        category="JS Secrets",
                        test_name=f"Hardcoded {sec['type']} in {src}",
                        status=TestStatus.VULNERABLE,
                        vulnerability_level=VulnerabilityLevel(sec["severity"]),
                        target_url=js_url,
                        method="GET",
                        response_code=getattr(js_resp, "status", None),
                        response_time=time.time() - t0,
                        service_name="scanner",
                        details=f"JS bundle {js_url} contains '{sec['type']}' ({sec['masked_match']}).",
                        evidence={"tool": "saptara-vapt", "secret_type": sec["type"], "masked_match": sec["masked_match"], "discovered_api_paths": api_paths[:10]},
                        recommendations="Rotate exposed keys immediately and keep secrets strictly server-side.",
                    ))
            else:
                results.append(TestResult(
                    id=f"{scan_id}-jsec-{uuid.uuid4().hex[:10]}",
                    category="JS Secrets",
                    test_name=f"JS Bundle Secret Scan: {src[:50]}",
                    status=TestStatus.PASSED,
                    vulnerability_level=None,
                    target_url=js_url,
                    method="GET",
                    response_code=getattr(js_resp, "status", None),
                    response_time=time.time() - t0,
                    service_name="scanner",
                    details=f"Scanned {len(js_body)} bytes of JS; zero secret patterns matched ({len(api_paths)} API route reference(s) found).",
                    evidence={"tool": "saptara-vapt", "discovered_api_paths": api_paths[:10]},
                ))

            if src.endswith(".js"):
                map_url = js_url + ".map"
                map_resp = await client.make_async_request("GET", src + ".map")
                if getattr(map_resp, "status", 0) == 200 and '"mappings"' in (getattr(map_resp, "text_content", "") or ""):
                    results.append(TestResult(
                        id=f"{scan_id}-jsmap-{uuid.uuid4().hex[:10]}",
                        category="JS Secrets",
                        test_name=f"Exposed JS Source Map: {src}.map",
                        status=TestStatus.VULNERABLE,
                        vulnerability_level=VulnerabilityLevel.MEDIUM,
                        target_url=map_url,
                        method="GET",
                        response_code=200,
                        service_name="scanner",
                        details=f"Production source map {map_url} is publicly downloadable (exposes original frontend source).",
                        evidence={"tool": "saptara-vapt", "source_map": map_url},
                        recommendations="Disable public .js.map generation or block *.map files in production.",
                    ))
    return results


async def scan_subdomain_takeover(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    hostname = urlparse(config.target_url).hostname or ""
    if not hostname or re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
        return results

    candidates = [hostname, f"www.{hostname}", f"api.{hostname}", f"dev.{hostname}", f"staging.{hostname}", f"cdn.{hostname}"]
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
    except Exception:
        return results

    for sub in candidates:
        cname = ""
        try:
            ans = resolver.resolve(sub, "CNAME")
            cname = str(ans[0].target).rstrip(".")
        except Exception:
            continue

        if not cname:
            continue

        async with SecurityHTTPClient(config) as client:
            resp = await client.make_async_request("GET", f"https://{sub}")
            status = getattr(resp, "status", 0)
            body = getattr(resp, "text_content", "") or ""
            hit = analyze_takeover_candidate(sub, cname, status, body)
            if hit:
                results.append(TestResult(
                    id=f"{scan_id}-takeover-{uuid.uuid4().hex[:10]}",
                    category="Subdomain Takeover",
                    test_name=f"Dangling CNAME Takeover Risk: {sub}",
                    status=TestStatus.VULNERABLE,
                    vulnerability_level=VulnerabilityLevel.HIGH,
                    target_url=f"https://{sub}",
                    method="DNS/HTTP",
                    response_code=status,
                    service_name="scanner",
                    details=f"{sub} CNAME points to {cname} ({hit['provider']}) returning unclaimed signature '{hit['signature']}'.",
                    evidence={"tool": "saptara-vapt", **hit},
                    recommendations="Remove the dangling DNS CNAME record or reclaim the cloud resource.",
                ))
            else:
                results.append(TestResult(
                    id=f"{scan_id}-takeover-{uuid.uuid4().hex[:10]}",
                    category="Subdomain Takeover",
                    test_name=f"CNAME Verified: {sub} -> {cname}",
                    status=TestStatus.PASSED,
                    vulnerability_level=None,
                    target_url=f"https://{sub}",
                    method="DNS/HTTP",
                    response_code=status,
                    service_name="scanner",
                    details=f"{sub} CNAME -> {cname} did not match any dangling cloud takeover signature.",
                ))
    return results


async def scan_cloud_storage(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    async with SecurityHTTPClient(config) as client:
        root_resp = await client.make_async_request("GET", "/")
        haystack = (getattr(root_resp, "text_content", "") or "") + "\n" + json.dumps(dict(getattr(root_resp, "headers", {}) or {}))
        buckets = extract_cloud_buckets(haystack)
        if not buckets:
            results.append(TestResult(
                id=f"{scan_id}-cloud-none-{uuid.uuid4().hex[:8]}",
                category="Cloud Storage",
                test_name="Cloud Storage Bucket Reference Check",
                status=TestStatus.PASSED,
                vulnerability_level=None,
                target_url=config.target_url,
                method="GET",
                service_name="scanner",
                details="No direct S3/GCS/Azure Blob bucket URLs found in target root or headers.",
            ))
            return results

        for b_url in buckets[:10]:
            resp = await client.make_async_request("GET", b_url)
            status = getattr(resp, "status", 0)
            body = getattr(resp, "text_content", "") or ""
            st, lvl, details = analyze_bucket_response(b_url, status, body)
            results.append(TestResult(
                id=f"{scan_id}-cloud-{uuid.uuid4().hex[:10]}",
                category="Cloud Storage",
                test_name=f"Cloud Bucket ACL Check: {b_url[:60]}",
                status=st,
                vulnerability_level=lvl,
                target_url=b_url,
                method="GET",
                response_code=status,
                service_name="scanner",
                details=details,
                evidence={"tool": "saptara-vapt", "bucket_url": b_url},
                recommendations="Disable public bucket listing and enforce private IAM/ACL policies.",
            ))
    return results


async def scan_websocket_security(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    ws_paths = ["/ws", "/ws/", "/socket.io/?EIO=4&transport=websocket", "/cable"]
    async with SecurityHTTPClient(config) as client:
        for ep in ws_paths:
            t0 = time.time()
            resp = await client.make_async_request(
                "GET",
                ep,
                headers={
                    "Connection": "Upgrade",
                    "Upgrade": "websocket",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                    "Origin": "https://evil-attacker.example",
                },
                allow_redirects=False,
            )
            ws_err = get_response_error(resp)
            code = getattr(resp, "status", 0)
            if ws_err:
                st, lvl = TestStatus.ERROR, None
                details = f"WebSocket check failed on {ep}: {ws_err}"
            elif code == 101:
                st, lvl = TestStatus.VULNERABLE, VulnerabilityLevel.HIGH
                details = f"WebSocket endpoint {ep} accepted HTTP 101 Upgrade with untrusted Origin: https://evil-attacker.example (CSWSH)."
            else:
                st, lvl = TestStatus.PASSED, None
                details = f"WebSocket handshake on {ep} did not upgrade with untrusted Origin (HTTP {code})."
            results.append(TestResult(
                id=f"{scan_id}-ws-{uuid.uuid4().hex[:10]}",
                category="WebSocket Security",
                test_name=f"WebSocket Origin Validation {ep}",
                status=st,
                vulnerability_level=lvl,
                target_url=urljoin(config.target_url, ep),
                method="GET",
                response_code=code,
                response_time=time.time() - t0,
                service_name="scanner",
                details=details,
                evidence={"tool": "saptara-vapt", "tested_origin": "https://evil-attacker.example"},
                recommendations="Validate the Origin header and session authentication during WebSocket upgrade.",
            ))
    return results


async def scan_http_smuggling(config: ScanConfig, scan_id: str) -> List[TestResult]:
    results: List[TestResult] = []
    hop_headers = [
        ("Hop-by-Hop Header Strip (X-Forwarded-For)", {"Connection": "keep-alive, X-Forwarded-For", "X-Forwarded-For": "127.0.0.1"}),
        ("Hop-by-Hop Header Strip (X-Original-URL)", {"Connection": "keep-alive, X-Original-URL", "X-Original-URL": "/admin"}),
    ]
    async with SecurityHTTPClient(config) as client:
        base = await client.make_async_request("GET", "/admin")
        base_err = get_response_error(base)
        base_code = getattr(base, "status", 0)
        for label, hdrs in hop_headers:
            t0 = time.time()
            resp = await client.make_async_request("GET", "/admin", headers=hdrs)
            smug_err = base_err or get_response_error(resp)
            code = getattr(resp, "status", 0)
            if smug_err:
                st, lvl = TestStatus.ERROR, None
                details = f"{label} failed: {smug_err}"
            elif base_code in (401, 403) and code == 200:
                st, lvl = TestStatus.VULNERABLE, VulnerabilityLevel.HIGH
                details = f"{label} bypassed HTTP {base_code} access control to HTTP 200."
            else:
                st, lvl = TestStatus.PASSED, None
                details = f"{label} did not alter access decision (baseline HTTP {base_code}, probe HTTP {code})."
            results.append(TestResult(
                id=f"{scan_id}-smug-{uuid.uuid4().hex[:10]}",
                category="HTTP Smuggling",
                test_name=label,
                status=st,
                vulnerability_level=lvl,
                target_url=urljoin(config.target_url, "/admin"),
                method="GET",
                response_code=code,
                response_time=time.time() - t0,
                service_name="scanner",
                details=details,
                evidence={"tool": "saptara-vapt", "baseline_code": base_code, "probe_headers": hdrs},
                recommendations="Normalize Connection hop-by-hop headers and HTTP/1.1 framing at the reverse proxy.",
            ))
    return results
