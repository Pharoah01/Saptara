from __future__ import annotations

from typing import Any, Dict, List

ADVISORY_PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "sql injection": {
        "title": "SQL Injection Remediation",
        "root_cause": "Untrusted user input is concatenated into database queries without parameterization.",
        "business_impact": "Full database compromise, unauthorized data exfiltration, authentication bypass, and data tampering.",
        "remediation_steps": [
            "Replace all string-concatenated SQL with parameterized queries / prepared statements or ORM bind parameters.",
            "Enforce strict server-side type and allowlist validation on sortable columns, IDs, and filter keys.",
            "Apply least-privilege database credentials so the web role cannot access admin schemas or OS functions.",
        ],
        "hardening_snippet": "cursor.execute('SELECT id, email FROM users WHERE id = %s', (user_id,))",
        "verification_steps": "Re-test affected endpoints with SQLMap (--batch --smart) and confirm 400/safe handling without SQL errors or time delays.",
    },
    "ssti": {
        "title": "Server-Side Template Injection Hardening",
        "root_cause": "User-controlled strings are compiled or rendered directly as template source rather than passed as data context.",
        "business_impact": "Remote code execution on application servers and exposure of environment secrets.",
        "remediation_steps": [
            "Never pass user input into template constructors (e.g., Template(user_input)); pass it strictly as template variables.",
            "Enable sandboxed template environments (e.g., Jinja2 SandboxedEnvironment) and disable dangerous globals.",
            "Use logic-less templates where dynamic user formatting is required.",
        ],
        "hardening_snippet": "return render_template('profile.html', bio=user_input)",
        "verification_steps": "Submit {{7*7}} and ${7*7} and verify literal/escaped output rather than '49'.",
    },
    "nosql injection": {
        "title": "NoSQL Operator Injection Defense",
        "root_cause": "Query objects accept nested operator keys ($ne, $gt, $regex, $where) directly from parsed JSON/query parameters.",
        "business_impact": "Authentication bypass and unauthorized bulk document extraction.",
        "remediation_steps": [
            "Cast and validate expected primitive types (str/int) before passing values to MongoDB/NoSQL filters.",
            "Strip or reject keys starting with '$' or containing '.' in incoming JSON payloads.",
            "Disable server-side JavaScript evaluation ($where, mapReduce) in database configuration.",
        ],
        "hardening_snippet": "if not isinstance(username, str) or '$' in username: raise HTTPException(400)",
        "verification_steps": "Send {'$ne': ''} against login/search endpoints and confirm HTTP 400/422 rejection.",
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS) Prevention",
        "root_cause": "Untrusted input is reflected or stored in HTML/DOM contexts without context-aware encoding.",
        "business_impact": "Session hijacking, credential theft, forced actions, and client-side defacement.",
        "remediation_steps": [
            "Apply context-aware output encoding (HTML body, attribute, JS, URL) via framework auto-escaping.",
            "Enforce a strict Content-Security-Policy without 'unsafe-inline' or wildcard script sources.",
            "Set HttpOnly, Secure, and SameSite flags on all session cookies.",
        ],
        "hardening_snippet": "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "verification_steps": "Verify <script> and event-handler probes are HTML-entity encoded and blocked by CSP.",
    },
    "crlf injection": {
        "title": "CRLF / HTTP Response Splitting Defense",
        "root_cause": "CR (\\r) and LF (\\n) characters from user input reach HTTP response headers (Location, Set-Cookie).",
        "business_impact": "Arbitrary header injection, session fixation via Set-Cookie, and cache poisoning.",
        "remediation_steps": [
            "Reject or strip \\r and \\n characters from all values written into HTTP headers or redirect targets.",
            "Use framework redirect helpers with strict URL allowlists.",
        ],
        "hardening_snippet": "if any(c in value for c in ('\\r', '\\n')): raise ValueError('Invalid header value')",
        "verification_steps": "Send %0d%0aX-Injected:1 and confirm no injected header appears in the HTTP response.",
    },
    "command injection": {
        "title": "OS Command Injection Elimination",
        "root_cause": "Untrusted input is passed into shell-invoking APIs (sh -c, os.system, shell=True).",
        "business_impact": "Immediate remote command execution and full host takeover.",
        "remediation_steps": [
            "Replace shell commands with native language libraries wherever possible.",
            "Use subprocess argument arrays with shell=False and strict allowlist validation on arguments.",
        ],
        "hardening_snippet": "subprocess.run(['/usr/bin/convert', safe_in, safe_out], shell=False, check=True)",
        "verification_steps": "Verify shell metacharacters (;, |, &&, $()) do not execute or cause timing delays.",
    },
    "xxe injection": {
        "title": "XML External Entity (XXE) Hardening",
        "root_cause": "XML parsers allow external DTD resolution and entity expansion by default.",
        "business_impact": "Local file disclosure, SSRF against internal services, and Billion Laughs DoS.",
        "remediation_steps": [
            "Disable DOCTYPE declarations and external entity resolution across all XML parsers.",
            "Use defusedxml in Python or configure XMLInputFactory.SUPPORT_DTD = false in Java.",
            "Reject unexpected application/xml Content-Type on JSON-only endpoints.",
        ],
        "hardening_snippet": "import defusedxml.ElementTree as ET; tree = ET.fromstring(xml_payload)",
        "verification_steps": "Submit an external entity payload and confirm parser rejection (HTTP 400/415) with no file content.",
    },
    "path traversal": {
        "title": "Path Traversal & File Access Containment",
        "root_cause": "File path parameters allow '..' segments or absolute paths without canonical root verification.",
        "business_impact": "Arbitrary file read of OS configs, source code, and application secrets.",
        "remediation_steps": [
            "Map user-facing file IDs to stored filenames via an allowlist or database lookup instead of raw paths.",
            "Canonicalize paths (os.path.realpath / Path.resolve) and assert the target stays within BASE_DIR.",
        ],
        "hardening_snippet": "resolved = (BASE_DIR / filename).resolve(); assert resolved.is_relative_to(BASE_DIR)",
        "verification_steps": "Probe ../../../etc/passwd and encoded traversal variants; verify HTTP 400/403.",
    },
    "ssrf": {
        "title": "Server-Side Request Forgery (SSRF) Containment",
        "root_cause": "Server fetches user-supplied URLs without blocking private/loopback/link-local IP ranges.",
        "business_impact": "Access to cloud instance metadata credentials (IMDS) and internal microservices.",
        "remediation_steps": [
            "Enforce a strict domain/scheme allowlist (https only) for outbound server fetches.",
            "Resolve DNS before connecting and block RFC1918, loopback (127.0.0.0/8), and link-local (169.254.0.0/16) IPs.",
            "Require IMDSv2 (session token) on cloud instances and disable HTTP redirects on server-side fetchers.",
        ],
        "hardening_snippet": "if ipaddress.ip_address(resolved_ip).is_private: raise HTTPException(403)",
        "verification_steps": "Test 169.254.169.254 and 127.0.0.1 URLs; confirm outbound request is denied.",
    },
    "idor": {
        "title": "Object-Level Authorization (BOLA / IDOR) Enforcement",
        "root_cause": "Endpoints retrieve or mutate records by object ID without verifying ownership or tenant scope.",
        "business_impact": "Cross-user data leakage and unauthorized modification/deletion of other accounts' records.",
        "remediation_steps": [
            "Enforce ownership checks (record.owner_id == current_user.id) in every read/write/delete handler.",
            "Prefer non-enumerable UUIDv4 identifiers combined with mandatory server-side authorization.",
        ],
        "hardening_snippet": "item = db.query(Item).filter_by(id=item_id, owner_id=current_user.id).first_or_404()",
        "verification_steps": "Replay object IDs across two distinct user tokens and confirm HTTP 403/404.",
    },
    "broken access control": {
        "title": "Access Control & Privilege Boundary Hardening",
        "root_cause": "Administrative routes or privileged fields rely on client headers, HTTP verb loopholes, or missing role checks.",
        "business_impact": "Vertical privilege escalation to admin actions and unauthorized data access.",
        "remediation_steps": [
            "Enforce deny-by-default authorization middleware on all routes and validate roles server-side.",
            "Ignore untrusted proxy rewrite headers (X-Original-URL, X-Rewrite-URL) and disable X-HTTP-Method-Override.",
            "Explicitly whitelist mutable fields on registration/profile update endpoints to stop mass assignment.",
        ],
        "hardening_snippet": "@app.get('/admin/users', dependencies=[Depends(require_role('admin'))])",
        "verification_steps": "Verify unauthenticated and standard-user tokens receive HTTP 401/403 across all header/path bypasses.",
    },
    "authentication bypass": {
        "title": "Authentication Integrity Hardening",
        "root_cause": "Weak/default credentials, JWT algorithm confusion, or unverified auth shortcuts permit unauthorized entry.",
        "business_impact": "Complete account and administrative takeover.",
        "remediation_steps": [
            "Pin explicit JWT verification algorithms (e.g., algorithms=['RS256']) and reject 'alg: none'.",
            "Eliminate default credentials and enforce MFA on all privileged accounts.",
        ],
        "hardening_snippet": "jwt.decode(token, PUBLIC_KEY, algorithms=['RS256'], audience='saptara-api')",
        "verification_steps": "Test forged HS256/none JWTs and default credentials; confirm HTTP 401.",
    },
    "authentication flow": {
        "title": "OAuth, MFA, Session & Reset Flow Hardening",
        "root_cause": "Multi-step authentication workflows accept manipulated redirect_uri, Host headers, or pre-login session IDs.",
        "business_impact": "Account takeover via OAuth token theft, reset-link poisoning, or session fixation.",
        "remediation_steps": [
            "Validate OAuth redirect_uri against exact pre-registered URLs and require state + PKCE.",
            "Build password-reset URLs from a fixed server BASE_URL, never the incoming Host header.",
            "Regenerate session identifiers immediately upon login and enforce MFA state server-side.",
        ],
        "hardening_snippet": "session.regenerate(); reset_url = f'{settings.CANONICAL_ORIGIN}/reset?token={token}'",
        "verification_steps": "Re-run OAuth redirect, Host poisoning, MFA step-skip, and session fixation checks.",
    },
    "csrf protection": {
        "title": "Cross-Site Request Forgery (CSRF) Defense",
        "root_cause": "State-changing endpoints accept cookie-authenticated requests without anti-CSRF tokens or SameSite protection.",
        "business_impact": "Attackers can force authenticated victims to execute unwanted state-changing actions.",
        "remediation_steps": [
            "Require cryptographically random per-session CSRF tokens on all state-changing requests.",
            "Set SameSite=Lax or SameSite=Strict on session cookies and verify Origin/Referer headers.",
        ],
        "hardening_snippet": "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict",
        "verification_steps": "Submit POST/PUT/DELETE without X-CSRF-Token or with cross-site Origin; confirm HTTP 403.",
    },
    "rate limiting": {
        "title": "Brute-Force & Rate Limiting Controls",
        "root_cause": "Authentication and API endpoints accept unlimited rapid requests without throttling or lockout.",
        "business_impact": "Credential stuffing, OTP brute-forcing, and application-layer DoS.",
        "remediation_steps": [
            "Enforce per-IP and per-account sliding-window rate limits (e.g., 5-10 login attempts/min) returning HTTP 429.",
            "Add progressive backoff or CAPTCHA on repeated auth failures.",
        ],
        "hardening_snippet": "limit_req_zone $binary_remote_addr zone=auth:10m rate=10r/m;",
        "verification_steps": "Send 25+ concurrent requests to /login and confirm HTTP 429 with Retry-After header.",
    },
    "bot detection": {
        "title": "WAF & Automated Scanner Mitigation",
        "root_cause": "Edge layer lacks WAF rules or bot-filtering controls for automated probing traffic.",
        "business_impact": "Unrestricted automated enumeration, scraping, and exploit spraying.",
        "remediation_steps": [
            "Deploy a managed WAF (Cloudflare, AWS WAF, ModSecurity OWASP CRS) in blocking mode.",
            "Enforce behavioral bot scoring and anomaly rate thresholds at the ingress proxy.",
        ],
        "hardening_snippet": "SecRuleEngine On\nInclude /etc/modsecurity/crs/*.conf",
        "verification_steps": "Re-run wafw00f and confirm active WAF detection and blocking on scanner probes.",
    },
    "ssl/tls security": {
        "title": "TLS, Cipher & Certificate Hardening",
        "root_cause": "Server negotiates deprecated protocols (TLS 1.0/1.1), weak ciphers, or lacks HSTS/CAA.",
        "business_impact": "Traffic interception, downgrade attacks, and unauthorized certificate issuance.",
        "remediation_steps": [
            "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; enable TLS 1.2 and TLS 1.3 with AEAD/ECDHE ciphers only.",
            "Enable Strict-Transport-Security (max-age=31536000; includeSubDomains; preload) and redirect HTTP -> HTTPS.",
            "Publish DNS CAA records restricting certificate issuance to your authorized CA.",
        ],
        "hardening_snippet": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;",
        "verification_steps": "Re-run SSLyze and verify zero weak protocols, zero Heartbleed/ROBOT findings, and valid CAA.",
    },
    "security headers": {
        "title": "HTTP Security Headers & CSP Hardening",
        "root_cause": "Responses omit critical browser defense headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) or DMARC.",
        "business_impact": "Increased susceptibility to clickjacking, MIME sniffing, XSS execution, and domain spoofing.",
        "remediation_steps": [
            "Set Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Referrer-Policy.",
            "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' from Content-Security-Policy.",
            "Publish SPF and DMARC DNS TXT records.",
        ],
        "hardening_snippet": "add_header X-Content-Type-Options \"nosniff\" always;\nadd_header X-Frame-Options \"DENY\" always;",
        "verification_steps": "Inspect response headers via Validator and confirm all mandatory headers and strict CSP pass.",
    },
    "cors misconfiguration": {
        "title": "CORS Origin Allowlist Enforcement",
        "root_cause": "Server reflects arbitrary Origin headers or combines wildcard '*' with Access-Control-Allow-Credentials: true.",
        "business_impact": "Cross-origin theft of authenticated API responses from malicious websites.",
        "remediation_steps": [
            "Validate Origin against an exact allowlist of trusted origins.",
            "Never return Access-Control-Allow-Credentials: true with reflected or wildcard origins.",
        ],
        "hardening_snippet": "CORSMiddleware(allow_origins=['https://app.example.com'], allow_credentials=True)",
        "verification_steps": "Send Origin: https://evil.com and confirm Access-Control-Allow-Origin is omitted.",
    },
    "information disclosure": {
        "title": "Sensitive Artifact & Banner Removal",
        "root_cause": "Production server exposes dotfiles (.env, .git), admin panels, debug endpoints, or detailed version banners.",
        "business_impact": "Leakage of credentials, source code, internal architecture, and targeted CVE exploitation.",
        "remediation_steps": [
            "Block public web access to dotfiles (.git, .env), backup archives, and debug/metrics endpoints.",
            "Suppress Server, X-Powered-By, and framework version headers at the reverse proxy.",
        ],
        "hardening_snippet": "location ~ /\\.(env|git) { deny all; return 404; }",
        "verification_steps": "Re-run FFUF/Nikto/Nuclei exposure checks and verify HTTP 404/403 on all sensitive paths.",
    },
    "supply chain": {
        "title": "Software Supply Chain & Dependency Hardening",
        "root_cause": "Dependency manifests/CI files are publicly reachable or components carry known CVEs in OSV.dev.",
        "business_impact": "Exposure of SBOM/CI secrets and exploitation of known third-party CVEs.",
        "remediation_steps": [
            "Remove or block public HTTP access to package.json, lockfiles, Terraform state, Dockerfiles, and CI workflows.",
            "Upgrade all packages flagged by OSV.dev advisories and automate SCA checks in CI/CD.",
        ],
        "hardening_snippet": "npm audit fix && pip-audit --strict",
        "verification_steps": "Verify manifests return 404 externally and OSV.dev returns zero advisories for client libraries.",
    },
    "error handling": {
        "title": "Fail-Closed Exception & Error Handling",
        "root_cause": "Unhandled exceptions leak stack traces, SQL/file paths, or debug mode details in HTTP responses.",
        "business_impact": "Internal architecture disclosure aiding chained exploitation.",
        "remediation_steps": [
            "Disable DEBUG mode in production and register global exception handlers returning generic error IDs.",
            "Log full stack traces internally (e.g., Loki) while returning sanitized JSON error responses to clients.",
        ],
        "hardening_snippet": "@app.exception_handler(Exception)\nasync def handler(req, exc): return JSONResponse({'error': 'Internal error'}, 500)",
        "verification_steps": "Send malformed JSON/types and verify 400/500 responses contain zero stack frames.",
    },
    "api security": {
        "title": "REST & GraphQL API Hardening",
        "root_cause": "GraphQL introspection/batching is enabled in production or REST endpoints permit pollution/version bypass.",
        "business_impact": "Full API schema exposure, query-depth DoS, and bypass of newer security controls via legacy API versions.",
        "remediation_steps": [
            "Disable GraphQL introspection and query batching/field-suggestions in production, and enforce query depth limits.",
            "Retire deprecated API versions (/v0, /v1) and reject duplicate/polluted JSON keys.",
        ],
        "hardening_snippet": "GraphQL(schema, introspection=False, validation_rules=[depth_limit(6)])",
        "verification_steps": "Query __schema and deprecated API paths; confirm rejection.",
    },
    "api enumeration": {
        "title": "Attack Surface & Endpoint Minimization",
        "root_cause": "Undocumented API routes, Swagger/OpenAPI consoles, or TRACE methods are publicly exposed.",
        "business_impact": "Attackers gain a complete blueprint of internal endpoints and parameters.",
        "remediation_steps": [
            "Restrict Swagger/OpenAPI/GraphiQL docs to authenticated internal networks.",
            "Disable HTTP TRACE/TRACK methods at the web server.",
        ],
        "hardening_snippet": "if ($request_method = TRACE) { return 405; }",
        "verification_steps": "Confirm /swagger, /docs, /openapi.json, and TRACE are disabled or gated.",
    },
    "file upload security": {
        "title": "File Upload Validation & Isolation",
        "root_cause": "Uploads lack strict magic-byte, extension, size, and storage-isolation enforcement.",
        "business_impact": "Stored XSS (SVG/HTML upload), web-shell execution, or storage exhaustion.",
        "remediation_steps": [
            "Validate magic bytes + strict extension allowlist, rename uploaded files to random UUIDs, and strip metadata.",
            "Serve uploads from a separate sandboxed domain/bucket with Content-Disposition: attachment.",
        ],
        "hardening_snippet": "Content-Disposition: attachment; filename=\"download.bin\"\nX-Content-Type-Options: nosniff",
        "verification_steps": "Attempt uploading .php, .jsp, and .svg XSS files; verify rejection or non-executable serving.",
    },
    "cache poisoning": {
        "title": "Web Cache Key & Header Isolation",
        "root_cause": "CDN/reverse-proxy caches responses that reflect unkeyed request headers or treat dynamic paths as static.",
        "business_impact": "Persistent delivery of poisoned redirects/scripts to all subsequent visitors or leak of cached PII.",
        "remediation_steps": [
            "Exclude untrusted headers (X-Forwarded-Host, X-Original-URL) from response generation or include them in cache keys.",
            "Set Cache-Control: private, no-store on all dynamic/authenticated endpoints regardless of URL suffix.",
        ],
        "hardening_snippet": "Cache-Control: private, no-store, max-age=0",
        "verification_steps": "Send X-Forwarded-Host with a cache-buster param and confirm zero reflection in cached responses.",
    },
    "deserialization": {
        "title": "Unsafe Deserialization Elimination",
        "root_cause": "Application accepts or exposes native serialized object graphs (Java/PHP/Pickle/unsigned ViewState).",
        "business_impact": "Remote code execution and arbitrary object manipulation.",
        "remediation_steps": [
            "Replace binary/native object serialization with strict JSON schemas.",
            "Enable cryptographic signing/MAC validation (e.g., ViewStateUserKey + EnableViewStateMac) if legacy tokens remain.",
        ],
        "hardening_snippet": "data = json.loads(payload)  # Never use pickle.loads() or unserialize() on untrusted input",
        "verification_steps": "Verify endpoints reject serialized magic headers and enforce signed/JSON payloads.",
    },
    "js secrets": {
        "title": "Client-Side Secret & Source-Map Removal",
        "root_cause": "Frontend JS bundles or exposed .js.map source maps contain hardcoded API keys, tokens, or internal secrets.",
        "business_impact": "Unauthorized access to cloud APIs, third-party SaaS accounts, and internal source code.",
        "remediation_steps": [
            "Immediately rotate any exposed API keys/tokens discovered in JS bundles.",
            "Remove .js.map files from public production webroots and move secrets strictly to backend environment variables.",
        ],
        "hardening_snippet": "location ~* \\.map$ { return 404; }",
        "verification_steps": "Re-scan compiled JS assets and verify zero secret patterns and HTTP 404 on .js.map files.",
    },
    "subdomain takeover": {
        "title": "Dangling DNS / Subdomain Takeover Cleanup",
        "root_cause": "Active DNS CNAME records point to deprovisioned third-party cloud/SaaS resources.",
        "business_impact": "Attackers can claim the dangling resource to host phishing or steal scoped cookies under your domain.",
        "remediation_steps": [
            "Delete unused DNS CNAME/A records immediately when decommissioning cloud apps or buckets.",
            "Maintain an automated DNS-to-asset inventory audit.",
        ],
        "hardening_snippet": "dig +short CNAME <subdomain>  # Verify active ownership or remove DNS record",
        "verification_steps": "Confirm dangling CNAMEs are removed or point to owned active endpoints.",
    },
    "cloud storage": {
        "title": "Cloud Bucket ACL & Public Policy Lockdown",
        "root_cause": "Referenced S3/GCS/Azure storage containers allow anonymous directory listing or object read.",
        "business_impact": "Bulk leakage of customer uploads, backups, and internal artifacts.",
        "remediation_steps": [
            "Enable S3 Block Public Access / uniform bucket-level access and remove AllUsers/AuthenticatedUsers ACLs.",
            "Serve authorized assets through signed short-lived URLs or an authenticated CDN.",
        ],
        "hardening_snippet": "aws s3api put-public-access-block --bucket <name> --public-access-block-configuration BlockPublicAcls=true,BlockPublicPolicy=true",
        "verification_steps": "Request the bucket root anonymously and verify HTTP 403 AccessDenied.",
    },
    "websocket security": {
        "title": "WebSocket Origin & Auth Enforcement",
        "root_cause": "WebSocket upgrade handshake accepts arbitrary Origin headers or skips session authentication.",
        "business_impact": "Cross-Site WebSocket Hijacking (CSWSH) and unauthorized real-time data stream access.",
        "remediation_steps": [
            "Validate the Origin header strictly during the WebSocket HTTP Upgrade handshake.",
            "Require an authenticated session/token before upgrading or subscribing to channels.",
        ],
        "hardening_snippet": "if ws.headers.get('origin') not in ALLOWED_ORIGINS: await ws.close(code=1008)",
        "verification_steps": "Send Upgrade: websocket with Origin: https://evil.com and verify HTTP 403 / close 1008.",
    },
    "http smuggling": {
        "title": "HTTP Desync & Hop-by-Hop Header Hardening",
        "root_cause": "Proxy and backend disagree on Content-Length/Transfer-Encoding framing or forward hop-by-hop headers.",
        "business_impact": "Request hijacking, cache poisoning, and internal ACL bypass.",
        "remediation_steps": [
            "Normalize HTTP/1.1 framing at the edge proxy and reject ambiguous Content-Length + Transfer-Encoding requests.",
            "Strip untrusted X-Forwarded-* headers at the ingress boundary unless set by the trusted proxy.",
        ],
        "hardening_snippet": "proxy_http_version 1.1;\nproxy_set_header Connection \"\";",
        "verification_steps": "Replay ambiguous CL/TE and Connection hop-by-hop probes; verify consistent HTTP 400 rejection.",
    },
}

_PRIORITY_BY_SEVERITY = {
    "critical": ("P0", "Immediate (24h)"),
    "high": ("P1", "Urgent (7 Days)"),
    "medium": ("P2", "Planned (30 Days)"),
    "low": ("P3", "Hardening (90 Days)"),
    "info": ("P3", "Hardening (90 Days)"),
}

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def build_vapt_advisory_program(orchestration: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a prioritized VAPT Security Advisory & Hardening Program for the scanned target."""
    svc_results = orchestration.get("service_results") or {}
    all_findings: List[Dict[str, Any]] = []
    for svc in ("scanner", "simulator", "validator"):
        items = ((svc_results.get(svc) or {}).get("results") or {}).get("results") or []
        all_findings.extend(items)

    grouped: Dict[str, Dict[str, Any]] = {}
    for item in all_findings:
        if item.get("status") not in ("vulnerable", "failed"):
            continue
        cat_raw = (item.get("category") or "general").strip()
        cat_key = cat_raw.lower()
        sev = (item.get("vulnerability_level") or "medium").lower()
        meta = item.get("metadata") or {}
        url = item.get("target_url") or ""

        entry = grouped.setdefault(cat_key, {
            "category": cat_raw,
            "highest_severity": sev,
            "occurrences": 0,
            "affected_endpoints": [],
            "cwe": meta.get("cwe"),
            "owasp_2025": meta.get("owasp_2025"),
            "max_cvss": float(meta.get("cvss_score") or 0.0),
            "sample_details": item.get("details") or "",
            "fallback_recommendation": item.get("recommendations") or "",
        })
        entry["occurrences"] += 1
        if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(entry["highest_severity"], 0):
            entry["highest_severity"] = sev
        cvss = float(meta.get("cvss_score") or 0.0)
        if cvss > entry["max_cvss"]:
            entry["max_cvss"] = cvss
        if url and url not in entry["affected_endpoints"] and len(entry["affected_endpoints"]) < 8:
            entry["affected_endpoints"].append(url)

    advisories: List[Dict[str, Any]] = []
    for cat_key, data in grouped.items():
        playbook = ADVISORY_PLAYBOOKS.get(cat_key) or {
            "title": f"{data['category']} Remediation",
            "root_cause": data["sample_details"] or "Security control gap observed during assessment.",
            "business_impact": "Increases exposure to unauthorized access or data compromise.",
            "remediation_steps": [data["fallback_recommendation"] or "Apply defense-in-depth hardening and re-test."],
            "hardening_snippet": "",
            "verification_steps": "Re-run SAPTARA assessment against the target and confirm PASSED status.",
        }
        prio, sla = _PRIORITY_BY_SEVERITY.get(data["highest_severity"], ("P2", "Planned (30 Days)"))
        advisories.append({
            "priority": prio,
            "sla": sla,
            "severity": data["highest_severity"],
            "category": data["category"],
            "title": playbook["title"],
            "occurrences": data["occurrences"],
            "cwe": data["cwe"],
            "owasp_2025": data["owasp_2025"],
            "max_cvss": data["max_cvss"],
            "affected_endpoints": data["affected_endpoints"],
            "root_cause": playbook["root_cause"],
            "business_impact": playbook["business_impact"],
            "remediation_steps": playbook["remediation_steps"],
            "hardening_snippet": playbook["hardening_snippet"],
            "verification_steps": playbook["verification_steps"],
        })

    advisories.sort(key=lambda a: (-_SEV_RANK.get(a["severity"], 0), -a["max_cvss"], -a["occurrences"]))

    vul_cats = set(grouped.keys())
    controls = [
        {
            "domain": "Input & Injection Defense",
            "status": "ACTION_REQUIRED" if vul_cats & {"sql injection", "ssti", "nosql injection", "xss", "command injection", "xxe injection", "crlf injection"} else "BASELINE_OK",
            "guidance": "Enforce parameterized queries, safe template variable binding, and context-aware output encoding.",
        },
        {
            "domain": "Identity, Session & Access Control",
            "status": "ACTION_REQUIRED" if vul_cats & {"idor", "broken access control", "authentication bypass", "authentication flow", "csrf protection", "websocket security"} else "BASELINE_OK",
            "guidance": "Enforce object-level ownership checks, strict OAuth/JWT validation, CSRF tokens, and WebSocket Origin checks.",
        },
        {
            "domain": "Edge, Transport & Cache Security",
            "status": "ACTION_REQUIRED" if vul_cats & {"ssl/tls security", "security headers", "cors misconfiguration", "bot detection", "rate limiting", "cache poisoning", "http smuggling"} else "BASELINE_OK",
            "guidance": "Enforce TLS 1.2/1.3, strict CSP, exact CORS allowlists, WAF/rate limits, and private cache headers.",
        },
        {
            "domain": "Cloud, Secrets & Supply Chain",
            "status": "ACTION_REQUIRED" if vul_cats & {"supply chain", "js secrets", "subdomain takeover", "cloud storage", "information disclosure", "error handling", "deserialization"} else "BASELINE_OK",
            "guidance": "Eliminate exposed secrets/sourcemaps, dangling DNS records, public buckets, and vulnerable OSV packages.",
        },
    ]

    return {
        "target_url": (orchestration.get("config") or {}).get("target_url", ""),
        "total_advisories": len(advisories),
        "p0_immediate": sum(1 for a in advisories if a["priority"] == "P0"),
        "p1_urgent": sum(1 for a in advisories if a["priority"] == "P1"),
        "p2_planned": sum(1 for a in advisories if a["priority"] == "P2"),
        "p3_hardening": sum(1 for a in advisories if a["priority"] == "P3"),
        "advisories": advisories,
        "strategic_controls": controls,
    }
