export type ScanStatus = 'running' | 'completed' | 'failed' | 'cancelled' | 'interrupted';
export type TestStatus = 'passed' | 'vulnerable' | 'blocked' | 'failed' | 'error' | 'skipped';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Intensity = 'light' | 'medium' | 'heavy';
export type ScanMode = 'hybrid' | 'tools_only' | 'payloads_only';

export interface ToolInfo {
  name: string;
  kind: string;
  available: boolean;
  path?: string | null;
  description: string;
  categories: string[];
}

export interface ServiceHealth {
  status: 'healthy' | 'unhealthy' | 'unreachable';
  response_time?: number;
  error?: string;
}

export interface HealthResponse {
  status: string;
  timestamp: string;
  services: Record<string, ServiceHealth>;
}

export interface ScanConfig {
  target_url: string;
  target_name?: string;
  test_categories: string[];
  intensity: Intensity;
  scan_mode?: ScanMode;
  enabled_tools?: string[];
  sqlmap_api_url?: string;
  timeout?: number;
  delay?: number;
  max_concurrent?: number;
  verbose?: boolean;
  auth_token?: string;
  auth_headers?: Record<string, string>;
  custom_headers?: Record<string, string>;
  excluded_endpoints?: string[];
  user_agent?: string;
}

export interface TestResult {
  id: string;
  category: string;
  test_name: string;
  status: TestStatus;
  vulnerability_level: Severity | null;
  target_url: string;
  method: string;
  payload?: string;
  response_code?: number;
  response_time?: number;
  service_name: string;
  details?: string;
  evidence?: Record<string, any>;
  recommendations?: string;
  metadata?: Record<string, any>;
}

export interface ServiceResult {
  status: ScanStatus;
  service_id: string;
  results: {
    results: TestResult[];
  };
}

export interface VaptSummary {
  total_checks: number;
  status_counts: Record<string, number>;
  severity_counts: Record<string, number>;
  risk_rating: string;
  max_cvss: number;
  tools_used: string[];
  owasp_breakdown: Record<string, number>;
}

export interface AdvisoryItem {
  priority: string;
  sla: string;
  severity: string;
  category: string;
  title: string;
  occurrences: number;
  cwe?: string;
  owasp_2025?: string;
  max_cvss: number;
  affected_endpoints: string[];
  root_cause: string;
  business_impact: string;
  remediation_steps: string[];
  hardening_snippet?: string;
  verification_steps: string;
}

export interface AdvisoryProgram {
  target_url: string;
  total_advisories: number;
  p0_immediate: number;
  p1_urgent: number;
  p2_planned: number;
  p3_hardening: number;
  advisories: AdvisoryItem[];
  strategic_controls: { domain: string; status: string; guidance: string }[];
}

export interface Orchestration {
  orchestration_id: string;
  config: ScanConfig | Record<string, any>;
  status: ScanStatus;
  progress: number;
  current_stage: string;
  current_task?: string;
  live_stats?: { tests_run: number; vulns_found: number };
  live_events?: string[];
  service_results: Record<string, ServiceResult>;
  vapt_summary?: VaptSummary;
  advisory_program?: AdvisoryProgram;
  started_at: string;
  completed_at: string | null;
  error: string | null;
}

export interface OrchestrationListItem {
  orchestration_id: string;
  config: Record<string, any>;
  status: ScanStatus;
  progress: number;
  current_stage: string;
  started_at: string;
  completed_at: string | null;
}

export const ALL_CATEGORIES = [
  'sql_injection', 'xss', 'command_injection', 'xxe_injection',
  'ssti', 'nosql_injection', 'crlf_injection',
  'authentication_bypass', 'api_enumeration', 'idor', 'broken_access_control',
  'ssl_tls_security', 'information_disclosure', 'js_secrets',
  'security_headers', 'cors_misconfiguration', 'cache_poisoning', 'subdomain_takeover',
  'rate_limiting', 'csrf_protection', 'auth_flow_testing', 'websocket_security',
  'file_upload_security', 'deserialization', 'cloud_storage', 'ssrf',
  'api_security', 'http_smuggling', 'supply_chain', 'error_handling',
  'path_traversal', 'bot_detection',
] as const;

export const CATEGORY_LABELS: Record<string, string> = {
  sql_injection: 'SQL Injection',
  xss: 'Cross-Site Scripting',
  command_injection: 'Command Injection',
  xxe_injection: 'XXE Injection',
  ssti: 'Template Injection (SSTI)',
  nosql_injection: 'NoSQL Injection',
  crlf_injection: 'CRLF Injection',
  authentication_bypass: 'Authentication Bypass',
  api_enumeration: 'API Enumeration',
  idor: 'IDOR',
  broken_access_control: 'Broken Access Control',
  ssl_tls_security: 'SSL/TLS Security',
  information_disclosure: 'Information Disclosure',
  js_secrets: 'JS Secrets & Source Maps',
  security_headers: 'Security Headers & CSP',
  cors_misconfiguration: 'CORS Misconfiguration',
  cache_poisoning: 'Web Cache Poisoning',
  subdomain_takeover: 'Subdomain Takeover',
  rate_limiting: 'Rate Limiting',
  csrf_protection: 'CSRF Protection',
  file_upload_security: 'File Upload Security',
  deserialization: 'Unsafe Deserialization',
  cloud_storage: 'Cloud Storage Exposure',
  ssrf: 'SSRF',
  api_security: 'API Security',
  http_smuggling: 'HTTP Smuggling',
  auth_flow_testing: 'Auth Flow Testing',
  websocket_security: 'WebSocket Security',
  supply_chain: 'Supply Chain',
  error_handling: 'Error Handling',
  path_traversal: 'Path Traversal',
  bot_detection: 'Bot Detection',
};

export const CATEGORY_OWASP: Record<string, string> = {
  sql_injection: 'A05',
  xss: 'A05',
  command_injection: 'A05',
  xxe_injection: 'A05',
  ssti: 'A05',
  nosql_injection: 'A05',
  crlf_injection: 'A05',
  authentication_bypass: 'A01',
  api_enumeration: 'A01',
  idor: 'A01',
  broken_access_control: 'A01',
  cloud_storage: 'A01',
  ssl_tls_security: 'A04',
  information_disclosure: 'A04',
  js_secrets: 'A04',
  security_headers: 'A02',
  cors_misconfiguration: 'A02',
  cache_poisoning: 'A02',
  subdomain_takeover: 'A02',
  rate_limiting: 'A07',
  csrf_protection: 'A07',
  auth_flow_testing: 'A07',
  websocket_security: 'A07',
  file_upload_security: 'A08',
  deserialization: 'A08',
  ssrf: 'A10',
  api_security: 'A06',
  http_smuggling: 'A06',
  supply_chain: 'A03',
  error_handling: 'A10',
  path_traversal: 'A01',
  bot_detection: 'A07',
};
