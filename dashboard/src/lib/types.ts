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

export interface Orchestration {
  orchestration_id: string;
  config: ScanConfig | Record<string, any>;
  status: ScanStatus;
  progress: number;
  current_stage: string;
  service_results: Record<string, ServiceResult>;
  vapt_summary?: VaptSummary;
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
  'authentication_bypass', 'api_enumeration', 'idor', 'broken_access_control',
  'ssl_tls_security', 'information_disclosure',
  'security_headers', 'cors_misconfiguration',
  'rate_limiting', 'csrf_protection', 'auth_flow_testing',
  'file_upload_security', 'ssrf',
  'api_security', 'supply_chain', 'error_handling',
  'path_traversal', 'bot_detection',
] as const;

export const CATEGORY_LABELS: Record<string, string> = {
  sql_injection: 'SQL Injection',
  xss: 'Cross-Site Scripting',
  command_injection: 'Command Injection',
  xxe_injection: 'XXE Injection',
  authentication_bypass: 'Authentication Bypass',
  api_enumeration: 'API Enumeration',
  idor: 'IDOR',
  broken_access_control: 'Broken Access Control',
  ssl_tls_security: 'SSL/TLS Security',
  information_disclosure: 'Information Disclosure',
  security_headers: 'Security Headers',
  cors_misconfiguration: 'CORS Misconfiguration',
  rate_limiting: 'Rate Limiting',
  csrf_protection: 'CSRF Protection',
  file_upload_security: 'File Upload Security',
  ssrf: 'SSRF',
  api_security: 'API Security',
  auth_flow_testing: 'Auth Flow Testing',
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
  authentication_bypass: 'A01',
  api_enumeration: 'A01',
  idor: 'A01',
  broken_access_control: 'A01',
  ssl_tls_security: 'A04',
  information_disclosure: 'A04',
  security_headers: 'A02',
  cors_misconfiguration: 'A02',
  rate_limiting: 'A07',
  csrf_protection: 'A07',
  auth_flow_testing: 'A07',
  file_upload_security: 'A08',
  ssrf: 'A10',
  api_security: 'A06',
  supply_chain: 'A03',
  error_handling: 'A10',
  path_traversal: 'A01',
  bot_detection: 'Other',
};
