'use client';

import { Suspense, useEffect, useMemo, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { getTools, startScan } from '@/lib/api';
import { ALL_CATEGORIES, CATEGORY_LABELS, CATEGORY_OWASP, Intensity, ScanMode } from '@/lib/types';
import { Check, ChevronDown, ChevronUp, Crosshair, SlidersHorizontal } from 'lucide-react';

const PRESETS: Record<string, string[]> = {
  'Full VAPT (32)': [...ALL_CATEGORIES],
  'OWASP Core': [
    'sql_injection', 'xss', 'broken_access_control', 'idor', 'security_headers',
    'ssl_tls_security', 'auth_flow_testing', 'supply_chain', 'error_handling', 'ssrf',
  ],
  'Injection & API': [
    'sql_injection', 'xss', 'ssti', 'nosql_injection', 'crlf_injection',
    'command_injection', 'xxe_injection', 'api_security', 'api_enumeration', 'http_smuggling',
  ],
  'Auth & Access': [
    'authentication_bypass', 'auth_flow_testing', 'idor', 'broken_access_control',
    'csrf_protection', 'rate_limiting', 'websocket_security', 'bot_detection',
  ],
  'Cloud & Edge': [
    'security_headers', 'ssl_tls_security', 'cors_misconfiguration', 'cache_poisoning',
    'subdomain_takeover', 'cloud_storage', 'js_secrets', 'information_disclosure', 'supply_chain',
  ],
};

function NewScanForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { data: toolsMap } = useQuery({ queryKey: ['tools'], queryFn: getTools, retry: false });

  const [target, setTarget] = useState('');
  const [targetName, setTargetName] = useState('');
  const [intensity, setIntensity] = useState<Intensity>('medium');
  const [scanMode, setScanMode] = useState<ScanMode>('hybrid');
  const [categories, setCategories] = useState<string[]>([...ALL_CATEGORIES]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [authToken, setAuthToken] = useState('');
  const [excludedEndpoints, setExcludedEndpoints] = useState('');
  const [timeout, setTimeoutVal] = useState(10);
  const [selectedTools, setSelectedTools] = useState<string[]>([]);
  const [catQuery, setCatQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const filteredCategories = useMemo(() => {
    const q = catQuery.trim().toLowerCase();
    if (!q) return [...ALL_CATEGORIES];
    return ALL_CATEGORIES.filter(cat =>
      cat.toLowerCase().includes(q) ||
      (CATEGORY_LABELS[cat] || '').toLowerCase().includes(q) ||
      (CATEGORY_OWASP[cat] || '').toLowerCase().includes(q)
    );
  }, [catQuery]);

  const activePreset = useMemo(() => {
    const cur = [...categories].sort().join(',');
    for (const [name, list] of Object.entries(PRESETS)) {
      if ([...list].sort().join(',') === cur) return name;
    }
    return null;
  }, [categories]);

  useEffect(() => {
    const prefill = searchParams.get('target');
    if (prefill) setTarget(prefill);
  }, [searchParams]);

  const toggleCategory = (cat: string) => {
    setCategories(prev =>
      prev.includes(cat) ? prev.filter(c => c !== cat) : [...prev, cat]
    );
  };

  const toggleTool = (name: string) => {
    setSelectedTools(prev =>
      prev.includes(name) ? prev.filter(t => t !== name) : [...prev, name]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    let targetUrl = target.trim();
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      targetUrl = 'https://' + targetUrl;
    }

    try {
      const result = await startScan({
        target_url: targetUrl,
        target_name: targetName.trim() || undefined,
        test_categories: categories,
        intensity,
        scan_mode: scanMode,
        auth_token: authToken.trim() || undefined,
        excluded_endpoints: excludedEndpoints.trim()
          ? excludedEndpoints.split(',').map(s => s.trim()).filter(Boolean)
          : undefined,
        timeout,
        enabled_tools: selectedTools.length > 0 ? selectedTools : undefined,
      });
      router.push(`/scan/${result.orchestration_id}`);
    } catch (err: any) {
      setError(err?.response?.data?.detail || err?.response?.data?.error || 'Failed to start scan');
      setLoading(false);
    }
  };

  const availableTools = toolsMap ? Object.values(toolsMap) : [];

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Launch VAPT Assessment</h1>
        <p className="text-sm text-[var(--color-text-muted)] mt-0.5">
          Configure target, execution mode, and OWASP Top 10 (2025) coverage.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6">
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-5 space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2">
              <label className="text-xs font-medium text-[var(--color-text-secondary)] block mb-1.5">Target URL</label>
              <input
                type="text"
                value={target}
                onChange={e => setTarget(e.target.value)}
                placeholder="https://authorized-target.com"
                required
                className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3.5 py-2 text-sm text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
              />
            </div>
            <div>
              <label className="text-xs font-medium text-[var(--color-text-secondary)] block mb-1.5">Target Label (Optional)</label>
              <input
                type="text"
                value={targetName}
                onChange={e => setTargetName(e.target.value)}
                placeholder="Production Portal"
                className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3.5 py-2 text-sm text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div>
              <label className="text-xs font-medium text-[var(--color-text-secondary)] block mb-1.5">Scan Intensity</label>
              <div className="flex gap-2">
                {(['light', 'medium', 'heavy'] as Intensity[]).map(level => (
                  <button
                    key={level}
                    type="button"
                    onClick={() => setIntensity(level)}
                    className={`flex-1 px-3 py-2 rounded-lg text-xs font-medium border transition-colors capitalize ${
                      intensity === level
                        ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/15 text-[var(--color-accent)]'
                        : 'border-[var(--color-border)] bg-[var(--color-bg)]/50 text-[var(--color-text-secondary)] hover:border-[var(--color-text-muted)]'
                    }`}
                  >
                    {level}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="text-xs font-medium text-[var(--color-text-secondary)] block mb-1.5">Engine Mode</label>
              <div className="flex gap-2 flex-wrap">
                {([
                  { id: 'hybrid', label: 'Hybrid (Tools + Engine)' },
                  { id: 'tools_only', label: 'Real Tools & APIs' },
                  { id: 'payloads_only', label: 'Built-in Probes' },
                ] as { id: ScanMode; label: string }[]).map(mode => (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setScanMode(mode.id)}
                    className={`px-3 py-2 rounded-lg text-xs font-medium border transition-colors ${
                      scanMode === mode.id
                        ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/15 text-[var(--color-accent)]'
                        : 'border-[var(--color-border)] bg-[var(--color-bg)]/50 text-[var(--color-text-secondary)] hover:border-[var(--color-text-muted)]'
                    }`}
                  >
                    {mode.label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="text-xs font-medium text-[var(--color-text-secondary)]">
              VAPT Categories ({categories.length}/{ALL_CATEGORIES.length})
            </label>
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(PRESETS).map(([label, list]) => (
                <button
                  key={label}
                  type="button"
                  onClick={() => setCategories([...list])}
                  className={`px-2.5 py-1 rounded text-[11px] border transition-colors ${
                    activePreset === label
                      ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/15 text-[var(--color-accent)]'
                      : 'border-[var(--color-border)] text-[var(--color-text-secondary)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]'
                  }`}
                >
                  {label}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setCategories([])}
                className="px-2.5 py-1 rounded text-[11px] border border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-danger)] transition-colors"
              >
                Clear
              </button>
            </div>
          </div>

          <input
            type="text"
            value={catQuery}
            onChange={e => setCatQuery(e.target.value)}
            placeholder="Filter categories by name or OWASP ID (e.g. ssrf, A01, jwt)..."
            className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            {filteredCategories.map(cat => {
              const selected = categories.includes(cat);
              return (
                <button
                  key={cat}
                  type="button"
                  onClick={() => toggleCategory(cat)}
                  className={`flex items-center justify-between px-3 py-2 rounded-lg text-xs border text-left transition-colors ${
                    selected
                      ? 'border-[var(--color-accent)]/50 bg-[var(--color-accent)]/10 text-[var(--color-text)]'
                      : 'border-[var(--color-border)] bg-[var(--color-bg)]/40 text-[var(--color-text-muted)] hover:text-[var(--color-text-secondary)]'
                  }`}
                >
                  <span className="flex items-center gap-1.5 truncate pr-2">
                    <span className={`w-3.5 h-3.5 rounded flex items-center justify-center border shrink-0 ${
                      selected ? 'border-[var(--color-accent)] bg-[var(--color-accent)] text-white' : 'border-[var(--color-border)]'
                    }`}>
                      {selected && <Check size={10} strokeWidth={3} />}
                    </span>
                    <span className="truncate">{CATEGORY_LABELS[cat] || cat}</span>
                  </span>
                  <span className={`data-mono text-[10px] px-1.5 py-0.5 rounded shrink-0 ${
                    selected ? 'bg-[var(--color-accent)]/20 text-[var(--color-accent)]' : 'bg-[var(--color-bg)] text-[var(--color-text-muted)]'
                  }`}>
                    {CATEGORY_OWASP[cat] || 'VAPT'}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] overflow-hidden">
          <button
            type="button"
            onClick={() => setShowAdvanced(v => !v)}
            className="w-full flex items-center justify-between px-5 py-3.5 text-xs font-medium text-[var(--color-text-secondary)] hover:bg-[var(--color-card-hover)] transition-colors"
          >
            <span className="flex items-center gap-2"><SlidersHorizontal size={14} /> Advanced Authentication, Exclusions &amp; Tool Overrides</span>
            {showAdvanced ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </button>

          {showAdvanced && (
            <div className="p-5 pt-2 border-t border-[var(--color-border)] space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="md:col-span-2">
                  <label className="text-xs text-[var(--color-text-secondary)] block mb-1">Bearer Auth Token (Optional)</label>
                  <input
                    type="password"
                    value={authToken}
                    onChange={e => setAuthToken(e.target.value)}
                    placeholder="eyJhbGciOi..."
                    className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs data-mono text-[var(--color-text)] focus:outline-none focus:border-[var(--color-accent)]"
                  />
                </div>
                <div>
                  <label className="text-xs text-[var(--color-text-secondary)] block mb-1">Request Timeout (s)</label>
                  <input
                    type="number"
                    min={1}
                    max={120}
                    value={timeout}
                    onChange={e => setTimeoutVal(Number(e.target.value) || 10)}
                    className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs data-mono text-[var(--color-text)] focus:outline-none focus:border-[var(--color-accent)]"
                  />
                </div>
              </div>

              <div>
                <label className="text-xs text-[var(--color-text-secondary)] block mb-1">Excluded Endpoints (comma-separated)</label>
                <input
                  type="text"
                  value={excludedEndpoints}
                  onChange={e => setExcludedEndpoints(e.target.value)}
                  placeholder="/logout, /billing/charge"
                  className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs data-mono text-[var(--color-text)] focus:outline-none focus:border-[var(--color-accent)]"
                />
              </div>

              {availableTools.length > 0 && (
                <div>
                  <label className="text-xs text-[var(--color-text-secondary)] block mb-1.5">
                    Filter Specific Tools/APIs ({selectedTools.length === 0 ? 'Auto-select all ready' : `${selectedTools.length} pinned`})
                  </label>
                  <div className="flex flex-wrap gap-1.5">
                    {availableTools.map(t => (
                      <button
                        key={t.name}
                        type="button"
                        disabled={!t.available}
                        onClick={() => toggleTool(t.name)}
                        className={`px-2.5 py-1 rounded text-[11px] data-mono border transition-colors ${
                          !t.available
                            ? 'opacity-35 cursor-not-allowed border-[var(--color-border)] text-[var(--color-text-muted)]'
                            : selectedTools.includes(t.name)
                            ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/15 text-[var(--color-accent)]'
                            : 'border-[var(--color-border)] text-[var(--color-text-secondary)] hover:border-[var(--color-text-muted)]'
                        }`}
                      >
                        {t.name}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {error && (
          <div className="rounded-lg border border-[var(--color-danger)]/40 bg-[var(--color-danger)]/10 px-4 py-2.5 text-xs text-[var(--color-danger)]">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !target.trim() || categories.length === 0}
          className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg text-sm font-medium bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-soft)] disabled:opacity-40 transition-colors shadow-sm"
        >
          <Crosshair size={16} />
          {loading ? 'Submitting Pipeline...' : `Launch VAPT Pipeline (${categories.length} categories)`}
        </button>
      </form>
    </div>
  );
}

export default function NewScanPage() {
  return (
    <Suspense fallback={<p className="text-sm text-[var(--color-text-muted)]">Loading scan builder...</p>}>
      <NewScanForm />
    </Suspense>
  );
}
