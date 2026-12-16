'use client';

import { useQuery } from '@tanstack/react-query';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { getOrchestrationResults } from '@/lib/api';
import { Severity, TestResult } from '@/lib/types';
import { SeverityBadge } from '@/components/shared/SeverityBadge';
import { StatusIcon } from '@/components/shared/StatusIcon';
import { extractDomain } from '@/lib/utils';
import { Fragment, useState, useMemo } from 'react';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { ArrowLeft, Copy, Check, Download, ShieldAlert, X } from 'lucide-react';

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#22d3ee',
};

export default function ResultsPage() {
  const params = useParams();
  const id = params.id as string;
  const [tab, setTab] = useState<'findings' | 'advisory'>('findings');
  const [stageFilter, setStageFilter] = useState<'all' | 'scanner' | 'simulator' | 'validator'>('all');
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const [filter, setFilter] = useState('');
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(120);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const { data: scan, isLoading, isError } = useQuery({
    queryKey: ['scan-results', id],
    queryFn: () => getOrchestrationResults(id),
  });

  const allResults = useMemo(() => {
    if (!scan?.service_results) return [];
    const results: TestResult[] = [];
    for (const svc of ['scanner', 'simulator', 'validator']) {
      const svcData = scan.service_results[svc];
      if (svcData?.results?.results) results.push(...svcData.results.results);
    }
    return results;
  }, [scan]);

  const filtered = useMemo(() => {
    let base = allResults;
    if (stageFilter !== 'all') {
      base = base.filter(r => r.service_name === stageFilter);
    }
    if (sevFilter !== 'all') {
      base = base.filter(r => r.vulnerability_level === sevFilter);
    }
    if (onlyIssues) {
      base = base.filter(r => r.status === 'vulnerable' || r.status === 'failed' || r.status === 'error');
    }
    if (!filter) return base;
    const q = filter.toLowerCase();
    return base.filter(r =>
      r.category.toLowerCase().includes(q) ||
      r.test_name.toLowerCase().includes(q) ||
      (r.details || '').toLowerCase().includes(q) ||
      (r.metadata?.tool || '').toLowerCase().includes(q) ||
      r.status.includes(q)
    );
  }, [allResults, stageFilter, sevFilter, filter, onlyIssues]);

  const vulns = allResults.filter(r => r.status === 'vulnerable').length;
  const failed = allResults.filter(r => r.status === 'failed').length;
  const passed = allResults.filter(r => r.status === 'passed' || r.status === 'blocked').length;
  const summary = scan?.vapt_summary;
  const advisory = scan?.advisory_program;
  const totalSeverityIssues = useMemo(() => {
    const counts = summary?.severity_counts || {};
    return (counts.critical || 0) + (counts.high || 0) + (counts.medium || 0) + (counts.low || 0);
  }, [summary]);

  const chartData = useMemo(() => {
    const counts = summary?.severity_counts || { critical: 0, high: 0, medium: 0, low: 0 };
    return ['critical', 'high', 'medium', 'low'].map(k => ({
      name: k.toUpperCase(),
      key: k,
      count: counts[k] || 0,
    }));
  }, [summary]);

  const copyText = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedId(key);
    setTimeout(() => setCopiedId(null), 1500);
  };

  if (isLoading) {
    return (
      <div className="space-y-5 animate-pulse">
        <div className="h-7 w-64 rounded bg-white/10" />
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2 h-48 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
          <div className="h-48 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
        </div>
        <div className="h-72 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
      </div>
    );
  }

  if (isError || !scan) {
    return (
      <div className="space-y-4">
        <Link href="/history" className="inline-flex items-center gap-1.5 text-xs text-[var(--color-text-muted)] hover:text-[var(--color-text)]">
          <ArrowLeft size={13} /> Back to Scan History
        </Link>
        <div className="rounded-xl border border-[var(--color-danger)]/40 bg-[var(--color-danger)]/10 p-5 text-sm text-[var(--color-danger)]">
          Unable to load VAPT assessment results for ID <span className="data-mono">{id}</span>.
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 text-xs text-[var(--color-text-muted)] mb-1">
            <Link href="/history" className="inline-flex items-center gap-1 hover:text-[var(--color-text)]">
              <ArrowLeft size={12} /> History
            </Link>
            <span>/</span>
            <Link href={`/scan/${id}`} className="hover:text-[var(--color-text)]">Pipeline Telemetry</Link>
          </div>
          <h1 className="text-xl font-semibold tracking-tight">{extractDomain((scan.config as any)?.target_url || '')}</h1>
          <p className="text-sm text-[var(--color-text-muted)] mt-0.5">
            {allResults.length} checks · <span className="text-[var(--color-danger)]">{vulns} vulnerable</span> ·{' '}
            <span className="text-[var(--color-warning)]">{failed} failed</span> ·{' '}
            <span className="text-[var(--color-success)]">{passed} passed</span>
            {summary && (
              <> · Risk <span className="text-[var(--color-text)] font-semibold">{summary.risk_rating}</span> (Max CVSS {summary.max_cvss})</>
            )}
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5 text-xs">
          {(['html', 'markdown', 'sarif', 'json'] as const).map(fmt => (
            <a
              key={fmt}
              href={`/api/orchestration/${id}/report?format=${fmt}`}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:border-[var(--color-accent)] uppercase data-mono transition-colors"
            >
              <Download size={12} /> {fmt}
            </a>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">Severity Distribution</span>
            <span className="text-xs data-mono text-[var(--color-text-muted)]">
              Tools: {(summary?.tools_used || ['saptara-engine']).join(', ')}
            </span>
          </div>
          <div className="relative h-36 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 6, right: 8, left: -20, bottom: 0 }}>
                <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f1629', borderColor: '#26334d', fontSize: 12 }}
                  cursor={{ fill: 'rgba(255,255,255,0.03)' }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {chartData.map(entry => (
                    <Cell key={entry.key} fill={SEV_COLORS[entry.key]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
            {totalSeverityIssues === 0 && (
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <span className="px-3 py-1 rounded-full border border-[var(--color-success)]/30 bg-[var(--color-success)]/10 text-xs text-[var(--color-success)] data-mono">
                  0 vulnerabilities confirmed
                </span>
              </div>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">
            <ShieldAlert size={14} className="text-[var(--color-accent)]" /> Advisory SLA Queue
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-lg bg-[var(--color-bg)]/70 p-2.5 border border-[var(--color-border)]">
              <p className="text-[var(--color-text-muted)]">P0 Immediate</p>
              <p className="text-lg font-semibold data-mono text-[var(--color-danger)]">{advisory?.p0_immediate || 0}</p>
            </div>
            <div className="rounded-lg bg-[var(--color-bg)]/70 p-2.5 border border-[var(--color-border)]">
              <p className="text-[var(--color-text-muted)]">P1 Urgent (7d)</p>
              <p className="text-lg font-semibold data-mono text-[var(--color-warning)]">{advisory?.p1_urgent || 0}</p>
            </div>
            <div className="rounded-lg bg-[var(--color-bg)]/70 p-2.5 border border-[var(--color-border)]">
              <p className="text-[var(--color-text-muted)]">P2 Planned</p>
              <p className="text-lg font-semibold data-mono text-[var(--color-text)]">{advisory?.p2_planned || 0}</p>
            </div>
            <div className="rounded-lg bg-[var(--color-bg)]/70 p-2.5 border border-[var(--color-border)]">
              <p className="text-[var(--color-text-muted)]">P3 Hardening</p>
              <p className="text-lg font-semibold data-mono text-[var(--color-success)]">{advisory?.p3_hardening || 0}</p>
            </div>
          </div>
        </div>
      </div>

      <div className="flex gap-2 border-b border-[var(--color-border)] pb-2">
        <button
          type="button"
          onClick={() => setTab('findings')}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
            tab === 'findings' ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
          }`}
        >
          Findings &amp; Proof ({allResults.length})
        </button>
        <button
          type="button"
          onClick={() => setTab('advisory')}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
            tab === 'advisory' ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text)]'
          }`}
        >
          Security Advisory Program ({advisory?.total_advisories || 0})
        </button>
      </div>

      {tab === 'advisory' ? (
        <div className="space-y-4">
          {advisory?.strategic_controls && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {advisory.strategic_controls.map(c => (
                <div key={c.domain} className="rounded-xl border border-[var(--color-border)] p-4 bg-[var(--color-card)] text-xs space-y-1.5">
                  <div className="flex justify-between items-center">
                    <span className="font-semibold text-[var(--color-text)]">{c.domain}</span>
                    <span className={`data-mono px-2 py-0.5 rounded ${
                      c.status === 'ACTION_REQUIRED'
                        ? 'bg-[var(--color-danger)]/15 text-[var(--color-danger)]'
                        : 'bg-[var(--color-success)]/15 text-[var(--color-success)]'
                    }`}>
                      {c.status === 'ACTION_REQUIRED' ? 'ACTION REQUIRED' : 'BASELINE OK'}
                    </span>
                  </div>
                  <p className="text-[var(--color-text-muted)]">{c.guidance}</p>
                </div>
              ))}
            </div>
          )}

          {(!advisory || advisory.advisories.length === 0) ? (
            <p className="text-sm text-[var(--color-text-muted)] py-6 text-center">No remediation advisories required for this scan.</p>
          ) : (
            <div className="space-y-3">
              {advisory.advisories.map(adv => (
                <div key={adv.category} className="rounded-xl border border-[var(--color-border)] p-5 bg-[var(--color-card)] space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="px-2 py-0.5 rounded bg-[var(--color-danger)]/15 text-[var(--color-danger)] data-mono font-semibold">
                        {adv.priority} · {adv.sla}
                      </span>
                      <span className="text-sm font-semibold text-[var(--color-text)]">{adv.title}</span>
                    </div>
                    <span className="data-mono text-[var(--color-text-muted)]">
                      {adv.occurrences}x · {adv.cwe || '—'} · CVSS {adv.max_cvss}
                    </span>
                  </div>
                  <p className="text-[var(--color-text-secondary)]"><strong>Root Cause:</strong> {adv.root_cause}</p>
                  <p className="text-[var(--color-text-secondary)]"><strong>Business Impact:</strong> {adv.business_impact}</p>
                  <div>
                    <strong className="text-[var(--color-text)]">Remediation Steps:</strong>
                    <ol className="list-decimal list-inside mt-1 space-y-0.5 text-[var(--color-text-secondary)]">
                      {adv.remediation_steps.map((s, i) => <li key={i}>{s}</li>)}
                    </ol>
                  </div>
                  {adv.hardening_snippet && (
                    <div className="relative">
                      <button
                        type="button"
                        onClick={() => copyText(`snip-${adv.category}`, adv.hardening_snippet || '')}
                        className="absolute right-2 top-2 p-1 rounded bg-[var(--color-card)] border border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
                        aria-label="Copy snippet"
                      >
                        {copiedId === `snip-${adv.category}` ? <Check size={12} /> : <Copy size={12} />}
                      </button>
                      <pre className="data-mono bg-[var(--color-bg)] p-3 rounded-lg overflow-x-auto text-[var(--color-accent)] pr-10">
                        {adv.hardening_snippet}
                      </pre>
                    </div>
                  )}
                  <p className="text-[var(--color-success)]"><strong>Retest Verification:</strong> {adv.verification_steps}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {(['all', 'scanner', 'simulator', 'validator'] as const).map(st => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStageFilter(st)}
                  className={`px-2.5 py-1.5 rounded-lg text-xs capitalize border transition-colors ${
                    stageFilter === st
                      ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/15 text-[var(--color-accent)]'
                      : 'border-[var(--color-border)] text-[var(--color-text-secondary)]'
                  }`}
                >
                  {st}
                </button>
              ))}
              <button
                type="button"
                onClick={() => setOnlyIssues(v => !v)}
                className={`px-3 py-1.5 rounded-lg text-xs border transition-colors ${
                  onlyIssues
                    ? 'border-[var(--color-danger)]/50 bg-[var(--color-danger)]/15 text-[var(--color-danger)]'
                    : 'border-[var(--color-border)] text-[var(--color-text-secondary)]'
                }`}
              >
                Issues Only
              </button>
              {(['critical', 'high', 'medium', 'low'] as Severity[]).map(sev => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSevFilter(cur => cur === sev ? 'all' : sev)}
                  className={`px-2 py-1.5 rounded-lg text-[11px] uppercase data-mono border transition-colors ${
                    sevFilter === sev
                      ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/15 text-[var(--color-accent)]'
                      : 'border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)]'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>

            <input
              type="text"
              value={filter}
              onChange={e => setFilter(e.target.value)}
              placeholder="Filter by category, tool, behavior, or status..."
              className="w-full sm:w-80 bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
            />
          </div>

          <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-[var(--color-border)] text-[11px] text-[var(--color-text-muted)] uppercase tracking-wide bg-[var(--color-bg-elevated)]">
                    <th className="text-left px-3 py-2.5 font-medium w-16">Status</th>
                    <th className="text-left px-3 py-2.5 font-medium w-24">Tool</th>
                    <th className="text-left px-3 py-2.5 font-medium">Test &amp; Endpoint</th>
                    <th className="text-left px-3 py-2.5 font-medium">What Happened</th>
                    <th className="text-left px-3 py-2.5 font-medium w-24">Severity</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.slice(0, visibleLimit).map(r => {
                    const tool = r.metadata?.tool || r.evidence?.tool || 'engine';
                    const isOpen = expanded === r.id;
                    return (
                      <Fragment key={r.id}>
                        <tr
                          onClick={() => setExpanded(isOpen ? null : r.id)}
                          className={`border-t border-[var(--color-border)]/50 hover:bg-[var(--color-card-hover)] cursor-pointer transition-colors align-top ${
                            isOpen ? 'bg-[var(--color-card-hover)]/80' : ''
                          }`}
                        >
                          <td className="px-3 py-2.5"><StatusIcon status={r.status} /></td>
                          <td className="px-3 py-2.5 data-mono text-xs text-[var(--color-text-muted)]">{tool}</td>
                          <td className="px-3 py-2.5">
                            <div className="text-[var(--color-text)] font-medium">{r.test_name}</div>
                            <div className="text-[11px] text-[var(--color-text-muted)] data-mono truncate max-w-[320px]">
                              {r.method} {r.target_url}{r.response_code ? ` · HTTP ${r.response_code}` : ''}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 text-xs text-[var(--color-text-secondary)] max-w-[400px]">
                            {r.details || '—'}
                          </td>
                          <td className="px-3 py-2.5">
                            <SeverityBadge severity={r.vulnerability_level} />
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="border-t border-[var(--color-accent)]/30 bg-[var(--color-bg)]/50">
                            <td colSpan={5} className="px-4 py-4">
                              <div className="rounded-xl border border-[var(--color-accent)]/35 p-4 text-sm space-y-2.5 bg-[var(--color-card)]">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--color-text-muted)]">
                                    <span className="data-mono font-semibold text-[var(--color-text)]">{r.metadata?.vapt_phase || r.service_name}</span>
                                    {r.metadata?.owasp_2025 && <span>· {r.metadata.owasp_2025}</span>}
                                    {r.metadata?.cwe && <span className="data-mono">· {r.metadata.cwe}</span>}
                                    {r.metadata?.cvss_score && <span className="data-mono">· CVSS {r.metadata.cvss_score}</span>}
                                  </div>
                                  <div className="flex items-center gap-2">
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        copyText('ev-json', JSON.stringify(r, null, 2));
                                      }}
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)]"
                                    >
                                      {copiedId === 'ev-json' ? <Check size={12} /> : <Copy size={12} />} Copy Proof JSON
                                    </button>
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setExpanded(null);
                                      }}
                                      className="p-1 rounded border border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
                                      aria-label="Close detail"
                                    >
                                      <X size={12} />
                                    </button>
                                  </div>
                                </div>
                                <p className="text-[var(--color-text)] text-xs">{r.details}</p>
                                <p className="text-[11px] data-mono text-[var(--color-text-muted)]">
                                  {r.method} {r.target_url} · HTTP {r.response_code || '—'} · {r.response_time?.toFixed(2) || '0.00'}s
                                </p>
                                {r.payload && (
                                  <p className="data-mono text-xs text-[var(--color-accent)] bg-[var(--color-bg)] px-3 py-2 rounded-lg overflow-x-auto">
                                    Probe: {r.payload}
                                  </p>
                                )}
                                {r.evidence && Object.keys(r.evidence).length > 0 && (
                                  <pre className="data-mono text-xs text-[var(--color-text-secondary)] bg-[var(--color-bg)] p-3 rounded-lg overflow-x-auto max-h-56">
                                    {JSON.stringify(r.evidence, null, 2)}
                                  </pre>
                                )}
                                {r.recommendations && <p className="text-xs text-[var(--color-success)]">Remediation: {r.recommendations}</p>}
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {filtered.length === 0 && (
              <p className="px-3 py-8 text-sm text-[var(--color-text-muted)] text-center">No results match your filter.</p>
            )}
            {filtered.length > visibleLimit && (
              <div className="px-3 py-2.5 border-t border-[var(--color-border)] flex items-center justify-between text-[11px] text-[var(--color-text-muted)]">
                <span>Showing {Math.min(visibleLimit, filtered.length)} of {filtered.length}</span>
                <button
                  type="button"
                  onClick={() => setVisibleLimit(v => v + 120)}
                  className="px-2.5 py-1 rounded border border-[var(--color-border)] text-[var(--color-accent)] hover:border-[var(--color-accent)] transition-colors"
                >
                  Load 120 more
                </button>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
