'use client';

import { useQuery } from '@tanstack/react-query';
import { useParams } from 'next/navigation';
import { getOrchestrationResults } from '@/lib/api';
import { TestResult } from '@/lib/types';
import { SeverityBadge } from '@/components/shared/SeverityBadge';
import { StatusIcon } from '@/components/shared/StatusIcon';
import { extractDomain } from '@/lib/utils';
import { useState, useMemo } from 'react';

export default function ResultsPage() {
  const params = useParams();
  const id = params.id as string;
  const [tab, setTab] = useState<'findings' | 'advisory'>('findings');
  const [filter, setFilter] = useState('');
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);

  const { data: scan } = useQuery({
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
  }, [allResults, filter, onlyIssues]);

  const vulns = allResults.filter(r => r.status === 'vulnerable').length;
  const passed = allResults.filter(r => r.status === 'passed' || r.status === 'blocked').length;
  const summary = scan?.vapt_summary;
  const advisory = scan?.advisory_program;

  if (!scan) return <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">{extractDomain((scan.config as any)?.target_url || '')}</h1>
          <p className="text-sm text-[var(--color-text-muted)]">
            {allResults.length} tests · <span className="text-[var(--color-danger)]">{vulns} vulnerable</span> · <span className="text-[var(--color-success)]">{passed} passed</span>
            {summary && (
              <> · Risk <span className="text-[var(--color-text)] font-medium">{summary.risk_rating}</span> (Max CVSS {summary.max_cvss})</>
            )}
          </p>
        </div>

        <div className="flex gap-1.5 text-xs">
          {(['html', 'markdown', 'sarif', 'json'] as const).map(fmt => (
            <a
              key={fmt}
              href={`/api/orchestration/${id}/report?format=${fmt}`}
              className="px-2.5 py-1 rounded border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:border-[var(--color-accent)] uppercase data-mono"
            >
              {fmt}
            </a>
          ))}
        </div>
      </div>

      <div className="flex gap-2 border-b border-[var(--color-border)] pb-2">
        <button
          type="button"
          onClick={() => setTab('findings')}
          className={`px-3 py-1 rounded text-xs font-medium ${
            tab === 'findings' ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' : 'text-[var(--color-text-secondary)]'
          }`}
        >
          Findings &amp; Proof ({allResults.length})
        </button>
        <button
          type="button"
          onClick={() => setTab('advisory')}
          className={`px-3 py-1 rounded text-xs font-medium ${
            tab === 'advisory' ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' : 'text-[var(--color-text-secondary)]'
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
                <div key={c.domain} className="border border-[var(--color-border)] rounded-lg p-3 bg-[var(--color-card)] text-xs space-y-1">
                  <div className="flex justify-between items-center">
                    <span className="font-semibold text-[var(--color-text)]">{c.domain}</span>
                    <span className={`data-mono ${c.status === 'ACTION_REQUIRED' ? 'text-[var(--color-danger)]' : 'text-[var(--color-success)]'}`}>
                      {c.status === 'ACTION_REQUIRED' ? 'ACTION REQUIRED' : 'BASELINE OK'}
                    </span>
                  </div>
                  <p className="text-[var(--color-text-muted)]">{c.guidance}</p>
                </div>
              ))}
            </div>
          )}

          {(!advisory || advisory.advisories.length === 0) ? (
            <p className="text-sm text-[var(--color-text-muted)] py-4">No remediation advisories required for this scan.</p>
          ) : (
            <div className="space-y-3">
              {advisory.advisories.map(adv => (
                <div key={adv.category} className="border border-[var(--color-border)] rounded-lg p-4 bg-[var(--color-card)] space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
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
                    <pre className="data-mono bg-[var(--color-bg)] p-2 rounded overflow-x-auto text-[var(--color-accent)]">
                      {adv.hardening_snippet}
                    </pre>
                  )}
                  <p className="text-[var(--color-success)]"><strong>Retest Verification:</strong> {adv.verification_steps}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <input
              type="text"
              value={filter}
              onChange={e => setFilter(e.target.value)}
              placeholder="Filter by category, tool, behavior, or status..."
              className="w-full max-w-md bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-sm text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
            />
            <button
              type="button"
              onClick={() => setOnlyIssues(v => !v)}
              className={`px-3 py-1.5 rounded-lg text-xs border transition-colors ${
                onlyIssues
                  ? 'border-[var(--color-danger)]/50 bg-[var(--color-danger)]/10 text-[var(--color-danger)]'
                  : 'border-[var(--color-border)] text-[var(--color-text-secondary)]'
              }`}
            >
              Issues Only
            </button>
          </div>

          <div className="border border-[var(--color-border)] rounded-lg overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-[var(--color-border)] text-[11px] text-[var(--color-text-muted)] uppercase tracking-wide">
                  <th className="text-left px-3 py-2 font-medium w-16">Status</th>
                  <th className="text-left px-3 py-2 font-medium w-24">Tool</th>
                  <th className="text-left px-3 py-2 font-medium">Test &amp; Endpoint</th>
                  <th className="text-left px-3 py-2 font-medium">What Happened</th>
                  <th className="text-left px-3 py-2 font-medium w-24">Severity</th>
                </tr>
              </thead>
              <tbody>
                {filtered.slice(0, 100).map(r => {
                  const tool = r.metadata?.tool || r.evidence?.tool || 'engine';
                  return (
                    <tr
                      key={r.id}
                      onClick={() => setExpanded(expanded === r.id ? null : r.id)}
                      className="border-t border-[var(--color-border)]/50 hover:bg-[var(--color-card-hover)] cursor-pointer transition-colors align-top"
                    >
                      <td className="px-3 py-2"><StatusIcon status={r.status} /></td>
                      <td className="px-3 py-2 data-mono text-xs text-[var(--color-text-muted)]">{tool}</td>
                      <td className="px-3 py-2">
                        <div className="text-[var(--color-text)] font-medium">{r.test_name}</div>
                        <div className="text-[11px] text-[var(--color-text-muted)] data-mono truncate max-w-[320px]">
                          {r.method} {r.target_url}{r.response_code ? ` · HTTP ${r.response_code}` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-xs text-[var(--color-text-secondary)] max-w-[380px]">
                        {r.details || '—'}
                      </td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={r.vulnerability_level} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {filtered.length === 0 && (
              <p className="px-3 py-6 text-sm text-[var(--color-text-muted)] text-center">No results match.</p>
            )}
            {filtered.length > 100 && (
              <p className="px-3 py-2 text-[11px] text-[var(--color-text-muted)] text-center border-t border-[var(--color-border)]">
                Showing 100 of {filtered.length}
              </p>
            )}
          </div>

          {expanded && (() => {
            const r = allResults.find(x => x.id === expanded);
            if (!r) return null;
            return (
              <div className="border border-[var(--color-border)] rounded-lg p-4 text-sm space-y-2.5 bg-[var(--color-card)]">
                <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--color-text-muted)]">
                  <span className="data-mono text-[var(--color-text)]">{r.metadata?.vapt_phase || r.service_name}</span>
                  {r.metadata?.owasp_2025 && <span>· {r.metadata.owasp_2025}</span>}
                  {r.metadata?.cwe && <span className="data-mono">· {r.metadata.cwe}</span>}
                  {r.metadata?.cvss_score && <span className="data-mono">· CVSS {r.metadata.cvss_score}</span>}
                </div>
                <p className="text-[var(--color-text)]">{r.details}</p>
                <p className="text-[11px] data-mono text-[var(--color-text-muted)]">
                  {r.method} {r.target_url} · HTTP {r.response_code || '—'} · {r.response_time?.toFixed(2) || '0.00'}s
                </p>
                {r.payload && (
                  <p className="data-mono text-xs text-[var(--color-accent)] bg-[var(--color-bg)] px-2.5 py-1.5 rounded overflow-x-auto">
                    Probe: {r.payload}
                  </p>
                )}
                {r.evidence && Object.keys(r.evidence).length > 0 && (
                  <pre className="data-mono text-xs text-[var(--color-text-secondary)] bg-[var(--color-bg)] p-2.5 rounded overflow-x-auto">
                    {JSON.stringify(r.evidence, null, 2)}
                  </pre>
                )}
                {r.recommendations && <p className="text-xs text-[var(--color-success)]">Remediation: {r.recommendations}</p>}
              </div>
            );
          })()}
        </>
      )}
    </div>
  );
}
