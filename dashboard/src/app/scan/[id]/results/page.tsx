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
  const [filter, setFilter] = useState('');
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
    if (!filter) return allResults;
    const q = filter.toLowerCase();
    return allResults.filter(r =>
      r.category.toLowerCase().includes(q) ||
      r.test_name.toLowerCase().includes(q) ||
      r.status.includes(q)
    );
  }, [allResults, filter]);

  const vulns = allResults.filter(r => r.status === 'vulnerable').length;
  const passed = allResults.filter(r => r.status === 'passed' || r.status === 'blocked').length;

  if (!scan) return <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold">{extractDomain((scan.config as any)?.target_url || '')}</h1>
        <p className="text-sm text-[var(--color-text-muted)]">
          {allResults.length} tests · <span className="text-[var(--color-danger)]">{vulns} vulnerable</span> · <span className="text-[var(--color-success)]">{passed} passed</span>
        </p>
      </div>

      {/* Search */}
      <input
        type="text"
        value={filter}
        onChange={e => setFilter(e.target.value)}
        placeholder="Filter by category, test name, or status..."
        className="w-full max-w-md bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-sm text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
      />

      {/* Results */}
      <div className="border border-[var(--color-border)] rounded-lg overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-[var(--color-border)] text-[11px] text-[var(--color-text-muted)] uppercase tracking-wide">
              <th className="text-left px-3 py-2 font-medium w-16">Status</th>
              <th className="text-left px-3 py-2 font-medium w-20">Severity</th>
              <th className="text-left px-3 py-2 font-medium">Category</th>
              <th className="text-left px-3 py-2 font-medium">Test</th>
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, 100).map(r => (
              <tr
                key={r.id}
                onClick={() => setExpanded(expanded === r.id ? null : r.id)}
                className="border-t border-[var(--color-border)]/50 hover:bg-[var(--color-card-hover)] cursor-pointer transition-colors"
              >
                <td className="px-3 py-2"><StatusIcon status={r.status} /></td>
                <td className="px-3 py-2"><SeverityBadge severity={r.vulnerability_level} /></td>
                <td className="px-3 py-2 text-[var(--color-text-secondary)]">{r.category}</td>
                <td className="px-3 py-2 text-[var(--color-text)] truncate max-w-[300px]">{r.test_name}</td>
              </tr>
            ))}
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

      {/* Expanded detail */}
      {expanded && (() => {
        const r = allResults.find(x => x.id === expanded);
        if (!r) return null;
        return (
          <div className="border border-[var(--color-border)] rounded-lg p-4 text-sm space-y-2 bg-[var(--color-card)]">
            <p className="text-[var(--color-text)]">{r.details}</p>
            {r.payload && <p className="data-mono text-xs text-[var(--color-accent)] bg-[var(--color-bg)] px-2 py-1 rounded overflow-x-auto">{r.payload}</p>}
            {r.recommendations && <p className="text-xs text-[var(--color-success)]">{r.recommendations}</p>}
            <p className="text-[11px] text-[var(--color-text-muted)]">{r.method} {r.target_url} · {r.response_code || '—'} · {r.response_time?.toFixed(2)}s</p>
          </div>
        );
      })()}
    </div>
  );
}
