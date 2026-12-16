'use client';

import { useQuery } from '@tanstack/react-query';
import { getOrchestrations } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';
import { useMemo, useState } from 'react';
import { Crosshair, ExternalLink, Plus } from 'lucide-react';

export default function HistoryPage() {
  const { data: scans, isLoading, isError } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations });
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const filtered = useMemo(() => {
    const list = scans || [];
    return list.filter(s => {
      if (statusFilter !== 'all' && s.status !== statusFilter) return false;
      if (query && !String(s.config?.target_url || '').toLowerCase().includes(query.toLowerCase()) && !String(s.config?.target_name || '').toLowerCase().includes(query.toLowerCase())) return false;
      return true;
    });
  }, [scans, query, statusFilter]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Scan History</h1>
          <p className="text-sm text-[var(--color-text-muted)] mt-0.5">{filtered.length} of {scans?.length || 0} assessments</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={statusFilter}
            onChange={e => setStatusFilter(e.target.value)}
            className="bg-[var(--color-card)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs text-[var(--color-text)] focus:outline-none focus:border-[var(--color-accent)]"
          >
            <option value="all">All Statuses</option>
            <option value="completed">Completed</option>
            <option value="running">Running</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
          <input
            type="text"
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="Filter by target..."
            className="bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
          />
          <Link
            href="/scan/new"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-soft)] transition-colors"
          >
            <Plus size={13} /> New Scan
          </Link>
        </div>
      </div>

      {isError && (
        <div className="rounded-xl border border-[var(--color-danger)]/40 bg-[var(--color-danger)]/10 px-4 py-3 text-xs text-[var(--color-danger)]">
          Unable to load scan history from orchestrator.
        </div>
      )}

      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-[var(--color-border)] text-[11px] text-[var(--color-text-muted)] uppercase tracking-wide bg-[var(--color-bg-elevated)]">
                <th className="text-left px-4 py-2.5 font-medium">Target</th>
                <th className="text-left px-4 py-2.5 font-medium">Mode</th>
                <th className="text-left px-4 py-2.5 font-medium">Status</th>
                <th className="text-left px-4 py-2.5 font-medium">Progress</th>
                <th className="text-left px-4 py-2.5 font-medium">Started</th>
                <th className="text-right px-4 py-2.5 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {isLoading ? (
                [0, 1, 2, 3].map(i => (
                  <tr key={i} className="border-t border-[var(--color-border)]/50 animate-pulse">
                    <td className="px-4 py-3"><div className="h-3.5 w-36 rounded bg-white/10" /></td>
                    <td className="px-4 py-3"><div className="h-3 w-24 rounded bg-white/5" /></td>
                    <td className="px-4 py-3"><div className="h-4 w-16 rounded bg-white/10" /></td>
                    <td className="px-4 py-3"><div className="h-3 w-10 rounded bg-white/5" /></td>
                    <td className="px-4 py-3"><div className="h-3 w-28 rounded bg-white/5" /></td>
                    <td className="px-4 py-3" />
                  </tr>
                ))
              ) : filtered.map(scan => {
                const detailHref = scan.status === 'completed' ? `/scan/${scan.orchestration_id}/results` : `/scan/${scan.orchestration_id}`;
                return (
                  <tr key={scan.orchestration_id} className="border-t border-[var(--color-border)]/50 hover:bg-[var(--color-card-hover)] transition-colors">
                    <td className="px-4 py-2.5">
                      <Link href={detailHref} className="text-[var(--color-text)] font-medium hover:text-[var(--color-accent)]">
                        {scan.config?.target_name ? `${scan.config.target_name} (${extractDomain(scan.config?.target_url || '—')})` : extractDomain(scan.config?.target_url || '—')}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5 data-mono text-xs text-[var(--color-text-muted)]">
                      {scan.config?.scan_mode || 'hybrid'} · {scan.config?.intensity || 'medium'}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase data-mono ${
                        scan.status === 'completed' ? 'bg-[var(--color-success)]/15 text-[var(--color-success)]' :
                        scan.status === 'running' ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' :
                        scan.status === 'failed' ? 'bg-[var(--color-danger)]/15 text-[var(--color-danger)]' : 'bg-white/5 text-[var(--color-text-muted)]'
                      }`}>{scan.status}</span>
                    </td>
                    <td className="px-4 py-2.5 data-mono text-xs text-[var(--color-text-secondary)]">{scan.progress.toFixed(0)}%</td>
                    <td className="px-4 py-2.5 text-[var(--color-text-muted)] text-xs">{formatDate(scan.started_at)}</td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <Link
                          href={detailHref}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] hover:border-[var(--color-accent)] transition-colors"
                        >
                          <ExternalLink size={11} /> {scan.status === 'completed' ? 'Results' : 'Live'}
                        </Link>
                        {scan.config?.target_url && (
                          <Link
                            href={`/scan/new?target=${encodeURIComponent(scan.config.target_url)}`}
                            className="inline-flex items-center p-1 rounded border border-[var(--color-border)] text-[var(--color-accent)] hover:border-[var(--color-accent)] transition-colors"
                            title="Re-scan target"
                          >
                            <Crosshair size={12} />
                          </Link>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {!isLoading && filtered.length === 0 && (
          <p className="px-4 py-8 text-sm text-[var(--color-text-muted)] text-center">No matching scans found.</p>
        )}
      </div>
    </div>
  );
}
