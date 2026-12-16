'use client';

import { useQuery } from '@tanstack/react-query';
import { getOrchestrations } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';
import { useMemo, useState } from 'react';

export default function HistoryPage() {
  const { data: scans, isLoading } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations });
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const filtered = useMemo(() => {
    const list = scans || [];
    return list.filter(s => {
      if (statusFilter !== 'all' && s.status !== statusFilter) return false;
      if (query && !String(s.config?.target_url || '').toLowerCase().includes(query.toLowerCase())) return false;
      return true;
    });
  }, [scans, query, statusFilter]);

  if (isLoading) return <p className="text-sm text-[var(--color-text-muted)]">Loading scan history...</p>;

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
        </div>
      </div>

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
              </tr>
            </thead>
            <tbody>
              {filtered.map(scan => (
                <tr key={scan.orchestration_id} className="border-t border-[var(--color-border)]/50 hover:bg-[var(--color-card-hover)] transition-colors">
                  <td className="px-4 py-2.5">
                    <Link
                      href={scan.status === 'completed' ? `/scan/${scan.orchestration_id}/results` : `/scan/${scan.orchestration_id}`}
                      className="text-[var(--color-text)] font-medium hover:text-[var(--color-accent)]"
                    >
                      {extractDomain(scan.config?.target_url || '—')}
                    </Link>
                  </td>
                  <td className="px-4 py-2.5 data-mono text-xs text-[var(--color-text-muted)]">
                    {scan.config?.scan_mode || 'hybrid'} · {scan.config?.intensity || 'medium'}
                  </td>
                  <td className="px-4 py-2.5">
                    <span className={`text-[11px] font-medium uppercase data-mono ${
                      scan.status === 'completed' ? 'text-[var(--color-success)]' :
                      scan.status === 'running' ? 'text-[var(--color-accent)]' :
                      scan.status === 'failed' ? 'text-[var(--color-danger)]' : 'text-[var(--color-text-muted)]'
                    }`}>{scan.status}</span>
                  </td>
                  <td className="px-4 py-2.5 data-mono text-xs text-[var(--color-text-secondary)]">{scan.progress.toFixed(0)}%</td>
                  <td className="px-4 py-2.5 text-[var(--color-text-muted)] text-xs">{formatDate(scan.started_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {filtered.length === 0 && (
          <p className="px-4 py-8 text-sm text-[var(--color-text-muted)] text-center">No matching scans found.</p>
        )}
      </div>
    </div>
  );
}
