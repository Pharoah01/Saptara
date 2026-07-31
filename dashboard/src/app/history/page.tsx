'use client';

import { useQuery } from '@tanstack/react-query';
import { getOrchestrations } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';

export default function HistoryPage() {
  const { data: scans, isLoading } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations });

  if (isLoading) return <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>;

  return (
    <div>
      <h1 className="text-lg font-semibold mb-1">Scan History</h1>
      <p className="text-sm text-[var(--color-text-muted)] mb-4">{scans?.length || 0} scans</p>

      <div className="border border-[var(--color-border)] rounded-lg overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-[var(--color-border)] text-[11px] text-[var(--color-text-muted)] uppercase tracking-wide">
              <th className="text-left px-3 py-2 font-medium">Target</th>
              <th className="text-left px-3 py-2 font-medium">Status</th>
              <th className="text-left px-3 py-2 font-medium">Progress</th>
              <th className="text-left px-3 py-2 font-medium">Started</th>
            </tr>
          </thead>
          <tbody>
            {(scans || []).map(scan => (
              <tr key={scan.orchestration_id} className="border-t border-[var(--color-border)]/50 hover:bg-[var(--color-card-hover)] transition-colors">
                <td className="px-3 py-2">
                  <Link href={scan.status === 'completed' ? `/scan/${scan.orchestration_id}/results` : `/scan/${scan.orchestration_id}`} className="text-[var(--color-text)] hover:text-[var(--color-accent)]">
                    {extractDomain(scan.config?.target_url || '—')}
                  </Link>
                </td>
                <td className="px-3 py-2">
                  <span className={`text-[11px] font-medium ${
                    scan.status === 'completed' ? 'text-[var(--color-success)]' :
                    scan.status === 'running' ? 'text-[var(--color-accent)]' :
                    scan.status === 'failed' ? 'text-[var(--color-danger)]' : 'text-[var(--color-text-muted)]'
                  }`}>{scan.status}</span>
                </td>
                <td className="px-3 py-2 data-mono text-[var(--color-text-secondary)]">{scan.progress.toFixed(0)}%</td>
                <td className="px-3 py-2 text-[var(--color-text-muted)] text-xs">{formatDate(scan.started_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {(!scans || scans.length === 0) && (
          <p className="px-3 py-6 text-sm text-[var(--color-text-muted)] text-center">No scans yet.</p>
        )}
      </div>
    </div>
  );
}
