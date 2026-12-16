'use client';

import { useQuery } from '@tanstack/react-query';
import { useParams } from 'next/navigation';
import { getOrchestrationStatus, cancelOrchestration } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';

const STAGES = ['scanner', 'simulator', 'validator'];

export default function ScanStatusPage() {
  const params = useParams();
  const id = params.id as string;

  const { data: scan } = useQuery({
    queryKey: ['scan-status', id],
    queryFn: () => getOrchestrationStatus(id),
    refetchInterval: (query) => query.state.data?.status === 'running' ? 1500 : false,
  });

  if (!scan) return <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>;

  const isRunning = scan.status === 'running';
  const isCompleted = scan.status === 'completed';
  const events = scan.live_events || [];

  return (
    <div className="max-w-3xl space-y-5">
      <div>
        <h1 className="text-lg font-semibold">{extractDomain((scan.config as any)?.target_url || '')}</h1>
        <p className="text-sm text-[var(--color-text-muted)]">
          {scan.status} · {scan.progress.toFixed(1)}% · {scan.current_stage || 'done'}
          {scan.current_task && isRunning ? ` · ${scan.current_task}` : ''}
        </p>
      </div>

      <div className="w-full h-1.5 bg-[var(--color-border)] rounded-full overflow-hidden">
        <div className="h-full bg-[var(--color-accent)] rounded-full transition-all duration-500" style={{ width: `${scan.progress}%` }} />
      </div>

      <div className="flex gap-2">
        {STAGES.map(stage => {
          const done = scan.service_results?.[stage]?.status === 'completed';
          const active = scan.current_stage === stage && isRunning;
          return (
            <div key={stage} className={`flex-1 px-3 py-2 rounded-lg border text-xs font-medium text-center capitalize ${
              done ? 'border-[var(--color-success)]/30 text-[var(--color-success)] bg-[var(--color-success)]/5' :
              active ? 'border-[var(--color-accent)]/30 text-[var(--color-accent)] bg-[var(--color-accent)]/5 animate-pulse' :
              'border-[var(--color-border)] text-[var(--color-text-muted)]'
            }`}>
              {stage}
            </div>
          );
        })}
      </div>

      <div className="flex flex-wrap gap-4 text-xs text-[var(--color-text-muted)]">
        <span>Started: {formatDate(scan.started_at)}</span>
        {scan.completed_at && <span>Completed: {formatDate(scan.completed_at)}</span>}
        {scan.live_stats && (
          <span className="data-mono text-[var(--color-text)]">
            {scan.live_stats.tests_run} checks · <span className="text-[var(--color-danger)]">{scan.live_stats.vulns_found} issues</span>
          </span>
        )}
        <span className="data-mono">ID: {id}</span>
      </div>

      {events.length > 0 && (
        <div className="border border-[var(--color-border)] rounded-lg bg-[var(--color-card)] p-3">
          <div className="text-[11px] uppercase tracking-wide text-[var(--color-text-muted)] mb-2">
            Live Background Activity
          </div>
          <div className="max-h-60 overflow-y-auto space-y-1 data-mono text-xs text-[var(--color-text-secondary)]">
            {events.slice(-25).map((evt, i) => (
              <div key={i} className="truncate">▸ {evt}</div>
            ))}
          </div>
        </div>
      )}

      {scan.error && <p className="text-xs text-[var(--color-danger)]">{scan.error}</p>}

      <div className="flex gap-2">
        {isRunning && (
          <button onClick={() => cancelOrchestration(id)} className="text-xs text-[var(--color-danger)] hover:underline">Cancel</button>
        )}
        {isCompleted && (
          <Link href={`/scan/${id}/results`} className="text-xs text-[var(--color-accent)] hover:underline">View Results →</Link>
        )}
      </div>
    </div>
  );
}
