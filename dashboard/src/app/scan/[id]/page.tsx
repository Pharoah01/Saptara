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
    refetchInterval: (query) => query.state.data?.status === 'running' ? 2000 : false,
  });

  if (!scan) return <p className="text-sm text-[var(--color-text-muted)]">Loading...</p>;

  const isRunning = scan.status === 'running';
  const isCompleted = scan.status === 'completed';

  return (
    <div className="max-w-2xl space-y-5">
      <div>
        <h1 className="text-lg font-semibold">{extractDomain((scan.config as any)?.target_url || '')}</h1>
        <p className="text-sm text-[var(--color-text-muted)]">
          {scan.status} · {scan.progress.toFixed(0)}% · {scan.current_stage || 'done'}
        </p>
      </div>

      {/* Progress */}
      <div className="w-full h-1.5 bg-[var(--color-border)] rounded-full overflow-hidden">
        <div className="h-full bg-[var(--color-accent)] rounded-full transition-all duration-500" style={{ width: `${scan.progress}%` }} />
      </div>

      {/* Pipeline */}
      <div className="flex gap-2">
        {STAGES.map(stage => {
          const done = scan.service_results?.[stage]?.status === 'completed';
          const active = scan.current_stage === stage;
          return (
            <div key={stage} className={`flex-1 px-3 py-2 rounded-lg border text-xs font-medium text-center capitalize ${
              done ? 'border-[var(--color-success)]/30 text-[var(--color-success)] bg-[var(--color-success)]/5' :
              active ? 'border-[var(--color-accent)]/30 text-[var(--color-accent)] bg-[var(--color-accent)]/5' :
              'border-[var(--color-border)] text-[var(--color-text-muted)]'
            }`}>
              {stage}
            </div>
          );
        })}
      </div>

      {/* Info */}
      <div className="text-xs text-[var(--color-text-muted)] space-y-1">
        <p>Started: {formatDate(scan.started_at)}</p>
        {scan.completed_at && <p>Completed: {formatDate(scan.completed_at)}</p>}
        <p className="data-mono">ID: {id}</p>
      </div>

      {scan.error && <p className="text-xs text-[var(--color-danger)]">{scan.error}</p>}

      {/* Actions */}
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
