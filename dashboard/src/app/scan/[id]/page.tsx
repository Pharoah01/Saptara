'use client';

import { useQuery } from '@tanstack/react-query';
import { useParams, useRouter } from 'next/navigation';
import { getOrchestrationStatus, cancelOrchestration } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';
import { CheckCircle2, CircleDot, Clock, Terminal, XCircle } from 'lucide-react';

const STAGES = [
  { id: 'scanner', label: 'Scanner', desc: 'Recon, real tools & 32 categories' },
  { id: 'simulator', label: 'Simulator', desc: 'Multi-step exploit chains' },
  { id: 'validator', label: 'Validator', desc: 'Defense & CSP verification' },
];

export default function ScanStatusPage() {
  const params = useParams();
  const router = useRouter();
  const id = params.id as string;

  const { data: scan } = useQuery({
    queryKey: ['scan-status', id],
    queryFn: () => getOrchestrationStatus(id),
    refetchInterval: (query) => query.state.data?.status === 'running' ? 1500 : false,
  });

  if (!scan) return <p className="text-sm text-[var(--color-text-muted)]">Loading pipeline status...</p>;

  const isRunning = scan.status === 'running';
  const isCompleted = scan.status === 'completed';
  const events = scan.live_events || [];

  const handleCancel = async () => {
    await cancelOrchestration(id);
    router.refresh();
  };

  return (
    <div className="max-w-4xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-semibold tracking-tight">{extractDomain((scan.config as any)?.target_url || '')}</h1>
            <span className={`px-2 py-0.5 rounded text-[11px] font-medium uppercase data-mono ${
              isCompleted ? 'bg-[var(--color-success)]/15 text-[var(--color-success)]' :
              isRunning ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' :
              'bg-[var(--color-danger)]/15 text-[var(--color-danger)]'
            }`}>
              {scan.status}
            </span>
          </div>
          <p className="text-sm text-[var(--color-text-muted)] mt-1">
            {scan.progress.toFixed(1)}% complete · Stage: <span className="text-[var(--color-text)] capitalize">{scan.current_stage || 'done'}</span>
            {scan.current_task && isRunning ? ` · ${scan.current_task}` : ''}
          </p>
        </div>

        <div className="flex items-center gap-2">
          {isRunning && (
            <button
              type="button"
              onClick={handleCancel}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--color-danger)]/40 text-[var(--color-danger)] hover:bg-[var(--color-danger)]/10 transition-colors"
            >
              <XCircle size={14} /> Cancel Pipeline
            </button>
          )}
          {isCompleted && (
            <Link
              href={`/scan/${id}/results`}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-soft)] transition-colors"
            >
              Open Results &amp; Advisory →
            </Link>
          )}
        </div>
      </div>

      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-5 space-y-4">
        <div className="w-full h-2 bg-[var(--color-bg)] rounded-full overflow-hidden">
          <div
            className="h-full bg-gradient-to-r from-[var(--color-accent)] to-[var(--color-success)] rounded-full transition-all duration-500"
            style={{ width: `${scan.progress}%` }}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {STAGES.map((stage, idx) => {
            const svcRes = scan.service_results?.[stage.id];
            const done = svcRes?.status === 'completed';
            const failed = svcRes?.status === 'failed';
            const active = scan.current_stage === stage.id && isRunning;
            return (
              <div
                key={stage.id}
                className={`p-3.5 rounded-lg border transition-colors ${
                  done ? 'border-[var(--color-success)]/40 bg-[var(--color-success)]/5' :
                  failed ? 'border-[var(--color-danger)]/40 bg-[var(--color-danger)]/5' :
                  active ? 'border-[var(--color-accent)]/50 bg-[var(--color-accent)]/10' :
                  'border-[var(--color-border)] bg-[var(--color-bg)]/40'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-[var(--color-text)]">
                    {idx + 1}. {stage.label}
                  </span>
                  {done ? <CheckCircle2 size={15} className="text-[var(--color-success)]" /> :
                   active ? <CircleDot size={15} className="text-[var(--color-accent)] animate-pulse" /> :
                   <Clock size={15} className="text-[var(--color-text-muted)]" />}
                </div>
                <p className="text-[11px] text-[var(--color-text-muted)] mt-1">{stage.desc}</p>
              </div>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-1 text-xs text-[var(--color-text-muted)] border-t border-[var(--color-border)]">
          <span>Started: {formatDate(scan.started_at)}</span>
          {scan.completed_at && <span>Completed: {formatDate(scan.completed_at)}</span>}
          {scan.live_stats && (
            <span className="data-mono text-[var(--color-text)]">
              {scan.live_stats.tests_run} checks · <span className="text-[var(--color-danger)]">{scan.live_stats.vulns_found} issues</span>
            </span>
          )}
          <span className="data-mono ml-auto">ID: {id}</span>
        </div>
      </div>

      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] overflow-hidden">
        <div className="flex items-center gap-2 px-4 py-2.5 border-b border-[var(--color-border)] bg-[var(--color-bg-elevated)]">
          <Terminal size={13} className="text-[var(--color-accent)]" />
          <span className="text-xs font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">
            Live Background Activity
          </span>
        </div>
        <div className="max-h-72 overflow-y-auto p-4 space-y-1.5 data-mono text-xs bg-[var(--color-bg)]/60">
          {events.length === 0 ? (
            <p className="text-[var(--color-text-muted)]">Waiting for pipeline telemetry...</p>
          ) : (
            events.slice(-30).map((evt, i) => (
              <div key={i} className="text-[var(--color-text-secondary)] break-words">
                <span className="text-[var(--color-accent)] mr-2">▸</span>{evt}
              </div>
            ))
          )}
        </div>
      </div>

      {scan.error && (
        <div className="rounded-lg border border-[var(--color-danger)]/40 bg-[var(--color-danger)]/10 p-3 text-xs text-[var(--color-danger)]">
          {scan.error}
        </div>
      )}
    </div>
  );
}
