'use client';

import { useQuery } from '@tanstack/react-query';
import { getHealth, getOrchestrations } from '@/lib/api';
import { ServiceHealthDot } from '@/components/shared/ServiceHealth';
import { StatsCard } from '@/components/shared/StatsCard';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';
import { Activity, AlertTriangle, CheckCircle2, ChevronRight, Crosshair, Layers, ShieldCheck, ArrowRight } from 'lucide-react';

const PIPELINE_NODES = ['scanner', 'simulator', 'validator'] as const;

export default function DashboardPage() {
  const { data: health, isError: healthError } = useQuery({ queryKey: ['health'], queryFn: getHealth, refetchInterval: 10000 });
  const { data: scans, isLoading: scansLoading, isError: scansError } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations, refetchInterval: 5000 });

  const allScans = scans || [];
  const recentScans = allScans.slice(0, 8);
  const active = allScans.filter(s => s.status === 'running').length;
  const completed = allScans.filter(s => s.status === 'completed').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Security Operations Overview</h1>
          <p className="text-sm text-[var(--color-text-muted)] mt-0.5">
            32 OWASP 2025 VAPT categories · Real tools &amp; threat-intel APIs
          </p>
        </div>
        <Link
          href="/scan/new"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-soft)] shadow-sm transition-colors"
        >
          <Crosshair size={15} /> Launch VAPT Scan
        </Link>
      </div>

      {(healthError || scansError) && (
        <div className="rounded-xl border border-[var(--color-warning)]/40 bg-[var(--color-warning)]/10 px-4 py-3 text-xs text-[var(--color-warning)] flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0" />
          Unable to reach orchestrator API right now. Retrying automatically in the background.
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatsCard title="Total Assessments" value={scansLoading ? '—' : allScans.length} icon={Layers} tone="blue" subtitle="Stored in PostgreSQL" />
        <StatsCard title="Active Pipelines" value={scansLoading ? '—' : active} icon={Activity} tone={active > 0 ? 'warning' : 'default'} subtitle="Real-time polling" />
        <StatsCard title="Completed" value={scansLoading ? '—' : completed} icon={CheckCircle2} tone="success" subtitle="Ready for advisory" />
        <StatsCard
          title="Cluster Health"
          value={(health?.status || 'checking').toUpperCase()}
          icon={ShieldCheck}
          tone={health?.status === 'healthy' ? 'success' : 'warning'}
          subtitle="4 microservices"
        />
      </div>

      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
        <span className="text-xs font-medium uppercase tracking-wider text-[var(--color-text-muted)]">Pipeline Nodes</span>
        <div className="flex flex-wrap gap-6">
          <ServiceHealthDot name="Orchestrator" health={health ? { status: health.status === 'healthy' ? 'healthy' : 'unhealthy' } : null} />
          {PIPELINE_NODES.map((node) => (
            <ServiceHealthDot
              key={node}
              name={node.charAt(0).toUpperCase() + node.slice(1)}
              health={health?.services?.[node] || null}
            />
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[var(--color-border)]">
          <h2 className="text-xs font-semibold text-[var(--color-text-secondary)] uppercase tracking-wider">Recent Assessments</h2>
          <Link href="/history" className="text-xs text-[var(--color-accent)] hover:underline inline-flex items-center gap-1">
            View all <ArrowRight size={12} />
          </Link>
        </div>

        {scansLoading ? (
          <div className="divide-y divide-[var(--color-border)]/70">
            {[0, 1, 2].map((i) => (
              <div key={i} className="px-5 py-4 flex items-center justify-between animate-pulse">
                <div className="space-y-2">
                  <div className="h-3.5 w-44 rounded bg-white/10" />
                  <div className="h-2.5 w-32 rounded bg-white/5" />
                </div>
                <div className="h-3 w-24 rounded bg-white/5" />
              </div>
            ))}
          </div>
        ) : recentScans.length === 0 ? (
          <div className="px-5 py-10 text-center space-y-2">
            <p className="text-sm text-[var(--color-text-muted)]">No VAPT scans have been run yet.</p>
            <Link href="/scan/new" className="inline-block text-xs text-[var(--color-accent)] hover:underline">
              Launch your first assessment →
            </Link>
          </div>
        ) : (
          <div className="divide-y divide-[var(--color-border)]/70">
            {recentScans.map((scan) => {
              const targetLabel = scan.config?.target_name
                ? `${scan.config.target_name} (${extractDomain(scan.config?.target_url || '—')})`
                : extractDomain(scan.config?.target_url || '—');
              return (
                <Link
                  key={scan.orchestration_id}
                  href={scan.status === 'completed' ? `/scan/${scan.orchestration_id}/results` : `/scan/${scan.orchestration_id}`}
                  className="group flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 hover:bg-[var(--color-card-hover)] transition-colors"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className={`w-2 h-2 rounded-full shrink-0 ${
                      scan.status === 'completed' ? 'bg-[var(--color-success)]' :
                      scan.status === 'running' ? 'bg-[var(--color-accent)] animate-pulse' :
                      scan.status === 'failed' ? 'bg-[var(--color-danger)]' : 'bg-[var(--color-text-muted)]'
                    }`} />
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-[var(--color-text)] truncate group-hover:text-[var(--color-accent)] transition-colors">
                        {targetLabel}
                      </p>
                      <p className="text-[11px] text-[var(--color-text-muted)] data-mono">
                        {scan.config?.scan_mode || 'hybrid'} · {scan.config?.intensity || 'medium'} · {scan.current_stage || scan.status}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 text-xs text-[var(--color-text-muted)]">
                    <div className="w-24 hidden sm:block">
                      <div className="h-1.5 rounded-full bg-[var(--color-bg)] overflow-hidden">
                        <div className="h-full bg-[var(--color-accent)] rounded-full transition-all" style={{ width: `${scan.progress}%` }} />
                      </div>
                    </div>
                    <span className="data-mono w-10 text-right text-[var(--color-text-secondary)]">{scan.progress.toFixed(0)}%</span>
                    <span className="text-[11px] hidden sm:inline">{formatDate(scan.started_at)}</span>
                    <ChevronRight size={14} className="text-[var(--color-text-muted)] group-hover:text-[var(--color-accent)] transition-colors" />
                  </div>
                </Link>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
