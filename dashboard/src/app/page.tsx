'use client';

import { useQuery } from '@tanstack/react-query';
import { getHealth, getOrchestrations } from '@/lib/api';
import { ServiceHealthDot } from '@/components/shared/ServiceHealth';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';

export default function DashboardPage() {
  const { data: health } = useQuery({ queryKey: ['health'], queryFn: getHealth, refetchInterval: 10000 });
  const { data: scans } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations, refetchInterval: 5000 });

  const recentScans = scans?.slice(0, 8) || [];
  const active = scans?.filter(s => s.status === 'running').length || 0;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold">Dashboard</h1>
        <p className="text-sm text-[var(--color-text-muted)] mt-0.5">
          {scans?.length || 0} scans · {active} active · 32 VAPT categories
        </p>
      </div>

      {/* Service Status */}
      <div className="flex flex-wrap gap-5">
        <ServiceHealthDot name="Orchestrator" health={health ? { status: health.status === 'healthy' ? 'healthy' : 'unhealthy' } : null} />
        {health?.services && Object.entries(health.services).map(([name, svc]) => (
          <ServiceHealthDot key={name} name={name.charAt(0).toUpperCase() + name.slice(1)} health={svc} />
        ))}
      </div>

      {/* Recent Scans */}
      <div>
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-xs font-medium text-[var(--color-text-secondary)] uppercase tracking-wide">Recent</h2>
          <Link href="/history" className="text-[11px] text-[var(--color-accent)]">All →</Link>
        </div>

        {recentScans.length === 0 ? (
          <p className="text-sm text-[var(--color-text-muted)] py-6">
            No scans yet. <Link href="/scan/new" className="text-[var(--color-accent)]">Start one →</Link>
          </p>
        ) : (
          <div className="border border-[var(--color-border)] rounded-lg overflow-hidden">
            {recentScans.map((scan, i) => (
              <Link
                key={scan.orchestration_id}
                href={scan.status === 'completed' ? `/scan/${scan.orchestration_id}/results` : `/scan/${scan.orchestration_id}`}
                className={`flex items-center justify-between px-3 py-2.5 hover:bg-[var(--color-card-hover)] transition-colors ${
                  i > 0 ? 'border-t border-[var(--color-border)]' : ''
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <span className={`w-1.5 h-1.5 rounded-full ${
                    scan.status === 'completed' ? 'bg-[var(--color-success)]' :
                    scan.status === 'running' ? 'bg-[var(--color-accent)] animate-pulse' :
                    scan.status === 'failed' ? 'bg-[var(--color-danger)]' : 'bg-[var(--color-text-muted)]'
                  }`} />
                  <span className="text-sm text-[var(--color-text)]">{extractDomain(scan.config?.target_url || '—')}</span>
                </div>
                <div className="flex items-center gap-3 text-[11px] text-[var(--color-text-muted)]">
                  <span className="data-mono">{scan.progress.toFixed(0)}%</span>
                  <span>{formatDate(scan.started_at)}</span>
                </div>
              </Link>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
