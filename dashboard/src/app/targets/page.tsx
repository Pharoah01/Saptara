'use client';

import { useQuery } from '@tanstack/react-query';
import { getOrchestrations } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';
import { useMemo } from 'react';
import { Crosshair, Globe } from 'lucide-react';

export default function TargetsPage() {
  const { data: scans } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations });

  const targets = useMemo(() => {
    if (!scans) return [];
    const map = new Map<string, { domain: string; url: string; count: number; lastScan: string; lastStatus: string }>();
    for (const scan of scans) {
      const url = scan.config?.target_url || '';
      const domain = extractDomain(url);
      if (!domain) continue;
      const existing = map.get(domain);
      map.set(domain, {
        domain,
        url,
        count: (existing?.count || 0) + 1,
        lastScan: existing?.lastScan || scan.started_at,
        lastStatus: existing?.lastStatus || scan.status,
      });
    }
    return Array.from(map.values());
  }, [scans]);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Targets</h1>
        <p className="text-sm text-[var(--color-text-muted)] mt-0.5">{targets.length} unique assessed asset(s)</p>
      </div>

      {targets.length === 0 ? (
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center">
          <p className="text-sm text-[var(--color-text-muted)]">
            No targets scanned yet. <Link href="/scan/new" className="text-[var(--color-accent)] hover:underline">Run a scan →</Link>
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {targets.map(t => (
            <div key={t.domain} className="flex items-center justify-between p-4 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] hover:bg-[var(--color-card-hover)] transition-colors">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-lg bg-[var(--color-accent)]/10 flex items-center justify-center shrink-0">
                  <Globe size={16} className="text-[var(--color-accent)]" />
                </div>
                <div className="min-w-0">
                  <p className="text-sm font-medium text-[var(--color-text)] truncate">{t.domain}</p>
                  <p className="text-[11px] text-[var(--color-text-muted)] data-mono">
                    {t.count} scan{t.count > 1 ? 's' : ''} · last {t.lastStatus} · {formatDate(t.lastScan)}
                  </p>
                </div>
              </div>
              <Link
                href={`/scan/new?target=${encodeURIComponent(t.url)}`}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-accent)] hover:border-[var(--color-accent)] transition-colors shrink-0 ml-3"
              >
                <Crosshair size={12} /> Re-scan
              </Link>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
