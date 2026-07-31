'use client';

import { useQuery } from '@tanstack/react-query';
import { getOrchestrations } from '@/lib/api';
import { extractDomain } from '@/lib/utils';
import Link from 'next/link';
import { useMemo } from 'react';

export default function TargetsPage() {
  const { data: scans } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations });

  const targets = useMemo(() => {
    if (!scans) return [];
    const map = new Map<string, { domain: string; url: string; count: number }>();
    for (const scan of scans) {
      const url = scan.config?.target_url || '';
      const domain = extractDomain(url);
      if (!domain) continue;
      const existing = map.get(domain);
      map.set(domain, { domain, url, count: (existing?.count || 0) + 1 });
    }
    return Array.from(map.values());
  }, [scans]);

  return (
    <div>
      <h1 className="text-lg font-semibold mb-1">Targets</h1>
      <p className="text-sm text-[var(--color-text-muted)] mb-4">{targets.length} unique targets</p>

      {targets.length === 0 ? (
        <p className="text-sm text-[var(--color-text-muted)]">No targets yet. <Link href="/scan/new" className="text-[var(--color-accent)]">Run a scan →</Link></p>
      ) : (
        <div className="space-y-1">
          {targets.map(t => (
            <div key={t.domain} className="flex items-center justify-between px-3 py-2 rounded-lg border border-[var(--color-border)] hover:bg-[var(--color-card-hover)] transition-colors">
              <span className="text-sm text-[var(--color-text)]">{t.domain}</span>
              <div className="flex items-center gap-3">
                <span className="text-[11px] text-[var(--color-text-muted)] data-mono">{t.count} scan{t.count > 1 ? 's' : ''}</span>
                <Link href={`/scan/new`} className="text-[11px] text-[var(--color-accent)]">Re-scan</Link>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
