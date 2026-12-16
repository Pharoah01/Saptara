'use client';

import { useQuery } from '@tanstack/react-query';
import { getOrchestrations } from '@/lib/api';
import { extractDomain, formatDate } from '@/lib/utils';
import Link from 'next/link';
import { useMemo, useState } from 'react';
import { Crosshair, ExternalLink, Globe, Plus } from 'lucide-react';

export default function TargetsPage() {
  const { data: scans, isLoading } = useQuery({ queryKey: ['orchestrations'], queryFn: getOrchestrations });
  const [query, setQuery] = useState('');

  const targets = useMemo(() => {
    if (!scans) return [];
    const map = new Map<string, { domain: string; url: string; count: number; lastScan: string; lastStatus: string; lastId: string }>();
    for (const scan of scans) {
      const url = scan.config?.target_url || '';
      const domain = extractDomain(url);
      if (!domain) continue;
      const existing = map.get(domain);
      const isNewer = !existing || new Date(scan.started_at).getTime() >= new Date(existing.lastScan).getTime();
      map.set(domain, {
        domain,
        url: isNewer ? url : existing.url,
        count: (existing?.count || 0) + 1,
        lastScan: isNewer ? scan.started_at : existing.lastScan,
        lastStatus: isNewer ? scan.status : existing.lastStatus,
        lastId: isNewer ? scan.orchestration_id : existing.lastId,
      });
    }
    return Array.from(map.values()).filter(t =>
      !query || t.domain.toLowerCase().includes(query.toLowerCase()) || t.url.toLowerCase().includes(query.toLowerCase())
    );
  }, [scans, query]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Targets</h1>
          <p className="text-sm text-[var(--color-text-muted)] mt-0.5">{targets.length} unique assessed asset(s)</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={query}
            onChange={e => setQuery(e.target.value)}
            placeholder="Filter targets..."
            className="bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-1.5 text-xs text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
          />
          <Link
            href="/scan/new"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-soft)] transition-colors"
          >
            <Plus size={13} /> New Target
          </Link>
        </div>
      </div>

      {isLoading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {[0, 1].map(i => (
            <div key={i} className="h-20 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] animate-pulse" />
          ))}
        </div>
      ) : targets.length === 0 ? (
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center">
          <p className="text-sm text-[var(--color-text-muted)]">
            {query ? 'No matching targets found.' : 'No targets scanned yet.'}{' '}
            {!query && <Link href="/scan/new" className="text-[var(--color-accent)] hover:underline">Run a scan →</Link>}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {targets.map(t => (
            <div key={t.domain} className="flex items-center justify-between gap-3 p-4 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] hover:bg-[var(--color-card-hover)] transition-colors">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-lg bg-[var(--color-accent)]/10 flex items-center justify-center shrink-0">
                  <Globe size={16} className="text-[var(--color-accent)]" />
                </div>
                <div className="min-w-0">
                  <p className="text-sm font-medium text-[var(--color-text)] truncate">{t.domain}</p>
                  <p className="text-[11px] text-[var(--color-text-muted)] data-mono truncate">
                    {t.count} scan{t.count > 1 ? 's' : ''} · {t.lastStatus} · {formatDate(t.lastScan)}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <Link
                  href={t.lastStatus === 'completed' ? `/scan/${t.lastId}/results` : `/scan/${t.lastId}`}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs border border-[var(--color-border)] text-[var(--color-text-secondary)] hover:text-[var(--color-text)] transition-colors"
                  title="View latest assessment"
                >
                  <ExternalLink size={12} />
                </Link>
                <Link
                  href={`/scan/new?target=${encodeURIComponent(t.url)}`}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium border border-[var(--color-border)] text-[var(--color-accent)] hover:border-[var(--color-accent)] transition-colors"
                >
                  <Crosshair size={12} /> Re-scan
                </Link>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
