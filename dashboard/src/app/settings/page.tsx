'use client';

import { useQuery } from '@tanstack/react-query';
import { getTools } from '@/lib/api';

export default function SettingsPage() {
  const { data: tools } = useQuery({ queryKey: ['tools'], queryFn: getTools, retry: false });

  return (
    <div className="max-w-xl space-y-8">
      <div>
        <h1 className="text-lg font-semibold mb-1">Settings</h1>
        <p className="text-sm text-[var(--color-text-muted)] mb-6">Configuration is managed via environment variables.</p>

        <div className="space-y-3 text-sm">
          <div className="flex justify-between py-2 border-b border-[var(--color-border)]">
            <span className="text-[var(--color-text-secondary)]">Orchestrator</span>
            <span className="data-mono text-[var(--color-text-muted)]">localhost:8000</span>
          </div>
          <div className="flex justify-between py-2 border-b border-[var(--color-border)]">
            <span className="text-[var(--color-text-secondary)]">API Key</span>
            <span className="text-[var(--color-text-muted)]">••••••••</span>
          </div>
          <div className="flex justify-between py-2 border-b border-[var(--color-border)]">
            <span className="text-[var(--color-text-secondary)]">Categories</span>
            <span className="data-mono text-[var(--color-text)]">22</span>
          </div>
          <div className="flex justify-between py-2 border-b border-[var(--color-border)]">
            <span className="text-[var(--color-text-secondary)]">OWASP</span>
            <span className="text-[var(--color-text)]">2025</span>
          </div>
          <div className="flex justify-between py-2">
            <span className="text-[var(--color-text-secondary)]">Version</span>
            <span className="data-mono text-[var(--color-text-muted)]">2.0.0</span>
          </div>
        </div>
      </div>

      {tools && Object.keys(tools).length > 0 && (
        <div>
          <h2 className="text-xs font-medium text-[var(--color-text-secondary)] uppercase tracking-wide mb-3">
            Real Security Tools & APIs
          </h2>
          <div className="border border-[var(--color-border)] rounded-lg divide-y divide-[var(--color-border)]">
            {Object.values(tools).map(t => (
              <div key={t.name} className="flex items-center justify-between px-3 py-2 text-xs">
                <div>
                  <span className="font-medium text-[var(--color-text)]">{t.name}</span>
                  <span className="ml-2 text-[var(--color-text-muted)]">{t.description}</span>
                </div>
                <span className={`data-mono shrink-0 ml-3 ${t.available ? 'text-[var(--color-success)]' : 'text-[var(--color-text-muted)]'}`}>
                  {t.available ? 'READY' : 'MISSING'}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
