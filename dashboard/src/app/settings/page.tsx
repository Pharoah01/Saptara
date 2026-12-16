'use client';

import { useQuery } from '@tanstack/react-query';
import { getTools } from '@/lib/api';
import { ShieldCheck } from 'lucide-react';

export default function SettingsPage() {
  const { data: tools } = useQuery({ queryKey: ['tools'], queryFn: getTools, retry: false });

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Settings &amp; Security Posture</h1>
        <p className="text-sm text-[var(--color-text-muted)] mt-0.5">
          Configuration is controlled via environment variables and hardened Next.js / FastAPI middleware.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-5 space-y-3 text-sm">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">Runtime Configuration</h2>
          <div className="flex justify-between py-1.5 border-b border-[var(--color-border)]/70">
            <span className="text-[var(--color-text-secondary)]">Orchestrator Proxy</span>
            <span className="data-mono text-xs text-[var(--color-text-muted)]">server-side /api/*</span>
          </div>
          <div className="flex justify-between py-1.5 border-b border-[var(--color-border)]/70">
            <span className="text-[var(--color-text-secondary)]">API Key Exposure</span>
            <span className="text-xs text-[var(--color-success)]">Never sent to browser</span>
          </div>
          <div className="flex justify-between py-1.5 border-b border-[var(--color-border)]/70">
            <span className="text-[var(--color-text-secondary)]">VAPT Categories</span>
            <span className="data-mono text-xs text-[var(--color-text)]">32 (OWASP 2025)</span>
          </div>
          <div className="flex justify-between py-1.5">
            <span className="text-[var(--color-text-secondary)]">Version</span>
            <span className="data-mono text-xs text-[var(--color-text)]">2.0.0</span>
          </div>
        </div>

        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-5 space-y-2.5 text-xs">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">
            <ShieldCheck size={14} className="text-[var(--color-success)]" /> Web Hardening Active
          </div>
          <ul className="space-y-1.5 text-[var(--color-text-secondary)]">
            <li>• Strict per-request nonce Content-Security-Policy (no unsafe-inline)</li>
            <li>• X-Frame-Options: DENY &amp; X-Content-Type-Options: nosniff</li>
            <li>• Edge WAF query/UA filter, Origin CSRF checks &amp; UUID guards</li>
            <li>• Rate limiting on scan launches and login attempts</li>
            <li>• Optional HMAC HttpOnly SameSite=Strict auth (<code className="data-mono text-[var(--color-text)]">DASHBOARD_PASSWORD</code>)</li>
          </ul>
        </div>
      </div>

      {tools && Object.keys(tools).length > 0 && (
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] overflow-hidden">
          <div className="px-5 py-3 border-b border-[var(--color-border)] bg-[var(--color-bg-elevated)] flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--color-text-secondary)]">
              Real Security Tools &amp; Threat-Intel APIs
            </h2>
            <span className="data-mono text-[11px] text-[var(--color-text-muted)]">
              {Object.values(tools).filter(t => t.available).length}/{Object.values(tools).length} ready
            </span>
          </div>
          <div className="divide-y divide-[var(--color-border)]/60">
            {Object.values(tools).map(t => (
              <div key={t.name} className="flex items-center justify-between px-5 py-2.5 text-xs">
                <div>
                  <span className="font-semibold data-mono text-[var(--color-text)]">{t.name}</span>
                  <span className="ml-2 text-[var(--color-text-muted)]">{t.description}</span>
                </div>
                <span className={`data-mono shrink-0 ml-3 px-2 py-0.5 rounded ${
                  t.available ? 'bg-[var(--color-success)]/15 text-[var(--color-success)]' : 'bg-[var(--color-bg)] text-[var(--color-text-muted)]'
                }`}>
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
