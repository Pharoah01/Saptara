'use client';

export default function SettingsPage() {
  return (
    <div className="max-w-md">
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
          <span className="data-mono text-[var(--color-text-muted)]">1.0.0</span>
        </div>
      </div>
    </div>
  );
}
