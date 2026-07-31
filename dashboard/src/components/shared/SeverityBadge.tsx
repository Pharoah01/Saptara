import { Severity } from '@/lib/types';

interface SeverityBadgeProps {
  severity: Severity | null | undefined;
}

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-[var(--color-danger)]/10 text-[var(--color-danger)] border-[var(--color-danger)]/20',
  high: 'bg-orange-500/10 text-orange-400 border-orange-500/20',
  medium: 'bg-[var(--color-warning)]/10 text-[var(--color-warning)] border-[var(--color-warning)]/20',
  low: 'bg-[var(--color-success)]/10 text-[var(--color-success)] border-[var(--color-success)]/20',
};

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  if (!severity) return <span className="text-xs text-[var(--color-text-muted)]">—</span>;

  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase border ${SEVERITY_STYLES[severity] || ''}`}>
      {severity}
    </span>
  );
}
