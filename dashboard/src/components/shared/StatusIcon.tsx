import { TestStatus } from '@/lib/types';
import { CheckCircle, XCircle, ShieldOff, AlertCircle, Ban } from 'lucide-react';

const STATUS_CONFIG: Record<TestStatus, { icon: typeof CheckCircle; color: string; label: string }> = {
  passed: { icon: CheckCircle, color: 'text-[var(--color-success)]', label: 'PASS' },
  vulnerable: { icon: XCircle, color: 'text-[var(--color-danger)]', label: 'VULN' },
  blocked: { icon: ShieldOff, color: 'text-[var(--color-accent)]', label: 'BLKD' },
  failed: { icon: AlertCircle, color: 'text-orange-400', label: 'FAIL' },
  error: { icon: AlertCircle, color: 'text-[var(--color-warning)]', label: 'ERR' },
  skipped: { icon: Ban, color: 'text-[var(--color-text-muted)]', label: 'SKIP' },
};

interface StatusIconProps {
  status: TestStatus;
  showLabel?: boolean;
}

export function StatusIcon({ status, showLabel = true }: StatusIconProps) {
  const config = STATUS_CONFIG[status] || STATUS_CONFIG.error;
  const Icon = config.icon;

  return (
    <span className={`inline-flex items-center gap-1 ${config.color}`}>
      <Icon size={14} strokeWidth={2} />
      {showLabel && <span className="text-[10px] font-semibold">{config.label}</span>}
    </span>
  );
}
