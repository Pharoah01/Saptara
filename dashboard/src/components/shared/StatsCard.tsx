'use client';

import { LucideIcon } from 'lucide-react';

interface StatsCardProps {
  title: string;
  value: string | number;
  icon: LucideIcon;
  tone?: 'default' | 'blue' | 'success' | 'warning' | 'danger';
  subtitle?: string;
}

const TONE_VALUE: Record<string, string> = {
  default: 'text-[var(--color-text)]',
  blue: 'text-[var(--color-accent)]',
  success: 'text-[var(--color-success)]',
  warning: 'text-[var(--color-warning)]',
  danger: 'text-[var(--color-danger)]',
};

const ICON_BG: Record<string, string> = {
  default: 'bg-[var(--color-border-soft)] text-[var(--color-text-secondary)]',
  blue: 'bg-[var(--color-accent)]/10 text-[var(--color-accent)]',
  success: 'bg-[var(--color-success)]/10 text-[var(--color-success)]',
  warning: 'bg-[var(--color-warning)]/10 text-[var(--color-warning)]',
  danger: 'bg-[var(--color-danger)]/10 text-[var(--color-danger)]',
};

export function StatsCard({ title, value, icon: Icon, tone = 'default', subtitle }: StatsCardProps) {
  return (
    <div className="bg-[var(--color-card)] border border-[var(--color-border)] rounded-xl p-5 transition-colors duration-200 hover:border-[var(--color-border-soft)] hover:bg-[var(--color-card-hover)]">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium text-[var(--color-text-secondary)] uppercase tracking-wide">{title}</p>
          <p className={`mt-2 text-2xl font-semibold ${TONE_VALUE[tone]}`}>{value}</p>
          {subtitle && <p className="mt-1 text-xs text-[var(--color-text-muted)]">{subtitle}</p>}
        </div>
        <div className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${ICON_BG[tone]}`}>
          <Icon size={18} strokeWidth={2} />
        </div>
      </div>
    </div>
  );
}
