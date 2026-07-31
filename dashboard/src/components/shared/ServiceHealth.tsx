'use client';

import { ServiceHealth as ServiceHealthType } from '@/lib/types';

interface ServiceHealthDotProps {
  name: string;
  health: ServiceHealthType | null;
}

export function ServiceHealthDot({ name, health }: ServiceHealthDotProps) {
  const status = health?.status || 'unreachable';
  const dotColor = status === 'healthy' ? 'bg-[var(--color-success)]' :
                   status === 'unhealthy' ? 'bg-[var(--color-danger)]' : 'bg-[var(--color-text-muted)]';

  return (
    <div className="flex items-center gap-2">
      <span className="relative flex items-center justify-center w-3 h-3">
        <span className={`inline-flex w-2.5 h-2.5 rounded-full ${dotColor}`} />
        {status === 'healthy' && (
          <span className={`absolute inset-0 w-2.5 h-2.5 rounded-full ${dotColor} animate-ping opacity-30`} />
        )}
      </span>
      <span className="text-sm text-[var(--color-text-secondary)]">{name}</span>
      {health?.response_time != null && (
        <span className="data-mono text-xs text-[var(--color-text-muted)]">{(health.response_time * 1000).toFixed(0)}ms</span>
      )}
    </div>
  );
}
