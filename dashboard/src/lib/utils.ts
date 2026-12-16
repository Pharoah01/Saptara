import { type ClassValue, clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { Severity, TestStatus } from './types';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function severityColor(severity: Severity | null | undefined): string {
  switch (severity) {
    case 'critical': return 'text-critical';
    case 'high': return 'text-high';
    case 'medium': return 'text-medium';
    case 'low': return 'text-low';
    default: return 'text-slate-500';
  }
}

export function severityBg(severity: Severity | null | undefined): string {
  switch (severity) {
    case 'critical': return 'bg-critical/10 border-critical/30';
    case 'high': return 'bg-high/10 border-high/30';
    case 'medium': return 'bg-medium/10 border-medium/30';
    case 'low': return 'bg-low/10 border-low/30';
    default: return 'bg-slate-500/10 border-slate-500/30';
  }
}

export function statusColor(status: TestStatus): string {
  switch (status) {
    case 'vulnerable': return 'text-critical';
    case 'passed': return 'text-low';
    case 'blocked': return 'text-blocked';
    case 'failed': return 'text-high';
    case 'error': return 'text-medium';
    default: return 'text-slate-500';
  }
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const secs = Math.floor(seconds % 60);
  return `${mins}m ${secs}s`;
}

export function formatDate(dateStr: string | null | undefined): string {
  if (!dateStr) return '—';
  const date = new Date(dateStr);
  return date.toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
}

export function truncate(str: string, len: number): string {
  if (str.length <= len) return str;
  return str.slice(0, len) + '…';
}

export function extractDomain(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}
