'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  LayoutDashboard, Crosshair, History, Target, Settings, Shield,
} from 'lucide-react';

const NAV_ITEMS = [
  { href: '/', label: 'Dashboard', icon: LayoutDashboard },
  { href: '/scan/new', label: 'New Scan', icon: Crosshair },
  { href: '/history', label: 'Scan History', icon: History },
  { href: '/targets', label: 'Targets', icon: Target },
  { href: '/settings', label: 'Settings', icon: Settings },
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="h-screen fixed top-0 left-0 w-[240px] flex flex-col border-r border-[var(--color-border)] bg-[var(--color-bg-elevated)] z-50">
      {/* Logo */}
      <div className="h-16 flex items-center gap-2.5 px-4 border-b border-[var(--color-border)] shrink-0">
        <div className="w-8 h-8 rounded-lg bg-[var(--color-accent)]/15 flex items-center justify-center shrink-0">
          <Shield size={18} className="text-[var(--color-accent)]" />
        </div>
        <div className="min-w-0">
          <p className="text-sm font-bold leading-tight truncate">SAPTARA</p>
          <p className="text-[10px] text-[var(--color-text-muted)] leading-tight">Vulnerability Assessment</p>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
          const isActive = href === '/' ? pathname === '/' : pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              className={`group relative w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors duration-150 ${
                isActive
                  ? 'bg-[var(--color-accent)]/12 text-[var(--color-accent)]'
                  : 'text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)]'
              }`}
            >
              {isActive && (
                <span className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-full bg-[var(--color-accent)]" />
              )}
              <Icon size={18} strokeWidth={2} className="shrink-0" />
              <span className="truncate">{label}</span>
            </Link>
          );
        })}
      </nav>

      {/* Footer */}
      <div className="h-12 flex items-center justify-center border-t border-[var(--color-border)] text-[10px] text-[var(--color-text-muted)] shrink-0">
        v1.0.0 · Seven relics. One system.
      </div>
    </aside>
  );
}
