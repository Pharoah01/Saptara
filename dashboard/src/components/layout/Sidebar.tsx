'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import {
  LayoutDashboard, Crosshair, History, Target, Settings, Shield, Menu, X, LogOut, Lock,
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
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [authEnabled, setAuthEnabled] = useState(false);

  useEffect(() => {
    fetch('/api/auth/status')
      .then((r) => r.json())
      .then((d) => setAuthEnabled(Boolean(d.authEnabled)))
      .catch(() => {});
  }, []);

  if (pathname === '/login') {
    return null;
  }

  const handleLogout = async () => {
    await fetch('/api/auth/logout', { method: 'POST' });
    router.push('/login');
    router.refresh();
  };

  const navContent = (
    <>
      <div className="h-16 flex items-center justify-between px-4 border-b border-[var(--color-border)] shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-[var(--color-accent)]/15 border border-[var(--color-accent)]/30 flex items-center justify-center shrink-0">
            <Shield size={17} className="text-[var(--color-accent)]" />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-bold tracking-wide leading-tight truncate">SAPTARA</p>
            <p className="text-[10px] text-[var(--color-text-muted)] leading-tight">VAPT Security Suite</p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setOpen(false)}
          className="md:hidden p-1 text-[var(--color-text-muted)] hover:text-[var(--color-text)]"
          aria-label="Close menu"
        >
          <X size={18} />
        </button>
      </div>

      <nav className="flex-1 py-4 px-2.5 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
          const isActive = href === '/' ? pathname === '/' : pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              onClick={() => setOpen(false)}
              aria-current={isActive ? 'page' : undefined}
              className={`group relative w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-150 ${
                isActive
                  ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)] shadow-sm'
                  : 'text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-text)]'
              }`}
            >
              {isActive && (
                <span className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-[var(--color-accent)]" />
              )}
              <Icon size={17} strokeWidth={2} className="shrink-0" />
              <span className="truncate">{label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="p-3 border-t border-[var(--color-border)] space-y-2 shrink-0">
        {authEnabled && (
          <button
            type="button"
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-1.5 rounded-lg text-xs text-[var(--color-text-secondary)] hover:bg-white/5 hover:text-[var(--color-danger)] border border-[var(--color-border)] transition-colors"
          >
            <LogOut size={13} /> Sign Out
          </button>
        )}
        <div className="flex items-center justify-between px-1 text-[10px] text-[var(--color-text-muted)]">
          <span className="data-mono">v2.0.0</span>
          <span className="flex items-center gap-1 text-[var(--color-success)]">
            <Lock size={10} /> Hardened
          </span>
        </div>
      </div>
    </>
  );

  return (
    <>
      <header className="md:hidden fixed top-0 left-0 right-0 h-14 bg-[var(--color-bg-elevated)]/95 backdrop-blur border-b border-[var(--color-border)] flex items-center justify-between px-4 z-40">
        <div className="flex items-center gap-2">
          <Shield size={18} className="text-[var(--color-accent)]" />
          <span className="text-sm font-bold tracking-wide">SAPTARA</span>
          <span className="text-[10px] data-mono text-[var(--color-text-muted)]">v2.0.0</span>
        </div>
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="p-1.5 rounded-lg border border-[var(--color-border)] text-[var(--color-text-secondary)]"
          aria-label="Open menu"
        >
          <Menu size={18} />
        </button>
      </header>

      {open && (
        <div
          className="md:hidden fixed inset-0 bg-black/60 z-40"
          onClick={() => setOpen(false)}
        />
      )}

      <aside
        className={`h-screen fixed top-0 left-0 w-[240px] flex flex-col border-r border-[var(--color-border)] bg-[var(--color-bg-elevated)] z-50 transition-transform duration-200 ${
          open ? 'translate-x-0' : '-translate-x-full md:translate-x-0'
        }`}
      >
        {navContent}
      </aside>
    </>
  );
}
