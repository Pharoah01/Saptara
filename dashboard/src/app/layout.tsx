import type { Metadata } from 'next';
import { headers } from 'next/headers';
import './globals.css';
import { Sidebar } from '@/components/layout/Sidebar';
import { Providers } from './providers';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'SAPTARA v2.0.0 · VAPT Security Console',
  description: 'Automated Web Application Vulnerability Assessment & Penetration Testing Framework',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  headers().get('x-nonce');
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen bg-[var(--color-bg)]">
        <Providers>
          <Sidebar />
          <main className="flex-1 md:ml-[240px] pt-20 md:pt-8 px-4 sm:px-6 md:px-8 pb-10 overflow-auto ops-grid-bg min-h-screen">
            <div className="max-w-6xl mx-auto">
              {children}
            </div>
          </main>
        </Providers>
      </body>
    </html>
  );
}
