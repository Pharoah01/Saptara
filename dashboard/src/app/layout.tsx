import type { Metadata } from 'next';
import './globals.css';
import { Sidebar } from '@/components/layout/Sidebar';
import { Providers } from './providers';

export const metadata: Metadata = {
  title: 'SAPTARA Dashboard',
  description: 'Automated Web Application Vulnerability Assessment Framework',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen">
        <Providers>
          <Sidebar />
          <main className="flex-1 ml-[240px] p-8 overflow-auto ops-grid-bg">
            {children}
          </main>
        </Providers>
      </body>
    </html>
  );
}
