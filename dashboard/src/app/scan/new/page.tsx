'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { startScan } from '@/lib/api';
import { ALL_CATEGORIES, CATEGORY_LABELS, Intensity, ScanMode } from '@/lib/types';

export default function NewScanPage() {
  const router = useRouter();
  const [target, setTarget] = useState('');
  const [intensity, setIntensity] = useState<Intensity>('medium');
  const [scanMode, setScanMode] = useState<ScanMode>('hybrid');
  const [categories, setCategories] = useState<string[]>([...ALL_CATEGORIES]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const toggleCategory = (cat: string) => {
    setCategories(prev =>
      prev.includes(cat) ? prev.filter(c => c !== cat) : [...prev, cat]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    let targetUrl = target.trim();
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      targetUrl = 'https://' + targetUrl;
    }

    try {
      const result = await startScan({
        target_url: targetUrl,
        test_categories: categories,
        intensity,
        scan_mode: scanMode,
      });
      router.push(`/scan/${result.orchestration_id}`);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to start scan');
      setLoading(false);
    }
  };

  return (
    <div className="max-w-2xl">
      <h1 className="text-lg font-semibold mb-1">New Scan</h1>
      <p className="text-sm text-[var(--color-text-muted)] mb-6">Target, intensity, categories.</p>

      <form onSubmit={handleSubmit} className="space-y-5">
        {/* Target */}
        <div>
          <label className="text-xs text-[var(--color-text-secondary)] block mb-1.5">Target URL</label>
          <input
            type="text"
            value={target}
            onChange={e => setTarget(e.target.value)}
            placeholder="https://example.com"
            required
            className="w-full bg-[var(--color-bg)] border border-[var(--color-border)] rounded-lg px-3 py-2 text-sm text-[var(--color-text)] placeholder:text-[var(--color-text-muted)] focus:outline-none focus:border-[var(--color-accent)]"
          />
        </div>

        {/* Intensity */}
        <div>
          <label className="text-xs text-[var(--color-text-secondary)] block mb-1.5">Intensity</label>
          <div className="flex gap-2">
            {(['light', 'medium', 'heavy'] as Intensity[]).map(level => (
              <button
                key={level}
                type="button"
                onClick={() => setIntensity(level)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors capitalize ${
                  intensity === level
                    ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/10 text-[var(--color-accent)]'
                    : 'border-[var(--color-border)] text-[var(--color-text-secondary)] hover:border-[var(--color-text-muted)]'
                }`}
              >
                {level}
              </button>
            ))}
          </div>
        </div>

        {/* Scan Mode */}
        <div>
          <label className="text-xs text-[var(--color-text-secondary)] block mb-1.5">Engine Mode</label>
          <div className="flex gap-2 flex-wrap">
            {([
              { id: 'hybrid', label: 'Hybrid (Tools + Engine)' },
              { id: 'tools_only', label: 'Real Tools & APIs Only' },
              { id: 'payloads_only', label: 'Built-in Probes Only' },
            ] as { id: ScanMode; label: string }[]).map(mode => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setScanMode(mode.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                  scanMode === mode.id
                    ? 'border-[var(--color-accent)] bg-[var(--color-accent)]/10 text-[var(--color-accent)]'
                    : 'border-[var(--color-border)] text-[var(--color-text-secondary)] hover:border-[var(--color-text-muted)]'
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>
        </div>

        {/* Categories */}
        <div>
          <div className="flex items-center justify-between mb-1.5">
            <label className="text-xs text-[var(--color-text-secondary)]">Categories ({categories.length}/{ALL_CATEGORIES.length})</label>
            <button type="button" onClick={() => setCategories(categories.length === ALL_CATEGORIES.length ? [] : [...ALL_CATEGORIES])} className="text-[10px] text-[var(--color-accent)]">
              {categories.length === ALL_CATEGORIES.length ? 'None' : 'All'}
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {ALL_CATEGORIES.map(cat => (
              <button
                key={cat}
                type="button"
                onClick={() => toggleCategory(cat)}
                className={`px-2 py-1 rounded text-[11px] font-medium border transition-colors ${
                  categories.includes(cat)
                    ? 'border-[var(--color-accent)]/40 bg-[var(--color-accent)]/8 text-[var(--color-accent)]'
                    : 'border-[var(--color-border)] text-[var(--color-text-muted)] hover:text-[var(--color-text-secondary)]'
                }`}
              >
                {CATEGORY_LABELS[cat] || cat}
              </button>
            ))}
          </div>
        </div>

        {error && <p className="text-xs text-[var(--color-danger)]">{error}</p>}

        <button
          type="submit"
          disabled={loading || !target.trim()}
          className="w-full py-2 rounded-lg text-sm font-medium bg-[var(--color-accent)] text-white hover:bg-[var(--color-accent-soft)] disabled:opacity-40 transition-colors"
        >
          {loading ? 'Starting...' : 'Launch Scan'}
        </button>
      </form>
    </div>
  );
}
