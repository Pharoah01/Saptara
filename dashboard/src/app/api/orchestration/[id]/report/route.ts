import { NextRequest, NextResponse } from 'next/server';
import { isValidUuid } from '@/lib/security';

const ORCHESTRATOR_URL = process.env.ORCHESTRATOR_URL || 'http://localhost:8000';
const API_KEY = process.env.API_KEY || '';
const ALLOWED_FORMATS = new Set(['html', 'markdown', 'sarif', 'json']);

export async function GET(req: NextRequest, { params }: { params: { id: string } }) {
  if (!isValidUuid(params.id)) {
    return NextResponse.json({ error: 'Invalid orchestration ID' }, { status: 400 });
  }
  const format = req.nextUrl.searchParams.get('format') || 'html';
  if (!ALLOWED_FORMATS.has(format)) {
    return NextResponse.json({ error: 'Invalid report format' }, { status: 400 });
  }
  try {
    const resp = await fetch(
      `${ORCHESTRATOR_URL}/orchestration/${params.id}/report?format=${encodeURIComponent(format)}`,
      {
        headers: { 'X-API-Key': API_KEY },
        cache: 'no-store',
      }
    );
    const body = await resp.text();
    const contentType = resp.headers.get('content-type') || 'text/plain';
    const safeType = format === 'html' ? 'text/html; charset=utf-8' : contentType;
    return new NextResponse(body, {
      status: resp.status,
      headers: {
        'Content-Type': safeType,
        'Content-Disposition': `attachment; filename="saptara-vapt-${params.id.slice(0, 8)}.${format === 'markdown' ? 'md' : format === 'sarif' ? 'sarif.json' : format}"`,
      },
    });
  } catch {
    return NextResponse.json({ error: 'Failed to export VAPT report' }, { status: 500 });
  }
}
