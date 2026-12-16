import { NextRequest, NextResponse } from 'next/server';

const ORCHESTRATOR_URL = process.env.ORCHESTRATOR_URL || 'http://localhost:8000';
const API_KEY = process.env.API_KEY || '';

export async function GET(req: NextRequest, { params }: { params: { id: string } }) {
  const format = req.nextUrl.searchParams.get('format') || 'html';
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
    return new NextResponse(body, {
      status: resp.status,
      headers: {
        'Content-Type': contentType,
        'Content-Disposition': `attachment; filename="saptara-vapt-${params.id.slice(0, 8)}.${format === 'markdown' ? 'md' : format === 'sarif' ? 'sarif.json' : format}"`,
      },
    });
  } catch (error) {
    return NextResponse.json({ error: 'Failed to export VAPT report' }, { status: 500 });
  }
}
