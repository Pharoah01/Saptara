import { NextRequest, NextResponse } from 'next/server';
import { checkRateLimit, isValidHttpUrl } from '@/lib/security';

const ORCHESTRATOR_URL = process.env.ORCHESTRATOR_URL || 'http://localhost:8000';
const API_KEY = process.env.API_KEY || '';

export async function POST(req: NextRequest) {
  const clientIp = req.headers.get('x-forwarded-for') || 'local';
  if (!checkRateLimit(`orchestrate:${clientIp}`)) {
    return NextResponse.json({ detail: 'Rate limit exceeded' }, { status: 429 });
  }

  try {
    const body = await req.json();
    const targetUrl = String(body?.config?.target_url || '');
    if (!isValidHttpUrl(targetUrl)) {
      return NextResponse.json({ detail: 'Invalid target_url: must be http:// or https://' }, { status: 400 });
    }

    const resp = await fetch(`${ORCHESTRATOR_URL}/orchestrate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': API_KEY,
      },
      body: JSON.stringify(body),
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch {
    return NextResponse.json({ error: 'Failed to start scan' }, { status: 500 });
  }
}
