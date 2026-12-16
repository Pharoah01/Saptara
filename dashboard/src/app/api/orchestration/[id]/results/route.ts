import { NextRequest, NextResponse } from 'next/server';
import { isValidUuid } from '@/lib/security';

const ORCHESTRATOR_URL = process.env.ORCHESTRATOR_URL || 'http://localhost:8000';
const API_KEY = process.env.API_KEY || '';

export async function GET(req: NextRequest, { params }: { params: { id: string } }) {
  if (!isValidUuid(params.id)) {
    return NextResponse.json({ error: 'Invalid orchestration ID' }, { status: 400 });
  }
  try {
    const resp = await fetch(`${ORCHESTRATOR_URL}/orchestration/${params.id}/results`, {
      headers: { 'X-API-Key': API_KEY },
      cache: 'no-store',
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch {
    return NextResponse.json({ error: 'Failed to fetch results' }, { status: 500 });
  }
}

export async function DELETE(req: NextRequest, { params }: { params: { id: string } }) {
  if (!isValidUuid(params.id)) {
    return NextResponse.json({ error: 'Invalid orchestration ID' }, { status: 400 });
  }
  try {
    const resp = await fetch(`${ORCHESTRATOR_URL}/orchestration/${params.id}`, {
      method: 'DELETE',
      headers: { 'X-API-Key': API_KEY },
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch {
    return NextResponse.json({ error: 'Failed to cancel' }, { status: 500 });
  }
}
