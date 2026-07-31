import { NextResponse } from 'next/server';

const ORCHESTRATOR_URL = process.env.ORCHESTRATOR_URL || 'http://localhost:8000';

export async function GET() {
  try {
    const resp = await fetch(`${ORCHESTRATOR_URL}/health`, { cache: 'no-store' });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch (error) {
    return NextResponse.json(
      { status: 'unreachable', error: 'Cannot connect to orchestrator' },
      { status: 503 }
    );
  }
}
