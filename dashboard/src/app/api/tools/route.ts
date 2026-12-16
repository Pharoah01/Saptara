import { NextResponse } from 'next/server';

const ORCHESTRATOR_URL = process.env.ORCHESTRATOR_URL || 'http://localhost:8000';
const API_KEY = process.env.API_KEY || '';

export async function GET() {
  try {
    const resp = await fetch(`${ORCHESTRATOR_URL}/tools`, {
      headers: { 'X-API-Key': API_KEY },
      cache: 'no-store',
    });
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.status });
  } catch (error) {
    return NextResponse.json(
      { tools: {}, error: 'Cannot connect to orchestrator' },
      { status: 503 }
    );
  }
}
