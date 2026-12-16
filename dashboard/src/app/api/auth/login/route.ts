import crypto from 'crypto';
import { NextRequest, NextResponse } from 'next/server';
import { checkRateLimit } from '@/lib/security';

const SESSION_COOKIE = 'saptara_session';

export async function POST(req: NextRequest) {
  const clientIp = req.headers.get('x-forwarded-for') || 'local';
  if (!checkRateLimit(`login:${clientIp}`)) {
    return NextResponse.json({ error: 'Too many login attempts' }, { status: 429 });
  }

  const configured = process.env.DASHBOARD_PASSWORD;
  if (!configured) {
    return NextResponse.json({ authenticated: true, authEnabled: false });
  }

  try {
    const body = await req.json();
    const submitted = String(body?.password || '');
    const a = Buffer.from(submitted, 'utf8');
    const b = Buffer.from(configured, 'utf8');
    const match = a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!match) {
      return NextResponse.json({ error: 'Invalid credentials' }, { status: 401 });
    }

    const secret = process.env.DASHBOARD_SESSION_SECRET || configured;
    const exp = String(Date.now() + 12 * 60 * 60 * 1000);
    const sig = crypto.createHmac('sha256', secret).update(exp).digest('hex');
    const res = NextResponse.json({ authenticated: true });
    res.cookies.set(SESSION_COOKIE, `${exp}.${sig}`, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production' && req.nextUrl.protocol === 'https:',
      path: '/',
      maxAge: 12 * 60 * 60,
    });
    return res;
  } catch {
    return NextResponse.json({ error: 'Malformed request' }, { status: 400 });
  }
}
