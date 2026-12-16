import { NextRequest, NextResponse } from 'next/server';

const SESSION_COOKIE = 'saptara_session';

const BLOCKED_BOT_RE =
  /(sqlmap|sqlninja|havij|pangolin|nikto|w3af|owasp\s*zap|burp\s*suite|acunetix|netsparker|appscan|webinspect|nmap|masscan|zgrab|metasploit|msfconsole|nessus|openvas|qualys|headlesschrome|phantomjs|libwww-perl|scrapy|httrack|webcopier|sitesnagger|python-requests|python-urllib|go-http-client|^java\/|curl\/|wget\/|axios\/)/i;

const ATTACK_SIG_RE =
  /(?:union\s+select|drop\s+table|'\s*or\s*'?\d|'--|\.\.\/\.\.|<script\b|onerror=|onload=|javascript:)/i;

const edgeBuckets = new Map<string, { count: number; resetAt: number }>();

function edgeRateAllow(key: string, maxRequests: number, windowMs = 60_000): boolean {
  const now = Date.now();
  const cur = edgeBuckets.get(key);
  if (!cur || now > cur.resetAt) {
    edgeBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (cur.count >= maxRequests) return false;
  cur.count += 1;
  return true;
}

function attachNoStore(res: NextResponse): NextResponse {
  res.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.headers.set('Pragma', 'no-cache');
  res.headers.set('X-Content-Type-Options', 'nosniff');
  res.headers.set('X-Frame-Options', 'DENY');
  res.headers.set('X-XSS-Protection', '1; mode=block');
  res.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  return res;
}

async function signValue(secret: string, value: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(value));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function verifySessionToken(secret: string, token: string): Promise<boolean> {
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [expStr, sigHex] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || Date.now() > exp) return false;
  const expected = await signValue(secret, expStr);
  if (expected.length !== sigHex.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ sigHex.charCodeAt(i);
  }
  return diff === 0;
}

export async function middleware(req: NextRequest) {
  const { pathname, search } = req.nextUrl;

  if (pathname !== '/api/health' && pathname !== '/robots.txt') {
    const ua = (req.headers.get('user-agent') || '').trim();
    if (!ua || ua === '-' || BLOCKED_BOT_RE.test(ua)) {
      return attachNoStore(
        NextResponse.json(
          { error: 'Access denied: automated scanner or bot traffic blocked' },
          { status: 403 }
        )
      );
    }

    let decoded = pathname + search;
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      return attachNoStore(
        NextResponse.json({ error: 'Access denied: malformed URL encoding' }, { status: 400 })
      );
    }
    if (ATTACK_SIG_RE.test(decoded)) {
      return attachNoStore(
        NextResponse.json(
          { error: 'Access denied: security violation detected' },
          { status: 403 }
        )
      );
    }
  }

  if (pathname.startsWith('/api/auth/')) {
    const clientIp = req.headers.get('x-forwarded-for') || req.headers.get('x-real-ip') || 'local';
    if (req.method === 'POST' && !edgeRateAllow(`edge-auth:${clientIp}`, 10)) {
      return attachNoStore(
        NextResponse.json({ error: 'Too many authentication requests (rate limit exceeded)' }, { status: 429 })
      );
    }
  }

  if (pathname.startsWith('/api/') && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const origin = req.headers.get('origin');
    const referer = req.headers.get('referer');
    const csrfToken = req.headers.get('x-csrftoken') || req.headers.get('x-xsrf-token');
    const apiKey = req.headers.get('x-api-key');
    const host = req.headers.get('host');
    if (origin && host) {
      try {
        if (new URL(origin).host !== host) {
          return attachNoStore(
            NextResponse.json({ error: 'CSRF forbidden: cross-origin mutation rejected' }, { status: 403 })
          );
        }
      } catch {
        return attachNoStore(
          NextResponse.json({ error: 'CSRF forbidden: invalid Origin header' }, { status: 403 })
        );
      }
    } else if (!pathname.startsWith('/api/auth/login') && !csrfToken && !apiKey) {
      let validReferer = false;
      if (referer && host) {
        try {
          validReferer = new URL(referer).host === host;
        } catch {
          validReferer = false;
        }
      }
      if (!validReferer) {
        return attachNoStore(
          NextResponse.json({ error: 'CSRF forbidden: missing CSRF token or Origin' }, { status: 403 })
        );
      }
    }
  }

  const dashboardPassword = process.env.DASHBOARD_PASSWORD;
  if (dashboardPassword && !pathname.startsWith('/login') && !pathname.startsWith('/api/auth/') && pathname !== '/api/health') {
    const cookieVal = req.cookies.get(SESSION_COOKIE)?.value || '';
    const secret = process.env.DASHBOARD_SESSION_SECRET || dashboardPassword;
    const valid = cookieVal ? await verifySessionToken(secret, cookieVal) : false;
    if (!valid) {
      if (pathname.startsWith('/api/')) {
        return attachNoStore(NextResponse.json({ error: 'Authentication required' }, { status: 401 }));
      }
      const loginUrl = req.nextUrl.clone();
      loginUrl.pathname = '/login';
      return NextResponse.redirect(loginUrl);
    }
  }

  return attachNoStore(NextResponse.next());
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
