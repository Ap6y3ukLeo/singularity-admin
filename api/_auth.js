import crypto from 'node:crypto';

const COOKIE_NAME = 'singularity_session';
const MAX_AGE_SEC = 60 * 60 * 24 * 14; // 14 days

function getSecret() {
  return process.env.SESSION_SECRET || process.env.VPS_API_TOKEN || 'fallback-secret';
}

export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function signSessionToken() {
  const exp = Math.floor(Date.now() / 1000) + MAX_AGE_SEC;
  const payload = `admin.${exp}`;
  const sig = crypto.createHmac('sha256', getSecret()).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

export function verifySessionCookie(cookieHeader) {
  if (!cookieHeader) return false;
  const parts = cookieHeader.split(';');
  let raw = '';
  for (const part of parts) {
    const [k, ...rest] = part.trim().split('=');
    if (k === COOKIE_NAME) {
      raw = decodeURIComponent(rest.join('='));
      break;
    }
  }
  if (!raw) return false;
  const segs = raw.split('.');
  if (segs.length !== 3) return false;
  const [role, expStr, sig] = segs;
  const exp = Number(expStr);
  if (role !== 'admin' || !Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
    return false;
  }
  const expected = crypto.createHmac('sha256', getSecret()).update(`${role}.${expStr}`).digest('hex');
  return safeEqual(sig, expected);
}

export function makeSetCookie(token) {
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE_SEC}`;
}

export function makeClearCookie() {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}
