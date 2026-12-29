import { makeClearCookie, makeSetCookie, safeEqual, signSessionToken, verifySessionCookie } from './_auth.js';

export default async function handler(req, res) {
  if (req.method === 'GET') {
    const authenticated = verifySessionCookie(req.headers.cookie || '');
    return res.status(200).json({ authenticated });
  }

  if (req.method === 'DELETE') {
    res.setHeader('Set-Cookie', makeClearCookie());
    return res.status(200).json({ ok: true });
  }

  if (req.method === 'POST') {
    const expected = (process.env.ADMIN_PASSWORD || '').trim();
    if (!expected) {
      return res.status(503).json({ error: 'ADMIN_PASSWORD не задан на Vercel.' });
    }
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const password = String(body.password || '').trim();
    if (!safeEqual(password, expected)) {
      return res.status(401).json({ error: 'Неверный пароль.' });
    }
    res.setHeader('Set-Cookie', makeSetCookie(signSessionToken()));
    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: 'Method not allowed' });
}
