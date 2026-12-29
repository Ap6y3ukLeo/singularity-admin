import { verifySessionCookie } from './_auth.js';

const ALLOWED_GET = ['/api/overview', '/api/posts', '/api/reviews', '/api/sources', '/api/logs'];
const ALLOWED_POST = ['/api/sources/channels', '/api/sources/rss', '/api/service/restart'];
const REVIEW_SKIP_RE = /^\/api\/reviews\/\d+\/skip$/;

export default async function handler(req, res) {
  if (!verifySessionCookie(req.headers.cookie || '')) {
    return res.status(401).json({ error: 'Требуется вход в админку.' });
  }

  const baseUrl = (process.env.VPS_API_URL || '').replace(/\/+$/, '');
  const apiToken = (process.env.VPS_API_TOKEN || '').trim();
  if (!baseUrl || !apiToken) {
    return res.status(503).json({ error: 'VPS_API_URL или VPS_API_TOKEN не настроены на Vercel.' });
  }

  const rawPath = String(req.query.path || '').trim();
  const [cleanPath, extraQuery] = rawPath.split('?', 2);

  const method = req.method || 'GET';
  const isAllowed =
    (method === 'GET' && ALLOWED_GET.includes(cleanPath)) ||
    (method === 'POST' && (ALLOWED_POST.includes(cleanPath) || REVIEW_SKIP_RE.test(cleanPath)));

  if (!isAllowed) {
    return res.status(403).json({ error: 'Путь не разрешён.' });
  }

  // Forward extra query parameters (status, q, limit, lines)
  const params = new URLSearchParams(extraQuery || '');
  for (const [k, v] of Object.entries(req.query || {})) {
    if (k === 'path') continue;
    if (Array.isArray(v)) {
      for (const item of v) params.append(k, String(item));
    } else if (v !== undefined) {
      params.set(k, String(v));
    }
  }
  const qs = params.toString();
  const targetUrl = `${baseUrl}${cleanPath}${qs ? '?' + qs : ''}`;

  try {
    const fetchOpts = {
      method,
      headers: {
        Authorization: `Bearer ${apiToken}`,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(12000),
    };

    if (method === 'POST') {
      fetchOpts.headers['Content-Type'] = 'application/json';
      fetchOpts.body = typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    }

    const upstream = await fetch(targetUrl, fetchOpts);
    const text = await upstream.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: text || `Upstream HTTP ${upstream.status}` };
    }
    return res.status(upstream.status).json(parsed);
  } catch (err) {
    return res.status(502).json({
      error: `Не удалось подключиться к VPS API: ${err?.message || String(err)}`,
    });
  }
}
