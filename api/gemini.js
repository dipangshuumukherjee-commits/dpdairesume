/**
 * Vercel Serverless Google Gemini AI Proxy Endpoint (CommonJS)
 * Reads key from Vercel Environment Variable `GEMINI_API_KEY`
 * or optional user-supplied `x-gemini-key` header.
 */

const GEMINI_WINDOW_MS = 10 * 60 * 1000;
const MAX_AI_REQS_PER_IP = 60;
const aiRateStore = new Map();

function getClientIp(req) {
    const xff = (req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '';
    if (xff) return String(xff).split(',')[0].trim();
    return (req.socket && req.socket.remoteAddress) ? String(req.socket.remoteAddress) : 'unknown';
}

function isRateLimited(ip) {
    const now = Date.now();
    if (aiRateStore.size > 500) {
        for (const [k, v] of aiRateStore.entries()) {
            if (!v || now - v.windowStart > GEMINI_WINDOW_MS) aiRateStore.delete(k);
        }
    }
    const rec = aiRateStore.get(ip);
    if (!rec || now - rec.windowStart > GEMINI_WINDOW_MS) {
        aiRateStore.set(ip, { count: 1, windowStart: now });
        return false;
    }
    if (rec.count >= MAX_AI_REQS_PER_IP) return true;
    rec.count += 1;
    return false;
}

function isAllowedOrigin(origin) {
    if (!origin) return true;
    try {
        const h = new URL(origin).hostname.toLowerCase();
        return h === 'dpdai-resume.vercel.app' || h.endsWith('.vercel.app') || h === 'localhost' || h === '127.0.0.1';
    } catch (e) {
        return false;
    }
}

module.exports = async function handler(req, res) {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store, max-age=0');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');

    const reqOrigin = (req.headers && req.headers.origin) ? String(req.headers.origin) : '';
    if (!isAllowedOrigin(reqOrigin)) {
        return res.status(403).json({ error: 'Forbidden origin' });
    }
    if (reqOrigin) {
        res.setHeader('Access-Control-Allow-Origin', reqOrigin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-gemini-key');
    }

    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

    if (isRateLimited(getClientIp(req))) {
        return res.status(429).json({ error: 'Too many AI requests. Please wait a few minutes.' });
    }

    const customHeaderKey = (req.headers && req.headers['x-gemini-key']) ? String(req.headers['x-gemini-key']).trim() : '';
    const envKey = String(process.env.GEMINI_API_KEY || process.env.GOOGLE_GEMINI_API_KEY || '').trim();
    const apiKey = customHeaderKey || envKey;

    if (!apiKey) {
        return res.status(503).json({
            error: {
                code: 'API_KEY_MISSING',
                message: 'GEMINI_API_KEY is not configured in Vercel Environment Variables.'
            }
        });
    }

    let body = req.body;
    if (typeof body === 'string') {
        try { body = JSON.parse(body); } catch (e) { body = {}; }
    }
    body = body || {};

    if (!Array.isArray(body.contents) || body.contents.length === 0) {
        return res.status(400).json({ error: 'Invalid prompt payload.' });
    }

    const payload = { contents: body.contents };
    if (body.generationConfig && typeof body.generationConfig === 'object') {
        payload.generationConfig = body.generationConfig;
    }

    const models = ['gemini-2.5-flash', 'gemini-2.0-flash'];
    let lastError = null;

    for (const model of models) {
        try {
            const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
            const r = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await r.json();
            if (r.ok && data && !data.error) {
                return res.status(200).json(data);
            }
            lastError = data;
            // Only fall back to next model if model-level error; bad API key should stop immediately
            if (r.status === 400 || r.status === 401 || r.status === 403) {
                return res.status(r.status).json(data);
            }
        } catch (err) {
            lastError = { error: err.message || 'Upstream network error' };
        }
    }

    return res.status(502).json(lastError || { error: 'AI service temporarily unavailable' });
};
