/**
 * Vercel Serverless Feedback Submission Endpoint
 * Reads credentials strictly from Vercel Environment Variables:
 *   - WEB3FORMS_ACCESS_KEY  (or WEB3FORMS_KEY) — emails feedback alerts to owner
 *   - RESEND_API_KEY        (optional; fallback owner email alert)
 *   - OWNER_ALERT_EMAIL     (optional; owner alert destination when using Resend)
 *   - SENDER_EMAIL          (optional)
 *   - SENDER_NAME           (optional; defaults to "DPD AI Resume Studio")
 *   - FEEDBACK_WEBHOOK_URL  (optional; https:// Google Apps Script / sheet logger)
 */

const FEEDBACK_WINDOW_MS = 10 * 60 * 1000;
const MAX_FEEDBACK_PER_IP = 10;
const feedbackRateStore = new Map();

function getEnv(names) {
    for (const n of names) {
        if (process.env[n] && String(process.env[n]).trim()) {
            return String(process.env[n]).trim();
        }
    }
    return '';
}

function getClientIp(req) {
    const xff = (req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '';
    if (xff) return String(xff).split(',')[0].trim();
    return (req.socket && req.socket.remoteAddress) ? String(req.socket.remoteAddress) : 'unknown';
}

function isRateLimited(ip) {
    const now = Date.now();
    if (feedbackRateStore.size > 500) {
        for (const [k, v] of feedbackRateStore.entries()) {
            if (!v || now - v.windowStart > FEEDBACK_WINDOW_MS) feedbackRateStore.delete(k);
        }
    }
    const rec = feedbackRateStore.get(ip);
    if (!rec || now - rec.windowStart > FEEDBACK_WINDOW_MS) {
        feedbackRateStore.set(ip, { count: 1, windowStart: now });
        return false;
    }
    if (rec.count >= MAX_FEEDBACK_PER_IP) return true;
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
        return res.status(403).json({ success: false, message: 'Forbidden origin' });
    }
    if (reqOrigin) {
        res.setHeader('Access-Control-Allow-Origin', reqOrigin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }

    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') return res.status(405).json({ success: false, message: 'Method not allowed' });

    const clientIp = getClientIp(req);
    if (isRateLimited(clientIp)) {
        return res.status(429).json({ success: false, message: 'Too many feedback submissions. Please try again later.' });
    }

    let body = req.body;
    if (typeof body === 'string') {
        try { body = JSON.parse(body); } catch (e) { body = {}; }
    }
    body = body || {};

    const rawRating = parseInt(body.rating, 10);
    const rating = (!isNaN(rawRating) && rawRating >= 1 && rawRating <= 5) ? rawRating : 5;
    const source = String(body.source || '').trim().slice(0, 80);
    const text = String(body.text || '').trim().slice(0, 2000);
    const userName = String(body.userName || 'Anonymous User').trim().slice(0, 120);
    const userEmail = String(body.userEmail || 'No Email Provided').trim().slice(0, 160);

    if (!source && !text) {
        return res.status(400).json({ success: false, message: 'Please provide feedback text or source.' });
    }

    const tasks = [];
    const results = { ownerNotified: false, webhookLogged: false };

    const web3Key = getEnv(['WEB3FORMS_ACCESS_KEY', 'WEB3FORMS_KEY', 'NEXT_PUBLIC_WEB3FORMS_KEY']);
    if (web3Key) {
        tasks.push((async () => {
            try {
                const r = await fetch('https://api.web3forms.com/submit', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                    body: JSON.stringify({
                        access_key: web3Key,
                        subject: `DPD Resume Feedback (${rating}/5 ⭐) from ${userName}`,
                        from_name: 'DPD AI Resume Feedback',
                        rating: `${rating}/5`,
                        source: source || 'Not specified',
                        feedback: text || 'No written comment',
                        user_name: userName,
                        user_email: userEmail
                    })
                });
                if (r.ok) results.ownerNotified = true;
            } catch (e) {
                console.warn('Web3Forms feedback error:', e);
            }
        })());
    }

    const resendKey = getEnv(['RESEND_API_KEY']);
    const ownerAlertEmail = getEnv(['OWNER_ALERT_EMAIL']);
    const senderEmail = getEnv(['SENDER_EMAIL', 'OWNER_ALERT_EMAIL']) || 'onboarding@resend.dev';
    const senderName = getEnv(['SENDER_NAME']) || 'DPD AI Resume Studio';
    if (!web3Key && ownerAlertEmail && resendKey) {
        tasks.push((async () => {
            try {
                const r = await fetch('https://api.resend.com/emails', {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${resendKey}`, 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        from: `${senderName} <${senderEmail}>`,
                        to: [ownerAlertEmail],
                        subject: `DPD Resume Feedback (${rating}/5 ⭐) from ${userName}`,
                        text: `Rating: ${rating}/5\nSource: ${source}\nUser: ${userName} (${userEmail})\n\nFeedback:\n${text}`
                    })
                });
                if (r.ok) results.ownerNotified = true;
            } catch (e) {}
        })());
    }

    const webhookUrl = getEnv(['FEEDBACK_WEBHOOK_URL']);
    if (webhookUrl && webhookUrl.startsWith('https://')) {
        tasks.push((async () => {
            try {
                const r = await fetch(webhookUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        rating,
                        source,
                        text,
                        userName,
                        userEmail,
                        timestamp: new Date().toISOString()
                    })
                });
                if (r.ok) results.webhookLogged = true;
            } catch (e) {
                console.warn('Feedback webhook error:', e);
            }
        })());
    }

    await Promise.allSettled(tasks);
    return res.status(200).json({ success: true, ...results });
};
