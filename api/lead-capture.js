/**
 * Vercel Serverless Lead Capture & Free Auto-Follow-Up Endpoint
 * Reads all keys strictly from Vercel Environment Variables:
 *   - WEB3FORMS_ACCESS_KEY  (or WEB3FORMS_KEY) — keeps your owner lead email alerts working
 *   - BREVO_API_KEY         (optional; 300 FREE auto-reply emails/day via Brevo)
 *   - RESEND_API_KEY        (optional; 3,000 FREE auto-reply emails/month via Resend)
 *   - SENDER_EMAIL          (optional; verified sender email for Brevo/Resend auto-reply)
 *   - SENDER_NAME           (optional; defaults to "DPD AI Resume Studio")
 *   - OWNER_ALERT_EMAIL     (optional; fallback owner notification if Web3Forms is not set)
 *   - LEAD_WEBHOOK_URL      (optional; free Google Apps Script / Make.com Google Sheet logger)
 */

function getEnv(names) {
    for (const n of names) {
        if (process.env[n] && String(process.env[n]).trim()) {
            return String(process.env[n]).trim();
        }
    }
    return '';
}

function escHtml(str) {
    return String(str || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function buildChecklistEmailHtml(name, role) {
    const safeName = escHtml(name && name !== 'Anonymous' && name !== 'Cover Visitor' ? name : 'Job Seeker');
    const safeRole = escHtml(role || 'your target role');

    return `
<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#070D09;font-family:Arial,Helvetica,sans-serif;color:#EDE8DE;">
  <div style="max-width:600px;margin:24px auto;background:#0A140E;border:1px solid #DFB76C;border-radius:16px;padding:28px;">
    <div style="text-align:center;margin-bottom:20px;">
      <span style="display:inline-block;background:#112219;border:1px solid #DFB76C;color:#DFB76C;font-size:11px;font-weight:bold;padding:4px 12px;border-radius:999px;letter-spacing:1px;">DPD AI RESUME • FREE ATS CHECKLIST</span>
      <h1 style="color:#ffffff;font-size:22px;margin:14px 0 6px;">Hi ${safeName}, Your ATS Resume Kit Is Ready!</h1>
      <p style="color:#C2D1C7;font-size:13px;margin:0;">Tailored for <strong style="color:#DFB76C;">${safeRole}</strong></p>
    </div>

    <div style="background:#112219;border:1px solid #183124;border-radius:12px;padding:18px;margin-bottom:20px;">
      <h2 style="color:#DFB76C;font-size:14px;margin:0 0 10px;">10-Point Checklist to Pass Workday, Taleo &amp; Naukri ATS:</h2>
      <ul style="margin:0;padding-left:18px;color:#DEE7E1;font-size:13px;line-height:1.65;">
        <li><strong>No skill rating bars or icons:</strong> ATS bots cannot read visual progress bars — list skills as pure text.</li>
        <li><strong>Quantify your bullets:</strong> Start every bullet with a power verb (<em>Spearheaded, Automated, Reduced</em>) + a number or %.</li>
        <li><strong>Match Job Description keywords:</strong> Mirror exact tool &amp; skill phrases from the posting you apply to.</li>
        <li><strong>Country rules matter:</strong> Hide photo/DOB/marital status for <strong>USA &amp; UK</strong>; include visa status for <strong>Dubai</strong>; degree/notice details for <strong>India</strong>.</li>
        <li><strong>Clean typography &amp; margins:</strong> Standard fonts + zero headers/footers in PDF export.</li>
      </ul>
    </div>

    <div style="text-align:center;margin:24px 0;">
      <a href="https://dpdai-resume.vercel.app/" style="display:inline-block;background:#DFB76C;color:#070D09;font-weight:bold;font-size:14px;text-decoration:none;padding:14px 28px;border-radius:12px;">Open My Resume Studio &amp; Check ATS Score Free &rarr;</a>
      <p style="color:#8FA897;font-size:11px;margin-top:12px;">Need clean watermark-free PDF &amp; Word (.doc) exports? Unlock Weekly Pass (&#8377;39) or Monthly Pass (&#8377;99) anytime.</p>
    </div>

    <div style="border-top:1px solid #183124;padding-top:14px;text-align:center;color:#8FA897;font-size:11px;">
      DPD AI Resume Builder &bull; <a href="https://dpdai-resume.vercel.app/manual.html" style="color:#DFB76C;">User Manual</a>
    </div>
  </div>
</body>
</html>`;
}

const LEAD_WINDOW_MS = 10 * 60 * 1000;
const MAX_LEADS_PER_IP = 10;
const leadRateStore = new Map();

function getClientIp(req) {
    const xff = (req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '';
    if (xff) return String(xff).split(',')[0].trim();
    return (req.socket && req.socket.remoteAddress) ? String(req.socket.remoteAddress) : 'unknown';
}

function checkAndTrackLeadLimit(ip) {
    const now = Date.now();
    if (leadRateStore.size > 500) {
        for (const [k, v] of leadRateStore.entries()) {
            if (!v || now - v.windowStart > LEAD_WINDOW_MS) leadRateStore.delete(k);
        }
    }
    const rec = leadRateStore.get(ip);
    if (!rec || now - rec.windowStart > LEAD_WINDOW_MS) {
        leadRateStore.set(ip, { count: 1, windowStart: now });
        return false;
    }
    if (rec.count >= MAX_LEADS_PER_IP) return true;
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
    if (checkAndTrackLeadLimit(clientIp)) {
        return res.status(429).json({ success: false, message: 'Too many submissions. Please try again later.' });
    }

    let body = req.body;
    if (typeof body === 'string') {
        try { body = JSON.parse(body); } catch (e) { body = {}; }
    }
    body = body || {};

    const name = String(body.name || 'Job Seeker').trim().slice(0, 120);
    const contact = String(body.contact || '').trim().slice(0, 160);
    const role = String(body.role || 'Job Seeker').trim().slice(0, 140);
    const score = String(body.score || 'N/A').trim().slice(0, 40);

    const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact);
    const phoneDigits = contact.replace(/\D/g, '');
    if (!contact || (!isEmail && phoneDigits.length < 7)) {
        return res.status(400).json({ success: false, message: 'A valid Email or phone number is required.' });
    }

    const tasks = [];
    const results = { ownerNotified: false, userAutoReplied: false, webhookLogged: false };

    // 1. Existing Owner Notification via Web3Forms (free tier)
    const web3Key = getEnv(['WEB3FORMS_ACCESS_KEY', 'WEB3FORMS_KEY', 'NEXT_PUBLIC_WEB3FORMS_KEY']);
    if (web3Key) {
        tasks.push((async () => {
            try {
                const r = await fetch('https://api.web3forms.com/submit', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                    body: JSON.stringify({
                        access_key: web3Key,
                        subject: `New DPD Resume Lead: ${name} (${role})`,
                        from_name: 'DPD AI Resume Studio',
                        name,
                        contact,
                        target_role: role,
                        ats_score: score
                    })
                });
                if (r.ok) results.ownerNotified = true;
            } catch (e) { console.warn('Web3Forms error:', e); }
        })());
    }

    // 2. Free Auto-Reply Email to Visitor (when visitor entered an Email)
    const isVisitorEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact);
    const brevoKey = getEnv(['BREVO_API_KEY']);
    const resendKey = getEnv(['RESEND_API_KEY']);
    const senderEmail = getEnv(['SENDER_EMAIL', 'OWNER_ALERT_EMAIL']) || 'onboarding@resend.dev';
    const senderName = getEnv(['SENDER_NAME']) || 'DPD AI Resume Studio';
    const ownerAlertEmail = getEnv(['OWNER_ALERT_EMAIL']);

    if (isVisitorEmail && brevoKey && getEnv(['SENDER_EMAIL'])) {
        tasks.push((async () => {
            try {
                const r = await fetch('https://api.brevo.com/v3/smtp/email', {
                    method: 'POST',
                    headers: {
                        'api-key': brevoKey,
                        'Content-Type': 'application/json',
                        Accept: 'application/json'
                    },
                    body: JSON.stringify({
                        sender: { name: senderName, email: senderEmail },
                        to: [{ email: contact, name }],
                        subject: 'Your Free 100% ATS Resume Checklist + Studio Link',
                        htmlContent: buildChecklistEmailHtml(name, role)
                    })
                });
                if (r.ok) results.userAutoReplied = true;
            } catch (e) { console.warn('Brevo auto-reply error:', e); }
        })());
    } else if (isVisitorEmail && resendKey) {
        tasks.push((async () => {
            try {
                const r = await fetch('https://api.resend.com/emails', {
                    method: 'POST',
                    headers: {
                        Authorization: `Bearer ${resendKey}`,
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        from: `${senderName} <${senderEmail}>`,
                        to: [contact],
                        subject: 'Your Free 100% ATS Resume Checklist + Studio Link',
                        html: buildChecklistEmailHtml(name, role)
                    })
                });
                if (r.ok) results.userAutoReplied = true;
            } catch (e) { console.warn('Resend auto-reply error:', e); }
        })());
    }

    // Optional owner alert via Resend/Brevo if Web3Forms was not configured
    if (!web3Key && ownerAlertEmail && resendKey) {
        tasks.push((async () => {
            try {
                const r = await fetch('https://api.resend.com/emails', {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${resendKey}`, 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        from: `${senderName} <${senderEmail}>`,
                        to: [ownerAlertEmail],
                        subject: `New DPD Resume Lead: ${name} (${role})`,
                        text: `Name: ${name}\nContact: ${contact}\nRole: ${role}\nScore: ${score}`
                    })
                });
                if (r.ok) results.ownerNotified = true;
            } catch (e) {}
        })());
    }

    // 3. Optional Free Google Sheet / Make.com Webhook Logger
    const webhookUrl = getEnv(['LEAD_WEBHOOK_URL']);
    if (webhookUrl && webhookUrl.startsWith('https://')) {
        tasks.push((async () => {
            try {
                const r = await fetch(webhookUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, contact, role, score, timestamp: new Date().toISOString() })
                });
                if (r.ok) results.webhookLogged = true;
            } catch (e) { console.warn('Lead webhook error:', e); }
        })());
    }

    await Promise.allSettled(tasks);
    return res.status(200).json({ success: true, ...results });
};
